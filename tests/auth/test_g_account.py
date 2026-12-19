"""Acceptance group G: account lifecycle (design §14). G3 and G4 (admin) are in test_cli.py."""

import io
import json
import zipfile
from pathlib import Path

import sqlalchemy as sa

from tarun_common.auth import Tier

from .harness import PREFIX, build_env


def loc(r):
    return r.headers["location"]


async def make_user(env, email, client=None, handle=None):
    c = client or env.new_client()
    env.clock.advance(minutes=2)
    r = await env.email_login(email, c)
    assert loc(r).endswith("/welcome")
    await env.welcome(c, handle=handle)
    return c


async def fingerprint(env, user_id):
    """Counts only, per table, for one user (never values)."""
    notes = env.tables.users.metadata.tables["notes"]
    out = {}
    async with env.engine.connect() as c:
        for t in (env.tables.identities, env.tables.sessions, env.tables.entitlements, notes):
            out[t.name] = (
                await c.execute(
                    sa.select(sa.func.count()).select_from(t).where(t.c.user_id == user_id)
                )
            ).scalar_one()
        out["users"] = (
            await c.execute(
                sa.select(sa.func.count())
                .select_from(env.tables.users)
                .where(env.tables.users.c.id == user_id)
            )
        ).scalar_one()
    return out


async def test_g1_delete_needs_recent_signin_and_the_typed_handle_then_erases_everything(env):
    mine = await make_user(env, "me@example.org", handle="goner")
    other = await make_user(env, "other@example.org", handle="stays")
    users = {u.username: u for u in await env.rows(env.tables.users)}
    me, you = users["goner"], users["stays"]
    async with env.engine.begin() as c:
        await env.auth.grant(c, me.id, "ai", source="admin")
    your_before = await fingerprint(env, you.id)
    my_file = Path(env.files_dir, f"{me.id}.txt")
    assert my_file.exists() and (await fingerprint(env, me.id))["notes"] == 1

    r = await mine.post(f"{PREFIX}/account/delete", json={"handle": "wrong"})
    assert r.status_code == 422 and (await fingerprint(env, me.id))["users"] == 1
    env.clock.advance(minutes=6)  # the sign-in is no longer recent (Tier H: 5 min)
    r = await mine.post(f"{PREFIX}/account/delete", json={"handle": "goner"})
    assert r.status_code == 401 and r.json() == {"reauth": True}
    # re-check with the email code, then delete
    ident = next(i for i in await env.rows(env.tables.identities) if i.user_id == me.id)
    await mine.post(f"{PREFIX}/reauth/{ident.id}", data={"next": "/"})
    await env.email_verify(env.resend.last_code("me@example.org"), mine)
    env.resend.clear()
    r = await mine.post(f"{PREFIX}/account/delete", json={"handle": "Goner"})
    assert r.status_code == 200 and r.json() == {"deleted": True}

    assert all(v == 0 for v in (await fingerprint(env, me.id)).values())
    assert await fingerprint(env, you.id) == your_before  # others are untouched
    assert not my_file.exists()  # files are gone
    audit = [a for a in await env.rows(env.tables.audit) if a.user_id == me.id]
    assert [a.event for a in audit] == ["account.deleted"]  # only the tombstone
    assert audit[0].detail is None and audit[0].method is None
    assert any("deleted" in m["subject"] for m in env.resend.to("me@example.org"))
    assert (await mine.get("/api/notes")).status_code == 401
    await mine.aclose()
    await other.aclose()


async def test_g1b_an_address_can_register_again_after_deletion(env):
    c = await make_user(env, "again@example.org", handle="first")
    env.clock.advance(minutes=1)
    assert (await c.post(f"{PREFIX}/account/delete", json={"handle": "first"})).status_code == 200
    c2 = await make_user(env, "again@example.org", handle="second")
    assert [u.username for u in await env.rows(env.tables.users)] == ["second"]
    await c.aclose()
    await c2.aclose()


async def test_g2_export_holds_only_the_callers_data_three_a_day_and_needs_recent_signin(env):
    mine = await make_user(env, "me@example.org", handle="exporter")
    theirs = await make_user(env, "other@example.org", handle="someone")
    users = {u.username: u for u in await env.rows(env.tables.users)}
    r = await mine.get(f"{PREFIX}/account/export")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    names = z.namelist()
    assert "account.json" in names and "data/notes.json" in names
    assert all(".." not in n and " " not in n for n in names)  # hostile keys are sanitised
    blob = b"".join(z.read(n) for n in names).decode("latin-1")
    assert f"canary-{users['exporter'].id}" in blob
    assert f"canary-{users['someone'].id}" not in blob and "other@example.org" not in blob
    account = json.loads(z.read("account.json"))
    assert account["identities"][0]["provider"] == "email" and account["audit_log"]
    assert "token" not in json.dumps(account).lower()
    for _ in range(2):
        assert (await mine.get(f"{PREFIX}/account/export")).status_code == 200
    assert (await mine.get(f"{PREFIX}/account/export")).status_code == 429  # 3 a day
    env.clock.advance(minutes=6)
    stale = await mine.get(f"{PREFIX}/account/export")
    assert stale.status_code == 401 and stale.json() == {"reauth": True}
    await mine.aclose()
    await theirs.aclose()


async def test_g2b_export_works_for_tier_s_and_is_refused_for_demo(engine, schema):
    env = build_env(engine, schema, tier=Tier.STANDARD)
    c = await make_user(env, "s@example.org", handle="tiers")
    assert (await c.get(f"{PREFIX}/account/export")).status_code == 200
    await c.aclose()
    from tarun_common.auth.testing import sign_in_test_user

    demo = env.new_client()
    await sign_in_test_user(env.auth, demo, kind="demo")
    assert (await demo.get(f"{PREFIX}/account/export")).status_code == 403
    assert (await demo.post(f"{PREFIX}/account/delete", json={"handle": "x"})).status_code == 403
    await demo.aclose()
    await env.client.aclose()


async def test_g5_new_device_notice_for_tier_h_only_when_the_device_is_new(env):
    await make_user(env, "me@example.org", handle="devices")
    env.resend.clear()
    c = env.new_client()
    ua = {"User-Agent": "Mozilla/5.0 (Macintosh) AppleWebKit Chrome/120 Safari/537"}
    env.clock.advance(minutes=2)
    await env.email_start("me@example.org", c)
    await c.post(
        f"{PREFIX}/email/verify", data={"code": env.resend.last_code("me@example.org")}, headers=ua
    )
    notices = [m for m in env.resend.to("me@example.org") if "new sign-in" in m["subject"]]
    assert len(notices) == 1 and "me@example.org" not in notices[0]["text"]
    env.clock.advance(minutes=2)
    env.resend.clear()
    c2 = env.new_client()
    await env.email_start("me@example.org", c2)
    await c2.post(
        f"{PREFIX}/email/verify", data={"code": env.resend.last_code("me@example.org")}, headers=ua
    )
    assert not [m for m in env.resend.to("me@example.org") if "new sign-in" in m["subject"]]
    act = await c2.get(f"{PREFIX}/activity")
    assert act.status_code == 200 and {e["event"] for e in act.json()} >= {"signup", "signin"}
    await c.aclose()
    await c2.aclose()


async def test_activity_is_not_offered_in_tier_s(engine, schema):
    env = build_env(engine, schema, tier=Tier.STANDARD)
    c = await make_user(env, "s@example.org", handle="tiers")
    assert (await c.get(f"{PREFIX}/activity")).status_code == 404
    await c.aclose()
    await env.client.aclose()


async def test_registration_closed_and_account_cap(engine, schema):
    env = build_env(engine, schema, registration="closed")
    await env.email_login("new@example.org")
    r = await env.welcome()
    assert "closed" in loc(r) and await env.count(env.tables.users) == 0
    await env.client.aclose()
    env = build_env(engine, schema, max_users=1)
    await make_user(env, "one@example.org", handle="one")
    c = env.new_client()
    env.clock.advance(minutes=2)
    await env.email_login("two@example.org", c)
    r = await env.welcome(c)
    assert "full" in loc(r) and await env.count(env.tables.users) == 1
    # existing accounts still sign in at the cap
    env.clock.advance(minutes=2)
    again = env.new_client()
    r = await env.email_login("one@example.org", again)
    assert not loc(r).endswith("/welcome")
    for x in (c, again, env.client):
        await x.aclose()
