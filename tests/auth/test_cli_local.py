"""Admin CLI (design §3.3; G3, G4, F4 via CLI) and local mode (D10)."""

import io
import json
from urllib.parse import urlsplit

import pytest
import sqlalchemy as sa

from tarun_common.auth import AuthConfigError, cli
from tarun_common.auth.testing import sign_in_test_user

from .harness import PREFIX, build_local_env, cookie_names


def loc(r):
    return r.headers["location"]


async def run(env, *argv):
    out, err = io.StringIO(), io.StringIO()
    rc = await cli.amain(env.auth, list(argv), out=out, err=err)
    return rc, out.getvalue(), err.getvalue()


async def seed_user(env, handle, email, **kw):
    return await sign_in_test_user(env.auth, None, username=handle, email=email, **kw)


async def test_users_list_masks_emails_unless_asked(env):
    await seed_user(env, "alice", "alice@example.org")
    rc, out, _ = await run(env, "users", "list")
    assert (
        rc == 0 and "alice" in out and "a***@example.org" in out and "alice@example.org" not in out
    )
    rc, out, _ = await run(env, "users", "list", "--show-emails")
    assert "alice@example.org" in out
    rc, out, _ = await run(env, "users", "show", "alice")
    assert "identity" in out and "alice@example.org" not in out


async def test_g3_reassign_notifies_every_address_waits_72h_then_attaches(env):
    me = await seed_user(env, "carol", "old1@example.org")
    async with env.engine.begin() as c:  # a second address and a github identity on the account
        await c.execute(
            sa.insert(env.tables.identities).values(
                user_id=me.id, provider="email", subject="old2@example.org",
                email="old2@example.org", email_verified=True, verified_via="code",
                created_at=env.clock(),
            )
        )  # fmt: skip
    env.resend.clear()
    rc, _out, err = await run(
        env, "reassign", "start", "carol", "new@example.org", "--reason", "lost old mailbox"
    )
    assert rc == 0, err
    got = {m["to"][0] for m in env.resend.sent}
    assert got == {"old1@example.org", "old2@example.org"}  # every current address, not the new one
    assert all("72 hours" in m["text"] for m in env.resend.sent)
    # a started request is visible in the audit log, and it is refused until 72 h pass
    assert any(a.event == "admin.reassign_started" for a in await env.rows(env.tables.audit))
    rc, _, err = await run(env, "reassign", "finish", "carol")
    assert rc == 1 and "too early" in err
    env.clock.advance(hours=71)
    assert (await run(env, "reassign", "finish", "carol"))[0] == 1
    env.clock.advance(hours=2)
    env.resend.clear()
    rc, _out, err = await run(env, "reassign", "finish", "carol")
    assert rc == 0, err
    ids = {(i.provider, i.subject, i.verified_via) for i in await env.rows(env.tables.identities)}
    assert ("email", "new@example.org", "admin") in ids
    assert await env.count(env.tables.sessions) == 0  # every session revoked
    ev = [a.event for a in await env.rows(env.tables.audit)]
    assert "admin.email_attached" in ev
    assert {m["to"][0] for m in env.resend.sent} >= {"new@example.org", "old1@example.org"}
    # and the person can now sign in with the new address
    r = await env.email_login("new@example.org")
    assert not loc(r).endswith("/welcome")
    assert await env.count(env.tables.users) == 1


async def test_g3b_reassign_now_skips_the_wait_and_refuses_taken_addresses(env):
    await seed_user(env, "dave", "dave@example.org")
    await seed_user(env, "erin", "erin@example.org")
    rc, _, err = await run(env, "reassign", "start", "dave", "erin@example.org", "--reason", "x")
    assert rc == 1 and "already" in err
    assert (await run(env, "reassign", "start", "dave", "dave2@example.org", "--reason", "call"))[
        0
    ] == 0
    rc, _, _ = await run(env, "reassign", "finish", "dave", "--now")
    assert rc == 0
    assert (await run(env, "reassign", "finish", "dave", "--now"))[0] == 1  # nothing pending


async def test_g4_signin_link_works_once_within_five_minutes_for_admins_only(env):
    await seed_user(env, "boss", "boss@example.org", is_admin=True)
    await seed_user(env, "plain", "plain@example.org")
    rc, _, err = await run(env, "signin-link", "plain")
    assert rc == 1 and "admin" in err
    rc, out, _ = await run(env, "signin-link", "boss")
    url = out.splitlines()[0]
    token = urlsplit(url).query.split("=")[1]
    assert url.startswith(f"https://app.example.com{PREFIX}/signin-link?token=")
    # a GET (scanner, prefetch) shows a button and uses nothing up
    for _ in range(3):
        page = await env.client.get(f"{PREFIX}/signin-link", params={"token": token})
        assert page.status_code == 200 and "<button>" in page.text
    assert await env.count(env.tables.sessions) == 2  # only the two seeded ones
    r = await env.client.post(f"{PREFIX}/signin-link", data={"token": token})
    assert r.status_code == 303 and "__Host-demo_session" in cookie_names(r)
    me = (await env.client.get(f"{PREFIX}/me")).json()
    assert me["username"] == "boss" and me["is_admin"]
    again = env.new_client()
    r2 = await again.post(f"{PREFIX}/signin-link", data={"token": token})
    assert "expired" in loc(r2)  # single use
    # a fresh one expires after five minutes
    out = (await run(env, "signin-link", "boss"))[1]
    token2 = urlsplit(out.splitlines()[0]).query.split("=")[1]
    env.clock.advance(minutes=5, seconds=1)
    r3 = await again.post(f"{PREFIX}/signin-link", data={"token": token2})
    assert "expired" in loc(r3)
    r4 = await again.post(f"{PREFIX}/signin-link", data={"token": "nonsense"})
    assert "expired" in loc(r4)
    await again.aclose()


async def test_f4_entitlements_via_the_cli(env):
    me = await seed_user(env, "fred", "fred@example.org")
    assert (await run(env, "entitlements", "grant", "fred", "ai", "--expires", "2030-06-02"))[
        0
    ] == 0
    assert await env.auth.has_entitlement(me.id, "ai")
    env.clock.advance(days=1, hours=13)  # now 2030-06-03 01:00 UTC, past the end of the 2nd
    assert not await env.auth.has_entitlement(me.id, "ai")
    _rc, out, _ = await run(env, "entitlements", "list", "fred")
    assert "ai" in out and "until=2030-06-02" in out
    assert (await run(env, "entitlements", "grant", "fred", "ai"))[0] == 0
    assert await env.auth.has_entitlement(me.id, "ai")
    assert (await run(env, "entitlements", "revoke", "fred", "ai"))[0] == 0
    assert not await env.auth.has_entitlement(me.id, "ai")
    assert (await run(env, "entitlements", "grant", "fred", "nope"))[0] == 1
    assert (await run(env, "entitlements", "grant", "fred", "ai", "--expires", "soon"))[0] == 1
    c = await sign_in_test_user(env.auth, env.client, username="gina", email="gina@example.org")
    await env.client.post(
        f"{PREFIX}/entitlements/request", json={"feature": "ai", "note": "demo for interview"}
    )
    _rc, out, _ = await run(env, "entitlements", "requests")
    assert "gina" in out and "interview" in out and c.id


async def test_users_disable_enable_delete_sessions_and_identity_commands(env):
    me = await seed_user(env, "hank", "hank@example.org")
    assert (await run(env, "sessions", "revoke", "hank"))[0] == 0
    assert await env.count(env.tables.sessions) == 0
    await sign_in_test_user(env.auth, None, username="ida", email="ida@example.org")
    assert (await run(env, "users", "disable", "ida"))[0] == 0
    assert (await env.rows(env.tables.users))[1].status == "disabled"
    assert (await run(env, "users", "enable", "ida"))[0] == 0
    ident = next(i for i in await env.rows(env.tables.identities) if i.user_id == me.id)
    rc, _, err = await run(env, "identity", "remove", "hank", str(ident.id))
    assert rc == 1 and "last_method" in err
    rc, _, err = await run(env, "users", "delete", "hank")
    assert rc == 1 and "--yes" in err
    assert (await run(env, "users", "delete", "hank", "--yes"))[0] == 0
    assert [u.username for u in await env.rows(env.tables.users)] == ["ida"]
    assert (await run(env, "users", "show", "nobody"))[0] == 1
    assert (await run(env, "bogus"))[0] == 2


async def test_email_budget_and_export_identities(env, tmp_path):
    await seed_user(env, "jane", "jane@example.org")
    await env.email_start("x@example.org")
    rc, out, _ = await run(env, "email", "budget")
    assert rc == 0 and "1 codes" in out and "paused until: no" in out
    target = tmp_path / "ids.jsonl"
    rc, out, _ = await run(env, "export-identities", "--out", str(target))
    assert rc == 0
    lines = [json.loads(x) for x in target.read_text().splitlines()]
    assert len(lines) == 1 and lines[0]["username"] == "jane"
    assert lines[0]["identities"] == [
        {
            "provider": "email",
            "subject": "jane@example.org",
            "email": "jane@example.org",
            "email_verified": True,
        }
    ]
    assert oct(target.stat().st_mode & 0o777) == "0o600"


# ── local mode (D10) ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "kw",
    [
        dict(environment="production"),
        dict(public_origin="https://app.example.com"),
        dict(public_origin="http://192.0.2.10:8000"),
        dict(bind_host="0.0.0.0"),
    ],
)
async def test_d10_local_mode_refuses_to_start_unsafely(engine, schema, kw):
    with pytest.raises(AuthConfigError):
        build_local_env(engine, schema, **kw)


async def test_d10_local_mode_one_click_owner_with_every_entitlement(engine, schema):
    env = build_local_env(engine, schema)
    await env.auth.startup()
    owner = (await env.rows(env.tables.users))[0]
    assert owner.username == "owner" and owner.is_admin
    await env.auth.startup()  # idempotent
    assert await env.count(env.tables.users) == 1 and await env.count(env.tables.entitlements) == 1
    login = await env.client.get(f"{PREFIX}/login")
    assert login.status_code == 303 and loc(login).endswith(f"{PREFIX}/local")
    page = await env.client.get(f"{PREFIX}/local")
    assert "Continue as owner" in page.text
    r = await env.client.post(f"{PREFIX}/local")
    assert r.status_code == 303 and "demo_session" in cookie_names(r)  # no __Host- on plain http
    assert (await env.client.get("/api/ai/brief")).status_code == 200  # entitled
    me = (await env.client.get(f"{PREFIX}/me")).json()
    assert me["username"] == "owner" and me["entitlements"] == ["ai"]
    # public methods are off
    assert "method_off" in loc(
        await env.client.post(f"{PREFIX}/email/start", data={"email": "a@example.org"})
    )
    assert "method_off" in loc(await env.client.post(f"{PREFIX}/google/start"))
    # the local routes do not exist in public mode
    await env.client.aclose()


async def test_local_mode_never_creates_a_second_owner_on_an_existing_database(engine, schema):
    """An existing account under another handle means the owner's data is there: refuse, don't
    create a fresh empty owner. With the handle pointed at it, startup signs into that account."""
    from tarun_common.auth import store

    env = build_local_env(engine, schema)
    async with env.auth.engine.begin() as conn:
        await store.insert_user(
            conn, env.tables, username="existing", kind="regular", status="active", is_admin=True,
            created_at=env.auth.cfg.clock(),
        )  # fmt: skip
    with pytest.raises(AuthConfigError, match="second, empty owner"):
        await env.auth.startup()
    assert await env.count(env.tables.users) == 1
    await env.client.aclose()

    env2 = build_local_env(engine, schema, local_handle="existing")
    await env2.auth.startup()
    users = await env2.rows(env2.tables.users)
    assert [u.username for u in users] == ["existing"]
    await env2.client.aclose()


async def test_d10_local_mode_refuses_a_non_local_host_header_and_cross_origin_posts(
    engine, schema
):
    env = build_local_env(engine, schema)
    await env.auth.startup()
    bad = await env.client.post(f"{PREFIX}/local", headers={"Host": "rebind.example.net"})
    assert bad.status_code == 403
    alt = await env.client.post(f"{PREFIX}/local", headers={"Host": "127.0.0.1:8000"})
    assert alt.status_code == 303
    cross = await env.client.post(f"{PREFIX}/local", headers={"Origin": "https://evil.example.com"})
    assert cross.status_code == 403
    await env.client.aclose()


async def test_local_routes_do_not_exist_in_public_mode(env):
    r = await env.client.get(f"{PREFIX}/local")
    assert r.status_code in {401, 404}
