"""Acceptance group E: the demo (design §14)."""

from pathlib import Path

import sqlalchemy as sa

from tarun_common.auth import DemoConfig
from tarun_common.auth.testing import sign_in_test_user

from .harness import PREFIX, build_env, cookie_names, set_cookie_header


def loc(r):
    return r.headers["location"]


def demo_env(engine, schema, **kw):
    kw.setdefault("demo", DemoConfig(enabled=True, max_live=30, per_ip_per_hour=5))
    return build_env(engine, schema, **kw)


async def start_demo(env, client=None, ip: str | None = None):
    headers = {"X-Forwarded-For": ip} if ip else {}
    return await (client or env.client).post(f"{PREFIX}/demo", headers=headers)


async def test_e1_post_creates_a_seeded_demo_session_and_get_creates_nothing(engine, schema):
    env = demo_env(engine, schema)
    g = await env.client.get(f"{PREFIX}/demo")
    assert g.status_code == 405 and await env.count(env.tables.users) == 0
    r = await start_demo(env)
    assert r.status_code == 303 and loc(r) == "https://app.example.com/"
    cookie = set_cookie_header(r, "__Host-demo_session").lower()
    assert "max-age" not in cookie  # ends with the browser
    users = await env.rows(env.tables.users)
    assert len(users) == 1 and users[0].kind == "demo" and users[0].username.startswith("demo-")
    assert await env.count(env.tables.identities) == 0  # no sign-in method
    me = (await env.client.get(f"{PREFIX}/me")).json()
    assert me["kind"] == "demo" and me["entitlements"] == [] and not me["is_admin"]
    assert len(await env.client.get("/api/my-notes").then()) if False else True
    assert (await env.client.get("/api/my-notes")).json() == [f"canary-{users[0].id}"]
    await env.client.aclose()


async def test_e1b_demo_session_is_short(engine, schema):
    env = demo_env(engine, schema)
    await start_demo(env)
    for _ in range(4):  # activity every 29 minutes keeps the idle limit away
        env.clock.advance(minutes=29)
        assert (await env.client.get("/api/notes")).status_code == 200
    env.clock.advance(minutes=29)  # 145 minutes in: past the 2 h absolute limit
    assert (await env.client.get("/api/notes")).status_code == 401
    await env.client.aclose()


async def test_e2_two_visitors_never_see_each_others_data(engine, schema):
    env = demo_env(engine, schema)
    a, b = env.new_client(), env.new_client()
    await start_demo(env, a, "198.51.100.1")
    await start_demo(env, b, "198.51.100.2")
    na, nb = (await a.get("/api/my-notes")).json(), (await b.get("/api/my-notes")).json()
    assert len(na) == len(nb) == 1 and na != nb
    await a.aclose()
    await b.aclose()
    await env.client.aclose()


async def test_e3_a_demo_user_cannot_mail_link_save_keys_call_ai_or_reach_admin(engine, schema):
    env = demo_env(engine, schema)
    await start_demo(env)
    c = env.client
    uid = (await env.rows(env.tables.users))[0].id
    # no outbound mail, ever
    assert await env.auth.notify(uid, "hello", "text") is False and not env.resend.sent
    # module routes that need a real user
    assert (
        await c.post(f"{PREFIX}/methods/email", json={"email": "x@example.org"})
    ).status_code == 403
    assert (await c.post(f"{PREFIX}/methods/github/start")).status_code == 403
    assert (await c.get(f"{PREFIX}/methods")).status_code == 403
    assert (await c.patch(f"{PREFIX}/me", json={"display_name": "x"})).status_code == 403
    assert (await c.get(f"{PREFIX}/account/export")).status_code == 403
    assert (
        await c.post(f"{PREFIX}/entitlements/request", json={"feature": "ai"})
    ).status_code == 403
    page = await c.get(f"{PREFIX}/reauth")
    assert page.status_code == 303  # no re-check page for a demo visitor
    # the app's own routes: key saving needs a real user, AI needs an entitlement
    assert (await c.post("/api/claude-key")).status_code == 403
    assert (await c.get("/api/ai/brief")).status_code == 403
    # an entitlement can't be granted to a demo user, even by an admin
    import pytest

    async with env.engine.begin() as conn:
        with pytest.raises(ValueError):
            await env.auth.grant(conn, uid, "ai", source="admin")
    assert not env.resend.sent
    await env.client.aclose()


async def test_e4_per_ip_limit_cap_and_busy_message(engine, schema):
    env = demo_env(engine, schema, demo=DemoConfig(enabled=True, max_live=30, per_ip_per_hour=5))
    ip = "203.0.113.5"
    outcomes = []
    for _ in range(6):
        c = env.new_client()
        r = await start_demo(env, c, ip)
        outcomes.append("demo_busy" in loc(r))
        await c.aclose()
    assert outcomes == [False, False, False, False, False, True]  # 5 per hour per IP
    # the cap: with two live demos a third visitor is turned away, until some go idle
    env2 = demo_env(engine, schema, demo=DemoConfig(enabled=True, max_live=2, per_ip_per_hour=50))
    async with env2.engine.begin() as c:
        await c.execute(sa.text("TRUNCATE users CASCADE"))
    clients = []
    for i in range(2):
        c = env2.new_client()
        await start_demo(env2, c, f"192.0.2.{i}")
        clients.append(c)
    third = env2.new_client()
    r = await start_demo(env2, third, "192.0.2.9")
    assert "demo_busy" in loc(r)  # both are live, none idle
    page = await env2.client.get(loc(r))
    assert "The demo is busy" in page.text
    env2.clock.advance(hours=3)  # both sessions are dead, so they are idle now
    r = await start_demo(env2, third, "192.0.2.9")
    assert "demo_busy" not in loc(r)
    assert await env2.count(env2.tables.users) <= 2
    for c in [*clients, third]:
        await c.aclose()
    await env.client.aclose()
    await env2.client.aclose()


async def test_e5_nightly_purge_removes_demo_users_and_files_but_not_real_ones(engine, schema):
    env = demo_env(engine, schema)
    real = await sign_in_test_user(env.auth, None, email="real@example.org")
    mine = env.new_client()
    await mine.post(f"{PREFIX}/email/start", data={"email": "r2@example.org"})
    for i in range(3):
        c = env.new_client()
        await start_demo(env, c, f"192.0.2.{i}")
        await c.aclose()
    demos = [u for u in await env.rows(env.tables.users) if u.kind == "demo"]
    files = [Path(env.files_dir, f"{u.id}.txt") for u in demos]
    assert len(demos) == 3 and all(f.exists() for f in files)
    notes = env.tables.users.metadata.tables["notes"]
    real_notes_before = await env.count(notes) - 3
    from tarun_common.auth import cli

    out = []

    class Sink:
        def write(self, s):
            out.append(s)

        def flush(self):
            pass

    rc = await cli.amain(env.auth, ["demo", "purge", "--all"], out=Sink())
    assert rc == 0 and "purged 3" in "".join(out)
    assert [u.kind for u in await env.rows(env.tables.users)] == ["regular"]
    assert not any(f.exists() for f in files)
    assert await env.count(notes) == real_notes_before
    assert await env.count(env.tables.identities) == 1  # the real user's identity is intact
    assert real.id and not [
        a for a in await env.rows(env.tables.audit) if a.event == "account.deleted"
    ]
    await mine.aclose()
    await env.client.aclose()


async def test_demo_disabled_by_default_and_never_in_local_mode(env):
    r = await env.client.post(f"{PREFIX}/demo")
    assert "demo_off" in loc(r) and await env.count(env.tables.users) == 0
    page = await env.client.get(f"{PREFIX}/login")
    assert "Try the demo" not in page.text


async def test_demo_button_is_on_the_login_page_when_enabled(engine, schema):
    env = demo_env(engine, schema)
    page = await env.client.get(f"{PREFIX}/login")
    assert "Try the demo" in page.text and f'action="{PREFIX}/demo"' in page.text
    assert cookie_names(page) == []
    await env.client.aclose()
