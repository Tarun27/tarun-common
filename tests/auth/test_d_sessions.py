"""Acceptance group D: sessions and CSRF (design §14). D10 (local mode) is in test_local.py."""

import hashlib
from datetime import timedelta

import sqlalchemy as sa

from tarun_common.auth import Tier
from tarun_common.auth.config import DEMO_POLICY, TIER_POLICIES
from tarun_common.auth.core import iter_routes
from tarun_common.auth.testing import sign_in_test_user

from .harness import ORIGIN, PREFIX, build_env, cookie_names, set_cookie_header


def loc(r):
    return r.headers["location"]


async def test_d1_cookie_attributes_per_tier(engine, schema):
    h = build_env(engine, schema)  # Tier H
    await h.signup_email("a@example.org")
    cookie = set_cookie_header(await _signup_resp(h, "b@example.org"), "__Host-demo_session")
    low = cookie.lower()
    for want in ["httponly", "secure", "samesite=lax", "path=/"]:
        assert want in low, cookie
    assert "max-age" not in low and "expires" not in low and "domain" not in low
    s = build_env(engine, schema, tier=Tier.STANDARD)
    resp = await _signup_resp(s, "c@example.org")
    low = set_cookie_header(resp, "__Host-demo_session").lower()
    assert "max-age=31536000" in low or "max-age=31535" in low  # 365 days
    for env in (h, s):
        await env.client.aclose()


async def _signup_resp(env, email):
    env.clock.advance(minutes=2)
    r = await env.email_login(email)
    assert loc(r).endswith("/welcome")
    return await env.welcome()


async def test_d2_only_hashes_of_tokens_are_stored(env):
    r = await _signup_resp(env, "a@example.org")
    token = env.client.cookies.get("__Host-demo_session")
    row = (await env.rows(env.tables.sessions))[0]
    assert row.id == hashlib.sha256(token.encode()).hexdigest() and token != row.id
    assert "__Host-demo_session" in cookie_names(r)


async def test_d3_tier_h_idle_and_absolute_expiry(env):
    await _signup_resp(env, "a@example.org")
    assert (await env.client.get("/api/notes")).status_code == 200
    env.clock.advance(minutes=29)
    assert (await env.client.get("/api/notes")).status_code == 200  # slid
    env.clock.advance(minutes=29)
    assert (await env.client.get("/api/notes")).status_code == 200
    env.clock.advance(minutes=31)
    assert (await env.client.get("/api/notes")).status_code == 401  # idle
    assert await env.count(env.tables.sessions) == 0
    env.client.cookies.clear()
    env.clock.advance(minutes=2)
    await env.email_login("a@example.org")
    started = env.clock()
    for _ in range(26):  # activity every 29 minutes for 12h 34m: absolute limit wins
        env.clock.advance(minutes=29)
        last = await env.client.get("/api/notes")
        if last.status_code == 401:
            break
    assert last.status_code == 401
    assert env.clock() - started < timedelta(hours=13)


async def test_d3b_tier_s_idle_and_absolute_expiry(engine, schema):
    env = build_env(engine, schema, tier=Tier.STANDARD)
    await _signup_resp(env, "a@example.org")
    for _ in range(12):  # 348 days, used every 29
        env.clock.advance(days=29)
        assert (await env.client.get("/api/notes")).status_code == 200
    env.clock.advance(days=18)  # 366 days since creation
    assert (await env.client.get("/api/notes")).status_code == 401  # absolute
    env.client.cookies.clear()
    env.clock.advance(minutes=2)
    await env.email_login("a@example.org")
    env.clock.advance(days=31)
    assert (await env.client.get("/api/notes")).status_code == 401  # idle 30 d
    await env.client.aclose()


def _max_age(resp) -> int:
    low = set_cookie_header(resp, "__Host-demo_session").lower()
    return int(low.split("max-age=")[1].split(";")[0])


def _left(days: int) -> int:
    """Seconds to the 365-day limit, `days` after sign-in."""
    return int(timedelta(days=365 - days).total_seconds())


async def test_d3c_tier_s_40_day_old_session_is_live_and_survives_the_sweep(engine, schema):
    env = build_env(engine, schema, tier=Tier.STANDARD)
    await _signup_resp(env, "a@example.org")
    for days in (20, 19, 1):  # 40 days old, last used yesterday
        env.clock.advance(days=days)
        assert (await env.client.get("/api/notes")).status_code == 200
    other = env.new_client()  # a new sign-in runs the sweep in sessions.create
    await sign_in_test_user(env.auth, other, email="x@example.org")
    assert await env.count(env.tables.sessions) == 2
    assert (await env.client.get("/api/notes")).status_code == 200
    for c in (other, env.client):
        await c.aclose()


async def test_d3d_tier_s_slide_resends_the_cookie(engine, schema):
    env = build_env(engine, schema, tier=Tier.STANDARD)
    await _signup_resp(env, "a@example.org")
    token = env.client.cookies.get("__Host-demo_session")
    env.clock.advance(days=14)  # 16 days of idle time left: no slide
    r = await env.client.get("/api/notes")
    assert r.status_code == 200 and "__Host-demo_session" not in cookie_names(r)
    env.clock.advance(days=2)  # 14 left: slides
    r = await env.client.get("/api/notes")
    cookie = set_cookie_header(r, "__Host-demo_session")
    assert cookie.startswith(f"__Host-demo_session={token};")
    for want in ["httponly", "secure", "samesite=lax", "path=/"]:
        assert want in cookie.lower(), cookie
    assert _max_age(r) == _left(16)
    r = await env.client.get("/api/notes")  # just slid: nothing to re-send
    assert "__Host-demo_session" not in cookie_names(r)
    await env.client.aclose()


async def test_d3e_slide_on_an_error_response_and_on_sign_out(engine, schema):
    env = build_env(engine, schema, tier=Tier.STANDARD)
    await _signup_resp(env, "a@example.org")
    env.clock.advance(days=16)
    r = await env.client.get(f"{PREFIX}/activity")  # Tier S has no activity page: 404
    assert r.status_code == 404 and _max_age(r) == _left(16)
    env.clock.advance(days=16)
    out = await env.client.post(f"{PREFIX}/logout")
    cookies = out.headers.get_list("set-cookie")
    assert len([c for c in cookies if c.startswith("__Host-demo_session=")]) == 1
    assert _max_age(out) == 0
    await env.client.aclose()


async def test_d3f_tier_h_and_demo_slides_resend_nothing(env):
    assert TIER_POLICIES[Tier.HIGH].idle == DEMO_POLICY.idle == timedelta(minutes=30)
    assert TIER_POLICIES[Tier.HIGH].absolute == timedelta(hours=12)
    assert DEMO_POLICY.absolute == timedelta(hours=2)
    assert not TIER_POLICIES[Tier.HIGH].persistent_cookie and not DEMO_POLICY.persistent_cookie
    await _signup_resp(env, "a@example.org")
    env.clock.advance(minutes=20)  # slides
    r = await env.client.get("/api/notes")
    assert r.status_code == 200 and "__Host-demo_session" not in cookie_names(r)


async def test_d4_rotation_and_fixation(env):
    await _signup_resp(env, "a@example.org")
    old = env.client.cookies.get("__Host-demo_session")
    env.clock.advance(minutes=2)
    # sign in again while holding a session cookie: the old row is discarded, a new token issued
    await env.email_start("a@example.org")
    await env.email_verify(env.resend.last_code("a@example.org"))
    new = env.client.cookies.get("__Host-demo_session")
    assert new and new != old
    ids = [s.id for s in await env.rows(env.tables.sessions)]
    assert ids == [hashlib.sha256(new.encode()).hexdigest()]


async def test_d5_logout_revoke_others_and_removing_a_method(env):
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org")
    other = env.new_client()
    await sign_in_test_user(env.auth, other, email="x@example.org")
    second = env.new_client()
    t = await env.auth.user_from_token(me.token)
    second.cookies.set("__Host-demo_session", me.token, domain="app.example.com")
    # a second session for the same user, then revoke-others from the first
    from tarun_common.auth import sessions as sess

    async with env.engine.begin() as c:
        tok2, _ = await sess.create(
            c, env.tables, env.auth.cfg, me.id, "regular", "email", env.clock()
        )
    second.cookies.set("__Host-demo_session", tok2, domain="app.example.com")
    assert (await second.get("/api/notes")).status_code == 200
    r = await env.client.post(f"{PREFIX}/sessions/revoke-others")
    assert r.json() == {"revoked": 1}
    assert (await second.get("/api/notes")).status_code == 401
    assert (await env.client.get("/api/notes")).status_code == 200
    assert (await other.get("/api/notes")).status_code == 200  # someone else's, untouched
    lst = (await env.client.get(f"{PREFIX}/sessions")).json()
    assert len(lst) == 1 and lst[0]["current"] and "token" not in lst[0]
    out = await env.client.post(f"{PREFIX}/logout")
    assert out.status_code == 303 and (await env.client.get("/api/notes")).status_code == 401
    assert t is not None
    for c in (other, second):
        await c.aclose()


async def test_d5b_removing_a_method_signs_out_other_sessions(env):
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org")
    from tarun_common.auth import sessions as sess

    async with env.engine.begin() as c:
        tok2, _ = await sess.create(
            c, env.tables, env.auth.cfg, me.id, "regular", "email", env.clock()
        )
    # add a second method so one can go
    other = env.new_client()
    other.cookies.set("__Host-demo_session", tok2, domain="app.example.com")
    r = await env.client.post(f"{PREFIX}/methods/github/start")
    url = r.json()["url"]
    from urllib.parse import parse_qs, urlsplit

    code = env.github.approve(url, id=21, login="mine", emails=[
        {"email": "me@example.org", "primary": True, "verified": True}])  # fmt: skip
    state = parse_qs(urlsplit(url).query)["state"][0]
    await env.client.get(f"{PREFIX}/github/callback", params={"code": code, "state": state})
    gh = next(i for i in await env.rows(env.tables.identities) if i.provider == "github")
    assert (await other.get("/api/notes")).status_code == 200
    assert (await env.client.delete(f"{PREFIX}/methods/{gh.id}")).status_code == 200
    assert (await other.get("/api/notes")).status_code == 401
    assert (await env.client.get("/api/notes")).status_code == 200
    await other.aclose()


async def test_d6_cross_site_posts_are_refused(env):
    await sign_in_test_user(env.auth, env.client, email="me@example.org")
    base = {"Content-Type": "application/json"}
    for headers in [
        {**base, "Origin": "https://evil.example.com"},
        {**base, "Origin": "https://sibling.example.com"},  # sibling subdomain: same-site, refused
        {**base, "Origin": ORIGIN, "Sec-Fetch-Site": "same-site"},
        {**base, "Origin": ORIGIN, "Sec-Fetch-Site": "cross-site"},
        {**base, "Origin": "null"},  # opaque origin with no browser vouching for it
        {**base, "Origin": "null", "Sec-Fetch-Site": "cross-site"},
        {**base, "Origin": "null", "Sec-Fetch-Site": "same-site"},
        {**base, "Origin": "null", "Sec-Fetch-Site": "none"},
    ]:
        r = await env.client.post("/api/notes", headers=headers)
        assert r.status_code == 403, headers
    nobody = env.new_client()
    nobody.headers.pop("Origin")
    nobody.cookies.set("__Host-demo_session", env.client.cookies["__Host-demo_session"],
                       domain="app.example.com")  # fmt: skip
    assert (await nobody.post("/api/notes")).status_code == 403  # no Origin, no Sec-Fetch-Site
    ok = await nobody.post("/api/notes", headers={"Sec-Fetch-Site": "same-origin"})
    assert ok.status_code == 200
    # a same-origin form POST from a page served with Referrer-Policy: no-referrer: the browser
    # sends Origin: null, and Sec-Fetch-Site (which a page cannot forge) says same-origin
    null_ok = await nobody.post(
        "/api/notes", headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"}
    )
    assert null_ok.status_code == 200
    assert (
        await env.client.post("/api/notes", headers={"Sec-Fetch-Site": "none"})
    ).status_code == 200
    # a wrong Host is refused for every method
    assert (
        await env.client.get("/api/public/ping", headers={"Host": "evil.test"})
    ).status_code == 403
    assert (await env.client.get("/api/public/ping")).status_code == 200
    await nobody.aclose()


async def test_d7_content_types(env):
    await sign_in_test_user(env.auth, env.client, email="me@example.org")
    r = await env.client.post(
        "/api/notes", content=b"a=b", headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    assert r.status_code == 415
    r = await env.client.post("/api/notes", content=b"x", headers={"Content-Type": "text/plain"})
    assert r.status_code == 415
    r = await env.client.post(
        "/api/notes", content=b"{}", headers={"Content-Type": "application/json"}
    )
    assert r.status_code == 200
    # the module's own form routes take forms only
    r = await env.client.post(f"{PREFIX}/email/start", json={"email": "a@example.org"})
    assert r.status_code == 415
    r = await env.client.post(f"{PREFIX}/email/start", data={"email": "a@example.org"})
    assert r.status_code == 303


async def test_d8_route_walker_every_unlisted_route_needs_a_session(env):
    from tarun_common.auth.core import MODULE_TAG

    public_module = {
        f"{PREFIX}/auth.css", f"{PREFIX}/login", f"{PREFIX}/error", f"{PREFIX}/google/start",
        f"{PREFIX}/github/start", f"{PREFIX}/{{provider}}/callback",
        f"{PREFIX}/email/start", f"{PREFIX}/code", f"{PREFIX}/email/verify", f"{PREFIX}/welcome",
        f"{PREFIX}/logout", f"{PREFIX}/reauth", f"{PREFIX}/reauth/{{identity_id}}",
        f"{PREFIX}/demo", f"{PREFIX}/signin-link",
    }  # fmt: skip
    checked = 0
    for route, path in iter_routes(env.app):
        if path == "/api/public/ping":
            continue
        concrete = path.replace("{identity_id}", "x").replace("{session_id}", "x")
        concrete = concrete.replace("{provider}", "google").replace("{id}", "x")
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            if MODULE_TAG in (route.tags or []) and path in public_module:
                continue
            r = await env.client.request(method, concrete)
            assert r.status_code == 401, (method, path, r.status_code)
            checked += 1
    assert checked >= 15
    assert (await env.client.get("/api/forgot")).status_code == 401  # no dependency of its own


async def test_d8b_protect_refuses_routes_it_cannot_cover(env):
    import pytest
    from fastapi import FastAPI
    from fastapi.staticfiles import StaticFiles

    from tarun_common.auth import AuthConfigError

    app = FastAPI()  # docs routes are plain Routes
    with pytest.raises(AuthConfigError):
        env.auth.protect(app, allow=[])
    app2 = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app2.mount("/static", StaticFiles(directory="/tmp", check_dir=False), name="s")
    with pytest.raises(AuthConfigError):
        env.auth.protect(app2)
    env.auth.protect(app2, allow=["/static*"])


async def test_d9_disabled_user_sessions_die_and_sign_in_is_refused(env):
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org")
    assert (await env.client.get("/api/notes")).status_code == 200
    async with env.engine.begin() as c:
        await c.execute(sa.update(env.tables.users).values(status="disabled"))
    assert (await env.client.get("/api/notes")).status_code == 401
    assert await env.count(env.tables.sessions) == 0
    env.clock.advance(minutes=2)
    c2 = env.new_client()
    r = await env.email_login("me@example.org", c2)
    assert "disabled" in loc(r) and "__Host-demo_session" not in cookie_names(r)
    g = await env.google_login(c2, email="me@example.org", sub="x")
    assert g.status_code == 303 and me.id
    await c2.aclose()


async def test_d11_auth_pages_carry_a_strict_csp_and_no_scripts(env):
    r = await env.client.get(f"{PREFIX}/login")
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src" not in csp
    assert "form-action 'self' https://accounts.google.com https://github.com" in csp
    assert "frame-ancestors 'none'" in csp and r.headers["cache-control"] == "no-store"
    assert "<script" not in r.text.lower()
    css = await env.client.get(f"{PREFIX}/auth.css")
    assert css.status_code == 200 and "text/css" in css.headers["content-type"]


async def test_d12_client_ip_is_the_rightmost_forwarded_value_from_loopback_only(env):
    from types import SimpleNamespace

    from tarun_common.auth.core import client_ip

    def req(peer, xff):
        return SimpleNamespace(client=SimpleNamespace(host=peer), headers={"x-forwarded-for": xff})

    assert client_ip(req("127.0.0.1", "1.1.1.1, 2.2.2.2, 203.0.113.9")) == "203.0.113.9"
    assert client_ip(req("198.51.100.4", "1.1.1.1")) == "198.51.100.4"  # not the proxy: ignored
