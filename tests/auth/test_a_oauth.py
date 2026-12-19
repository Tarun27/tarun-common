"""Acceptance group A: OAuth (design §14)."""

from urllib.parse import parse_qs, urlsplit

import sqlalchemy as sa

from .harness import PREFIX, cookie_names


def loc(r):
    return r.headers["location"]


async def test_a1_new_gmail_user_gets_google_and_email_identity(env):
    r = await env.google_login(email="Jane.Doe@gmail.com", sub="g-1")
    assert loc(r).endswith("/welcome")
    assert await env.count(env.tables.users) == 0  # no account before consent
    r = await env.welcome()
    assert r.status_code == 303 and "__Host-demo_session" in cookie_names(r)
    ids = await env.rows(env.tables.identities)
    by = {i.provider: i for i in ids}
    assert set(by) == {"google", "email"}
    assert by["google"].subject == "g-1" and by["email"].subject == "janedoe@gmail.com"
    assert by["email"].verified_via == "google" and by["email"].email_verified
    assert len({i.user_id for i in ids}) == 1


async def test_a2_google_non_gmail_no_hd_is_google_only(env):
    await env.google_login(email="a@example.org", sub="g-2")
    await env.welcome()
    ids = await env.rows(env.tables.identities)
    assert [i.provider for i in ids] == ["google"]


async def test_a3_unverified_google_email_is_refused(env):
    r = await env.google_login(email="a@gmail.com", email_verified=False)
    assert "google_email_unverified" in loc(r)
    assert await env.count(env.tables.users) == 0
    assert await env.count(env.tables.identities) == 0
    assert await env.count(env.tables.challenges) == 0


async def test_a4_missing_wrong_or_foreign_flow_cookie_state_or_expiry(env):
    # no flow cookie
    start = await env.start("google")
    code, state = env.google_code(loc(start), email="a@gmail.com")
    other = env.new_client()
    r = await other.get(f"{PREFIX}/google/callback", params={"code": code, "state": state})
    assert "bad_state" in loc(r)
    # a different browser's flow cookie
    start2 = await env.start("google", other)
    assert start2.status_code == 303
    r = await other.get(f"{PREFIX}/google/callback", params={"code": code, "state": state})
    assert "bad_state" in loc(r)
    # wrong state
    r = await env.client.get(f"{PREFIX}/google/callback", params={"code": code, "state": "nope"})
    assert "bad_state" in loc(r)
    # the legitimate browser can still finish (the foreign attempts did not burn the row)
    start3 = await env.start("google")
    code3, state3 = env.google_code(loc(start3), email="a@gmail.com")
    env.clock.advance(minutes=11)  # expired
    r = await env.client.get(f"{PREFIX}/google/callback", params={"code": code3, "state": state3})
    assert "bad_state" in loc(r)
    assert await env.count(env.tables.users) == 0
    await other.aclose()


async def test_a5_bad_id_tokens_are_refused(env):
    for claims, sign in [
        ({"nonce": "other"}, "key"),
        ({"iss": "https://evil.example.com"}, "key"),
        ({"aud": "x"}, "key"),
        ({"azp": "x"}, "key"),
        ({"exp": 1}, "key"),
        ({}, "other"),
    ]:
        r = await env.google_login(email="a@gmail.com", claims=claims, sign_with=sign)
        assert "oauth_failed" in loc(r), claims
    assert await env.count(env.tables.users) == 0
    assert await env.count(env.tables.identities) == 0


async def test_a6_mixup_google_flow_returned_on_github_callback(env):
    start = await env.start("google")
    code, state = env.google_code(loc(start), email="a@gmail.com")
    r = await env.client.get(f"{PREFIX}/github/callback", params={"code": code, "state": state})
    assert "bad_state" in loc(r)
    # and the challenge was consumed: the right callback now fails too
    r = await env.client.get(f"{PREFIX}/google/callback", params={"code": code, "state": state})
    assert "bad_state" in loc(r)
    assert await env.count(env.tables.users) == 0


async def test_a7_replaying_a_callback_url_is_refused(env):
    start = await env.start("google")
    code, state = env.google_code(loc(start), email="a@gmail.com")
    params = {"code": code, "state": state}
    first = await env.client.get(f"{PREFIX}/google/callback", params=params)
    assert loc(first).endswith("/welcome")
    again = await env.client.get(f"{PREFIX}/google/callback", params=params)
    assert "bad_state" in loc(again)


async def test_a8_github_needs_a_verified_primary_and_token_is_never_stored(env):
    r = await env.github_login(
        emails=[{"email": "a@example.org", "primary": True, "verified": False}]
    )
    assert "github_no_verified_email" in loc(r)
    assert await env.count(env.tables.users) == 0
    r = await env.github_login(id=77, login="octo")
    assert loc(r).endswith("/welcome")
    await env.welcome()
    ident = (await env.rows(env.tables.identities))[0]
    assert (ident.provider, ident.subject, ident.provider_login) == ("github", "77", "octo")
    # the fake access token and the Google one appear nowhere in any table
    async with env.engine.connect() as c:
        for tbl in [*env.tables.own(), env.tables.users]:
            dump = (await c.execute(sa.text(f'SELECT t::text FROM "{tbl.name}" t'))).scalars().all()
            assert not any(env.github.ACCESS_TOKEN in d or "ya29" in d for d in dump)
    assert env.github.revoked >= 1


async def test_a9_github_email_equal_to_an_email_identity_does_not_link(env):
    await env.signup_email("Owner@Example.org")
    uid = (await env.rows(env.tables.users))[0].id
    c2 = env.new_client()
    r = await env.github_login(
        c2, emails=[{"email": "owner@example.org", "primary": True, "verified": True}]
    )
    assert "email_has_account" in loc(r)
    ids = await env.rows(env.tables.identities)
    assert [(i.provider, i.user_id) for i in ids] == [("email", uid)]
    err = await c2.get(loc(r))
    assert "An account here already uses this email" in err.text
    await c2.aclose()


async def test_a10_authoritative_google_links_to_the_email_account_and_notifies(env):
    await env.signup_email("owner@gmail.com", handle="owner-one")
    uid = (await env.rows(env.tables.users))[0].id
    env.resend.clear()
    c2 = env.new_client()
    r = await env.google_login(c2, email="o.wner@gmail.com", sub="g-77")
    assert r.status_code == 303 and not loc(r).endswith("/welcome")
    assert "__Host-demo_session" in cookie_names(r)
    ids = {i.provider: i for i in await env.rows(env.tables.identities)}
    assert ids["google"].user_id == uid and ids["google"].subject == "g-77"
    assert await env.count(env.tables.users) == 1
    assert any("sign-in method added" in m["subject"] for m in env.resend.to("owner@gmail.com"))
    await c2.aclose()


async def test_a11_redirect_uri_ignores_the_host_header(env):
    r1 = await env.client.post(f"{PREFIX}/google/start", headers={"x-forwarded-host": "evil.test"})
    q1 = parse_qs(urlsplit(loc(r1)).query)["redirect_uri"][0]
    env.client.cookies.clear()
    r2 = await env.client.post(f"{PREFIX}/google/start")
    q2 = parse_qs(urlsplit(loc(r2)).query)["redirect_uri"][0]
    assert q1 == q2 == f"https://app.example.com{PREFIX}/google/callback"


async def test_a12_next_is_same_origin_only(env):
    for bad in ["//x", "/\\x", "https://x", "javascript:alert(1)", "/a\nb"]:
        env.client.cookies.clear()
        start = await env.start("google", next=bad)
        code, state = env.google_code(loc(start), email="n@gmail.com")
        r = await env.client.get(f"{PREFIX}/google/callback", params={"code": code, "state": state})
        assert loc(r).endswith("/welcome")
        page = await env.client.get(loc(r))
        assert 'name="next" value="/"' in page.text, bad
    env.client.cookies.clear()
    start = await env.start("google", next="/portfolio?tab=1")
    code, state = env.google_code(loc(start), email="n@gmail.com")
    await env.client.get(f"{PREFIX}/google/callback", params={"code": code, "state": state})
    done = await env.welcome()
    assert loc(done) == "https://app.example.com/portfolio?tab=1"
