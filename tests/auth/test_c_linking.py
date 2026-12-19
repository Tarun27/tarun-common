"""Acceptance group C: linking (design §14). C9 (shared vectors) lives in test_rules.py."""

import asyncio
from urllib.parse import parse_qs, urlsplit

import sqlalchemy as sa

from tarun_common.auth.testing import sign_in_test_user

from .harness import PREFIX


def loc(r):
    return r.headers["location"]


async def link_github(env, client, **kw):
    r = await client.post(f"{PREFIX}/methods/github/start")
    assert r.status_code == 200, r.text
    url = r.json()["url"]
    code = env.github.approve(url, **kw)
    state = parse_qs(urlsplit(url).query)["state"][0]
    return await client.get(f"{PREFIX}/github/callback", params={"code": code, "state": state})


async def identities(env):
    return [(i.provider, i.subject, i.user_id) for i in await env.rows(env.tables.identities)]


async def test_c1_linking_a_github_account_that_belongs_to_another_user_is_refused(env):
    other = env.new_client()
    await env.github_login(other, id=900, login="theirs")
    await env.welcome(other)
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org")
    before = await identities(env)
    r = await link_github(env, env.client, id=900, login="theirs")
    assert "identity_belongs_to_other" in loc(r)
    assert await identities(env) == before  # nothing changed on either account
    await other.aclose()
    assert me.id


async def test_c1b_linking_a_free_github_account_works_and_notifies(env):
    await sign_in_test_user(env.auth, env.client, email="me@example.org")
    r = await link_github(env, env.client, id=901, login="mine")
    assert r.status_code == 303 and "error" not in loc(r)
    assert ("github", "901") in [(p, s) for p, s, _ in await identities(env)]
    assert any("sign-in method added" in m["subject"] for m in env.resend.to("me@example.org"))


async def test_c2_linking_with_a_stale_session_asks_for_a_recheck_first(env):
    await sign_in_test_user(env.auth, env.client, email="me@example.org", stale=True)
    r = await env.client.post(f"{PREFIX}/methods/github/start")
    assert r.status_code == 401 and r.json() == {"reauth": True}
    r = await env.client.post(f"{PREFIX}/methods/email", json={"email": "x@example.org"})
    assert r.status_code == 401 and r.json() == {"reauth": True}


async def test_c2b_reauth_via_email_code_rotates_the_session(env):
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org", stale=True)
    assert (await env.client.post("/api/sensitive")).status_code == 401
    page = await env.client.get(f"{PREFIX}/reauth?next=/api/sensitive")
    assert "Email code to m***@example.org" in page.text
    ident = (await env.rows(env.tables.identities))[0]
    r = await env.client.post(f"{PREFIX}/reauth/{ident.id}", data={"next": "/api/sensitive"})
    assert loc(r).endswith("/code")
    env.clock.advance(seconds=5)
    done = await env.email_verify(env.resend.last_code("me@example.org"))
    assert done.status_code == 303 and loc(done).endswith("/api/sensitive")
    assert (await env.client.post("/api/sensitive")).status_code == 200
    sessions = await env.rows(env.tables.sessions)
    assert len(sessions) == 1 and sessions[0].user_id == me.id  # old token replaced
    assert any(e.event == "reauth" for e in await env.rows(env.tables.audit))


async def test_c2c_reauth_oauth_must_return_the_chosen_identity(env):
    await sign_in_test_user(env.auth, env.client, email="me@example.org")
    await link_github(env, env.client, id=5, login="mine")
    env.clock.advance(minutes=6)  # stale now
    assert (await env.client.post("/api/sensitive")).status_code == 401
    gh = next(i for i in await env.rows(env.tables.identities) if i.provider == "github")
    r = await env.client.post(f"{PREFIX}/reauth/{gh.id}", data={"next": "/api/sensitive"})
    url = loc(r)
    code = env.github.approve(url, id=6, login="someone-else")  # wrong account
    state = parse_qs(urlsplit(url).query)["state"][0]
    bad = await env.client.get(f"{PREFIX}/github/callback", params={"code": code, "state": state})
    assert "reauth_failed" in loc(bad)
    assert (await env.client.post("/api/sensitive")).status_code == 401
    r = await env.client.post(f"{PREFIX}/reauth/{gh.id}", data={"next": "/api/sensitive"})
    url = loc(r)
    code = env.github.approve(url, id=5, login="mine")
    state = parse_qs(urlsplit(url).query)["state"][0]
    ok = await env.client.get(f"{PREFIX}/github/callback", params={"code": code, "state": state})
    assert loc(ok).endswith("/api/sensitive")
    assert (await env.client.post("/api/sensitive")).status_code == 200


async def test_c3_adding_an_address_owned_by_another_account_is_refused_only_after_the_code(env):
    await env.signup_email("taken@example.org")
    me = env.new_client()
    await sign_in_test_user(env.auth, me, email="me@example.org")
    env.clock.advance(minutes=2)
    r1 = await me.post(f"{PREFIX}/methods/email", json={"email": "taken@example.org"})
    assert r1.status_code == 200 and r1.json() == {"sent": True}  # no hint yet
    bad = await me.post(f"{PREFIX}/methods/email/verify", json={"code": "000000"})
    assert bad.status_code == 400 and "taken" not in bad.text
    r = await me.post(
        f"{PREFIX}/methods/email/verify", json={"code": env.resend.last_code("taken@example.org")}
    )
    assert r.status_code == 409 and r.json()["detail"] == "email_belongs_to_other"
    # a free address attaches
    r = await me.post(f"{PREFIX}/methods/email", json={"email": "second@example.org"})
    assert r.status_code == 200
    env.clock.advance(minutes=2)
    r = await me.post(
        f"{PREFIX}/methods/email/verify",
        json={"code": env.resend.last_code("second@example.org")},
    )
    assert r.status_code == 200 and r.json() == {"linked": True}
    subjects = [s for p, s, _ in await identities(env) if p == "email"]
    assert "second@example.org" in subjects
    await me.aclose()


async def test_c4_last_method_cannot_be_removed_and_concurrent_removals_leave_one(env):
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org")
    await link_github(env, env.client, id=11, login="mine")
    ids = [i for i in await env.rows(env.tables.identities) if i.user_id == me.id]
    assert len(ids) == 2
    # the email identity holds the contact address: removing it first needs another verified one
    # (github here carries the same address, so removal is allowed); remove both at once
    results = await asyncio.gather(*[env.client.delete(f"{PREFIX}/methods/{i.id}") for i in ids])
    codes = sorted(r.status_code for r in results)
    assert codes == [200, 409], [r.text for r in results]
    left = [i for i in await env.rows(env.tables.identities) if i.user_id == me.id]
    assert len(left) == 1
    r = await env.client.delete(f"{PREFIX}/methods/{left[0].id}")
    assert r.status_code == 409 and r.json()["detail"] == "last_method"


async def test_c4b_removing_the_contact_address_needs_another_verified_one(env):
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org")
    await link_github(  # a different verified address
        env, env.client, id=12, login="mine",
        emails=[{"email": "other@example.org", "primary": True, "verified": True}],
    )  # fmt: skip
    email_ident = next(i for i in await env.rows(env.tables.identities) if i.provider == "email")
    r = await env.client.delete(f"{PREFIX}/methods/{email_ident.id}")
    assert r.status_code == 409 and r.json()["detail"] == "contact_email_in_use"
    r = await env.client.patch(f"{PREFIX}/me", json={"contact_email": "other@example.org"})
    assert r.status_code == 200
    r = await env.client.delete(f"{PREFIX}/methods/{email_ident.id}")
    assert r.status_code == 200
    assert me.id


async def test_c5_a_link_flow_started_in_one_session_cannot_finish_in_another(env):
    a, b = env.new_client(), env.new_client()
    await sign_in_test_user(env.auth, a, email="a@example.org", username="user-a")
    await sign_in_test_user(env.auth, b, email="b@example.org", username="user-b")
    r = await a.post(f"{PREFIX}/methods/github/start")
    url = r.json()["url"]
    flow = next(c for c in a.cookies.jar if c.name.endswith("_flow"))
    b.cookies.set(flow.name, flow.value, domain=flow.domain)  # even with A's flow cookie
    code = env.github.approve(url, id=33, login="x")
    state = parse_qs(urlsplit(url).query)["state"][0]
    res = await b.get(f"{PREFIX}/github/callback", params={"code": code, "state": state})
    assert "bad_state" in loc(res)
    assert all(p != "github" for p, _s, _u in await identities(env))
    await a.aclose()
    await b.aclose()


async def test_c6_pre_hijack_is_closed(env):
    attacker = env.new_client()
    await env.email_start("victim@gmail.com", attacker)  # attacker asks for a code to the victim
    for _ in range(3):
        await env.email_verify("000000", attacker)  # and cannot know it
    assert await env.count(env.tables.identities) == 0 and await env.count(env.tables.users) == 0
    # the victim arrives with Google and gets their own account, with the email identity
    r = await env.google_login(email="victim@gmail.com", sub="victim-sub")
    assert loc(r).endswith("/welcome")
    await env.welcome()
    ids = await identities(env)
    assert {p for p, _s, _u in ids} == {"google", "email"} and len({u for *_x, u in ids}) == 1
    await attacker.aclose()


async def test_c7_handle_rules(env):
    for bad in ["admin", "Owner", "ab", "demo-123456", "has space"]:
        c = env.new_client()
        await env.email_login(f"{abs(hash(bad))}@example.org", c)
        r = await env.welcome(c, handle=bad)
        assert r.status_code == 400, bad
        await c.aclose()
        env.clock.advance(minutes=2)
    ok = env.new_client()
    await env.email_login("first@example.org", ok)
    assert (await env.welcome(ok, handle="Alice_01")).status_code == 303
    second = env.new_client()
    await env.email_login("second@example.org", second)
    r = await env.welcome(second, handle="alice_01")  # same handle, different case
    assert r.status_code == 400 and "taken" in r.text
    names = [u.username for u in await env.rows(env.tables.users)]
    assert names == ["alice_01"]
    await ok.aclose()
    await second.aclose()


async def test_c8_gmail_variants_are_one_identity_other_domains_are_not(env):
    await env.signup_email("J.Doe+x@gmail.com")
    env.clock.advance(minutes=2)
    c2 = env.new_client()
    r = await env.email_login("jdoe@gmail.com", c2)
    assert not loc(r).endswith("/welcome")  # signed straight in
    assert await env.count(env.tables.users) == 1
    env.clock.advance(minutes=2)
    await env.signup_email("j.doe@example.org", env.new_client())
    env.clock.advance(minutes=2)
    c3 = env.new_client()
    r = await env.email_login("jdoe@example.org", c3)
    assert loc(r).endswith("/welcome")  # different address: a new account
    await c2.aclose()
    await c3.aclose()


async def test_c10_adding_authoritative_google_adds_the_email_identity_too(env):
    me = await sign_in_test_user(env.auth, env.client, email="old@example.org")
    r = await env.client.post(f"{PREFIX}/methods/google/start")
    url = r.json()["url"]
    code, state = env.google_code(url, email="new@gmail.com", sub="g-new")
    await env.client.get(f"{PREFIX}/google/callback", params={"code": code, "state": state})
    ids = {(p, s) for p, s, u in await identities(env) if u == me.id}
    assert ids == {("email", "old@example.org"), ("google", "g-new"), ("email", "new@gmail.com")}


async def test_identity_rows_cascade_with_the_user(env):
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org")
    async with env.engine.begin() as c:
        await c.execute(sa.delete(env.tables.users).where(env.tables.users.c.id == me.id))
    assert await env.count(env.tables.identities) == 0 and await env.count(env.tables.sessions) == 0
