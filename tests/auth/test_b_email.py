"""Acceptance group B: email codes (design §14)."""

import asyncio
import logging
import re
from datetime import timedelta

import sqlalchemy as sa

from tarun_common.auth import Tier

from .harness import PREFIX, T0, build_env, cookie_names


def loc(r):
    return r.headers["location"]


def stable(r):
    """Everything about a response except the random Set-Cookie value."""
    headers = {k: v for k, v in r.headers.items() if k != "set-cookie"}
    return r.status_code, headers, r.content, sorted(cookie_names(r))


async def test_b1_known_and_unknown_address_look_identical_and_both_insert_a_challenge(env):
    await env.signup_email("known@example.org")
    env.clock.advance(minutes=2)
    c1, c2 = env.new_client(), env.new_client()
    before = await env.count(env.tables.challenges)
    r1 = await env.email_start("known@example.org", c1)
    r2 = await env.email_start("stranger@example.org", c2)
    assert stable(r1) == stable(r2)
    assert await env.count(env.tables.challenges) == before + 2
    await c1.aclose()
    await c2.aclose()


async def test_b2_database_holds_no_plaintext_code(env):
    await env.email_start("a@example.org")
    code = env.resend.last_code("a@example.org")
    async with env.engine.connect() as c:
        dump = (await c.execute(sa.text("SELECT t::text FROM auth_challenges t"))).scalars().all()
    assert dump and not any(code in d for d in dump)
    # the code is in the body, not the subject
    msg = env.resend.to("a@example.org")[0]
    assert code in msg["text"] and code not in msg["subject"]
    assert "http" not in msg["text"]


async def test_b3_code_expires_at_ten_minutes(env):
    await env.email_start("a@example.org")
    code = env.resend.last_code("a@example.org")
    env.clock.advance(minutes=10, seconds=1)
    r = await env.email_verify(code)
    assert "bad_code" in loc(r) and "/login" in loc(r)
    assert await env.count(env.tables.users) == 0


async def test_b3b_code_works_just_before_expiry(env):
    await env.email_start("a@example.org")
    env.clock.advance(minutes=9, seconds=59)
    r = await env.email_verify(env.resend.last_code("a@example.org"))
    assert loc(r).endswith("/welcome")


async def test_b4_after_five_wrong_guesses_the_right_code_fails(env):
    await env.email_start("a@example.org")
    code = env.resend.last_code("a@example.org")
    wrong = "000000" if code != "000000" else "111111"
    for i in range(5):
        r = await env.email_verify(wrong)
        assert "bad_code" in loc(r), i
    r = await env.email_verify(code)
    assert "bad_code" in loc(r) and "/login" in loc(r)
    assert await env.count(env.tables.challenges) == 0


async def test_b5_failure_budget_holds_across_codes_and_over_thirty_days(env):
    async def burn_two_codes():
        for _ in range(2):
            c = env.new_client()
            r = await env.email_start("target@example.org", c)
            if not loc(r).endswith("/code"):
                await c.aclose()
                return loc(r)
            code = env.resend.last_code("target@example.org")
            wrong = "000000" if code != "000000" else "111111"
            for _ in range(5):
                await env.email_verify(wrong, c)
            env.clock.advance(minutes=2)
            await c.aclose()
        return None

    assert await burn_two_codes() is None  # 10 failures in a day
    blocked = await burn_two_codes()
    assert blocked and "too_many" in blocked  # paused for 24 h
    # the right code is refused too while paused
    c = env.new_client()
    env.clock.advance(days=1)
    for _day in range(2):  # two more days of 10 failures reaches 30 in 30 days
        assert await burn_two_codes() is None
        env.clock.advance(days=1)
    again = await burn_two_codes()
    assert again and "too_many" in again
    env.clock.advance(days=31)
    assert await burn_two_codes() is None
    await c.aclose()


async def test_b6_send_limits_per_address_and_per_ip(env):
    ok = await env.email_start("a@example.org")
    assert loc(ok).endswith("/code")
    again = await env.email_start("a@example.org")
    assert "too_many" in loc(again)  # 1 per 60 s
    env.clock.advance(seconds=61)
    assert loc(await env.email_start("a@example.org")).endswith("/code")
    # 10 per hour per IP
    ip = {"X-Forwarded-For": "198.51.100.9"}
    outcomes = []
    for i in range(12):
        r = await env.client.post(
            f"{PREFIX}/email/start", data={"email": f"user{i}@example.org"}, headers=ip
        )
        outcomes.append("too_many" in loc(r))
    assert outcomes[:10] == [False] * 10 and outcomes[10:] == [True, True]
    # a different IP is unaffected
    r = await env.client.post(
        f"{PREFIX}/email/start", data={"email": "fresh@example.org"},
        headers={"X-Forwarded-For": "198.51.100.77"},
    )  # fmt: skip
    assert loc(r).endswith("/code")


async def test_b6b_spent_budget_pauses_email_but_google_still_works(engine, schema):
    from tarun_common.auth import EmailConfig

    base = build_env(engine, schema)
    await base.client.aclose()

    small = EmailConfig("re_k", "Demo <a@example.com>", 5, 0.2, transport=base.resend.transport)
    env = build_env(engine, schema, email=small)
    for i in range(4):  # code share is 4 of 5
        r = await env.client.post(
            f"{PREFIX}/email/start", data={"email": f"u{i}@example.org"},
            headers={"X-Forwarded-For": f"203.0.113.{i}"},
        )  # fmt: skip
        assert loc(r).endswith("/code")
    r = await env.client.post(
        f"{PREFIX}/email/start", data={"email": "late@example.org"},
        headers={"X-Forwarded-For": "203.0.113.99"},
    )  # fmt: skip
    assert "email_paused" in loc(r)
    page = await env.client.get(loc(r))
    assert "Email codes are paused until 00:00 UTC" in page.text
    assert 'name="email"' not in page.text  # the field is hidden
    assert "Continue with Google" in page.text
    g = await env.google_login(email="a@gmail.com")
    assert loc(g).endswith("/welcome")  # OAuth costs no email
    await env.client.aclose()


async def test_b7_resend_quota_error_pauses_until_midnight_and_hides_the_field(env):
    env.resend.quota = "daily_quota_exceeded"
    r = await env.email_start("a@example.org")
    assert loc(r).endswith("/code")
    # the send ran after the response, hit the quota, and dropped the challenge
    assert await env.count(env.tables.challenges) == 0
    nxt = await env.client.get(loc(r))
    assert nxt.status_code == 303 and "email_paused" in loc(nxt)
    page = await env.client.get(loc(nxt))
    assert 'name="email"' not in page.text and "paused until 00:00 UTC" in page.text
    env.clock.now = T0 + timedelta(days=1)
    env.resend.quota = None
    page = await env.client.get(f"{PREFIX}/login")
    assert 'name="email"' in page.text


async def test_b8_right_code_with_a_different_flow_cookie_is_refused(env):
    await env.email_start("a@example.org")
    code = env.resend.last_code("a@example.org")
    other = env.new_client()
    r = await env.email_verify(code, other)  # no flow cookie
    assert "bad_code" in loc(r)
    await other.post(f"{PREFIX}/email/start", data={"email": "b@example.org"})
    r = await env.email_verify(code, other)  # someone else's flow cookie
    assert "bad_code" in loc(r)
    assert await env.count(env.tables.users) == 0
    assert loc(await env.email_verify(code)).endswith("/welcome")  # the right browser works
    await other.aclose()


async def test_b9_two_concurrent_verifies_make_exactly_one_session(env):
    await env.signup_email("known@example.org")
    base = await env.count(env.tables.sessions)
    env.client.cookies.clear()
    env.clock.advance(minutes=2)
    await env.email_start("known@example.org")
    code = env.resend.last_code("known@example.org")
    twin = env.new_client()
    for ck in env.client.cookies.jar:
        twin.cookies.set(ck.name, ck.value, domain=ck.domain)
    r1, r2 = await asyncio.gather(env.email_verify(code), env.email_verify(code, twin))
    got = sorted(["__Host-demo_session" in cookie_names(r) for r in (r1, r2)])
    assert got == [False, True]
    assert await env.count(env.tables.sessions) == base + 1
    await twin.aclose()


async def test_b10_logs_contain_no_code_and_no_address(env, caplog):
    caplog.set_level(logging.DEBUG)
    env.resend.status = 500  # exercise the failure logging too
    await env.email_start("secret.person@example.org")
    env.resend.status = None
    env.resend.clear()
    await env.email_start("secret.person@example.org")
    await env.email_verify("000000")
    env.clock.advance(minutes=2)
    await env.email_start("secret.person@example.org")
    code = env.resend.last_code("secret.person@example.org")
    await env.email_verify(code)
    text = "\n".join(f"{r.getMessage()} {r.args}" for r in caplog.records)
    assert "secret.person" not in text and "example.org" not in text
    assert not re.search(rf"\b{code}\b", text)


async def test_b11_bad_address_is_refused_before_anything_is_stored(env):
    r = await env.email_start("not an email")
    assert "bad_email" in loc(r)
    assert await env.count(env.tables.challenges) == 0 and not env.resend.sent


async def test_b12_ip_failure_budget_returns_ip_limited(env):
    ip = {"X-Forwarded-For": "192.0.2.50"}
    for _ in range(20):
        await env.client.post(f"{PREFIX}/email/verify", data={"code": "123456"}, headers=ip)
    r = await env.client.post(f"{PREFIX}/email/verify", data={"code": "123456"}, headers=ip)
    assert "ip_limited" in loc(r)


async def test_b13_tier_s_has_same_behaviour(engine, schema):
    env = build_env(engine, schema, tier=Tier.STANDARD)
    r = await env.signup_email("s@example.org")
    assert r.status_code == 303
    await env.client.aclose()
