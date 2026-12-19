import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tarun_common.auth import codes, limits
from tarun_common.auth.config import AuthConfig, EmailConfig, Tier
from tarun_common.auth.resend import CODE, NOTICE, Mailer, OutMail
from tarun_common.auth.testing import FakeResend

KEY = b"k" * 40
T0 = datetime(2030, 1, 1, 12, 0, tzinfo=UTC)


def test_code_is_six_digits_and_hmac_binds_challenge_and_email():
    for _ in range(50):
        assert re.fullmatch(r"\d{6}", codes.generate_code())
    h = codes.code_hmac(KEY, "c1", "a@example.com", "123456")
    assert "123456" not in h
    assert codes.verify_code(KEY, "c1", "a@example.com", " 123 456 ", h)
    assert not codes.verify_code(KEY, "c1", "a@example.com", "123457", h)
    assert not codes.verify_code(KEY, "c2", "a@example.com", "123456", h)
    assert not codes.verify_code(KEY, "c1", "b@example.com", "123456", h)
    assert not codes.verify_code(KEY, "c1", "a@example.com", "12345", h)
    assert not codes.verify_code(KEY, "c1", "a@example.com", "abcdef", h)


def test_no_non_crypto_random_in_the_auth_code():
    root = Path(codes.__file__).parent
    bad = re.compile(r"(^\s*import random\b|^\s*from random import|\brandom\.\w+\()", re.M)
    for f in root.rglob("*.py"):
        assert not bad.search(f.read_text()), f"{f.name} uses the random module"


async def test_allow_enforces_every_window_and_records_only_on_success(engine, schema):
    _md, _u, t = schema
    windows = ((1, 60), (3, 3600))
    async with engine.begin() as c:
        assert await limits.allow(c, t, "b", "k", windows, T0)
        assert not await limits.allow(c, t, "b", "k", windows, T0 + timedelta(seconds=30))
        assert await limits.allow(c, t, "b", "k", windows, T0 + timedelta(seconds=61))
        assert await limits.allow(c, t, "b", "k", windows, T0 + timedelta(seconds=122))
        assert not await limits.allow(c, t, "b", "k", windows, T0 + timedelta(seconds=200))
        assert await limits.allow(c, t, "b", "k", windows, T0 + timedelta(seconds=3700))
        assert await limits.allow(c, t, "b", "other", windows, T0)  # other key unaffected
        assert await limits.count(c, t, "b", "k", 86400, T0 + timedelta(seconds=3700)) == 4


async def test_concurrent_allow_cannot_both_slip_under_a_limit(engine, schema):
    import asyncio

    _md, _u, t = schema

    async def one():
        async with engine.begin() as c:
            return await limits.allow(c, t, "race", "k", ((1, 60),), T0)

    results = await asyncio.gather(*[one() for _ in range(8)])
    assert results.count(True) == 1


async def test_purge_removes_old_events(engine, schema):
    _md, _u, t = schema
    async with engine.begin() as c:
        await limits.record(c, t, "b", "k", T0 - timedelta(days=40))
        await limits.record(c, t, "b", "k", T0)
        await limits.purge(c, t, T0, timedelta(days=31))
        assert await limits.count(c, t, "b", "k", 86400 * 100, T0) == 1


def _mailer(engine, schema, fake, budget=10, clock=lambda: T0):
    _md, _u, t = schema
    cfg = AuthConfig(
        app_name="Demo",
        public_origin="https://app.example.com",
        tier=Tier.HIGH,
        cookie_prefix="demo",
        email=EmailConfig("re_test", "Demo <a@example.com>", budget, 0.2, transport=fake.transport),
        hmac_key=KEY,
        clock=clock,
    )
    return Mailer(cfg, t, engine)


async def test_budget_keeps_a_share_for_notices(engine, schema):
    m = _mailer(engine, schema, FakeResend(), budget=10)  # 8 codes, 2 held for notices
    async with engine.begin() as c:
        got = [await m.reserve(c, CODE) for _ in range(10)]
        assert got == [True] * 8 + [False] * 2
        assert await m.reserve(c, NOTICE) and await m.reserve(c, NOTICE)
        assert not await m.reserve(c, NOTICE)  # total budget spent
        ok, until = await m.email_available(c)
        assert not ok and until == datetime(2030, 1, 2, tzinfo=UTC)


async def test_budget_resets_at_utc_midnight(engine, schema):
    now = [T0]
    m = _mailer(engine, schema, FakeResend(), budget=5, clock=lambda: now[0])
    async with engine.begin() as c:
        while await m.reserve(c, CODE):
            pass
        assert not (await m.email_available(c))[0]
        now[0] = datetime(2030, 1, 2, 0, 0, 1, tzinfo=UTC)
        assert (await m.email_available(c))[0]


async def test_quota_429_pauses_until_midnight_and_month(engine, schema):
    fake = FakeResend()
    m = _mailer(engine, schema, fake)
    mail = OutMail("a@example.com", "s", "body")
    assert await m.deliver(mail) == "sent"
    fake.quota = "daily_quota_exceeded"
    assert await m.deliver(mail) == "quota"
    async with engine.begin() as c:
        ok, until = await m.email_available(c)
        assert not ok and until == datetime(2030, 1, 2, tzinfo=UTC)
        assert not await m.reserve(c, CODE) and not await m.reserve(c, NOTICE)
    fake.quota = "monthly_quota_exceeded"
    await m.deliver(mail)
    async with engine.begin() as c:
        assert (await m.email_available(c))[1] == datetime(2030, 2, 1, tzinfo=UTC)


@pytest.mark.parametrize("status", [500, 401])
async def test_other_failures_do_not_pause(engine, schema, status):
    fake = FakeResend()
    fake.status = status
    m = _mailer(engine, schema, fake)
    assert await m.deliver(OutMail("a@example.com", "s", "b")) == "failed"
    async with engine.begin() as c:
        assert (await m.email_available(c))[0]
