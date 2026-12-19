"""Email codes: start (send limits, budget, challenge) and verify (attempt limits, one
transaction). Design §4.4, §5."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from . import codes, limits, rules, store
from .crypto import sha256_hex
from .flows import Ctx, new_flow
from .resend import CODE, OutMail


@dataclass
class StartOutcome:
    ok: bool
    reason: str | None = None
    until: datetime | None = None
    cookie: str | None = None
    mail: OutMail | None = None
    challenge_id: object = None


@dataclass
class VerifyOutcome:
    ok: bool
    reason: str | None = None  # bad_code | ip_limited
    dead: bool = False  # the challenge is gone: send the user back to the sign-in page
    row: object = None
    canonical: str | None = None


async def start(
    a, conn, raw_email: str, intent: str, next_path: str, ctx: Ctx, now: datetime,
    old_binding: str | None, *, user_id=None,
) -> StartOutcome:  # fmt: skip
    cfg, t = a.cfg, a.tables
    canonical = rules.check_email_syntax(raw_email)
    if canonical is None:
        return StartOutcome(False, "bad_email")
    available, until = await a.mailer.email_available(conn)
    if not available:
        return StartOutcome(False, "email_paused", until=until)
    lim = cfg.limits
    ip_key, addr_key = a.key("send-ip", ctx.ip), a.key("email", canonical)
    await limits._lock(conn, "send_ip", ip_key)
    await limits._lock(conn, "send_addr", addr_key)
    if (
        await limits.exceeded(conn, t, "send_ip", ip_key, lim.send_ip, now)
        or await limits.exceeded(conn, t, "send_addr", addr_key, lim.send_addr, now)
        or await limits.exceeded(conn, t, "fail_addr", addr_key, lim.fail_addr, now)
    ):
        return StartOutcome(False, "too_many")
    if not await a.mailer.reserve(conn, CODE):
        return StartOutcome(False, "email_paused", until=until)
    await limits.record(conn, t, "send_ip", ip_key, now)
    await limits.record(conn, t, "send_addr", addr_key, now)
    await store.purge_challenges(conn, t, now)
    await limits.purge(conn, t, now, lim.rate_retention)
    if old_binding:
        await store.delete_binding(conn, t, sha256_hex(old_binding))
    cookie, binding_hash = new_flow()
    import uuid

    cid = uuid.uuid4()
    code = codes.generate_code()
    await store.put_challenge(
        conn, t, now, id=cid, binding_hash=binding_hash, kind="email_code", intent=intent,
        provider="email", user_id=user_id, email=raw_email.strip().lower(),
        email_canonical=canonical, code_hmac=codes.code_hmac(cfg_key(a), str(cid), canonical, code),
        attempts=0, next_path=next_path, ip_hash=ctx.ip_hash, expires_at=now + lim.code_ttl,
    )  # fmt: skip
    text = (
        f"Your {cfg.app_name} sign-in code is {code}\n\n"
        "It expires in 10 minutes and works once.\n"
        "If you didn't ask for this, you can ignore this email."
    )
    mail = OutMail(raw_email.strip(), f"Your {cfg.app_name} sign-in code", text)
    return StartOutcome(True, cookie=cookie, mail=mail, challenge_id=cid)


def cfg_key(a) -> bytes:
    return a.cfg.key_bytes


async def verify(
    a, conn, code: str, ctx: Ctx, now: datetime, flow_cookie: str | None, intents: set[str]
) -> VerifyOutcome:
    cfg, t, lim = a.cfg, a.tables, a.cfg.limits
    ip_key = a.key("fail-ip", ctx.ip)
    if await limits.exceeded(conn, t, "fail_ip", ip_key, lim.fail_ip, now):
        return VerifyOutcome(False, "ip_limited")
    row = None
    if flow_cookie:
        row = await store.challenge_by_binding(conn, t, sha256_hex(flow_cookie), for_update=True)
    if row is None or row.kind != "email_code" or now >= row.expires_at:
        if row is not None and now >= row.expires_at:
            await store.delete_challenge(conn, t, row.id)
        await limits.record_locked(conn, t, "fail_ip", ip_key, now)
        return VerifyOutcome(False, "bad_code", dead=True)
    if row.intent not in intents:
        await limits.record_locked(conn, t, "fail_ip", ip_key, now)
        return VerifyOutcome(False, "bad_code", dead=True)
    addr_key = a.key("email", row.email_canonical)
    if await limits.exceeded(conn, t, "fail_addr", addr_key, lim.fail_addr, now):
        return VerifyOutcome(False, "bad_code")  # codes to this address are paused
    if not codes.verify_code(cfg.key_bytes, str(row.id), row.email_canonical, code, row.code_hmac):
        await limits.record_locked(conn, t, "fail_addr", addr_key, now)
        await limits.record_locked(conn, t, "fail_ip", ip_key, now)
        attempts = row.attempts + 1
        if attempts >= lim.code_attempts:
            await store.delete_challenge(conn, t, row.id)
            return VerifyOutcome(False, "bad_code", dead=True)
        import sqlalchemy as sa

        await conn.execute(
            sa.update(t.challenges).where(t.challenges.c.id == row.id).values(attempts=attempts)
        )
        return VerifyOutcome(False, "bad_code")
    await store.delete_challenge(conn, t, row.id)
    return VerifyOutcome(True, row=row, canonical=row.email_canonical)
