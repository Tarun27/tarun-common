"""Sending mail through Resend, and the per-app daily budget (design §5.4).

One POST through httpx; no SDK. The budget is a ledger in `auth_rate_events`: 80 % of the
app's daily share is for sign-in codes and 20 % is held for security notices (notices win when
both want the last sends). When the share is spent, or Resend answers 429
`daily_quota_exceeded` / `monthly_quota_exceeded`, email sign-in pauses until the next 00:00
UTC (or the first of the month) and the sign-in page says so. Nothing here logs an address or a
code.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from . import limits
from .crypto import keyed_hash

log = logging.getLogger("tarun_common.auth.email")

APP_KEY = "app"
CODE, NOTICE = "email_code", "email_notice"
PAUSE_DAY, PAUSE_MONTH = "email_pause_day", "email_pause_month"


@dataclass(frozen=True)
class OutMail:
    to: str
    subject: str
    text: str


def day_start(now: datetime) -> datetime:
    n = now.astimezone(UTC)
    return n.replace(hour=0, minute=0, second=0, microsecond=0)


def month_start(now: datetime) -> datetime:
    return day_start(now).replace(day=1)


def next_month(now: datetime) -> datetime:
    m = month_start(now)
    return m.replace(year=m.year + 1, month=1) if m.month == 12 else m.replace(month=m.month + 1)


class Mailer:
    def __init__(self, config, tables, engine):
        self.cfg = config
        self.tables = tables
        self.engine = engine
        self.email = config.email
        self._key = keyed_hash(config.key_bytes, "email-ledger", APP_KEY)

    # ── budget ──────────────────────────────────────────────────────────────
    @property
    def code_share(self) -> int:
        return int(self.email.daily_budget * (1 - self.email.notice_share))

    async def paused_until(self, conn) -> datetime | None:
        now = self.cfg.clock()
        until: datetime | None = None
        if await limits.count_since(conn, self.tables, PAUSE_DAY, self._key, day_start(now)):
            until = day_start(now) + timedelta(days=1)
        if await limits.count_since(conn, self.tables, PAUSE_MONTH, self._key, month_start(now)):
            until = max(until, next_month(now)) if until else next_month(now)
        return until

    async def used_today(self, conn) -> tuple[int, int]:
        now = self.cfg.clock()
        s = day_start(now)
        codes = await limits.count_since(conn, self.tables, CODE, self._key, s)
        notices = await limits.count_since(conn, self.tables, NOTICE, self._key, s)
        return codes, notices

    async def used_month(self, conn) -> int:
        now = self.cfg.clock()
        s = month_start(now)
        return await limits.count_since(
            conn, self.tables, CODE, self._key, s
        ) + await limits.count_since(conn, self.tables, NOTICE, self._key, s)

    async def reserve(self, conn, kind: str) -> bool:
        """Spend one send from today's budget, or say there is none. Call inside the
        transaction that also records the thing the mail is about."""
        if not self.email:
            return False
        now = self.cfg.clock()
        await limits._lock(conn, "email-budget", self._key)
        if await self.paused_until(conn):
            return False
        codes, notices = await self.used_today(conn)
        if kind == CODE and codes >= self.code_share:
            return False
        if kind == NOTICE and codes + notices >= self.email.daily_budget:
            return False
        await limits.record(conn, self.tables, kind, self._key, now)
        return True

    async def email_available(self, conn) -> tuple[bool, datetime | None]:
        """(can a sign-in code be sent now, when the pause ends)."""
        if not self.email:
            return False, None
        until = await self.paused_until(conn)
        if until:
            return False, until
        codes, _ = await self.used_today(conn)
        if codes >= self.code_share:
            return False, day_start(self.cfg.clock()) + timedelta(days=1)
        return True, None

    # ── delivery ────────────────────────────────────────────────────────────
    async def deliver(self, mail: OutMail) -> str:
        """POST to Resend. Returns "sent", "quota" or "failed". Never raises, never logs the
        address or the body."""
        import httpx

        em = self.email
        try:
            async with httpx.AsyncClient(transport=em.transport, timeout=10) as client:
                r = await client.post(
                    f"{em.api_base.rstrip('/')}/emails",
                    headers={"Authorization": f"Bearer {em.api_key}"},
                    json={
                        "from": em.from_addr,
                        "to": [mail.to],
                        "subject": mail.subject,
                        "text": mail.text,
                    },
                )
        except httpx.HTTPError:
            log.warning("email send failed: network error")
            return "failed"
        if r.status_code == 429:
            name = _error_name(r)
            if name in {"daily_quota_exceeded", "monthly_quota_exceeded"}:
                await self._pause(PAUSE_MONTH if name.startswith("monthly") else PAUSE_DAY)
                log.warning("email provider quota exhausted (%s); email sign-in paused", name)
                return "quota"
            log.warning("email send rate-limited")
            return "failed"
        if r.status_code >= 300:
            log.warning("email send failed: status %s", r.status_code)
            return "failed"
        return "sent"

    async def _pause(self, bucket: str) -> None:
        async with self.engine.begin() as conn:
            await limits.record(conn, self.tables, bucket, self._key, self.cfg.clock())

    async def deliver_all(self, mails: list[OutMail]) -> None:
        for m in mails:
            await self.deliver(m)


def _error_name(r) -> str:
    try:
        data = r.json()
        return str(data.get("name") or data.get("error", {}).get("name") or "")
    except (ValueError, AttributeError):
        return ""


async def sends_this_month(conn, mailer: Mailer) -> int:  # for `email budget` in the CLI
    return await mailer.used_month(conn)


__all__ = ["CODE", "NOTICE", "Mailer", "OutMail"]
