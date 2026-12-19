"""The audit log (design §3.1): one row per notable event, kept one year.

`detail` never holds a full email: use `rules.mask_email`. On account deletion the user's rows
are deleted and one `account.deleted` tombstone (id and time only) is written.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import sqlalchemy as sa


async def record(
    conn,
    tables,
    now: datetime,
    user_id,
    event: str,
    *,
    actor: str = "user",
    method: str | None = None,
    ip_hash: str | None = None,
    ua_hint: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    await conn.execute(
        sa.insert(tables.audit).values(
            user_id=user_id,
            event=event,
            actor=actor,
            method=method,
            ip_hash=ip_hash,
            ua_hint=ua_hint,
            detail=detail,
            created_at=now,
        )
    )


async def purge(conn, tables, now: datetime, retention: timedelta) -> None:
    a = tables.audit
    await conn.execute(sa.delete(a).where(a.c.created_at < now - retention))


async def erase_user(conn, tables, now: datetime, user_id) -> None:
    """Delete the user's rows and leave the tombstone."""
    a = tables.audit
    await conn.execute(sa.delete(a).where(a.c.user_id == user_id))
    await record(conn, tables, now, user_id, "account.deleted", actor="system")


async def seen_device(conn, tables, now: datetime, user_id, ip_hash, ua_hint) -> bool:
    """Has this user signed in before from this network and browser family (last 90 days)?"""
    a = tables.audit
    q = sa.select(sa.func.count()).where(
        a.c.user_id == user_id,
        a.c.event == "signin",
        a.c.ip_hash == ip_hash,
        a.c.ua_hint == ua_hint,
        a.c.created_at > now - timedelta(days=90),
    )
    return (await conn.execute(q)).scalar_one() > 0
