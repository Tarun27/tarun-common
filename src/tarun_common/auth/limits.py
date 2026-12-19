"""Rate limits and the email ledger, all in Postgres `auth_rate_events` (design §5.2).

Each check takes `pg_advisory_xact_lock(hashtext(bucket || key_hash))`, then counts, then
inserts, so two requests at once cannot both slip under a limit. Limits therefore survive
restarts and work with any number of workers; nothing needs Redis.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta

import sqlalchemy as sa

Windows = Sequence[tuple[int, int]]  # (count, seconds)


async def _lock(conn, bucket: str, key_hash: str) -> None:
    await conn.execute(
        sa.text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"{bucket}|{key_hash}"}
    )


async def count(conn, tables, bucket: str, key_hash: str, seconds: int, now: datetime) -> int:
    e = tables.rate_events
    q = sa.select(sa.func.count()).where(
        e.c.bucket == bucket,
        e.c.key_hash == key_hash,
        e.c.created_at > now - timedelta(seconds=seconds),
    )
    return (await conn.execute(q)).scalar_one()


async def count_since(conn, tables, bucket: str, key_hash: str, since: datetime) -> int:
    e = tables.rate_events
    q = sa.select(sa.func.count()).where(
        e.c.bucket == bucket, e.c.key_hash == key_hash, e.c.created_at >= since
    )
    return (await conn.execute(q)).scalar_one()


async def record(conn, tables, bucket: str, key_hash: str, now: datetime) -> None:
    await conn.execute(
        sa.insert(tables.rate_events).values(bucket=bucket, key_hash=key_hash, created_at=now)
    )


async def exceeded(
    conn, tables, bucket: str, key_hash: str, windows: Windows, now: datetime
) -> bool:
    for limit, seconds in windows:
        if await count(conn, tables, bucket, key_hash, seconds, now) >= limit:
            return True
    return False


async def allow(conn, tables, bucket: str, key_hash: str, windows: Windows, now: datetime) -> bool:
    """True and one event recorded if every window has room; otherwise False, nothing recorded."""
    await _lock(conn, bucket, key_hash)
    if await exceeded(conn, tables, bucket, key_hash, windows, now):
        return False
    await record(conn, tables, bucket, key_hash, now)
    return True


async def record_locked(conn, tables, bucket: str, key_hash: str, now: datetime) -> None:
    await _lock(conn, bucket, key_hash)
    await record(conn, tables, bucket, key_hash, now)


async def purge(conn, tables, now: datetime, retention: timedelta) -> None:
    e = tables.rate_events
    await conn.execute(sa.delete(e).where(e.c.created_at < now - retention))
