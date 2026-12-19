"""Queries over the auth tables. Plain functions on an open `conn` (an AsyncConnection)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

import sqlalchemy as sa


async def lock(conn, key: str) -> None:
    await conn.execute(sa.text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": key})


# ── users ───────────────────────────────────────────────────────────────────────


async def get_user(conn, t, user_id):
    return (await conn.execute(sa.select(t.users).where(t.users.c.id == user_id))).first()


async def get_user_for_update(conn, t, user_id):
    q = sa.select(t.users).where(t.users.c.id == user_id).with_for_update()
    return (await conn.execute(q)).first()


async def find_user(conn, t, ref: str):
    """By id (uuid text) or handle."""
    try:
        return await get_user(conn, t, uuid.UUID(ref))
    except ValueError:
        q = sa.select(t.users).where(t.users.c.username == ref.strip().lower())
        return (await conn.execute(q)).first()


async def handle_taken(conn, t, handle: str, except_user=None) -> bool:
    q = sa.select(t.users.c.id).where(sa.func.lower(t.users.c.username) == handle.lower())
    if except_user is not None:
        q = q.where(t.users.c.id != except_user)
    return (await conn.execute(q)).first() is not None


async def count_real_users(conn, t) -> int:
    q = sa.select(sa.func.count()).select_from(t.users).where(t.users.c.kind == "regular")
    return (await conn.execute(q)).scalar_one()


async def insert_user(conn, t, **values: Any):
    uid = values.setdefault("id", uuid.uuid4())
    await conn.execute(sa.insert(t.users).values(**values))
    return uid


# ── identities ──────────────────────────────────────────────────────────────────


async def get_identity(conn, t, provider: str, subject: str):
    i = t.identities
    q = sa.select(i).where(i.c.provider == provider, i.c.subject == subject)
    return (await conn.execute(q)).first()


async def email_identity_user(conn, t, canonical: str):
    row = await get_identity(conn, t, "email", canonical)
    return row.user_id if row else None


async def identities_for(conn, t, user_id):
    i = t.identities
    q = sa.select(i).where(i.c.user_id == user_id).order_by(i.c.created_at, i.c.id)
    return (await conn.execute(q)).all()


async def add_identity(
    conn,
    t,
    now: datetime,
    user_id,
    provider: str,
    subject: str,
    *,
    email: str | None = None,
    email_verified: bool = False,
    verified_via: str | None = None,
    provider_login: str | None = None,
):
    iid = uuid.uuid4()
    await conn.execute(
        sa.insert(t.identities).values(
            id=iid,
            user_id=user_id,
            provider=provider,
            subject=subject,
            email=email,
            email_verified=email_verified,
            verified_via=verified_via,
            provider_login=provider_login,
            created_at=now,
            last_used_at=now,
        )
    )
    return iid


async def touch_identity(conn, t, identity_id, now: datetime, email: str | None = None) -> None:
    vals: dict[str, Any] = {"last_used_at": now}
    if email:
        vals["email"] = email
    await conn.execute(
        sa.update(t.identities).where(t.identities.c.id == identity_id).values(**vals)
    )


async def delete_identity(conn, t, identity_id) -> None:
    await conn.execute(sa.delete(t.identities).where(t.identities.c.id == identity_id))


# ── challenges ──────────────────────────────────────────────────────────────────


async def purge_challenges(conn, t, now: datetime) -> None:
    c = t.challenges
    await conn.execute(sa.delete(c).where(c.c.expires_at < now))


async def put_challenge(conn, t, now: datetime, **values: Any):
    cid = values.setdefault("id", uuid.uuid4())
    values.setdefault("created_at", now)
    await conn.execute(sa.insert(t.challenges).values(**values))
    return cid


async def challenge_by_binding(conn, t, binding_hash: str, *, for_update: bool = False):
    c = t.challenges
    q = sa.select(c).where(c.c.binding_hash == binding_hash)
    if for_update:
        q = q.with_for_update()
    return (await conn.execute(q)).first()


async def challenge_by_state(conn, t, state_hash: str):
    c = t.challenges
    q = sa.select(c).where(c.c.state_hash == state_hash, c.c.kind == "oauth").with_for_update()
    return (await conn.execute(q)).first()


async def delete_challenge(conn, t, challenge_id) -> None:
    await conn.execute(sa.delete(t.challenges).where(t.challenges.c.id == challenge_id))


async def delete_binding(conn, t, binding_hash: str) -> None:
    c = t.challenges
    await conn.execute(sa.delete(c).where(c.c.binding_hash == binding_hash))
