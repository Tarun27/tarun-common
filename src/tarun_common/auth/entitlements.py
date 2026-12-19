"""Entitlements: which features a user may use (design §8).

Feature keys are a closed set per app (`AuthConfig.entitlement_keys`); an unknown key raises.
The gate is enforced twice: `require_entitlement(...)` on the route, and `assert_entitled(...)`
inside the one function that builds an AI client, so a background job still cannot spend for an
unentitled user. `grant` and `revoke` are the hooks a payment webhook calls later with
`source="payment"`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

import sqlalchemy as sa

from . import audit

Source = Literal["admin", "payment", "promo"]


def check_feature(cfg, feature: str) -> str:
    if feature not in cfg.entitlement_keys:
        raise ValueError(
            f"unknown entitlement key {feature!r}; this app declares {sorted(cfg.entitlement_keys)}"
        )
    return feature


def active_clause(e, now: datetime):
    return sa.and_(e.c.revoked_at.is_(None), sa.or_(e.c.expires_at.is_(None), e.c.expires_at > now))


async def grant(
    a,
    conn,
    user_id,
    feature: str,
    *,
    source: Source,
    external_ref: str | None = None,
    expires_at: datetime | None = None,
    granted_by: str | None = None,
    note: str | None = None,
) -> None:
    """Idempotent: on (source, external_ref) when a ref is given, else on (user, feature,
    source). Demo users cannot hold entitlements."""
    check_feature(a.cfg, feature)
    t, now = a.tables, a.cfg.clock()
    e = t.entitlements
    user = (await conn.execute(sa.select(t.users.c.kind).where(t.users.c.id == user_id))).first()
    if user is None:
        raise ValueError("no such user")
    if user.kind == "demo":
        raise ValueError("demo users cannot hold entitlements")
    if external_ref is not None:
        match = sa.and_(
            e.c.source == source, e.c.external_ref == external_ref, e.c.revoked_at.is_(None)
        )
    else:
        match = sa.and_(
            e.c.user_id == user_id,
            e.c.feature == feature,
            e.c.source == source,
            e.c.revoked_at.is_(None),
        )
    existing = (await conn.execute(sa.select(e.c.id).where(match))).first()
    if existing:
        await conn.execute(
            sa.update(e).where(e.c.id == existing.id).values(expires_at=expires_at, note=note)
        )
        return
    await conn.execute(
        sa.insert(e).values(
            user_id=user_id,
            feature=feature,
            source=source,
            external_ref=external_ref,
            granted_by=granted_by,
            note=note,
            granted_at=now,
            expires_at=expires_at,
        )
    )
    await audit.record(
        conn, t, now, user_id, "entitlement.granted",
        actor="admin" if source == "admin" else "system",
        detail={"feature": feature, "source": source, "expires": bool(expires_at)},
    )  # fmt: skip


async def revoke(
    a,
    conn,
    *,
    user_id=None,
    feature: str | None = None,
    source: Source | None = None,
    external_ref: str | None = None,
    reason: str,
) -> int:
    """Revoke active grants matching every filter given (at least one is required)."""
    t, now = a.tables, a.cfg.clock()
    e = t.entitlements
    where = [e.c.revoked_at.is_(None)]
    given = False
    for col, val in (
        (e.c.user_id, user_id),
        (e.c.feature, feature),
        (e.c.source, source),
        (e.c.external_ref, external_ref),
    ):
        if val is not None:
            where.append(col == val)
            given = True
    if not given:
        raise ValueError("revoke needs at least one filter")
    rows = (
        await conn.execute(
            sa.update(e).where(*where).values(revoked_at=now).returning(e.c.user_id, e.c.feature)
        )
    ).all()
    for r in rows:
        await audit.record(
            conn, t, now, r.user_id, "entitlement.revoked", actor="system",
            detail={"feature": r.feature, "reason": reason[:200]},
        )  # fmt: skip
    return len(rows)


async def has(a, conn, user_id, feature: str) -> bool:
    check_feature(a.cfg, feature)
    t, e = a.tables, a.tables.entitlements
    q = (
        sa.select(sa.func.count())
        .select_from(e.join(t.users, t.users.c.id == e.c.user_id))
        .where(
            e.c.user_id == user_id,
            e.c.feature == feature,
            t.users.c.kind != "demo",
            active_clause(e, a.cfg.clock()),
        )
    )
    return (await conn.execute(q)).scalar_one() > 0


async def users_with(a, conn, feature: str) -> set:
    """Ids of users who hold `feature` now: what scheduled AI jobs filter on."""
    check_feature(a.cfg, feature)
    t, e = a.tables, a.tables.entitlements
    q = (
        sa.select(e.c.user_id)
        .join(t.users, t.users.c.id == e.c.user_id)
        .where(
            e.c.feature == feature,
            t.users.c.kind != "demo",
            t.users.c.status == "active",
            active_clause(e, a.cfg.clock()),
        )
        .distinct()
    )
    return {r[0] for r in (await conn.execute(q)).all()}


async def listing(a, conn, user_id=None):
    t, e = a.tables, a.tables.entitlements
    q = sa.select(e, t.users.c.username).join(t.users, t.users.c.id == e.c.user_id)
    if user_id is not None:
        q = q.where(e.c.user_id == user_id)
    return (await conn.execute(q.order_by(e.c.granted_at))).all()
