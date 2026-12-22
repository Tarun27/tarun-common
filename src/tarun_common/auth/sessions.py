"""Server-side sessions (design §6.2): an opaque 32-byte token in a host-only cookie, of which
the database keeps only the SHA-256. Idle and absolute limits per tier; Tier H and demo
sessions slide at most once every five minutes."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

import sqlalchemy as sa

from .config import DEMO_POLICY, TIER_POLICIES, AuthConfig, SessionPolicy
from .crypto import new_token, sha256_hex

# The sweep drops rows older than this, so it must cover the longest-lived policy.
MAX_ABSOLUTE = max(p.absolute for p in (*TIER_POLICIES.values(), DEMO_POLICY))


@dataclass(frozen=True)
class SessionInfo:
    id: str
    created_at: datetime
    authenticated_at: datetime
    method: str
    slid: bool = False  # this load moved the idle limit


def policy_for(cfg: AuthConfig, kind: str) -> SessionPolicy:
    return DEMO_POLICY if kind == "demo" else cfg.policy


def hash_token(token: str) -> str:
    return sha256_hex(token)


async def create(
    conn,
    tables,
    cfg: AuthConfig,
    user_id,
    kind: str,
    method: str,
    now: datetime,
    *,
    ip_hash: str | None = None,
    ua_hint: str | None = None,
    created_at: datetime | None = None,
) -> tuple[str, SessionInfo]:
    """A new session. Returns (cookie token, info). Sweeps expired rows first."""
    pol = policy_for(cfg, kind)
    s = tables.sessions
    await conn.execute(
        sa.delete(s).where(sa.or_(s.c.expires_at < now, s.c.created_at < now - MAX_ABSOLUTE))
    )
    token = new_token()
    sid = hash_token(token)
    created = created_at or now
    await conn.execute(
        sa.insert(s).values(
            id=sid,
            user_id=user_id,
            created_at=created,
            expires_at=now + pol.idle,
            authenticated_at=now,
            last_seen_at=now,
            method=method,
            ua_hint=ua_hint,
            ip_hash=ip_hash,
        )
    )
    return token, SessionInfo(sid, created, now, method)


async def load(conn, tables, cfg: AuthConfig, token: str | None, now: datetime):
    """(SessionInfo, user row) for a live session, else None. Deletes a dead one, and kills the
    sessions of a disabled user. Slides the idle limit per the tier."""
    if not token or len(token) > 100:
        return None
    s, u = tables.sessions, tables.users
    row = (
        await conn.execute(
            sa.select(s, u.c.status, u.c.kind)
            .join(u, u.c.id == s.c.user_id)
            .where(s.c.id == hash_token(token))
        )
    ).first()
    if row is None:
        return None
    pol = policy_for(cfg, row.kind)
    dead = now >= row.expires_at or now >= row.created_at + pol.absolute
    if row.status != "active":
        await conn.execute(sa.delete(s).where(s.c.user_id == row.user_id))
        return None
    if dead:
        await conn.execute(sa.delete(s).where(s.c.id == row.id))
        return None
    remaining = row.expires_at - now
    if pol.slide_when_remaining_under is not None:
        slide = remaining < pol.slide_when_remaining_under
    else:
        slide = now - row.last_seen_at >= pol.slide_after
    if slide:
        await conn.execute(
            sa.update(s).where(s.c.id == row.id).values(last_seen_at=now, expires_at=now + pol.idle)
        )
    user = (await conn.execute(sa.select(u).where(u.c.id == row.user_id))).first()
    info = SessionInfo(row.id, row.created_at, row.authenticated_at, row.method, slide)
    return info, user


async def delete(conn, tables, session_id: str) -> None:
    await conn.execute(sa.delete(tables.sessions).where(tables.sessions.c.id == session_id))


async def revoke_all(conn, tables, user_id, except_id: str | None = None) -> int:
    s = tables.sessions
    q = sa.delete(s).where(s.c.user_id == user_id)
    if except_id:
        q = q.where(s.c.id != except_id)
    return (await conn.execute(q)).rowcount


def cookie_kwargs(cfg: AuthConfig, kind: str, created_at: datetime, now: datetime) -> dict:
    """Arguments for `response.set_cookie`. Host-only (no Domain), Path=/, HttpOnly, Lax, Secure
    on https. Tier S sessions persist (Max-Age up to the absolute limit); Tier H and demo end
    with the browser."""
    pol = policy_for(cfg, kind)
    kw = {"httponly": True, "secure": cfg.secure, "samesite": "lax", "path": "/"}
    if pol.persistent_cookie:
        left = (created_at + pol.absolute) - now
        kw["max_age"] = max(1, int(left.total_seconds()))
    return kw


_OS = (
    ("iPhone", "iOS"),
    ("iPad", "iOS"),
    ("Android", "Android"),
    ("Windows", "Windows"),
    ("Macintosh", "macOS"),
    ("Mac OS X", "macOS"),
    ("CrOS", "ChromeOS"),
    ("Linux", "Linux"),
)
_BROWSER = (
    (r"Edg/", "Edge"),
    (r"OPR/|Opera", "Opera"),
    (r"Firefox/|FxiOS/", "Firefox"),
    (r"Chrome/|CriOS/", "Chrome"),
    (r"Safari/", "Safari"),
    (r"curl/|python|httpx|requests", "Script"),
)


def ua_hint(user_agent: str | None) -> str:
    """Browser and OS family only, never the raw User-Agent."""
    ua = user_agent or ""
    os_name = next((n for key, n in _OS if key in ua), "Other")
    browser = next((n for pat, n in _BROWSER if re.search(pat, ua, re.I)), "Other")
    return f"{browser} on {os_name}"
