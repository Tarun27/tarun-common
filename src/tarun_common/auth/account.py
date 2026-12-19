"""Account deletion (DPDP erasure) and data export (DPDP access), design §4.8, §4.9.

Deletion is one transaction: the app's `on_user_deleting` hook returns file paths, then
`DELETE FROM users` cascades through identities, sessions, entitlements and every app row that
references the user. After commit the files are removed, a tombstone (id and time only) stays,
and a confirmation goes to the contact address. The same code path serves the admin CLI.
"""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import sqlalchemy as sa
from fastapi import Depends, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from . import audit, limits, store
from .core import AuthHTTPError, AuthUser
from .flows import dumps, queue_notice


class DeleteBody(BaseModel):
    handle: str


class RequestBody(BaseModel):
    feature: str
    note: str | None = None


_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


async def delete_user(a, user_id, *, actor: str = "user") -> bool:
    t, now = a.tables, a.cfg.clock()
    async with a.engine.begin() as conn:
        user = await store.get_user(conn, t, user_id)
        if user is None:
            return False
        contact, kind = user.contact_email, user.kind
        if a.hooks.set_rls_user:
            await a.hooks.set_rls_user(conn, user_id)
        paths = await a.hooks.on_user_deleting(conn, user_id) if a.hooks.on_user_deleting else []
        if kind == "demo":  # no tombstone for a demo visitor
            await conn.execute(sa.delete(t.audit).where(t.audit.c.user_id == user_id))
        else:
            await audit.erase_user(conn, t, now, user_id)
        await conn.execute(sa.delete(t.users).where(t.users.c.id == user_id))
        mails: list = []
        await queue_notice(
            a, conn, SimpleNamespace(kind=kind, contact_email=contact),
            "your account was deleted",
            f"Your {a.cfg.app_name} account and its data were deleted. Backups keep a copy for "
            "up to 30 days, then it is gone for good.",
            mails,
        )  # fmt: skip
    await remove_files(a, paths or [])
    if mails and a.mailer:
        await a.mailer.deliver_all(mails)
    return True


async def remove_files(a, paths: list[str]) -> None:
    if a.hooks.delete_files:
        await a.hooks.delete_files(paths)
        return
    for p in paths:
        Path(p).unlink(missing_ok=True)


async def export_zip(a, user_id) -> bytes:
    t = a.tables
    async with a.engine.begin() as conn:
        user = await store.get_user(conn, t, user_id)
        idents = await store.identities_for(conn, t, user_id)
        sess = (
            await conn.execute(sa.select(t.sessions).where(t.sessions.c.user_id == user_id))
        ).all()
        ents = await _rows(conn, t.entitlements, user_id)
        log = (
            await conn.execute(
                sa.select(t.audit).where(t.audit.c.user_id == user_id).order_by(t.audit.c.id)
            )
        ).all()
        if a.hooks.set_rls_user:
            await a.hooks.set_rls_user(conn, user_id)
        app_data = await a.hooks.export_user_data(conn, user_id) if a.hooks.export_user_data else {}
    account = {
        "profile": {
            "id": user.id,
            "username": user.username,
            "display_name": user.display_name,
            "contact_email": user.contact_email,
            "kind": user.kind,
            "created_at": user.created_at,
            "consented_at": user.consented_at,
            "consent_version": user.consent_version,
            "last_sign_in_at": user.last_sign_in_at,
        },
        "identities": [
            {
                "provider": i.provider,
                "subject": i.subject,
                "email": i.email,
                "email_verified": i.email_verified,
                "verified_via": i.verified_via,
                "provider_login": i.provider_login,
                "created_at": i.created_at,
                "last_used_at": i.last_used_at,
            }
            for i in idents
        ],
        "sessions": [
            {
                "method": s.method,
                "device": s.ua_hint,
                "created_at": s.created_at,
                "last_seen_at": s.last_seen_at,
            }
            for s in sess
        ],
        "entitlements": [
            {
                "feature": e.feature,
                "source": e.source,
                "granted_at": e.granted_at,
                "expires_at": e.expires_at,
                "revoked_at": e.revoked_at,
                "note": e.note,
            }
            for e in ents
        ],
        "audit_log": [
            {
                "event": x.event,
                "actor": x.actor,
                "method": x.method,
                "device": x.ua_hint,
                "detail": x.detail,
                "at": x.created_at,
            }
            for x in log
        ],
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("account.json", dumps(account))
        for key, value in (app_data or {}).items():
            name = _SAFE.sub("_", str(key)).strip("._") or "item"
            if isinstance(value, bytes):
                z.writestr(f"files/{name}", value)
            else:
                z.writestr(f"data/{name}.json", dumps(value))
    return buf.getvalue()


async def _rows(conn, table, user_id) -> list[Any]:
    return (await conn.execute(sa.select(table).where(table.c.user_id == user_id))).all()


def add_routes(r, a, h, read_form) -> None:
    cfg, t = a.cfg, a.tables
    real_dep = Depends(a.require_real_user)
    recent_dep = Depends(a.require_recent_auth)

    @r.get("/account/export")
    async def export(request: Request, user: AuthUser = real_dep):
        a.ensure_recent(user)  # Tier H: a recent sign-in; Tier S: the same window, stated once
        ctx, now = a.ctx(request), cfg.clock()
        async with a.engine.begin() as conn:
            ok = await limits.allow(
                conn, t, "export", a.key("export", str(user.id)),
                ((cfg.limits.export_per_day, 86400),), now,
            )  # fmt: skip
            if ok:
                await audit.record(
                    conn, t, now, user.id, "export", ip_hash=ctx.ip_hash, ua_hint=ctx.ua_hint
                )
        if not ok:
            raise AuthHTTPError(429, {"detail": "export_limit"})
        body = await export_zip(a, user.id)
        return Response(
            body, media_type="application/zip",
            headers={"Content-Disposition": 'attachment; filename="account-export.zip"',
                     "Cache-Control": "no-store"},
        )  # fmt: skip

    @r.post("/account/delete")
    async def delete(body: DeleteBody, user: AuthUser = recent_dep):
        if body.handle.strip().lower() != user.username:
            raise AuthHTTPError(422, {"detail": "handle_mismatch"})
        await delete_user(a, user.id)
        resp = JSONResponse({"deleted": True})
        h.clear_session(resp)
        return resp

    @r.post("/entitlements/request")
    async def request_entitlement(body: RequestBody, request: Request, user: AuthUser = real_dep):
        if body.feature not in cfg.entitlement_keys:
            raise AuthHTTPError(422, {"detail": "unknown_feature"})
        ctx, now = a.ctx(request), cfg.clock()
        async with a.engine.begin() as conn:
            ok = await limits.allow(
                conn, t, "ent_request", a.key("ent", str(user.id)), ((5, 86400),), now
            )
            if ok:
                await audit.record(
                    conn, t, now, user.id, "entitlement.requested", ip_hash=ctx.ip_hash,
                    ua_hint=ctx.ua_hint,
                    detail={"feature": body.feature, "note": (body.note or "")[:200]},
                )  # fmt: skip
        if not ok:
            raise AuthHTTPError(429, {"detail": "request_limit"})
        return {"requested": True}
