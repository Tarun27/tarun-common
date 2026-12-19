"""The JSON endpoints behind an app's Settings page (design §10.3): profile, sign-in methods,
sessions, activity. Everything here needs a session; changes to methods need a recent sign-in
and refuse demo users."""

from __future__ import annotations

import uuid

import sqlalchemy as sa
from fastapi import Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.background import BackgroundTask

from . import audit, emailflow, flows, rules, sessions, store
from .core import AuthHTTPError, AuthUser


class MePatch(BaseModel):
    username: str | None = None
    display_name: str | None = None
    contact_email: str | None = None


class EmailBody(BaseModel):
    email: str
    next: str | None = None


class CodeBody(BaseModel):
    code: str


def _uuid(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError:
        raise AuthHTTPError(404, {"detail": "Not found"}) from None


def add_api_routes(r, a, h, read_form):
    cfg, t = a.cfg, a.tables
    user_dep = Depends(a.current_user)
    real_dep = Depends(a.require_real_user)
    recent_dep = Depends(a.require_recent_auth)

    @r.get("/me")
    async def me(user: AuthUser = user_dep):
        return {
            "id": str(user.id),
            "username": user.username,
            "display_name": user.display_name,
            "kind": user.kind,
            "is_admin": user.is_admin,
            "contact_email": rules.mask_email(user.contact_email) if user.contact_email else None,
            "entitlements": sorted(user.entitlements),
            "methods_available": cfg.methods(),
            "tier": cfg.tier.value,
        }

    @r.patch("/me")
    async def patch_me(body: MePatch, user: AuthUser = real_dep):
        vals = {}
        async with a.engine.begin() as conn:
            if body.username is not None:
                handle = body.username.strip().lower()
                bad = rules.validate_handle(handle)
                if bad:
                    raise AuthHTTPError(422, {"detail": bad})
                if await store.handle_taken(conn, t, handle, except_user=user.id):
                    raise AuthHTTPError(409, {"detail": "handle_taken"})
                vals["username"] = handle
            if body.display_name is not None:
                vals["display_name"] = body.display_name.strip()[:80] or None
            if body.contact_email is not None:
                want = (body.contact_email or "").strip().lower()
                idents = await store.identities_for(conn, t, user.id)
                if not any(
                    i.email_verified and i.email and i.email.lower() == want for i in idents
                ):
                    raise AuthHTTPError(422, {"detail": "contact_email_not_verified"})
                vals["contact_email"] = want
            if vals:
                await conn.execute(sa.update(t.users).where(t.users.c.id == user.id).values(**vals))
        return {"ok": True}

    # ── sign-in methods ─────────────────────────────────────────────────────
    @r.get("/methods")
    async def methods(user: AuthUser = real_dep):
        async with a.engine.begin() as conn:
            rows = await store.identities_for(conn, t, user.id)
            me_row = await store.get_user(conn, t, user.id)
        contact = (me_row.contact_email or "").lower()
        return [
            {
                "id": str(i.id),
                "provider": i.provider,
                "email": rules.mask_email(i.email) if i.email else None,
                "verified_via": i.verified_via,
                "login": i.provider_login,
                "created_at": i.created_at.isoformat(),
                "last_used_at": i.last_used_at.isoformat() if i.last_used_at else None,
                "is_contact": bool(i.email and i.email.lower() == contact),
            }
            for i in rows
        ]

    @r.post("/methods/{provider}/start")
    async def method_start(provider: str, request: Request, user: AuthUser = recent_dep):
        if provider not in {"google", "github"} or not getattr(a, f"{provider}_client"):
            raise AuthHTTPError(404, {"detail": "Not found"})
        ctx, now = a.ctx(request), cfg.clock()
        nxt = rules.safe_next(request.query_params.get("next"), cfg.public_origin)
        async with a.engine.begin() as conn:
            got = await flows.start_oauth(
                a, conn, provider, "link", nxt, ctx, now, request.cookies.get(cfg.flow_cookie),
                user_id=user.id,
            )  # fmt: skip
        if got is None:
            raise AuthHTTPError(429, {"detail": "ip_limited"})
        resp = JSONResponse({"url": got[0]})
        h.set_flow(resp, got[1])
        return resp

    @r.post("/methods/email")
    async def method_email(body: EmailBody, request: Request, user: AuthUser = recent_dep):
        if not a.mailer:
            raise AuthHTTPError(404, {"detail": "Not found"})
        ctx, now = a.ctx(request), cfg.clock()
        async with a.engine.begin() as conn:
            out = await emailflow.start(
                a, conn, body.email, "link", "/", ctx, now, request.cookies.get(cfg.flow_cookie),
                user_id=user.id,
            )  # fmt: skip
        if not out.ok:
            code = 422 if out.reason == "bad_email" else 429
            raise AuthHTTPError(code, {"detail": out.reason})
        resp = JSONResponse({"sent": True})
        h.set_flow(resp, out.cookie)
        resp.background = BackgroundTask(a.send_code_mail, out.mail, out.challenge_id)
        return resp

    @r.post("/methods/email/verify")
    async def method_email_verify(body: CodeBody, request: Request, user: AuthUser = recent_dep):
        if not a.mailer:
            raise AuthHTTPError(404, {"detail": "Not found"})
        ctx, now = a.ctx(request), cfg.clock()
        flow = request.cookies.get(cfg.flow_cookie)
        async with a.engine.begin() as conn:
            out = await emailflow.verify(a, conn, body.code, ctx, now, flow, {"link"})
            if not out.ok:
                status = 429 if out.reason == "ip_limited" else 400
                raise AuthHTTPError(status, {"detail": out.reason, "dead": out.dead})
            row = out.row
            if row.user_id != user.id:  # a link flow must finish in the session that started it
                raise AuthHTTPError(400, {"detail": "bad_code", "dead": True})
            res = await flows.link_email(
                a, conn, user_row(user), out.canonical, row.email, ctx, now
            )
        if res.kind == "refused":
            raise AuthHTTPError(409, {"detail": res.reason})
        resp = JSONResponse({"linked": res.kind == "linked"})
        h.clear_flow(resp)
        return h.after(resp, res.mails)

    @r.delete("/methods/{identity_id}")
    async def method_remove(identity_id: str, request: Request, user: AuthUser = recent_dep):
        iid = _uuid(identity_id)
        ctx, now = a.ctx(request), cfg.clock()
        async with a.engine.begin() as conn:
            ok, reason, mails = await flows.remove_method(
                a, conn, user.id, iid, user.session.id, ctx, now
            )
        if not ok:
            raise AuthHTTPError(404 if reason == "not_found" else 409, {"detail": reason})
        return h.after(JSONResponse({"removed": True}), mails)

    # ── sessions and activity ───────────────────────────────────────────────
    @r.get("/sessions")
    async def list_sessions(user: AuthUser = user_dep):
        s = t.sessions
        async with a.engine.begin() as conn:
            rows = (
                await conn.execute(
                    sa.select(s).where(s.c.user_id == user.id).order_by(s.c.created_at.desc())
                )
            ).all()
        return [
            {
                "id": x.id,
                "current": x.id == user.session.id,
                "method": x.method,
                "device": x.ua_hint,
                "created_at": x.created_at.isoformat(),
                "last_seen_at": x.last_seen_at.isoformat(),
            }
            for x in rows
        ]

    @r.delete("/sessions/{session_id}")
    async def delete_session(session_id: str, request: Request, user: AuthUser = user_dep):
        s = t.sessions
        ctx, now = a.ctx(request), cfg.clock()
        async with a.engine.begin() as conn:
            n = (
                await conn.execute(sa.delete(s).where(s.c.id == session_id, s.c.user_id == user.id))
            ).rowcount
            if n:
                await audit.record(
                    conn, t, now, user.id, "session.revoked", ip_hash=ctx.ip_hash,
                    ua_hint=ctx.ua_hint,
                )  # fmt: skip
        if not n:
            raise AuthHTTPError(404, {"detail": "Not found"})
        return {"revoked": True}

    @r.post("/sessions/revoke-others")
    async def revoke_others(request: Request, user: AuthUser = user_dep):
        ctx, now = a.ctx(request), cfg.clock()
        async with a.engine.begin() as conn:
            n = await sessions.revoke_all(conn, t, user.id, except_id=user.session.id)
            await audit.record(
                conn, t, now, user.id, "session.revoked", ip_hash=ctx.ip_hash,
                ua_hint=ctx.ua_hint, detail={"count": n},
            )  # fmt: skip
        return {"revoked": n}

    @r.get("/activity")
    async def activity(user: AuthUser = real_dep):
        if not cfg.policy.activity_visible:
            raise AuthHTTPError(404, {"detail": "Not found"})
        x = t.audit
        async with a.engine.begin() as conn:
            rows = (
                await conn.execute(
                    sa.select(x)
                    .where(x.c.user_id == user.id)
                    .order_by(x.c.created_at.desc(), x.c.id.desc())
                    .limit(100)
                )
            ).all()
        return [
            {
                "event": e.event,
                "method": e.method,
                "device": e.ua_hint,
                "at": e.created_at.isoformat(),
            }
            for e in rows
        ]


def user_row(user: AuthUser):
    """The few user fields `flows` reads (kind, contact_email, id) from an AuthUser."""

    class _U:
        id = user.id
        kind = user.kind
        contact_email = user.contact_email

    return _U
