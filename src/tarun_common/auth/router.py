"""The module's HTTP surface (design §4, §10.3): server-rendered pages and form actions, the two
OAuth callbacks, and (in api.py) the JSON endpoints the app's settings page uses."""

from __future__ import annotations

import logging
import uuid
from urllib.parse import parse_qs, quote

import sqlalchemy as sa
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.background import BackgroundTask

from . import audit, emailflow, flows, rules, sessions, store
from .core import MODULE_TAG, Auth
from .crypto import sha256_hex
from .oauth import OAuthError
from .pages import CSS_HEADERS, PAGE_HEADERS, css, message

log = logging.getLogger("tarun_common.auth")

MAX_FORM = 16_384


async def read_form(request: Request) -> dict[str, str]:
    body = await request.body()
    if len(body) > MAX_FORM:
        return {}
    parsed = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
    return {k: v[0] for k, v in parsed.items()}


class Helpers:
    """Response helpers shared by the route modules."""

    def __init__(self, a: Auth):
        self.a = a
        self.cfg = a.cfg

    def html(self, content: str, status: int = 200) -> HTMLResponse:
        return HTMLResponse(content, status_code=status, headers=PAGE_HEADERS)

    def url(self, path: str, **q: str | None) -> str:
        base = self.cfg.url(path)
        pairs = [f"{k}={quote(v, safe='')}" for k, v in q.items() if v]
        return base + ("?" + "&".join(pairs) if pairs else "")

    def redirect(self, url: str) -> RedirectResponse:
        return RedirectResponse(url, status_code=303, headers={"Cache-Control": "no-store"})

    def to_login(self, code: str | None = None, nxt: str | None = None) -> RedirectResponse:
        return self.redirect(
            self.url("/login", e=code, next=nxt if nxt not in {None, "/"} else None)
        )

    def to_error(self, code: str) -> RedirectResponse:
        return self.redirect(self.url("/error", e=code))

    def to_app(self, path: str) -> str:
        return self.cfg.public_origin.rstrip("/") + rules.safe_next(path, self.cfg.public_origin)

    def set_flow(self, resp: Response, value: str) -> None:
        resp.set_cookie(
            self.cfg.flow_cookie, value, max_age=int(self.cfg.limits.oauth_ttl.total_seconds()),
            httponly=True, secure=self.cfg.secure, samesite="lax", path="/",
        )  # fmt: skip

    def clear_flow(self, resp: Response) -> None:
        resp.delete_cookie(
            self.cfg.flow_cookie, path="/", secure=self.cfg.secure, httponly=True, samesite="lax"
        )

    def set_session(self, resp: Response, res: flows.Result, now) -> None:
        kw = sessions.cookie_kwargs(self.cfg, res.user_kind, res.created_at, now)
        resp.set_cookie(self.cfg.session_cookie, res.token, **kw)

    def clear_session(self, resp: Response) -> None:
        resp.delete_cookie(
            self.cfg.session_cookie, path="/", secure=self.cfg.secure, httponly=True,
            samesite="lax",
        )  # fmt: skip

    def after(self, resp: Response, mails: list) -> Response:
        if mails and self.a.mailer:
            resp.background = BackgroundTask(self.a.mailer.deliver_all, mails)
        return resp

    def finish(self, res: flows.Result, now, *, keep_flow: bool = False) -> Response:
        """Turn a session Result into the redirect that signs the browser in."""
        resp = self.redirect(self.to_app(res.next_path))
        self.set_session(resp, res, now)
        if not keep_flow:
            self.clear_flow(resp)
        return self.after(resp, res.mails)

    def refusal(self, res: flows.Result, nxt: str | None = None) -> Response:
        return self.to_error(res.reason or "generic")


async def drop_old_session(a: Auth, conn, request: Request) -> None:
    """Session fixation defence: a session cookie present at sign-in is deleted."""
    tok = request.cookies.get(a.cfg.session_cookie)
    if tok:
        await sessions.delete(conn, a.tables, sessions.hash_token(tok))


def build_router(a: Auth) -> APIRouter:
    cfg, t = a.cfg, a.tables
    h = Helpers(a)
    r = APIRouter(prefix=cfg.api_prefix, tags=[MODULE_TAG])
    pg = {"include_in_schema": False}

    def next_of(value: str | None) -> str:
        return rules.safe_next(value, cfg.public_origin)

    # ── static ──────────────────────────────────────────────────────────────
    @r.get("/auth.css", **pg)
    async def stylesheet():
        return Response(css(cfg.branding.accent), media_type="text/css", headers=CSS_HEADERS)

    # ── sign-in page ────────────────────────────────────────────────────────
    @r.get("/login", **pg)
    async def login_page(request: Request, e: str | None = None, next: str | None = None):
        if cfg.mode == "local":
            nxt = next_of(next)
            return h.redirect(h.url("/local", next=None if nxt == "/" else nxt))
        email_ok, until = False, None
        if a.mailer:
            async with a.engine.begin() as conn:
                email_ok, until = await a.mailer.email_available(conn)
        paused = None if email_ok else message("email_paused", until)
        page = a.pages.login(
            nxt=next_of(next), note=message(e, until), email_ok=email_ok, paused_note=paused
        )
        return h.html(page)

    @r.get("/error", **pg)
    async def error_page(e: str | None = None):
        return h.html(a.pages.error(note=message(e) or message("generic")))

    # ── OAuth ───────────────────────────────────────────────────────────────
    async def oauth_start(provider: str, request: Request):
        if not getattr(a, f"{provider}_client"):
            return h.to_login("method_off")
        if cfg.mode == "local":
            return h.to_login("method_off")
        form = await read_form(request)
        nxt = next_of(form.get("next"))
        ctx, now = a.ctx(request), cfg.clock()
        async with a.engine.begin() as conn:
            got = await flows.start_oauth(
                a, conn, provider, "signin", nxt, ctx, now, request.cookies.get(cfg.flow_cookie)
            )
        if got is None:
            return h.to_login("ip_limited")
        url, cookie = got
        resp = h.redirect(url)
        h.set_flow(resp, cookie)
        return resp

    for _prov in ("google", "github"):

        def _bind(provider: str):
            async def start_route(request: Request):
                return await oauth_start(provider, request)

            return start_route

        r.add_api_route(f"/{_prov}/start", _bind(_prov), methods=["POST"], **pg)

    @r.get("/{provider}/callback", **pg)
    async def oauth_callback(provider: str, request: Request):
        if provider not in {"google", "github"} or not getattr(a, f"{provider}_client"):
            return h.to_login("method_off")
        q = request.query_params
        flow, ctx, now = request.cookies.get(cfg.flow_cookie), a.ctx(request), cfg.clock()
        async with a.engine.begin() as conn:
            row = await flows.take_oauth_challenge(a, conn, provider, q.get("state", ""), flow, now)
        if isinstance(row, str):
            return h.to_error(row)
        if q.get("error"):
            return h.to_login("oauth_denied")
        code = q.get("code")
        if not code:
            return h.to_error("oauth_failed")
        redirect_uri = cfg.url(f"/{provider}/callback")
        login = None
        try:
            if provider == "google":
                claims = await a.google_client.exchange(
                    code, redirect_uri, row.code_verifier, row.nonce_hash
                )
                raw = claims.email.strip().lower() if claims.email else None
                canon = rules.canonical_email(raw) if raw else None
                proof = rules.Proof("google", claims.sub, canon, claims.email_verified, claims.hd)
            else:
                prof = await a.github_client.exchange(code, redirect_uri, row.code_verifier)
                raw = prof.email
                canon = rules.canonical_email(raw) if raw else None
                proof = rules.Proof("github", prof.id, canon, bool(canon))
                login = prof.login
        except OAuthError as err:
            log.warning("oauth %s failed: %s", provider, err.code)
            return h.to_error("oauth_failed")
        now = cfg.clock()
        return await apply_oauth(request, row, proof, raw, login, ctx, now)

    async def apply_oauth(request, row, proof, raw, login, ctx, now):
        async with a.engine.begin() as conn:
            if row.intent == "signin":
                res = await flows.complete_signin(
                    a, conn, proof, raw, ctx, now, row.next_path or "/", row.binding_hash,
                    login=login,
                )  # fmt: skip
                if res.kind == "session":
                    await drop_old_session(a, conn, request)
            else:
                cur = await sessions.load(
                    conn, t, cfg, request.cookies.get(cfg.session_cookie), now
                )
                if cur is None or cur[1].id != row.user_id or cur[1].kind == "demo":
                    return h.to_error("bad_state")
                info, user = cur
                a.renew_cookie(request, info, user.kind)
                if row.intent == "link":
                    res = await flows.link_oauth(a, conn, user, proof, raw, ctx, now, login)
                else:
                    res = await reauth_oauth(conn, row, user, info, proof, ctx, now)
        if res.kind == "session":
            return h.finish(res, now)
        if res.kind == "pending":
            resp = h.redirect(h.url("/welcome"))
            return resp
        if res.kind == "reauthed":
            return h.finish(res, now, keep_flow=False)
        if res.kind in {"linked", "noop"}:
            resp = h.redirect(h.to_app(row.next_path or "/"))
            h.clear_flow(resp)
            return h.after(resp, res.mails)
        return h.refusal(res)

    async def reauth_oauth(conn, row, user, info, proof, ctx, now):
        want = (row.pending or {}).get("identity_id")
        idents = await store.identities_for(conn, t, user.id)
        ok = any(
            str(i.id) == want and i.provider == proof.provider and i.subject == proof.subject
            for i in idents
        )
        if not ok:
            return flows.Result("refused", reason="reauth_failed")
        return await rotate(conn, user, info, proof.provider, ctx, now, row.next_path or "/")

    async def rotate(conn, user, info, method, ctx, now, next_path):
        """A fresh token for the same session lifetime, with authenticated_at = now."""
        token, new = await sessions.create(
            conn, t, cfg, user.id, user.kind, method, now, ip_hash=ctx.ip_hash,
            ua_hint=ctx.ua_hint, created_at=info.created_at,
        )  # fmt: skip
        await sessions.delete(conn, t, info.id)
        await audit.record(
            conn, t, now, user.id, "reauth", method=method, ip_hash=ctx.ip_hash,
            ua_hint=ctx.ua_hint,
        )  # fmt: skip
        return flows.Result(
            "reauthed", token=token, user_kind=user.kind, created_at=new.created_at,
            next_path=next_path, user_id=user.id,
        )  # fmt: skip

    # ── email code ──────────────────────────────────────────────────────────
    @r.post("/email/start", **pg)
    async def email_start(request: Request):
        if not a.mailer or cfg.mode == "local":
            return h.to_login("method_off")
        form = await read_form(request)
        nxt = next_of(form.get("next"))
        ctx, now = a.ctx(request), cfg.clock()
        async with a.engine.begin() as conn:
            out = await emailflow.start(
                a, conn, form.get("email", ""), "signin", nxt, ctx, now,
                request.cookies.get(cfg.flow_cookie),
            )  # fmt: skip
        if not out.ok:
            return h.to_login(out.reason, nxt)
        resp = h.redirect(h.url("/code"))
        h.set_flow(resp, out.cookie)
        resp.background = BackgroundTask(a.send_code_mail, out.mail, out.challenge_id)
        return resp

    @r.get("/code", **pg)
    async def code_page(request: Request, e: str | None = None):
        flow = request.cookies.get(cfg.flow_cookie)
        now = cfg.clock()
        async with a.engine.begin() as conn:
            row = await store.challenge_by_binding(conn, t, sha256_hex(flow)) if flow else None
            until = None
            if a.mailer:
                _ok, until = await a.mailer.email_available(conn)
        if row is None or row.kind != "email_code" or now >= row.expires_at:
            code = "email_paused" if (a.mailer and until) else "bad_code"
            return h.to_login(code)
        return h.html(a.pages.code(note=message(e)))

    @r.post("/email/verify", **pg)
    async def email_verify(request: Request):
        if not a.mailer:
            return h.to_login("method_off")
        form = await read_form(request)
        ctx, now = a.ctx(request), cfg.clock()
        flow = request.cookies.get(cfg.flow_cookie)
        async with a.engine.begin() as conn:
            out = await emailflow.verify(
                a, conn, form.get("code", ""), ctx, now, flow, {"signin", "reauth"}
            )
            if not out.ok:
                if out.reason == "ip_limited":
                    return h.to_login("ip_limited")
                return (
                    h.to_login("bad_code") if out.dead else h.redirect(h.url("/code", e="bad_code"))
                )
            row = out.row
            if row.intent == "signin":
                proof = rules.Proof("email", out.canonical, out.canonical, True)
                res = await flows.complete_signin(
                    a, conn, proof, row.email, ctx, now, row.next_path or "/", row.binding_hash
                )
                if res.kind == "session":
                    await drop_old_session(a, conn, request)
            else:
                res = await reauth_email(conn, request, row, ctx, now)
        if res.kind in {"session", "reauthed"}:
            return h.finish(res, now)
        if res.kind == "pending":
            return h.redirect(h.url("/welcome"))
        return h.refusal(res)

    async def reauth_email(conn, request, row, ctx, now):
        cur = await sessions.load(conn, t, cfg, request.cookies.get(cfg.session_cookie), now)
        if cur is None or cur[1].id != row.user_id:
            return flows.Result("refused", reason="reauth_failed")
        info, user = cur
        a.renew_cookie(request, info, user.kind)
        held = await store.email_identity_user(conn, t, row.email_canonical)
        if held != user.id:
            return flows.Result("refused", reason="reauth_failed")
        return await rotate(conn, user, info, "email", ctx, now, row.next_path or "/")

    # ── welcome and consent ─────────────────────────────────────────────────
    async def pending_for(conn, request, *, lock: bool = False):
        flow = request.cookies.get(cfg.flow_cookie)
        if not flow:
            return None
        row = await store.challenge_by_binding(conn, t, sha256_hex(flow), for_update=lock)
        if row is None or row.kind != "pending_signup" or cfg.clock() >= row.expires_at:
            return None
        return row

    @r.get("/welcome", **pg)
    async def welcome_page(request: Request):
        async with a.engine.begin() as conn:
            row = await pending_for(conn, request)
        if row is None:
            return h.to_login("expired")
        return h.html(
            a.pages.welcome(
                masked_email=rules.mask_email(row.pending.get("contact_email")),
                note=None,
                nxt=row.next_path or "/",
            )
        )

    @r.post("/welcome", **pg)
    async def welcome_submit(request: Request):
        form = await read_form(request)
        ctx, now = a.ctx(request), cfg.clock()
        async with a.engine.begin() as conn:
            row = await pending_for(conn, request, lock=True)
            if row is None:
                return h.to_login("expired")

            def again(code: str) -> Response:
                page = a.pages.welcome(
                    masked_email=rules.mask_email(row.pending.get("contact_email")),
                    note=message(code), nxt=row.next_path or "/", handle=form.get("handle", ""),
                )  # fmt: skip
                return h.html(page, 400)

            if form.get("consent") != "1":
                return again("consent_required")
            res = await flows.create_account(a, conn, row, form.get("handle"), ctx, now)
            if res.kind == "session":
                await drop_old_session(a, conn, request)
        if res.kind == "session":
            return h.finish(res, now)
        if res.reason in {"handle_format", "handle_reserved", "handle_taken"}:
            return again(res.reason)
        return h.to_error(res.reason or "generic")

    # ── logout ──────────────────────────────────────────────────────────────
    @r.post("/logout", **pg)
    async def logout(request: Request):
        tok = request.cookies.get(cfg.session_cookie)
        if tok:
            ctx, now = a.ctx(request), cfg.clock()
            async with a.engine.begin() as conn:
                got = await sessions.load(conn, t, cfg, tok, now)
                if got:
                    await sessions.delete(conn, t, got[0].id)
                    await audit.record(
                        conn, t, now, got[1].id, "signout", ip_hash=ctx.ip_hash,
                        ua_hint=ctx.ua_hint,
                    )  # fmt: skip
        resp = h.redirect(cfg.public_origin.rstrip("/") + "/")
        h.clear_session(resp)
        return resp

    # ── re-check ("recent sign-in") ─────────────────────────────────────────
    @r.get("/reauth", **pg)
    async def reauth_page(request: Request, next: str | None = None, e: str | None = None):
        user = await a.optional_user(request)
        if user is None or user.kind == "demo":
            return h.to_login(None, next_of(next))
        async with a.engine.begin() as conn:
            idents = await store.identities_for(conn, t, user.id)
        methods = []
        for i in idents:
            label = {"google": "Google", "github": "GitHub"}.get(i.provider)
            label = label or f"Email code to {rules.mask_email(i.email or i.subject)}"
            methods.append((str(i.id), label))
        return h.html(a.pages.reauth(methods=methods, note=message(e), nxt=next_of(next)))

    @r.post("/reauth/{identity_id}", **pg)
    async def reauth_start(identity_id: str, request: Request):
        user = await a.optional_user(request)
        if user is None or user.kind == "demo":
            return h.to_login()
        form = await read_form(request)
        nxt = next_of(form.get("next"))
        try:
            iid = uuid.UUID(identity_id)
        except ValueError:
            return h.to_error("generic")
        ctx, now = a.ctx(request), cfg.clock()
        old = request.cookies.get(cfg.flow_cookie)
        async with a.engine.begin() as conn:
            ident = next(
                (i for i in await store.identities_for(conn, t, user.id) if i.id == iid), None
            )
            if ident is None:
                return h.to_error("generic")
            if ident.provider == "email":
                if not a.mailer:
                    return h.to_error("method_off")
                out = await emailflow.start(
                    a, conn, ident.email or ident.subject, "reauth", nxt, ctx, now, old,
                    user_id=user.id,
                )  # fmt: skip
                if not out.ok:
                    return h.redirect(h.url("/reauth", e=out.reason, next=nxt))
                resp = h.redirect(h.url("/code"))
                h.set_flow(resp, out.cookie)
                resp.background = BackgroundTask(a.send_code_mail, out.mail, out.challenge_id)
                return resp
            if not getattr(a, f"{ident.provider}_client"):
                return h.to_error("method_off")
            got = await flows.start_oauth(
                a, conn, ident.provider, "reauth", nxt, ctx, now, old, user_id=user.id,
                identity_id=ident.id,
            )  # fmt: skip
        if got is None:
            return h.to_error("ip_limited")
        resp = h.redirect(got[0])
        h.set_flow(resp, got[1])
        return resp

    from .api import add_api_routes

    add_api_routes(r, a, h, read_form)

    from . import account, demo, local

    account.add_routes(r, a, h, read_form)
    demo.add_routes(r, a, h, read_form)
    local.add_routes(r, a, h, read_form)
    add_signin_link_routes(r, a, h, read_form)
    return r


def add_signin_link_routes(r, a, h, read_form) -> None:
    """The owner's break-glass link (design §3.3). A GET only shows a button, so link scanners and
    prefetchers cannot use it up; the POST consumes it."""
    cfg, t = a.cfg, a.tables

    @r.get("/signin-link", include_in_schema=False)
    async def link_page(token: str = ""):
        return h.html(a.pages.signin_link(token=token[:200]))

    @r.post("/signin-link", include_in_schema=False)
    async def link_use(request: Request):
        form = await read_form(request)
        ctx, now = a.ctx(request), cfg.clock()
        token = form.get("token", "")[:200]
        async with a.engine.begin() as conn:
            row = (
                await conn.execute(
                    sa.select(t.challenges)
                    .where(
                        t.challenges.c.state_hash == sha256_hex(token),
                        t.challenges.c.kind == "admin_link",
                    )
                    .with_for_update()
                )
            ).first()
            if (
                row is None
                or not token
                or now >= row.expires_at
                or (row.pending or {}).get("type") != "signin_link"
            ):
                return h.to_error("expired")
            await store.delete_challenge(conn, t, row.id)
            user = await store.get_user(conn, t, row.user_id)
            if user is None or user.status != "active" or not user.is_admin:
                return h.to_error("expired")
            res = await flows.session_result(a, conn, user, "admin_link", ctx, now, "/", [])
        return h.finish(res, now)
