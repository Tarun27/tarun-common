"""`build_auth(...)`: wires the config, database, providers, mailer, router, middleware and
dependencies together (design §10.3). Heavy imports (fastapi, sqlalchemy, authlib) happen here
and in the modules this one imports, never at `import tarun_common.auth`."""

from __future__ import annotations

import logging
import re
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import sqlalchemy as sa
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from starlette.routing import BaseRoute

from . import sessions, store
from .config import AuthConfig, AuthConfigError
from .crypto import keyed_hash
from .csrf import CSRFMiddleware
from .flows import Ctx
from .github import GitHubClient
from .google import GoogleClient
from .resend import Mailer
from .tables import AuthTables, auth_tables

log = logging.getLogger("tarun_common.auth")

MODULE_TAG = "tarun-auth-module"
RENEW_KEY = "auth_renew_cookie"  # in the ASGI scope's state
LOOPBACK_PEERS = {"127.0.0.1", "::1", "localhost"}


class AuthHTTPError(HTTPException):
    """An HTTP error whose JSON body is exactly `body` once `protect()` has installed the
    handler (a bare FastAPI app wraps it in {"detail": ...})."""

    def __init__(self, status: int, body: dict[str, Any], media_type: str = "application/json"):
        super().__init__(status_code=status, detail=body)
        self.body = body
        self.media_type = media_type


class NotEntitled(Exception):
    """The user lacks an entitlement the call needs (design §8, layer 2)."""

    def __init__(self, feature: str):
        super().__init__(f"not entitled to {feature!r}")
        self.feature = feature


@dataclass
class AuthHooks:
    """What an app supplies. All optional and async; `conn` is an open AsyncConnection."""

    on_user_created: Callable[[Any, Any], Awaitable[None]] | None = None  # (conn, user_id)
    on_user_deleting: Callable[[Any, Any], Awaitable[list[str]]] | None = None  # -> file paths
    export_user_data: Callable[[Any, Any], Awaitable[dict[str, Any]]] | None = None
    seed_demo: Callable[[Any, Any], Awaitable[None]] | None = None
    set_rls_user: Callable[[Any, Any], Awaitable[None]] | None = None
    delete_files: Callable[[list[str]], Awaitable[None]] | None = None


@dataclass(frozen=True)
class AuthUser:
    id: Any
    username: str
    kind: str
    is_admin: bool
    entitlements: frozenset[str]
    session: sessions.SessionInfo
    display_name: str | None = None
    contact_email: str | None = None
    extra: dict = field(default_factory=dict, compare=False)


def client_ip(request: Request) -> str:
    """The right-most X-Forwarded-For value, and only when the direct peer is loopback (the
    proxy). The left-most value is whatever the client chose to send."""
    peer = request.client.host if request.client else ""
    if peer in LOOPBACK_PEERS:
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd.strip():
            return fwd.split(",")[-1].strip()
    return peer or "unknown"


def _renewing_send(cfg: AuthConfig, scope, send):
    """`send` that adds the session cookie to the response when `renew_cookie` asked for it.
    A response that sets or clears that cookie itself (sign-in, sign-out, account deletion)
    is left alone."""
    state = scope.setdefault("state", {})
    name = cfg.session_cookie
    prefix = f"{name}=".encode("latin-1")

    async def wrapped(message):
        renew = state.get(RENEW_KEY)
        if message["type"] == "http.response.start" and renew:
            headers = list(message.get("headers", []))
            if not any(k.lower() == b"set-cookie" and v.startswith(prefix) for k, v in headers):
                token, kind, created_at = renew
                resp = Response()
                resp.set_cookie(
                    name, token, **sessions.cookie_kwargs(cfg, kind, created_at, cfg.clock())
                )
                headers += [h for h in resp.raw_headers if h[0] == b"set-cookie"]
                message = {**message, "headers": headers}
        await send(message)

    return wrapped


class Auth:
    def __init__(self, cfg: AuthConfig, engine, users_table: sa.Table, hooks: AuthHooks):
        cfg.validate()
        self.cfg = cfg
        self.engine = engine
        self.hooks = hooks
        self.tables: AuthTables = auth_tables(users_table.metadata, users_table)
        self.mailer = Mailer(cfg, self.tables, engine) if cfg.email else None
        self.google_client = GoogleClient(cfg.google, cfg.clock) if cfg.google else None
        self.github_client = GitHubClient(cfg.github) if cfg.github else None
        self._router = None
        self._pages = None

    # ── small helpers ───────────────────────────────────────────────────────
    def key(self, purpose: str, value: str) -> str:
        return keyed_hash(self.cfg.key_bytes, purpose, value)

    def ctx(self, request: Request) -> Ctx:
        ip = client_ip(request)
        return Ctx(ip, self.key("ip", ip), sessions.ua_hint(request.headers.get("user-agent")))

    @property
    def pages(self):
        if self._pages is None:
            from .pages import Pages

            self._pages = Pages(self.cfg)
        return self._pages

    @property
    def router(self):
        if self._router is None:
            from .router import build_router

            self._router = build_router(self)
        return self._router

    @property
    def csrf_middleware(self):
        cfg = self.cfg

        class _Bound(CSRFMiddleware):
            def __init__(self, app):
                super().__init__(app, cfg)

            async def __call__(self, scope, receive, send):
                if scope["type"] == "http":
                    send = _renewing_send(cfg, scope, send)
                return await super().__call__(scope, receive, send)

        return _Bound

    # ── users and sessions ──────────────────────────────────────────────────
    async def _entitlements(self, conn, user_row, now: datetime) -> frozenset[str]:
        if user_row.kind == "demo" or not self.cfg.entitlement_keys:
            return frozenset()
        e = self.tables.entitlements
        q = sa.select(e.c.feature).where(
            e.c.user_id == user_row.id,
            e.c.revoked_at.is_(None),
            sa.or_(e.c.expires_at.is_(None), e.c.expires_at > now),
        )
        got = {r[0] for r in (await conn.execute(q)).all()}
        return frozenset(got & self.cfg.entitlement_keys)

    async def user_from_token(self, token: str | None) -> AuthUser | None:
        now = self.cfg.clock()
        async with self.engine.begin() as conn:
            got = await sessions.load(conn, self.tables, self.cfg, token, now)
            if got is None:
                return None
            info, u = got
            ents = await self._entitlements(conn, u, now)
        return AuthUser(
            id=u.id, username=u.username, kind=u.kind, is_admin=bool(u.is_admin),
            entitlements=ents, session=info, display_name=u.display_name,
            contact_email=u.contact_email,
        )  # fmt: skip

    def renew_cookie(self, request: Request, info: sessions.SessionInfo, kind: str) -> None:
        """After a load that slid a persistent-cookie (Tier S) session: have the middleware
        re-send the cookie, so the browser's copy gets the current Max-Age."""
        if info.slid and sessions.policy_for(self.cfg, kind).persistent_cookie:
            token = request.cookies[self.cfg.session_cookie]
            request.scope.setdefault("state", {})[RENEW_KEY] = (token, kind, info.created_at)

    async def optional_user(self, request: Request) -> AuthUser | None:
        cached = getattr(request.state, "auth_user", False)
        if cached is not False:
            return cached
        user = await self.user_from_token(request.cookies.get(self.cfg.session_cookie))
        if user:
            self.renew_cookie(request, user.session, user.kind)
        request.state.auth_user = user
        return user

    async def current_user(self, request: Request) -> AuthUser:
        """Dependency: the signed-in user, or 401."""
        user = await self.optional_user(request)
        if user is None:
            raise AuthHTTPError(401, {"detail": "Not authenticated"})
        return user

    async def require_real_user(self, request: Request) -> AuthUser:
        """Dependency: a signed-in user who is not a demo visitor (403 otherwise)."""
        user = await self.current_user(request)
        if user.kind == "demo":
            raise AuthHTTPError(403, {"detail": "Not available in the demo"})
        return user

    async def require_recent_auth(self, request: Request) -> AuthUser:
        """Dependency: a real user whose last sign-in or re-check is within the tier's window,
        else 401 `{"reauth": true}` (the SPA then goes to the re-check page)."""
        user = await self.require_real_user(request)
        age = self.cfg.clock() - user.session.authenticated_at
        if age > self.cfg.policy.recent_window:
            raise AuthHTTPError(401, {"reauth": True})
        return user

    def ensure_recent(self, user: AuthUser) -> None:
        """401 `{"reauth": true}` unless the user's last sign-in or re-check is within the tier's
        window."""
        if self.cfg.clock() - user.session.authenticated_at > self.cfg.policy.recent_window:
            raise AuthHTTPError(401, {"reauth": True})

    # ── entitlements (design §8) ────────────────────────────────────────────
    def require_entitlement(self, feature: str):
        """A dependency for routes that need `feature`: 403 problem+json without it. Raises
        ValueError now, at import time, for a key the app does not declare."""
        from . import entitlements

        entitlements.check_feature(self.cfg, feature)
        problem = {
            "type": f"{self.cfg.public_origin.rstrip('/')}/problems/not-entitled",
            "title": "Not entitled",
            "status": 403,
            "feature": feature,
        }

        async def needs(request: Request) -> AuthUser:
            user = await self.current_user(request)
            if feature not in user.entitlements:
                raise AuthHTTPError(403, problem, "application/problem+json")
            return user

        needs.entitlement_feature = feature  # type: ignore[attr-defined]
        return needs

    async def assert_entitled(self, user_id, feature: str, conn=None) -> None:
        """The call-site guard: put it in the one function that builds an AI client. Raises
        `NotEntitled`, so a background job cannot spend for an unentitled user."""
        from . import entitlements

        if conn is not None:
            ok = await entitlements.has(self, conn, user_id, feature)
        else:
            async with self.engine.begin() as c:
                ok = await entitlements.has(self, c, user_id, feature)
        if not ok:
            raise NotEntitled(feature)

    async def grant(self, conn, user_id, feature: str, **kw) -> None:
        from . import entitlements

        await entitlements.grant(self, conn, user_id, feature, **kw)

    async def revoke(self, conn, **kw) -> int:
        from . import entitlements

        return await entitlements.revoke(self, conn, **kw)

    async def has_entitlement(self, user_id, feature: str) -> bool:
        try:
            await self.assert_entitled(user_id, feature)
        except NotEntitled:
            return False
        return True

    async def users_with(self, feature: str) -> set:
        """Ids of users holding `feature` now; scheduled AI jobs filter on this up front."""
        from . import entitlements

        async with self.engine.begin() as conn:
            return await entitlements.users_with(self, conn, feature)

    # ── deny by default ─────────────────────────────────────────────────────
    def install_handlers(self, app: FastAPI) -> None:
        async def handler(request: Request, exc: AuthHTTPError):
            return JSONResponse(exc.body, status_code=exc.status_code, media_type=exc.media_type)

        app.add_exception_handler(AuthHTTPError, handler)

    def protect(self, app: FastAPI, allow: list[str] | tuple[str, ...] = ()) -> None:
        """Add the session dependency to every route not in `allow` (exact paths; a trailing
        `*` allows a prefix). The module's own routes carry their own rules. A route that cannot
        take a dependency (a Mount, a plain Route such as /docs) must be listed in `allow` or
        this raises, so nothing is public by accident."""
        from fastapi.dependencies.utils import get_parameterless_sub_dependant

        self.install_handlers(app)
        dep = Depends(self.current_user)
        loose: list[str] = []
        for route, path in iter_routes(app):
            if _is_module_route(route) or _allowed(path, allow):
                continue
            if isinstance(route, APIRoute):
                route.dependencies.insert(0, dep)
                route.dependant.dependencies.insert(
                    0, get_parameterless_sub_dependant(depends=dep, path=route.path_format)
                )
            else:
                loose.append(path or repr(route))
        if loose:
            raise AuthConfigError(
                f"routes that cannot require a session and are not allow-listed: {sorted(loose)}"
            )

    def install(self, app: FastAPI, allow: list[str] | tuple[str, ...] = ()) -> None:
        """Middleware, router and `protect` in one call."""
        app.add_middleware(self.csrf_middleware)
        app.include_router(self.router)
        self.protect(app, allow)

    # ── notices to a user ───────────────────────────────────────────────────
    async def notify(self, user_id, subject: str, text: str) -> bool:
        """A notice to the user's contact address. Refuses demo users; respects the budget."""
        from .flows import queue_notice

        mails: list = []
        async with self.engine.begin() as conn:
            user = await store.get_user(conn, self.tables, user_id)
            await queue_notice(self, conn, user, subject, text, mails)
        if mails and self.mailer:
            await self.mailer.deliver_all(mails)
        return bool(mails)

    async def send_code_mail(self, mail, challenge_id) -> None:
        """Deliver a sign-in code; if the provider refuses, drop the challenge so the code page
        sends the user back with the pause message (Resend does not queue)."""
        result = await self.mailer.deliver(mail)
        if result != "sent":
            async with self.engine.begin() as conn:
                await store.delete_challenge(conn, self.tables, challenge_id)

    async def startup(self) -> None:
        """Call from the app's lifespan. Local mode: ensure the owner account exists."""
        if self.cfg.mode == "local":
            from .local import ensure_owner

            await ensure_owner(self)


def _is_module_route(route: BaseRoute) -> bool:
    return MODULE_TAG in (getattr(route, "tags", None) or [])


def iter_routes(app) -> Iterator[tuple[BaseRoute, str]]:
    """Every concrete route with its full path. Newer FastAPI keeps an included router as one
    object holding the original routes, older versions copy them into `app.routes`; this walks
    both."""

    def walk(routes, prefix: str):
        for route in routes:
            inner = getattr(route, "original_router", None)
            if inner is not None:
                ctx = getattr(route, "include_context", None)
                yield from walk(inner.routes, prefix + (getattr(ctx, "prefix", "") or ""))
            else:
                yield route, prefix + getattr(route, "path", "")

    yield from walk(app.routes, "")


def _allowed(path: str, allow) -> bool:
    return any(path == p or (p.endswith("*") and path.startswith(p[:-1])) for p in allow)


def build_auth(
    config: AuthConfig,
    *,
    engine,
    users_table: sa.Table,
    hooks: AuthHooks | None = None,
) -> Auth:
    return Auth(config, engine, users_table, hooks or AuthHooks())


# tiny guard so a typo in a feature key is caught where it is written
FEATURE_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
