"""An in-memory app wired to the fakes, for the acceptance tests (design §14)."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import sqlalchemy as sa
from fastapi import Depends, FastAPI

from tarun_common.auth import AuthConfig, EmailConfig, GitHubConfig, GoogleConfig, Tier
from tarun_common.auth.core import AuthHooks, build_auth
from tarun_common.auth.testing import FakeGitHub, FakeGoogle, FakeResend

ORIGIN = "https://app.example.com"
PREFIX = "/api/v1/auth"
KEY = "test-hmac-key-" + "x" * 30
T0 = datetime(2030, 6, 1, 12, 0, tzinfo=UTC)


class Clock:
    def __init__(self, now: datetime = T0):
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw) -> None:
        self.now += timedelta(**kw)


@dataclass
class Env:
    auth: object
    app: FastAPI
    client: httpx.AsyncClient
    google: FakeGoogle
    github: FakeGitHub
    resend: FakeResend
    clock: Clock
    engine: object
    tables: object
    seen: dict
    files_dir: str = ""

    def new_client(self) -> httpx.AsyncClient:
        origin = self.auth.cfg.public_origin
        return make_client(self.app, origin)

    # ── database peeks ──────────────────────────────────────────────────────
    async def scalar(self, query):
        async with self.engine.connect() as c:
            return (await c.execute(query)).scalar_one()

    async def count(self, table) -> int:
        return await self.scalar(sa.select(sa.func.count()).select_from(table))

    async def rows(self, table):
        async with self.engine.connect() as c:
            return (await c.execute(sa.select(table))).all()

    # ── flows ───────────────────────────────────────────────────────────────
    async def start(self, provider: str, client=None, next: str | None = None):
        c = client or self.client
        data = {"next": next} if next else {}
        return await c.post(f"{PREFIX}/{provider}/start", data=data)

    def google_code(self, location: str, **kw) -> tuple[str, str]:
        self.google.now = self.clock().timestamp()
        code = self.google.approve(location, **kw)
        return code, parse_qs(urlsplit(location).query)["state"][0]

    async def google_login(self, client=None, *, next=None, **kw):
        """Start, approve and return the callback response."""
        c = client or self.client
        start = await self.start("google", c, next)
        assert start.status_code == 303, start.text
        code, state = self.google_code(start.headers["location"], **kw)
        return await c.get(f"{PREFIX}/google/callback", params={"code": code, "state": state})

    async def github_login(self, client=None, **kw):
        c = client or self.client
        start = await self.start("github", c)
        assert start.status_code == 303, start.text
        code = self.github.approve(start.headers["location"], **kw)
        state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
        return await c.get(f"{PREFIX}/github/callback", params={"code": code, "state": state})

    async def email_start(self, email: str, client=None, next=None):
        data = {"email": email}
        if next:
            data["next"] = next
        return await (client or self.client).post(f"{PREFIX}/email/start", data=data)

    async def email_verify(self, code: str, client=None):
        return await (client or self.client).post(f"{PREFIX}/email/verify", data={"code": code})

    async def email_login(self, email: str, client=None):
        """Send and verify a code for `email`; returns the verify response."""
        c = client or self.client
        r = await self.email_start(email, c)
        assert r.status_code == 303 and r.headers["location"].endswith("/code"), r.headers
        return await self.email_verify(self.resend.last_code(email), c)

    async def welcome(self, client=None, handle: str | None = None, consent: bool = True):
        data = {"consent": "1"} if consent else {}
        if handle:
            data["handle"] = handle
        return await (client or self.client).post(f"{PREFIX}/welcome", data=data)

    async def signup_email(self, email: str, client=None, handle=None):
        r = await self.email_login(email, client)
        assert r.headers["location"].endswith("/welcome"), r.headers
        return await self.welcome(client, handle)


def make_client(app, origin: str = ORIGIN) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=origin,
        headers={"Origin": origin},
    )


def build_env(engine, schema, **over) -> Env:
    _md, users, tables = schema
    clock = over.pop("clock", None) or Clock()
    google, github, resend = FakeGoogle(), FakeGitHub(), FakeResend()
    cfg_kw = dict(
        app_name="Demo",
        public_origin=ORIGIN,
        tier=Tier.HIGH,
        cookie_prefix="demo",
        api_prefix=PREFIX,
        google=GoogleConfig(google.client_id, google.secret, google.transport),
        github=GitHubConfig(github.client_id, github.secret, github.transport),
        email=EmailConfig(
            "re_test_key", "Demo <signin@notify.example.com>", 25, 0.2, transport=resend.transport
        ),
        hmac_key=KEY,
        entitlement_keys=frozenset({"ai"}),
        clock=clock,
    )
    files_dir = tempfile.mkdtemp(prefix="auth-test-")
    notes_t = schema[0].tables["notes"]

    async def on_created(conn, user_id):
        await conn.execute(sa.insert(notes_t).values(user_id=user_id, body=f"canary-{user_id}"))
        Path(files_dir, f"{user_id}.txt").write_text(f"file-{user_id}")

    async def on_deleting(conn, user_id):
        return [str(Path(files_dir, f"{user_id}.txt"))]

    async def export(conn, user_id):
        rows = (
            await conn.execute(sa.select(notes_t.c.body).where(notes_t.c.user_id == user_id))
        ).all()
        return {"notes": [r.body for r in rows], "../evil name.txt": b"bytes"}

    async def seed(conn, user_id):
        await conn.execute(sa.insert(notes_t).values(user_id=user_id, body=f"canary-{user_id}"))
        Path(files_dir, f"{user_id}.txt").write_text(f"seed-{user_id}")

    hooks = over.pop("hooks", None) or AuthHooks(
        on_user_created=on_created,
        on_user_deleting=on_deleting,
        export_user_data=export,
        seed_demo=seed,
    )
    allow = over.pop("allow", ["/api/public/ping"])
    cfg_kw.update(over)
    cfg = AuthConfig(**cfg_kw)
    auth = build_auth(cfg, engine=engine, users_table=users, hooks=hooks)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/api/public/ping")
    async def ping():
        return {"pong": True}

    @app.get("/api/notes")
    async def notes(user=Depends(auth.current_user)):
        return {"user": user.username}

    @app.post("/api/notes")
    async def add_note(user=Depends(auth.current_user)):
        return {"ok": True}

    @app.get("/api/forgot")  # no explicit dependency: protect() must cover it
    async def forgot():
        return {"leak": True}

    @app.get("/api/ai/brief", tags=["ai"], dependencies=[Depends(auth.require_entitlement("ai"))])
    async def ai_brief():
        return {"brief": "made-up"}

    @app.post("/api/claude-key")
    async def save_key(user=Depends(auth.require_real_user)):
        return {"saved": True}

    @app.get("/api/my-notes")
    async def my_notes(user=Depends(auth.current_user)):
        async with engine.connect() as c:
            rows = (
                await c.execute(sa.select(notes_t.c.body).where(notes_t.c.user_id == user.id))
            ).all()
        return [r.body for r in rows]

    @app.post("/api/sensitive")
    async def sensitive(user=Depends(auth.require_recent_auth)):
        return {"ok": True}

    app.add_middleware(auth.csrf_middleware)
    app.include_router(auth.router)
    auth.protect(app, allow=allow)
    env = Env(
        auth, app, make_client(app), google, github, resend, clock, engine, tables, {}, files_dir
    )
    return env


def cookie_names(resp: httpx.Response) -> list[str]:
    return [c.split("=", 1)[0] for c in resp.headers.get_list("set-cookie")]


def set_cookie_header(resp: httpx.Response, name: str) -> str:
    for c in resp.headers.get_list("set-cookie"):
        if c.startswith(name + "="):
            return c
    raise AssertionError(f"no Set-Cookie for {name}: {resp.headers.get_list('set-cookie')}")


def build_local_env(engine, schema, **over):
    over.setdefault("public_origin", "http://localhost:8000")
    over.setdefault("mode", "local")
    over.setdefault("google", None)
    over.setdefault("github", None)
    over.setdefault("email", None)
    env = build_env(engine, schema, **over)
    env.client = make_client(env.app, "http://localhost:8000")
    return env
