"""Local mode (design §4.10) for the copies that run on the owner's own machine.

`AuthConfig(mode="local")` refuses to start unless the environment is not production, the public
origin is http://localhost or http://127.0.0.1, and the bind address is loopback. The CSRF layer
also refuses any Host other than those names (DNS-rebinding guard). There is one owner account,
created on first start with every entitlement; `GET /local` shows "Continue as <handle>" and
`POST /local` signs in. The public sign-in methods are off. This is no weaker than the apps
were without sign-in: anything on the machine can already read the local database.
"""

from __future__ import annotations

import sqlalchemy as sa
from fastapi import Request

from . import entitlements, rules, store
from .flows import session_result


async def ensure_owner(a):
    cfg, t = a.cfg, a.tables
    now = cfg.clock()
    async with a.engine.begin() as conn:
        await store.lock(conn, "auth:local-owner")
        row = (
            await conn.execute(sa.select(t.users).where(t.users.c.username == cfg.local_handle))
        ).first()
        if row is None:
            # Data safety: on an existing database the owner already has an account (and all
            # the data). Creating a fresh, empty owner would hide it, so refuse instead.
            others = (
                await conn.execute(
                    sa.select(sa.func.count()).select_from(t.users).where(t.users.c.kind != "demo")
                )
            ).scalar_one()
            if others:
                from .config import AuthConfigError

                raise AuthConfigError(
                    f"local mode: no account named {cfg.local_handle!r}, but {others} account(s) "
                    "already exist. Set local_handle to the existing owner's username; refusing "
                    "to create a second, empty owner."
                )
            uid = await store.insert_user(
                conn, t, username=cfg.local_handle, kind="regular", status="active",
                is_admin=True, consented_at=now, consent_version=cfg.consent_version,
                created_at=now,
            )  # fmt: skip
            if a.hooks.set_rls_user:
                await a.hooks.set_rls_user(conn, uid)
            if a.hooks.on_user_created:
                await a.hooks.on_user_created(conn, uid)
        else:
            uid = row.id
        for feature in sorted(cfg.entitlement_keys):
            await entitlements.grant(a, conn, uid, feature, source="admin", granted_by="local")
        return await store.get_user(conn, t, uid)


def add_routes(r, a, h, read_form) -> None:
    cfg = a.cfg
    if cfg.mode != "local":
        return

    @r.get("/local", include_in_schema=False)
    async def local_page(next: str | None = None):
        nxt = rules.safe_next(next, cfg.public_origin)
        return h.html(a.pages.local(handle=cfg.local_handle, nxt=nxt))

    @r.post("/local", include_in_schema=False)
    async def local_signin(request: Request):
        form = await read_form(request)
        nxt = rules.safe_next(form.get("next"), cfg.public_origin)
        ctx, now = a.ctx(request), cfg.clock()
        user = await ensure_owner(a)
        async with a.engine.begin() as conn:
            res = await session_result(a, conn, user, "local", ctx, now, nxt, [])
        return h.finish(res, now)
