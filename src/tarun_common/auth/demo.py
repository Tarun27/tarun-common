"""The per-visitor demo (design §7): `POST /demo` creates a temporary `kind='demo'` user with no
sign-in method, seeds it from the app's made-up fixture, and signs it in. Capped, rate-limited,
purged nightly. What the server refuses for demo users is enforced where the thing happens: the
mailer never mails them, entitlements are always empty, and the module's account routes demand
a real user. Apps use `auth.require_real_user` on their own sensitive routes (saving a Claude
key, uploads that are not bundled samples, admin pages)."""

from __future__ import annotations

import sqlalchemy as sa
from fastapi import Request

from . import audit, limits, rules, sessions, store
from .account import remove_files
from .flows import Result, session_result


async def _idle_or_all(a, conn, all_: bool) -> list:
    t, now = a.tables, a.cfg.clock()
    u, s = t.users, t.sessions
    q = sa.select(u.c.id).where(u.c.kind == "demo")
    if not all_:  # idle: no live session (the nightly job passes all_=True)
        q = q.where(~sa.exists().where(s.c.user_id == u.c.id, s.c.expires_at > now))
    return [r[0] for r in (await conn.execute(q.order_by(u.c.created_at))).all()]


async def _drop(a, conn, uid) -> list[str]:
    """Delete one demo user inside `conn`; returns the file paths to remove after commit. No
    tombstone and no notice: demo users have no address and nothing to prove."""
    t = a.tables
    paths: list[str] = []
    if a.hooks.set_rls_user:
        await a.hooks.set_rls_user(conn, uid)
    if a.hooks.on_user_deleting:
        paths = list(await a.hooks.on_user_deleting(conn, uid) or [])
    await conn.execute(sa.delete(t.audit).where(t.audit.c.user_id == uid))
    await conn.execute(sa.delete(t.users).where(t.users.c.id == uid))
    return paths


async def purge_demo(a, *, all_: bool = False) -> int:
    """Delete demo users and their files. Real users are never touched."""
    from .account import remove_files

    paths: list[str] = []
    async with a.engine.begin() as conn:
        ids = await _idle_or_all(a, conn, all_)
        for uid in ids:
            paths += await _drop(a, conn, uid)
    await remove_files(a, paths)
    return len(ids)


async def start_demo(a, conn, ctx, now, paths: list[str]) -> Result:
    """Create and seed a demo user and open its session. Raises DemoRefused. File paths of any
    idle demo purged to make room are appended to `paths` (remove them after commit)."""
    cfg, t = a.cfg, a.tables
    d = cfg.demo
    await store.lock(conn, "auth:demo")
    if not await limits.allow(
        conn, t, "demo_start", a.key("demo-ip", ctx.ip), ((d.per_ip_per_hour, 3600),), now
    ):
        raise DemoRefused("demo_busy")
    live = (
        await conn.execute(
            sa.select(sa.func.count()).select_from(t.users).where(t.users.c.kind == "demo")
        )
    ).scalar_one()
    if live >= d.max_live:
        for uid in await _idle_or_all(a, conn, False):  # oldest idle demos first
            paths += await _drop(a, conn, uid)
            live -= 1
            if live < d.max_live:
                break
        if live >= d.max_live:
            raise DemoRefused("demo_busy")
    handle = "demo-" + rules.default_handle()[2:8]
    while await store.handle_taken(conn, t, handle):
        handle = "demo-" + rules.default_handle()[2:8]
    uid = await store.insert_user(
        conn, t, username=handle, kind="demo", status="active", is_admin=False, created_at=now
    )
    if a.hooks.set_rls_user:
        await a.hooks.set_rls_user(conn, uid)
    if a.hooks.seed_demo:
        await a.hooks.seed_demo(conn, uid)
    user = await store.get_user(conn, t, uid)
    await audit.record(conn, t, now, uid, "demo.started", method="demo", ip_hash=ctx.ip_hash)
    return await session_result(a, conn, user, "demo", ctx, now, d.home_path, [])


class DemoRefused(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def add_routes(r, a, h, read_form) -> None:
    cfg = a.cfg

    @r.post("/demo", include_in_schema=False)
    async def demo(request: Request):
        if not cfg.demo.enabled or cfg.mode == "local":
            return h.to_login("demo_off")
        ctx, now = a.ctx(request), cfg.clock()
        paths: list[str] = []
        try:
            async with a.engine.begin() as conn:
                res = await start_demo(a, conn, ctx, now, paths)
                tok = request.cookies.get(cfg.session_cookie)
                if tok:
                    await sessions.delete(conn, a.tables, sessions.hash_token(tok))
        except DemoRefused as e:
            return h.to_login(e.code)
        await remove_files(a, paths)
        return h.finish(res, now)
