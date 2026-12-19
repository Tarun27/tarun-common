"""The admin CLI (design §3.3). One builder per app:

    # app/auth_cli.py  ->  python -m app.auth_cli users list
    from tarun_common.auth.cli import run
    run(auth)            # exits with the command's status

It runs as the app's owner database role, never over HTTP. Emails are masked unless
`--show-emails`. Hand-verification checklist for a reassign (not enforced): the handle and
approximate sign-up month; which methods they used; one fact about their content only the owner
would know; a reply from any old address that still works.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta

import sqlalchemy as sa

from . import audit, entitlements, rules, sessions, store
from .account import delete_user
from .crypto import new_token, sha256_hex
from .flows import remove_method
from .resend import OutMail


class CliError(Exception):
    pass


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="auth", description="Sign-in administration for this app")
    top = p.add_subparsers(dest="cmd", required=True)

    users = top.add_parser("users").add_subparsers(dest="action", required=True)
    for name in ("list", "show"):
        sp = users.add_parser(name)
        if name == "show":
            sp.add_argument("user")
        sp.add_argument("--show-emails", action="store_true")
    for name in ("disable", "enable"):
        users.add_parser(name).add_argument("user")
    d = users.add_parser("delete")
    d.add_argument("user")
    d.add_argument("--yes", action="store_true", help="really delete (same path as self-delete)")

    re_ = top.add_parser("reassign", help="attach a new email after verifying the person by hand")
    rs = re_.add_subparsers(dest="action", required=True)
    s = rs.add_parser("start")
    s.add_argument("user")
    s.add_argument("new_email")
    s.add_argument("--reason", required=True)
    f = rs.add_parser("finish")
    f.add_argument("user")
    f.add_argument("--now", action="store_true", help="skip the 72 h wait (verified by a call)")

    ident = top.add_parser("identity").add_subparsers(dest="action", required=True)
    rm = ident.add_parser("remove")
    rm.add_argument("user")
    rm.add_argument("identity_id")

    se = top.add_parser("sessions").add_subparsers(dest="action", required=True)
    se.add_parser("revoke").add_argument("user")

    ent = top.add_parser("entitlements").add_subparsers(dest="action", required=True)
    g = ent.add_parser("grant")
    g.add_argument("user")
    g.add_argument("feature")
    g.add_argument("--expires", help="YYYY-MM-DD (end of that day, UTC)")
    g.add_argument("--note")
    rv = ent.add_parser("revoke")
    rv.add_argument("user")
    rv.add_argument("feature")
    ent.add_parser("list").add_argument("user", nargs="?")
    ent.add_parser("requests")

    top.add_parser(
        "signin-link", help="owner break-glass: a single-use URL, valid 5 minutes"
    ).add_argument("user")
    top.add_parser("email").add_subparsers(dest="action", required=True).add_parser("budget")
    dm = top.add_parser("demo").add_subparsers(dest="action", required=True).add_parser("purge")
    dm.add_argument("--all", action="store_true")
    ex = top.add_parser("export-identities", help="JSONL for an identity-provider move")
    ex.add_argument("--out", required=True)
    return p


class Cli:
    def __init__(self, auth, out):
        self.a = auth
        self.t = auth.tables
        self.cfg = auth.cfg
        self.out = out

    def emit(self, line: str = "") -> None:
        print(line, file=self.out)

    async def user(self, conn, ref: str):
        row = await store.find_user(conn, self.t, ref)
        if row is None:
            raise CliError(f"no such user: {ref}")
        return row

    def addr(self, email: str | None, show: bool) -> str:
        if not email:
            return "-"
        return email if show else rules.mask_email(email)

    # ── users ───────────────────────────────────────────────────────────────
    async def users_list(self, args):
        t = self.t
        async with self.a.engine.begin() as conn:
            rows = (await conn.execute(sa.select(t.users).order_by(t.users.c.created_at))).all()
            for u in rows:
                ids = await store.identities_for(conn, t, u.id)
                self.emit(
                    f"{u.id}  {u.username:<18} {u.kind:<7} {u.status:<8} "
                    f"{','.join(sorted({i.provider for i in ids})) or '-':<20} "
                    f"{self.addr(u.contact_email, args.show_emails):<26} "
                    f"last={u.last_sign_in_at.isoformat() if u.last_sign_in_at else '-'}"
                )
        self.emit(f"{len(rows)} users")

    async def users_show(self, args):
        t = self.t
        async with self.a.engine.begin() as conn:
            u = await self.user(conn, args.user)
            self.emit(f"id: {u.id}\nhandle: {u.username}\nkind: {u.kind}\nstatus: {u.status}")
            self.emit(f"admin: {bool(u.is_admin)}\ncreated: {u.created_at.isoformat()}")
            self.emit(f"contact: {self.addr(u.contact_email, args.show_emails)}")
            for i in await store.identities_for(conn, t, u.id):
                self.emit(
                    f"  identity {i.id} {i.provider} {self.addr(i.email, args.show_emails)} "
                    f"via={i.verified_via or '-'} login={i.provider_login or '-'}"
                )
            n = (
                await conn.execute(
                    sa.select(sa.func.count())
                    .select_from(t.sessions)
                    .where(t.sessions.c.user_id == u.id)
                )
            ).scalar_one()
            self.emit(f"sessions: {n}")
            for e in await entitlements.listing(self.a, conn, u.id):
                state = "revoked" if e.revoked_at else "active"
                self.emit(f"  entitlement {e.feature} ({e.source}, {state})")

    async def set_status(self, args, status: str):
        t, now = self.t, self.cfg.clock()
        async with self.a.engine.begin() as conn:
            u = await self.user(conn, args.user)
            await conn.execute(sa.update(t.users).where(t.users.c.id == u.id).values(status=status))
            if status == "disabled":
                await sessions.revoke_all(conn, t, u.id)
            await audit.record(conn, t, now, u.id, f"user.{status}", actor="admin")
        self.emit(f"{u.username}: {status}")

    async def users_delete(self, args):
        async with self.a.engine.begin() as conn:
            u = await self.user(conn, args.user)
        if not args.yes:
            raise CliError(f"this deletes {u.username} and all their data; pass --yes")
        await delete_user(self.a, u.id, actor="admin")
        self.emit(f"deleted {u.username}")

    # ── reassign ────────────────────────────────────────────────────────────
    async def addresses(self, conn, user) -> list[str]:
        found = {user.contact_email} if user.contact_email else set()
        for i in await store.identities_for(conn, self.t, user.id):
            if i.email:
                found.add(i.email)
        return sorted(found)

    async def notices(self, conn, addrs: list[str], subject: str, text: str) -> int:
        """Mail each address; returns how many were skipped for lack of budget."""
        if not self.a.mailer:
            return len(addrs)
        sent, skipped = [], 0
        for addr in addrs:
            if await self.a.mailer.reserve(conn, "email_notice"):
                sent.append(OutMail(addr, f"{self.cfg.app_name}: {subject}", text))
            else:
                skipped += 1
        self._pending_mail = getattr(self, "_pending_mail", []) + sent
        return skipped

    async def flush_mail(self) -> None:
        if getattr(self, "_pending_mail", None) and self.a.mailer:
            await self.a.mailer.deliver_all(self._pending_mail)
        self._pending_mail = []

    async def reassign_start(self, args):
        t, now, cfg = self.t, self.cfg.clock(), self.cfg
        canon = rules.check_email_syntax(args.new_email)
        if canon is None:
            raise CliError("that is not a valid email address")
        async with self.a.engine.begin() as conn:
            u = await self.user(conn, args.user)
            holder = await store.email_identity_user(conn, t, canon)
            if holder is not None:
                raise CliError("that address is already a sign-in email on an account")
            old = await self.addresses(conn, u)
            await conn.execute(
                sa.delete(t.challenges).where(
                    t.challenges.c.kind == "admin_link",
                    t.challenges.c.user_id == u.id,
                    t.challenges.c.pending["type"].astext == "reassign",
                )
            )
            await store.put_challenge(
                conn, t, now, binding_hash=sha256_hex(new_token()), kind="admin_link",
                intent="signin", provider="email", user_id=u.id,
                email=args.new_email.strip().lower(), email_canonical=canon,
                pending={
                    "type": "reassign",
                    "reason": args.reason[:200],
                    "started_at": now.isoformat(),
                },
                expires_at=now + timedelta(days=30),
            )  # fmt: skip
            await audit.record(
                conn, t, now, u.id, "admin.reassign_started", actor="admin",
                detail={"email": rules.mask_email(args.new_email), "reason": args.reason[:200]},
            )  # fmt: skip
            skipped = await self.notices(
                conn, old, "request to add a sign-in email",
                f"A request was made to add a new sign-in email to your {cfg.app_name} account. "
                "If this wasn't you, contact the site owner within 72 hours.",
            )  # fmt: skip
        await self.flush_mail()
        wait = cfg.limits.admin_cooling_off
        self.emit(
            f"started for {u.username}; notices to {len(old) - skipped} of {len(old)} addresses"
        )
        self.emit(f"finish becomes available after {(now + wait).isoformat()} (or use --now)")

    async def reassign_finish(self, args):
        t, now, cfg = self.t, self.cfg.clock(), self.cfg
        async with self.a.engine.begin() as conn:
            u = await self.user(conn, args.user)
            row = (
                await conn.execute(
                    sa.select(t.challenges)
                    .where(
                        t.challenges.c.kind == "admin_link",
                        t.challenges.c.user_id == u.id,
                        t.challenges.c.pending["type"].astext == "reassign",
                    )
                    .with_for_update()
                )
            ).first()
            if row is None:
                raise CliError("no reassign has been started for this user")
            started = datetime.fromisoformat(row.pending["started_at"])
            ready = started + cfg.limits.admin_cooling_off
            if now < ready and not args.now:
                raise CliError(f"too early: the 72 h notice period ends {ready.isoformat()}")
            if await store.email_identity_user(conn, t, row.email_canonical) is not None:
                raise CliError("that address now belongs to an account; start again")
            old = await self.addresses(conn, u)
            await store.add_identity(
                conn, t, now, u.id, "email", row.email_canonical, email=row.email,
                email_verified=True, verified_via="admin",
            )  # fmt: skip
            if not u.contact_email:
                await conn.execute(
                    sa.update(t.users).where(t.users.c.id == u.id).values(contact_email=row.email)
                )
            n = await sessions.revoke_all(conn, t, u.id)
            await store.delete_challenge(conn, t, row.id)
            await audit.record(
                conn, t, now, u.id, "admin.email_attached", actor="admin",
                detail={"email": rules.mask_email(row.email), "sessions_revoked": n},
            )  # fmt: skip
            await self.notices(
                conn, sorted({*old, row.email}), "a sign-in email was added",
                f"A new sign-in email was added to your {cfg.app_name} account and all sessions "
                "were signed out. If this wasn't you, contact the site owner.",
            )  # fmt: skip
        await self.flush_mail()
        self.emit(f"attached; {n} sessions revoked")

    # ── the rest ────────────────────────────────────────────────────────────
    async def identity_remove(self, args):
        now = self.cfg.clock()
        try:
            iid = uuid.UUID(args.identity_id)
        except ValueError as e:
            raise CliError("identity id must be a uuid") from e
        from .flows import Ctx

        async with self.a.engine.begin() as conn:
            u = await self.user(conn, args.user)
            ok, reason, mails = await remove_method(
                self.a, conn, u.id, iid, "", Ctx("cli", "cli", "cli"), now
            )
        if not ok:
            raise CliError(f"not removed: {reason}")
        if mails and self.a.mailer:
            await self.a.mailer.deliver_all(mails)
        self.emit("removed; other sessions revoked")

    async def sessions_revoke(self, args):
        t, now = self.t, self.cfg.clock()
        async with self.a.engine.begin() as conn:
            u = await self.user(conn, args.user)
            n = await sessions.revoke_all(conn, t, u.id)
            await audit.record(
                conn, t, now, u.id, "session.revoked", actor="admin", detail={"count": n}
            )
        self.emit(f"{n} sessions revoked")

    async def ent_grant(self, args):
        exp = None
        if args.expires:
            try:
                day = datetime.strptime(args.expires, "%Y-%m-%d").replace(tzinfo=UTC)
            except ValueError as e:
                raise CliError("--expires must be YYYY-MM-DD") from e
            exp = day + timedelta(days=1) - timedelta(seconds=1)
        async with self.a.engine.begin() as conn:
            u = await self.user(conn, args.user)
            try:
                await entitlements.grant(
                    self.a, conn, u.id, args.feature, source="admin", expires_at=exp,
                    granted_by="cli", note=args.note,
                )  # fmt: skip
            except ValueError as e:
                raise CliError(str(e)) from e
        self.emit(f"granted {args.feature} to {u.username}")

    async def ent_revoke(self, args):
        async with self.a.engine.begin() as conn:
            u = await self.user(conn, args.user)
            try:
                n = await entitlements.revoke(
                    self.a, conn, user_id=u.id, feature=args.feature, reason="cli"
                )
            except ValueError as e:
                raise CliError(str(e)) from e
        self.emit(f"revoked {n}")

    async def ent_list(self, args):
        async with self.a.engine.begin() as conn:
            uid = (await self.user(conn, args.user)).id if args.user else None
            for e in await entitlements.listing(self.a, conn, uid):
                end = e.expires_at.date().isoformat() if e.expires_at else "-"
                state = "revoked" if e.revoked_at else "active"
                self.emit(f"{e.username:<18} {e.feature:<22} {e.source:<8} {state:<8} until={end}")

    async def ent_requests(self, args):
        t = self.t
        async with self.a.engine.begin() as conn:
            q = (
                sa.select(t.audit, t.users.c.username)
                .join(t.users, t.users.c.id == t.audit.c.user_id, isouter=True)
                .where(t.audit.c.event == "entitlement.requested")
                .order_by(t.audit.c.created_at.desc())
                .limit(50)
            )
            for r in (await conn.execute(q)).all():
                d = r.detail or {}
                self.emit(
                    f"{r.created_at.isoformat()}  {r.username or r.user_id}  "
                    f"{d.get('feature')}  {d.get('note') or ''}"
                )

    async def signin_link(self, args):
        t, now = self.t, self.cfg.clock()
        async with self.a.engine.begin() as conn:
            u = await self.user(conn, args.user)
            if not u.is_admin or u.status != "active":
                raise CliError("sign-in links are only for active admin users")
            token = new_token()
            await store.put_challenge(
                conn, t, now, binding_hash=sha256_hex(new_token()), kind="admin_link",
                intent="signin", user_id=u.id, state_hash=sha256_hex(token),
                pending={"type": "signin_link"}, expires_at=now + self.cfg.limits.signin_link_ttl,
            )  # fmt: skip
            await audit.record(conn, t, now, u.id, "admin.signin_link", actor="admin")
        self.emit(self.cfg.url(f"/signin-link?token={token}"))
        self.emit("valid for 5 minutes, works once")

    async def email_budget(self, args):
        if not self.a.mailer:
            raise CliError("email is not configured")
        m = self.a.mailer
        async with self.a.engine.begin() as conn:
            codes, notices = await m.used_today(conn)
            month = await m.used_month(conn)
            until = await m.paused_until(conn)
        total = m.email.daily_budget
        self.emit(f"today: {codes} codes (share {m.code_share}) + {notices} notices, of {total}")
        self.emit(f"this month: {month}")
        self.emit(f"paused until: {until.isoformat() if until else 'no'}")

    async def demo_purge(self, args):
        from .demo import purge_demo

        n = await purge_demo(self.a, all_=args.all)
        self.emit(f"purged {n} demo users")

    async def export_identities(self, args):
        t = self.t
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        n = 0
        async with self.a.engine.begin() as conn:
            users = (
                await conn.execute(
                    sa.select(t.users)
                    .where(t.users.c.kind == "regular")
                    .order_by(t.users.c.created_at)
                )
            ).all()
            with os.fdopen(fd, "w") as f:
                for u in users:
                    ids = await store.identities_for(conn, t, u.id)
                    f.write(
                        json.dumps(
                            {
                                "id": str(u.id),
                                "username": u.username,
                                "contact_email": u.contact_email,
                                "created_at": u.created_at.isoformat(),
                                "identities": [
                                    {
                                        "provider": i.provider,
                                        "subject": i.subject,
                                        "email": i.email,
                                        "email_verified": i.email_verified,
                                    }
                                    for i in ids
                                ],
                            }
                        )
                        + "\n"
                    )
                    n += 1
        self.emit(f"wrote {n} users to {args.out}")

    async def dispatch(self, args) -> None:
        table = {
            ("users", "list"): self.users_list,
            ("users", "show"): self.users_show,
            ("users", "disable"): lambda a: self.set_status(a, "disabled"),
            ("users", "enable"): lambda a: self.set_status(a, "active"),
            ("users", "delete"): self.users_delete,
            ("reassign", "start"): self.reassign_start,
            ("reassign", "finish"): self.reassign_finish,
            ("identity", "remove"): self.identity_remove,
            ("sessions", "revoke"): self.sessions_revoke,
            ("entitlements", "grant"): self.ent_grant,
            ("entitlements", "revoke"): self.ent_revoke,
            ("entitlements", "list"): self.ent_list,
            ("entitlements", "requests"): self.ent_requests,
            ("email", "budget"): self.email_budget,
            ("demo", "purge"): self.demo_purge,
        }
        if args.cmd == "signin-link":
            return await self.signin_link(args)
        if args.cmd == "export-identities":
            return await self.export_identities(args)
        return await table[(args.cmd, args.action)](args)


async def amain(auth, argv: list[str] | None = None, *, out=None, err=None) -> int:
    """Run one command inside a running event loop (tests, or an app that already has one)."""
    out = out or sys.stdout
    err = err or (sys.stderr if out is sys.stdout else out)
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0)
    try:
        await Cli(auth, out).dispatch(args)
    except CliError as e:
        print(f"error: {e}", file=err)
        return 1
    return 0


def main(auth, argv: list[str] | None = None, *, out=None) -> int:
    """Run one command. Returns the exit status (0 ok, 1 refused, 2 usage)."""
    return asyncio.run(amain(auth, argv, out=out))


def run(auth, argv: list[str] | None = None) -> None:
    """For `python -m app.auth_cli`: run and exit."""
    raise SystemExit(main(auth, argv))
