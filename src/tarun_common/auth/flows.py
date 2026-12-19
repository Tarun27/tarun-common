"""The sign-in, link and re-check logic (design §3.2, §4). Each function runs inside the
caller's transaction and returns a `Result`; the HTTP layer turns it into a response. Mail to
send after the response is collected in `mails`; nothing here talks to the network."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import sqlalchemy as sa

from . import audit, limits, rules, sessions, store
from .crypto import new_token, sha256_hex
from .resend import NOTICE, OutMail

NEXT_DEFAULT = "/"


@dataclass
class Ctx:
    """What we know of the request: a hash of the IP, a browser family, never raw values."""

    ip: str
    ip_hash: str
    ua_hint: str


@dataclass
class Result:
    kind: str  # session | pending | refused | linked | noop | reauthed
    reason: str | None = None
    token: str | None = None
    user_kind: str = "regular"
    created_at: datetime | None = None
    next_path: str = NEXT_DEFAULT
    mails: list[OutMail] = field(default_factory=list)
    user_id: Any = None


# ── mail ────────────────────────────────────────────────────────────────────────


async def queue_notice(a, conn, user, subject: str, text: str, mails: list[OutMail]) -> None:
    """A security notice to the user's contact address, if they have one and a budget remains.
    Demo users never get mail. The text never carries data."""
    if a.mailer is None or user is None or user.kind == "demo" or not user.contact_email:
        return
    if await a.mailer.reserve(conn, NOTICE):
        mails.append(OutMail(user.contact_email, f"{a.cfg.app_name}: {subject}", text))


# ── sessions ────────────────────────────────────────────────────────────────────


async def open_session(
    a, conn, user, method: str, ctx: Ctx, now: datetime, mails: list[OutMail], *, notify=True
) -> tuple[str, datetime]:
    """Create a session for a sign-in: audit, last_sign_in_at, new-device notice (Tier H)."""
    t = a.tables
    pol = sessions.policy_for(a.cfg, user.kind)
    returning = False
    seen = True
    if notify and pol.new_device_notice and user.kind != "demo":
        q = sa.select(sa.func.count()).where(
            t.audit.c.user_id == user.id, t.audit.c.event == "signin"
        )
        returning = (await conn.execute(q)).scalar_one() > 0
        seen = await audit.seen_device(conn, t, now, user.id, ctx.ip_hash, ctx.ua_hint)
    token, info = await sessions.create(
        conn, t, a.cfg, user.id, user.kind, method, now, ip_hash=ctx.ip_hash, ua_hint=ctx.ua_hint
    )
    await conn.execute(
        sa.update(t.users).where(t.users.c.id == user.id).values(last_sign_in_at=now)
    )
    await audit.record(
        conn, t, now, user.id, "signin", method=method, ip_hash=ctx.ip_hash, ua_hint=ctx.ua_hint
    )
    await audit.purge(conn, t, now, a.cfg.limits.audit_retention)
    if returning and not seen:
        await queue_notice(
            a,
            conn,
            user,
            "new sign-in",
            f"Your {a.cfg.app_name} account was just signed in to from a new browser or network. "
            "If this wasn't you, open Settings and sign out other sessions.",
            mails,
        )
    return token, info.created_at


async def session_result(
    a, conn, user, method: str, ctx: Ctx, now: datetime, next_path: str, mails: list[OutMail]
) -> Result:
    token, created = await open_session(a, conn, user, method, ctx, now, mails)
    return Result(
        "session",
        token=token,
        user_kind=user.kind,
        created_at=created,
        next_path=next_path,
        mails=mails,
        user_id=user.id,
    )


# ── sign-in ─────────────────────────────────────────────────────────────────────


def _identity_specs(proof: rules.Proof, raw_email: str | None, login: str | None, kinds) -> list:
    out = []
    for k in kinds:
        if k == "google":
            out.append(
                dict(
                    provider="google",
                    subject=proof.subject,
                    email=raw_email,
                    email_verified=proof.email_verified,
                    verified_via=None,
                    provider_login=None,
                )
            )
        elif k == "github":
            out.append(
                dict(
                    provider="github",
                    subject=proof.subject,
                    email=raw_email,
                    email_verified=bool(proof.email),
                    verified_via=None,
                    provider_login=login,
                )
            )
        else:  # email:code / email:google
            via = k.split(":", 1)[1]
            addr = proof.email if proof.provider == "email" else rules.canonical_email(raw_email)
            out.append(
                dict(
                    provider="email",
                    subject=addr,
                    email=raw_email,
                    email_verified=True,
                    verified_via=via,
                    provider_login=None,
                )
            )
    return out


async def complete_signin(
    a,
    conn,
    proof: rules.Proof,
    raw_email: str | None,
    ctx: Ctx,
    now: datetime,
    next_path: str,
    binding_hash: str,
    *,
    login: str | None = None,
) -> Result:
    """Apply §3.2 to a proof the caller has already validated. `binding_hash` keys the pending
    sign-up challenge for a new account."""
    t = a.tables
    owner = await store.get_identity(conn, t, proof.provider, proof.subject)
    email_user = None
    if proof.email:
        email_user = await store.email_identity_user(conn, t, proof.email)
    d = rules.decide_signin(proof, rules.SigninState(owner.user_id if owner else None, email_user))
    mails: list[OutMail] = []
    if d.action == "refuse":
        return Result("refused", reason=d.reason)
    if d.action in {"signin", "auto_link"}:
        user = await store.get_user(conn, t, d.user)
        if user is None or user.status != "active":
            return Result("refused", reason="disabled")
        if d.action == "auto_link":
            await store.add_identity(
                conn, t, now, user.id, proof.provider, proof.subject,
                email=raw_email, email_verified=proof.email_verified, provider_login=login,
            )  # fmt: skip
            await audit.record(
                conn, t, now, user.id, "identity.linked", method=proof.provider,
                ip_hash=ctx.ip_hash, ua_hint=ctx.ua_hint,
                detail={"how": "auto", "email": rules.mask_email(raw_email)},
            )  # fmt: skip
            await queue_notice(
                a, conn, user, "sign-in method added",
                f"Google was linked to your {a.cfg.app_name} account because you proved you "
                "control the same email. If this wasn't you, contact the site owner.",
                mails,
            )  # fmt: skip
        elif owner is not None:
            await store.touch_identity(conn, t, owner.id, now, raw_email)
        return await session_result(a, conn, user, proof.provider, ctx, now, next_path, mails)
    # new account: park the proof until the welcome page is submitted
    specs = _identity_specs(proof, raw_email, login, d.identities)
    pending = {"identities": specs, "contact_email": raw_email}
    await store.delete_binding(conn, t, binding_hash)
    await store.put_challenge(
        conn, t, now,
        binding_hash=binding_hash, kind="pending_signup", intent="signin",
        provider=proof.provider, pending=pending, next_path=next_path, ip_hash=ctx.ip_hash,
        expires_at=now + a.cfg.limits.pending_ttl,
    )  # fmt: skip
    return Result("pending", next_path=next_path)


async def create_account(
    a, conn, pending_row, handle: str | None, ctx: Ctx, now: datetime
) -> Result:
    """The welcome POST (§4.5). A race with a second browser signs into the winner's account."""
    t, cfg = a.tables, a.cfg
    await store.lock(conn, "auth:signup")
    data = pending_row.pending
    for spec in data["identities"]:  # lost the race: the identity exists now
        owner = await store.get_identity(conn, t, spec["provider"], spec["subject"])
        if owner:
            user = await store.get_user(conn, t, owner.user_id)
            await store.delete_challenge(conn, t, pending_row.id)
            if user.status != "active":
                return Result("refused", reason="disabled")
            return await session_result(
                a, conn, user, spec["provider"], ctx, now, pending_row.next_path or "/", []
            )
    if cfg.registration == "closed":
        await store.delete_challenge(conn, t, pending_row.id)
        return Result("refused", reason="closed")
    if cfg.max_users is not None and await store.count_real_users(conn, t) >= cfg.max_users:
        await store.delete_challenge(conn, t, pending_row.id)
        return Result("refused", reason="full")
    chosen = (handle or "").strip().lower()
    if chosen:
        bad = rules.validate_handle(chosen)
        if bad:
            return Result("refused", reason=bad)
        if await store.handle_taken(conn, t, chosen):
            return Result("refused", reason="handle_taken")
    else:
        chosen = rules.default_handle()
        while await store.handle_taken(conn, t, chosen):
            chosen = rules.default_handle()
    user_id = await store.insert_user(
        conn, t, username=chosen, kind="regular", status="active", is_admin=False,
        contact_email=data.get("contact_email"), consented_at=now,
        consent_version=cfg.consent_version, created_at=now, last_sign_in_at=now,
    )  # fmt: skip
    for spec in data["identities"]:
        await store.add_identity(conn, t, now, user_id, **spec)
    await audit.record(
        conn, t, now, user_id, "signup", method=pending_row.provider, ip_hash=ctx.ip_hash,
        ua_hint=ctx.ua_hint,
    )  # fmt: skip
    await store.delete_challenge(conn, t, pending_row.id)
    if a.hooks.set_rls_user:
        await a.hooks.set_rls_user(conn, user_id)
    if a.hooks.on_user_created:
        await a.hooks.on_user_created(conn, user_id)
    user = await store.get_user(conn, t, user_id)
    method = pending_row.provider
    return await session_result(a, conn, user, method, ctx, now, pending_row.next_path or "/", [])


# ── linking, while signed in ────────────────────────────────────────────────────


async def link_oauth(
    a, conn, user, proof: rules.Proof, raw_email: str | None, ctx: Ctx, now: datetime,
    login: str | None,
) -> Result:  # fmt: skip
    t = a.tables
    owner = await store.get_identity(conn, t, proof.provider, proof.subject)
    email_user = await store.email_identity_user(conn, t, proof.email) if proof.email else None
    d = rules.decide_link_oauth(
        proof, rules.SigninState(owner.user_id if owner else None, email_user), user.id
    )
    if d.action == "refuse":
        return Result("refused", reason=d.reason)
    if d.action == "noop":
        return Result("noop")
    await store.add_identity(
        conn, t, now, user.id, proof.provider, proof.subject, email=raw_email,
        email_verified=proof.email_verified, provider_login=login,
    )  # fmt: skip
    if d.also_email:
        addr = rules.canonical_email(raw_email)
        await store.add_identity(
            conn, t, now, user.id, "email", addr, email=raw_email, email_verified=True,
            verified_via="google",
        )  # fmt: skip
    await audit.record(
        conn, t, now, user.id, "identity.linked", method=proof.provider, ip_hash=ctx.ip_hash,
        ua_hint=ctx.ua_hint, detail={"how": "user", "email": rules.mask_email(raw_email)},
    )  # fmt: skip
    mails: list[OutMail] = []
    await queue_notice(
        a, conn, user, "sign-in method added",
        f"A sign-in method was added to your {a.cfg.app_name} account. "
        "If this wasn't you, open Settings and sign out other sessions.",
        mails,
    )  # fmt: skip
    return Result("linked", mails=mails)


async def link_email(a, conn, user, canonical: str, raw: str, ctx: Ctx, now: datetime) -> Result:
    """Add an email after its code was verified (§3.2: refusal only now, never earlier)."""
    t = a.tables
    holder = await store.email_identity_user(conn, t, canonical)
    d = rules.decide_link_email(rules.SigninState(None, holder), user.id)
    if d.action == "refuse":
        return Result("refused", reason=d.reason)
    if d.action == "noop":
        return Result("noop")
    await store.add_identity(
        conn, t, now, user.id, "email", canonical, email=raw, email_verified=True,
        verified_via="code",
    )  # fmt: skip
    await audit.record(
        conn, t, now, user.id, "email.added", method="email", ip_hash=ctx.ip_hash,
        ua_hint=ctx.ua_hint, detail={"email": rules.mask_email(raw)},
    )  # fmt: skip
    mails: list[OutMail] = []
    await queue_notice(
        a, conn, user, "sign-in method added",
        f"An email address was added to your {a.cfg.app_name} account. "
        "If this wasn't you, open Settings and sign out other sessions.",
        mails,
    )  # fmt: skip
    return Result("linked", mails=mails)


async def remove_method(a, conn, user_id, identity_id, session_id: str, ctx: Ctx, now: datetime):
    """Remove one sign-in method. Returns (ok, reason, mails)."""
    t = a.tables
    user = await store.get_user_for_update(conn, t, user_id)  # serialises concurrent removals
    ids = await store.identities_for(conn, t, user_id)
    target = next((i for i in ids if i.id == identity_id), None)
    if target is None:
        return False, "not_found", []
    if len(ids) <= 1:
        return False, "last_method", []
    rest = [i for i in ids if i.id != identity_id]
    if user.contact_email and not any(
        i.email_verified and i.email and i.email.lower() == user.contact_email.lower() for i in rest
    ):
        return False, "contact_email_in_use", []
    await store.delete_identity(conn, t, identity_id)
    await sessions.revoke_all(conn, t, user_id, except_id=session_id)
    await audit.record(
        conn, t, now, user_id, "identity.removed", method=target.provider,
        ip_hash=ctx.ip_hash, ua_hint=ctx.ua_hint, detail={"email": rules.mask_email(target.email)},
    )  # fmt: skip
    mails: list[OutMail] = []
    await queue_notice(
        a, conn, user, "sign-in method removed",
        f"A sign-in method was removed from your {a.cfg.app_name} account and your other "
        "sessions were signed out. If this wasn't you, contact the site owner.",
        mails,
    )  # fmt: skip
    return True, None, mails


# ── challenges ──────────────────────────────────────────────────────────────────


def new_flow() -> tuple[str, str]:
    """(cookie value, its hash)."""
    v = new_token()
    return v, sha256_hex(v)


async def start_oauth(
    a, conn, provider: str, intent: str, next_path: str, ctx: Ctx, now: datetime,
    old_binding: str | None, *, user_id=None, identity_id=None,
) -> tuple[str, str] | None:  # fmt: skip
    """Insert the OAuth challenge. Returns (provider URL, flow cookie value), or None when the
    per-IP start limit is hit."""
    t, cfg = a.tables, a.cfg
    ip_key = a.key("oauth-ip", ctx.ip)
    if not await limits.allow(conn, t, "oauth_start", ip_key, cfg.limits.oauth_start_ip, now):
        return None
    await store.purge_challenges(conn, t, now)
    if old_binding:
        await store.delete_binding(conn, t, sha256_hex(old_binding))
    state, nonce, verifier = new_token(), new_token(), new_token()
    cookie, binding_hash = new_flow()
    await store.put_challenge(
        conn, t, now, binding_hash=binding_hash, kind="oauth", intent=intent, provider=provider,
        user_id=user_id, state_hash=sha256_hex(state),
        nonce_hash=sha256_hex(nonce) if provider == "google" else None, code_verifier=verifier,
        pending={"identity_id": str(identity_id)} if identity_id else None,
        next_path=next_path, ip_hash=ctx.ip_hash, expires_at=now + cfg.limits.oauth_ttl,
    )  # fmt: skip
    redirect_uri = cfg.url(f"/{provider}/callback")
    if provider == "google":
        url = a.google_client.authorization_url(redirect_uri, state, nonce, verifier)
    else:
        url = a.github_client.authorization_url(redirect_uri, state, verifier)
    return url, cookie


async def take_oauth_challenge(a, conn, provider: str, state: str, flow_cookie: str | None, now):
    """Find the challenge for a callback, check it and delete it (single use). Returns the row,
    or a refusal reason string."""
    t = a.tables
    row = await store.challenge_by_state(conn, t, sha256_hex(state or ""))
    if row is None:
        return "bad_state"
    if not flow_cookie or not _same(sha256_hex(flow_cookie), row.binding_hash):
        return "bad_state"  # another browser's flow: leave the row for its owner
    await store.delete_challenge(conn, t, row.id)
    if now >= row.expires_at or row.provider != provider:
        return "bad_state"
    return row


def _same(a: str, b: str) -> bool:
    import hmac

    return hmac.compare_digest(a.encode(), b.encode())


def json_default(o: Any):
    if isinstance(o, uuid.UUID | datetime):
        return str(o)
    raise TypeError


def dumps(o: Any) -> str:
    return json.dumps(o, default=json_default)
