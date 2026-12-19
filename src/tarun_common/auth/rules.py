"""The linking rules and the small pure helpers around them (design §3.2).

Pure functions on plain values: no database, no network, no clock, no imports beyond the
standard library. The notebook ports these to TypeScript (`rules.ts`) and both test suites run
`vectors/linking.json`, so the two cannot drift. A rule change means a new tag and both suites
updated.

The caller looks up the state (who owns this (provider, subject); who holds this address as an
email identity) and passes it in; these functions only decide. Emails given to the deciders are
already canonical (`canonical_email`).
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field

HANDLE_RE = re.compile(r"^[a-z0-9_-]{3,32}$")
RESERVED_HANDLES = frozenset({"admin", "demo", "owner", "support", "root", "system"})
GMAIL_DOMAINS = frozenset({"gmail.com", "googlemail.com"})
MAX_EMAIL = 254
_B32 = "abcdefghijklmnopqrstuvwxyz234567"

# Refusal reasons (stable strings; the pages map each to a fixed message).
EMAIL_HAS_ACCOUNT = "email_has_account"
GOOGLE_UNVERIFIED = "google_email_unverified"
GITHUB_NO_EMAIL = "github_no_verified_email"
IDENTITY_OTHER_ACCOUNT = "identity_belongs_to_other"
EMAIL_OTHER_ACCOUNT = "email_belongs_to_other"


def canonical_email(raw: str) -> str | None:
    """Trim and lowercase. For gmail.com and googlemail.com only: drop dots and a `+tag` in the
    local part and write the domain as gmail.com (Google treats those as one mailbox, so it is
    safe there and nowhere else). Returns None for something that is not `local@domain`."""
    e = (raw or "").strip().lower()
    if not e or len(e) > MAX_EMAIL or e.count("@") != 1:
        return None
    local, domain = e.split("@")
    if not local or not domain or any(c.isspace() for c in e):
        return None
    if domain in GMAIL_DOMAINS:
        local = local.split("+", 1)[0].replace(".", "")
        if not local:
            return None
        domain = "gmail.com"
    return f"{local}@{domain}"


def check_email_syntax(raw: str) -> str | None:
    """The canonical address if `raw` passes the `email-validator` syntax check, else None."""
    from email_validator import EmailNotValidError, validate_email

    value = (raw or "").strip()
    if not value or len(value) > MAX_EMAIL:
        return None
    try:
        validate_email(value, check_deliverability=False)
    except EmailNotValidError:
        return None
    return canonical_email(value)


def google_authoritative(email: str | None, hd: str | None) -> bool:
    """Google is the mail host for this address: `@gmail.com`, or a Workspace account (`hd`)."""
    if not email:
        return False
    return email.strip().lower().endswith("@gmail.com") or bool(hd)


def mask_email(email: str | None) -> str:
    """`a***@example.com`; never the whole address."""
    if not email or "@" not in email:
        return "***"
    local, domain = email.rsplit("@", 1)
    return f"{local[:1]}***@{domain}"


def validate_handle(handle: str) -> str | None:
    """None if the handle is acceptable, else a reason code."""
    h = (handle or "").strip().lower()
    if not HANDLE_RE.match(h):
        return "handle_format"
    if h in RESERVED_HANDLES or h.startswith("demo-"):
        return "handle_reserved"
    return None


def default_handle() -> str:
    """`u-` plus 8 base32 characters, until the user picks one."""
    return "u-" + "".join(secrets.choice(_B32) for _ in range(8))


# ── sign-in ────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Proof:
    provider: str  # google | github | email
    subject: str
    email: str | None = None  # canonical; for github: the verified primary, else None
    email_verified: bool = False
    hd: str | None = None


@dataclass(frozen=True)
class SigninState:
    identity_user: str | None = None  # owner of (provider, subject)
    email_identity_user: str | None = None  # holder of an email identity for `proof.email`


@dataclass(frozen=True)
class Decision:
    action: str  # signin | auto_link | new_account | refuse
    user: str | None = None
    reason: str | None = None
    # new_account: identities to create, as "google", "github", "email:code", "email:google"
    identities: tuple[str, ...] = field(default_factory=tuple)


def decide_signin(proof: Proof, state: SigninState) -> Decision:
    """Rule 0 and the sign-in table of §3.2."""
    if state.identity_user:
        return Decision("signin", user=state.identity_user)
    if proof.provider == "email":
        return Decision("new_account", identities=("email:code",))
    if proof.provider == "google":
        return _google_signin(proof, state)
    if proof.provider == "github":
        if not proof.email:
            return Decision("refuse", reason=GITHUB_NO_EMAIL)
        if state.email_identity_user:
            return Decision("refuse", reason=EMAIL_HAS_ACCOUNT)
        return Decision("new_account", identities=("github",))
    raise ValueError(f"unknown provider {proof.provider!r}")


def _google_signin(proof: Proof, state: SigninState) -> Decision:
    if not proof.email or not proof.email_verified:
        return Decision("refuse", reason=GOOGLE_UNVERIFIED)
    if google_authoritative(proof.email, proof.hd):
        if state.email_identity_user:
            return Decision("auto_link", user=state.email_identity_user)
        return Decision("new_account", identities=("google", "email:google"))
    if state.email_identity_user:
        return Decision("refuse", reason=EMAIL_HAS_ACCOUNT)
    return Decision("new_account", identities=("google",))


# ── linking while signed in ────────────────────────────────────────────────────


@dataclass(frozen=True)
class LinkDecision:
    action: str  # attach | noop | refuse
    reason: str | None = None
    also_email: bool = False  # attach the authoritative Google address as an email identity too


def decide_link_oauth(proof: Proof, state: SigninState, current_user: str) -> LinkDecision:
    """Add Google or GitHub to the signed-in account."""
    if state.identity_user and state.identity_user != current_user:
        return LinkDecision("refuse", reason=IDENTITY_OTHER_ACCOUNT)
    if state.identity_user == current_user:
        return LinkDecision("noop")
    also = (
        proof.provider == "google"
        and bool(proof.email)
        and proof.email_verified
        and google_authoritative(proof.email, proof.hd)
        and state.email_identity_user is None
    )
    return LinkDecision("attach", also_email=also)


def decide_link_email(state: SigninState, current_user: str) -> LinkDecision:
    """Add an email, evaluated only after its code was verified."""
    if state.email_identity_user and state.email_identity_user != current_user:
        return LinkDecision("refuse", reason=EMAIL_OTHER_ACCOUNT)
    if state.email_identity_user == current_user:
        return LinkDecision("noop")
    return LinkDecision("attach")


# ── redirects ──────────────────────────────────────────────────────────────────


def safe_next(raw: str | None, origin: str) -> str:
    """A same-origin path to return to after sign-in, or "/". Refuses `//host`, `/\\host`,
    absolute URLs and control characters, and resolves the rest against `origin`."""
    from urllib.parse import urljoin, urlsplit

    if not raw or not raw.startswith("/") or raw.startswith("//") or "\\" in raw:
        return "/"
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        return "/"
    base = urlsplit(origin)
    joined = urlsplit(urljoin(origin, raw))
    if (joined.scheme, joined.netloc) != (base.scheme, base.netloc):
        return "/"
    return joined.path + (f"?{joined.query}" if joined.query else "")
