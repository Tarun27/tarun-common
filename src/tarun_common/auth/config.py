"""Auth configuration: tier presets, provider settings, limits and startup validation.

Pure stdlib: importing this module loads no third-party package. `AuthConfig.validate()` is
what refuses to start in production with a missing or placeholder secret (design §14 I3), and
what refuses local mode anywhere but loopback (design §4.10, D10).
"""

from __future__ import annotations

import enum
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import urlsplit

Mode = Literal["public", "local"]
Registration = Literal["open", "closed"]

PLACEHOLDER_WORDS = ("changeme", "placeholder", "example", "your-", "your_", "xxxx", "todo")
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
COOKIE_PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{1,23}$")


class AuthConfigError(RuntimeError):
    """The configuration is unsafe or incomplete; the app must not start with it."""


class Tier(enum.Enum):
    STANDARD = "S"  # notebook, SDE Prep
    HIGH = "H"  # IRA, Vitals, ITR


@dataclass(frozen=True)
class SessionPolicy:
    idle: timedelta
    absolute: timedelta
    slide_after: timedelta  # Tier H/demo: slide when last slide was older than this
    slide_when_remaining_under: timedelta | None  # Tier S: slide when idle time left is under this
    recent_window: timedelta  # "recent sign-in" for sensitive actions
    persistent_cookie: bool  # False: no Max-Age, ends with the browser
    new_device_notice: bool
    activity_visible: bool


TIER_POLICIES: dict[Tier, SessionPolicy] = {
    Tier.STANDARD: SessionPolicy(
        idle=timedelta(days=30),
        absolute=timedelta(days=365),
        slide_after=timedelta(0),
        slide_when_remaining_under=timedelta(days=15),
        recent_window=timedelta(minutes=10),
        persistent_cookie=True,
        new_device_notice=False,
        activity_visible=False,
    ),
    Tier.HIGH: SessionPolicy(
        idle=timedelta(minutes=30),
        absolute=timedelta(hours=12),
        slide_after=timedelta(minutes=5),
        slide_when_remaining_under=None,
        recent_window=timedelta(minutes=5),
        persistent_cookie=False,
        new_device_notice=True,
        activity_visible=True,
    ),
}
DEMO_POLICY = SessionPolicy(
    idle=timedelta(minutes=30),
    absolute=timedelta(hours=2),
    slide_after=timedelta(minutes=5),
    slide_when_remaining_under=None,
    recent_window=timedelta(minutes=5),
    persistent_cookie=False,
    new_device_notice=False,
    activity_visible=False,
)


@dataclass(frozen=True)
class GoogleConfig:
    client_id: str
    client_secret: str
    transport: Any = None  # an httpx transport; FakeGoogle plugs in here


@dataclass(frozen=True)
class GitHubConfig:
    client_id: str
    client_secret: str
    transport: Any = None


@dataclass(frozen=True)
class EmailConfig:
    api_key: str
    from_addr: str
    daily_budget: int = 10
    notice_share: float = 0.2
    api_base: str = "https://api.resend.com"
    transport: Any = None  # FakeResend plugs in here


@dataclass(frozen=True)
class DemoConfig:
    enabled: bool = False
    max_live: int = 30
    per_ip_per_hour: int = 5
    home_path: str = "/"


@dataclass(frozen=True)
class Branding:
    accent: str = "#2255cc"
    logo_path: str | None = None  # a same-origin path to an image, or None
    terms_url: str = "/terms"
    privacy_url: str = "/privacy"


@dataclass(frozen=True)
class Limits:
    """Design §5.2. Every number is a default an app may override."""

    code_ttl: timedelta = timedelta(minutes=10)
    pending_ttl: timedelta = timedelta(minutes=15)
    oauth_ttl: timedelta = timedelta(minutes=10)
    send_addr: tuple[tuple[int, int], ...] = ((1, 60), (5, 3600), (10, 86400))  # (count, seconds)
    send_ip: tuple[tuple[int, int], ...] = ((10, 3600), (30, 86400))
    code_attempts: int = 5
    fail_addr: tuple[tuple[int, int], ...] = ((10, 86400), (30, 30 * 86400))
    fail_ip: tuple[tuple[int, int], ...] = ((20, 3600),)
    oauth_start_ip: tuple[tuple[int, int], ...] = ((30, 3600),)
    export_per_day: int = 3
    admin_cooling_off: timedelta = timedelta(hours=72)
    signin_link_ttl: timedelta = timedelta(minutes=5)
    audit_retention: timedelta = timedelta(days=365)
    rate_retention: timedelta = timedelta(days=31)


def utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class AuthConfig:
    app_name: str
    public_origin: str
    tier: Tier
    cookie_prefix: str
    api_prefix: str = "/api/v1/auth"
    mode: Mode = "public"
    google: GoogleConfig | None = None
    github: GitHubConfig | None = None
    email: EmailConfig | None = None
    hmac_key: str | bytes = ""
    registration: Registration = "open"
    max_users: int | None = None  # real accounts (demo excluded); None = no cap
    entitlement_keys: frozenset[str] = frozenset()
    demo: DemoConfig = field(default_factory=DemoConfig)
    branding: Branding = field(default_factory=Branding)
    limits: Limits = field(default_factory=Limits)
    environment: str = "development"
    bind_host: str = "127.0.0.1"
    consent_version: str = "1"
    local_handle: str = "owner"
    # Paths (relative to nothing: absolute) where a multipart upload is accepted by the CSRF layer.
    upload_paths: tuple[str, ...] = ()
    clock: Callable[[], datetime] = utcnow

    # ── derived ────────────────────────────────────────────────────────────
    @property
    def origin_parts(self):
        return urlsplit(self.public_origin)

    @property
    def host(self) -> str:
        return self.origin_parts.netloc

    @property
    def secure(self) -> bool:
        return self.origin_parts.scheme == "https"

    @property
    def policy(self) -> SessionPolicy:
        return TIER_POLICIES[self.tier]

    @property
    def key_bytes(self) -> bytes:
        k = self.hmac_key
        return k if isinstance(k, bytes) else k.encode()

    @property
    def session_cookie(self) -> str:
        return f"{'__Host-' if self.secure else ''}{self.cookie_prefix}_session"

    @property
    def flow_cookie(self) -> str:
        return f"{'__Host-' if self.secure else ''}{self.cookie_prefix}_flow"

    def url(self, path: str) -> str:
        """An absolute URL under the auth prefix, always built from PUBLIC_ORIGIN."""
        return f"{self.public_origin.rstrip('/')}{self.api_prefix}{path}"

    @property
    def production(self) -> bool:
        return self.environment.lower() in {"production", "prod"}

    def methods(self) -> list[str]:
        out = []
        if self.google:
            out.append("google")
        if self.github:
            out.append("github")
        if self.email:
            out.append("email")
        return out

    # ── validation ─────────────────────────────────────────────────────────
    def validate(self) -> None:
        if not COOKIE_PREFIX_RE.match(self.cookie_prefix):
            raise AuthConfigError("cookie_prefix must be lowercase letters, digits and _")
        if not self.api_prefix.startswith("/") or self.api_prefix.endswith("/"):
            raise AuthConfigError("api_prefix must start with / and not end with /")
        parts = self.origin_parts
        if parts.scheme not in {"http", "https"} or not parts.netloc or parts.path not in {"", "/"}:
            raise AuthConfigError("public_origin must be an origin like https://app.example.com")
        if self.mode == "local":
            self._validate_local()
        else:
            if self.production and not self.secure:
                raise AuthConfigError("production needs an https public_origin")
            if not self.methods():
                raise AuthConfigError("public mode needs at least one sign-in method")
        weak_key = len(self.key_bytes) < 32 or _placeholder(
            self.key_bytes.decode("latin-1"), secret=True
        )
        if weak_key and (self.production or not self.key_bytes):
            raise AuthConfigError("AUTH_HMAC_KEY missing, short (<32 bytes) or a placeholder")
        if self.production and self.mode == "public":
            for name, cfg in (("google", self.google), ("github", self.github)):
                if cfg and (
                    _placeholder(cfg.client_id) or _placeholder(cfg.client_secret, secret=True)
                ):
                    raise AuthConfigError(f"{name} client id/secret missing or a placeholder")
            if self.email and (
                _placeholder(self.email.api_key, secret=True) or not self.email.from_addr
            ):
                raise AuthConfigError("Resend API key or from address missing or a placeholder")
        if self.registration not in {"open", "closed"}:
            raise AuthConfigError("registration must be 'open' or 'closed'")

    def _validate_local(self) -> None:
        if self.production:
            raise AuthConfigError("AUTH_MODE=local is refused when ENVIRONMENT=production")
        parts = self.origin_parts
        if parts.scheme != "http" or (parts.hostname or "") not in {"localhost", "127.0.0.1"}:
            raise AuthConfigError("AUTH_MODE=local needs PUBLIC_ORIGIN on localhost or 127.0.0.1")
        if self.bind_host not in {"127.0.0.1", "localhost", "::1"}:
            raise AuthConfigError("AUTH_MODE=local needs a loopback bind address")
        if not re.fullmatch(r"[a-z0-9_-]{3,32}", self.local_handle):
            raise AuthConfigError("local_handle is not a valid handle")


def _placeholder(value: str, *, secret: bool = False) -> bool:
    v = (value or "").strip().lower()
    if not v:
        return True
    return any(w in v for w in PLACEHOLDER_WORDS) if secret or len(v) < 8 else False
