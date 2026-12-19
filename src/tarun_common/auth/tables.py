"""The auth tables (design §3.1), as SQLAlchemy Core tables on the app's own MetaData.

`auth_tables(metadata, users_table)` adds them next to the app's models, so Alembic
autogenerate sees them. The app's users table needs the columns from `user_auth_columns()`
(or the `UserAuthColumns` declarative mixin). Names and columns are the same in every app, so
one export script and one identity-provider import work everywhere.

Postgres only (jsonb, advisory locks). Ids are UUIDs.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

PROVIDERS = ("google", "github", "email")
CHALLENGE_KINDS = ("oauth", "email_code", "pending_signup", "admin_link")
INTENTS = ("signin", "link", "reauth")
SOURCES = ("admin", "payment", "promo")
SESSION_METHODS = ("google", "github", "email", "demo", "local", "admin_link", "password")
TABLE_NAMES = (
    "auth_identities",
    "auth_sessions",
    "auth_challenges",
    "auth_rate_events",
    "auth_entitlements",
    "auth_audit_log",
)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def user_auth_columns() -> list[Any]:
    """Columns (and checks) the app's `users` table needs. Splat into `sa.Table(...)`."""
    tz = sa.DateTime(timezone=True)
    return [
        sa.Column("username", sa.Text, nullable=False, unique=True),
        sa.Column("display_name", sa.Text),
        sa.Column("kind", sa.Text, nullable=False, server_default="regular"),
        sa.Column("status", sa.Text, nullable=False, server_default="active"),
        sa.Column("is_admin", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("contact_email", sa.Text),
        sa.Column("consented_at", tz),
        sa.Column("consent_version", sa.Text),
        sa.Column("created_at", tz, nullable=False, server_default=sa.func.now()),
        sa.Column("last_sign_in_at", tz),
        sa.CheckConstraint(_in("kind", ("regular", "demo")), name="users_kind_check"),
        sa.CheckConstraint(_in("status", ("active", "disabled")), name="users_status_check"),
    ]


class UserAuthColumns:
    """Declarative mixin with the same columns (without the CHECKs; add them in a migration)."""

    username: Mapped[str] = mapped_column(sa.Text, unique=True)
    display_name: Mapped[str | None] = mapped_column(sa.Text, nullable=True)
    kind: Mapped[str] = mapped_column(sa.Text, server_default="regular")
    status: Mapped[str] = mapped_column(sa.Text, server_default="active")
    is_admin: Mapped[bool] = mapped_column(sa.Boolean, server_default=sa.false())
    contact_email: Mapped[str | None] = mapped_column(sa.Text, nullable=True)
    consented_at: Mapped[Any] = mapped_column(sa.DateTime(timezone=True), nullable=True)
    consent_version: Mapped[str | None] = mapped_column(sa.Text, nullable=True)
    created_at: Mapped[Any] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.func.now()
    )
    last_sign_in_at: Mapped[Any] = mapped_column(sa.DateTime(timezone=True), nullable=True)


@dataclass(frozen=True)
class AuthTables:
    users: sa.Table
    identities: sa.Table
    sessions: sa.Table
    challenges: sa.Table
    rate_events: sa.Table
    entitlements: sa.Table
    audit: sa.Table

    def own(self) -> list[sa.Table]:
        return [
            self.identities,
            self.sessions,
            self.challenges,
            self.rate_events,
            self.entitlements,
            self.audit,
        ]


def auth_tables(metadata: sa.MetaData, users_table: sa.Table) -> AuthTables:
    """Define (or return, if already defined) the auth tables on `metadata`."""
    if "auth_identities" in metadata.tables:
        t = metadata.tables
        return AuthTables(
            users_table,
            t["auth_identities"],
            t["auth_sessions"],
            t["auth_challenges"],
            t["auth_rate_events"],
            t["auth_entitlements"],
            t["auth_audit_log"],
        )
    missing = {"username", "kind", "status", "is_admin", "contact_email", "created_at"} - set(
        users_table.c.keys()
    )
    if missing:
        raise ValueError(f"users table lacks auth columns: {sorted(missing)}")
    tz = sa.DateTime(timezone=True)
    uid = lambda: sa.ForeignKey(users_table.c.id, ondelete="CASCADE")  # noqa: E731
    cascade_uuid = sa.Uuid

    identities = sa.Table(
        "auth_identities",
        metadata,
        sa.Column("id", cascade_uuid, primary_key=True, default=uuid.uuid4),
        sa.Column("user_id", cascade_uuid, uid(), nullable=False),
        sa.Column("provider", sa.Text, nullable=False),
        sa.Column("subject", sa.Text, nullable=False),
        sa.Column("email", sa.Text),
        sa.Column("email_verified", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("verified_via", sa.Text),
        sa.Column("provider_login", sa.Text),
        sa.Column("created_at", tz, nullable=False),
        sa.Column("last_used_at", tz),
        sa.UniqueConstraint("provider", "subject", name="auth_identities_provider_subject_key"),
        sa.CheckConstraint(_in("provider", PROVIDERS), name="auth_identities_provider_check"),
        sa.Index("auth_identities_user_id_idx", "user_id"),
    )
    sessions = sa.Table(
        "auth_sessions",
        metadata,
        sa.Column("id", sa.Text, primary_key=True),
        sa.Column("user_id", cascade_uuid, uid(), nullable=False),
        sa.Column("created_at", tz, nullable=False),
        sa.Column("expires_at", tz, nullable=False),
        sa.Column("authenticated_at", tz, nullable=False),
        sa.Column("last_seen_at", tz, nullable=False),
        sa.Column("method", sa.Text, nullable=False),
        sa.Column("ua_hint", sa.Text),
        sa.Column("ip_hash", sa.Text),
        sa.CheckConstraint(_in("method", SESSION_METHODS), name="auth_sessions_method_check"),
        sa.Index("auth_sessions_user_id_idx", "user_id"),
    )
    challenges = sa.Table(
        "auth_challenges",
        metadata,
        sa.Column("id", cascade_uuid, primary_key=True, default=uuid.uuid4),
        sa.Column("binding_hash", sa.Text, nullable=False, unique=True),
        sa.Column("kind", sa.Text, nullable=False),
        sa.Column("intent", sa.Text, nullable=False, server_default="signin"),
        sa.Column("provider", sa.Text),
        sa.Column("user_id", cascade_uuid, uid()),
        sa.Column("state_hash", sa.Text),
        sa.Column("nonce_hash", sa.Text),
        sa.Column("code_verifier", sa.Text),
        sa.Column("email", sa.Text),
        sa.Column("email_canonical", sa.Text),
        sa.Column("code_hmac", sa.Text),
        sa.Column("attempts", sa.Integer, nullable=False, server_default="0"),
        sa.Column("pending", JSONB),
        sa.Column("next_path", sa.Text),
        sa.Column("ip_hash", sa.Text),
        sa.Column("created_at", tz, nullable=False),
        sa.Column("expires_at", tz, nullable=False),
        sa.CheckConstraint(_in("kind", CHALLENGE_KINDS), name="auth_challenges_kind_check"),
        sa.CheckConstraint(_in("intent", INTENTS), name="auth_challenges_intent_check"),
        sa.Index("auth_challenges_state_hash_idx", "state_hash"),
        sa.Index("auth_challenges_expires_idx", "expires_at"),
    )
    rate_events = sa.Table(
        "auth_rate_events",
        metadata,
        sa.Column("id", sa.BigInteger, sa.Identity(), primary_key=True),
        sa.Column("bucket", sa.Text, nullable=False),
        sa.Column("key_hash", sa.Text, nullable=False),
        sa.Column("created_at", tz, nullable=False),
        sa.Index("auth_rate_events_lookup_idx", "bucket", "key_hash", "created_at"),
    )
    entitlements = sa.Table(
        "auth_entitlements",
        metadata,
        sa.Column("id", cascade_uuid, primary_key=True, default=uuid.uuid4),
        sa.Column("user_id", cascade_uuid, uid(), nullable=False),
        sa.Column("feature", sa.Text, nullable=False),
        sa.Column("source", sa.Text, nullable=False),
        sa.Column("external_ref", sa.Text),
        sa.Column("granted_by", sa.Text),
        sa.Column("note", sa.Text),
        sa.Column("granted_at", tz, nullable=False),
        sa.Column("expires_at", tz),
        sa.Column("revoked_at", tz),
        sa.CheckConstraint(_in("source", SOURCES), name="auth_entitlements_source_check"),
        sa.Index(
            "auth_entitlements_active_uq",
            "user_id",
            "feature",
            "source",
            unique=True,
            postgresql_where=sa.text("revoked_at IS NULL"),
        ),
        sa.Index(
            "auth_entitlements_ref_uq",
            "source",
            "external_ref",
            unique=True,
            postgresql_where=sa.text("external_ref IS NOT NULL AND revoked_at IS NULL"),
        ),
    )
    audit = sa.Table(
        "auth_audit_log",
        metadata,
        sa.Column("id", sa.BigInteger, sa.Identity(), primary_key=True),
        sa.Column("user_id", cascade_uuid),  # a plain value, no FK: survives for tombstones
        sa.Column("event", sa.Text, nullable=False),
        sa.Column("actor", sa.Text, nullable=False, server_default="user"),
        sa.Column("method", sa.Text),
        sa.Column("ip_hash", sa.Text),
        sa.Column("ua_hint", sa.Text),
        sa.Column("detail", JSONB),
        sa.Column("created_at", tz, nullable=False),
        sa.Index("auth_audit_user_idx", "user_id", "created_at"),
    )
    return AuthTables(
        users_table, identities, sessions, challenges, rate_events, entitlements, audit
    )


def create_auth_tables(bind: Any, tables: AuthTables) -> None:
    """Create the auth tables if missing. `bind` is a *sync* Connection, e.g. Alembic's
    `op.get_bind()` inside `upgrade()`, or `conn.run_sync(lambda c: create_auth_tables(c, t))`."""
    tables.users.metadata.create_all(bind, tables=tables.own(), checkfirst=True)


def drop_auth_tables(bind: Any, tables: AuthTables) -> None:
    """For a migration's `downgrade()`: drops only the auth tables."""
    tables.users.metadata.drop_all(bind, tables=tables.own(), checkfirst=True)
