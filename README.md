# tarun-common

Small helpers shared by my apps, so each piece of logic lives in one place instead of a
copy per project. Each module stands alone.

| module | what | used by |
|---|---|---|
| `tarun_common.claude` | Claude model families → newest model, key checks, refusal fallback, friendly errors | Orange, Mango, SDE Prep, health-tracker, Resume Maker |
| `tarun_common.secrets` | Fernet secrets at rest: key checks, clear errors, Resume Maker's key derivation | Orange, Mango, SDE Prep, Resume Maker |
| `tarun_common.ai_fallback` | Free providers with fallback: Groq → OpenRouter → Gemini | Orange, IRA |
| `tarun_common.backup` | Admin backups: download a dump, load one (or a nightly snapshot) into a validation DB read-only, switch back | Orange, SDE Prep, IRA |
| `tarun_common.auth` | Passwordless sign-in for public FastAPI apps: Google, GitHub, email code; sessions, CSRF, entitlements, demo, admin CLI | public apps (IRA, ITR, Vitals, SDE Prep) |

Which apps use which module, and why each piece is shared, is tracked in
[shared-stack](https://github.com/Tarun27/shared-stack) (private) — the map across all apps.

**Library, not a service.** These are thin wrappers; as a service they'd add a network
hop, a port and a process that can be down. (Heavy shared things are services instead,
e.g. [transcriber](https://github.com/Tarun27/transcriber).)

**Nothing secret lives here, and nothing is stored.** Keys stay in each app, encrypted
where that app keeps them; functions take a key and return. Nothing logs a key, a prompt
or an answer.

## Install

Pin a tag, so a change here never reaches an app until it opts in:

```toml
# pyproject.toml
dependencies = ["tarun-common @ git+https://github.com/Tarun27/tarun-common@v0.6.1"]
```

```text
# requirements.txt
tarun-common @ git+https://github.com/Tarun27/tarun-common@v0.6.1
```

Python 3.11+. No required dependencies: `anthropic` is the app's own dependency and is
imported only when a function needs it.

## `tarun_common.claude`

The user picks a **family** (`haiku`, `sonnet`, `opus`, `fable`), never a version. Each
call runs on the family's newest model, looked up with the Models API (bills no tokens)
and cached for 6 hours per key, so a new release needs no code change.

```python
from tarun_common import claude

family = claude.family_of(stored_setting) or "haiku"  # legacy full ids map to a family
model = await claude.newest_model(api_key, family)  # cached; never raises on lookup
extra = claude.fallback_options(model)  # refusal fallback; {} on Haiku
create = client.beta.messages.create if extra else client.messages.create
response = await create(model=model, max_tokens=16000, messages=[...], **extra)
text = claude.text_of(response)

info = await claude.verify(api_key, family)  # Save in Settings: live, no tokens
info.id, info.display_name, info.efforts, info.structured_outputs
```

| function | |
|---|---|
| `family_of(stored, allowed=…)` | family a stored value names (a family, or a legacy `claude-<family>-…` id); `None` if neither |
| `newest_by_family(key, refresh=False, base_url=None)` | `{family: NewestModel}` for every family the key can see; raises SDK errors |
| `newest_model(key, family)` | model id to call; falls back to the family's known model if the lookup fails |
| `cached_model(key, family)` | last resolved id, no API call; `None` if not cached |
| `verify(key, family)` | always asks; returns `NewestModel` or raises `ClaudeError` |
| `seen(model_id)` / `supports_effort(model_id)` | what the last lookup said about a model |
| `fallback_options(model_or_family)` | `{"betas": […], "fallbacks": "default"}` or `{}`; needs `client.beta.messages.create` |
| `friendly_error(exc)` | SDK exception → `ClaudeError(message, status_code, kind)` |
| `text_of(response)` | the response's text blocks, joined |

Every lookup function has a `_sync` twin (`newest_by_family_sync`, `newest_model_sync`,
`verify_sync`) for apps on the synchronous SDK.

`ClaudeError.kind` is one of `auth`, `permission`, `not_found`, `rate_limit`,
`overloaded`, `connection`, `status`, `no_model`; `status_code` is a sensible default that
an app may map to its own.

### Testing an app that uses it

`tarun_common.claude_testing.fake_models(monkeypatch, [(id, released, display_name), …])`
replaces only the Models API listing; the cache, `refresh`, the known-model fallback and
`verify` run for real, and the cache starts empty each test. It returns a `FakeModels`
whose `calls` counts lookups and whose `models` / `error` can change mid-test.

```python
@pytest.fixture(autouse=True)
def models(monkeypatch):
    return fake_models(monkeypatch, [("claude-haiku-5-5", 2.0, "Claude Haiku 5.5")])
```

What stays in each app: where the key is stored, which families it offers and how it
describes them, prompts, the call ledger, and per-feature switches.

## `tarun_common.secrets`

Plain Fernet, byte for byte what the apps already stored, so existing ciphertexts keep
decrypting. Each app keeps its own policy (which env var, and whether a missing key
disables a feature, is generated, or is an error).

```python
from tarun_common.secrets import SecretBox, SecretKeyError   # not `import secrets`: stdlib

box = SecretBox(settings.credential_key, name="CREDENTIAL_KEY")  # SecretKeyError if missing/bad
token = box.encrypt("sk-ant-…")
box.decrypt(token)            # SecretKeyError if the key changed or the value is corrupt
box.decrypt_or_none(token)    # None instead, for callers that fall back
box.encrypt_bytes(b"…") / box.decrypt_bytes(b"…")
```

`generate_key()` makes a new key; `derive_key(secret, purpose)` is Resume Maker's
`urlsafe_b64(sha256("<purpose>:<secret>"))` scheme, kept for its stored values. Needs
`cryptography` (every app already has it; extra `secrets`), imported only when a box is
made.

## `tarun_common.ai_fallback`

```python
from tarun_common import ai_fallback

providers = ai_fallback.providers_from(
    groq_key=s.groq_api_key, groq_model=s.groq_model,          # models default to DEFAULT_MODELS
    openrouter_key=s.openrouter_api_key, openrouter_model=s.openrouter_model,
    gemini_key=s.gemini_api_key, gemini_model=s.gemini_model,
    app_name="Orange", app_url="https://orange.local",          # OpenRouter attribution
)
text = await ai_fallback.generate(providers, prompt, max_tokens=512, only=None, on_call=ledger)
```

Providers without a key are skipped. A 429 is retried (2 s, 4 s) before the next provider;
any other failure moves on at once. A 4xx other than 429 means misconfigured, so it is
logged as an ERROR naming `<PROVIDER>_API_KEY` / `<PROVIDER>_MODEL`. Returns None when all
fail, never raises. `only="gemini"` uses one provider (`None`/`"auto"`: all).
`on_call(CallRecord)` (sync or async) sees every HTTP attempt — provider, model, status,
latency, ok — for an app's ledger; its own failures are swallowed. Groq's `gpt-oss`
models are sent `reasoning_effort: "low"`. Needs `httpx` (extra `ai`), imported per call.

## `tarun_common.backup`

The admin page's backup flow, which Orange, SDE Prep and IRA each had a copy of: download
a dump of the live database, load a dump into a separate **validation** database and
browse the app read-only against it, switch back. A dump is never loaded over the live
database from the app — that is disaster recovery, done outside it.

```python
from tarun_common import backup

validation = backup.Validation(
    settings.database_url,
    settings.backup_test_url,             # empty → validation mode is off
    on_switch=db_manager.use,             # app hook: point sessions at "primary"/"validation"
)
app.add_middleware(backup.ReadOnlyMiddleware, validation=validation,
                   allow=("/api/admin/backup/", "/api/auth/"))
app.include_router(
    backup.router(validation, filename_prefix="orange",
                  snapshots_root="~/Backups/local-apps",   # optional: nightly snapshots
                  dependencies=[Depends(require_admin)]),
    prefix="/api/admin/backup",
)
```

| endpoint | |
|---|---|
| `GET /status` | mode, read-only, what is loaded, whether snapshots are configured |
| `GET /export` | streamed plain-SQL `pg_dump` of the live database (no owners/grants) |
| `GET /snapshots` | nightly dumps of this database, newest first |
| `POST /restore-snapshot` `{"stamp"}` | load a nightly snapshot into validation |
| `POST /restore-upload` (multipart `file`) | load an uploaded dump (plain SQL or custom format) |
| `POST /restore-path` `{"path"}` | load a dump on the server's disk; `restore_roots=[…]` confines it |
| `POST /switch-primary` | back to the live database |

Loading runs `on_switch("primary")` first, replaces the validation database's `public`
schema (plain SQL through psql, custom format through pg_restore, both stopping at the
first error, owners and grants skipped), then `on_switch("validation")`. A failed load
leaves the app on primary. `snapshots_root` is a folder laid out as
`<root>/db/<YYYY-MM-DD_HHMMSS>/<server>/<database>.dump`.

| function | |
|---|---|
| `pg_target(url)` | SQLAlchemy/libpq URL → `PgTarget(dbname, args, env)`; password only in `env` |
| `dump_chunks(url)` | streaming plain-SQL dump; raises `BackupError` at the end if pg_dump failed |
| `restore(target_url, source)` | replace `public` from a path, bytes or file object |
| `snapshots(root, dbname)` | `[Snapshot(stamp, path, bytes, created_at)]`, newest first |
| `Validation(...)` / `ReadOnlyMiddleware` / `router(...)` | as above |

Needs `pg_dump`, `pg_restore` and `psql` on the PATH, and `fastapi` + `python-multipart`
for the router (`tarun-common[backup]`). Limitation: replacing `public` drops extensions
installed there, and a non-superuser role can't recreate a superuser-only one (pgvector),
so an app whose schema needs one (Mango) can't use validation loads as they are.

## `tarun_common.auth`

Passwordless sign-in that lives inside each app (no auth server, no extra process, no
Redis): Google (OpenID Connect), GitHub (OAuth) and a six-digit email code sent through
Resend. Accounts are keyed by an internal id; every sign-in method is a row in
`auth_identities` (`provider`, `subject`), so the data moves to any identity provider
later. There are no passwords. Install the extra: `tarun-common[auth]` (Authlib, joserfc,
httpx, cryptography, FastAPI, SQLAlchemy 2 async, email-validator). The app brings its own
async Postgres driver (asyncpg or psycopg 3). Nothing is imported until `build_auth` is
called, and `import tarun_common.auth` loads no third-party package.

The rules (linking, email codes, sessions, CSRF, OAuth checks, limits, the demo, the
entitlement gate, the admin CLI) are the design in `shared-stack/plans/2026-12-19-in-app-auth-design.md`
(private repo); the module follows it section by section.

```python
from tarun_common.auth import (
    AuthConfig, DemoConfig, EmailConfig, GitHubConfig, GoogleConfig, Tier, build_auth,
)
from tarun_common.auth.core import AuthHooks
from tarun_common.auth.tables import auth_tables, user_auth_columns

# 1. the app's users table carries the auth columns (or inherit UserAuthColumns)
users = sa.Table("users", metadata, sa.Column("id", sa.Uuid, primary_key=True, default=uuid4),
                 *user_auth_columns(), ...)
auth = build_auth(
    AuthConfig(
        app_name="IRA", public_origin=settings.public_origin, tier=Tier.HIGH,
        cookie_prefix="ira", api_prefix="/api/v1/auth", mode="public",  # or "local"
        google=GoogleConfig(settings.google_client_id, settings.google_client_secret),
        github=GitHubConfig(settings.github_client_id, settings.github_client_secret),
        email=EmailConfig(settings.resend_api_key, "IRA <signin@notify.example.com>",
                          daily_budget=25, notice_share=0.2),
        hmac_key=settings.auth_hmac_key,       # >= 32 bytes, generated on the box
        registration="open", max_users=20, entitlement_keys=frozenset({"ai"}),
        demo=DemoConfig(enabled=True, max_live=30), environment=settings.environment,
    ),
    engine=async_engine, users_table=users,
    hooks=AuthHooks(on_user_created=..., on_user_deleting=..., export_user_data=...,
                    seed_demo=..., set_rls_user=...),
)
app.add_middleware(auth.csrf_middleware)
app.include_router(auth.router)
auth.protect(app, allow=["/healthz"])        # deny by default; or auth.install(app, allow=[...])
CurrentUser = auth.current_user              # -> AuthUser(id, username, kind, is_admin, entitlements, session)
RecentUser = auth.require_recent_auth        # 401 {"reauth": true} when the sign-in is stale
needs_ai = auth.require_entitlement("ai")    # 403 problem+json; Depends(needs_ai)
await auth.assert_entitled(user_id, "ai")    # call-site guard: raises NotEntitled
await auth.notify(user_id, "subject", "text")  # notice email; never to demo users; budgeted
```

**Tables and migrations.** `auth_tables(metadata, users_table)` defines `auth_identities`,
`auth_sessions`, `auth_challenges`, `auth_rate_events`, `auth_entitlements` and
`auth_audit_log` on the app's `MetaData`, so Alembic autogenerate sees them. In a hand-written
migration use `create_auth_tables(op.get_bind(), tables)` and `drop_auth_tables(...)`.
Everything is additive.

**Sessions.** A server-side token in a host-only cookie, revocable at once.

| Who | Idle limit | Absolute limit | Idle limit renews | Cookie |
|---|---|---|---|---|
| Tier S | 30 days | 365 days | when under 15 days remain | persistent (`Max-Age` to the absolute limit) |
| Tier H | 30 minutes | 12 hours | with use, at most every 5 minutes | ends with the browser |
| Demo | 30 minutes | 2 hours | with use, at most every 5 minutes | ends with the browser |

When a Tier S session renews, the response re-sends the cookie with a fresh `Max-Age`. The
middleware (`auth.csrf_middleware`, or `auth.install`) does this; an app without it keeps the
`Max-Age` set at sign-in.

**Hooks** (all optional, all async, `conn` is an open `AsyncConnection`): `on_user_created`,
`on_user_deleting` (returns file paths to delete after commit), `export_user_data` (a dict:
values become `data/<key>.json`, `bytes` become `files/<key>`), `seed_demo`,
`set_rls_user` (called before the other hooks, so row-level security sees the user),
`delete_files`.

**Endpoints** under `api_prefix`: pages `GET /login /code /welcome /reauth /error /local`;
form actions `POST /google/start /github/start /email/start /email/verify /welcome /demo
/logout /reauth/{identity_id} /local /signin-link`; `GET /google/callback /github/callback`;
JSON `GET|PATCH /me`, `GET /methods`, `POST /methods/{google|github}/start`,
`POST /methods/email` and `/methods/email/verify`, `DELETE /methods/{id}`,
`GET /sessions`, `DELETE /sessions/{id}`, `POST /sessions/revoke-others`, `GET /activity`
(Tier H), `GET /account/export`, `POST /account/delete`, `POST /entitlements/request`. The
pages are plain HTML with a strict CSP (no scripts); the app's SPA only builds Settings.

**Linking rules** are pure functions in `rules.py`, tested against
`src/tarun_common/auth/vectors/linking.json` (54 cases; shape in `vectors/README.md`). The
notebook's TypeScript port runs the same file. A rule change means a new tag and both suites.

**Admin CLI.** `from tarun_common.auth.cli import run; run(auth)` in the app's
`auth_cli.py`: `users list|show|disable|enable|delete`, `reassign start|finish`,
`identity remove`, `sessions revoke`, `entitlements grant|revoke|list|requests`,
`signin-link`, `email budget`, `demo purge [--all]`, `export-identities --out`.

**Local mode** (`mode="local"`) is for a copy on the owner's own machine: it refuses to
start in production, off `http://localhost` or `127.0.0.1`, or on a non-loopback bind, refuses
other Host headers, and offers one-click "Continue as owner" with every entitlement.
It signs in to the account named `local_handle` (default `owner`). On a database that already
has accounts but none with that handle, startup raises `AuthConfigError` instead of creating a
second, empty owner: point `local_handle` at the existing owner's username.

**Notes**
- The Resend budget is per app (`daily_budget`); 80 % is for sign-in codes, 20 % held for
  notices. When it is spent, or Resend answers a quota 429, email sign-in pauses until the next
  UTC midnight and the page says so; Google and GitHub keep working.
- Behind a proxy, the client IP is the right-most `X-Forwarded-For` value, and only when the
  direct peer is loopback.
- A sync app (ITR) builds a small `create_async_engine(...)` just for auth; its sync routes
  keep working.
- Authlib 1.9 builds its async client on `httpx2` when installed and falls back to `httpx`
  (deprecated, with a warning). Tested with both, including `httpx==0.27.0`. Test fakes take
  their transport from whichever library Authlib uses (`oauth.http_lib()`).

**Testing an app that uses it.** `tarun_common.auth.testing` has `FakeGoogle`, `FakeGitHub`
(MockTransports that check PKCE like the real endpoints), `FakeResend`, `sign_in_test_user`
(a user plus a live session cookie, optionally stale) and `ungated_routes(app, "ai", "ai")`
(a route walker that lists AI routes missing the entitlement gate). This repo's own tests run
on a scratch Postgres database named `tc_auth_<random>_test`, created and dropped by the
fixtures on the local server (`TARUN_AUTH_TEST_PG` overrides the base URL; they skip when no
Postgres is reachable). They never touch another database.

## Develop

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

Release: bump `version` in `pyproject.toml` and `__init__.py`, commit, tag `vX.Y.Z`, push
the tag; then move each app's pin when it's ready.
