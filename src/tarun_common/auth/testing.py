"""Fakes and helpers for tests: FakeResend, FakeGoogle, FakeGitHub (and `sign_in_test_user`).
Made-up data only; no network. Importing this module needs httpx; FakeGoogle also needs
`cryptography` and joserfc."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx

from .oauth import http_lib


class FakeResend:
    """An httpx MockTransport standing in for api.resend.com. `sent` holds what was posted."""

    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.quota: str | None = None  # e.g. "daily_quota_exceeded": answer 429 with that name
        self.status: int | None = None  # force a status for every call
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if self.quota:
            return httpx.Response(
                429, json={"name": self.quota, "message": "quota", "statusCode": 429}
            )
        if self.status:
            return httpx.Response(self.status, json={"name": "error"})
        body = json.loads(request.content)
        assert request.headers["authorization"].startswith("Bearer ")
        self.sent.append(body)
        return httpx.Response(200, json={"id": f"msg_{len(self.sent)}"})

    def to(self, address: str) -> list[dict[str, Any]]:
        return [m for m in self.sent if address in m["to"]]

    def last_code(self, address: str) -> str:
        """The most recent six-digit code mailed to `address`."""
        for m in reversed(self.to(address)):
            found = re.search(r"\b(\d{6})\b", m["text"])
            if found:
                return found.group(1)
        raise AssertionError("no code was mailed to that address")

    def clear(self) -> None:
        self.sent.clear()


# ── FakeGoogle ─────────────────────────────────────────────────────────────────


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _rsa_jwk(kid: str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from joserfc.jwk import RSAKey

    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return RSAKey.import_key(pem, {"kid": kid, "use": "sig", "alg": "RS256"})


class FakeGoogle:
    """Google's authorize/token/JWKS endpoints on a MockTransport, with a made-up RSA key.

    `approve(url, email=...)` plays the user's approval: it reads the authorization URL our app
    built and returns the `code` Google would send back. The token endpoint checks the PKCE
    verifier, so a wrong verifier fails like the real thing.
    """

    def __init__(self, client_id: str = "fake-google-client", secret: str = "fake-google-secret"):
        self._h = http_lib()  # the library Authlib's client uses
        self.client_id, self.secret = client_id, secret
        self.key = _rsa_jwk("fake-kid-1")
        self.other_key = _rsa_jwk("fake-kid-1")  # same kid, different key: a forged signature
        self.unknown_key = _rsa_jwk("not-in-jwks")
        self.codes: dict[str, dict[str, Any]] = {}
        self.requests: list[tuple[str, str]] = []
        self.transport = self._h.MockTransport(self._handle)
        self.now = 1_900_000_000.0  # overridden by tests to match the app clock

    def approve(
        self,
        authorize_url: str,
        *,
        email: str | None = "person@example.com",
        sub: str = "g-sub-1",
        email_verified: bool = True,
        hd: str | None = None,
        claims: dict[str, Any] | None = None,
        sign_with: str = "key",
    ) -> str:
        q = {k: v[0] for k, v in parse_qs(urlsplit(authorize_url).query).items()}
        assert q["code_challenge_method"] == "S256", "PKCE S256 is required"
        assert q["response_type"] == "code" and q["scope"] == "openid email profile"
        assert q["client_id"] == self.client_id
        c = {
            "iss": "https://accounts.google.com",
            "aud": self.client_id,
            "azp": self.client_id,
            "sub": sub,
            "email": email,
            "email_verified": email_verified,
            "iat": int(self.now),
            "exp": int(self.now) + 3600,
            "nonce": q["nonce"],
        }
        if hd:
            c["hd"] = hd
        for k, v in (claims or {}).items():
            if v is None:
                c.pop(k, None)
            else:
                c[k] = v
        code = "gcode-" + secrets.token_hex(8)
        self.codes[code] = {
            "challenge": q["code_challenge"],
            "redirect_uri": q["redirect_uri"],
            "claims": {k: v for k, v in c.items() if v is not None},
            "sign_with": sign_with,
        }
        return code

    def _id_token(self, claims: dict[str, Any], sign_with: str) -> str:
        from joserfc import jwt

        key = {"key": self.key, "other": self.other_key, "unknown": self.unknown_key}[sign_with]
        return jwt.encode({"alg": "RS256", "kid": key.kid}, claims, key)

    def _handle(self, request):
        path = request.url.path
        self.requests.append((request.method, path))
        if request.method == "GET" and path.endswith("/certs"):
            return self._h.Response(200, json={"keys": [self.key.as_dict(private=False)]})
        if request.method == "POST" and path.endswith("/token"):
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            rec = self.codes.pop(form.get("code", ""), None)  # single use
            bad = (
                rec is None
                or form.get("client_id") != self.client_id
                or form.get("client_secret") != self.secret
                or form.get("redirect_uri") != rec["redirect_uri"]
                or _b64(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
                != rec["challenge"]
            )
            if bad:
                return self._h.Response(400, json={"error": "invalid_grant"})
            return self._h.Response(
                200,
                json={
                    "access_token": "ya29.fake-google-access-token",
                    "token_type": "Bearer",
                    "expires_in": 3599,
                    "id_token": self._id_token(rec["claims"], rec["sign_with"]),
                },
            )
        return self._h.Response(404)


# ── FakeGitHub ─────────────────────────────────────────────────────────────────


class FakeGitHub:
    """GitHub's token endpoint and the two API calls we make, on a MockTransport."""

    ACCESS_TOKEN = "gho_fake_github_access_token_0123456789"

    def __init__(self, client_id: str = "fake-github-client", secret: str = "fake-github-secret"):
        self._h = http_lib()  # the library Authlib's client uses
        self.client_id, self.secret = client_id, secret
        self.codes: dict[str, dict[str, Any]] = {}
        self.requests: list[tuple[str, str]] = []
        self.revoked = 0
        self.transport = self._h.MockTransport(self._handle)

    def approve(
        self,
        authorize_url: str,
        *,
        id: int = 4242,
        login: str = "octo-person",
        emails: list[dict[str, Any]] | None = None,
        profile_email: str | None = "ignored@example.com",
    ) -> str:
        q = {k: v[0] for k, v in parse_qs(urlsplit(authorize_url).query).items()}
        assert q["code_challenge_method"] == "S256", "GitHub accepts S256 only"
        assert q["scope"] == "user:email" and "nonce" not in q
        assert q["client_id"] == self.client_id
        if emails is None:
            emails = [{"email": "person@example.com", "primary": True, "verified": True}]
        code = "hcode-" + secrets.token_hex(8)
        self.codes[code] = {
            "challenge": q["code_challenge"],
            "redirect_uri": q["redirect_uri"],
            "user": {"id": id, "login": login, "email": profile_email},
            "emails": emails,
        }
        return code

    def _handle(self, request):
        path = request.url.path
        self.requests.append((request.method, path))
        if request.method == "POST" and path.endswith("/access_token"):
            assert request.headers.get("accept") == "application/json"
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            rec = self.codes.get(form.get("code", ""))
            bad = (
                rec is None
                or form.get("client_id") != self.client_id
                or form.get("client_secret") != self.secret
                or form.get("redirect_uri") != rec["redirect_uri"]
                or _b64(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
                != rec["challenge"]
            )
            if bad:
                return self._h.Response(200, json={"error": "bad_verification_code"})
            self._current = self.codes.pop(form["code"])
            return self._h.Response(
                200,
                json={
                    "access_token": self.ACCESS_TOKEN,
                    "token_type": "bearer",
                    "scope": "user:email",
                },
            )
        auth = request.headers.get("authorization", "")
        if request.method == "GET" and path == "/user" and auth == f"Bearer {self.ACCESS_TOKEN}":
            return self._h.Response(200, json=self._current["user"])
        if (
            request.method == "GET"
            and path == "/user/emails"
            and auth == f"Bearer {self.ACCESS_TOKEN}"
        ):
            return self._h.Response(200, json=self._current["emails"])
        if request.method == "DELETE" and "/applications/" in path:
            self.revoked += 1
            return self._h.Response(204)
        return self._h.Response(404)


# ── signed-in users without going through a flow ───────────────────────────────


@dataclass
class TestUser:
    __test__ = False  # not a pytest class

    id: Any
    username: str
    token: str


async def sign_in_test_user(
    auth,
    client=None,
    *,
    username: str | None = None,
    email: str | None = None,
    kind: str = "regular",
    is_admin: bool = False,
    status: str = "active",
    method: str = "email",
    stale: bool = False,
) -> TestUser:
    """Create a user (with an email identity when `email` is given) and a live session, and put
    the cookie on `client` (an httpx.AsyncClient). `stale=True` backdates `authenticated_at` so
    the tier's recent-sign-in check fails. Made-up data only."""
    import sqlalchemy as sa

    from . import rules, sessions, store

    cfg, t = auth.cfg, auth.tables
    now = cfg.clock()
    handle = username or rules.default_handle()
    async with auth.engine.begin() as conn:
        uid = await store.insert_user(
            conn, t, username=handle, kind=kind, status=status, is_admin=is_admin,
            contact_email=email, consented_at=now, consent_version=cfg.consent_version,
            created_at=now,
        )  # fmt: skip
        if email:
            canon = rules.canonical_email(email)
            await store.add_identity(
                conn, t, now, uid, "email", canon, email=email, email_verified=True,
                verified_via="code",
            )  # fmt: skip
        token, info = await sessions.create(conn, t, cfg, uid, kind, method, now)
        if stale:
            await conn.execute(
                sa.update(t.sessions)
                .where(t.sessions.c.id == info.id)
                .values(authenticated_at=now - cfg.policy.recent_window - timedelta(minutes=1))
            )
    if client is not None:
        client.cookies.set(cfg.session_cookie, token, domain=cfg.origin_parts.hostname)
    return TestUser(uid, handle, token)


def gated_features(route) -> set[str]:
    """The entitlement keys a route's dependencies require (from `require_entitlement`)."""
    found: set[str] = set()

    def walk(dep) -> None:
        feature = getattr(dep.call, "entitlement_feature", None)
        if feature:
            found.add(feature)
        for sub in dep.dependencies:
            walk(sub)

    walk(route.dependant)
    return found


def ungated_routes(app, tag: str, feature: str) -> list[str]:
    """Paths of routes tagged `tag` that lack `require_entitlement(feature)`. A test asserts
    this is empty (design §8: a route walker over every route tagged `ai`)."""
    from .core import iter_routes

    return [
        path
        for route, path in iter_routes(app)
        if tag in (getattr(route, "tags", None) or []) and feature not in gated_features(route)
    ]
