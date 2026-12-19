"""Google sign-in: OpenID Connect authorization-code flow with PKCE (design §4.2).

Authlib's async client builds the URL and exchanges the code. The ID token is checked here with
joserfc against Google's JWKS (cached an hour; an unknown `kid` refetches at most once a
minute): signature, `iss`, `aud`, `azp`, `exp`, `iat` within 60 s, and the nonce. No token is
stored anywhere.
"""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from .crypto import sha256_hex
from .oauth import OAuthError, authlib_client

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
ISSUERS = ("https://accounts.google.com", "accounts.google.com")
JWKS_TTL = 3600
JWKS_REFETCH_MIN = 60
IAT_SKEW = 60


@dataclass(frozen=True)
class GoogleClaims:
    sub: str
    email: str | None
    email_verified: bool
    hd: str | None


class GoogleClient:
    def __init__(self, cfg, clock: Callable[[], datetime], monotonic=time.monotonic):
        self.cfg = cfg
        self.clock = clock
        self._mono = monotonic
        self._keys = None
        self._fetched = 0.0
        self._attempted = -1e9

    def authorization_url(self, redirect_uri: str, state: str, nonce: str, verifier: str) -> str:
        client = authlib_client(self.cfg.client_id, self.cfg.client_secret, None)
        url, _ = client.create_authorization_url(
            AUTH_URL,
            state=state,
            nonce=nonce,
            code_verifier=verifier,
            redirect_uri=redirect_uri,
            scope="openid email profile",
            prompt="select_account",
        )
        return url

    async def exchange(
        self, code: str, redirect_uri: str, verifier: str, nonce_hash: str
    ) -> GoogleClaims:
        async with authlib_client(
            self.cfg.client_id, self.cfg.client_secret, self.cfg.transport
        ) as client:
            try:
                token = await client.fetch_token(
                    TOKEN_URL,
                    grant_type="authorization_code",
                    code=code,
                    redirect_uri=redirect_uri,
                    code_verifier=verifier,
                )
            except Exception as e:  # Authlib/httpx error classes vary; one fixed reason
                raise OAuthError("token_exchange") from e
            id_token = token.get("id_token")
            if not id_token:
                raise OAuthError("no_id_token")
            keys = await self._keys_for(client, id_token)
        return self._validate(id_token, keys, nonce_hash)

    # ── JWKS ────────────────────────────────────────────────────────────────
    async def _fetch_keys(self, client) -> None:
        from joserfc.jwk import KeySet

        self._attempted = self._mono()
        try:
            r = await client.get(JWKS_URL)
            r.raise_for_status()
            self._keys = KeySet.import_key_set(r.json())
        except Exception as e:
            raise OAuthError("jwks_fetch") from e
        self._fetched = self._mono()

    async def _keys_for(self, client, id_token: str):
        kid = _header(id_token).get("kid")
        now = self._mono()
        stale = self._keys is None or now - self._fetched > JWKS_TTL
        unknown = not stale and not self._has_kid(kid)
        if stale or (unknown and now - self._attempted >= JWKS_REFETCH_MIN):
            await self._fetch_keys(client)
        if not self._has_kid(kid):
            raise OAuthError("unknown_kid")
        return self._keys

    def _has_kid(self, kid) -> bool:
        return bool(kid) and any(k.kid == kid for k in self._keys.keys)

    # ── ID token ────────────────────────────────────────────────────────────
    def _validate(self, id_token: str, keys, nonce_hash: str) -> GoogleClaims:
        from joserfc import jwt
        from joserfc.errors import JoseError

        try:
            claims = jwt.decode(id_token, keys, algorithms=["RS256"]).claims
        except (JoseError, ValueError) as e:
            raise OAuthError("bad_signature") from e
        cid = self.cfg.client_id
        if claims.get("iss") not in ISSUERS:
            raise OAuthError("bad_iss")
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        if cid not in auds:
            raise OAuthError("bad_aud")
        if len(auds) > 1 and claims.get("azp") != cid:
            raise OAuthError("bad_azp")
        if "azp" in claims and claims["azp"] != cid:
            raise OAuthError("bad_azp")
        now = self.clock().timestamp()
        exp, iat = claims.get("exp"), claims.get("iat")
        if not isinstance(exp, int | float) or exp <= now:
            raise OAuthError("expired")
        if not isinstance(iat, int | float) or iat > now + IAT_SKEW:
            raise OAuthError("bad_iat")
        nonce = claims.get("nonce")
        if not isinstance(nonce, str) or sha256_hex(nonce) != nonce_hash:
            raise OAuthError("bad_nonce")
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub:
            raise OAuthError("no_sub")
        verified = claims.get("email_verified")
        return GoogleClaims(
            sub=sub,
            email=(claims.get("email") or None),
            email_verified=verified is True or verified == "true",
            hd=(claims.get("hd") or None),
        )


def _header(token: str) -> dict:
    try:
        seg = token.split(".")[0]
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except (ValueError, IndexError) as e:
        raise OAuthError("bad_token") from e
