"""Small hashing helpers shared by the auth modules. Standard library only."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets


def new_token(n: int = 32) -> str:
    """`n` random bytes, base64url without padding."""
    return base64.urlsafe_b64encode(secrets.token_bytes(n)).rstrip(b"=").decode()


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def hmac_hex(key: bytes, *parts: str) -> str:
    return hmac.new(key, ":".join(parts).encode(), hashlib.sha256).hexdigest()


def keyed_hash(key: bytes, purpose: str, value: str, length: int = 32) -> str:
    """HMAC of an email, IP or other identifier, truncated: for rate keys and `ip_hash`."""
    return hmac_hex(key, purpose, value)[:length]


def equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
