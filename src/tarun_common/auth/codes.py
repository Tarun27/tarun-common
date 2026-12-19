"""Six-digit email codes (design §5.1). Generated with `secrets`, stored only as an HMAC."""

from __future__ import annotations

import secrets

from .crypto import equal, hmac_hex


def generate_code() -> str:
    return f"{secrets.randbelow(10**6):06d}"


def code_hmac(key: bytes, challenge_id: str, email_canonical: str, code: str) -> str:
    """HMAC-SHA256(key, challenge_id : email : code). The key is not in the database, so a
    database leak alone cannot recover a live code."""
    return hmac_hex(key, str(challenge_id), email_canonical, code)


def verify_code(
    key: bytes, challenge_id: str, email_canonical: str, code: str, stored: str
) -> bool:
    cleaned = (code or "").strip().replace(" ", "")
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False
    return equal(code_hmac(key, challenge_id, email_canonical, cleaned), stored)
