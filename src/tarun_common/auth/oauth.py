"""Shared pieces of the Google and GitHub flows."""

from __future__ import annotations


class OAuthError(Exception):
    """A provider flow failed a check. `code` is a stable reason for the logs and tests; the
    page shows one fixed message whatever the code."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def http_lib():
    """The HTTP library Authlib's async client is built on: `httpx2` when installed (Authlib 1.9
    prefers it), else `httpx` (its deprecated fallback). Transports handed to the client, such
    as the test fakes', must come from this module."""
    try:
        import httpx2 as lib
    except ImportError:
        import httpx as lib
    return lib


def authlib_client(client_id: str, client_secret: str, transport):
    """An Authlib async client with PKCE S256 and the secret sent in the body. Imported here so
    nothing loads Authlib until a sign-in is attempted."""
    from authlib.integrations.httpx_client import AsyncOAuth2Client

    kwargs = {"transport": transport} if transport is not None else {}
    return AsyncOAuth2Client(
        client_id=client_id,
        client_secret=client_secret,
        code_challenge_method="S256",
        token_endpoint_auth_method="client_secret_post",
        timeout=10,
        **kwargs,
    )
