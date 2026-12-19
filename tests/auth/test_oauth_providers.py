"""The Google and GitHub clients against the fakes (design §4.2, §4.3; acceptance group A)."""

from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

import pytest

from tarun_common.auth.config import GitHubConfig, GoogleConfig
from tarun_common.auth.crypto import sha256_hex
from tarun_common.auth.github import GitHubClient
from tarun_common.auth.google import GoogleClient
from tarun_common.auth.oauth import OAuthError
from tarun_common.auth.testing import FakeGitHub, FakeGoogle

REDIRECT = "https://app.example.com/api/v1/auth/google/callback"
NOW = datetime(2030, 3, 1, 12, 0, tzinfo=UTC)


def make_google():
    fake = FakeGoogle()
    fake.now = NOW.timestamp()
    client = GoogleClient(GoogleConfig(fake.client_id, fake.secret, fake.transport), lambda: NOW)
    return fake, client


def start(client, nonce="n-1", state="s-1", verifier="v" * 43):
    return client.authorization_url(REDIRECT, state, nonce, verifier), verifier, sha256_hex(nonce)


async def test_google_url_has_pkce_state_nonce_and_exact_redirect():
    _fake, client = make_google()
    url, _v, _h = start(client)
    q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    assert urlsplit(url).netloc == "accounts.google.com"
    assert q["code_challenge_method"] == "S256" and q["state"] == "s-1" and q["nonce"] == "n-1"
    assert q["redirect_uri"] == REDIRECT and q["prompt"] == "select_account"
    assert q["scope"] == "openid email profile" and q["response_type"] == "code"
    assert "response_mode" not in q  # query mode, so the Lax flow cookie travels


async def test_google_happy_path_returns_claims():
    fake, client = make_google()
    url, verifier, nh = start(client)
    code = fake.approve(url, email="a@gmail.com", sub="sub-9", hd=None)
    got = await client.exchange(code, REDIRECT, verifier, nh)
    assert (got.sub, got.email, got.email_verified, got.hd) == ("sub-9", "a@gmail.com", True, None)


@pytest.mark.parametrize(
    ("claims", "sign_with", "reason"),
    [
        ({"nonce": "other"}, "key", "bad_nonce"),
        ({"iss": "https://evil.example.com"}, "key", "bad_iss"),
        ({"aud": "someone-else"}, "key", "bad_aud"),
        ({"azp": "someone-else"}, "key", "bad_azp"),
        ({"exp": 1_000_000_000}, "key", "expired"),
        ({"iat": 1_999_999_999 + 4_000_000}, "key", "bad_iat"),
        ({"sub": None}, "key", "no_sub"),
        ({}, "other", "bad_signature"),
        ({}, "unknown", "unknown_kid"),
    ],
)
async def test_google_rejects_bad_id_tokens(claims, sign_with, reason):
    fake, client = make_google()
    url, verifier, nh = start(client)
    code = fake.approve(url, claims=claims, sign_with=sign_with)
    with pytest.raises(OAuthError) as e:
        await client.exchange(code, REDIRECT, verifier, nh)
    assert e.value.code == reason


async def test_google_accepts_both_issuer_forms_and_unverified_flag_passes_through():
    fake, client = make_google()
    url, verifier, nh = start(client)
    code = fake.approve(
        url, claims={"iss": "accounts.google.com"}, email_verified=False, hd="corp.example.com"
    )
    got = await client.exchange(code, REDIRECT, verifier, nh)
    assert got.email_verified is False and got.hd == "corp.example.com"


async def test_google_wrong_pkce_verifier_or_replayed_code_fails():
    fake, client = make_google()
    url, verifier, nh = start(client)
    code = fake.approve(url)
    with pytest.raises(OAuthError):
        await client.exchange(code, REDIRECT, "x" * 43, nh)
    code = fake.approve(url)
    await client.exchange(code, REDIRECT, verifier, nh)
    with pytest.raises(OAuthError):
        await client.exchange(code, REDIRECT, verifier, nh)  # code is single use


async def test_google_jwks_is_cached_and_refetch_is_rate_limited():
    fake, client = make_google()
    for _ in range(3):
        url, verifier, nh = start(client)
        await client.exchange(fake.approve(url), REDIRECT, verifier, nh)
    assert sum(1 for _m, p in fake.requests if p.endswith("/certs")) == 1
    # an unknown kid: one refetch allowed after a minute, none sooner
    ticks = [client._mono() + 120]
    client._mono = lambda: ticks[0]
    url, verifier, nh = start(client)
    with pytest.raises(OAuthError):
        await client.exchange(fake.approve(url, sign_with="unknown"), REDIRECT, verifier, nh)
    n = sum(1 for _m, p in fake.requests if p.endswith("/certs"))
    assert n == 2
    ticks[0] += 10
    url, verifier, nh = start(client)
    with pytest.raises(OAuthError):
        await client.exchange(fake.approve(url, sign_with="unknown"), REDIRECT, verifier, nh)
    assert sum(1 for _m, p in fake.requests if p.endswith("/certs")) == n


GH_REDIRECT = "https://app.example.com/api/v1/auth/github/callback"


def make_github():
    fake = FakeGitHub()
    return fake, GitHubClient(GitHubConfig(fake.client_id, fake.secret, fake.transport))


async def test_github_happy_path_uses_numeric_id_and_verified_primary():
    fake, client = make_github()
    url = client.authorization_url(GH_REDIRECT, "s", "v" * 43)
    code = fake.approve(
        url,
        id=77,
        login="someone",
        emails=[
            {"email": "12+x@users.noreply.github.com", "primary": True, "verified": True},
            {"email": "Other@Example.com", "primary": False, "verified": True},
            {"email": "Main@Example.com", "primary": True, "verified": True},
        ],
    )
    prof = await client.exchange(code, GH_REDIRECT, "v" * 43)
    # the noreply primary is ignored, so the first primary+verified real address wins
    assert (prof.id, prof.login, prof.email) == ("77", "someone", "main@example.com")
    assert fake.revoked == 1  # token revoked, best effort


@pytest.mark.parametrize(
    "emails",
    [
        [],
        [{"email": "a@example.com", "primary": True, "verified": False}],
        [{"email": "a@example.com", "primary": False, "verified": True}],
        [{"email": "7+n@users.noreply.github.com", "primary": True, "verified": True}],
    ],
)
async def test_github_without_a_verified_primary_email_has_none(emails):
    fake, client = make_github()
    url = client.authorization_url(GH_REDIRECT, "s", "v" * 43)
    prof = await client.exchange(fake.approve(url, emails=emails), GH_REDIRECT, "v" * 43)
    assert prof.email is None  # the /user "email" field is never used


async def test_github_pkce_and_bad_code_fail():
    fake, client = make_github()
    url = client.authorization_url(GH_REDIRECT, "s", "v" * 43)
    with pytest.raises(OAuthError):
        await client.exchange(fake.approve(url), GH_REDIRECT, "w" * 43)
    with pytest.raises(OAuthError):
        await client.exchange("hcode-nope", GH_REDIRECT, "v" * 43)
