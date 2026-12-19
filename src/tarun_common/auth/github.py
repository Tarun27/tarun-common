"""GitHub sign-in: OAuth 2.0 with PKCE S256 and `user:email` (design §4.3).

The subject is the numeric `id`, never the login (logins can be released and re-registered).
The email comes only from `/user/emails`: the entry with `primary && verified`, ignoring
`users.noreply.github.com`. The `email` field of `/user` is never read. The access token is
used for those two calls, then revoked on a best-effort basis and discarded.
"""

from __future__ import annotations

from dataclasses import dataclass

from .oauth import OAuthError, authlib_client

AUTH_URL = "https://github.com/login/oauth/authorize"
TOKEN_URL = "https://github.com/login/oauth/access_token"
API = "https://api.github.com"


@dataclass(frozen=True)
class GitHubProfile:
    id: str
    login: str | None
    email: str | None  # verified primary, or None


class GitHubClient:
    def __init__(self, cfg):
        self.cfg = cfg

    def authorization_url(self, redirect_uri: str, state: str, verifier: str) -> str:
        client = authlib_client(self.cfg.client_id, self.cfg.client_secret, None)
        url, _ = client.create_authorization_url(
            AUTH_URL,
            state=state,
            code_verifier=verifier,
            redirect_uri=redirect_uri,
            scope="user:email",
        )
        return url

    async def exchange(self, code: str, redirect_uri: str, verifier: str) -> GitHubProfile:
        import httpx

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
                    headers={"Accept": "application/json"},
                )
            except Exception as e:
                raise OAuthError("token_exchange") from e
            access = token.get("access_token")
            if not access:
                raise OAuthError("no_token")
            headers = {
                "Authorization": f"Bearer {access}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            try:
                u = await client.get(f"{API}/user", headers=headers)
                u.raise_for_status()
                e = await client.get(f"{API}/user/emails", headers=headers)
                e.raise_for_status()
                user, emails = u.json(), e.json()
            except (httpx.HTTPError, ValueError) as err:
                raise OAuthError("api") from err
            await self._revoke(client, access)
        gid = user.get("id")
        if not isinstance(gid, int) or isinstance(gid, bool):
            raise OAuthError("no_id")
        return GitHubProfile(str(gid), user.get("login"), _verified_primary(emails))

    async def _revoke(self, client, access: str) -> None:
        try:
            await client.request(
                "DELETE",
                f"{API}/applications/{self.cfg.client_id}/token",
                json={"access_token": access},
                auth=(self.cfg.client_id, self.cfg.client_secret),
            )
        except Exception:  # best effort: the token is discarded either way
            return


def _verified_primary(emails) -> str | None:
    if not isinstance(emails, list):
        return None
    for item in emails:
        if not isinstance(item, dict):
            continue
        addr = str(item.get("email") or "").strip().lower()
        if (
            item.get("primary") is True
            and item.get("verified") is True
            and addr
            and not addr.endswith("@users.noreply.github.com")
        ):
            return addr
    return None
