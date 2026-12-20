"""Request checks as one ASGI middleware (design §6.3).

- Every request: `Host` must equal the configured host (local mode also allows the loopback
  names, so DNS rebinding to another name is refused).
- Every non-GET/HEAD/OPTIONS request: a present `Sec-Fetch-Site` must be `same-origin` or
  `none`; a present `Origin` must equal PUBLIC_ORIGIN exactly; with neither, refuse. Every app
  sits on a subdomain of one site, so same-site is not good enough: a sibling app on another
  subdomain would otherwise ride the cookie.
- Content types: the module's own form posts take `application/x-www-form-urlencoded` only;
  every other state-changing route takes `application/json` only (415 otherwise), except
  configured upload paths, which take multipart.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
FORM_TYPE = "application/x-www-form-urlencoded"
JSON_TYPE = "application/json"


def _problem(status: int, text: str):
    body = json.dumps({"detail": text}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    return status, headers, body


class CSRFMiddleware:
    def __init__(self, app, config, form_paths: frozenset[str] | None = None):
        self.app = app
        self.cfg = config
        self.form_paths = form_paths if form_paths is not None else _default_form_paths(config)
        hosts = {config.host}
        if config.mode == "local":
            port = urlsplit(config.public_origin).port
            for name in ("localhost", "127.0.0.1"):
                hosts.add(f"{name}:{port}" if port else name)
        self.hosts = frozenset(hosts)

    async def __call__(self, scope, receive, send):
        if scope["type"] not in {"http", "websocket"}:
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        refusal = self._check(scope, headers)
        if refusal is None:
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            return await send({"type": "websocket.close", "code": 1008})
        status, hdrs, body = refusal
        await send({"type": "http.response.start", "status": status, "headers": hdrs})
        await send({"type": "http.response.body", "body": body})
        return None

    def _check(self, scope, h: dict[str, str]):
        if h.get("host", "") not in self.hosts:
            return _problem(403, "Host not allowed")
        method = scope.get("method", "GET")
        if scope["type"] == "websocket" or method in SAFE_METHODS:
            if scope["type"] == "websocket" and not self._origin_ok(h, strict=True):
                return _problem(403, "Cross-site request refused")
            return None
        site = h.get("sec-fetch-site")
        if site is not None and site not in {"same-origin", "none"}:
            return _problem(403, "Cross-site request refused")
        if not self._origin_ok(h, strict=site is None):
            return _problem(403, "Cross-site request refused")
        return self._content_type(scope, h)

    def _origin_ok(self, h: dict[str, str], *, strict: bool) -> bool:
        origin = h.get("origin")
        if origin is None:
            return not strict
        if origin == "null" and h.get("sec-fetch-site") == "same-origin":
            # A browser sends `Origin: null` on a same-origin form POST from a page served with
            # `Referrer-Policy: no-referrer` (an app or proxy may set it). Sec-Fetch-Site is set
            # by the browser and cannot be forged by a page, so same-origin here is trustworthy.
            return True
        return origin == self.cfg.public_origin.rstrip("/")

    def _content_type(self, scope, h: dict[str, str]):
        path = scope.get("path", "")
        ctype = h.get("content-type", "").split(";")[0].strip().lower()
        has_body = h.get("content-length", "0") not in {"", "0"} or "transfer-encoding" in h
        if path in self.form_paths or path.startswith(self.cfg.api_prefix + "/reauth/"):
            if has_body and ctype != FORM_TYPE:
                return _problem(415, "Unsupported content type")
            return None
        if any(path.startswith(p) for p in self.cfg.upload_paths):
            return None
        if (ctype or has_body) and ctype != JSON_TYPE:
            return _problem(415, "Unsupported content type")
        return None


def _default_form_paths(cfg) -> frozenset[str]:
    p = cfg.api_prefix
    names = [
        "/google/start",
        "/github/start",
        "/email/start",
        "/email/verify",
        "/welcome",
        "/demo",
        "/logout",
        "/local",
        "/signin-link",
    ]
    return frozenset(p + n for n in names)
