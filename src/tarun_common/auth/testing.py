"""Fakes and helpers for tests: FakeResend now; FakeGoogle, FakeGitHub and
`sign_in_test_user` are added with their features. Made-up data only; no network."""

from __future__ import annotations

import json
import re
from typing import Any

import httpx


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
