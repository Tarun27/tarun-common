"""tarun_common.auth: passwordless sign-in for the public apps (Google, GitHub, email code).

The names below load lazily, so `import tarun_common.auth` pulls in no third-party package.
Install the `auth` extra; see the README's auth section.
"""

from __future__ import annotations

from importlib import import_module
from typing import Any

from .config import (
    AuthConfig,
    AuthConfigError,
    Branding,
    DemoConfig,
    EmailConfig,
    GitHubConfig,
    GoogleConfig,
    Limits,
    Tier,
)

_LAZY = {
    "build_auth": ".core",
    "Auth": ".core",
    "AuthHooks": ".core",
    "AuthUser": ".core",
    "NotEntitled": ".core",
    "UserAuthColumns": ".tables",
    "user_auth_columns": ".tables",
    "auth_tables": ".tables",
}

__all__ = [
    "AuthConfig",
    "AuthConfigError",
    "Branding",
    "DemoConfig",
    "EmailConfig",
    "GitHubConfig",
    "GoogleConfig",
    "Limits",
    "Tier",
    *_LAZY,
]


def __getattr__(name: str) -> Any:
    if name in _LAZY:
        return getattr(import_module(_LAZY[name], __name__), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
