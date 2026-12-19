"""Config validation and the lazy-import rule."""

import subprocess
import sys

import pytest

from tarun_common.auth import AuthConfig, AuthConfigError, EmailConfig, GoogleConfig, Tier

KEY = "k" * 40


def cfg(**kw):
    base = dict(
        app_name="Demo",
        public_origin="https://app.example.com",
        tier=Tier.HIGH,
        cookie_prefix="demo",
        email=EmailConfig("re_realkey123456", "Demo <signin@notify.example.com>"),
        hmac_key=KEY,
    )
    base.update(kw)
    return AuthConfig(**base)


def test_import_loads_no_third_party_package():
    code = (
        "import sys, tarun_common.auth;"
        "bad=[m for m in ('sqlalchemy','authlib','joserfc','httpx','fastapi','email_validator')"
        " if m in sys.modules]; print(bad)"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]"


def test_valid_config_passes():
    cfg().validate()
    assert cfg().session_cookie == "__Host-demo_session"
    assert cfg(public_origin="http://localhost:8000", mode="local").session_cookie == "demo_session"


@pytest.mark.parametrize(
    "kw",
    [
        dict(environment="production", hmac_key=""),
        dict(environment="production", hmac_key="short"),
        dict(environment="production", hmac_key="changeme" * 6),
        dict(environment="production", public_origin="http://app.example.com"),
        dict(environment="production", google=GoogleConfig("id.apps.example", "")),
        dict(environment="production", email=EmailConfig("", "a@example.com")),
        dict(environment="production", email=EmailConfig("your-key-here", "a@example.com")),
        dict(cookie_prefix="Bad Prefix"),
        dict(api_prefix="/api/"),
        dict(public_origin="https://app.example.com/path"),
        dict(email=None),
    ],
)
def test_unsafe_config_is_refused(kw):
    with pytest.raises(AuthConfigError):
        cfg(**kw).validate()


@pytest.mark.parametrize(
    "kw",
    [
        dict(environment="production"),
        dict(public_origin="https://app.example.com"),
        dict(public_origin="http://192.0.2.10:8000"),
        dict(bind_host="0.0.0.0"),
    ],
)
def test_local_mode_refusals(kw):
    base = dict(mode="local", public_origin="http://localhost:8000", email=None)
    base.update(kw)
    with pytest.raises(AuthConfigError):
        cfg(**base).validate()


def test_local_mode_ok_on_loopback():
    cfg(mode="local", public_origin="http://127.0.0.1:8000", email=None).validate()
