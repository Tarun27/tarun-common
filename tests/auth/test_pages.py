"""The server-rendered pages: escaping, fixed messages, headers (design §2.3, §6.3)."""

from tarun_common.auth import Branding
from tarun_common.auth.pages import MESSAGES, css, message
from tarun_common.auth.testing import sign_in_test_user

from .harness import PREFIX, build_env


def loc(r):
    return r.headers["location"]


async def test_unknown_message_codes_show_the_generic_text_never_the_input(env):
    page = await env.client.get(f"{PREFIX}/login", params={"e": "<script>alert(1)</script>"})
    assert "<script>alert" not in page.text and MESSAGES["generic"] in page.text
    page = await env.client.get(f"{PREFIX}/error", params={"e": "bad_state"})
    assert MESSAGES["bad_state"] in page.text


async def test_next_and_handle_are_escaped_in_forms(env):
    page = await env.client.get(f"{PREFIX}/login", params={"next": '/x"><script>1</script>'})
    assert "<script>1" not in page.text
    await env.email_login("a@example.org")
    r = await env.client.post(
        f"{PREFIX}/welcome", data={"handle": '"><img src=x onerror=1>', "consent": "1"}
    )
    assert r.status_code == 400
    assert "<img src=x" not in r.text and "&lt;img" in r.text  # echoed back escaped
    assert "a***@example.org" in r.text and "a@example.org" not in r.text  # masked address


async def test_welcome_requires_consent_and_shows_the_masked_address(env):
    await env.email_login("someone@example.org")
    page = await env.client.get(f"{PREFIX}/welcome")
    assert page.status_code == 200 and "s***@example.org" in page.text
    assert 'name="consent"' in page.text and "18 or" in page.text
    r = await env.client.post(f"{PREFIX}/welcome", data={})
    assert r.status_code == 400 and MESSAGES["consent_required"] in r.text
    assert await env.count(env.tables.users) == 0  # no account before consent


async def test_every_page_carries_security_headers_and_no_script(env):
    await sign_in_test_user(env.auth, env.client, email="me@example.org")
    for path in ("/login", "/error", "/reauth"):
        r = await env.client.get(f"{PREFIX}{path}")
        if r.status_code == 303:
            continue
        assert "content-security-policy" in r.headers and r.headers["x-frame-options"] == "DENY"
        assert r.headers["cache-control"] == "no-store" and "<script" not in r.text.lower()
        assert 'name="robots" content="noindex"' in r.text


async def test_branding_is_applied_and_hostile_accents_fall_back(engine, schema):
    env = build_env(engine, schema, branding=Branding(accent="#c0392b", logo_path='/logo.svg"><b>'))
    page = await env.client.get(f"{PREFIX}/login")
    assert 'src="/logo.svg&quot;&gt;&lt;b&gt;"' in page.text
    assert "--accent: #c0392b" in (await env.client.get(f"{PREFIX}/auth.css")).text
    assert "--accent: #2255cc" in css("red;} body{display:none")
    await env.client.aclose()


async def test_login_offers_only_configured_methods(engine, schema):
    env = build_env(engine, schema, github=None, email=None)
    page = await env.client.get(f"{PREFIX}/login")
    assert "Continue with Google" in page.text
    assert "Continue with GitHub" not in page.text and 'name="email"' not in page.text
    r = await env.client.post(f"{PREFIX}/github/start")
    assert "method_off" in loc(r)
    r = await env.client.post(f"{PREFIX}/email/start", data={"email": "a@example.org"})
    assert "method_off" in loc(r)
    await env.client.aclose()


async def test_oauth_provider_error_returns_to_sign_in_with_a_fixed_message(env):
    start = await env.start("github")
    from urllib.parse import parse_qs, urlsplit

    state = parse_qs(urlsplit(loc(start)).query)["state"][0]
    r = await env.client.get(
        f"{PREFIX}/github/callback", params={"error": "access_denied", "state": state}
    )
    assert "oauth_denied" in loc(r)
    page = await env.client.get(loc(r))
    assert MESSAGES["oauth_denied"] in page.text
    assert message("email_paused", None).endswith("for now.") or "later" in message("email_paused")
