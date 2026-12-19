"""Server-rendered auth pages (design §2.3, §6.3): plain HTML, form POSTs and 303s, no
scripts, and a strict CSP. Every message is one of the fixed strings below, chosen by a short
code; nothing user-supplied is shown unescaped.
"""

from __future__ import annotations

import html
import re
from datetime import datetime

CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; "
    "form-action 'self' https://accounts.google.com https://github.com; "
    "frame-ancestors 'none'; base-uri 'none'"
)
PAGE_HEADERS = {
    "Content-Security-Policy": CSP,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}
CSS_HEADERS = {"Cache-Control": "public, max-age=3600", "X-Content-Type-Options": "nosniff"}

MESSAGES = {
    "bad_email": "That doesn't look like an email address.",
    "too_many": "Too many codes for this address. Try later or use Google/GitHub.",
    "ip_limited": "Too many attempts from this network. Try again later.",
    "email_paused": "Email codes are paused until {until}. Use Google or GitHub for now.",
    "bad_code": "That code didn't work. Check it or ask for a new one.",
    "oauth_denied": "Sign-in was cancelled.",
    "oauth_failed": "Sign-in with that provider didn't work. Please try again.",
    "bad_state": "That sign-in link has expired or was already used. Please start again.",
    "email_has_account": (
        "An account here already uses this email. Sign in with a code sent to it, "
        "then add Google in Settings."
    ),
    "google_email_unverified": "Verify your email with Google first, or use an email code.",
    "github_no_verified_email": (
        "Add and verify a primary email on GitHub, or use another method."
    ),
    "disabled": "This account is disabled.",
    "closed": "Sign-ups are closed right now.",
    "full": "This app has reached its limit of accounts. Please try again later.",
    "handle_format": "A handle is 3 to 32 characters: lowercase letters, digits, - and _.",
    "handle_reserved": "That handle is reserved. Pick another.",
    "handle_taken": "That handle is taken. Pick another.",
    "consent_required": "Please confirm the terms and that you are 18 or older.",
    "demo_busy": "The demo is busy. Try again in a few minutes.",
    "demo_off": "The demo is not available.",
    "method_off": "That sign-in method is not available.",
    "expired": "That page expired. Please start again.",
    "reauth_failed": "That didn't verify. Please try again.",
    "generic": "Something went wrong. Please start again.",
}

_ACCENT = re.compile(r"^#[0-9a-fA-F]{3,8}$")


def message(code: str | None, until: datetime | None = None) -> str | None:
    if not code:
        return None
    text = MESSAGES.get(code, MESSAGES["generic"])
    if "{until}" in text:
        text = text.format(until=until.strftime("%H:%M UTC") if until else "later")
    return text


def css(accent: str) -> str:
    color = accent if _ACCENT.match(accent or "") else "#2255cc"
    return f"""
:root {{ --accent: {color}; color-scheme: light dark; }}
* {{ box-sizing: border-box; }}
body {{ font: 16px/1.5 system-ui, sans-serif; margin: 0; display: grid; min-height: 100vh;
  place-items: center; background: Canvas; color: CanvasText; }}
main {{ width: min(26rem, 92vw); padding: 2rem 1.5rem; }}
h1 {{ font-size: 1.4rem; margin: 0 0 1rem; }}
p, label {{ margin: .5rem 0; }}
.msg {{ border-left: 4px solid var(--accent); padding: .5rem .75rem; background: color-mix(in srgb,
  var(--accent) 10%, Canvas); margin: 1rem 0; }}
button, input[type=text], input[type=email] {{ font: inherit; width: 100%; padding: .65rem .8rem;
  border-radius: .5rem; border: 1px solid color-mix(in srgb, CanvasText 30%, Canvas); }}
button {{ background: var(--accent); color: #fff; border-color: var(--accent); cursor: pointer;
  margin-top: .5rem; }}
button.secondary {{ background: transparent; color: var(--accent); }}
input[type=checkbox] {{ margin-right: .5rem; }}
hr {{ border: 0; margin: 1.2rem 0;
  border-top: 1px solid color-mix(in srgb, CanvasText 20%, Canvas); }}
.small {{ font-size: .85rem; opacity: .8; }}
a {{ color: var(--accent); }}
img.logo {{ max-height: 2.5rem; margin-bottom: 1rem; }}
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


class Pages:
    def __init__(self, cfg):
        self.cfg = cfg

    def _shell(self, title: str, body: str, note: str | None = None) -> str:
        c = self.cfg
        logo = (
            f'<img class="logo" src="{_e(c.branding.logo_path)}" alt="">'
            if c.branding.logo_path
            else ""
        )
        msg = f'<div class="msg" role="alert">{_e(note)}</div>' if note else ""
        return (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta name="robots" content="noindex">'
            f"<title>{_e(title)} · {_e(c.app_name)}</title>"
            f'<link rel="stylesheet" href="{_e(c.api_prefix)}/auth.css"></head>'
            f"<body><main>{logo}<h1>{_e(title)}</h1>{msg}{body}</main></body></html>"
        )

    def _post(self, path: str, inner: str, nxt: str | None = None) -> str:
        hidden = f'<input type="hidden" name="next" value="{_e(nxt)}">' if nxt else ""
        return (
            f'<form method="post" action="{_e(self.cfg.api_prefix + path)}">{hidden}{inner}</form>'
        )

    def login(
        self,
        *,
        nxt: str,
        note: str | None,
        email_ok: bool,
        paused_note: str | None,
    ) -> str:
        c = self.cfg
        out = []
        if c.google:
            out.append(self._post("/google/start", "<button>Continue with Google</button>", nxt))
        if c.github:
            out.append(self._post("/github/start", "<button>Continue with GitHub</button>", nxt))
        if c.email:
            if email_ok:
                out.append("<hr>")
                out.append(
                    self._post(
                        "/email/start",
                        '<label for="email">Email</label>'
                        '<input id="email" name="email" type="email" autocomplete="email" '
                        'required maxlength="254"><button>Email me a code</button>',
                        nxt,
                    )
                )
            else:
                out.append(f'<div class="msg">{_e(paused_note or MESSAGES["generic"])}</div>')
        if c.demo.enabled:
            out.append("<hr>")
            out.append(
                self._post("/demo", '<button class="secondary">Try the demo</button>')
                + '<p class="small">Made-up data, reset every night. No sign-up.</p>'
            )
        out.append(
            f'<p class="small">By continuing you accept the <a href="{_e(c.branding.terms_url)}">'
            f'terms</a> and the <a href="{_e(c.branding.privacy_url)}">privacy notice</a>. '
            "You must be 18 or older.</p>"
        )
        return self._shell("Sign in", "".join(out), note)

    def code(self, *, note: str | None) -> str:
        body = self._post(
            "/email/verify",
            '<label for="code">6-digit code</label><input id="code" name="code" type="text" '
            'inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" maxlength="8" '
            "required autofocus><button>Verify</button>",
        )
        body += '<p class="small">The code is valid for 10 minutes.</p>'
        body += f'<p class="small"><a href="{_e(self.cfg.api_prefix)}/login">Start over</a></p>'
        return self._shell("Enter your code", body, note)

    def welcome(self, *, masked_email: str, note: str | None, nxt: str, handle: str = "") -> str:
        c = self.cfg
        body = f"<p>Signing in as <strong>{_e(masked_email)}</strong>.</p>" + self._post(
            "/welcome",
            '<label for="handle">Handle (optional, shown instead of your email)</label>'
            f'<input id="handle" name="handle" type="text" value="{_e(handle)}" '
            'maxlength="32" autocomplete="off">'
            '<p><label><input type="checkbox" name="consent" value="1" required>'
            f'I\'ve read the <a href="{_e(c.branding.terms_url)}">terms</a> and '
            f'<a href="{_e(c.branding.privacy_url)}">privacy notice</a> and I\'m 18 or '
            "older.</label></p><button>Create my account</button>",
            nxt,
        )
        return self._shell(f"Create your {c.app_name} account", body, note)

    def reauth(self, *, methods: list[tuple[str, str]], note: str | None, nxt: str) -> str:
        """`methods`: (identity id, label) pairs, chosen by id and never typed."""
        forms = "".join(
            self._post(f"/reauth/{_e(iid)}", f"<button>{_e(label)}</button>", nxt)
            for iid, label in methods
        )
        return self._shell(
            "Confirm it's you", "<p>Please sign in again to continue.</p>" + forms, note
        )

    def error(self, *, note: str) -> str:
        link = f'<p><a href="{_e(self.cfg.api_prefix)}/login">Back to sign in</a></p>'
        return self._shell("Something went wrong", link, note)

    def local(self, *, handle: str, nxt: str) -> str:
        body = self._post("/local", f"<button>Continue as {_e(handle)}</button>", nxt)
        return self._shell("Local sign-in", "<p>This copy runs on your own machine.</p>" + body)

    def signin_link(self, *, token: str) -> str:
        body = self._post(
            "/signin-link",
            f'<input type="hidden" name="token" value="{_e(token)}"><button>Sign in</button>',
        )
        return self._shell("Admin sign-in link", body)
