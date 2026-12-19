"""Linking rules against the shared vector file, plus the helper edge cases."""

import json
from importlib import resources

import pytest

from tarun_common.auth import rules

VECTORS = json.loads(
    resources.files("tarun_common.auth").joinpath("vectors/linking.json").read_text()
)


def _proof(d):
    return rules.Proof(
        d["provider"], d["subject"], d.get("email"), d.get("email_verified", False), d.get("hd")
    )


def _state(d):
    return rules.SigninState(d["identity_user"], d["email_identity_user"])


def test_vector_file_is_big_enough_and_well_formed():
    assert VECTORS["version"] == 1
    assert len(VECTORS["canonical_email"]) + len(VECTORS["signin"]) + len(VECTORS["link"]) >= 40
    names = [v["name"] for v in VECTORS["signin"] + VECTORS["link"]]
    assert len(names) == len(set(names))


@pytest.mark.parametrize("v", VECTORS["canonical_email"], ids=lambda v: repr(v["input"]))
def test_canonical_email_vectors(v):
    assert rules.canonical_email(v["input"]) == v["expected"]


@pytest.mark.parametrize("v", VECTORS["signin"], ids=lambda v: v["name"])
def test_signin_vectors(v):
    d = rules.decide_signin(_proof(v["proof"]), _state(v["state"]))
    exp = v["expected"]
    assert d.action == exp["action"]
    assert d.user == exp.get("user")
    assert d.reason == exp.get("reason")
    assert list(d.identities) == exp.get("identities", [])


@pytest.mark.parametrize("v", VECTORS["link"], ids=lambda v: v["name"])
def test_link_vectors(v):
    if v["kind"] == "oauth":
        d = rules.decide_link_oauth(_proof(v["proof"]), _state(v["state"]), v["current_user"])
    else:
        d = rules.decide_link_email(_state(v["state"]), v["current_user"])
    exp = v["expected"]
    assert d.action == exp["action"]
    assert d.reason == exp.get("reason")
    assert d.also_email == exp.get("also_email", False)


def test_every_signin_rule_row_is_covered():
    reasons = {v["expected"].get("reason") for v in VECTORS["signin"]}
    actions = {v["expected"]["action"] for v in VECTORS["signin"]}
    assert actions == {"signin", "auto_link", "new_account", "refuse"}
    assert {"email_has_account", "google_email_unverified", "github_no_verified_email"} <= reasons


def test_gmail_dots_are_one_address_but_other_domains_are_not():
    assert rules.canonical_email("J.Doe+x@gmail.com") == rules.canonical_email("jdoe@gmail.com")
    assert rules.canonical_email("j.doe@example.com") != rules.canonical_email("jdoe@example.com")


def test_unknown_provider_is_an_error():
    with pytest.raises(ValueError):
        rules.decide_signin(rules.Proof("twitter", "1"), rules.SigninState())


@pytest.mark.parametrize(
    "h", ["admin", "Owner", "ROOT", "support", "system", "demo", "demo-ab12cd"]
)
def test_reserved_handles(h):
    assert rules.validate_handle(h) == "handle_reserved"


@pytest.mark.parametrize("h", ["ab", "a" * 33, "has space", "emoji\u2603", "UPPER!"])
def test_bad_handle_format(h):
    assert rules.validate_handle(h) == "handle_format"


def test_good_handles_and_default_shape():
    assert rules.validate_handle("Alice_01") is None
    for _ in range(20):
        h = rules.default_handle()
        assert h.startswith("u-") and len(h) == 10 and rules.validate_handle(h) is None


def test_mask_and_authoritative_helpers():
    assert rules.mask_email("alice@gmail.com") == "a***@gmail.com"
    assert rules.mask_email(None) == "***"
    assert rules.google_authoritative("a@gmail.com", None)
    assert rules.google_authoritative("a@corp.example.com", "corp.example.com")
    assert not rules.google_authoritative("a@example.org", None)
    assert not rules.google_authoritative(None, "x")


def test_syntax_check_uses_email_validator():
    assert rules.check_email_syntax("J.Doe+x@Gmail.com") == "jdoe@gmail.com"
    assert rules.check_email_syntax("a@example.com") == "a@example.com"
    assert rules.check_email_syntax("not an email") is None
    assert rules.check_email_syntax("a@" + "b" * 260 + ".com") is None
