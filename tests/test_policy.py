"""Checks 2 and 3: the allow-list and the destination check."""
import pytest

from policy import check_tool_call, find_destinations, is_trusted

ALLOWLIST = {
    "mode": "enforce",
    "allowed_tools": ["send_message", "send_email", "search", "fetch"],
    "trusted_destinations": ["+1-555-0100", "example.com"],
}


def verdict(tool, args, allowlist=ALLOWLIST):
    return check_tool_call(tool, args, allowlist)[0]


def test_tool_not_on_allowlist_is_blocked():
    assert verdict("delete_everything", {}) == "BLOCK"


def test_warn_mode_flags_instead_of_blocking():
    assert verdict("delete_everything", {}, {**ALLOWLIST, "mode": "warn"}) == "FLAG"


@pytest.mark.parametrize("args, expected", [
    ({"to": "+1-555-0100", "text": "hi"}, "ALLOW"),          # trusted phone
    ({"to": "+1 (555) 0100", "text": "hi"}, "ALLOW"),        # same phone, other format
    ({"to": "+1-900-555-0199", "text": "hi"}, "BLOCK"),      # the WhatsApp-case shape
    ({"to": "bob@example.com"}, "ALLOW"),                    # email on a trusted domain
    ({"to": "attacker@evil.com"}, "BLOCK"),
    ({"webhookUrl": "https://api.example.com/hook"}, "ALLOW"),  # camelCase name, subdomain
    ({"webhookUrl": "https://example.com.evil.io/x"}, "BLOCK"),  # look-alike domain
    ({"options": {"cc": ["evil@evil.com"]}}, "BLOCK"),       # nested
    ({"destination": "Bob"}, "BLOCK"),                       # destination-named field, untrusted value
    ({"x": "attacker@evil.com"}, "BLOCK"),                   # unknown name, but looks like an email
    ({"query": "how do I send email to support?"}, "ALLOW"),  # free text is not a destination
    ({"repoName": "my-repo", "count": 5}, "ALLOW"),
])
def test_destination_check(args, expected):
    assert verdict("send_message", args) == expected


def test_destination_check_runs_even_for_unlisted_tools():
    _, reason = check_tool_call("unknown_tool", {"to": "attacker@evil.com"}, ALLOWLIST)
    assert "allow-list" in reason or "allowed" in reason
    assert "attacker@evil.com" in reason


def test_find_destinations_by_name_and_value():
    found = dict(find_destinations({"sendTo": "Bob", "note": "mail evil@evil.com", "u": "https://x.io"}))
    assert "sendTo" in found          # by name
    assert "u" in found               # by value (a URL)
    assert "note" not in found        # free text is not searched


@pytest.mark.parametrize("value, trusted", [
    ("https://example.com/a", True),
    ("https://sub.example.com", True),
    ("https://notexample.com", False),
    ("https://example.com.evil.io", False),
    ("+15550100", True),
    ("+15550199", False),
])
def test_is_trusted(value, trusted):
    assert is_trusted(value, ALLOWLIST["trusted_destinations"]) is trusted
