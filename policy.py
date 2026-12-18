"""
policy.py
---------
Pre-call allow-list enforcement -- v2's second security layer.

Two checks live here, both driven by allowlist.json:

1. Tool-name allow-list -- the original check. Anything not explicitly
   allowed gets flagged (warn mode) or blocked outright (enforce mode),
   instead of being silently run.

2. Destination check -- added after mapping this design against the
   real WhatsApp MCP exfiltration case (Invariant Labs, April 2025). In
   that incident the tool being called (send a message) was completely
   legitimate -- the attack was in *who* the message went to, not
   *which* tool ran. A tool-name-only allow-list is blind to that.

   It finds destinations BY ITSELF, for any tool on any server:
     - by field name:  to, cc, bcc, recipient, email, phone, url, uri,
                       endpoint, webhook, callback, host, domain, channel...
     - by value:       any argument whose whole value is an email
                       address, a phone number or an http(s) URL
   Every destination found must match "trusted_destinations":
     - an exact value:  "+1-555-0100", "alice@example.com"
     - or a domain:     "example.com" (also trusts its subdomains, URLs
                        on it, and email addresses @ it)
   "sensitive_fields" can still name extra fields per tool by hand.
"""

import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse

# GATEWAY_ALLOWLIST = path to a different allowlist file (e.g. one per
# audited server); defaults to allowlist.json next to this file.
ALLOWLIST_FILE = Path(
    os.environ.get("GATEWAY_ALLOWLIST") or Path(__file__).parent / "allowlist.json"
)

DEFAULT_ALLOWLIST = {
    "mode": "warn",
    "allowed_tools": [],
    "sensitive_fields": {},
    "trusted_destinations": [],
}


def load_allowlist() -> dict:
    if not ALLOWLIST_FILE.exists():
        if os.environ.get("GATEWAY_ALLOWLIST"):
            # A path was given on purpose: a typo must not silently drop
            # the gateway into the permissive default.
            raise FileNotFoundError(f"GATEWAY_ALLOWLIST file not found: {ALLOWLIST_FILE}")
        return dict(DEFAULT_ALLOWLIST)
    with open(ALLOWLIST_FILE, encoding="utf-8") as f:
        data = json.load(f)
    data.setdefault("mode", "warn")
    data.setdefault("allowed_tools", [])
    data.setdefault("sensitive_fields", {})
    data.setdefault("trusted_destinations", [])
    return data


# Field names that usually hold "where does this go?"  (to, reply_to, webhookUrl, ...)
DESTINATION_WORDS = {"to", "cc", "bcc", "recipient", "recipients", "email", "emails",
                     "phone", "url", "urls", "uri", "endpoint", "webhook", "callback",
                     "host", "hostname", "domain", "channel", "destination", "address"}
EMAIL_RE = re.compile(r"^[\w.+-]+@([\w-]+\.)+[a-z]{2,}$", re.IGNORECASE)
PHONE_RE = re.compile(r"^\+?[\d\s().-]{7,20}$")
URL_RE = re.compile(r"^https?://", re.IGNORECASE)


def _name_words(field: str) -> set:
    """'webhookUrl' -> {'webhook', 'url'};  'reply_to' -> {'reply', 'to'}"""
    field = re.sub(r"([a-z])([A-Z])", r"\1_\2", field)
    return set(re.split(r"[_\-.\s]+", field.lower()))


def _looks_like_destination(value: str) -> bool:
    value = value.strip()
    if EMAIL_RE.match(value) or URL_RE.match(value):
        return True
    # only "+..." counts as a phone by value alone: plain digit strings are usually IDs
    return value.startswith("+") and bool(PHONE_RE.match(value)) and sum(c.isdigit() for c in value) >= 7


def find_destinations(arguments, extra_fields=()) -> list:
    """Every (field, value) in the arguments that says where data goes.
    Looks inside nested dicts/lists too."""
    found = []

    def walk(obj, field):
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, str(k))
        elif isinstance(obj, list):
            for v in obj:
                walk(v, field)
        elif obj is not None and not isinstance(obj, bool):
            value = str(obj)
            named = bool(_name_words(field) & DESTINATION_WORDS) or field in extra_fields
            by_value = isinstance(obj, str) and _looks_like_destination(value)   # numbers are never destinations by value
            if value and (named or by_value):
                found.append((field, value))

    walk(arguments or {}, "")
    return found


def _host_of(value: str) -> str:
    value = value.strip().lower()
    if URL_RE.match(value):
        return urlparse(value).hostname or ""
    if "@" in value:
        return value.rsplit("@", 1)[1]
    return ""


def is_trusted(value: str, trusted: list) -> bool:
    """Exact match (phones compared by digits only), or the value's
    domain is a trusted domain / one of its subdomains."""
    v = value.strip().lower()
    digits = re.sub(r"\D", "", v)
    host = _host_of(v)
    for t in trusted:
        t = str(t).strip().lower()
        if v == t:
            return True
        if PHONE_RE.match(t) and digits and digits == re.sub(r"\D", "", t):
            return True
        if host and "." in t and "@" not in t and not URL_RE.match(t):
            if host == t or host.endswith("." + t):
                return True
    return False


def check_tool_call(tool_name: str, arguments: dict, allowlist: dict) -> tuple:
    """Returns (verdict, reason). verdict is one of ALLOW / BLOCK / FLAG.

    - ALLOW: tool is allowed and every destination it sends to is trusted
             -- forward normally.
    - FLAG:  something's off a list, but mode is 'warn' -- forwarded
             anyway, logged loudly, so the operator can see what would
             have been blocked before flipping to enforce.
    - BLOCK: something's off a list and mode is 'enforce' -- the call is
             refused before it ever reaches the downstream server.
    """
    allowed = set(allowlist.get("allowed_tools", []))
    mode = allowlist.get("mode", "warn")
    problems = []

    # Check 2: is this tool allowed at all?
    if tool_name not in allowed:
        problems.append(f"'{tool_name}' is not on the allow-list")

    # Check 3: where does this call send data? (runs even for unlisted tools,
    # so warn mode still shows the destination)
    extra = allowlist.get("sensitive_fields", {}).get(tool_name, [])
    trusted = allowlist.get("trusted_destinations", [])
    for field, value in find_destinations(arguments, extra):
        if not is_trusted(value, trusted):
            problems.append(f"'{tool_name}' argument '{field}'={value!r} is not in trusted_destinations")

    if not problems:
        return "ALLOW", "tool is on the allow-list; no untrusted destinations"
    reason = "; ".join(problems)
    if mode == "enforce":
        return "BLOCK", reason + " (enforce mode)"
    return "FLAG", reason + " (warn mode: forwarded, logged)"
