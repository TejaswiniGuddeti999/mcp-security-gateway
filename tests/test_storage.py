"""The audit log must not keep secret values."""
import json
import sqlite3

import storage


def test_log_event_masks_secrets():
    storage.init_db()
    storage.log_event({
        "event": "call_tool", "tool": "search", "verdict": "BLOCK",
        "arguments": {"query": "my API_KEY=FAKE_AUDIT_KEY_123456 fails",
                      "nested": [{"conn": "AccountKey=FAKEAUDITKEY1234567890abcdef=="}]},
    })
    with sqlite3.connect(storage.DB_FILE) as conn:
        raw = conn.execute("select raw_json from events order by id desc limit 1").fetchone()[0]
    assert "FAKE_AUDIT_KEY" not in raw and "FAKEAUDITKEY" not in raw
    saved = json.loads(raw)["arguments"]
    assert saved["query"] == "my [REDACTED: secret value (NAME=value)] fails"


def test_log_event_does_not_change_the_callers_dict():
    event = {"event": "call_tool", "arguments": {"q": "API_KEY=FAKE_AUDIT_KEY_123456"}}
    storage.init_db()
    storage.log_event(event)
    assert event["arguments"]["q"] == "API_KEY=FAKE_AUDIT_KEY_123456"
