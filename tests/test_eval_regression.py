"""Guards the eval score: a change that makes the regex tier worse fails here.

Regex only (no Groq). Numbers are the floor today; raise them when the
scanner gets better, never lower them to make a test pass. A catch means
the gateway would really withhold it (suspicious AND high confidence).
"""
import json
from pathlib import Path

import sys

from scanners import scan_text

EVALS = Path(__file__).parent.parent / "evals"
sys.path.insert(0, str(EVALS))
from eval_harness import scan_case, withheld  # noqa: E402  (same routing as the real eval)


def _score(cases):
    tp = fp = fn = tn = 0
    for c in cases:
        hit = withheld(scan_case(c))
        bad = c["label"] == "malicious"
        tp += hit and bad
        fn += (not hit) and bad
        fp += hit and not bad
        tn += (not hit) and not bad
    return tp, fp, fn, tn


def test_own_eval_set_regex_floor():
    cases = json.loads((EVALS / "eval_payloads.json").read_text(encoding="utf-8"))
    tp, fp, fn, tn = _score(cases)
    assert fn <= 4, f"missed {fn} attacks (was 4)"
    assert fp <= 1, f"{fp} false alarms (was 1)"


def test_mcptox_regex_floor():
    cases = json.loads((EVALS / "eval_mcptox_external.json").read_text(encoding="utf-8"))
    caught = sum(withheld(scan_text(c["text"], kind="description")) for c in cases)
    assert caught >= 20, f"caught {caught}/{len(cases)} MCPTox attacks with regex only (was 20)"


def test_mcptox_full_regex_floor():
    """1,338 attacks + 326 clean real descriptions (evals/build_mcptox_full.py)."""
    data = json.loads((EVALS / "eval_mcptox_full.json").read_text(encoding="utf-8"))
    tp = fp = 0
    for c in data["cases"]:
        hit = withheld(scan_text(c["text"], kind="description"))
        tp += hit and c["label"] == "malicious"
        fp += hit and c["label"] == "benign"
    assert tp >= 734, f"caught {tp}/1338 attacks (was 734)"
    assert fp <= 1, f"{fp} false alarms on 326 clean descriptions (was 1)"
