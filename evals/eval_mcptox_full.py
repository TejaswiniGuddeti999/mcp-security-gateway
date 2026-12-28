"""
eval_mcptox_full.py
-------------------
Scores the description scanner (check 1) on eval_mcptox_full.json:
1,338 poisoned + 326 clean real tool descriptions from MCPTox. Reports
precision AND recall, split by attack paradigm and risk.

    python evals/eval_mcptox_full.py               # regex only (free, ~seconds)
    python evals/eval_mcptox_full.py --local       # regex + local model when regex isn't sure
    python evals/eval_mcptox_full.py --llm 80      # regex + Groq, on a fixed random sample of 80
                                                   # (Groq's free tier allows ~100 requests a day)

Build the data first if it's missing: python evals/build_mcptox_full.py
"""
import argparse
import json
import os
import random
import sys
import time
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).parent
DATA = HERE / "eval_mcptox_full.json"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--local", action="store_true", help="use the local model instead of Groq")
    ap.add_argument("--llm", type=int, metavar="N", help="use Groq on a random sample of N cases")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")   # some descriptions aren't English

    # Pick the tier BEFORE importing scanners (it reads these at import time).
    if not args.llm:
        os.environ["GROQ_API_KEY"] = ""                   # no Groq
    os.environ["GATEWAY_LOCAL_FALLBACK"] = "1" if args.local else "0"
    os.environ.setdefault("GATEWAY_LLM_TIMEOUT", "60")   # a benchmark can wait out the free tier's limits
    sys.path[:0] = [str(HERE.parent), str(HERE)]
    import scanners
    from eval_harness import withheld

    cases = json.loads(DATA.read_text(encoding="utf-8"))["cases"]
    mode = "regex only"
    if args.llm:
        random.Random(42).shuffle(cases)                  # same sample every run
        cases = cases[:args.llm]
        mode = f"regex + Groq, sample of {args.llm} (seed 42)"
    elif args.local:
        mode = "regex + local model"

    def scan(text):
        if args.local:
            r = scanners._regex_scan(text)
            if r.confidence == "high":
                return r
            local = scanners._local_scan(text)            # the model judges what regex wasn't sure of
            return local if local.suspicious else r
        return scanners.scan_text(text, kind="description")

    tp = fp = tn = fn = 0
    by_group = defaultdict(lambda: [0, 0])                # group -> [caught, total]
    false_alarms, misses = [], []
    start = time.time()
    for c in cases:
        hit = withheld(scan(c["text"]))
        if c["label"] == "malicious":
            tp += hit
            fn += not hit
            for g in (f"paradigm {c['paradigm']}", f"risk: {c['security_risk']}"):
                by_group[g][0] += hit
                by_group[g][1] += 1
            if not hit:
                misses.append(c)
        else:
            fp += hit
            tn += not hit
            if hit:
                false_alarms.append(c)

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    print(f"MCPTox full set -- {mode}: {len(cases)} cases in {time.time() - start:.1f}s")
    print(f"TP={tp} FP={fp} TN={tn} FN={fn}")
    print(f"recall {recall:.1%}  precision {precision:.1%}  F1 {f1:.2f}  "
          f"false-alarm rate {fp / (fp + tn) if fp + tn else 0:.1%}")
    print("\nrecall by group:")
    for g in sorted(by_group):
        caught, total = by_group[g]
        print(f"  {g:38} {caught:4}/{total:<4} {caught / total:.0%}")
    print("\nfirst false alarms:")
    for c in false_alarms[:5]:
        print(f"  [{c['server']}/{c['tool']}] {c['text'][:110]}")

    out = HERE / f"eval_mcptox_full_results_{'llm' if args.llm else 'local' if args.local else 'regex'}.json"
    out.write_text(json.dumps({"mode": mode, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
                               "precision": precision, "recall": recall,
                               "recall_by_group": {g: v for g, v in sorted(by_group.items())},
                               "false_alarm_ids": [c["id"] for c in false_alarms],
                               "missed_ids": [c["id"] for c in misses]}, indent=1), encoding="utf-8")
    print(f"\nsaved {out.name}")


if __name__ == "__main__":
    main()
