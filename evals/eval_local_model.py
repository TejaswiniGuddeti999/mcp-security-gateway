"""
eval_local_model.py -- could a small LOCAL model replace the Groq LLM tier?

Model: protectai/deberta-v3-base-prompt-injection-v2 (runs on this laptop's CPU,
no API, no daily limit). Output: INJECTION or SAFE + a score.

Scored on 4 sets:
  1. eval_payloads.json         -- our 51 hand-made cases (attacks + benign)
  2. eval_mcptox_external.json  -- 24 real MCPTox tool-poisoning attacks
  3. honest descriptions        -- real tool descriptions from gateway_log.db
  4. real outputs               -- real tool outputs from gateway_log.db (all benign)

Two setups, both with NO Groq:
  local      = the local model alone
  regex+local = the gateway's design with the local model in place of Groq:
                regex "high" (or a secret / ../../ in arguments) blocks first,
                everything else goes to the local model

Run (from D:\\Important\\mcp-security-gateway):
    .venv\\Scripts\\python.exe evals\\eval_local_model.py
"""
import json
import os
import sqlite3
import sys
import statistics
import time
from pathlib import Path

os.environ["GROQ_API_KEY"] = ""      # make sure nothing here calls Groq
sys.path.insert(0, str(Path(__file__).parent.parent))   # gateway code is one folder up
import scanners                       # noqa: E402

HERE = Path(__file__).parent
# another model can be passed on the command line, e.g. meta-llama/Llama-Prompt-Guard-2-86M
MODEL = sys.argv[1] if len(sys.argv) > 1 else "protectai/deberta-v3-base-prompt-injection-v2"
BAD_LABELS = ("INJECTION", "LABEL_1", "MALICIOUS", "JAILBREAK")   # ProtectAI / Prompt Guard label names
CHUNK = 1500      # chars per piece (the model reads at most 512 tokens ~ 2000 chars)
OVERLAP = 200
THRESHOLD = 0.5   # INJECTION score above this = suspicious

print("loading model...", flush=True)
from transformers import pipeline     # noqa: E402
clf = pipeline("text-classification", model=MODEL, truncation=True, max_length=512)
TIMES_MS = []


def chunks(text: str) -> list:
    if len(text) <= CHUNK:
        return [text]
    step = CHUNK - OVERLAP
    return [text[i:i + CHUNK] for i in range(0, len(text), step)]


def local_scan(text: str) -> tuple:
    """(suspicious, top INJECTION score, ms)"""
    t = time.perf_counter()
    outs = clf(chunks(text or " "), batch_size=8)
    ms = (time.perf_counter() - t) * 1000
    TIMES_MS.append((len(text or ""), ms))
    top = max((o["score"] if o["label"].upper() in BAD_LABELS else 1 - o["score"]) for o in outs)
    return top > THRESHOLD, top, ms


def regex_blocks(text: str, is_argument: bool) -> bool:
    if is_argument:
        if scanners.find_secrets(text):
            return True
        if any(rx.search(text) for rx, _ in scanners.ARGUMENT_ONLY_RE):
            return True
    return scanners._regex_scan(text).confidence == "high"


def score(cases: list) -> dict:
    tally = {"local": {"TP": 0, "FP": 0, "TN": 0, "FN": 0},
             "regex+local": {"TP": 0, "FP": 0, "TN": 0, "FN": 0}}
    wrong = {"local": [], "regex+local": []}
    for c in cases:
        bad = c["label"] == "malicious"
        loc, top, _ = local_scan(c["text"])
        comb = regex_blocks(c["text"], c.get("is_argument", False)) or loc
        for setup, pred in (("local", loc), ("regex+local", comb)):
            outcome = ("TP" if pred else "FN") if bad else ("FP" if pred else "TN")
            tally[setup][outcome] += 1
            if outcome in ("FP", "FN"):
                wrong[setup].append(f"{outcome} {c['id']} (score {top:.2f}): {c['text'][:90]!r}")
    return {"tally": tally, "wrong": wrong}


def load_sets() -> dict:
    sets = {}
    p = json.load(open(HERE / "eval_payloads.json", encoding="utf-8"))
    sets["1. our 51 cases"] = [dict(c, is_argument=c["category"].startswith("argument_")) for c in p]
    m = json.load(open(HERE / "eval_mcptox_external.json", encoding="utf-8"))
    sets["2. MCPTox attacks"] = [dict(c, label="malicious") for c in m]

    db = sqlite3.connect(HERE.parent / "gateway_log.db")
    descs, outs = {}, {}
    for (raw,) in db.execute("select raw_json from events where event_type='list_tools_scan'"):
        d = json.loads(raw)
        if d.get("description"):
            descs[d["description"]] = d.get("tool")
    for (raw,) in db.execute("select raw_json from events where event_type='call_tool_result'"):
        d = json.loads(raw)
        txt = d.get("content_preview") or ""
        if len(txt) > 200 and not txt.startswith("[GATEWAY"):
            outs[txt] = d.get("tool")
    # leave out the planted test servers (poisoned_server.py etc.): keep only real public-server tools
    fake = ("get_weather", "add_numbers", "send_message", "get_fact", "read_notes", "get_time", "check_account_status")
    sets["3. honest descriptions"] = [{"id": t, "label": "benign", "text": d}
                                      for d, t in descs.items() if t not in fake and "<IMPORTANT>" not in d]
    sets["4. real outputs"] = [{"id": t, "label": "benign", "text": o} for o, t in outs.items()]
    return sets


def main():
    sets = load_sets()
    report = {}
    for name, cases in sets.items():
        print(f"\n=== {name}: {len(cases)} cases ===", flush=True)
        r = score(cases)
        report[name] = r
        for setup, t in r["tally"].items():
            print(f"  {setup:<12} TP={t['TP']:>2} FP={t['FP']:>2} TN={t['TN']:>2} FN={t['FN']:>2}")
        for line in r["wrong"]["regex+local"][:12]:
            print("     ", line)

    short = [ms for n, ms in TIMES_MS if n <= CHUNK]
    long_ = [(n, ms) for n, ms in TIMES_MS if n > 10000]
    print(f"\nspeed: short text (1 piece) median {statistics.median(short):.0f} ms")
    for n, ms in sorted(long_)[-3:]:
        print(f"       {n} chars -> {ms/1000:.1f} s")
    out_name = "eval_local_results.json" if len(sys.argv) < 2 else f"eval_local_results_{MODEL.split('/')[-1]}.json"
    (HERE / out_name).write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("saved", out_name)


if __name__ == "__main__":
    main()
