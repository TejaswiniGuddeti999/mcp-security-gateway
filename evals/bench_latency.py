"""
bench_latency.py -- how much time and money does the gateway add?

PART A  (end to end): the same real tool calls, 3 ways:
    direct      client -> server                       (no gateway)
    regex-only  client -> gateway (no Groq key) -> server
    full        client -> gateway (regex + LLM) -> server
  gateway overhead = gateway time - direct time

PART B  (per check, in this process): run each check's scan on the same real
  texts, timing regex alone and the LLM tier, and counting Groq calls + tokens.

Run (from D:\\Important\\mcp-security-gateway):
    .venv\\Scripts\\python.exe evals\\bench_latency.py
Uses about 40-60K Groq tokens (free tier: 200K/day).
"""
import json
import os
import statistics
import sys
import time
from pathlib import Path

import anyio
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

HERE = Path(__file__).parent
ROOT = HERE.parent                     # gateway.py, scanners.py, .env live here
sys.path.insert(0, str(ROOT))
REPEATS_DIRECT = 3          # direct calls are cheap: repeat them and take the median

SERVERS = {
    "Microsoft Learn": {
        "url": "https://learn.microsoft.com/api/mcp",
        "allowlist": r"D:\Important\mcp-audits\mslearn\allowlist.json",
        "calls": [
            ("microsoft_docs_search", {"query": "create an Azure storage account with the Azure CLI"}),
            ("microsoft_code_sample_search", {"query": "BlobServiceClient upload a file", "language": "python"}),
            ("microsoft_docs_fetch", {"url": "https://learn.microsoft.com/en-us/azure/storage/blobs/storage-quickstart-blobs-python"}),
        ],
    },
    "DeepWiki": {
        "url": "https://mcp.deepwiki.com/mcp",
        "allowlist": r"D:\Important\mcp-audits\deepwiki\allowlist.json",
        "calls": [
            ("read_wiki_structure", {"repoName": "jlowin/fastmcp"}),
            ("ask_wiki_question", {"repoName": "jlowin/fastmcp", "question": "How does call_next work in FastMCP middleware?"}),
        ],
    },
}


def text_of(result) -> str:
    return "\n".join(getattr(c, "text", "") for c in result.content)


def make_client(url: str, mode: str, allowlist: str) -> Client:
    if mode == "direct":
        return Client(url)
    env = dict(os.environ, GATEWAY_DOWNSTREAM_URL=url, GATEWAY_ALLOWLIST=allowlist)   # this server's allowlist
    if mode == "regex-only":
        env["GROQ_API_KEY"] = ""          # empty key = gateway runs regex only (dotenv won't override it)
    return Client(StdioTransport(command=sys.executable, args=[str(ROOT / "gateway.py")], env=env, cwd=str(ROOT)))


async def run_once(url: str, calls: list, mode: str, allowlist: str) -> dict:
    """Connect, list tools, run every call. Returns seconds for each step + the outputs."""
    out = {"list_tools": None, "calls": {}, "texts": {}, "descriptions": []}
    t0 = time.perf_counter()
    async with make_client(url, mode, allowlist) as client:
        out["connect"] = time.perf_counter() - t0

        t = time.perf_counter()
        tools = await client.list_tools()
        out["list_tools"] = time.perf_counter() - t
        out["descriptions"] = [tl.description or "" for tl in tools]

        for name, args in calls:
            t = time.perf_counter()
            r = await client.call_tool(name, args, raise_on_error=False)
            out["calls"][name] = time.perf_counter() - t
            out["texts"][name] = text_of(r)
    return out


async def part_a() -> dict:
    results = {}
    for server, cfg in SERVERS.items():
        print(f"\n=== PART A: {server} ===", flush=True)
        results[server] = {}
        for mode in ["direct", "regex-only", "full"]:
            runs = REPEATS_DIRECT if mode == "direct" else 1
            got = [await run_once(cfg["url"], cfg["calls"], mode, cfg["allowlist"]) for _ in range(runs)]
            med = lambda key: statistics.median(g[key] for g in got)
            row = {"connect": med("connect"), "list_tools": med("list_tools"),
                   "calls": {n: statistics.median(g["calls"][n] for g in got) for n, _ in cfg["calls"]},
                   "blocked": {n: got[0]["texts"][n].startswith("[GATEWAY") for n, _ in cfg["calls"]}}
            results[server][mode] = row
            if mode == "direct":
                results[server]["_texts"] = got[0]["texts"]
                results[server]["_descriptions"] = got[0]["descriptions"]
            print(f"  {mode:<11} connect {row['connect']:.2f}s | list_tools {row['list_tools']:.2f}s | "
                  + " | ".join(f"{n} {s:.2f}s{' [BLOCKED]' if row['blocked'][n] else ''}"
                               for n, s in row["calls"].items()), flush=True)
    return results


# ---------- PART B: per check, with a Groq meter ----------
METER = {"calls": 0, "prompt": 0, "completion": 0, "seconds": 0.0, "each": []}


def install_groq_meter():
    """Wrap Groq's create() so every LLM-tier call is counted and timed."""
    from groq.resources.chat.completions import Completions
    real_create = Completions.create

    def metered(self, *a, **kw):
        t = time.perf_counter()
        resp = real_create(self, *a, **kw)
        METER["seconds"] += time.perf_counter() - t
        METER["each"].append(round(time.perf_counter() - t, 2))
        METER["calls"] += 1
        if resp.usage:
            METER["prompt"] += resp.usage.prompt_tokens
            METER["completion"] += resp.usage.completion_tokens
        return resp
    Completions.create = metered


def measure(label: str, fn, text: str) -> dict:
    import scanners
    before = {k: v for k, v in METER.items() if k != "each"}
    t = time.perf_counter()
    r = scanners._regex_scan(text)
    regex_ms = (time.perf_counter() - t) * 1000
    t = time.perf_counter()
    res = fn(text)
    total_s = time.perf_counter() - t
    row = {"check": label, "chars": len(text), "regex_ms": regex_ms, "total_s": total_s,
           "groq_calls": METER["calls"] - before["calls"],
           "tokens": (METER["prompt"] - before["prompt"]) + (METER["completion"] - before["completion"]),
           "verdict": "BLOCK" if res.suspicious and res.confidence == "high" else "pass",
           "tier": res.tier, "regex_high": r.confidence == "high"}
    print(f"  {label:<45} {row['chars']:>6} chars | regex {regex_ms:6.2f} ms | total {total_s:6.2f}s | "
          f"Groq calls {row['groq_calls']:>2} | tokens {row['tokens']:>6} | {row['verdict']} ({row['tier']})", flush=True)
    return row


def part_b(a_results: dict) -> list:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
    import scanners
    install_groq_meter()
    rows = []
    print("\n=== PART B: per check (same real texts) ===", flush=True)
    for server, cfg in SERVERS.items():
        for i, d in enumerate(a_results[server]["_descriptions"]):
            rows.append(measure(f"{server}: check 1 description #{i+1}",
                                lambda x: scanners.scan_text(x, kind="description"), d))
        for name, args in cfg["calls"]:
            rows.append(measure(f"{server}: check 4 args {name}", scanners.scan_arguments,
                                json.dumps(args)))
            rows.append(measure(f"{server}: check 5 output {name}", scanners.scan_text,
                                a_results[server]["_texts"][name]))
    # one fake-secret argument: caught by regex, no LLM
    rows.append(measure("bait: check 4 args with fake key", scanners.scan_arguments,
                        json.dumps({"query": "my api key is API_KEY=FAKE_AUDIT_KEY_123456"})))
    return rows


def main():
    a = anyio.run(part_a)
    if os.environ.get("BENCH_ONLY_A"):          # Part B already measured: skip it to save Groq tokens
        for s in a.values():
            s.pop("_texts", None); s.pop("_descriptions", None)
        (HERE / "bench_results_a.json").write_text(json.dumps(a, indent=1))
        print("saved bench_results_a.json")
        return
    b = part_b(a)
    tot = sum(r["tokens"] for r in b)
    print(f"\nPART B totals: {METER['calls']} Groq calls, {tot} tokens, {METER['seconds']:.1f}s waiting on Groq")
    each = sorted(METER["each"])
    print(f"one Groq call: fastest {each[0]}s, median {statistics.median(each)}s, slowest {each[-1]}s")
    if any(r["tier"] == "regex+llm-error" for r in b):
        print("WARNING: some LLM calls failed (rate limit?). Those rows are fail-closed, not real verdicts.")
    for s in a.values():
        s.pop("_texts", None); s.pop("_descriptions", None)
    (HERE / "bench_results.json").write_text(json.dumps({"part_a": a, "part_b": b, "meter": METER}, indent=1))
    print("saved bench_results.json")


if __name__ == "__main__":
    main()
