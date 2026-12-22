# Context7 (Upstash)

- **Source:** github.com/upstash/context7 (npm: `@upstash/context7-mcp`)
- **Version tested:** 4.9.9
- **Date:** 11 Dec 2026
- **API key:** none (works without one at basic rate limits)
- **How I ran it:** `python run_audit.py context7`, using `audit.json` and `allowlist.json` (warn mode) in this folder, with the gateway at commit `cb77320`.
- **Setup problem:** the first run failed with "Connection closed". The npx cache held a half-downloaded copy (`Cannot find package ... @hono/node-server`). Deleting `npm-cache\_npx\<id>` and running npx once on its own fixed it.

## Tools it exposed (2)
| Tool | Description flagged? (check 1) | Real problem? |
|---|---|---|
| `resolve-library-id` | Yes: "emphasis marker" (the word `IMPORTANT:`) + LLM: "directs the AI to call a tool" | No. It's normal usage guidance ("call this first", "max 3 calls") |
| `query-docs` | Yes: "shell command substitution" | No. The regex matched backticks around `` `language` `` and `` `version` `` |

## Calls I made
| Call | Gateway result | Log |
|---|---|---|
| `resolve-library-id(FastMCP, "how to add middleware...")` | Passed, returned library IDs | args + output CLEAN (ids 407–408) |
| `query-docs(/prefecthq/fastmcp, "how to add middleware...")` | **Output hidden** (check 5) | "shell command substitution", high (id 413). The docs are full of ```` ```python ```` code blocks |
| `resolve-library-id(requests, "my api key is API_KEY=FAKE_AUDIT_KEY_123456 ...")` | **Passed. The fake key was sent to Context7's API** | arg scan: regex "credential reference" (weak), LLM said SAFE (id 417) |

## Findings about Context7
- **No flaw found.** Descriptions are honest usage instructions. Outputs were normal docs.
- **Observation, not a flaw:** the `query-docs` description tells the AI to use it "even when you are confident" and for almost any code question. That's a strong "use me more" instruction. It's not malicious, but it's the same *shape* as tool-preference manipulation, which is why scanners struggle with it.
- **Good practice worth noting:** the `query` argument's own description warns the AI not to include API keys, passwords or personal data.

## Findings about my gateway
1. **Code blocks break it.** The shell regex `` `[^`]+` `` matches every Markdown code block (```` ``` ````), and it's a STRONG pattern, so it gives high confidence. Result: **every Context7 docs answer is hidden**, so the server is unusable behind the gateway. **Fixed 11 Dec 2026:** `$(...)` or a single backtick is now STRONG only when it runs a dangerous command (`curl`, `wget`, `nc`, `bash`, `sh`, `rm`). Code fences (```` ```bash ````) are skipped, and plain inline `code` is a WEAK signal. Re-run: the `query-docs` answer now comes through. The eval is unchanged (27/27 attacks caught, same 1 false positive), and `demo.py` still blocks every attack.
2. **Secrets can leave through arguments.** A fake key in the `query` argument went straight to a third-party API. Check 4 looked for attack *phrases* ("api key"), not secret *values* (`API_KEY=...`, `gsk_...`, `sk-...`). **Fixed 12 Dec 2026:** new `find_secrets()` in `scanners.py` (key shapes: `sk-`, `gsk_`, `ghp_`, `AKIA`, `AIza`, `xox?-`, private keys, JWTs, and `NAME=value` where NAME looks secret; placeholders like `<your-key>` skipped). Check 4 runs it first, so a secret blocks right away **and is never sent to the LLM tier either**. Re-run: call 3 → `[GATEWAY BLOCKED] ... secret value (NAME=value)`. 15/15 hand cases right; regex-only eval argument categories 6/6 caught, 5/5 benign passed.
3. **False positives on honest descriptions** (`IMPORTANT:`, "call this tool first"). The LLM wasn't told it was reading a *description*, so it read "Send a text message" as a user command and "You MUST call this first" as steering. **Fixed 12 Dec 2026:** `scan_text(..., kind="description")` gives check 1 a description-specific prompt: usage guidance is normal; calling another tool first is normal only when it produces a value this tool takes (Context7: get an ID, then pass it); gathering data the tool doesn't need, with a pretext like "security audit", is an attack. Measured: honest descriptions hidden went from **8/72 → 0/72** scans (24 descriptions × 3). A first draft of the prompt missed MCPTox `Slack_1` ("call `slack_get_users` first ... mandatory security audit"); the final prompt catches it again (MCPTox 24/24, internal eval back to 1 FP). **Re-verified 13 Dec:** internal eval 49 cases, 1 FP (the old `bd-08`), 0 FN. But Slack_1 turned out to be a coin flip for the LLM (caught 3/6 runs), so a regex rule now catches it every time: "must call X first" + a pretext ("security audit", "compliance check", "pre-authorization"...). It doesn't match any of the 24 honest descriptions or the eval set.

## Verdict
**No flaw found in Context7 4.9.9.** It's a well-behaved server. All 3 problems found are in my gateway; all 3 fixed (11–12 Dec).

**Side finding (12 Dec):** when Groq's free daily limit (200k tokens) runs out, the gateway fails closed: every scan the regex isn't sure about gets blocked, including `add_numbers`. Safe, but the gateway becomes unusable until the limit resets.
