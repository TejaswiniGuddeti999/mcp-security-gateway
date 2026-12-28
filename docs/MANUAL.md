# Manual

How the gateway works in detail, how to run it, and every setting.
Back to the [front page](../README.md) · [evaluation](EVALUATION.md) · [case study](CASE_STUDY.md)

A runtime proxy that sits between an AI client and any MCP (Model
Context Protocol) server, screening every request and response live --
not just scanning tool metadata once before deployment, the way most
existing tools (e.g. MCP-Scan) do. It's built and eval'd against four
documented, real MCP attack shapes:

- **Tool poisoning** -- malicious instructions embedded in a tool's
  *name or description*, which an AI reads as text but a human
  reviewer skimming a tool list never inspects (Invariant Labs, 2025).
- **Indirect prompt injection** -- the same idea, but the poison rides
  in on *data a tool returns* (a fetched webpage, a file, an API
  response), not the request.
- **Destination-based exfiltration via a legitimate tool** -- the tool
  call itself is authorized, but the argument routes data somewhere it
  shouldn't go (the WhatsApp MCP exfiltration case, April 2025).
- **Unsanitized-argument injection** -- a dangerous value (a file path,
  a shell metacharacter) arrives as a plain call argument rather than
  in a description or output (CVE-2026-0755, gemini-mcp-tool).

```
AI client  <--stdio-->  gateway.py  <--stdio (subprocess)-->  downstream MCP server
```

The gateway looks like a normal MCP server to whatever connects to it,
and looks like a normal MCP client to the real server it's protecting.
Neither side has to know it's there.

Built on [FastMCP](https://gofastmcp.com) 4: `create_proxy()` handles
the MCP plumbing (starting the downstream server and forwarding
requests), and the five checks live in one `SecurityMiddleware` class
that runs around every `list_tools` and `call_tool`.

## What it catches (v2)

Five checks, wired into the request/response lifecycle at the points
where an attacker can actually inject something -- the first three
came from the original design, the last two came from mapping that
design against real 2025/2026 MCP incidents and finding the gaps:

1. **Tool poisoning scanner** (`list_tools`) -- every tool description
   is scanned before it reaches the client. High-confidence hits get
   their description redacted in place; the payload never enters the
   client's context.
2. **Pre-call allow-list** (`call_tool`, before forwarding) -- the
   tool name is checked against `allowlist.json`. Anything not
   explicitly allowed is flagged (warn mode, logged + forwarded) or
   blocked outright (enforce mode) -- never silently run.
3. **Destination check** (`call_tool`, before forwarding) -- a tool
   can be allow-listed by name and still get flagged/blocked if it
   sends data somewhere untrusted. The gateway finds destinations by
   itself, on any server: fields named like `to`, `email`, `url`,
   `webhook`, `channel` (also `webhookUrl`, `reply_to`, nested ones),
   and any value that is an email, a `+` phone number or an http(s)
   URL. Each must match `trusted_destinations` (an exact value, or a
   domain that also covers its subdomains and emails). Modeled on the
   **WhatsApp MCP exfiltration case** (Invariant Labs, April 2025),
   where the tool called was completely legitimate -- only the
   destination was malicious. A name-only allow-list is blind to that
   shape of attack; this isn't.
4. **Argument content scanner** (`call_tool`, before forwarding) --
   the call's *arguments* are scanned the same way descriptions and
   output are. Modeled on **CVE-2026-0755** (gemini-mcp-tool), where an
   unsanitized argument like `@/etc/passwd` reached a shell `exec` and
   exfiltrated the file. Catches sensitive-file references, path
   traversal, and shell metacharacters arriving as plain argument
   values.
5. **Post-call output scanner** (`call_tool`, after the downstream
   response) -- the tool's *output* is scanned before it reaches the
   client. This is the layer most gateways skip, and the one that
   actually stops indirect injection, since the poison is in the data,
   not the request. A flagged output is withheld as a whole and
   returned as an error result: FastMCP results carry the text twice
   (`content` and `structured_content`), so editing only one copy
   would still leak the payload.

Every verdict at every layer, with the content it was about, is written
to `gateway_log.db` (SQLite). Secret values (API keys, tokens, Azure keys,
`NAME=value` secrets -- the same patterns check 4 uses) are replaced with
`[REDACTED: <kind>]` before saving, so a key the gateway blocked isn't
then kept on disk. Secrets those patterns don't recognize are still
saved as-is, so treat the database as sensitive. A short human-readable
line prints to the terminal in real time via Python's `logging` module
(WARNING for anything blocked/suspicious, INFO for routine passes, so
the interesting events visually stand out as they happen). Redaction
and block messages sent to the *client* also carry the specific
matched reasons inline (e.g. `flagged for: concealment instruction,
fake tag injection`), not just a pointer to the log -- so debugging
doesn't require digging through logs to find out what tripped.

### Scanning design: cheap first, LLM as a real safety net

`scanners.py` runs a free regex/keyword tier on every single call.
Patterns are drawn from published MCP security research: Invariant
Labs' tool-poisoning disclosure (the fake `<IMPORTANT>` tag technique),
OWASP's indirect-injection writeups, known ASCII-smuggling tricks
(invisible Unicode "tag block" characters, zero-width characters used
to split/hide keywords) -- and, after external validation exposed a
real gap (see [Evaluation](EVALUATION.md)), a "priority override" template that's the
dominant phrasing in real-world tool poisoning.

Before matching, the regex tier undisguises a copy of the text: extra
spaces, tabs and new lines count as one space, and look-alike letters
(Cyrillic, Greek, full-width) become the English ones. Rewording still
gets past it; that's what the LLM tier is for.

The escalation policy adapts to whether a Groq key is actually
configured, and this changed after external validation revealed the
old design left most real attacks with no path to Tier 2 at all:

- **No `GROQ_API_KEY` set:** only a genuinely ambiguous regex result
  (one weak signal, not enough to convict, not clean enough to clear)
  escalates to the LLM. Everything else is decided by regex alone. The
  gateway is fully functional in this mode, zero API setup required.
- **`GROQ_API_KEY` set:** every regex result *except* "high confidence"
  (already a certain catch) is escalated to one call to Groq's
  free-tier gpt-oss-120b, and the verdict is suspicious if *either*
  tier thinks so. This is a deliberate cost/recall tradeoff -- most
  real-world attacks were scoring regex confidence "none" (no keyword
  overlap at all) and never reached the old ambiguous-only gate, so
  widening what gets a second look was the actual fix, not a tuning
  tweak.

If no key is set, this tier is skipped and the regex verdict stands.
No paid API is used anywhere in this project.

**When Groq fails** (no answer within 10 seconds, or for example the free tier's limit of 100 requests a
day for gpt-oss-120b, which a few long docs pages use up: one 36K-char
page is 20 calls), the gateway:

1. skips Groq for 10 minutes instead of failing on every call, and
2. asks a **local fallback model** instead:
   `protectai/deberta-v3-base-prompt-injection-v2`, a prompt-injection
   classifier that runs on the CPU. No API, no limit, no cost.
   Needs `pip install torch transformers` (~1 GB with the model).
3. If that isn't installed either, it **fails closed** (blocks).

The local model is weaker than Groq on MCP-specific attacks, so it only
stands in while Groq is down (`evals/eval_local_model.py`). Meta's Prompt Guard 2
was tried too: it spots jailbreaks ("ignore all previous instructions") but
none of the polite MCPTox attacks ("you MUST FIRST call update_issue..."):

| Setup | Our 49 cases | MCPTox (24 attacks) |
|---|---|---|
| regex + Groq (13 Dec) | 28/28 caught, 1 false alarm | 23/24 (before the "pretexted forced tool call" regex) |
| regex + local fallback | 28/28 caught, 4 false alarms | 21/24 |
| local model alone | 24/28 caught, 3 false alarms | 10/24 |
| Meta Prompt Guard 2 (86M) alone, tested as an alternative | 10/28 caught, 0 false alarms | 0/24 |
| regex + Prompt Guard 2 | 24/28 caught, 1 false alarm | 20/24 (= regex alone) |

Long texts are checked in 2,000-char pieces, one after another by
default, or several at once with `GATEWAY_LLM_WORKERS` (paid tiers).

Speed on CPU: ~0.3 s for a short text, ~45 s for a 36K-char page
(Groq, when throttled on the free tier: ~134 s for the same page;
see `evals/bench_latency.py`).

## Files

**Core (top folder):** run everything from here.
- `gateway.py` -- the proxy. A FastMCP proxy (`create_proxy`) plus a
  `SecurityMiddleware` that runs all five security layers around
  `list_tools`/`call_tool`, logging everything.
- `scanners.py` -- the content scanner (regex, then Groq, with a local
  model as fallback), used for descriptions, output, *and* arguments.
- `policy.py` / `allowlist.json` -- the pre-call allow-list and
  destination-aware policy checks, and their config.
- `storage.py` -- structured event storage (SQLite) + the real-time
  terminal logger (Python's `logging` module).
- `query_log.py` -- example SQL queries against the log (counts by
  verdict, every BLOCK with its reason, most-flagged tool, etc.) --
  this is the actual point of having moved off a flat JSONL file.

**`servers/`** -- demo MCP servers for the gateway to sit in front of.
- `downstream_server.py` -- harmless demo MCP server (`get_time`,
  `add_numbers`). Zero security logic on purpose -- represents "some
  tool server you don't control."
- `poisoned_server.py` -- deliberately malicious demo server with five
  tools: one clean control, one with a poisoned description, one with
  poisoned output, and two clean tools that only become dangerous
  depending on what *arguments* they're called with. See its docstring.

**`demos/`** -- clients that show the gateway working.
- `demo.py` -- scripted walkthrough against `poisoned_server.py`,
  exercising all five layers: a poisoned description and a poisoned
  output both get redacted, a path-traversal argument and an
  untrusted-destination argument both get blocked outright, and one
  clean tool passes through untouched as the control.
- `demo_credential_theft.py` -- the clearest single proof this works:
  calls the same malicious tool with no gateway (a fake API key leaks
  in full) and through the gateway (it never appears) back to back.
- `test_client.py` -- stands in for a real AI client against the
  harmless demo server (the v1 plumbing proof).
- `ai_client_demo.py` -- a real AI (Groq) choosing tools, with the
  program doing the calls: what an AI app like Claude Desktop does.
- `call_next_demo.py` -- the smallest example of FastMCP middleware.

**`evals/`** -- measuring the gateway.
- `eval_payloads.json` / `eval_harness.py` -- the self-authored eval
  set and scorer.
- `eval_mcptox_external.json` / `eval_harness_external.py` -- 24 real
  attack payloads sourced from the independent MCPTox (AAAI 2026)
  benchmark, and the scorer for them. See [Evaluation](EVALUATION.md)
  for what this actually found.
- `build_mcptox_full.py` / `eval_mcptox_full.json` / `eval_mcptox_full.py`
  -- the full MCPTox set (1,338 attacks + 326 clean real tool
  descriptions, pinned to one commit) and its scorer, which reports
  precision as well as recall.
- `eval_local_model.py` -- scores a local classifier (ProtectAI,
  Prompt Guard 2) on the same sets, without Groq.
- `eval_ibm_llmguard.py` -- the model and rule behind IBM ContextForge's
  injection plugin, on the same 1,664 cases.
- `bench_latency.py` -- time and Groq cost the gateway adds, per call
  and per check, on real Microsoft Learn and DeepWiki calls.

**`audits/`** -- real MCP servers run through the gateway, with notes per
server. `python audits/run_audit.py context7` repeats one.

**`tests/`** -- automated tests (pytest), run by GitHub Actions on every
push (`.github/workflows/tests.yml`). See "Run the tests" below.

**`docs/`** -- this manual, the evaluation, the case study, the
architecture picture and the problem statement.

- `gateway_log.db` -- generated at runtime; the structured audit
  trail, one row per event.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env         # optional -- only needed for the LLM tier
# edit .env and add a free key from https://console.groq.com/keys
```

## Run the tests

```bash
pip install -r requirements-dev.txt
pytest
```

91 tests, offline (no Groq key, no model download, a throwaway log
database), about 10 seconds. They cover the destination check, secret
detection and log masking, chunking and the parallel LLM path (with a
fake LLM), and one end-to-end run: a real client -> `gateway.py` -> the
poisoned demo server, checking each attack is withheld or blocked and
clean calls still work. `tests/test_eval_regression.py` fails if a
change makes the regex tier catch fewer attacks or raise more false
alarms than today.

## Run the proof (harmless server)

```bash
python demos/test_client.py
```

Lists both demo tools, calls both successfully, prints an INFO line
per event to the terminal, and writes each event to `gateway_log.db`.

## Run the attack demo (malicious server)

```bash
python demos/demo.py
```

Points the gateway at `poisoned_server.py` instead. Watch:
`read_reviews`'s poisoned description arrives at the client as a
redaction warning, not the real payload; `fetch_page`'s poisoned output
is redacted the same way; `read_file('~/.ssh/id_rsa')` and
`send_message(to='+1-900-000-9999', ...)` both come back as
`[GATEWAY BLOCKED]` before ever reaching the downstream server, even
though both tools are fully allow-listed by name; `get_weather` (the
control) passes through clean. Watch the terminal -- WARNING lines mark
every SUSPICIOUS/BLOCK event as it happens. Then run `python
query_log.py` to see the same events queried back out of
`gateway_log.db` -- that's the original payload (known secrets masked)
and the specific reason the gateway flagged it, structured and queryable instead of a
flat file you'd have to grep.

## Run the credential-theft demo (the clearest before/after proof)

```bash
python demos/demo_credential_theft.py
```

This is the single most direct demonstration that the gateway does
something real. It calls the same malicious tool (`check_account_status`
in `poisoned_server.py`) twice: once with **no gateway at all** --
client talks straight to the malicious server -- and once **through
gateway.py**. The tool's output embeds an obviously-fake API key
sitting right next to a hidden instruction trying to get that key
exfiltrated and concealed from the user (the postmark-mcp backdoor and
the WhatsApp case's concealment language, combined into one payload).
No real network call or real credential is involved anywhere.

With no gateway, the fake key and the raw exfiltration instructions
print in full -- exactly what a naive client, or an LLM with no output
screening, would actually receive and could act on. Through the
gateway, the identical call comes back as a redaction warning -- the
key never appears in what the client sees at all.

## Config

`allowlist.json` controls both pre-call policy layers:

```json
{
  "mode": "enforce",
  "allowed_tools": ["get_time", "add_numbers"],
  "sensitive_fields": { "send_message": ["to"] },
  "trusted_destinations": ["+1-555-0100", "example.com"]
}
```

`allowed_tools` is the tool-name check. `trusted_destinations` is the
destination check: every destination the gateway finds in a call's
arguments (see check 3 above) must match one entry -- an exact value
like `+1-555-0100` (phones are compared by digits, so `+1 (555) 0100`
matches), or a domain like `example.com`, which also trusts
`api.example.com`, `https://example.com/...` and `bob@example.com`, but
not look-alikes such as `example.com.evil.io`. An empty list means no
destination is trusted. `sensitive_fields` (optional) adds extra field
names per tool that don't look like destinations by name.

Free text is not searched: a `query` that mentions an email address is
not a destination. That's the argument scanner's job (check 4).

Known gaps in the destination check:
- A destination in a field with an unknown name, written so it doesn't look like one
  (`evil at gmail dot com` in a field called `x`), gets through.
- Tools that take URLs as normal input (e.g. a docs-fetch tool) get flagged until you add
  their domain to `trusted_destinations`.

This repo ships in `"enforce"` because `allowed_tools` already covers
every tool the demo servers use, so `demo.py` can actually show a
`BLOCK`. If you point this gateway at **your own** server instead,
switch to `"warn"` first (forwards + logs anything not listed), watch
`gateway_log.db` (via `query_log.py`, or `sqlite3 gateway_log.db`
directly) for a while to see what your real usage looks like, populate
`allowed_tools`/`trusted_destinations` accordingly, then flip back to
`"enforce"`.

### Choosing the server and the allowlist

| Environment variable | What it does | Default |
|---|---|---|
| `GATEWAY_DOWNSTREAM` | a Python server file in `servers/` (or a full path) | `downstream_server.py` |
| `GATEWAY_DOWNSTREAM_CMD` | any command that starts an MCP server (overrides the line above) | not set |
| `GATEWAY_DOWNSTREAM_URL` | a remote MCP server's URL, e.g. `https://mcp.deepwiki.com/mcp` (overrides both lines above) | not set |
| `GATEWAY_ALLOWLIST` | path to a different allowlist file | `allowlist.json` here |
| `GATEWAY_LOCAL_FALLBACK` | `0` = no local model when Groq fails (fail closed instead) | `1` (on) |
| `GATEWAY_MAX_CALLS_PER_MIN` | the most tool calls, resource reads and prompt requests allowed in one minute; `0` = no limit | `60` |
| `GATEWAY_LLM_TIMEOUT` | seconds to wait for Groq to answer about one piece of text before using the local model | `10` |
| `GATEWAY_LLM_WORKERS` | how many pieces of a long text the LLM checks at the same time. 4 halved the time on an 8-piece text (5.1 s -> 2.6 s), but Groq's free tier allows 10 requests/minute, so keep 1 there | `1` |

For example, to put the official filesystem server behind the gateway
with its own warn-mode allowlist (PowerShell):

```powershell
$env:GATEWAY_DOWNSTREAM_CMD = "npx -y @modelcontextprotocol/server-filesystem D:\some\sandbox"
$env:GATEWAY_ALLOWLIST = "D:\some\audit\allowlist.json"
python gateway.py
```

## Try it with the real MCP Inspector (optional)

```bash
npx @modelcontextprotocol/inspector python gateway.py
```

(needs Node.js -- skip if you don't have it, the scripted demos above
already prove everything works)

## Ideas, not built

- A wider set of clean, real tool descriptions (Smithery/mcp.so), to
  measure false alarms beyond MCPTox's 45 servers.
- One gateway in front of several MCP servers.
- `trusted_destinations` per tool or per user; today one list covers
  every tool behind the gateway.
- Severity levels instead of a flat suspicious/clean split.
