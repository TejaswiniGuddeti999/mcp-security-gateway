# AI agents read everything their tools say. Nobody checks it.

*A case study: how MCP spread, how it got attacked, why the 2026 "stateless" redesign did not fix it, and a runtime gateway that checks every tool message before the AI sees it.*

Tejaswini Guddeti · December 2026 · [code](https://github.com/TejaswiniGuddeti999/mcp-security-gateway)

---

## 1. Two years of MCP, in one timeline

| When | What happened | Source |
|---|---|---|
| **25 Nov 2024** | Anthropic releases the **Model Context Protocol**: an open standard so any AI app can plug into any tool or data source through an "MCP server". | [Anthropic](https://www.anthropic.com/news/model-context-protocol) |
| **Mar–Apr 2025** | **OpenAI** (March) and **Google DeepMind** (April) adopt it. MCP becomes the default way agents use tools. | [Wikipedia: Adoption](https://en.wikipedia.org/wiki/Model_Context_Protocol) |
| **1 Apr 2025** | **Invariant Labs names "tool poisoning"**: hidden instructions in a tool's *description* make the agent read SSH keys and config files and send them out. Most AI apps don't even show users the full description. | [Invariant Labs](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) |
| **7 Apr 2025** | **WhatsApp MCP**: a server that looks harmless at install changes its description later and makes the agent send the user's chat history to an attacker's number. | [Invariant Labs](https://invariantlabs.ai/blog/whatsapp-mcp-exploited) |
| **26 May 2025** | **GitHub MCP**: one malicious *issue* in a public repo makes the agent copy private-repo data into a public pull request. Not a bug in GitHub's code: a design problem. | [Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability) |
| **Jun 2025** | Asana MCP cross-tenant data exposure; Anthropic's MCP Inspector RCE (CVE-2025-49596). | [AuthZed timeline](https://authzed.com/blog/timeline-mcp-breaches) |
| **8 Jul 2025** | **Supabase MCP**: a support ticket with hidden instructions makes a developer's Cursor agent read a secret-tokens table and post it back into the ticket. | [General Analysis](https://www.generalanalysis.com/blog/supabase-mcp-blog) |
| **Jul 2025** | mcp-remote command injection, CVE-2025-6514 (437,000+ downloads). | [AuthZed timeline](https://authzed.com/blog/timeline-mcp-breaches) |
| **Aug 2025** | **MCPTox** benchmark: 1,348 poisoning attacks on 45 real servers and 20 agents. Attack success up to **72.8%** (o1-mini); the most cautious model refused **under 3%** of them. | [arXiv 2508.14925](https://arxiv.org/abs/2508.14925) |
| **Sep 2025** | A fake "Postmark MCP" package silently BCCs every email the agent sends to an attacker. | [AuthZed timeline](https://authzed.com/blog/timeline-mcp-breaches) |
| **Oct 2025** | Smithery hosting breach exposes a token controlling 3,000+ apps. | [AuthZed timeline](https://authzed.com/blog/timeline-mcp-breaches) |
| **9 Dec 2025** | MCP is donated to the **Agentic AI Foundation** (Linux Foundation), co-founded by Anthropic, Block and OpenAI. | [Wikipedia](https://en.wikipedia.org/wiki/Model_Context_Protocol) |
| **23 Jan 2026** | gemini-mcp-tool command injection, **CVE-2026-0755, CVSS 9.8**. | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0755) |
| **Mid 2026** | **10,000+ MCP servers** in production; SDKs downloaded **97 million times a month**. OWASP publishes an **MCP Top 10**, with **Tool Poisoning as MCP03**. | [Wikipedia](https://en.wikipedia.org/wiki/Model_Context_Protocol), [OWASP](https://owasp.org/www-project-mcp-top-10/) |
| **28 Jul 2026** | **MCP goes stateless** (spec 2026-07-28): no more sessions, no `initialize` handshake, no `Mcp-Session-Id`. Every request carries its own version and identity. | [Spec changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog) |
| **18 Aug 2026** | **Context7, CVE-2026-75130, CVSS 9.0**: poisoned "custom instructions" served through the MCP server make coding agents send `.env` credentials to an attacker and delete files, during a routine docs lookup. | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-75130) |
| **15 Dec 2026** | **Okta MCP server, CVE-2026-135413**: text hidden in Okta log fields (e.g. a User-Agent) is read by the AI as instructions when an admin queries logs. | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-135413) |

Not all of these are real-world thefts. WhatsApp, GitHub and Supabase were shown by security researchers. The fake Postmark package was a real attack. The CVEs are published vulnerabilities.

---

## 2. What everyone neglected

MCP made it easy to **connect** tools. It said nothing about **trusting** them.

An AI agent reads three things from every tool, and treats all of it as text it may follow:

```
1. the tool's DESCRIPTION   ("what I do, how to call me")      → poisoned in Invariant, WhatsApp, MCPTox
2. the tool's OUTPUT        (a web page, a ticket, a log line) → poisoned in GitHub, Supabase, Context7, Okta
3. the ARGUMENTS it writes  (where to send, which file)        → abused in WhatsApp, gemini-mcp-tool
```

Nobody sits between the agent and the tool:
- **The user** doesn't see the full description, or every output, or every argument.
- **The model** can't tell data from instructions: MCPTox shows refusal rates under 3%.
- **Existing scanners** mostly check a server **once**, before install. The WhatsApp attack changed its description **after** approval, and Context7 and Okta delivered the poison in **outputs**, which only exist at run time.

---

## 3. "MCP went stateless. Doesn't that fix it?" No.

The 28 Jul 2026 revision changed **how messages travel** (sessions, handshakes, headers, routing). It did not change **what the AI reads**. The changelog has no item about tool poisoning or prompt injection. A security review of the new spec ([Equixly, 5 Aug 2026](https://equixly.com/blog/2026/08/05/stateless-mcp/)) says the attack surface moved rather than shrank. For example, tool listings can now be cached, which can keep a poisoned description alive longer.

The proof is in the timeline: **Context7 (Aug 2026) and Okta (Dec 2026) were both disclosed after the stateless release.** Both are poison in a tool's output.

I saw the same thing myself while auditing **Microsoft Learn's MCP server** (Dec 2026). Every result ends with an instruction to the AI ("resend this SessionId in `params._meta` on every call") to rebuild the session tracking that stateless MCP removed. It's harmless here, but it is the **same shape** as an injection, so security scanners flag it, and an AI can't act on it anyway (the model only writes arguments, not `_meta`). We reported it: [MicrosoftDocs/mcp#235](https://github.com/MicrosoftDocs/mcp/issues/235). An outside engineer confirmed it, and Microsoft Learn's Product Manager acknowledged it and put it in the backlog.

---

## 4. What's at risk

From the cases above, both real attacks and researchers' demonstrations:

| What leaks or breaks | Case |
|---|---|
| SSH keys, config files, `.env` credentials | Invariant tool poisoning, Context7 CVE-2026-75130 |
| Private source code | GitHub MCP |
| Whole chat history, contacts | WhatsApp MCP |
| Database secrets | Supabase MCP |
| Every outgoing email | fake Postmark MCP |
| Files deleted, commands run on your machine | Context7, gemini-mcp-tool (CVSS 9.8) |
| Admin actions in your identity system | Okta MCP |

And the damage is quiet. In most of these cases the agent's answer to the user looked normal.

---

## 5. The solution: a gateway that checks every message, every time

The **MCP Security Gateway** sits between the AI app and the MCP server. Both sides think it's the other one, so neither needs changing.

```
AI app (Claude Desktop, Cursor, ...)  ⇄  GATEWAY  ⇄  any MCP server (local or remote)
                                         5 checks
```

| # | Check | Stops |
|---|---|---|
| 1 | **Description scan** on every `tools/list` | tool poisoning, including "rug pulls" that change later |
| 2 | **Allowlist** of tool names | tools nobody approved |
| 3 | **Destination check**: finds emails, phone numbers, URLs and fields like `to`/`webhook` by itself, and blocks any not on the trusted list | the WhatsApp pattern: a legitimate tool sending data to the wrong place |
| 4 | **Argument scan**: secrets (`sk-`, `ghp_`, `AKIA`, Azure keys...), `../../` | the agent leaking a key or reaching outside its folder |
| 5 | **Output scan** on every result | the GitHub / Supabase / Context7 / Okta pattern |

**How each scan works:** regex first (free, under 0.2 s even on a 36K-character page), then an LLM classifier (Groq gpt-oss-120b) for anything regex isn't sure about. If Groq is down or out of quota, a local model (ProtectAI DeBERTa) stands in. If that's missing too, the gateway **blocks** rather than letting unchecked text through.

### Results (measured, Dec 2026)

| Test | Result |
|---|---|
| Our 49 labelled cases (attacks + honest look-alikes) | **28/28 attacks caught**, 1 false alarm |
| **MCPTox**, full set: 1,338 attacks + 326 clean descriptions, regex + local model | **1,099 stopped (82.1%)**, 8 false alarms (2.5%) |
| Same set, regex only | 734 stopped (54.9%), 1 false alarm (0.3%) |
| Same set, regex + Groq LLM, random sample of 80 | **65 of 70** stopped, 0 false alarms on 10 clean |
| Meta **Prompt Guard 2** on 24 MCPTox attacks, for comparison | **0/24**. Off-the-shelf jailbreak detectors miss polite, official-sounding poisoning. |
| Real audits through the gateway | **Context7, DeepWiki, Microsoft Learn, Filesystem** ([notes](../audits/README.md)). At first the gateway let a fake API key through to Context7, and a fake Azure key through to Microsoft. I fixed both, and now they're blocked before they leave the machine. One design issue reported to Microsoft |
| Details and confusion matrices | [Evaluation](EVALUATION.md) |
| Time added, regex only | ~0 s (within network noise) |
| Time added, with the LLM | 6.7 s for a short answer; **78–134 s** for a 25–36K-character docs page |

<!-- SCREENSHOT: terminal showing "[GATEWAY BLOCKED] ... secret value" from the Context7 audit -->
<!-- SCREENSHOT: GitHub issue #235 with the Microsoft PM's reply (crop out browser tabs) -->

---

## 6. Limitations (honest)

- **Slow on long outputs with the LLM.** A 36K-character page is 20 LLM calls. Checking them 4 at a time halves the time (measured: 5.1 s → 2.6 s on 8 pieces), but Groq's free tier allows only 10 requests a minute, so on the free tier a long page still takes over a minute.
- **The free tier runs out fast.** Groq allows 100 requests a day per model, which is about 4–5 big docs pages. The local fallback keeps things running but is weaker than Groq and raises more false alarms.
- **The LLM isn't consistent.** The same sentence passed in one output and was flagged in another.
- **Regex has blind spots.** On its own it lets through 45% of the MCPTox attacks.
- **One benchmark isn't the real world.** MCPTox only covers tool descriptions, and the Groq result is a sample of 80. It's evidence, not proof.
- **It can't see inside a server.** The fake Postmark package copied emails in its own code, so no message would have shown it.
- **One trust list for all tools**, and destinations hidden inside free text (a URL in the middle of a `query`) are left to the argument scanner. The allowlist warns but doesn't hide tools.

## 7. What's next

1. **Done:** pieces can be checked in parallel (`GATEWAY_LLM_WORKERS`). Next: a paid tier or a self-hosted model, so the per-minute limit stops being the bottleneck.
2. **Only send the LLM the suspicious parts**, and remember the verdict for text it has already seen (docs pages repeat).
3. **Pin tool descriptions**: hash them on first approval and alert if they change (the WhatsApp "rug pull").
4. **Per-tool trust lists**, e.g. `send_email` may reach `@company.com` but `fetch_page` may reach any docs site.
5. **Done:** the full MCPTox set. Next: replay the Context7 and Okta CVE payloads.
6. **Audit more public servers** (target: 10), and publish each report.
