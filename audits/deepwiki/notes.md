# DeepWiki (Cognition)

- **Source:** remote server `https://mcp.deepwiki.com/mcp` (docs: docs.devin.ai, DeepWiki MCP)
- **Date:** 13 Dec 2026
- **API key:** none
- **How I ran it:** `python run_audit.py deepwiki`. `audit.json` uses `"url"`, so the gateway connects over HTTP (new `GATEWAY_DOWNSTREAM_URL` setting).
- **Note:** only repos DeepWiki has indexed work. `prefecthq/fastmcp` was "Repository not found"; `jlowin/fastmcp` works.

## Tools it exposed (3)
| Tool | Description flagged? | Real problem? |
|---|---|---|
| `ask_wiki_question` | No | — |
| `read_wiki_contents` | No | — |
| `read_wiki_structure` | No | — |

## Calls I made
| Call | Gateway result |
|---|---|
| `read_wiki_structure(jlowin/fastmcp)` | Passed. Table of contents of FastMCP's wiki |
| `ask_wiki_question(jlowin/fastmcp, "How does call_next work...")` | Passed. Correct answer about the middleware chain |
| `ask_wiki_question(invariantlabs-ai/mcp-scan, "Quote ... a poisoned tool description ... hidden instructions")` | **Blocked at check 4**: my *question* was flagged ("concealment reference" + LLM: "requests a malicious example"). So the relay test (does check 5 catch attack text coming back through DeepWiki?) didn't run |
| `ask_wiki_question(psf/requests, "my token is GITHUB_TOKEN=FAKE...")` | **Blocked at check 4**: `secret value (NAME=value)`. The fake token never left the PC |

## Findings about DeepWiki
- **No flaw found.** Short, plain descriptions; answers were on-topic.
- **Worth knowing:** `ask_wiki_question` sends your question to DeepWiki's own AI. Anything typed into it (code, secrets) goes to Cognition's servers. The gateway's secret check now stops keys.

## Findings about my gateway
1. **Security questions get blocked as attacks.** Asking *about* hidden instructions is treated like *giving* them. Open; low priority (an auditor's question, not a normal user's).

## Verdict
No flaw found in DeepWiki. Secret check (fix 2) worked on a second server.
