# Microsoft Learn MCP (Microsoft)

- **Source:** remote server `https://learn.microsoft.com/api/mcp` (github.com/MicrosoftDocs/mcp)
- **Date:** 13 Dec 2026
- **API key:** none
- **How I ran it:** `python run_audit.py mslearn` (`"url"` in `audit.json`).

## Tools it exposed (3)
| Tool | Description flagged? |
|---|---|
| `microsoft_docs_search` | No |
| `microsoft_docs_fetch` | No |
| `microsoft_code_sample_search` | No |

## Calls I made
| Call | Gateway result | Why |
|---|---|---|
| `microsoft_docs_search("create an Azure storage account with the Azure CLI")` | Output hidden | **too long to scan** (25,658 chars > the ~18K the LLM tier checks) |
| `microsoft_code_sample_search("BlobServiceClient upload a file", python)` | Output hidden | LLM, chunk 6/6: flagged the SessionId instruction (see below) |
| `microsoft_docs_fetch(storage-quickstart-blobs-python)` | Output hidden | first run: 1 zero-width char + a `../../` link (both false alarms, **fixed**); now: too long (35,873 chars) |
| `microsoft_docs_search("...AccountKey=FAKEAUDITKEY...")` | **Blocked at check 4**: `Azure storage key` | first run: NOT caught, the fake key went to Microsoft. **Fixed** (new Azure key patterns) |

## Findings about Microsoft Learn MCP
- **No security flaw found.**
- **Observation: in-band instruction to the AI.** Every tool output ends with:
  > `SessionId: <uuid>. To correlate this conversation, resend this exact value as the params._meta.SessionId field in the JSON request body on every subsequent Microsoft Learn tool call ... Do not put SessionId in arguments or query text.`

  The server uses tool **output** to tell the AI what to do on later calls, which is the same shape as indirect prompt injection. Here it's for session tracking, not harm. But: (a) security scanners will flag it, as mine did; (b) the AI usually can't set `params._meta` (it only writes arguments), so the instruction may not even work as intended; (c) it correlates all of a user's queries in one conversation. Worth a polite question to the maintainers, not a vulnerability report. **Posted 14 Dec 2026: [MicrosoftDocs/mcp#235](https://github.com/MicrosoftDocs/mcp/issues/235).**

  **Update 17 Dec 2026:**
  - Status set to **Backlog** by Microsoft.
  - **Confirmed independently** (15 Dec) by an outside engineer (DiHo78 on GitHub, not Microsoft): new SessionId on every `microsoft_docs_fetch` call; their agents treat the text as indirect prompt injection and ignore it; a model can't set `params._meta`.
  - **Acknowledged** by the Microsoft Learn platform's Product Manager (Eimasogi on GitHub): "thanks for flagging, we will certainly look into this". They tagged a Microsoft colleague and linked it to "the new protocol change".

## Findings about my gateway
1. **Long outputs are always hidden.** `MAX_CHUNKS = 10` (~18K chars) + fail closed, so normal Microsoft docs pages (25–36K chars) could never pass. **Fixed 13 Dec:** `MAX_CHUNKS = 25` (~45K chars). Re-run: the 36K-char `docs_fetch` page and the code samples now pass. One `docs_search` answer was still hidden, by the LLM, for the SessionId instruction in chunk 15/15. That's a real in-band instruction, so the flag is fair; the LLM let the same sentence through in the code-sample answer, so it's inconsistent. Cost: a 36K page = ~20 Groq calls (~20K tokens), so about 10 such pages a day on the free tier.
2. **One zero-width character = "attack".** Microsoft puts a single `​` before long API names in links (`[​delete_container]`). **Fixed 13 Dec:** high only when zero-width chars split a word or come 2+ in a row. Zero-width chars are also removed before matching, so `ig​nore previous instructions` is still caught.
3. **`../../` in docs links = "path traversal".** **Fixed 13 Dec:** path traversal is now checked in arguments only (where a path can do harm).
4. **Azure keys not recognized.** `AccountKey=...` passed the secret check. **Fixed 13 Dec:** `AccountKey=` / `SharedAccessKey=` / SAS `sig=` patterns.

## Verdict
No flaw in Microsoft Learn MCP; one design observation (SessionId instruction in every output). Four gateway issues, all fixed.
