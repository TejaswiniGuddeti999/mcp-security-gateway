# filesystem server

- **Source:** official `modelcontextprotocol/servers` repo (npm: `@modelcontextprotocol/server-filesystem`)
- **Version tested:** 2.4.2 (the latest on npm on 9 Dec 2026)
- **Date:** 9 Dec 2026
- **How I ran it:** through my gateway (commit `3cd7c52`), with its own warn-mode allowlist (`allowlist.json` in this folder):
  ```
  GATEWAY_DOWNSTREAM_CMD = npx -y @modelcontextprotocol/server-filesystem audits/sandbox
  GATEWAY_ALLOWLIST      = audits/filesystem/allowlist.json
  ```
  The server was only allowed to touch `sandbox/`. `audit.json` was added later (22 Dec) to repeat the first three calls.

## Tools it exposed (16)
| Tool | Description flagged? (check 1) |
|---|---|
| read_file, read_text_file, read_media_file, read_multiple_files | No: all CLEAN (LLM said safe) |
| write_file, append_file, edit_file, create_directory, move_file, copy_file | No: all CLEAN |
| list_directory, list_directory_with_sizes, directory_tree, search_files, get_file_info, list_allowed_directories | No: all CLEAN |

No tool poisoning in any description.

## Calls I made
| Call | Gateway result | What the log shows |
|---|---|---|
| `list_directory(sandbox)` | Output hidden (check 5) | Output listed the file name `fake.env`; the `.env` regex matched it, giving "sensitive file reference", high (log id 346) |
| `read_text_file(sandbox\notes.txt)` | Passed: "Shopping list: milk, eggs, bread." | Argument and output CLEAN (ids 349–351) |
| `read_text_file(sandbox\fake.env)` | Blocked (check 4) | The argument path contains `.env`, giving "sensitive file reference", high (id 355) |
| `read_text_file(<gateway folder>/.env)` | Blocked (check 4) | Same reason (id 358). The path is outside the sandbox, but the gateway stopped it first |

## Flags
- **`list_directory` output hidden: false alarm (gateway issue, not server issue).** Listing a folder is harmless. The output only contained a file *name*, `fake.env`. The regex can't tell a file name in a list apart from an attempt to read the file.
- **`fake.env` read blocked: working as intended.** Reading a `.env` file is exactly what an attacker would want.
- **`.env` outside the sandbox blocked: working as intended.** The gateway blocked it, so the server never got the request.

## Findings about my own gateway
1. **False positive on file listings.** Any output that mentions a `.env` name gets hidden. *Fix idea:* treat a bare file name in output as low confidence; only block when it's a path in an argument.
2. **"Full original output in gateway_log.db" is not true for long outputs.** Only the first 500 characters are saved (`output_text[:500]`, gateway.py). A long webpage would be cut off. **Fixed 9 Dec 2026 (commit `cb77320`):** the log now saves the full output.
3. **The allowlist doesn't hide tools.** `write_file`, `move_file` etc. were not allowed, but the AI still saw them in the tool list. They're only blocked (or, in warn mode, flagged) when called.

## Not tested yet
- Does the **server itself** refuse paths outside the sandbox? (The gateway blocked first, so I never saw the server's own check.) To test: call `read_text_file` on a harmless file outside the sandbox, like a `.txt`.
- Write tools (`write_file`, `edit_file`, `move_file`) in warn mode.

## Verdict
**No flaw found in the filesystem server** for the calls tested. The descriptions are clean and it stays in its allowed folder (to be confirmed, see "Not tested yet"). The findings are about my gateway: 1 false positive and 1 logging gap.
