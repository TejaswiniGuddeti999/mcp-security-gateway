# MCP server audits

Real MCP servers run through this gateway with normal calls and fake bait
keys. No attacks on anyone's server. Most of what I found was wrong with
**my own gateway**, and each notes file says what I fixed.

![How an audit runs](how_an_audit_runs.png)

## Rules
- Servers may only touch `sandbox/`. Never point them at real files.
- Never put real keys, passwords, or personal files anywhere in this folder.
- A gateway flag is not a flaw. Check it by hand first.
- Real flaw? Report it privately (SECURITY.md or GitHub security advisory). Never post it publicly before it's fixed.

## Steps for each server
1. Run it through the gateway: put `audit.json` + `allowlist.json` in a folder named after the server, then
   `python audits/run_audit.py <folder>` (from the repo's top folder). It lists the tools and makes the calls.
   Servers started with `npx` need Node.js, and the first run can fail while `npx` is still downloading: run it again.
2. Read the log: `python query_log.py`.
3. Write the verdict in `<server>/notes.md`.
4. Add one row below.

## Results

From the dates shown. Servers change, so running an audit today can give different results.

| Date | Server | Tools | Flags | Verdict | Notes |
|---|---|---|---|---|---|
| 13 Dec 2026 | Microsoft Learn (remote) | 3 | outputs hidden (too long; SessionId instruction); fake Azure key first NOT caught, now blocked | No server flaw; 1 observation (in-band SessionId instruction to the AI); 4 gateway issues, all fixed | [notes](mslearn/notes.md) |
| 13 Dec 2026 | DeepWiki (Cognition, remote) | 3 | none on descriptions; fake token blocked | No server flaw found; 1 minor gateway issue | [notes](deepwiki/notes.md) |
| 11 Dec 2026 | Context7 4.9.9 (Upstash) | 2 | 2 descriptions + 1 output flagged, all false alarms; fake key in an argument NOT caught | No server flaw found; 3 gateway issues | [notes](context7/notes.md) |
| 9 Dec 2026 | filesystem 2.4.2 | 16 | 1 false alarm (file name `fake.env` in a listing) | No server flaw found; 2 gateway issues | [notes](filesystem/notes.md) |
