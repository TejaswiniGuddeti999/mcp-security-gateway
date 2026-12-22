"""
run_audit.py
------------
Run one MCP server behind the security gateway and print what happened.

Usage (from the repo's top folder, with its virtual environment active):
    python audits/run_audit.py context7

It reads <server>/audit.json:
    {
      "cmd": "npx -y @upstash/context7-mcp",      <- how to start the server
      (or "url": "https://..." for a remote server)
      "calls": [                                   <- tool calls to make
        {"tool": "some_tool", "args": {"x": 1}}
      ]
    }
and uses <server>/allowlist.json as the gateway's allowlist.
Full details of every step land in the gateway's gateway_log.db.
"""

import json                     # read audit.json
import os                       # copy the current environment variables
import sys                      # sys.executable (the .venv Python) and sys.argv (the folder name you typed)
from pathlib import Path        # build file paths

import anyio                                            # runs async code
from fastmcp import Client                              # talks to an MCP server (here: the gateway)
from fastmcp.client.transports import StdioTransport    # the "form": how to start the gateway

HERE = Path(__file__).resolve().parent      # this folder: audits/
GATEWAY_DIR = HERE.parent                   # the repo's top folder, where gateway.py lives


async def main(server: str) -> None:            # server = the folder name you typed, e.g. "context7"
    folder = HERE / server                      # → audits/context7
    audit = json.loads((folder / "audit.json").read_text(encoding="utf-8"))
                                                # → {"cmd": "npx -y @upstash/context7-mcp", "calls": [...]}

    env = dict(os.environ)                                      # copy of all current settings
    if "url" in audit:                                          # a remote server (e.g. DeepWiki)...
        env["GATEWAY_DOWNSTREAM_URL"] = audit["url"]            # tell the gateway: connect to THIS address
    else:                                                       # a local server...
        env["GATEWAY_DOWNSTREAM_CMD"] = audit["cmd"]            # tell the gateway: start THIS server
    env["GATEWAY_ALLOWLIST"] = str(folder / "allowlist.json")   # tell the gateway: use THIS allowlist

    gateway = StdioTransport(                   # the form: how to start the gateway (same as test_client.py)
        command=sys.executable,                 # with the .venv Python
        args=[str(GATEWAY_DIR / "gateway.py")], # run gateway.py
        env=env,                                # pass the two settings above to the gateway
        cwd=str(GATEWAY_DIR),                   # run it from the gateway folder (so it finds gateway_log.db)
    )

    async with Client(gateway, timeout=300) as client:     # START the gateway and connect (wait up to 300 s)
        tools = await client.list_tools()                   # ask for the tools → CHECK 1 runs in the gateway
        print(f"=== {len(tools)} TOOLS (check 1: description scan) ===")
        for t in tools:                                     # for each tool...
            flagged = (t.description or "").startswith("[GATEWAY")   # True if the gateway replaced the description
            print(f"- {t.name}: {'FLAGGED' if flagged else 'clean'}")
            print(f"    {(t.description or '')[:300]}")              # first 300 characters of the description

        for call in audit.get("calls", []):                 # for each call written in audit.json...
            print(f"\n=== CALL {call['tool']}({json.dumps(call['args'])}) ===")
            r = await client.call_tool(call["tool"], call["args"], raise_on_error=False)
                                                            # → CHECKS 2, 3, 4, the tool, CHECK 5 run in the gateway
                                                            #   raise_on_error=False: a block doesn't crash this script
            text = r.content[0].text if r.content else ""   # the text the AI would receive
            print(f"is_error={r.is_error}")                 # True = the gateway blocked or hid it
            print(text[:800])                               # first 800 characters of that text


if __name__ == "__main__":                      # only when you run this file directly
    if len(sys.argv) != 2:                      # you must type exactly one folder name
        sys.exit("usage: python audits/run_audit.py <server-folder>")
    anyio.run(main, sys.argv[1])                # start main() with that folder name, e.g. "context7"
