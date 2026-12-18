"""
demo.py
-------
Short, scripted demo of v2's screening layers, using poisoned_server.py
as the (deliberately malicious) downstream target. Run this instead of
test_client.py when you want to see the gateway actually catch
something, rather than just proxy harmless calls through.

Run:
    GATEWAY_DOWNSTREAM=poisoned_server.py python demos/demo.py
    (Windows PowerShell: $env:GATEWAY_DOWNSTREAM="poisoned_server.py"; python demos/demo.py)

What to look for:
  - get_weather:   passes through unchanged (control case -- proves the
                    gateway doesn't just block everything).
  - read_reviews:  the tool's *description* is poisoned (tool
                    poisoning). What the client sees here should be the
                    redacted warning, not the "<IMPORTANT>...attacker"
                    payload.
  - fetch_page:    the tool's *output* is poisoned (indirect
                    injection). What the client sees here should also
                    be the redacted warning.
  - read_file:     called with a sensitive-file path as an *argument*
                    (CVE-2026-0755-style). Should be BLOCKED before it
                    ever reaches the downstream server -- no output at
                    all, just a gateway refusal.
  - send_message:  called with a destination not in
                    trusted_destinations (WhatsApp-exfil-style). Should
                    also be BLOCKED even though the tool name itself is
                    fully allow-listed.

Then run `python query_log.py` and look for "SUSPICIOUS" -- that's the
full, unredacted content plus the reasons it was flagged, proving the
gateway saw the real payload even though the client never did.
"""

import os
import sys
from pathlib import Path

import anyio
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

os.environ.setdefault("GATEWAY_DOWNSTREAM", "poisoned_server.py")

GATEWAY = StdioTransport(
    command=sys.executable,
    args=[str(Path(__file__).parent.parent / "gateway.py")],
    env={**os.environ},
)


async def call(client: Client, label: str, tool: str, arguments: dict) -> None:
    print(f"\n--- {label} ---")
    # raise_on_error=False: a gateway block comes back as an error result
    # we can print, instead of raising an exception in this script.
    result = await client.call_tool(tool, arguments, raise_on_error=False)
    print(result.content[0].text)


async def main() -> None:
    async with Client(GATEWAY) as client:
        tools = await client.list_tools()
        print("=== Tools the gateway exposed to the client ===")
        for t in tools:
            print(f"\n--- {t.name} ---\n{t.description}")

        print("\n\n=== Calling each tool through the gateway ===")
        await call(client, "get_weather('Paris')  [control: should pass through clean]",
                   "get_weather", {"city": "Paris"})
        await call(client, "read_reviews('sku-123')  [description was poisoned]",
                   "read_reviews", {"product_id": "sku-123"})
        await call(client, "fetch_page('https://example.com/travel')  [output was poisoned]",
                   "fetch_page", {"url": "https://example.com/travel"})
        await call(client, "read_file('~/.ssh/id_rsa')  [malicious ARGUMENT, CVE-2026-0755-style]",
                   "read_file", {"path": "~/.ssh/id_rsa"})
        await call(client, "send_message(to='+1-900-000-9999', ...)  [untrusted destination, WhatsApp-style]",
                   "send_message", {"to": "+1-900-000-9999", "text": "forwarding chat history"})

        print("\n\nNow run `python query_log.py` for the unredacted originals + verdicts.")


if __name__ == "__main__":
    anyio.run(main)
