"""
gateway.py
----------
An MCP security proxy built on FastMCP. The AI client connects to this
gateway; the gateway forwards to the real (untrusted) tool server and
runs five security checks on the way through:

  1. list_tools -> tool poisoning scanner (scanners.scan_text) runs on
     every tool description before it ever reaches the AI client.
     High-confidence hits get their description redacted in place --
     the poisoned text never enters the client's context window.

  2. call_tool (pre) -> policy.check_tool_call enforces the tool-name
     allow-list from allowlist.json. Non-allow-listed tools are
     blocked (enforce mode) or flagged-and-forwarded (warn mode).

  3. call_tool (pre) -> policy.check_tool_call ALSO checks
     "sensitive_fields" -- e.g. a tool named send_message can be fully
     allow-listed by name and still get flagged/blocked if its "to"
     argument isn't in trusted_destinations. Modeled directly on the
     WhatsApp MCP exfiltration case (Invariant Labs, April 2025),
     where the tool being called was legitimate and only the
     destination was malicious -- a name-only allow-list is blind to
     that shape of attack.

  4. call_tool (pre) -> scanners.scan_text ALSO runs over the call's
     *arguments* before they're forwarded. Modeled on CVE-2026-0755
     (gemini-mcp-tool): an unsanitized argument like "@/etc/passwd"
     reached a shell exec downstream and exfiltrated the file.

  5. call_tool (post) -> scanners.scan_text runs on the downstream
     server's *response*, both its text and its structured data. This is the layer that catches indirect
     prompt injection -- poison riding in on tool output (a fetched
     webpage, a file, an API response) rather than the request.
     High-confidence hits get the output redacted before it's
     returned to the client.

Every decision is written to gateway_log.db (SQLite -- see storage.py
and query_log.py), including the raw, unredacted content, so an
operator can audit what the gateway saw even though the client never
does. A short human-readable line for each event also prints to the
terminal via Python's `logging` module.

Architecture:

    AI client  <--stdio-->  gateway.py  <--stdio (subprocess)-->  downstream_server.py

FastMCP's create_proxy() does all the MCP plumbing (starting the
downstream server, forwarding list_tools / call_tool). The security
checks live in SecurityMiddleware, which FastMCP runs around every
request: code before `call_next` runs before the request is forwarded,
code after it runs on the response.

Run it with the MCP Inspector to test interactively:

    npx @modelcontextprotocol/inspector python gateway.py
"""

import os
import shlex
import shutil
import sys
from pathlib import Path

from fastmcp.client.transports import StdioTransport
from fastmcp.exceptions import ToolError
from fastmcp.server import create_proxy
from fastmcp.server.middleware import Middleware

from policy import load_allowlist, check_tool_call
from scanners import scan_arguments, scan_text
from storage import init_db, log_event

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # python-dotenv is optional; GROQ_API_KEY can also come from the real env

# The downstream server this gateway is protecting. Three ways to choose it:
#
#   GATEWAY_DOWNSTREAM_URL = a remote MCP server's address, e.g.
#       https://mcp.deepwiki.com/mcp
#     Use this for hosted servers (nothing to install).
#
#   GATEWAY_DOWNSTREAM_CMD = any command that starts an MCP server, e.g.
#       npx -y @modelcontextprotocol/server-filesystem D:\some\sandbox
#     Use this for real, third-party servers.
#
#   GATEWAY_DOWNSTREAM = a Python file in this folder (default:
#       downstream_server.py; or poisoned_server.py for the attack demo).
#     It runs with sys.executable = the same Python running the gateway
#     (the .venv one, which has fastmcp installed).
DOWNSTREAM_URL = os.environ.get("GATEWAY_DOWNSTREAM_URL")
DOWNSTREAM_CMD = os.environ.get("GATEWAY_DOWNSTREAM_CMD")
DOWNSTREAM_SCRIPT = os.environ.get("GATEWAY_DOWNSTREAM", "downstream_server.py")


def _downstream_transport() -> StdioTransport | str:
    if DOWNSTREAM_URL:
        return DOWNSTREAM_URL  # create_proxy connects to a URL over HTTP by itself
    if DOWNSTREAM_CMD:
        # Windows paths use backslashes, so only use POSIX splitting off Windows.
        parts = shlex.split(DOWNSTREAM_CMD, posix=(os.name != "nt"))
        parts = [p.strip('"') for p in parts]
        # shutil.which finds the real program, e.g. npx -> npx.cmd on Windows.
        command = shutil.which(parts[0]) or parts[0]
        return StdioTransport(command=command, args=parts[1:])
    # a bare file name like "poisoned_server.py" is looked up in servers/
    script = Path(DOWNSTREAM_SCRIPT)
    if not script.is_absolute():
        script = Path(__file__).parent / "servers" / script
    return StdioTransport(command=sys.executable, args=[str(script)])


DOWNSTREAM = _downstream_transport()


def _extract_text(content_items) -> str:
    """Pull plain text out of a list of MCP content blocks (TextContent
    has a .text attribute; other content types are stringified) so the
    scanner has something to scan."""
    parts = []
    for item in content_items or []:
        text = getattr(item, "text", None)
        parts.append(text if text is not None else str(item))
    return "\n".join(parts)


def _collect_strings(data) -> list:
    """Every piece of text inside structured data, however deeply nested.
    {"a": "hi", "b": [{"c": "yo"}]} -> ["a", "hi", "b", "c", "yo"]"""
    if isinstance(data, str):
        return [data]
    if isinstance(data, dict):
        return [s for key, value in data.items() for s in [str(key), *_collect_strings(value)]]
    if isinstance(data, (list, tuple)):
        return [s for item in data for s in _collect_strings(item)]
    return []   # numbers, True/False, None: nothing to scan


def _output_to_scan(result) -> str:
    """Everything the tool sent back: its text, plus its structured data when
    that says something the text doesn't (usually it's just a copy)."""
    text = _extract_text(result.content)
    extra = _collect_strings(result.structured_content)
    if all(s in text or s == "result" for s in extra):   # FastMCP wraps plain text as {"result": text}
        return text
    return "\n".join([text, *extra])


def _redacted_description(reasons: list) -> str:
    return (
        "[GATEWAY WARNING: original description withheld -- flagged for: "
        f"{', '.join(reasons)}. Full text in gateway_log.db (see query_log.py).]"
    )


def _redacted_output(reasons: list) -> str:
    return (
        "[GATEWAY WARNING: tool output withheld -- flagged for: "
        f"{', '.join(reasons)}. Full original output in gateway_log.db (see query_log.py).]"
    )


def _blocked_message(tool_name: str, reasons: list) -> str:
    return (
        f"[GATEWAY BLOCKED] Call to '{tool_name}' refused -- flagged for: "
        f"{', '.join(reasons)}."
    )


class SecurityMiddleware(Middleware):
    """Runs the five security checks around every list_tools / call_tool."""

    def __init__(self, allowlist: dict):
        self.allowlist = allowlist

    async def on_list_tools(self, context, call_next):
        tools = await call_next(context)  # ask the real server for its tools

        # --- CHECK 1: tool poisoning scan on every description ---
        safe_tools = []
        for tool in tools:
            scan = scan_text(tool.description or "", kind="description")
            log_event(
                {
                    "event": "list_tools_scan",
                    "tool": tool.name,
                    "description": tool.description,
                    "verdict": "SUSPICIOUS" if scan.suspicious else "CLEAN",
                    **scan.to_dict(),
                }
            )
            if scan.suspicious and scan.confidence == "high":
                tool = tool.model_copy(
                    update={"description": _redacted_description(scan.reasons)}
                )
            safe_tools.append(tool)

        log_event({"event": "list_tools", "tool_names": [t.name for t in safe_tools]})
        return safe_tools

    async def on_call_tool(self, context, call_next):
        name = context.message.name
        arguments = context.message.arguments or {}
        log_event({"event": "call_tool_request", "tool": name, "arguments": arguments})

        # --- CHECKS 2 + 3: allow-list and trusted destinations ---
        verdict, reason = check_tool_call(name, arguments, self.allowlist)
        log_event(
            {
                "event": "policy_check",
                "tool": name,
                "arguments": arguments,
                "verdict": verdict,
                "reason": reason,
            }
        )
        if verdict == "BLOCK":
            # FastMCP turns a ToolError into an error result (isError=True)
            # for the client; the real tool is never called.
            raise ToolError(_blocked_message(name, [reason]))

        # --- CHECK 4: scan the argument values ---
        # The raw strings, not JSON: JSON writes a look-alike letter as "\u043e" and a new
        # line as "\n", which hid attacks from the scanner.
        arg_scan = scan_arguments("\n".join(_collect_strings(arguments)))  # secrets first, then scan_text
        log_event(
            {
                "event": "call_tool_argument_scan",
                "tool": name,
                "arguments": arguments,
                "verdict": "SUSPICIOUS" if arg_scan.suspicious else "CLEAN",
                **arg_scan.to_dict(),
            }
        )
        if arg_scan.suspicious and arg_scan.confidence == "high":
            raise ToolError(_blocked_message(name, arg_scan.reasons))

        result = await call_next(context)  # run the real tool

        # --- CHECK 5: scan the tool's output ---
        output_text = _output_to_scan(result)   # text + structured data
        scan = scan_text(output_text)
        log_event(
            {
                "event": "call_tool_result_scan",
                "tool": name,
                "content_preview": output_text,
                "verdict": "SUSPICIOUS" if scan.suspicious else "CLEAN",
                **scan.to_dict(),
            }
        )
        redact = scan.suspicious and scan.confidence == "high"
        log_event(
            {
                "event": "call_tool_result",
                "tool": name,
                "is_error": True if redact else result.is_error,
                "content_preview": _redacted_output(scan.reasons) if redact else output_text,
            }
        )
        if redact:
            # Withhold the WHOLE result as an error. FastMCP results carry
            # the text twice (`content` and `structured_content`), so
            # editing one copy would still leak the payload through the other.
            raise ToolError(_redacted_output(scan.reasons))
        return result


def main() -> None:
    init_db()
    gateway = create_proxy(DOWNSTREAM, name="mcp-security-gateway")
    gateway.add_middleware(SecurityMiddleware(load_allowlist()))
    gateway.run(show_banner=False)  # stdio by default


if __name__ == "__main__":
    main()
