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

MCP servers can also offer resources (files and data) and prompts
(ready-made instructions). They get checks 1, 4 and 5: descriptions,
what the AI sends, and what comes back. Checks 2 and 3 (the allow-list
and trusted destinations) are for tools only.

Checks run in background threads, so a slow one holds up only its own
call, and calls are limited per minute (GATEWAY_MAX_CALLS_PER_MIN).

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

import asyncio
import os
import shlex
import shutil
import sys
import time
from collections import deque
from pathlib import Path
from urllib.parse import unquote

from fastmcp.client.transports import StdioTransport
from fastmcp.exceptions import PromptError, ResourceError, ToolError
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


# A runaway agent (or a poisoned one stuck in a loop) can't make more calls
# than this per minute. 0 = no limit.
MAX_CALLS_PER_MIN = int(os.environ.get("GATEWAY_MAX_CALLS_PER_MIN", "60"))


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
    """The text inside a list of MCP content blocks. Links and attached files
    are read too. Pictures and audio can't be read, only their raw data."""
    parts = []
    for item in content_items or []:
        if getattr(item, "text", None) is not None:
            parts.append(item.text)
            parts += _collect_strings(getattr(item, "meta", None))
        elif getattr(item, "type", "") in ("resource", "resource_link"):
            parts += _collect_strings(item.model_dump(mode="json"))
        else:
            parts.append(str(item))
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


def _schema_descriptions(schema) -> list:
    """Every description inside a tool's argument list, however deeply nested."""
    if isinstance(schema, dict):
        own = [schema["description"]] if isinstance(schema.get("description"), str) else []
        return own + [d for value in schema.values() for d in _schema_descriptions(value)]
    if isinstance(schema, list):
        return [d for item in schema for d in _schema_descriptions(item)]
    return []


def _without_descriptions(schema):
    """The same argument list with every description taken out."""
    if isinstance(schema, dict):
        return {k: _without_descriptions(v) for k, v in schema.items()
                if not (k == "description" and isinstance(v, str))}
    if isinstance(schema, list):
        return [_without_descriptions(item) for item in schema]
    return schema


def _output_to_scan(result) -> str:
    """Everything the tool sent back: its text, plus its structured data and
    _meta when they say something the text doesn't (usually they don't)."""
    text = _extract_text(result.content)
    parts = [text]
    for data in (result.structured_content, result.meta):
        extra = _collect_strings(data)
        if not all(s in text or s == "result" for s in extra):   # FastMCP wraps plain text as {"result": text}
            parts += extra
    return "\n".join(parts)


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


async def _scan(scanner, *args, **kwargs):
    """Run a check in a background thread. A slow check (waiting for the LLM)
    then holds up only its own call, not every other one."""
    return await asyncio.to_thread(scanner, *args, **kwargs)


class SecurityMiddleware(Middleware):
    """Runs the security checks around every request. Tools get all five;
    resources and prompts get the text checks (descriptions, arguments, content)."""

    def __init__(self, allowlist: dict):
        self.allowlist = allowlist
        self.recent_calls = deque()   # when each call of the last minute started

    # ---- shared steps ------------------------------------------------

    def _check_rate(self, name: str, error) -> None:
        """Refuse the call if MAX_CALLS_PER_MIN already ran in the last minute."""
        now = time.monotonic()
        while self.recent_calls and now - self.recent_calls[0] >= 60:
            self.recent_calls.popleft()
        if MAX_CALLS_PER_MIN and len(self.recent_calls) >= MAX_CALLS_PER_MIN:
            reason = f"more than {MAX_CALLS_PER_MIN} calls in one minute; try again shortly"
            log_event({"event": "rate_limit", "tool": name, "verdict": "BLOCK", "reason": reason})
            raise error(_blocked_message(name, [reason]))
        self.recent_calls.append(now)

    async def _check_input(self, event: str, name: str, arguments, error) -> None:
        """CHECK 4: scan what the AI is about to send. Raises if it's bad."""
        # The raw strings, not JSON: JSON writes a look-alike letter as "\u043e" and a new
        # line as "\n", which hid attacks from the scanner.
        scan = await _scan(scan_arguments, "\n".join(_collect_strings(arguments)))   # secrets first
        log_event({"event": event, "tool": name, "arguments": arguments,
                   "verdict": "SUSPICIOUS" if scan.suspicious else "CLEAN", **scan.to_dict()})
        if scan.suspicious and scan.confidence == "high":
            raise error(_blocked_message(name, scan.reasons))

    async def _check_output(self, event: str, name: str, text: str, error, kind: str = "text") -> None:
        """CHECK 5: scan what came back. Raises if it's bad, which withholds the
        WHOLE result: editing one copy would leak the poison through the other."""
        scan = await _scan(scan_text, text, kind=kind)
        log_event({"event": event, "tool": name, "content_preview": text,
                   "verdict": "SUSPICIOUS" if scan.suspicious else "CLEAN", **scan.to_dict()})
        if scan.suspicious and scan.confidence == "high":
            raise error(_redacted_output(scan.reasons))

    async def _clean_descriptions(self, event: str, items) -> list:
        """CHECK 1: scan every description; swap a poisoned one for a warning."""
        safe = []
        for item in items:
            # Tools and prompts describe their arguments too, and the AI reads that as well.
            arguments = getattr(item, "arguments", None) or []                        # a prompt's
            schemas = {k: getattr(item, k, None) for k in ("parameters", "output_schema")}   # a tool's
            text = "\n".join([item.description or "", *(a.description for a in arguments if a.description),
                              *_schema_descriptions(list(schemas.values()))])
            scan = await _scan(scan_text, text, kind="description")
            log_event({"event": event, "tool": item.name, "description": text,
                       "verdict": "SUSPICIOUS" if scan.suspicious else "CLEAN", **scan.to_dict()})
            if scan.suspicious and scan.confidence == "high":
                update = {"description": _redacted_description(scan.reasons)}
                if arguments:
                    update["arguments"] = [a.model_copy(update={"description": None}) for a in arguments]
                update.update({k: _without_descriptions(v) for k, v in schemas.items() if v})
                item = item.model_copy(update=update)
            safe.append(item)
        return safe

    # ---- tools -------------------------------------------------------

    async def on_list_tools(self, context, call_next):
        safe_tools = await self._clean_descriptions("list_tools_scan", await call_next(context))
        log_event({"event": "list_tools", "tool_names": [t.name for t in safe_tools]})
        return safe_tools

    async def on_call_tool(self, context, call_next):
        name = context.message.name
        arguments = context.message.arguments or {}
        log_event({"event": "call_tool_request", "tool": name, "arguments": arguments})
        self._check_rate(name, ToolError)

        # --- CHECKS 2 + 3: allow-list and trusted destinations ---
        verdict, reason = check_tool_call(name, arguments, self.allowlist)
        log_event({"event": "policy_check", "tool": name, "arguments": arguments,
                   "verdict": verdict, "reason": reason})
        if verdict == "BLOCK":
            # FastMCP turns a ToolError into an error result (isError=True)
            # for the client; the real tool is never called.
            raise ToolError(_blocked_message(name, [reason]))

        await self._check_input("call_tool_argument_scan", name, arguments, ToolError)   # CHECK 4
        result = await call_next(context)                                                # run the real tool
        output_text = _output_to_scan(result)
        await self._check_output("call_tool_result_scan", name, output_text, ToolError)  # CHECK 5
        log_event({"event": "call_tool_result", "tool": name, "is_error": result.is_error,
                   "content_preview": output_text})
        return result

    # ---- resources (files and data a server offers) --------------------

    async def on_list_resources(self, context, call_next):
        return await self._clean_descriptions("list_resources_scan", await call_next(context))

    async def on_list_resource_templates(self, context, call_next):
        return await self._clean_descriptions("list_resource_templates_scan", await call_next(context))

    async def on_read_resource(self, context, call_next):
        uri = str(context.message.uri)
        self._check_rate(uri, ResourceError)
        # unquote: "%2e%2e%2f" is "../" in disguise
        await self._check_input("read_resource_uri_scan", uri, {"uri": unquote(uri)}, ResourceError)
        result = await call_next(context)
        parts = _collect_strings(result.meta)
        for c in result.contents:
            parts.append(c.content if isinstance(c.content, str) else c.content.decode("utf-8", errors="replace"))
            parts += _collect_strings(c.meta)
        await self._check_output("read_resource_scan", uri, "\n".join(parts), ResourceError)
        return result

    # ---- prompts (ready-made instructions a server offers) -------------

    async def on_list_prompts(self, context, call_next):
        return await self._clean_descriptions("list_prompts_scan", await call_next(context))

    async def on_get_prompt(self, context, call_next):
        name = context.message.name
        self._check_rate(name, PromptError)
        await self._check_input("get_prompt_argument_scan", name, context.message.arguments or {}, PromptError)
        result = await call_next(context)
        text = "\n".join([result.description or "", _extract_text([m.content for m in result.messages]),
                          *_collect_strings(result.meta)])
        await self._check_output("get_prompt_scan", name, text, PromptError, kind="prompt")
        return result


def main() -> None:
    init_db()
    gateway = create_proxy(DOWNSTREAM, name="mcp-security-gateway")
    gateway.add_middleware(SecurityMiddleware(load_allowlist()))
    gateway.run(show_banner=False)  # stdio by default


if __name__ == "__main__":
    main()
