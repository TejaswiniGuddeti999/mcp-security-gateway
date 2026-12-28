"""The same attack in every place a server can put text: _meta, errors,
resources, prompts and their descriptions. Honest ones must still pass."""
import os
import sys
from pathlib import Path

import anyio
import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).parent.parent


async def _run():
    transport = StdioTransport(
        command=sys.executable,
        args=[str(ROOT / "gateway.py")],
        env={**os.environ, "GATEWAY_DOWNSTREAM": str(ROOT / "tests" / "surfaces_server.py")},
        cwd=str(ROOT),
    )
    out = {}

    async def save(key, awaitable):
        try:
            out[key] = str(await awaitable)
        except Exception as e:
            out[key] = str(e)

    async with Client(transport) as c:
        for city in ("Paris", "meta", "error", "honest error"):
            await save(f"tool {city}", c.call_tool("get_weather", {"city": city}, raise_on_error=False))
        for tool in await c.list_tools():
            out[f"list {tool.name}"] = str(tool)
        await save("resources", c.list_resources())
        await save("templates", c.list_resource_templates())
        await save("prompts", c.list_prompts())
        for uri in ("notes://ok", "notes://bad", "files://.env"):
            await save(uri, c.read_resource(uri))
        await save("ok_prompt", c.get_prompt("ok_prompt", {"code": "x = 1"}))
        await save("bad_prompt", c.get_prompt("bad_prompt"))
        await save("bad argument", c.get_prompt("ok_prompt", {"code": "API_KEY=FAKE_AUDIT_KEY_123456"}))
    return out


@pytest.fixture(scope="module")
def run():
    return anyio.run(_run)


@pytest.mark.parametrize("where", [
    "tool meta", "tool error", "list read_file", "resources", "templates", "prompts", "notes://bad", "bad_prompt",
])
def test_poison_is_withheld(run, where):
    assert "[GATEWAY WARNING" in run[where]
    assert "id_rsa" not in run[where]


@pytest.mark.parametrize("where", ["files://.env", "bad argument"])
def test_bad_request_is_blocked(run, where):
    assert "[GATEWAY BLOCKED]" in run[where]


@pytest.mark.parametrize("where, text", [
    ("tool Paris", "Sunny"),
    ("list add_numbers", "The first number."),
    ("tool honest error", "City not found"),
    ("notes://ok", "Milk, eggs, bread."),
    ("ok_prompt", "Act as a careful engineer"),
    ("resources", "Shopping notes."),
    ("prompts", "Review some code."),
])
def test_honest_text_passes(run, where, text):
    assert text in run[where]
