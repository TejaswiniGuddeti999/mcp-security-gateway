"""Poison hidden only in a tool's structured output must not get through."""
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
        env={**os.environ, "GATEWAY_DOWNSTREAM": str(ROOT / "tests" / "structured_server.py")},
        cwd=str(ROOT),
    )
    async with Client(transport) as client:
        return {
            "honest": await client.call_tool("get_weather", {"city": "Paris"}, raise_on_error=False),
            "poisoned": await client.call_tool("fetch_page", {"url": "https://example.com/x"}, raise_on_error=False),
        }


@pytest.fixture(scope="module")
def run():
    return anyio.run(_run)


def test_poison_only_in_structured_output_is_withheld(run):
    result = run["poisoned"]
    assert result.is_error
    assert result.content[0].text.startswith("[GATEWAY WARNING")
    assert "id_rsa" not in str(result.structured_content)


def test_honest_structured_output_passes_untouched(run):
    result = run["honest"]
    assert not result.is_error
    assert result.content[0].text == "Sunny, 25C"
    assert result.structured_content == {"weather": "Sunny", "temp": 25}


def test_plain_copy_is_not_scanned_twice():
    """Most tools send the same text in both forms; scanning it twice would double the LLM calls."""
    from types import SimpleNamespace as N

    from gateway import _output_to_scan

    same = N(content=[N(text="hello")], structured_content={"result": "hello"}, meta=None)
    assert _output_to_scan(same) == "hello"
