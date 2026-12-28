"""Many calls at once: a slow check must not hold up the others, and there
is a limit per minute."""
import time
from types import SimpleNamespace as N

import anyio
import pytest
from fastmcp.exceptions import ToolError

import gateway
from scanners import ScanResult

ALLOW = {"mode": "enforce", "allowed_tools": ["get_time"], "trusted_destinations": [], "sensitive_fields": {}}
CLEAN = ScanResult(False, "none", [])


@pytest.fixture(autouse=True)
def no_log(monkeypatch):
    monkeypatch.setattr(gateway, "log_event", lambda event: None)


async def _call(middleware):
    async def real_tool(context):
        return N(is_error=False, content=[N(text="12:00")], structured_content=None, meta=None)
    return await middleware.on_call_tool(N(message=N(name="get_time", arguments={})), real_tool)


def test_slow_checks_run_side_by_side(monkeypatch):
    def slow_scan(text, kind="text"):      # stands in for a slow LLM
        time.sleep(1)
        return CLEAN
    monkeypatch.setattr(gateway, "scan_text", slow_scan)
    monkeypatch.setattr(gateway, "scan_arguments", lambda text: CLEAN)

    async def three_at_once():
        middleware = gateway.SecurityMiddleware(ALLOW)
        async with anyio.create_task_group() as group:
            for _ in range(3):
                group.start_soon(_call, middleware)

    start = time.time()
    anyio.run(three_at_once)
    assert time.time() - start < 2.5       # one after another would take 3 s


def test_calls_per_minute_are_limited(monkeypatch):
    monkeypatch.setattr(gateway, "MAX_CALLS_PER_MIN", 2)
    clock = N(now=1000.0)
    monkeypatch.setattr(gateway, "time", N(monotonic=lambda: clock.now))

    async def go():
        middleware = gateway.SecurityMiddleware(ALLOW)
        await _call(middleware)
        await _call(middleware)
        with pytest.raises(ToolError, match="more than 2 calls in one minute"):
            await _call(middleware)
        clock.now += 61                    # a minute later it works again
        await _call(middleware)

    anyio.run(go)
