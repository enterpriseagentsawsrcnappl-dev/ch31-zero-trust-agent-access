import asyncio
import time

from app import mcp_server
from app.config import Settings
from app.seed import seed
from app.store import MemoryStore
from app.tools import PolicyEngine, authenticate


def _bind():
    store = MemoryStore()
    seed(store, time.time())
    engine = PolicyEngine()
    mcp_server.bind(store, engine)
    return store, engine


def _assertion(store, employee):
    from app.seed import DEMO_PASSWORD
    return authenticate(store, Settings(model_provider="offline"), employee, DEMO_PASSWORD, time.time())


def _call(name, args):
    return asyncio.run(mcp_server.mcp.call_tool(name, args))


def test_mcp_server_exposes_the_three_gateway_tools():
    names = {t.name for t in asyncio.run(mcp_server.mcp.list_tools())}
    assert names == {"access.check", "tool.invoke", "agent.ask"}


def test_mcp_access_check_returns_a_decision():
    store, _ = _bind()
    result = _call("access.check", {"assertion": _assertion(store, "EMP-1001"), "device_id": "DEV-1001",
                                    "tool": "ledger.summary", "resource": "ledger:LG-001", "purpose": "analysis"})
    assert "P-LEDGER-READ" in str(result)


def test_mcp_tool_invoke_is_denied_on_a_bad_device():
    store, _ = _bind()
    try:
        _call("tool.invoke", {"assertion": _assertion(store, "EMP-1004"), "device_id": "DEV-1004",
                              "tool": "ledger.summary", "resource": "ledger:LG-001", "purpose": "analysis"})
    except Exception as exc:
        assert "not compliant" in str(exc)
    else:
        raise AssertionError("expected the call to be denied")


def test_mcp_agent_ask_reads_through_the_gateway():
    store, _ = _bind()
    result = _call("agent.ask", {"assertion": _assertion(store, "EMP-1001"), "device_id": "DEV-1001",
                                 "message": "report summary", "resource": "report:RPT-2026-Q1", "purpose": "analysis"})
    assert "variance report" in str(result).lower()
