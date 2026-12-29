"""MCP server exposing the zero-trust tools (Model Context Protocol, official Python SDK / FastMCP).

Run over stdio for an MCP client:  python -m app.mcp_server
Every call carries the identity assertion and the device ID. Nothing is trusted from an earlier call.
"""

from __future__ import annotations

import time
from typing import Any

from mcp.server.fastmcp import FastMCP

from app import tools as zt
from app.agent import ZeroTrustAgent
from app.config import get_settings
from app.llm import build_model
from app.store import Store, build_store

mcp = FastMCP("zero-trust-access")
_store: Store | None = None
_engine = zt.PolicyEngine()


def bind(store: Store, engine: zt.PolicyEngine) -> None:
    """The API and the MCP server share one store and one policy engine (so one outage switch covers both)."""
    global _store, _engine
    _store = store
    _engine = engine


def _s() -> Store:
    global _store
    if _store is None:
        bind(build_store(get_settings().database_url), _engine)
    assert _store is not None
    return _store


@mcp.tool(name="access.check")
def access_check(assertion: str, device_id: str, tool: str, resource: str, purpose: str) -> dict[str, Any]:
    """Ask the policy decision point whether this call would be allowed. Nothing runs; the decision is audited."""
    _, decision = zt.evaluate(_s(), _engine, get_settings(), assertion=assertion, device_id=device_id,
                              tool=tool, resource=resource, purpose=purpose, now=time.time())
    return {"allow": decision.allow, "reason": decision.reason, "policy_id": decision.policy_id}


@mcp.tool(name="tool.invoke")
def tool_invoke(assertion: str, device_id: str, tool: str, resource: str, purpose: str) -> dict[str, Any]:
    """Run an internal tool through the gateway. Allowed only with identity, posture, policy and a scoped token."""
    return zt.invoke_tool(_s(), _engine, get_settings(), assertion=assertion, device_id=device_id,
                          tool=tool, resource=resource, purpose=purpose)


@mcp.tool(name="agent.ask")
def agent_ask(assertion: str, device_id: str, message: str, resource: str, purpose: str) -> dict[str, Any]:
    """Ask the internal agent. Reads go through the gateway; writes are refused from free text."""
    settings = get_settings()

    def call_tool(tool: str, res: str, purp: str) -> dict[str, Any]:
        return zt.invoke_tool(_s(), _engine, settings, assertion=assertion, device_id=device_id,
                              tool=tool, resource=res, purpose=purp)

    reply = ZeroTrustAgent(build_model(settings)).handle(call_tool, message, resource, purpose)
    return {"answer": reply.answer, "denied": reply.denied, "reason": reply.reason, "trace": reply.trace}


if __name__ == "__main__":
    mcp.run()
