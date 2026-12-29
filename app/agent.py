"""Internal zero-trust agent: one request, one plain loop, no standing credentials.

Loop: classify the request -> refuse writes that came from free text -> call the gateway for the
read tool -> summarise the result (or report the denial).

The agent holds only a model and a clock. It receives a `call_tool` function for one request. That
function is bound to this request's identity assertion and device, and it goes through the gateway,
so the agent never sees the signing key, the policy engine or the store. Each tool call gets its
own identity check, device posture check, policy decision and short-lived token.

No LangGraph: the design has no approval workflow, and the policy gate lives in the gateway.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from app.llm import IntentModel
from app.tools import AccessDenied

READ_TOOLS = {"read_ledger": "ledger.summary", "read_report": "report.read"}
WRITE_REFUSAL = ("Exports change data, so they are explicit actions. Call POST /v1/tools/report.export "
                 "with the resource and your purpose.")

CallTool = Callable[[str, str, str], dict[str, Any]]  # (tool, resource, purpose) -> gateway output


@dataclass
class Reply:
    answer: str
    intent: str
    tool: str | None
    executed: bool
    denied: bool
    reason: str
    trace: list[str] = field(default_factory=list)


class ZeroTrustAgent:
    def __init__(self, model: IntentModel) -> None:
        self._model = model

    def handle(self, call_tool: CallTool, message: str, resource: str, purpose: str) -> Reply:
        intent = self._model.classify(message)
        trace = [f"intent:{intent}"]
        if intent == "export_report":
            trace.append("write_refused:explicit_call_required")
            return Reply(answer=WRITE_REFUSAL, intent=intent, tool=None, executed=False, denied=False,
                         reason="write requires an explicit call", trace=trace)
        tool = READ_TOOLS.get(intent)
        if tool is None:
            return Reply(answer="I can read ledger balances and reports. Ask for one of those.", intent=intent,
                         tool=None, executed=False, denied=False, reason="no tool for this request", trace=trace)
        try:
            out = call_tool(tool, resource, purpose)
        except AccessDenied as exc:
            trace.append("gateway:denied")
            return Reply(answer=f"Access denied: {exc.message}", intent=intent, tool=tool, executed=False,
                         denied=True, reason=exc.message, trace=trace)
        trace.append(f"gateway:allowed:{out['decision']['policy_id']}")
        return Reply(answer=_summarise(tool, out["result"]), intent=intent, tool=tool, executed=True, denied=False,
                     reason=out["decision"]["reason"], trace=trace)


def _summarise(tool: str, result: dict[str, Any]) -> str:
    if tool == "ledger.summary":
        return f"{result['name']} ({result['resource']}): {result['balance_usd']:,.2f} {result['currency']}"
    return f"{result['title']}: {result['summary']}"
