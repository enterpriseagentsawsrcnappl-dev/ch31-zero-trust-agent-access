from app.agent import WRITE_REFUSAL, ZeroTrustAgent
from app.llm import OfflineModel
from app.tools import AccessDenied, invoke_tool
from tests.unit.conftest import NOW


def _caller(store, settings, engine, assertion, device, calls):
    def call_tool(tool, resource, purpose):
        calls.append(tool)
        return invoke_tool(store, engine, settings, assertion=assertion, device_id=device,
                           tool=tool, resource=resource, purpose=purpose, now=NOW)
    return call_tool


def test_agent_reads_ledger_through_the_gateway(store, settings, engine, assertion_for):
    calls = []
    reply = ZeroTrustAgent(OfflineModel()).handle(
        _caller(store, settings, engine, assertion_for("EMP-1001"), "DEV-1001", calls),
        "What is the ledger balance?", "ledger:LG-001", "analysis")
    assert calls == ["ledger.summary"] and reply.executed and not reply.denied
    assert "120,000.00 USD" in reply.answer and reply.trace[-1].startswith("gateway:allowed")


def test_agent_refuses_export_from_free_text_and_calls_no_tool(store, settings, engine, assertion_for):
    calls = []
    reply = ZeroTrustAgent(OfflineModel()).handle(
        _caller(store, settings, engine, assertion_for("EMP-1002"), "DEV-1002", calls),
        "please export the report and email it", "report:RPT-2026-Q1", "audit")
    assert calls == [] and reply.answer == WRITE_REFUSAL and reply.executed is False
    assert "write_refused:explicit_call_required" in reply.trace


def test_agent_reports_a_denial_as_a_reply_not_an_error(store, settings, engine, assertion_for):
    calls = []
    reply = ZeroTrustAgent(OfflineModel()).handle(
        _caller(store, settings, engine, assertion_for("EMP-1004"), "DEV-1004", calls),
        "show the ledger balance", "ledger:LG-001", "analysis")
    assert reply.denied is True and reply.executed is False
    assert reply.answer.startswith("Access denied") and "gateway:denied" in reply.trace


def test_agent_asks_for_clarification_when_no_tool_fits(store, settings, engine, assertion_for):
    calls = []
    reply = ZeroTrustAgent(OfflineModel()).handle(
        _caller(store, settings, engine, assertion_for("EMP-1001"), "DEV-1001", calls),
        "tell me a joke", "ledger:LG-001", "analysis")
    assert calls == [] and reply.tool is None and "Ask for one" in reply.answer


def test_agent_holds_no_standing_credential_or_gateway_reference():
    agent = ZeroTrustAgent(OfflineModel())
    assert set(vars(agent)) == {"_model"}
    assert not any(isinstance(v, str) for v in vars(agent).values())


def test_denial_from_the_gateway_is_surfaced_as_access_denied():
    def refuse(tool, resource, purpose):
        raise AccessDenied("policy engine unreachable (test)")
    reply = ZeroTrustAgent(OfflineModel()).handle(refuse, "ledger balance", "ledger:LG-001", "analysis")
    assert reply.denied and "unreachable" in reply.reason
