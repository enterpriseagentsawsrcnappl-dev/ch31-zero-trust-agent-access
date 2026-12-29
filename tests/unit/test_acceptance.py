"""PRD-CH31 acceptance criteria that can run offline, named after the criterion."""

import pytest

from app.agent import ZeroTrustAgent
from app.llm import OfflineModel
from app.tools import AccessDenied, PolicyEngine, invoke_tool, list_audit
from tests.unit.conftest import NOW


@pytest.mark.parametrize("employee, device, reason", [
    ("EMP-1004", "DEV-1004", "not compliant"),          # non-compliant device
    ("EMP-1005", "DEV-1005", "stale"),                  # posture older than the window
    ("EMP-1001", "DEV-1002", "not registered"),         # another employee's device
    ("EMP-1001", "DEV-9999", "unknown device"),         # unknown device
])
def test_a_call_with_no_valid_device_posture_is_denied(store, settings, engine, assertion_for, employee, device, reason):
    with pytest.raises(AccessDenied, match=reason):
        invoke_tool(store, engine, settings, assertion=assertion_for(employee), device_id=device,
                    tool="ledger.summary", resource="ledger:LG-001", purpose="analysis", now=NOW)
    assert any(r["outcome"] == "deny" for r in list_audit(store))


def test_policy_engine_outage_results_in_denial_not_allow(store, settings, engine, assertion_for):
    engine.available = False
    with pytest.raises(AccessDenied, match="unreachable"):
        invoke_tool(store, engine, settings, assertion=assertion_for("EMP-1001"), device_id="DEV-1001",
                    tool="ledger.summary", resource="ledger:LG-001", purpose="analysis", now=NOW)
    assert store.list("token_use") == []  # no token was issued, so nothing ran


def test_policy_engine_outage_denies_through_the_agent_too(store, settings, engine, assertion_for):
    engine.available = False

    def call(tool, resource, purpose):
        return invoke_tool(store, engine, settings, assertion=assertion_for("EMP-1002"), device_id="DEV-1002",
                           tool=tool, resource=resource, purpose=purpose, now=NOW)

    reply = ZeroTrustAgent(OfflineModel()).handle(call, "ledger balance", "ledger:LG-001", "analysis")
    assert reply.denied is True and reply.executed is False


def test_no_long_lived_credential_exists_in_the_agent_runtime(settings):
    agent = ZeroTrustAgent(OfflineModel())
    assert set(vars(agent)) == {"_model"}, "the agent may hold only its model"
    assert settings.scoped_token_ttl_seconds <= 300, "per-call tokens are short-lived"
    assert settings.assertion_ttl_seconds <= 900, "identity assertions are short-lived"


def test_every_decision_appears_in_the_audit_trail(store, settings, engine, assertion_for):
    calls = [
        ("EMP-1001", "DEV-1001", "ledger.summary", "ledger:LG-001", "analysis"),   # allowed and executed
        ("EMP-1004", "DEV-1004", "ledger.summary", "ledger:LG-001", "analysis"),   # posture denial
        ("EMP-1001", "DEV-1001", "report.export", "report:RPT-2026-Q1", "audit"),  # policy denial
    ]
    for employee, device, tool, resource, purpose in calls:
        try:
            invoke_tool(store, engine, settings, assertion=assertion_for(employee), device_id=device,
                        tool=tool, resource=resource, purpose=purpose, now=NOW)
        except AccessDenied:
            pass
    engine.available = False
    try:
        invoke_tool(store, engine, settings, assertion=assertion_for("EMP-1002"), device_id="DEV-1002",
                    tool="ledger.summary", resource="ledger:LG-001", purpose="analysis", now=NOW)
    except AccessDenied:
        pass
    trail = list_audit(store)
    outcomes = [r["outcome"] for r in trail]
    assert outcomes.count("executed") == 1
    assert outcomes.count("deny") == 3  # posture, policy, engine outage
    assert all(r["reason"] for r in trail), "every audit record states the reason"
