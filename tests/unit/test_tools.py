import pytest

from app.seed import DEMO_PASSWORD
from app.tools import (
    AccessDenied,
    AuthError,
    NotFoundError,
    authenticate,
    check_posture,
    consume_scoped_token,
    evaluate,
    export_report,
    invoke_tool,
    issue_scoped_token,
    ledger_summary,
    list_audit,
    read_report,
    verify_assertion,
    _encode,
    Principal,
)
from tests.unit.conftest import NOW


def test_wrong_password_gets_no_assertion(store, settings):
    assert authenticate(store, settings, "EMP-1001", "wrong-password-here", NOW) is None


def test_unknown_employee_gets_no_assertion(store, settings):
    assert authenticate(store, settings, "EMP-9999", DEMO_PASSWORD, NOW) is None


def test_assertion_expires(settings, assertion_for):
    token = assertion_for("EMP-1001")
    with pytest.raises(AuthError, match="expired"):
        verify_assertion(token, settings, NOW + settings.assertion_ttl_seconds + 1)


def test_tampered_assertion_is_rejected(settings, assertion_for):
    token = assertion_for("EMP-1001")
    payload, signature = token.split(".")
    with pytest.raises(AuthError, match="signature"):
        verify_assertion(f"{payload}.{'0' * len(signature)}", settings, NOW)


def test_scoped_token_cannot_be_used_as_an_assertion(settings, store, assertion_for):
    principal = verify_assertion(assertion_for("EMP-1001"), settings, NOW)
    scoped = issue_scoped_token(principal, "ledger.summary", "ledger:LG-001", "analysis", "DEV-1001", settings, NOW)
    with pytest.raises(AuthError, match="wrong token type"):
        verify_assertion(scoped, settings, NOW)


def test_device_posture_reasons(store, settings):
    assert check_posture(store, settings, "EMP-1001", "DEV-1001", NOW) is None
    assert check_posture(store, settings, "EMP-1001", "DEV-9999", NOW) == "unknown device"
    assert check_posture(store, settings, "EMP-1001", "DEV-1002", NOW) == "device is not registered to this employee"
    assert check_posture(store, settings, "EMP-1004", "DEV-1004", NOW) == "device is not compliant"
    assert check_posture(store, settings, "EMP-1005", "DEV-1005", NOW) == "device posture is stale"


def test_low_posture_score_is_denied(store, settings):
    device = store.get("device", "DEV-1001")
    store.put("device", {**device, "score": settings.min_posture_score - 1})
    assert check_posture(store, settings, "EMP-1001", "DEV-1001", NOW) == "device posture score is below the threshold"


def test_default_deny_when_no_policy_matches(engine, store):
    decision = engine.decide(store, ("finance-analysts",), "ledger.summary", "vault:V-1", "analysis")
    assert decision.allow is False and "default deny" in decision.reason


def test_purpose_outside_the_policy_is_denied(engine, store):
    decision = engine.decide(store, ("finance-analysts",), "ledger.summary", "ledger:LG-001", "marketing")
    assert decision.allow is False and "purpose marketing is not allowed" in decision.reason


def test_wrong_group_is_denied_with_reason(engine, store):
    decision = engine.decide(store, ("contractors",), "ledger.summary", "ledger:LG-001", "analysis")
    assert decision.allow is False and "no required group" in decision.reason


def test_auditor_may_read_a_report_for_audit(engine, store):
    decision = engine.decide(store, ("auditors",), "report.read", "report:RPT-2026-Q1", "audit")
    assert decision.allow is True and decision.policy_id == "P-REPORT-READ"


def test_scoped_token_is_bound_to_one_tool_and_resource(settings, store, assertion_for):
    principal = verify_assertion(assertion_for("EMP-1001"), settings, NOW)
    token = issue_scoped_token(principal, "ledger.summary", "ledger:LG-001", "analysis", "DEV-1001", settings, NOW)
    with pytest.raises(AccessDenied, match="another tool"):
        consume_scoped_token(store, token, settings, NOW, "report.read", "ledger:LG-001")
    with pytest.raises(AccessDenied, match="another resource"):
        consume_scoped_token(store, token, settings, NOW, "ledger.summary", "ledger:LG-002")


def test_scoped_token_cannot_be_replayed(settings, store, assertion_for):
    principal = verify_assertion(assertion_for("EMP-1001"), settings, NOW)
    token = issue_scoped_token(principal, "ledger.summary", "ledger:LG-001", "analysis", "DEV-1001", settings, NOW)
    consume_scoped_token(store, token, settings, NOW, "ledger.summary", "ledger:LG-001")
    with pytest.raises(AccessDenied, match="already used"):
        consume_scoped_token(store, token, settings, NOW, "ledger.summary", "ledger:LG-001")


def test_scoped_token_expires_after_its_short_ttl(settings, store, assertion_for):
    principal = verify_assertion(assertion_for("EMP-1001"), settings, NOW)
    token = issue_scoped_token(principal, "ledger.summary", "ledger:LG-001", "analysis", "DEV-1001", settings, NOW)
    assert settings.scoped_token_ttl_seconds <= 300
    with pytest.raises(AuthError, match="expired"):
        consume_scoped_token(store, token, settings, NOW + settings.scoped_token_ttl_seconds + 1,
                             "ledger.summary", "ledger:LG-001")


def test_export_is_limited_to_approvers_with_audit_purpose(store, settings, engine, assertion_for):
    analyst = assertion_for("EMP-1001")
    with pytest.raises(AccessDenied):
        invoke_tool(store, engine, settings, assertion=analyst, device_id="DEV-1001",
                    tool="report.export", resource="report:RPT-2026-Q1", purpose="audit", now=NOW)
    approver = assertion_for("EMP-1002")
    out = invoke_tool(store, engine, settings, assertion=approver, device_id="DEV-1002",
                      tool="report.export", resource="report:RPT-2026-Q1", purpose="audit", now=NOW)
    assert out["result"]["status"] == "queued" and out["result"]["exported_by"] == "EMP-1002"


def test_audit_records_hold_pseudonyms_not_names(store, settings, engine, assertion_for):
    invoke_tool(store, engine, settings, assertion=assertion_for("EMP-1001"), device_id="DEV-1001",
                tool="ledger.summary", resource="ledger:LG-001", purpose="analysis", now=NOW)
    records = list_audit(store)
    assert records and all("Synthetic" not in str(r) for r in records)
    assert {"ts", "principal", "action", "resource", "purpose", "device", "outcome", "reason"} <= set(records[0])


def test_unknown_resource_is_not_found(store):
    with pytest.raises(NotFoundError):
        ledger_summary(store, "ledger:NOPE", "EMP-1001")
    with pytest.raises(NotFoundError):
        read_report(store, "ledger:LG-001", "EMP-1001")  # wrong kind
    with pytest.raises(NotFoundError):
        export_report(store, "report:NOPE", "EMP-1002")


def test_evaluate_returns_principal_and_decision(store, settings, engine, assertion_for):
    principal, decision = evaluate(store, engine, settings, assertion=assertion_for("EMP-1001"), device_id="DEV-1001",
                                   tool="ledger.summary", resource="ledger:LG-001", purpose="analysis", now=NOW)
    assert isinstance(principal, Principal) and principal.employee_id == "EMP-1001"
    assert decision.allow is True


def test_gateway_refuses_unknown_tools(store, settings, engine, assertion_for):
    with pytest.raises(NotFoundError):
        invoke_tool(store, engine, settings, assertion=assertion_for("EMP-1001"), device_id="DEV-1001",
                    tool="payments.send", resource="ledger:LG-001", purpose="analysis", now=NOW)


def test_encoded_token_helper_round_trips(settings):
    token = _encode({"sub": "x", "groups": []}, "assertion", 60, settings, NOW)
    assert verify_assertion(token, settings, NOW).employee_id == "x"
