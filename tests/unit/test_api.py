import time

import pytest
from fastapi.testclient import TestClient

from app import main
from app.agent import ZeroTrustAgent
from app.config import Settings
from app.llm import OfflineModel
from app.seed import DEMO_PASSWORD, seed
from app.store import MemoryStore
from app.tools import PolicyEngine


@pytest.fixture
def client():
    store = MemoryStore()
    seed(store, time.time())
    settings = Settings(model_provider="offline")
    engine = PolicyEngine()
    main._state.update(store=store, settings=settings, engine=engine, agent=ZeroTrustAgent(OfflineModel()))
    return TestClient(main.app)


def _sign_in(client, employee_id, password=DEMO_PASSWORD):
    r = client.post("/v1/auth/assertions", json={"employee_id": employee_id, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["assertion"]


def _headers(client, employee_id, device):
    return {"Authorization": f"Bearer {_sign_in(client, employee_id)}", "X-Device-Id": device}


def test_health_live(client):
    assert client.get("/health/live").json() == {"status": "ok"}


def test_health_ready_reports_engine_state(client):
    assert client.get("/health/ready").json()["policy_engine_available"] is True


def test_wrong_password_returns_401_with_envelope(client):
    r = client.post("/v1/auth/assertions", json={"employee_id": "EMP-1001", "password": "nope-nope-nope"})
    assert r.status_code == 401 and r.json()["code"] == "unauthenticated"


def test_call_without_assertion_is_unauthenticated(client):
    r = client.post("/v1/access/check", json={"tool": "ledger.summary", "resource": "ledger:LG-001", "purpose": "analysis"},
                    headers={"X-Device-Id": "DEV-1001"})
    assert r.status_code == 401 and r.json()["code"] == "unauthenticated"


def test_call_without_device_header_is_unauthenticated(client):
    r = client.post("/v1/access/check", json={"tool": "ledger.summary", "resource": "ledger:LG-001", "purpose": "analysis"},
                    headers={"Authorization": f"Bearer {_sign_in(client, 'EMP-1001')}"})
    assert r.status_code == 401 and "X-Device-Id" in r.json()["message"]


def test_access_check_allows_and_denies_with_reason(client):
    ok = client.post("/v1/access/check", json={"tool": "ledger.summary", "resource": "ledger:LG-001", "purpose": "analysis"},
                     headers=_headers(client, "EMP-1001", "DEV-1001")).json()
    assert ok["allow"] is True and ok["policy_id"] == "P-LEDGER-READ"
    bad = client.post("/v1/access/check", json={"tool": "ledger.summary", "resource": "ledger:LG-001", "purpose": "marketing"},
                      headers=_headers(client, "EMP-1001", "DEV-1001")).json()
    assert bad["allow"] is False and "purpose" in bad["reason"]


def test_tool_call_returns_result_and_decision(client):
    r = client.post("/v1/tools/ledger.summary", json={"resource": "ledger:LG-001", "purpose": "analysis"},
                    headers=_headers(client, "EMP-1001", "DEV-1001"))
    body = r.json()
    assert r.status_code == 200 and body["result"]["balance_usd"] == 120000.0 and body["decision"]["allow"] is True


def test_tool_call_on_non_compliant_device_is_403_access_denied(client):
    r = client.post("/v1/tools/ledger.summary", json={"resource": "ledger:LG-001", "purpose": "analysis"},
                    headers=_headers(client, "EMP-1004", "DEV-1004"))
    assert r.status_code == 403 and r.json()["code"] == "access_denied"


def test_unknown_tool_is_404(client):
    r = client.post("/v1/tools/payments.send", json={"resource": "ledger:LG-001", "purpose": "analysis"},
                    headers=_headers(client, "EMP-1001", "DEV-1001"))
    assert r.status_code == 404 and r.json()["code"] == "not_found"


def test_export_is_refused_for_analysts_and_allowed_for_approvers(client):
    body = {"resource": "report:RPT-2026-Q1", "purpose": "audit"}
    assert client.post("/v1/tools/report.export", json=body, headers=_headers(client, "EMP-1001", "DEV-1001")).status_code == 403
    r = client.post("/v1/tools/report.export", json=body, headers=_headers(client, "EMP-1002", "DEV-1002"))
    assert r.status_code == 200 and r.json()["result"]["status"] == "queued"


def test_agent_request_reads_and_refuses_free_text_export(client):
    h = _headers(client, "EMP-1001", "DEV-1001")
    read = client.post("/v1/agent/requests", json={"message": "ledger balance", "resource": "ledger:LG-001", "purpose": "analysis"},
                       headers=h).json()
    assert read["executed"] is True and read["tool"] == "ledger.summary"
    export = client.post("/v1/agent/requests", json={"message": "export the report", "resource": "report:RPT-2026-Q1",
                                                     "purpose": "audit"}, headers=h).json()
    assert export["executed"] is False and export["tool"] is None


def test_audit_is_visible_to_auditors_and_hidden_from_analysts(client):
    client.post("/v1/tools/ledger.summary", json={"resource": "ledger:LG-001", "purpose": "analysis"},
                headers=_headers(client, "EMP-1001", "DEV-1001"))
    assert client.get("/v1/audit", headers=_headers(client, "EMP-1001", "DEV-1001")).status_code == 403
    rows = client.get("/v1/audit", headers=_headers(client, "EMP-1004", "DEV-1004")).json()
    assert any(r["outcome"] == "executed" for r in rows)


def test_policy_creation_is_limited_to_security_engineers(client):
    body = {"id": "P-LEDGER-EXTRA", "action": "ledger.summary", "resource_prefix": "ledger:",
            "groups": ["contractors"], "purposes": ["analysis"]}
    assert client.post("/v1/policies", json=body, headers=_headers(client, "EMP-1001", "DEV-1001")).status_code == 403
    assert client.post("/v1/policies", json=body, headers=_headers(client, "EMP-1003", "DEV-1003")).status_code == 201
    listed = client.get("/v1/policies", headers=_headers(client, "EMP-1004", "DEV-1004")).json()
    assert "P-LEDGER-EXTRA" in {p["id"] for p in listed}


def test_policy_engine_outage_switch_denies_every_call(client):
    h = _headers(client, "EMP-1001", "DEV-1001")
    assert client.post("/v1/admin/policy-engine", json={"available": False}, headers=_headers(client, "EMP-1003", "DEV-1003")).status_code == 200
    r = client.post("/v1/tools/ledger.summary", json={"resource": "ledger:LG-001", "purpose": "analysis"}, headers=h)
    assert r.status_code == 403 and "unreachable" in r.json()["message"]
    client.post("/v1/admin/policy-engine", json={"available": True}, headers=_headers(client, "EMP-1003", "DEV-1003"))
    assert client.post("/v1/tools/ledger.summary", json={"resource": "ledger:LG-001", "purpose": "analysis"}, headers=h).status_code == 200


def test_posture_check_in_restores_a_stale_device(client):
    stale = _headers(client, "EMP-1005", "DEV-1005")
    assert client.post("/v1/access/check", json={"tool": "ledger.summary", "resource": "ledger:LG-001", "purpose": "analysis"},
                       headers=stale).json()["allow"] is False
    security = _headers(client, "EMP-1003", "DEV-1003")
    assert client.post("/v1/devices/DEV-1005/posture", json={"compliant": True, "score": 90}, headers=security).status_code == 200
    assert client.post("/v1/access/check", json={"tool": "ledger.summary", "resource": "ledger:LG-001", "purpose": "analysis"},
                       headers=stale).json()["allow"] is True


def test_posture_check_in_is_limited_to_security(client):
    r = client.post("/v1/devices/DEV-1001/posture", json={"compliant": True, "score": 90},
                    headers=_headers(client, "EMP-1001", "DEV-1001"))
    assert r.status_code == 403


def test_validation_errors_use_the_envelope(client):
    r = client.post("/v1/access/check", json={"tool": "x"}, headers=_headers(client, "EMP-1001", "DEV-1001"))
    assert r.status_code == 422 and r.json()["code"] == "invalid_request"


def test_openapi_documents_routes(client):
    spec = client.get("/openapi.json").json()
    for path, method in [("/v1/auth/assertions", "post"), ("/v1/access/check", "post"), ("/v1/tools/{tool_name}", "post"),
                         ("/v1/agent/requests", "post"), ("/v1/audit", "get")]:
        op = spec["paths"][path][method]
        assert op["summary"] and op["tags"]
    assert client.get("/docs").status_code == 200
