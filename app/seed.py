"""Demo data: synthetic employees, devices, internal resources and access policies. No real data.

Demo passwords are synthetic and exist only for the local stack. They are not credentials.
"""

from __future__ import annotations

from app.store import Store
from app.tools import hash_password

DEMO_PASSWORD = "Demo-Pass-2026-local"

EMPLOYEES = [
    {"id": "EMP-1001", "name": "Synthetic Analyst", "groups": ["finance-analysts"]},
    {"id": "EMP-1002", "name": "Synthetic Approver", "groups": ["finance-analysts", "finance-approvers"]},
    {"id": "EMP-1003", "name": "Synthetic Security Engineer", "groups": ["security-engineers"]},
    {"id": "EMP-1004", "name": "Synthetic Auditor", "groups": ["auditors"]},
    {"id": "EMP-1005", "name": "Synthetic Contractor", "groups": ["finance-analysts"]},
]

# checked_at is seed time minus `age`. Devices must check in again (POST /v1/devices/{id}/posture)
# within the posture window, or they count as having no posture.
DEVICES = [
    {"id": "DEV-1001", "employee_id": "EMP-1001", "compliant": True, "score": 92, "age": 0},
    {"id": "DEV-1002", "employee_id": "EMP-1002", "compliant": True, "score": 88, "age": 0},
    {"id": "DEV-1003", "employee_id": "EMP-1003", "compliant": True, "score": 95, "age": 0},
    {"id": "DEV-1004", "employee_id": "EMP-1004", "compliant": False, "score": 40, "age": 0},
    {"id": "DEV-1005", "employee_id": "EMP-1005", "compliant": True, "score": 90, "age": 7 * 24 * 3600},
]

RESOURCES = [
    {"id": "ledger:LG-001", "kind": "ledger", "data": {"name": "Synthetic operating ledger", "balance_usd": 120000.0, "currency": "USD"}},
    {"id": "ledger:LG-002", "kind": "ledger", "data": {"name": "Synthetic payroll ledger", "balance_usd": 54000.0, "currency": "USD"}},
    {"id": "report:RPT-2026-Q1", "kind": "report", "data": {"title": "Synthetic Q1 variance report", "summary": "Costs were 4 percent under plan."}},
]

POLICIES = [
    {"id": "P-LEDGER-READ", "action": "ledger.summary", "resource_prefix": "ledger:",
     "groups": ["finance-analysts", "finance-approvers"], "purposes": ["quarterly-review", "audit", "analysis"]},
    {"id": "P-REPORT-READ", "action": "report.read", "resource_prefix": "report:",
     "groups": ["finance-analysts", "finance-approvers", "auditors"], "purposes": ["quarterly-review", "audit", "analysis"]},
    {"id": "P-REPORT-EXPORT", "action": "report.export", "resource_prefix": "report:",
     "groups": ["finance-approvers"], "purposes": ["audit"]},
]


def seed(store: Store, now: float) -> None:
    """Idempotent: does nothing when employees already exist."""
    if store.list("employee"):
        return
    for emp in EMPLOYEES:
        salt = f"salt-{emp['id']}"
        store.put("employee", {**emp, "salt": salt, "pw_hash": hash_password(DEMO_PASSWORD, salt)}, partition="default")
    for device in DEVICES:
        record = {k: v for k, v in device.items() if k != "age"}
        store.put("device", {**record, "checked_at": now - device["age"]})
    for resource in RESOURCES:
        store.put("resource", resource)
    for policy in POLICIES:
        store.put("policy", policy)
