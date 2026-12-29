"""Zero-trust tools: identity, device posture, policy decisions, scoped tokens, audit and the gateway.

The gateway (`invoke_tool`) is the only way a tool runs. On every call it verifies the identity
assertion, checks device posture, asks the policy engine for a decision, issues a token that is
scoped to one tool and one resource, consumes that token once, runs the tool and writes audit
records. Any failure on the way is a denial.

Local stand-ins for AWS services:
  IAM Identity Center / Cognito -> `employee` records; HMAC-signed identity assertion (authenticate)
  Verified Access (device posture) -> `device` records: compliance, score, checked_at (check_posture)
  Verified Permissions -> `policy` records evaluated by PolicyEngine, deny by default
  STS -> short-lived token scoped to one action and one resource, single use (issue / consume)
  CloudTrail -> `audit` records, one per decision (record_decision)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable

from app.config import Settings
from app.store import Store

PBKDF2_ROUNDS = 50_000
TYPE_ASSERTION = "assertion"
TYPE_SCOPED = "scoped"
SECURITY_ENGINEER_GROUP = "security-engineers"
AUDITOR_GROUP = "auditors"


class AccessError(Exception):
    status = 403
    code = "access_denied"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class AuthError(AccessError):
    status = 401
    code = "unauthenticated"


class AccessDenied(AccessError):
    status = 403
    code = "access_denied"


class ForbiddenError(AccessError):
    status = 403
    code = "forbidden"


class NotFoundError(AccessError):
    status = 404
    code = "not_found"


class PolicyEngineUnavailable(Exception):
    """Raised by the policy engine when it cannot answer. The gateway treats it as a denial."""


@dataclass(frozen=True)
class Principal:
    employee_id: str
    groups: tuple[str, ...]
    exp: int


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    policy_id: str | None


# ---------- identity ----------

def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), PBKDF2_ROUNDS).hex()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(payload: str, settings: Settings) -> str:
    return hmac.new(settings.signing_key.encode(), payload.encode(), hashlib.sha256).hexdigest()


def _encode(body: dict[str, Any], typ: str, ttl: int, settings: Settings, now: float) -> str:
    body = {**body, "typ": typ, "exp": int(now) + ttl, "jti": body.get("jti") or uuid.uuid4().hex}
    payload = _b64(json.dumps(body, sort_keys=True).encode())
    return f"{payload}.{_sign(payload, settings)}"


def _decode(token: str, typ: str, settings: Settings, now: float) -> dict[str, Any]:
    try:
        payload, signature = token.split(".")
    except ValueError as exc:
        raise AuthError("malformed token") from exc
    if not hmac.compare_digest(signature, _sign(payload, settings)):
        raise AuthError("invalid token signature")
    try:
        body = json.loads(_unb64(payload))
    except (ValueError, TypeError) as exc:
        raise AuthError("malformed token") from exc
    if body.get("typ") != typ:
        raise AuthError("wrong token type for this call")
    if int(body["exp"]) <= now:
        raise AuthError("token expired")
    return body


def authenticate(store: Store, settings: Settings, employee_id: str, password: str, now: float) -> str | None:
    """IdP stand-in: returns an identity assertion for a session, or None when the login is wrong."""
    employee = store.get("employee", employee_id)
    if employee is None:
        return None
    if not hmac.compare_digest(hash_password(password, employee["salt"]), employee["pw_hash"]):
        return None
    return _encode({"sub": employee_id, "groups": employee["groups"]}, TYPE_ASSERTION,
                   settings.assertion_ttl_seconds, settings, now)


def verify_assertion(token: str, settings: Settings, now: float) -> Principal:
    body = _decode(token, TYPE_ASSERTION, settings, now)
    return Principal(employee_id=body["sub"], groups=tuple(body["groups"]), exp=int(body["exp"]))


# ---------- device posture ----------

def check_posture(store: Store, settings: Settings, employee_id: str, device_id: str, now: float) -> str | None:
    """Returns the reason the device fails posture, or None when it passes."""
    device = store.get("device", device_id)
    if device is None:
        return "unknown device"
    if device["employee_id"] != employee_id:
        return "device is not registered to this employee"
    if not device["compliant"]:
        return "device is not compliant"
    if device["score"] < settings.min_posture_score:
        return "device posture score is below the threshold"
    if now - device["checked_at"] > settings.device_max_age_seconds:
        return "device posture is stale"
    return None


# ---------- policy decision point ----------

class PolicyEngine:
    """Verified Permissions stand-in. Rules are `policy` records. `available = False` simulates an outage."""

    def __init__(self) -> None:
        self.available = True

    def decide(self, store: Store, groups: tuple[str, ...], action: str, resource: str, purpose: str) -> Decision:
        if not self.available:
            raise PolicyEngineUnavailable("policy engine did not respond")
        matching = [p for p in store.list("policy") if p["action"] == action and resource.startswith(p["resource_prefix"])]
        if not matching:
            return Decision(False, "no matching policy (default deny)", None)
        reasons = []
        for policy in matching:
            if not set(policy["groups"]) & set(groups):
                reasons.append(f"{policy['id']}: no required group")
            elif purpose not in policy["purposes"]:
                reasons.append(f"{policy['id']}: purpose {purpose} is not allowed")
            else:
                return Decision(True, f"allowed by {policy['id']}", policy["id"])
        return Decision(False, "; ".join(reasons), None)


# ---------- scoped tokens (STS stand-in) ----------

def issue_scoped_token(principal: Principal, action: str, resource: str, purpose: str, device_id: str,
                       settings: Settings, now: float) -> str:
    body = {"sub": principal.employee_id, "act": action, "res": resource, "purpose": purpose, "dev": device_id}
    return _encode(body, TYPE_SCOPED, settings.scoped_token_ttl_seconds, settings, now)


def consume_scoped_token(store: Store, token: str, settings: Settings, now: float, action: str, resource: str) -> dict[str, Any]:
    body = _decode(token, TYPE_SCOPED, settings, now)
    if body["act"] != action:
        raise AccessDenied("token is scoped to another tool")
    if body["res"] != resource:
        raise AccessDenied("token is scoped to another resource")
    if store.get("token_use", body["jti"]) is not None:
        raise AccessDenied("token was already used")
    store.put("token_use", {"id": body["jti"], "used_at": now})
    return body


# ---------- audit (CloudTrail stand-in) ----------

def record_decision(store: Store, *, actor: str, action: str, resource: str, purpose: str, device_id: str,
                    outcome: str, reason: str, now: float) -> dict[str, Any]:
    """One audit record per decision. Only pseudonymous IDs are stored, never names or contact details."""
    return store.put("audit", {
        "ts": now, "principal": actor, "action": action, "resource": resource, "purpose": purpose,
        "device": device_id, "outcome": outcome, "reason": reason,
    })


def list_audit(store: Store, limit: int = 100) -> list[dict[str, Any]]:
    return store.list("audit")[-limit:]


# ---------- tools (the only place side effects happen) ----------

def _resource(store: Store, resource_id: str, kind: str) -> dict[str, Any]:
    record = store.get("resource", resource_id)
    if record is None or record["kind"] != kind:
        raise NotFoundError("resource not found")
    return record


def ledger_summary(store: Store, resource: str, actor: str) -> dict[str, Any]:
    record = _resource(store, resource, "ledger")
    return {"resource": resource, **record["data"]}


def read_report(store: Store, resource: str, actor: str) -> dict[str, Any]:
    record = _resource(store, resource, "report")
    return {"resource": resource, **record["data"]}


def export_report(store: Store, resource: str, actor: str) -> dict[str, Any]:
    """A write. Only reachable through the gateway with an explicit call and an approver policy."""
    _resource(store, resource, "report")
    return store.put("export", {"resource": resource, "exported_by": actor, "status": "queued"})


TOOLS: dict[str, Callable[[Store, str, str], dict[str, Any]]] = {
    "ledger.summary": ledger_summary,
    "report.read": read_report,
    "report.export": export_report,
}


# ---------- the gateway ----------

def evaluate(store: Store, engine: PolicyEngine, settings: Settings, *, assertion: str, device_id: str,
             tool: str, resource: str, purpose: str, now: float) -> tuple[Principal, Decision]:
    """Verify identity, device posture and policy for one call. Every outcome is audited."""
    principal = verify_assertion(assertion, settings, now)
    base = {"actor": principal.employee_id, "action": tool, "resource": resource, "purpose": purpose,
            "device_id": device_id, "now": now}
    posture_problem = check_posture(store, settings, principal.employee_id, device_id, now)
    if posture_problem:
        record_decision(store, outcome="deny", reason=posture_problem, **base)
        return principal, Decision(False, posture_problem, None)
    try:
        decision = engine.decide(store, principal.groups, tool, resource, purpose)
    except Exception as exc:  # fail closed: an engine error is a denial, never an allow
        decision = Decision(False, f"policy engine unreachable ({type(exc).__name__})", None)
    record_decision(store, outcome="allow" if decision.allow else "deny", reason=decision.reason, **base)
    return principal, decision


def invoke_tool(store: Store, engine: PolicyEngine, settings: Settings, *, assertion: str, device_id: str,
                tool: str, resource: str, purpose: str, now: float | None = None) -> dict[str, Any]:
    if tool not in TOOLS:
        raise NotFoundError("unknown tool")
    now = time.time() if now is None else now
    principal, decision = evaluate(store, engine, settings, assertion=assertion, device_id=device_id,
                                   tool=tool, resource=resource, purpose=purpose, now=now)
    if not decision.allow:
        raise AccessDenied(decision.reason)
    token = issue_scoped_token(principal, tool, resource, purpose, device_id, settings, now)
    consume_scoped_token(store, token, settings, now, tool, resource)
    result = TOOLS[tool](store, resource, principal.employee_id)
    record_decision(store, actor=principal.employee_id, action=tool, resource=resource, purpose=purpose,
                    device_id=device_id, outcome="executed", reason=decision.reason, now=now)
    return {"result": result, "decision": {"allow": True, "reason": decision.reason, "policy_id": decision.policy_id}}
