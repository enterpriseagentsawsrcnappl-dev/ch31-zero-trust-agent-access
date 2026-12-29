"""HTTP API for the zero-trust internal agent. Swagger UI at /docs, OpenAPI at /openapi.json.

Every protected call sends `Authorization: Bearer <assertion>` and `X-Device-Id`. There is no session:
identity, device posture and purpose are checked again on every call. Errors use {"code", "message"}.
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app import mcp_server
from app import tools as zt
from app.agent import ZeroTrustAgent
from app.config import get_settings
from app.llm import build_model
from app.seed import seed
from app.store import Store, build_store

app = FastAPI(
    title="Zero Trust Access for an Internal Agent (ch31)",
    version="0.1.0",
    description="An internal agent whose every tool call passes identity, device posture and policy checks, "
                "with a short-lived token per call and an audit record per decision. "
                "PRD: PRD-CH31-ZERO-TRUST-AGENT-ACCESS.",
)


class ErrorOut(BaseModel):
    code: str
    message: str


class AssertionIn(BaseModel):
    employee_id: str = Field(pattern=r"^EMP-\d{4}$", examples=["EMP-1001"])
    password: str = Field(min_length=1, max_length=200)


class AssertionOut(BaseModel):
    assertion: str
    token_type: str = "bearer"
    expires_in: int


class PostureIn(BaseModel):
    compliant: bool
    score: int = Field(ge=0, le=100)


class PostureOut(BaseModel):
    device_id: str
    compliant: bool
    score: int
    checked_at: float


class AccessCheckIn(BaseModel):
    tool: str = Field(examples=["ledger.summary"])
    resource: str = Field(min_length=1, max_length=120, examples=["ledger:LG-001"])
    purpose: str = Field(min_length=1, max_length=60, examples=["quarterly-review"])


class DecisionOut(BaseModel):
    allow: bool
    reason: str
    policy_id: str | None


class ToolCallIn(BaseModel):
    resource: str = Field(min_length=1, max_length=120, examples=["report:RPT-2026-Q1"])
    purpose: str = Field(min_length=1, max_length=60, examples=["quarterly-review"])


class ToolOut(BaseModel):
    result: dict[str, Any]
    decision: DecisionOut


class AgentRequestIn(BaseModel):
    message: str = Field(min_length=1, max_length=500, examples=["What is the balance of the operating ledger?"])
    resource: str = Field(min_length=1, max_length=120, examples=["ledger:LG-001"])
    purpose: str = Field(min_length=1, max_length=60, examples=["quarterly-review"])


class AgentReplyOut(BaseModel):
    answer: str
    intent: str
    tool: str | None
    executed: bool
    denied: bool
    reason: str
    trace: list[str]


class PolicyIn(BaseModel):
    id: str = Field(pattern=r"^P-[A-Z0-9-]{3,40}$")
    action: str = Field(min_length=3, max_length=60)
    resource_prefix: str = Field(min_length=1, max_length=60)
    groups: list[str] = Field(min_length=1)
    purposes: list[str] = Field(min_length=1)


class PolicyOut(PolicyIn):
    pass


class AuditOut(BaseModel):
    ts: float
    principal: str
    action: str
    resource: str
    purpose: str
    device: str
    outcome: str
    reason: str


class OutageIn(BaseModel):
    available: bool = Field(description="False simulates a policy engine outage. Calls are then denied.")


class OutageOut(BaseModel):
    available: bool


_state: dict[str, Any] = {}


def get_store() -> Store:
    return _state["store"]


def get_principal(request: Request) -> zt.Principal:
    """Verifies the identity assertion on this call. Nothing from an earlier call is trusted."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        raise zt.AuthError("identity assertion is required")
    return zt.verify_assertion(header[len("Bearer "):], get_settings(), time.time())


def get_device_id(request: Request) -> str:
    device_id = request.headers.get("X-Device-Id")
    if not device_id:
        raise zt.AuthError("X-Device-Id header is required")
    return device_id


def require_group(principal: zt.Principal, *groups: str) -> None:
    if not set(groups) & set(principal.groups):
        raise zt.ForbiddenError(f"one of {', '.join(groups)} is required")


def _raw_token(request: Request) -> str:
    return request.headers.get("Authorization", "")[len("Bearer "):]


@app.on_event("startup")
def startup() -> None:
    settings = get_settings()
    store = build_store(settings.database_url)
    seed(store, time.time())
    engine = zt.PolicyEngine()
    _state.update(store=store, settings=settings, engine=engine,
                  agent=ZeroTrustAgent(build_model(settings)))
    mcp_server.bind(store, engine)


@app.exception_handler(zt.AccessError)
async def access_error(request: Request, exc: zt.AccessError) -> JSONResponse:
    return JSONResponse(status_code=exc.status, content={"code": exc.code, "message": exc.message})


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    first = exc.errors()[0] if exc.errors() else {"msg": "invalid request"}
    return JSONResponse(status_code=422, content={"code": "invalid_request", "message": str(first.get("msg"))})


@app.get("/health/live", tags=["health"], summary="Liveness probe")
def live() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health/ready", tags=["health"], summary="Readiness probe")
def ready() -> dict[str, Any]:
    settings = get_settings()
    return {"status": "ok", "model": settings.model_provider, "store": "postgres" if settings.database_url else "memory",
            "policy_engine_available": _state["engine"].available}


@app.post("/v1/auth/assertions", response_model=AssertionOut, tags=["identity"],
          summary="Sign in (IdP stand-in) and receive a short-lived identity assertion",
          responses={401: {"model": ErrorOut}})
def sign_in(body: AssertionIn) -> AssertionOut:
    settings = get_settings()
    token = zt.authenticate(get_store(), settings, body.employee_id, body.password, time.time())
    if token is None:
        raise zt.AuthError("employee ID or password is wrong")
    return AssertionOut(assertion=token, expires_in=settings.assertion_ttl_seconds)


@app.post("/v1/devices/{device_id}/posture", response_model=PostureOut, tags=["devices"],
          summary="Post a device posture check-in (security engineers)",
          responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}, 404: {"model": ErrorOut}})
def post_posture(device_id: str, body: PostureIn, request: Request) -> PostureOut:
    require_group(get_principal(request), zt.SECURITY_ENGINEER_GROUP)
    device = get_store().get("device", device_id)
    if device is None:
        raise zt.NotFoundError("device not found")
    now = time.time()
    updated = get_store().put("device", {**device, "compliant": body.compliant, "score": body.score, "checked_at": now})
    return PostureOut(device_id=device_id, compliant=updated["compliant"], score=updated["score"], checked_at=now)


@app.post("/v1/access/check", response_model=DecisionOut, tags=["access"],
          summary="Ask the policy decision point for one call. Nothing runs; the decision is audited.",
          responses={401: {"model": ErrorOut}})
def access_check(body: AccessCheckIn, request: Request) -> DecisionOut:
    _, decision = zt.evaluate(get_store(), _state["engine"], get_settings(), assertion=_raw_token(request),
                              device_id=get_device_id(request), tool=body.tool, resource=body.resource,
                              purpose=body.purpose, now=time.time())
    return DecisionOut(allow=decision.allow, reason=decision.reason, policy_id=decision.policy_id)


@app.post("/v1/tools/{tool_name}", response_model=ToolOut, tags=["tools"],
          summary="Run an internal tool through the gateway (identity, posture, policy, scoped token)",
          responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}, 404: {"model": ErrorOut}})
def run_tool(tool_name: str, body: ToolCallIn, request: Request) -> ToolOut:
    out = zt.invoke_tool(get_store(), _state["engine"], get_settings(), assertion=_raw_token(request),
                         device_id=get_device_id(request), tool=tool_name, resource=body.resource, purpose=body.purpose)
    return ToolOut(result=out["result"], decision=DecisionOut(**out["decision"]))


@app.post("/v1/agent/requests", response_model=AgentReplyOut, tags=["agent"],
          summary="Ask the internal agent. Reads go through the gateway; writes are refused from free text.",
          responses={401: {"model": ErrorOut}})
def agent_request(body: AgentRequestIn, request: Request) -> AgentReplyOut:
    assertion, device_id = _raw_token(request), get_device_id(request)

    def call_tool(tool: str, resource: str, purpose: str) -> dict[str, Any]:
        return zt.invoke_tool(get_store(), _state["engine"], get_settings(), assertion=assertion,
                              device_id=device_id, tool=tool, resource=resource, purpose=purpose)

    reply = _state["agent"].handle(call_tool, body.message, body.resource, body.purpose)
    return AgentReplyOut(answer=reply.answer, intent=reply.intent, tool=reply.tool, executed=reply.executed,
                         denied=reply.denied, reason=reply.reason, trace=reply.trace)


@app.get("/v1/audit", response_model=list[AuditOut], tags=["audit"],
         summary="Audit trail of access decisions (auditors and security engineers)",
         responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}})
def audit(request: Request, limit: int = Query(default=100, ge=1, le=500)) -> list[AuditOut]:
    require_group(get_principal(request), zt.AUDITOR_GROUP, zt.SECURITY_ENGINEER_GROUP)
    return [AuditOut(**r) for r in zt.list_audit(get_store(), limit)]


@app.get("/v1/policies", response_model=list[PolicyOut], tags=["policies"],
         summary="List access policies (security engineers and auditors)",
         responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}})
def list_policies(request: Request) -> list[PolicyOut]:
    require_group(get_principal(request), zt.AUDITOR_GROUP, zt.SECURITY_ENGINEER_GROUP)
    return [PolicyOut(**{k: p[k] for k in PolicyIn.model_fields}) for p in get_store().list("policy")]


@app.post("/v1/policies", response_model=PolicyOut, status_code=201, tags=["policies"],
          summary="Add an access policy (security engineers only). Agents cannot call this.",
          responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}})
def add_policy(body: PolicyIn, request: Request) -> PolicyOut:
    require_group(get_principal(request), zt.SECURITY_ENGINEER_GROUP)
    record = get_store().put("policy", body.model_dump())
    return PolicyOut(**{k: record[k] for k in PolicyIn.model_fields})


@app.post("/v1/admin/policy-engine", response_model=OutageOut, tags=["admin"],
          summary="Switch the policy engine off or on (security engineers). Off means every call is denied.",
          responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}})
def set_engine(body: OutageIn, request: Request) -> OutageOut:
    require_group(get_principal(request), zt.SECURITY_ENGINEER_GROUP)
    _state["engine"].available = body.available
    return OutageOut(available=body.available)
