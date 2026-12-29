# Zero Trust Access for an Internal Agent (ch31)

An internal finance agent whose every tool call must prove identity, device posture and purpose.
Nothing is trusted from an earlier call: there are no sessions and no standing credentials in the
agent. Each call gets a policy decision, and the token it receives is valid for one tool and one
resource, once.

PRD: [PRD-CH31-ZERO-TRUST-AGENT-ACCESS](../../../PRDs/PRD-CH31-ZERO-TRUST-AGENT-ACCESS.md)

All employees, devices and resources are synthetic. Demo passwords are local-only values for the
compose stack, not credentials.

## Architecture

```
caller --Bearer assertion + X-Device-Id + purpose--> FastAPI (app/main.py) / FastMCP (app/mcp_server.py)
                                                          |
                                     app/agent.py  ZeroTrustAgent (plain loop, model + per-request call_tool only)
                                                          |  call_tool(tool, resource, purpose)
                                                          v
                                     app/tools.py  gateway: invoke_tool / evaluate
                                       1. verify identity assertion (IdP stand-in, HMAC, 15 min)
                                       2. device posture (Verified Access stand-in: compliant, score, fresh)
                                       3. policy decision (Verified Permissions stand-in, deny by default)
                                       4. audit record for the decision (CloudTrail stand-in)
                                       5. scoped token: one tool, one resource, 120 s, single use (STS stand-in)
                                       6. run the tool (ledger.summary, report.read, report.export)
                                       7. audit record for execution
                                                          |
                                     app/store.py  employee, device, resource, policy, audit, token_use, export
```

- **Deny by default.** An unknown device, a non-compliant or stale device, a device registered to someone
  else, no matching policy, a wrong group, a purpose outside the policy, or an unreachable policy engine
  all end in a denial. An engine error is caught and treated as a denial, never as an allow.
- **Per-call tokens.** The token carries `act` (tool) and `res` (resource). Using it for another tool or
  resource is refused, and its `jti` is recorded, so a replay is refused.
- **The agent holds nothing sensitive.** `ZeroTrustAgent` has only a model. It receives `call_tool`, a
  closure bound to one request's assertion and device. It never sees the signing key, the engine or the store.
- **Writes are explicit.** A request to export from free text is refused and no tool runs. Exports
  need `POST /v1/tools/report.export` with the `finance-approvers` group and the `audit` purpose.
- **Audit.** Every decision (allow, deny, outage) and every execution writes a record with pseudonymous
  IDs only and the reason.
- **Posture check-in.** Devices must check in again every 300 seconds, or they count as having no posture.
  Security engineers post check-ins to `POST /v1/devices/{device_id}/posture`.

LangGraph is not used. The PRD has no approval workflow, and the policy gate lives in the gateway.

## Endpoints

Swagger UI: http://localhost:19031/docs. OpenAPI: http://localhost:19031/openapi.json.
Errors use `{"code", "message"}`. Protected calls send `Authorization: Bearer <assertion>` and `X-Device-Id`.

| Method | Path | Who | Purpose |
|---|---|---|---|
| POST | `/v1/auth/assertions` | anyone (with password) | Sign in (IdP stand-in); returns an assertion |
| POST | `/v1/access/check` | any signed-in employee | Policy decision for one call; nothing runs; audited |
| POST | `/v1/tools/{tool_name}` | any signed-in employee | Run a tool through the gateway |
| POST | `/v1/agent/requests` | any signed-in employee | Ask the agent; reads go through the gateway |
| GET | `/v1/audit` | auditors, security engineers | Audit trail of decisions |
| GET | `/v1/policies` | auditors, security engineers | List policies |
| POST | `/v1/policies` | security engineers | Add a policy (agents cannot call this) |
| POST | `/v1/devices/{device_id}/posture` | security engineers | Post a device posture check-in |
| POST | `/v1/admin/policy-engine` | security engineers | Switch the policy engine off or on (outage test) |
| GET | `/health/live`, `/health/ready` | anyone | Probes |

Tools: `ledger.summary`, `report.read`, `report.export`.

## MCP tools

Served by `python -m app.mcp_server` (stdio). They use the same gateway as the REST routes.

- `access.check(assertion, device_id, tool, resource, purpose)`
- `tool.invoke(assertion, device_id, tool, resource, purpose)`
- `agent.ask(assertion, device_id, message, resource, purpose)`

## Run with Docker Compose

```
docker compose up --build
```

- API: http://localhost:19031 (Swagger at `/docs`)
- Postgres with pgvector: `localhost:25031` (database `zta`)

Demo employees (password `Demo-Pass-2026-local`):

| ID | Role | Device | Posture |
|---|---|---|---|
| EMP-1001 | finance analyst | DEV-1001 | compliant |
| EMP-1002 | finance approver | DEV-1002 | compliant |
| EMP-1003 | security engineer | DEV-1003 | compliant |
| EMP-1004 | auditor | DEV-1004 | not compliant |
| EMP-1005 | contractor | DEV-1005 | stale (last check-in a week ago) |

Device check-ins are seeded at startup and go stale after 300 seconds. Refresh one with
`POST /v1/devices/{device_id}/posture` as EMP-1003.

## Tests

Unit tests run offline, with no AWS credentials and no Docker:

```
python -m pytest -q tests/unit --cov=app --cov-report=term
```

Result on the final code: **56 passed**, **97% line coverage** of `app/`. The excluded branch is
`BedrockModel` (marked `# pragma: no cover`, needs AWS credentials).

Test files: `test_tools.py` (identity, posture, policy, tokens, audit, gateway), `test_agent.py` (agent
decision paths and the no-credential rule), `test_api.py` (status codes, envelope, posture check-in,
outage switch, OpenAPI), `test_mcp.py` (tool list and calls), `test_acceptance.py` (PRD acceptance
criteria, named after the criterion).

PRD acceptance criteria covered offline:
- `test_a_call_with_no_valid_device_posture_is_denied` (four posture cases)
- `test_policy_engine_outage_results_in_denial_not_allow`
- `test_no_long_lived_credential_exists_in_the_agent_runtime`
- `test_every_decision_appears_in_the_audit_trail`

Safety rules with their own tests: default deny, purpose outside policy, wrong group, token bound to one
tool and resource, token replay refused, token expiry, assertion tamper and expiry, export limited to
approvers with audit purpose, free-text export refused, agent cannot create policies, audit holds no names.

## Verified with Docker Compose

Checked on this machine. `docker compose up -d --build`, then the calls below, then `docker compose down`.
The first build attempt failed in `pip install` with a transient network error. The rerun built cleanly.

| Call | Result |
|---|---|
| `GET /health/live` | `{"status":"ok"}` HTTP 200 |
| `POST /v1/auth/assertions` (EMP-1001) | assertion issued |
| `POST /v1/access/check` (ledger.summary, quarterly-review, DEV-1001) | `allow: true`, `P-LEDGER-READ`, HTTP 200 |
| `POST /v1/tools/ledger.summary` (same call) | balance returned, HTTP 200 |
| `POST /v1/tools/ledger.summary` (EMP-1004 on non-compliant DEV-1004) | `{"code":"access_denied","message":"device is not compliant"}` HTTP 403 |
| `POST /v1/agent/requests` ("export the report") | refused, `executed: false`, no tool run, HTTP 200 |
| `GET /v1/audit` (analyst) | `{"code":"forbidden"}` HTTP 403 |
| `GET /openapi.json` | paths for all routes above |

## Not exercised

Not called by the unit tests, and not verified on AWS:
- **Amazon Verified Permissions**: replaced by `PolicyEngine` over `policy` records. No Cedar policy set, no AWS call.
- **AWS IAM Identity Center** and **Amazon Cognito**: replaced by a local HMAC assertion and a password store. No SAML or OIDC.
- **AWS STS**: replaced by an in-app HMAC token. No `AssumeRole` or session credentials.
- **AWS Verified Access** (device posture): replaced by `device` records and a check-in endpoint. No real device signal.
- **AWS CloudTrail**: replaced by `audit` records in the app store. Not sent to CloudTrail or an S3 trail.
- **Amazon Bedrock** (`BedrockModel`, intent classification): written, not exercised.
- **Encryption in transit and at rest, least-privilege IAM**: not configured.
- **Live policy engine outage**: simulated with a switch (`POST /v1/admin/policy-engine`), not a real network failure.
- **Bounded timeouts and retries** against a real engine: not implemented, because the engine is local.
- **Load**: no load test. The 300-second posture window and 120-second token TTL were checked with a fake clock only.
- **PRD Week 2 items**: infrastructure as code, dashboards, runbook, and running the acceptance tests in an AWS account. Not done.
- Production readiness is not claimed.
