# Request flow

This diagram follows one tool call, `ledger.summary`, from the REST API through identity, device posture and policy checks, the scoped token and the store, and back as a response. Each outcome is written to the audit trail. A denial at any check ends the call with HTTP 403 and nothing runs.

```mermaid
sequenceDiagram
    participant C as Employee
    participant API as FastAPI (app/main.py)
    participant GW as Gateway (app/tools.py)
    participant PE as PolicyEngine (app/tools.py)
    participant ST as Store (app/store.py)
    C->>API: POST /v1/tools/ledger.summary with Bearer assertion, X-Device-Id, resource, purpose
    API->>GW: invoke_tool(assertion, device_id, tool, resource, purpose)
    GW->>GW: verify_assertion (identity)
    GW->>ST: check_posture on the device record
    GW->>PE: decide(groups, tool, resource, purpose)
    GW->>ST: record_decision with outcome allow or deny
    alt denied, or engine unreachable
        GW-->>API: AccessDenied
        API-->>C: 403 access_denied
    else allowed
        GW->>GW: issue_scoped_token (one tool, one resource, 120 seconds)
        GW->>ST: consume_scoped_token (token_use, replay refused)
        GW->>ST: run ledger.summary on the resource
        GW->>ST: record_decision with outcome executed
        GW-->>API: result and decision
        API-->>C: 200 ToolOut JSON
    end
```
