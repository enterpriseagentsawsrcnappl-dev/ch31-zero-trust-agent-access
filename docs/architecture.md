# Architecture

This diagram shows the components of the zero-trust agent service and how every tool call passes through one gateway. The REST API and the MCP server both reach the gateway, and the agent reaches it only through a `call_tool` function bound to one request. The identity, device, policy, token and audit parts are local stand-ins for AWS services, as labelled in the diagram.

```mermaid
flowchart LR
    CL["Caller with Bearer assertion and X-Device-Id"] --> API["FastAPI app (app/main.py)"]
    MC["MCP client"] --> MCP["FastMCP server (app/mcp_server.py)"]
    API --> AG["ZeroTrustAgent (app/agent.py)"]
    MCP --> AG
    API --> GW["Gateway: invoke_tool and evaluate (app/tools.py)"]
    MCP --> GW
    AG -->|"call_tool bound to one request"| GW
    AG --> IM["IntentModel (app/llm.py)"]
    IM -.-> BM["BedrockModel, optional Amazon Bedrock"]
    GW --> IDP["Identity check: IdP stand-in, HMAC assertion, 15 minutes"]
    GW --> DV["Device posture: Verified Access stand-in"]
    GW --> PE["PolicyEngine: Verified Permissions stand-in, deny by default"]
    GW --> STK["Scoped token: STS stand-in, one tool and one resource"]
    GW --> TOOLS["Tools: ledger.summary, report.read, report.export"]
    GW --> AUD["Audit records: CloudTrail stand-in"]
    GW --> ST["Store (app/store.py)"]
    ST --> PG[("PostgreSQL records: employee, device, resource, policy, audit, token_use, export")]
```
