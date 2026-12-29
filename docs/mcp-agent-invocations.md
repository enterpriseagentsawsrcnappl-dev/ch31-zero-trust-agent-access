# MCP agent invocations

This sequence diagram shows how an MCP client reaches the gateway through the three tools in `app/mcp_server.py`. `access.check` runs the policy decision only and nothing runs. `tool.invoke` runs a tool after the same checks as REST. `agent.ask` runs the agent, which reaches the tools only through the gateway function it is given.

```mermaid
sequenceDiagram
    participant C as MCP client
    participant M as FastMCP (app/mcp_server.py)
    participant GW as Gateway (app/tools.py)
    participant PE as PolicyEngine (app/tools.py)
    participant AG as ZeroTrustAgent (app/agent.py)
    C->>M: tool access.check(assertion, device_id, tool, resource, purpose)
    M->>GW: evaluate(store, engine, settings, ...)
    GW->>GW: verify_assertion and check_posture
    GW->>PE: decide(groups, tool, resource, purpose)
    GW-->>M: Decision, audited, nothing runs
    M-->>C: allow or deny with policy id and reason
    C->>M: tool tool.invoke(assertion, device_id, tool, resource, purpose)
    M->>GW: invoke_tool(...)
    GW-->>M: result and decision, or AccessDenied
    M-->>C: tool output
    C->>M: tool agent.ask(assertion, device_id, message, resource, purpose)
    M->>AG: handle(call_tool, message, resource, purpose)
    AG->>GW: call_tool(tool, resource, purpose) bound to this assertion and device
    GW-->>AG: gateway output, or AccessDenied
    AG-->>M: Reply with answer, executed flag and trace
    M-->>C: agent reply
```
