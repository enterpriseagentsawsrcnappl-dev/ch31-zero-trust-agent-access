# Agentic flow

This state diagram shows the single pass that `ZeroTrustAgent.handle` makes for one request. The agent classifies the request, refuses writes that came from free text, and otherwise makes one gateway call for a read tool. The agent has no loop of its own and no standing credential, so every tool call is checked again by the gateway.

```mermaid
stateDiagram-v2
    [*] --> Classified: classify request with IntentModel
    Classified --> WriteRefused: intent export_report
    Classified --> NoTool: no read tool for intent
    Classified --> GatewayCall: read intent, call_tool
    GatewayCall --> Denied: AccessDenied from gateway
    GatewayCall --> Summarised: gateway allowed, tool ran
    WriteRefused --> [*]
    NoTool --> [*]
    Denied --> [*]
    Summarised --> [*]
```
