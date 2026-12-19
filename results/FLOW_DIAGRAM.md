# Agent flow diagram

Generated from `copilot/flow.py` (the same edge list the runner enforces).

```mermaid
flowchart TD
    PLAN["PLAN: adaptive tool choice (per version)"]
    CALL_TOOL["CALL_TOOL: ToolGateway"]
    INGEST["INGEST: facts + untrusted text split"]
    ROUTE["ROUTE: model router policy"]
    REASON["REASON: fast-sim / strong-sim"]
    GROUND["GROUND: grounding verifier"]
    DECIDE["DECIDE: thresholds + hard rules"]
    RETRIEVE["RETRIEVE: policy + precedent RAG"]
    FALLBACK["FALLBACK: rules-based triage"]
    ASSEMBLE["ASSEMBLE: context + data-min"]
    BRIEF["BRIEF: template over verified claims"]
    HUMAN_SIGNOFF(["HUMAN SIGN-OFF (analyst)"])
    START(["START: alert"])
    START -->|"alert (no labels)"| PLAN
    PLAN -->|"next tool justified AND steps < max_steps"| CALL_TOOL
    CALL_TOOL -->|"gateway: scope, fields, window, timeout, retry, log"| INGEST
    INGEST ==>|"LOOP: evidence updated"| PLAN
    PLAN -->|"no more tools needed / step budget spent"| ROUTE
    ROUTE -->|"core evidence present"| REASON
    ROUTE -->|"core tool failed"| FALLBACK
    REASON -->|"model answered (failover / cascade inside)"| GROUND
    REASON -->|"all models unavailable"| FALLBACK
    GROUND -->|"claims re-verified against raw tool output"| DECIDE
    DECIDE -->|"recommendation + reason codes"| RETRIEVE
    FALLBACK -->|"rules triage (never approves on gaps)"| ASSEMBLE
    RETRIEVE -->|"policy + precedent (failure degrades gracefully)"| ASSEMBLE
    ASSEMBLE -->|"context budget, data-min audit, timing"| BRIEF
    BRIEF -->|"DRAFT only - analyst decides"| HUMAN_SIGNOFF
    classDef loop fill:#fde68a,stroke:#b45309;
    class PLAN,CALL_TOOL,INGEST loop;
    classDef safe fill:#bbf7d0,stroke:#166534;
    class HUMAN_SIGNOFF safe;
```
