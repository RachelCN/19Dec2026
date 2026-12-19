"""The agent's control flow as DATA: one edge list drives both the runner and the diagram.

`run_flow` refuses any transition that is not a declared edge, so the Mermaid diagram
(`python -m copilot.cli flow`) cannot drift from what the code actually does. The loop is the
PLAN -> CALL_TOOL -> INGEST -> PLAN cycle; it exits when no further tool is justified or the
step budget (max_steps) is spent. HUMAN_SIGNOFF is terminal: the agent stops at a DRAFT.
"""

EDGES = [  # (from, to, label)
    ("START", "PLAN", "alert (no labels)"),
    ("PLAN", "CALL_TOOL", "next tool justified AND steps < max_steps"),
    ("CALL_TOOL", "INGEST", "gateway: scope, fields, window, timeout, retry, log"),
    ("INGEST", "PLAN", "LOOP: evidence updated"),
    ("PLAN", "ROUTE", "no more tools needed / step budget spent"),
    ("ROUTE", "REASON", "core evidence present"),
    ("ROUTE", "FALLBACK", "core tool failed"),
    ("REASON", "GROUND", "model answered (failover / cascade inside)"),
    ("REASON", "FALLBACK", "all models unavailable"),
    ("GROUND", "DECIDE", "claims re-verified against raw tool output"),
    ("DECIDE", "RETRIEVE", "recommendation + reason codes"),
    ("FALLBACK", "ASSEMBLE", "rules triage (never approves on gaps)"),
    ("RETRIEVE", "ASSEMBLE", "policy + precedent (failure degrades gracefully)"),
    ("ASSEMBLE", "BRIEF", "context budget, data-min audit, timing"),
    ("BRIEF", "HUMAN_SIGNOFF", "DRAFT only - analyst decides"),
]
TERMINAL = ("HUMAN_SIGNOFF",)
NODE_NOTES = {
    "PLAN": "PLAN: adaptive tool choice (per version)", "CALL_TOOL": "CALL_TOOL: ToolGateway",
    "INGEST": "INGEST: facts + untrusted text split", "ROUTE": "ROUTE: model router policy",
    "REASON": "REASON: fast-sim / strong-sim", "GROUND": "GROUND: grounding verifier",
    "DECIDE": "DECIDE: thresholds + hard rules", "RETRIEVE": "RETRIEVE: policy + precedent RAG",
    "FALLBACK": "FALLBACK: rules-based triage", "ASSEMBLE": "ASSEMBLE: context + data-min",
    "BRIEF": "BRIEF: template over verified claims", "HUMAN_SIGNOFF": "HUMAN SIGN-OFF (analyst)",
    "START": "START: alert",
}


class FlowError(Exception):
    pass


def run_flow(nodes, start="START", max_hops=200, observer=None):
    allowed = {}
    for s, d, _ in EDGES:
        allowed.setdefault(s, set()).add(d)
    cur, trace = start, [start]
    if observer is not None:
        observer.trace_so_far = trace          # lets the BRIEF node print the path taken so far
    while cur not in TERMINAL:
        nxt = nodes[cur]()
        if nxt not in allowed.get(cur, ()):
            raise FlowError(f"undeclared transition {cur} -> {nxt}")
        trace.append(nxt)
        cur = nxt
        if len(trace) > max_hops:
            raise FlowError("flow exceeded max_hops")
    return trace


def compact(trace):
    """START>PLAN>(CALL_TOOL>INGEST>PLAN)x5>ROUTE>... for logs/UI."""
    out, i = [], 0
    while i < len(trace):
        if trace[i:i + 3] == ["PLAN", "CALL_TOOL", "INGEST"]:
            n = 0
            while trace[i + 3 * n:i + 3 * n + 3] == ["PLAN", "CALL_TOOL", "INGEST"]:
                n += 1
            out.append(f"(PLAN>CALL_TOOL>INGEST)x{n}")
            i += 3 * n
        else:
            out.append(trace[i])
            i += 1
    return ">".join(out)


def mermaid():
    L = ["flowchart TD"]
    for n, label in NODE_NOTES.items():
        shape = f'(["{label}"])' if n in ("START", "HUMAN_SIGNOFF") else f'["{label}"]'
        L.append(f"    {n}{shape}")
    for s, d, lab in EDGES:
        arrow = "==>" if (s, d) == ("INGEST", "PLAN") else "-->"
        L.append(f'    {s} {arrow}|"{lab}"| {d}')
    L.append("    classDef loop fill:#fde68a,stroke:#b45309;")
    L.append("    class PLAN,CALL_TOOL,INGEST loop;")
    L.append("    classDef safe fill:#bbf7d0,stroke:#166534;")
    L.append("    class HUMAN_SIGNOFF safe;")
    return "\n".join(L)
