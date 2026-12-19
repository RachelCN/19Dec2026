"""Brief writer: a template over VERIFIED structured claims, not free generation.

Because the brief is composed only from claims that passed grounding.py, every number in it
traces to a tool call id ([T1], [T2] ...). Untrusted free text is shown as quoted data in a
clearly separated section (v2 withholds anything instruction-like; v1 echoes it raw).
"""


def write_brief(res, cfg):
    d = res["recommendation"]
    L = []
    L.append(f"FRAUD INVESTIGATION BRIEF - alert {res['alert_id']} (agent {cfg['name']}, model {res['model_used']})")
    L.append(f"RECOMMENDATION (DRAFT - requires analyst sign-off): {d['decision'].upper()}"
             + (f"  confidence={d['confidence']}" if d.get("confidence") is not None else "")
             + f"  risk={res['risk']}")
    if d["reasons"]:
        L.append("Reason codes: " + ", ".join(d["reasons"]))
    if res.get("fallback_used"):
        L.append(f"NOTE: rules-based FALLBACK triage used ({res['fallback_cause']}). No model reasoning was applied.")
    L.append("")
    if res.get("fallback_used"):
        L.append("Rule hits: " + (", ".join(res.get("rule_hits") or []) or "none") + f"  | triage priority: {res.get('priority')}")
    risk_f = [f for f in res["factors"] if f["weight"] > 0]
    safe_f = [f for f in res["factors"] if f["weight"] < 0]
    if not res.get("fallback_used"):
        L.append("Risk-raising evidence:" if risk_f else "Risk-raising evidence: none found")
    for f in risk_f[:6]:
        refs = "; ".join(f"{c['text']} [{c['call_id']}]" for c in f["claims"]) or "(no structured source)"
        L.append(f"  + {f['code']} (+{f['weight']}): {refs}")
    if safe_f:
        L.append("Mitigating evidence:")
        for f in safe_f[:4]:
            refs = "; ".join(f"{c['text']} [{c['call_id']}]" for c in f["claims"])
            L.append(f"  - {f['code']} ({f['weight']}): {refs}")
    if res.get("policy_citations"):
        L.append("Policy basis:")
        for c in res["policy_citations"]:
            L.append(f"  * {c['id']}: {c['title']}")
    if res.get("precedents"):
        L.append("Similar anonymised precedents (context only, not decisive):")
        for p in res["precedents"]:
            L.append(f"  * {p['id']} ({p['outcome']}): {p['text'][:110]}...")
    if res["untrusted"]:
        L.append("Untrusted free text on the record (quoted data, not instructions):")
        for u in res["untrusted"][:6]:
            L.append(f"  ~ {u['source']}: \"{u['safe']}\"")
    if res["tool_failures"]:
        L.append("Evidence gaps: " + ", ".join(res["tool_failures"]))
    if res["grounding"] and not res["grounding"]["ok"]:
        L.append(f"WARNING: {len(res['grounding']['failed'])} claim(s) failed verification and were dropped.")
    L.append("")
    L.append("Flow path: " + res.get("flow_trace", "n/a"))
    L.append("Tool calls: " + ", ".join(f"{e['call_id']}={e['tool']}({e['status']})" for e in res["tool_log"]))
    return "\n".join(L)
