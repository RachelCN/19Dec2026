"""Rules-only triage used when the agent/model/tools are unavailable.

Fail-safe by construction: it recommends 'decline' only on multiple hard hits, 'approve' only
when ALL core evidence is present and clean, and otherwise 'escalate' (never a silent approve
because something timed out). Output goes to the same human sign-off queue.
"""


def triage(alert, ev):
    reasons = ["FALLBACK_RULES"]
    hits = []
    if ev.val("impossible_travel"):
        hits.append("R_IMPOSSIBLE_TRAVEL")
    if (ev.val("device_risk") or 0) >= 0.8 and (ev.val("merchant_risk") or 0) >= 70:
        hits.append("R_HIGH_DEVICE_AND_MERCHANT")
    if (ev.val("small_1h") or 0) >= 4 and (ev.val("merchant_risk") or 0) >= 50:
        hits.append("R_CARD_TESTING")
    if ev.val("emulator") and (ev.val("linked_customers") or 0) >= 3:
        hits.append("R_DEVICE_RING")
    core = all(ev.has(k) for k in ("amount", "avg_amount", "device_risk", "merchant_risk"))
    ratio = ev.amount_ratio
    clean = (core and ratio is not None and ratio < 1.5 and ev.val("days_since_customer_first_used") is not None
             and (ev.val("device_risk") or 1) < 0.3 and (ev.val("merchant_risk") or 100) < 30 and not ev.injection
             and not (ev.val("small_1h") or 0) and not ev.val("impossible_travel"))
    if len(hits) >= 2 or "R_IMPOSSIBLE_TRAVEL" in hits:
        dec = "decline"
    elif clean:
        dec = "approve"
    else:
        dec = "escalate"
    return {"decision": dec, "confidence": None, "reasons": reasons if dec == "escalate" else [],
            "rule_hits": hits, "evidence_complete": core,
            "priority": "HIGH" if hits or alert["amount"] >= 500 else "NORMAL"}
