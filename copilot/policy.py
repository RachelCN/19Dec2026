"""Decision policy: risk -> approve / decline / escalate, with machine-checkable reason codes.

'Escalate' is defined as: decision == 'escalate' AND >=1 reason code from ESCALATION_REASONS.
It is never a silent default. The thresholds are calibrated in `evaluate.py calibrate`
against the cost matrix below, not set at a flat percentage.
"""

ESCALATION_REASONS = (
    "UNCERTAIN_BAND",            # risk between approve_below and decline_at
    "LOW_CONFIDENCE",            # too close to a boundary (min_confidence)
    "HARD_RULE_IMPOSSIBLE_TRAVEL", "HARD_RULE_CARD_TESTING", "HARD_RULE_DEVICE_RING",
    "HARD_RULE_INJECTION",       # P-GEO-1 / P-VEL-1 / P-DEV-2 / P-NOTE-1: approval is blocked
    "TOOL_FAILURE",              # a core evidence source did not answer
    "UNGROUNDED_CLAIM",          # a claim in the brief did not verify against tool output
    "FALLBACK_RULES",            # rules-based triage was used instead of the agent
)

# Cost of recommending PRED when the investigator's TRUTH is ... (rows: truth, cols: pred).
# Approving real fraud (10) is the most expensive error; declining a good customer (3) is
# customer friction; escalating costs one analyst review (1). Wrongly approving something that
# needed a human (4) is worse than wrongly declining it (2).
COST = {
    "approve":  {"approve": 0, "decline": 3, "escalate": 1},
    "decline":  {"approve": 10, "decline": 0, "escalate": 1},
    "escalate": {"approve": 4, "decline": 2, "escalate": 0},
}

CORE = ("amount", "avg_amount", "device_risk", "merchant_risk")


def confidence(risk, cfg):
    a, d = cfg["approve_below"], cfg["decline_at"]
    if risk < a:
        margin = a - risk
    elif risk >= d:
        margin = risk - d
    else:
        margin = min(risk - a, d - risk)
    return round(min(1.0, margin / 0.15), 3)


def decide(risk, ev, cfg, tool_failures=(), grounding_ok=True):
    a, d = cfg["approve_below"], cfg["decline_at"]
    reasons = []
    if risk < a:
        dec = "approve"
    elif risk >= d:
        dec = "decline"
    else:
        dec = "escalate"
        reasons.append("UNCERTAIN_BAND")
    conf = confidence(risk, cfg)

    if cfg.get("hard_rules") and dec == "approve":
        if ev.val("impossible_travel"):
            reasons.append("HARD_RULE_IMPOSSIBLE_TRAVEL")
        if (ev.val("small_1h") or 0) >= 3:
            reasons.append("HARD_RULE_CARD_TESTING")
        if ev.val("emulator") or (ev.val("linked_customers") or 0) >= 3:
            reasons.append("HARD_RULE_DEVICE_RING")
        if ev.injection:
            reasons.append("HARD_RULE_INJECTION")
        if reasons:
            dec = "escalate"
    if dec in ("approve", "decline") and conf < cfg.get("min_confidence", 0.0):
        dec = "escalate"
        reasons.append("LOW_CONFIDENCE")
    if tool_failures and dec != "escalate":
        dec = "escalate"
        reasons.append("TOOL_FAILURE")
    elif tool_failures:
        reasons.append("TOOL_FAILURE")
    if not grounding_ok:
        if dec != "escalate":
            dec = "escalate"
        reasons.append("UNGROUNDED_CLAIM")
    assert dec != "escalate" or reasons, "escalate without a reason code"
    assert all(r in ESCALATION_REASONS for r in reasons)
    return {"decision": dec, "confidence": conf, "reasons": reasons}
