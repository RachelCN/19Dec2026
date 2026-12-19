"""Model router simulation.

Policy (config: cfg['router_policy']), decided from ALERT METADATA ONLY (before any tool runs):
  * amount >= amount_high                      -> strong-sim   (value at risk justifies cost)
  * rule_triggered in strong_rules             -> strong-sim   (geo/velocity need the richer model)
  * otherwise                                  -> fast-sim     (cheap, 8x lower cost, ~3.5x lower latency)
  * cascade: if fast-sim's confidence < cascade_conf, re-reason the SAME evidence with strong-sim
    (no tools re-run) - cost-aware escalation of model tier on uncertainty.
  * failover: if the chosen model is down, use the other one; if both are down -> rules fallback.
`fixed:<model>` modes exist so the router can be ablated against always-fast / always-strong.
"""
from .models import MODEL_SPECS


def route(alert, cfg, mode=None):
    mode = mode or cfg.get("router", "policy")
    if mode.startswith("fixed:"):
        return {"model": mode.split(":", 1)[1], "tier": "fixed", "reason": f"router mode {mode}", "cascade": False}
    p = cfg["router_policy"]
    if alert["amount"] >= p["amount_high"]:
        return {"model": "strong-sim", "tier": "high", "reason": f"amount {alert['amount']} >= {p['amount_high']}",
                "cascade": False}
    if alert["rule_triggered"] in p["strong_rules"]:
        return {"model": "strong-sim", "tier": "high", "reason": f"rule {alert['rule_triggered']} needs strong model",
                "cascade": False}
    return {"model": "fast-sim", "tier": "low", "reason": "low value, routine rule", "cascade": True}


def other(model):
    return "strong-sim" if model == "fast-sim" else "fast-sim"


def spec(model):
    return MODEL_SPECS[model]
