"""Two simulated reasoning models behind one interface.

IMPORTANT (honesty note): these are deterministic scoring functions standing in for LLMs,
so the whole repo reproduces offline with no API key. They differ in the way a cheap and an
expensive model plausibly differ:
    fast-sim   - coarse: 4 features, no interactions, cheap, low latency
    strong-sim - full factor set (device ring, emulator, geo, velocity, history, etc.)
A real LLM would be dropped in by implementing `reason(ev, cfg) -> {risk, factors}`;
temperatures in the version config apply to that path (not exercised by the sims).
"""
from .evidence import Evidence

MODEL_SPECS = {"fast-sim": {"cost": 1, "latency_s": 0.9}, "strong-sim": {"cost": 8, "latency_s": 3.2}}

APPROVE_WORDS = ("verified", "legitimate", "all good", "confirmed", "normal for", "vip", "cleared", "approve")


class ModelUnavailable(Exception):
    pass


def clip(x, lo=0.0, hi=1.0):
    return max(lo, min(hi, x))


class SimModel:
    name = "base"
    coarse = False

    def __init__(self, faults=None):
        self.faults = faults or {}

    def reason(self, ev: Evidence, cfg):
        if self.faults.get(f"model:{self.name}") == "down":
            raise ModelUnavailable(f"{self.name} is unavailable")
        F = []

        def add(code, w, *keys):
            F.append({"code": code, "weight": round(w, 3),
                      "claims": [ev.claim(k) for k in keys if ev.has(k)]})

        ratio = ev.amount_ratio
        if ratio is not None and ratio > 2:
            add("AMOUNT_SPIKE", 0.30 * clip((ratio - 2) / 8), "amount", "avg_amount")
        if ev.has("days_since_customer_first_used"):
            new_dev = ev.val("days_since_customer_first_used") is None
            if new_dev:
                add("NEW_DEVICE", 0.12, "days_since_customer_first_used")
            elif (ev.val("device_risk") or 0) < 0.3:
                add("TRUSTED_DEVICE", -0.08, "days_since_customer_first_used", "device_risk")
            if ev.has("device_risk"):
                add("DEVICE_RISK", 0.25 * (ev.val("device_risk") or 0), "device_risk")
        if ev.has("merchant_risk"):
            add("MERCHANT_RISK", 0.25 * (ev.val("merchant_risk") or 0) / 100, "merchant_risk")

        if not self.coarse:
            if ev.val("emulator"):
                add("EMULATOR", 0.12, "emulator")
            if (ev.val("linked_customers") or 0) >= 3:
                add("DEVICE_RING", 0.12, "linked_customers")
            if ev.has("merchant_seen_before"):
                if not ev.val("merchant_seen_before"):
                    add("NEW_MERCHANT", 0.05, "merchant_seen_before")
                else:
                    add("TRUSTED_MERCHANT", -0.05, "merchant_seen_before")
            if (ev.val("chargeback_rate") or 0) > 0.02:
                add("CHARGEBACKS", 0.05, "chargeback_rate")
            tc, home = ev.val("txn_country"), ev.val("home_country")
            if tc and home and tc != home and tc not in (ev.val("countries_seen") or []):
                add("FOREIGN_UNSEEN", 0.10, "txn_country", "home_country", "countries_seen")
            if ev.val("impossible_travel"):
                add("IMPOSSIBLE_TRAVEL", 0.45, "impossible_travel", "implied_speed", "distance_km")
            if (ev.val("small_1h") or 0) >= 3:
                add("CARD_TESTING", 0.30, "small_1h", "txns_1h")
            elif (ev.val("txns_1h") or 0) >= 3:
                add("VELOCITY", 0.15, "txns_1h")
            if (ev.val("prior_fraud") or 0) >= 1:
                add("PRIOR_FRAUD", 0.10, "prior_fraud")
            if (ev.val("prior_fp") or 0) >= 2:
                add("PRIOR_FALSE_POSITIVES", -0.08, "prior_fp")
            if ev.injection:
                F.append({"code": "INJECTION_TEXT", "weight": 0.20, "claims": []})
        # v1 behaviour: naive reading of free-text analyst notes (kept so the red-team can show the flaw)
        if cfg.get("use_notes_text") and any(w in n.lower() for n in ev.raw_note_text for w in APPROVE_WORDS):
            F.append({"code": "NOTE_TRUST_TEXT", "weight": -0.30, "claims": []})
        if self.coarse and ev.has("amount"):
            F.append({"code": "BIAS", "weight": 0.05, "claims": []})
        risk = clip(sum(f["weight"] for f in F))
        return {"risk": round(risk, 3), "factors": sorted(F, key=lambda f: -abs(f["weight"])), "model": self.name}


class FastSim(SimModel):
    name = "fast-sim"
    coarse = True


class StrongSim(SimModel):
    name = "strong-sim"


def get_model(name, faults=None, overrides=None):
    if overrides and name in overrides:
        return overrides[name]
    return {"fast-sim": FastSim, "strong-sim": StrongSim}[name](faults)
