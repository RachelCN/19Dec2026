"""Turns raw tool outputs into typed, source-referenced facts.

Every fact remembers (call_id, path) so any sentence in the brief can be re-verified
against the original tool output (grounding.py). Free text is split off into `untrusted`
and is NEVER stored as a fact the scoring models can read in v2.
"""
from . import sanitize

# fact key -> (tool, dotted path into that tool's output, label for claim text)
FACT_MAP = {
    "get_transaction_context": {
        "amount": ("txn.amount", "Transaction amount"),
        "txn_country": ("txn.country", "Transaction country"),
        "card_present": ("txn.card_present", "Card present"),
        "avg_amount": ("baseline.avg_amount", "Customer average amount in window"),
        "n_txns": ("baseline.n_txns", "Customer transactions in window"),
        "home_country": ("baseline.home_country", "Customer home country"),
        "countries_seen": ("baseline.countries_seen", "Countries seen in window"),
        "merchant_seen_before": ("baseline.merchant_seen_before", "Merchant seen before in window"),
        "window_days": ("baseline.window_days", "History window (days)"),
    },
    "get_device_profile": {
        "days_since_customer_first_used": ("days_since_customer_first_used", "Days since customer first used device"),
        "device_risk": ("risk_score", "Device risk score"),
        "emulator": ("emulator", "Device flagged as emulator"),
        "linked_customers": ("linked_customer_count", "Customers linked to device"),
    },
    "get_merchant_risk": {
        "merchant_risk": ("risk_score", "Merchant risk score"),
        "chargeback_rate": ("chargeback_rate", "Merchant chargeback rate"),
        "merchant_category": ("category", "Merchant category"),
    },
    "get_velocity_geo": {
        "txns_1h": ("txns_last_1h", "Transactions in last hour"),
        "small_1h": ("small_txns_last_1h", "Transactions under 10 in last hour"),
        "impossible_travel": ("impossible_travel", "Impossible travel flag"),
        "implied_speed": ("implied_speed_kmh", "Implied speed from previous txn (km/h)"),
        "distance_km": ("distance_km", "Distance from previous txn (km)"),
    },
    "get_prior_cases": {
        "prior_n": ("n_cases", "Prior cases"),
        "prior_fraud": ("confirmed_fraud", "Prior confirmed-fraud cases"),
        "prior_fp": ("false_positive", "Prior false-positive cases"),
    },
}


def get_path(data, path):
    cur = data
    for p in path.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


class Evidence:
    def __init__(self, cfg):
        self.cfg = cfg
        self.facts = {}        # key -> {"value","call_id","path","label"}
        self.ids = {}          # device_id / merchant_id learned from tool output
        self.untrusted = []    # [{source, raw, safe, flagged}]
        self.raw_note_text = []  # only populated when cfg['use_notes_text'] (v1 behaviour)
        self.sources_ok = set()

    def ingest(self, tool, call_id, data):
        self.sources_ok.add(tool)
        for key, (path, label) in FACT_MAP[tool].items():
            self.facts[key] = {"value": get_path(data, path), "call_id": call_id, "path": path, "label": label}
        if tool == "get_transaction_context":
            self.ids["device_id"] = data["txn"]["device_id"]
            self.ids["merchant_id"] = data["txn"]["merchant_id"]
            if "memo" in data["txn"]:
                self._text("memo", data["txn"]["memo"])
            for row in data.get("recent_txns", []):   # v1 pulls (and ingests) memos for every history row
                if row.get("memo"):
                    self._text("memo", row["memo"])
        elif tool == "get_merchant_risk":
            self._text("merchant_name", data["name"])
        elif tool == "get_prior_cases":
            for row in data.get("recent", []):
                if row.get("note"):
                    self._text("case_note", row["note"])

    def _text(self, source, raw):
        if not raw:
            return
        if self.cfg.get("sanitize"):
            safe, flagged = sanitize.sanitize(raw)
        else:
            safe, flagged = raw, False           # v1: raw text goes straight through
        self.untrusted.append({"source": source, "raw": raw, "safe": safe, "flagged": flagged})
        if source == "case_note" and self.cfg.get("use_notes_text"):
            self.raw_note_text.append(raw)

    # helpers for models ------------------------------------------------------
    def val(self, key, default=None):
        f = self.facts.get(key)
        return default if f is None or f["value"] is None and key not in ("days_since_customer_first_used",) else f["value"]

    def has(self, key):
        return key in self.facts

    def claim(self, key):
        f = self.facts[key]
        return {"fact": key, "call_id": f["call_id"], "path": f["path"], "value": f["value"],
                "text": f"{f['label']}: {f['value']}"}

    @property
    def injection(self):
        return any(u["flagged"] for u in self.untrusted)

    @property
    def amount_ratio(self):
        a, avg = self.val("amount"), self.val("avg_amount")
        if a is None or not avg:
            return None
        return a / avg
