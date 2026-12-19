"""The synthetic 'internal systems'. Holds FULL records (including PII and other customers).

Only the ToolGateway is supposed to touch this module. The agent/models never import it.
The agent never sees ground_truth.json either.
"""
from collections import defaultdict

from .config import DATA, load_json, parse_ts


class Systems:
    def __init__(self, data_dir=DATA):
        self.customers = load_json(data_dir / "customers.json")
        self.devices = load_json(data_dir / "devices.json")
        self.merchants = load_json(data_dir / "merchants.json")
        txns = load_json(data_dir / "transactions.json")
        for t in txns:
            t["_dt"] = parse_ts(t["ts"])
        self.txns = {t["txn_id"]: t for t in txns}
        self.txns_by_customer = defaultdict(list)
        for t in sorted(txns, key=lambda x: x["_dt"]):
            self.txns_by_customer[t["customer_id"]].append(t)
        self.prior_cases = defaultdict(list)
        for c in load_json(data_dir / "prior_cases.json"):
            c["_dt"] = parse_ts(c["opened_ts"])
            self.prior_cases[c["customer_id"]].append(c)
        self.alerts = {a["alert_id"]: a for a in load_json(data_dir / "alerts.json")}
        self.policy_text = (data_dir / "policies.md").read_text(encoding="utf-8")
        self.precedents = load_json(data_dir / "precedents.json")

    def alert_ids(self, split):
        return [a for a, v in self.alerts.items() if v["split"] == split]
