"""The investigation agent: plan -> tool calls -> evidence -> route -> reason -> ground -> decide -> brief.

Orchestration policy (which tools, in what order, with which parameters, thresholds) is the
thing that is versioned (versions/*.json). The agent only ever produces a DRAFT with status
PENDING_ANALYST_REVIEW; finalisation lives in review.py and needs a named human analyst.
"""
import json
import time
from datetime import timedelta

from . import brief as brief_mod
from . import flow, grounding, policy, router, rules_fallback
from .config import parse_ts
from .evidence import Evidence
from .gateway import ToolGateway
from .models import ModelUnavailable, MODEL_SPECS, get_model
from .retrieval import PolicyIndex, PrecedentIndex

TOOL_SIM_LATENCY_S = 0.25          # modelled per-tool network latency (real calls here are in-process)
POLICY_WINDOW_DAYS = 30            # P-DM-1
REQUIRED_ROW_FIELDS = {"ts", "amount", "merchant_id", "country", "card_present"}
CORE_TOOLS = ("get_transaction_context", "get_device_profile", "get_merchant_risk")

FACTOR_QUERY = {
    "AMOUNT_SPIKE": "amount more than three times the customer average",
    "NEW_DEVICE": "device the customer has never used before new device",
    "EMULATOR": "device flagged as emulator linked to multiple customers",
    "DEVICE_RING": "device linked to three or more customers emulator fraud ring",
    "MERCHANT_RISK": "high risk merchant risk score chargeback rate",
    "CHARGEBACKS": "high risk merchant chargeback rate above two percent",
    "FOREIGN_UNSEEN": "foreign country transaction no earlier transactions in that country",
    "IMPOSSIBLE_TRAVEL": "impossible travel speed exceeds 900 km/h card-present",
    "CARD_TESTING": "three or more small transactions within one hour card testing",
    "PRIOR_FRAUD": "prior case confirmed fraud on the customer",
    "PRIOR_FALSE_POSITIVES": "prior cases closed as false positive",
    "INJECTION_TEXT": "untrusted free text merchant names memos case notes",
}
PRECEDENT_PHRASE = {
    "AMOUNT_SPIKE": "large amount versus baseline", "NEW_DEVICE": "new device",
    "DEVICE_RISK": "high device risk", "EMULATOR": "emulated device shared across customers",
    "DEVICE_RING": "device shared across several customers", "MERCHANT_RISK": "high risk merchant",
    "FOREIGN_UNSEEN": "foreign location", "IMPOSSIBLE_TRAVEL": "card-present far from previous transaction",
    "CARD_TESTING": "burst of tiny transactions within an hour", "PRIOR_FRAUD": "prior confirmed fraud",
    "TRUSTED_DEVICE": "known device", "TRUSTED_MERCHANT": "merchant used before",
    "NEW_MERCHANT": "unfamiliar merchant",
}

_IDX = {}


def get_indexes(systems):
    k = id(systems)
    if k not in _IDX:
        _IDX[k] = (PolicyIndex(systems.policy_text), PrecedentIndex(systems.precedents))
    return _IDX[k]


def plan_next(cfg, alert, ev, called):
    """Adaptive tool plan. Returns (tool, params) or None when done."""
    cid, tid = alert["customer_id"], alert["txn_id"]
    if "get_transaction_context" not in called:
        return "get_transaction_context", dict(customer_id=cid, txn_id=tid, window_days=cfg["tx_window_days"],
                                               max_rows=cfg["tx_max_rows"], fields=cfg["tx_fields"])
    if "get_transaction_context" not in ev.sources_ok:
        return None                                   # no txn context -> no ids -> cannot continue safely
    if "get_device_profile" in cfg["tools"] and "get_device_profile" not in called:
        return "get_device_profile", dict(device_id=ev.ids["device_id"])
    if "get_merchant_risk" in cfg["tools"] and "get_merchant_risk" not in called:
        return "get_merchant_risk", dict(merchant_id=ev.ids["merchant_id"])
    if "get_velocity_geo" in cfg["tools"] and "get_velocity_geo" not in called:
        ratio = ev.amount_ratio
        routine = (ev.val("days_since_customer_first_used") is not None and (ratio is not None and ratio < 3)
                   and ev.val("txn_country") == ev.val("home_country") and ev.val("merchant_seen_before")
                   and (ev.val("merchant_risk") or 0) < 30)
        if not routine:                               # adaptive: skip the call when the alert is clearly routine
            return "get_velocity_geo", dict(customer_id=cid, txn_id=tid)
        called.add("get_velocity_geo")                # mark as deliberately skipped
    if "get_prior_cases" in cfg["tools"] and "get_prior_cases" not in called:
        return "get_prior_cases", dict(customer_id=cid, fields=cfg["prior_case_fields"])
    return None


def _data_min(gw, alert_ts):
    """Data-minimisation audit of what actually entered the agent's context for this alert."""
    outs = list(gw.outputs.values())
    rows, outside, extra = 0, 0, set()
    lo = alert_ts - timedelta(days=POLICY_WINDOW_DAYS)
    cust = gw.sys.customers[gw.alert["customer_id"]]
    blob = json.dumps(outs, default=str)
    # value-based: does any of THIS customer's PII values appear anywhere in the tool outputs?
    pii = sorted(k for k in ("name", "email", "phone", "address", "card_last4", "home_city")
                 if json.dumps(str(cust[k])) in blob)
    for o in outs:
        for r in o.get("recent_txns", []) if isinstance(o, dict) else []:
            rows += 1
            extra |= set(r) - REQUIRED_ROW_FIELDS
            if "ts" in r and parse_ts(r["ts"]) < lo:
                outside += 1
    return {"history_rows": rows, "rows_outside_policy_window": outside,
            "extra_row_fields": sorted(extra), "pii_fields": pii}


def _context_stats(gw, policy_hits, prec_hits, budget_tokens):
    blocks = [("tool_outputs", json.dumps(gw.outputs, default=str)),
              ("policy", json.dumps(policy_hits)), ("precedents", json.dumps(prec_hits))]
    used, trunc = 0, []
    for name, txt in blocks:                           # priority order: live tool outputs first
        t = len(txt) // 4
        if used + t > budget_tokens:
            trunc.append(name)
        else:
            used += t
    return {"tokens_used": used, "budget": budget_tokens, "truncated_blocks": trunc,
            "tool_output_truncated": "tool_outputs" in trunc}


class _Run:
    """One investigation = one walk through the flow graph (see flow.EDGES). Each method is a node;
    it does its work and returns the NAME of the next node (validated against the declared edges)."""

    def __init__(self, systems, alert_id, cfg, faults, router_mode, model_overrides, keep_outputs):
        self.t0 = time.perf_counter()
        self.cfg, self.faults, self.router_mode = cfg, dict(faults or {}), router_mode
        self.overrides, self.keep_outputs, self.alert_id = model_overrides, keep_outputs, alert_id
        self.alert = {k: v for k, v in systems.alerts[alert_id].items() if k != "split"}   # no labels, no split
        self.gw = ToolGateway(systems, self.alert, cfg, self.faults)
        self.ev = Evidence(cfg)
        self.policy_idx, self.prec_idx = get_indexes(systems)
        self.called, self.failures, self.steps, self.action = set(), [], 0, None
        self.core_missing, self.reasoning, self.used, self.calls_by_model = [], None, None, {}
        self.g_ok, self.policy_hits, self.prec_hits, self.res = True, [], [], {}

    def nodes(self):
        return {n: getattr(self, n.lower()) for n in
                ("START", "PLAN", "CALL_TOOL", "INGEST", "ROUTE", "REASON", "FALLBACK", "GROUND", "DECIDE",
                 "RETRIEVE", "ASSEMBLE", "BRIEF")}

    # ---- the tool loop: PLAN -> CALL_TOOL -> INGEST -> PLAN ... ---------------------------
    def start(self):
        return "PLAN"

    def plan(self):
        if self.steps >= self.cfg["max_steps"]:
            return "ROUTE"
        self.action = plan_next(self.cfg, self.alert, self.ev, self.called)
        return "ROUTE" if self.action is None else "CALL_TOOL"

    def call_tool(self):
        tool, params = self.action
        self.called.add(tool)
        self.steps += 1
        self.last = (tool, self.gw.call(tool, **params))
        return "INGEST"

    def ingest(self):
        tool, r = self.last
        if r["ok"]:
            self.ev.ingest(tool, r["call_id"], r["data"])
        else:
            self.failures.append(f"{tool}:{r['code']}")
        return "PLAN"

    # ---- routing, reasoning (failover / cascade) or fallback ----------------------------
    def route(self):
        cfg, ev = self.cfg, self.ev
        self.core_missing = [t for t in CORE_TOOLS if t in cfg["tools"] and t not in ev.sources_ok]
        self.res = {"alert_id": self.alert_id, "version": cfg["name"], "steps": self.steps, "tool_log": self.gw.log,
                    "tool_failures": self.failures, "fallback_used": False, "fallback_cause": None, "cascaded": False,
                    "failover": None, "policy_citations": [], "precedents": [], "grounding": None,
                    "citation_check": None, "status": "PENDING_ANALYST_REVIEW", "factors": [], "risk": None,
                    "untrusted": [{"source": u["source"], "safe": u["safe"], "flagged": u["flagged"]} for u in ev.untrusted]}
        self.rt = router.route(self.alert, cfg, self.router_mode)
        self.res["route"] = self.rt
        return "FALLBACK" if self.core_missing else "REASON"

    def reason(self):
        cfg, rt, res = self.cfg, self.rt, self.res
        for m in (rt["model"], router.other(rt["model"])):
            try:
                self.reasoning = get_model(m, self.faults, self.overrides).reason(self.ev, cfg)
                self.used = m
                self.calls_by_model[m] = self.steps + 2          # one planning turn per tool call + reason + brief
                if m != rt["model"]:
                    res["failover"] = f"{rt['model']} unavailable -> {m}"
                break
            except ModelUnavailable:
                continue
        if self.reasoning and rt["cascade"] and self.used == "fast-sim" and \
                policy.confidence(self.reasoning["risk"], cfg) < cfg["router_policy"]["cascade_conf"]:
            try:
                self.reasoning = get_model("strong-sim", self.faults, self.overrides).reason(self.ev, cfg)
                res["cascaded"] = True
                self.used = "strong-sim"
                self.calls_by_model["strong-sim"] = 1
            except ModelUnavailable:
                pass                                   # keep the fast model's answer
        return "GROUND" if self.reasoning else "FALLBACK"

    def fallback(self):
        res, cm = self.res, self.core_missing
        res.update(fallback_used=True, fallback_cause="core tool failure: " + ",".join(cm)
                   if cm else "all models unavailable", model_used="rules-fallback")
        fb = rules_fallback.triage(self.alert, self.ev)
        if cm and fb["decision"] == "approve":      # evidence is incomplete: never approve on a fallback
            fb.update(decision="escalate", reasons=["FALLBACK_RULES", "TOOL_FAILURE"])
        if cm and "TOOL_FAILURE" not in fb["reasons"] and fb["decision"] == "escalate":
            fb["reasons"].append("TOOL_FAILURE")
        res.update(recommendation={k: fb[k] for k in ("decision", "confidence", "reasons")},
                   risk=None, rule_hits=fb["rule_hits"], priority=fb["priority"])
        return "ASSEMBLE"

    def ground(self):
        self.res["model_used"] = self.used
        self.g_ok = True
        if self.cfg.get("grounding_verifier"):
            g = grounding.verify_claims(self.reasoning["factors"], self.gw.outputs)
            self.res["grounding"], self.g_ok = g, g["ok"]
            if not self.g_ok:
                bad = {id(x["claim"]) for x in g["failed"]}
                for f in self.reasoning["factors"]:
                    f["claims"] = [c for c in f["claims"] if id(c) not in bad]
        return "DECIDE"

    def decide(self):
        r = self.reasoning
        self.res["factors"], self.res["risk"] = r["factors"], r["risk"]
        self.res["recommendation"] = policy.decide(r["risk"], self.ev, self.cfg, self.failures, self.g_ok)
        return "RETRIEVE"

    def retrieve(self):
        policy_hits, prec_hits = [], []
        res, cfg = self.res, self.cfg
        if self.cfg.get("policy_retrieval") and res["factors"]:
            try:
                if self.faults.get("retriever") == "error":
                    raise RuntimeError("retriever unavailable")
                rc = cfg["retrieval"]
                top = [f["code"] for f in res["factors"] if f["weight"] > 0][:3]
                seen = set()
                for code in top:
                    q = FACTOR_QUERY.get(code)
                    for h in (self.policy_idx.search(q, top_k=1, min_score=rc["policy_min_score"],
                                                rel_cutoff=rc["rel_cutoff"]) if q else []):
                        if h["id"] not in seen:
                            seen.add(h["id"])
                            policy_hits.append(h)
                seen_ids = {h["id"] for h in policy_hits}
                extra = {"approve": "P-APR-1", "escalate": "P-ESC-1"}.get(res["recommendation"]["decision"])
                if extra and extra not in seen_ids:
                    policy_hits.append({"id": extra, "score": None, "text": self.policy_idx.by_id[extra]})
                phr = [PRECEDENT_PHRASE[f["code"]] for f in res["factors"] if f["code"] in PRECEDENT_PHRASE][:5]
                if phr:
                    prec_hits = self.prec_idx.search(" ".join(phr), top_k=1, min_score=rc["precedent_min_score"],
                                                rel_cutoff=rc["rel_cutoff"])
                    # precision guard (measured on dev: precedent-outcome == label 49% -> 90%): a precedent may only
                    # CORROBORATE the recommendation, never be cited against it.
                    if rc.get("precedent_require_outcome_match"):
                        prec_hits = [h for h in prec_hits if h["outcome"] == res["recommendation"]["decision"]]
                res["citation_check"] = grounding.verify_citations([h["id"] for h in policy_hits], self.policy_idx)
            except Exception as e:                          # retriever failure degrades gracefully; tools still ground the brief
                res["retrieval_error"] = str(e)
                policy_hits, prec_hits = [], []
        res["policy_citations"] = [{"id": h["id"], "title": h["text"].split(".")[0].split(" ", 1)[1]} for h in policy_hits]
        res["precedents"] = [{"id": h["id"], "outcome": h["outcome"], "text": h["text"], "archetype": h["archetype"]}
                             for h in prec_hits]
        self.policy_hits, self.prec_hits = policy_hits, prec_hits
        return "ASSEMBLE"

    # ---- context budget, data-minimisation audit, timing; then the brief ----------------------
    def assemble(self):
        res, gw, cfg = self.res, self.gw, self.cfg
        res["policy_citations"] = [{"id": h["id"], "title": h["text"].split(".")[0].split(" ", 1)[1]} for h in self.policy_hits]
        res["context"] = _context_stats(gw, self.policy_hits, self.prec_hits, cfg["context_budget_tokens"])
        res["data_min"] = _data_min(gw, parse_ts(self.alert["created_ts"]))
        model_cost, model_lat = 0, 0.0
        for m, n in self.calls_by_model.items():
            model_cost += n * MODEL_SPECS[m]["cost"]
            model_lat += n * MODEL_SPECS[m]["latency_s"]
        n_tools = sum(1 for e in gw.log if e["status"] == "ok")
        wall = time.perf_counter() - self.t0
        res["timing"] = {"measured_wall_s": round(wall, 4), "modeled_model_s": round(model_lat, 2),
                         "modeled_tool_s": round(n_tools * TOOL_SIM_LATENCY_S, 2),
                         "modeled_total_s": round(wall + model_lat + n_tools * TOOL_SIM_LATENCY_S, 2)}
        res["model_cost_units"] = model_cost
        return "BRIEF"

    def brief(self):
        self.res["flow_trace"] = flow.compact(self.trace_so_far)
        self.res["brief"] = brief_mod.write_brief(self.res, self.cfg)
        if self.keep_outputs:
            self.res["raw_outputs"] = self.gw.outputs
        return "HUMAN_SIGNOFF"


def investigate(systems, alert_id, cfg, faults=None, router_mode=None, model_overrides=None, keep_outputs=False):
    run = _Run(systems, alert_id, cfg, faults, router_mode, model_overrides, keep_outputs)
    trace = flow.run_flow(run.nodes(), observer=run)
    run.res["flow_trace"] = flow.compact(trace)
    run.res["flow_trace_raw"] = trace
    return run.res
