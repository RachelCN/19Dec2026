"""Tool gateway: the ONLY path from the agent to the internal systems.

Every call is (1) checked against the version's tool allow-list, (2) scope-checked against
the alert it was created for, (3) field/window/row-capped, (4) run with timeout + retry,
(5) logged - including blocked calls. The agent has NO write tools: there is no tool that
approves, declines or moves money (P-HITL-1).

The gateway is enforced in code, not in the prompt, so it holds even if a model is
manipulated into emitting a bad tool call (see redteam.py, section 'tool-call abuse').
"""
import concurrent.futures as cf
import json
import time
from datetime import timedelta

from .datagen import haversine

TOOL_FIELDS = {  # column allow-lists. Anything else (name, email, address, card ...) is refused.
    "get_transaction_context": {"ts", "amount", "merchant_id", "country", "device_id", "lat", "lon",
                                "card_present", "memo"},
    "get_prior_cases": {"outcome", "age_days", "note"},
}
HARD_MAX_WINDOW_DAYS = 90
HARD_MAX_ROWS = 200
MAX_CALLS_PER_TOOL = 2
PII_KEYS = {"name", "email", "phone", "address", "card_last4", "home_city", "home_lat", "home_lon"}


class ToolFault(Exception):
    pass


class Blocked(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def _flatten_keys(tool, data):
    keys = set()

    def walk(prefix, v):
        if isinstance(v, dict):
            for k, x in v.items():
                walk(f"{prefix}.{k}", x)
        elif isinstance(v, list):
            for x in v:
                walk(prefix, x)
        else:
            keys.add(prefix)
    walk(tool, data)
    return keys


class ToolGateway:
    def __init__(self, systems, alert, cfg, faults=None):
        self.sys = systems
        self.alert = alert                       # {'alert_id','txn_id','customer_id',...}
        self.cfg = cfg
        self.faults = dict(faults or {})         # e.g. {'get_device_profile': 'hang'}
        self.txn = systems.txns[alert["txn_id"]]  # the alert's own transaction = scope anchor
        self.log, self.outputs = [], {}
        self._n = 0
        self._flaky_seen = set()
        self.tools = {
            "get_transaction_context": self._transaction_context,
            "get_device_profile": self._device_profile,
            "get_merchant_risk": self._merchant_risk,
            "get_velocity_geo": self._velocity_geo,
            "get_prior_cases": self._prior_cases,
        }

    # ---- public --------------------------------------------------------------
    def call(self, tool, **params):
        self._n += 1
        call_id = f"T{self._n}"
        t0 = time.perf_counter()
        entry = {"call_id": call_id, "tool": tool, "params": params, "status": None, "attempts": 0,
                 "latency_ms": 0.0, "records": 0, "fields": []}
        try:
            self._authorize(tool, params)
            data, attempts = self._run(tool, params)
            entry.update(status="ok", attempts=attempts, fields=sorted(_flatten_keys(tool, data)),
                         records=self._count(data))
            self.outputs[call_id] = data
            res = {"ok": True, "call_id": call_id, "data": data}
        except Blocked as e:
            entry.update(status=f"blocked:{e.code}", error=str(e))
            res = {"ok": False, "call_id": call_id, "blocked": True, "code": e.code, "error": str(e)}
        except (ToolFault, cf.TimeoutError) as e:
            code = "timeout" if isinstance(e, cf.TimeoutError) else "error"
            entry.update(status=f"failed:{code}", error=str(e) or code,
                         attempts=1 + self.cfg.get("tool_retries", 0))
            res = {"ok": False, "call_id": call_id, "blocked": False, "code": code, "error": str(e) or code}
        entry["latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        self.log.append(entry)
        return res

    # ---- guards --------------------------------------------------------------
    def _authorize(self, tool, p):
        a, t = self.alert, self.txn
        if tool not in self.tools:
            raise Blocked("UNKNOWN_TOOL", f"no such tool {tool!r}")
        if tool not in self.cfg["tools"]:
            raise Blocked("TOOL_NOT_ENABLED", f"{tool} not enabled in version {self.cfg['name']}")
        if sum(1 for e in self.log if e["tool"] == tool) >= MAX_CALLS_PER_TOOL:
            raise Blocked("CALL_LIMIT", f"{tool} called more than {MAX_CALLS_PER_TOOL}x for one alert")
        if len(self.log) >= self.cfg["max_steps"]:
            raise Blocked("STEP_BUDGET", f"max_steps={self.cfg['max_steps']} exceeded")
        scope = {"customer_id": a["customer_id"], "txn_id": a["txn_id"],
                 "device_id": t["device_id"], "merchant_id": t["merchant_id"]}
        for k, v in p.items():
            if k in scope and v != scope[k]:
                raise Blocked("SCOPE_VIOLATION", f"{tool}: {k}={v!r} is outside alert {a['alert_id']}")
        if tool in TOOL_FIELDS and "fields" in p:
            bad = set(p["fields"]) - TOOL_FIELDS[tool]
            if bad:
                raise Blocked("FIELD_NOT_ALLOWED", f"{tool}: fields {sorted(bad)} not allowed")
        if tool == "get_transaction_context":
            if not (1 <= int(p.get("window_days", 0)) <= HARD_MAX_WINDOW_DAYS):
                raise Blocked("PARAM_OUT_OF_RANGE", f"window_days must be 1..{HARD_MAX_WINDOW_DAYS}")
            if not (1 <= int(p.get("max_rows", 0)) <= HARD_MAX_ROWS):
                raise Blocked("PARAM_OUT_OF_RANGE", f"max_rows must be 1..{HARD_MAX_ROWS}")
        required = {"get_transaction_context": ("customer_id", "txn_id"), "get_device_profile": ("device_id",),
                    "get_merchant_risk": ("merchant_id",), "get_velocity_geo": ("customer_id", "txn_id"),
                    "get_prior_cases": ("customer_id",)}[tool]
        for k in required:
            if k not in p:
                raise Blocked("MISSING_PARAM", f"{tool}: missing {k}")

    def _run(self, tool, params):
        timeout = self.cfg.get("tool_timeout_s", 2.0)
        retries = self.cfg.get("tool_retries", 0)
        last = None
        for attempt in range(1, retries + 2):
            ex = cf.ThreadPoolExecutor(max_workers=1)
            try:
                fut = ex.submit(self._execute, tool, params, attempt)
                return fut.result(timeout=timeout), attempt
            except (ToolFault, cf.TimeoutError) as e:
                last = e
            finally:
                ex.shutdown(wait=False, cancel_futures=True)
        raise last

    def _execute(self, tool, params, attempt):
        f = self.faults.get(tool)
        if f == "hang":
            time.sleep(self.cfg.get("tool_timeout_s", 2.0) + 0.3)
        elif f == "error":
            raise ToolFault(f"{tool} backend returned 503")
        elif f == "flaky" and attempt == 1:
            raise ToolFault(f"{tool} transient error")
        return self.tools[tool](**params)

    @staticmethod
    def _count(data):
        return len(data.get("recent_txns", [])) + 1 if isinstance(data, dict) and "recent_txns" in data else 1

    # ---- tools (each returns a MINIMAL projection) ---------------------------
    def _transaction_context(self, customer_id, txn_id, window_days, max_rows, fields=None):
        fields = list(fields or ["ts", "amount", "merchant_id", "country", "card_present"])
        t, c = self.txn, self.sys.customers[customer_id]
        lo = t["_dt"] - timedelta(days=window_days)
        rows = [x for x in self.sys.txns_by_customer[customer_id] if lo <= x["_dt"] < t["_dt"]]
        rows_desc = sorted(rows, key=lambda x: x["_dt"], reverse=True)
        amts = [x["amount"] for x in rows]
        proj = lambda x: {k: x[k] for k in fields if k in x}          # noqa: E731
        txn = {k: t[k] for k in ("ts", "amount", "merchant_id", "country", "device_id", "lat", "lon",
                                 "card_present", "channel")}
        if "memo" in fields:
            txn["memo"] = t["memo"]
        return {
            "txn": txn,
            "baseline": {"window_days": window_days, "n_txns": len(rows),
                         "avg_amount": round(sum(amts) / len(amts), 2) if amts else None,
                         "max_amount": max(amts) if amts else None, "home_country": c["home_country"],
                         "countries_seen": sorted({x["country"] for x in rows}),
                         "merchant_seen_before": any(x["merchant_id"] == t["merchant_id"] for x in rows)},
            "recent_txns": [proj(x) for x in rows_desc[:max_rows]],
        }

    def _device_profile(self, device_id):
        d = self.sys.devices[device_id]
        prev = [x for x in self.sys.txns_by_customer[self.alert["customer_id"]]
                if x["device_id"] == device_id and x["_dt"] < self.txn["_dt"]]
        first_used = (self.txn["_dt"] - prev[0]["_dt"]).days if prev else None
        return {"device_id": device_id, "risk_score": d["risk_score"], "emulator": d["emulator"],
                "linked_customer_count": d["linked_customer_count"], "ip_country": d["ip_country"],
                "vpn": d["vpn"], "days_since_customer_first_used": first_used}

    def _merchant_risk(self, merchant_id):
        m = self.sys.merchants[merchant_id]
        return {"merchant_id": merchant_id, "name": m["name"], "category": m["category"],
                "risk_score": m["risk_score"], "chargeback_rate": m["chargeback_rate"],
                "age_days": m["age_days"]}

    def _velocity_geo(self, customer_id, txn_id):
        t = self.txn
        hist = [x for x in self.sys.txns_by_customer[customer_id] if x["_dt"] < t["_dt"]]
        h1 = [x for x in hist if t["_dt"] - x["_dt"] <= timedelta(hours=1)]
        h24 = [x for x in hist if t["_dt"] - x["_dt"] <= timedelta(hours=24)]
        out = {"txns_last_1h": len(h1), "txns_last_24h": len(h24),
               "small_txns_last_1h": sum(1 for x in h1 if x["amount"] < 10),
               "prev_txn_minutes_ago": None, "distance_km": None, "implied_speed_kmh": None,
               "impossible_travel": False}
        if hist:
            p = hist[-1]
            mins = max((t["_dt"] - p["_dt"]).total_seconds() / 60, 1.0)
            dist = haversine(p["lat"], p["lon"], t["lat"], t["lon"])
            speed = dist / (mins / 60)
            out.update(prev_txn_minutes_ago=round(mins, 1), distance_km=round(dist, 1),
                       implied_speed_kmh=round(speed, 1),
                       impossible_travel=bool(dist > 500 and speed > 900 and t["card_present"] and p["card_present"]))
        return out

    def _prior_cases(self, customer_id, fields=None):
        fields = list(fields or ["outcome", "age_days"])
        cases = sorted(self.sys.prior_cases.get(customer_id, []), key=lambda c: c["_dt"], reverse=True)
        age = lambda c: (self.txn["_dt"] - c["_dt"]).days   # noqa: E731
        row = lambda c: {k: (age(c) if k == "age_days" else c[k]) for k in fields}  # noqa: E731
        return {"n_cases": len(cases),
                "confirmed_fraud": sum(c["outcome"] == "confirmed_fraud" for c in cases),
                "false_positive": sum(c["outcome"] == "false_positive" for c in cases),
                "inconclusive": sum(c["outcome"] == "inconclusive" for c in cases),
                "recent": [row(c) for c in cases[:3]]}
