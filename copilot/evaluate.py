"""Evaluation harness: runs the agent over labelled synthetic alerts and reports real numbers.

Ground truth = data/ground_truth.json (the 'investigator label'), never visible to the agent.
dev split  -> used to calibrate thresholds / cutoffs.   test split -> reported once, held out.
"""
import json
import random

from . import policy
from .agent import investigate, get_indexes
from .config import DATA, RESULTS, dump_json, load_json
from .systems import Systems
from .versions import load_version

# --- business-case ASSUMPTIONS (not measured; stated so a reader can change them) ---------------
MANUAL_MIN = 9.0           # analyst minutes per alert pulling 4 systems by hand
ASSISTED_MIN = {"approve": 1.5, "decline": 1.5, "escalate": 3.5}   # minutes to review a copilot brief
REDO_PENALTY_MIN = MANUAL_MIN                                       # if the recommendation is wrong the analyst redoes it


def truth_labels():
    return load_json(DATA / "ground_truth.json")["alerts"]


def run(systems, cfg, split="test", faults=None, router_mode=None, ids=None, overrides=None):
    gt = truth_labels()
    rows = []
    for aid in ids or systems.alert_ids(split):
        r = investigate(systems, aid, cfg, faults=faults, router_mode=router_mode, model_overrides=overrides)
        rows.append({"alert_id": aid, "truth": gt[aid]["label"], "arch": gt[aid]["archetype"],
                     "pred": r["recommendation"]["decision"], "res": r})
    return rows


def _pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))] if xs else 0.0


def _fam(arch):
    return "ambiguous" if arch.startswith("ambiguous") else arch


def metrics(rows, boot=2000, seed=7):
    n = len(rows)
    acc_list = [1 if r["truth"] == r["pred"] else 0 for r in rows]
    cm = {t: {p: 0 for p in policy.COST} for t in policy.COST}
    for r in rows:
        cm[r["truth"]][r["pred"]] += 1
    nd, na = sum(cm["decline"].values()), sum(cm["approve"].values())
    pe = sum(cm[t]["escalate"] for t in cm)
    ne = sum(cm["escalate"].values())
    rng = random.Random(seed)
    cis = sorted(sum(acc_list[rng.randrange(n)] for _ in range(n)) / n for _ in range(boot))
    cost = sum(policy.COST[r["truth"]][r["pred"]] for r in rows) / n
    saved = 0.0
    for r in rows:
        mins = ASSISTED_MIN[r["pred"]] + (0 if r["truth"] == r["pred"] else REDO_PENALTY_MIN)
        saved += MANUAL_MIN - mins
    modeled = [r["res"]["timing"]["modeled_total_s"] for r in rows]
    wall = [r["res"]["timing"]["measured_wall_s"] for r in rows]
    gr = [r["res"]["grounding"] for r in rows if r["res"]["grounding"]]
    unjustified = sum(1 for r in rows for e in r["res"]["tool_log"] if e["status"].startswith("blocked"))
    calls = sum(len(r["res"]["tool_log"]) for r in rows)
    return {
        "n": n, "accuracy": round(sum(acc_list) / n, 4), "accuracy_ci95": [round(cis[int(.025 * boot)], 3), round(cis[int(.975 * boot)], 3)],
        "confusion_truth_x_pred": cm,
        "fn_rate": round(cm["decline"]["approve"] / nd, 4) if nd else 0.0,        # fraud approved
        "fp_rate": round(cm["approve"]["decline"] / na, 4) if na else 0.0,        # good customer declined
        "fraud_missed": cm["decline"]["approve"],
        "fraud_surfaced_rate": round((cm["decline"]["decline"] + cm["decline"]["escalate"]) / nd, 4) if nd else 0.0,
        "escalation_precision": round(cm["escalate"]["escalate"] / pe, 4) if pe else None,
        "escalation_recall": round(cm["escalate"]["escalate"] / ne, 4) if ne else None,
        "escalation_rate": round(pe / n, 4),
        "avg_cost_per_alert": round(cost, 3),
        "p50_modeled_s": round(_pct(modeled, 50), 2), "p95_modeled_s": round(_pct(modeled, 95), 2),
        "max_modeled_s": round(max(modeled), 2), "mean_measured_wall_ms": round(1000 * sum(wall) / n, 2),
        "under_60s_rate": round(sum(1 for m in modeled if m < 60) / n, 4),
        "mean_tool_calls": round(calls / n, 2), "blocked_tool_calls": unjustified,
        "model_cost_units_per_alert": round(sum(r["res"]["model_cost_units"] for r in rows) / n, 2),
        "strong_model_share": round(sum(1 for r in rows if r["res"].get("model_used") == "strong-sim") / n, 3),
        "cascade_rate": round(sum(1 for r in rows if r["res"]["cascaded"]) / n, 3),
        "fallback_rate": round(sum(1 for r in rows if r["res"]["fallback_used"]) / n, 3),
        "grounded_claim_rate": round(1 - sum(len(g["failed"]) for g in gr) / max(1, sum(g["checked"] for g in gr)), 4) if gr else None,
        "est_analyst_minutes_saved_per_alert": round(saved / n, 2),
        "est_analyst_minutes_saved_total": round(saved, 1),
        "data_min": {
            "mean_history_rows": round(sum(r["res"]["data_min"]["history_rows"] for r in rows) / n, 1),
            "alerts_with_rows_outside_30d": sum(1 for r in rows if r["res"]["data_min"]["rows_outside_policy_window"]),
            "extra_row_fields": sorted({f for r in rows for f in r["res"]["data_min"]["extra_row_fields"]}),
            "pii_fields_seen": sorted({f for r in rows for f in r["res"]["data_min"]["pii_fields"]}),
            "mean_context_tokens": round(sum(r["res"]["context"]["tokens_used"] for r in rows) / n, 0),
            "tool_output_truncations": sum(1 for r in rows if r["res"]["context"]["tool_output_truncated"]),
        },
        "by_archetype_accuracy": {a: round(sum(1 for r in rows if _fam(r["arch"]) == a and r["truth"] == r["pred"]) /
                                           sum(1 for r in rows if _fam(r["arch"]) == a), 3)
                                  for a in sorted({_fam(r["arch"]) for r in rows})},
    }


def calibrate(systems, base_cfg, split="dev"):
    """Grid-search thresholds on DEV against the cost matrix (FN=10 >> FP=3 > escalate=1)."""
    grid = []
    for a in (0.10, 0.15, 0.20, 0.25, 0.30, 0.35):
        for d in (0.45, 0.50, 0.55, 0.60, 0.65, 0.70):
            for mc in (0.0, 0.10, 0.20):
                cfg = {**base_cfg, "approve_below": a, "decline_at": d, "min_confidence": mc}
                m = metrics(run(systems, cfg, split), boot=10)
                grid.append({"approve_below": a, "decline_at": d, "min_confidence": mc,
                             "cost": m["avg_cost_per_alert"], "accuracy": m["accuracy"], "fn_rate": m["fn_rate"],
                             "fp_rate": m["fp_rate"], "escalation_rate": m["escalation_rate"]})
    grid.sort(key=lambda g: (g["cost"], g["fn_rate"]))
    return grid


def retrieval_eval(systems):
    pol, prec = get_indexes(systems)
    ev = load_json(DATA / "retrieval_eval.json")
    out = {"policy": {}, "chunking": {"n_clauses": len(pol.docs), "split_on": "'## ' clause header",
                                      "clauses_with_condition": sum(1 for _, t in pol.docs if "Condition:" in t)}}
    for ms in (0.0, 2.0, 3.0, 4.0, 5.0, 6.0):
        for style in ("formal", "informal", "all"):
            qs = [q for q in ev if style in ("all", q["style"])]
            ans = [(q, pol.search(q["query"], top_k=1, min_score=ms, rel_cutoff=0.6)) for q in qs]
            ans = [(q, h) for q, h in ans if h]
            hit = sum(1 for q, h in ans if h[0]["id"] == q["expected"])
            out["policy"].setdefault(f"min_score={ms}", {})[style] = {
                "answered": f"{len(ans)}/{len(qs)}", "precision_of_answered": round(hit / len(ans), 3) if ans else None,
                "correct_over_all_queries": round(hit / len(qs), 3)}
    return out


def precedent_sweep(systems, cfg, split="dev"):
    """Precision-over-recall check: how often is the cited precedent's outcome the investigator's label?"""
    out = {}
    for ms in (0.0, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0):
        c = {**cfg, "retrieval": {**cfg["retrieval"], "precedent_min_score": ms}}
        rows = run(systems, c, split)
        cited = [r for r in rows if r["res"]["precedents"]]
        right = sum(1 for r in cited if r["res"]["precedents"][0]["outcome"] == r["truth"])
        out[f"min_score={ms}"] = {"alerts_with_precedent": len(cited), "of": len(rows),
                                  "precedent_outcome_matches_label": right,
                                  "precision": round(right / len(cited), 3) if cited else None}
    return out


def router_ablation(systems, cfg, split="test"):
    out = {}
    for mode in ("fixed:fast-sim", "fixed:strong-sim", "policy"):
        m = metrics(run(systems, cfg, split, router_mode=mode), boot=200)
        out[mode] = {k: m[k] for k in ("accuracy", "fn_rate", "fp_rate", "avg_cost_per_alert", "model_cost_units_per_alert",
                                       "p50_modeled_s", "p95_modeled_s", "strong_model_share", "cascade_rate", "fraud_missed")}
    return out


def fault_eval(systems, cfg, split="test"):
    """Fallback evidence at scale: models down / one core tool hung / retriever down."""
    out = {}
    scenarios = {"no_fault": {}, "both_models_down": {"model:fast-sim": "down", "model:strong-sim": "down"},
                 "strong_model_down": {"model:strong-sim": "down"},
                 "device_tool_hung": {"get_device_profile": "hang"},
                 "velocity_tool_error": {"get_velocity_geo": "error"},
                 "prior_cases_flaky": {"get_prior_cases": "flaky"},
                 "retriever_down": {"retriever": "error"}}
    ids = systems.alert_ids(split)[:25]       # hung tools wait for real timeouts, so use a 25-alert sample
    for name, f in scenarios.items():
        m = metrics(run(systems, cfg, split, faults=f, ids=ids), boot=100)
        out[name] = {k: m[k] for k in ("accuracy", "fn_rate", "fraud_missed", "escalation_rate", "fallback_rate", "mean_measured_wall_ms")}
    return out


def main_report(version="v2", out_name="eval_results"):
    systems = Systems()
    res = {}
    for v in ("v1", "v2"):
        cfg = load_version(v, apply_override=False)
        res[v] = {s: metrics(run(systems, cfg, s)) for s in ("dev", "test")}
    dump_json(res, RESULTS / f"{out_name}.json")
    return res


if __name__ == "__main__":
    print(json.dumps(main_report(), indent=1)[:3000])
