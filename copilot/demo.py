"""Live demo script for the mandatory Section-6 requirements. Everything shown here is executed,
not described: two real versions, live rollback, simulated failures with fallback, model router.

    python -m copilot.cli demo            # ~15 s, writes results/DEMO_TRANSCRIPT.txt
"""
import io
import json
import sys
import time

from . import evaluate as E
from . import review, versions
from .agent import investigate
from .config import RESULTS, dump_json, load_json
from .systems import Systems

CLEAN_REGISTRY = {"active": "v2", "previous": "v1", "overrides": {}, "history": [],
                  "gate": {"max_fn_rate_increase": 0.02, "max_accuracy_drop": 0.03, "max_p95_modeled_s": 60}}


class Tee:
    def __init__(self):
        self.buf = io.StringIO()

    def p(self, *a):
        line = " ".join(str(x) for x in a)
        print(line)
        self.buf.write(line + "\n")


def _line(r):
    rec = r["recommendation"]
    return (f"{rec['decision'].upper():9} risk={r['risk']} conf={rec['confidence']} model={r['model_used']}"
            f"{' (CASCADED)' if r['cascaded'] else ''}{' failover:' + r['failover'] if r['failover'] else ''}"
            f" reasons={rec['reasons']} tools={[e['tool'].replace('get_', '') + ':' + e['status'] for e in r['tool_log']]}")


def run(keep=False):
    t = Tee()
    p = t.p
    s = Systems()
    gt = E.truth_labels()
    dump_json(CLEAN_REGISTRY, versions.REG)
    v1, v2 = versions.load_version("v1"), versions.load_version("v2")
    dev = s.alert_ids("dev")

    p("=" * 100, "\nSCENE 1 - TWO REAL VERSIONS: same alert, different behaviour\n" + "=" * 100)
    rows1 = {a: investigate(s, a, v1) for a in dev}
    rows2 = {a: investigate(s, a, v2) for a in dev}
    diff = [a for a in dev if rows1[a]["recommendation"]["decision"] != rows2[a]["recommendation"]["decision"]]
    p(f"v1 vs v2 give a different recommendation on {len(diff)}/{len(dev)} dev alerts.")
    both = {a: gt[a]["label"] for a in diff}
    v2_right = [a for a in diff if rows2[a]["recommendation"]["decision"] == gt[a]["label"] and rows1[a]["recommendation"]["decision"] != gt[a]["label"]]
    pick = next((a for a in v2_right if gt[a]["label"] == "decline"), v2_right[0] if v2_right else diff[0])
    p(f"\nExample alert {pick} (investigator label: {gt[pick]['label']}, archetype: {gt[pick]['archetype']})")
    p("  v1:", _line(rows1[pick]))
    p("  v2:", _line(rows2[pick]))
    p("\n  -- v2 brief --\n" + "\n".join("  " + x for x in rows2[pick]["brief"].splitlines()))

    rp = v2["router_policy"]
    p("\n" + "=" * 100, f"\nSCENE 2 - MODEL ROUTER (policy: amount>={rp['amount_high']} or rule in {rp['strong_rules']} -> strong-sim; else fast-sim; cascade to strong if fast confidence<{rp['cascade_conf']})\n" + "=" * 100)
    seen = set()
    for a in dev:
        r = rows2[a]
        key = (r["route"]["model"], r["cascaded"])
        if key not in seen:
            seen.add(key)
            al = s.alerts[a]
            p(f"  {a} amount={al['amount']:>8} rule={al['rule_triggered']:<18} -> routed {r['route']['model']:10} ({r['route']['reason']}); "
              f"final model={r['model_used']} cascaded={r['cascaded']} cost={r['model_cost_units']}u modeled={r['timing']['modeled_total_s']}s")
    ab = E.router_ablation(s, v2, "dev")
    p("\n  Router vs always-fast / always-strong on the dev split:")
    for k, m in ab.items():
        p(f"   {k:18} acc={m['accuracy']:.3f} fraud_missed={m['fraud_missed']} cost/alert={m['model_cost_units_per_alert']:>5}u p95={m['p95_modeled_s']}s strong_share={m['strong_model_share']}")

    p("\n" + "=" * 100, "\nSCENE 3 - SIMULATED FAILURES -> FALLBACK (nothing is mocked in the brief: failures are injected into the live gateway/model)\n" + "=" * 100)
    a = next((x for x in dev if gt[x]["archetype"] == "ato_fraud" and rows2[x]["recommendation"]["decision"] == "decline"),
             next(x for x in dev if rows2[x]["recommendation"]["decision"] == "decline"))
    p(f"  (failures injected on alert {a}: label={gt[a]['label']}, healthy v2 says {rows2[a]['recommendation']['decision'].upper()})")
    for title, faults in (
            ("3a. get_device_profile HANGS (timeout 1.5s, 1 retry)", {"get_device_profile": "hang"}),
            ("3b. get_prior_cases flaky: first attempt errors, retry succeeds", {"get_prior_cases": "flaky"}),
            ("3c. get_velocity_geo returns 503 (non-core tool)", {"get_velocity_geo": "error"}),
            ("3e. BOTH models down -> rules-based triage", {"model:strong-sim": "down", "model:fast-sim": "down"}),
            ("3f. policy retriever DOWN -> brief still produced, no citations", {"retriever": "error"})):
        t0 = time.perf_counter()
        r = investigate(s, a, v2, faults=faults)
        p(f"\n  {title}\n    -> {_line(r)}\n    -> fallback_used={r['fallback_used']} cause={r['fallback_cause']} wall={time.perf_counter() - t0:.2f}s"
          f"{' retrieval_error=' + r['retrieval_error'] if r.get('retrieval_error') else ''}")
    a2 = next(x for x in dev if rows2[x]["route"]["model"] == "strong-sim")
    r = investigate(s, a2, v2, faults={"model:strong-sim": "down"})
    p(f"\n  3d. strong-sim model DOWN on alert {a2} (router picked strong-sim) -> fails over to the other model\n    -> {_line(r)}")
    r = investigate(s, a, v2, faults={"model:strong-sim": "down", "model:fast-sim": "down"})
    p("\n  Fallback brief (both models down):\n" + "\n".join("    " + x for x in r["brief"].splitlines()))

    p("\n" + "=" * 100, "\nSCENE 4 - LIVE ROLLBACK v2 -> v1 on regression\n" + "=" * 100)
    base = E.metrics(E.run(s, versions.load_version("v2"), "dev"), boot=50)
    p(f"  Healthy v2 on dev: accuracy={base['accuracy']} fn_rate={base['fn_rate']} fraud_missed={base['fraud_missed']} p95={base['p95_modeled_s']}s")
    patch = {"approve_below": 0.55, "min_confidence": 0.0}
    p(f"  >> Config push to LIVE v2: {patch}  (simulated bad threshold change)")
    versions.push_override("v2", patch, reason="simulated bad config push")
    live = versions.active_config()
    cand = E.metrics(E.run(s, live, "dev"), boot=50)
    p(f"  Live v2 on dev:    accuracy={cand['accuracy']} fn_rate={cand['fn_rate']} fraud_missed={cand['fraud_missed']} p95={cand['p95_modeled_s']}s")
    ok, why = versions.gate_check(cand, base, versions.load_registry()["gate"])
    p(f"  Regression gate: {'PASS' if ok else 'FAIL'}  {why}")
    # alerts the regressed config wrongly APPROVES but the old v1 does not -> rollback visibly changes behaviour
    wrong = [x for x in dev if gt[x]["label"] != "approve" and investigate(s, x, live)["recommendation"]["decision"] == "approve"
             and rows1[x]["recommendation"]["decision"] != "approve"]
    wrong.sort(key=lambda x: gt[x]["label"] != "decline")      # prefer a real fraud
    victim = wrong[0] if wrong else dev[0]
    p(f"  (regressed config wrongly approves {len([x for x in dev if gt[x]['label'] != 'approve' and investigate(s, x, live)['recommendation']['decision'] == 'approve'])} non-approve alerts on dev)")
    before = investigate(s, victim, versions.active_config())
    p(f"\n  Alert {victim} (label={gt[victim]['label']}) under regressed live v2 [{versions.load_registry()['active']}]:")
    p("   ", _line(before))
    if not ok:
        reg = versions.rollback(reason=f"gate failed: {why[0][:60]}")
        p(f"\n  >> ROLLBACK executed: active={reg['active']} (was {reg['previous']}); live overrides cleared: {reg['overrides'] or 'none'}")
    after = investigate(s, victim, versions.active_config())
    p(f"\n  Same alert {victim} after rollback [{versions.load_registry()['active']}]:")
    p("   ", _line(after))
    p(f"  Behaviour changed: {before['recommendation']['decision'].upper()} -> {after['recommendation']['decision'].upper()};"
      f" tool calls {len(before['tool_log'])} -> {len(after['tool_log'])}; version {before['version']} -> {after['version']}")
    p("  (Note: v1 is the older, weaker policy - rollback restores a known state, it is not 'better' on every metric.)")
    p("\n  Registry history:")
    for h in versions.load_registry()["history"]:
        p("   ", json.dumps(h))

    p("\n" + "=" * 100, "\nSCENE 5 - HUMAN IN THE LOOP\n" + "=" * 100)
    r = investigate(s, a, v2)
    case = review.save_draft(r)
    p(f"  Draft saved: {case['case_id']} status={case['status']} recommendation={case['recommendation']['decision']}")
    for label, kw in (("sign-off with no analyst", dict(analyst_id="", decision=case["recommendation"]["decision"])),
                      ("override without a reason", dict(analyst_id="analyst-42", decision="approve"))):
        try:
            review.sign_off(case["case_id"], **kw)
        except review.SignOffError as e:
            p(f"  {label}: REJECTED - {e}")
    done = review.sign_off(case["case_id"], "analyst-42", case["recommendation"]["decision"], "")
    p(f"  analyst-42 signs off: status={done['status']} final={done['final']}")

    if not keep:
        dump_json(CLEAN_REGISTRY, versions.REG)
        p("\n(registry reset to active=v2 so the demo is repeatable)")
    (RESULTS / "DEMO_TRANSCRIPT.txt").write_text(t.buf.getvalue(), encoding="utf-8")
