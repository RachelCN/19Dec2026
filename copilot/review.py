"""Human-in-the-loop checkpoint (P-HITL-1).

The agent module can only call `save_draft` (status PENDING_ANALYST_REVIEW). Finalisation
needs a named analyst id; overriding the recommendation needs a written reason. Nothing here
(or anywhere in the repo) approves/declines at a payment system or moves money - the
'finalised' state is a record in out/cases/ for a downstream system a human would drive.
"""
import time

from .config import OUT, DECISIONS, dump_json, load_json

CASES = OUT / "cases"


class SignOffError(Exception):
    pass


def save_draft(result):
    case = {"case_id": f"CASE-{result['alert_id']}", "alert_id": result["alert_id"], "status": "PENDING_ANALYST_REVIEW",
            "agent_version": result["version"], "recommendation": result["recommendation"], "brief": result["brief"],
            "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"), "final": None}
    dump_json(case, CASES / f"{case['case_id']}.json")
    return case


def sign_off(case_id, analyst_id, decision, reason=""):
    path = CASES / f"{case_id}.json"
    if not path.exists():
        raise SignOffError(f"no such case {case_id}")
    case = load_json(path)
    if case["status"] != "PENDING_ANALYST_REVIEW":
        raise SignOffError(f"case {case_id} already {case['status']}")
    if not analyst_id or not analyst_id.strip():
        raise SignOffError("a named analyst id is required - the copilot cannot finalise a case")
    if decision not in DECISIONS:
        raise SignOffError(f"decision must be one of {DECISIONS}")
    rec = case["recommendation"]["decision"]
    if decision != rec and not reason.strip():
        raise SignOffError(f"analyst decision '{decision}' differs from recommendation '{rec}': a reason is required")
    case["status"] = "FINALISED_BY_ANALYST"
    case["final"] = {"analyst_id": analyst_id, "decision": decision, "agreed_with_copilot": decision == rec,
                     "reason": reason, "at": time.strftime("%Y-%m-%d %H:%M:%S")}
    dump_json(case, path)
    return case
