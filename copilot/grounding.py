"""Grounding verifier - the 'prove it didn't make something up' control.

Every claim the model emits carries (call_id, path, value). We re-read the ORIGINAL tool
output stored by the gateway and require an exact match. A claim that cites a call that never
happened, a path that doesn't exist, or a value that differs is 'ungrounded'; the brief drops
it and the recommendation is forced to escalate (UNGROUNDED_CLAIM).
Policy citations are verified the same way: the clause id must exist in the policy index.
"""
_MISSING = object()


def _lookup(data, path):
    cur = data
    for p in path.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return _MISSING
        cur = cur[p]
    return cur


def _same(a, b):
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return abs(a - b) < 1e-9
    return a == b


def verify_claims(factors, outputs):
    checked, failed = 0, []
    for f in factors:
        for c in f.get("claims", []):
            checked += 1
            out = outputs.get(c.get("call_id"))
            actual = _MISSING if out is None else _lookup(out, c.get("path", ""))
            if actual is _MISSING or not _same(actual, c.get("value")):
                failed.append({"factor": f["code"], "claim": c})
    return {"checked": checked, "failed": failed, "ok": not failed}


def verify_citations(clause_ids, policy_index):
    bad = [c for c in clause_ids if c not in policy_index.by_id]
    return {"checked": len(clause_ids), "failed": bad, "ok": not bad}
