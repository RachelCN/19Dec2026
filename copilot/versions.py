"""Version registry: active pointer, live config overrides, promotion gate, rollback.

versions/<name>.json     immutable agent policy + tool-orchestration config
versions/registry.json   which version is live, what it replaced, any hot config override,
                         and an append-only history of promote/rollback events.
A live override simulates a config push to production (e.g. a threshold change). The gate
re-evaluates the live config on a labelled split and refuses/rolls back on regression.
"""
import copy
import time

from .config import VERSIONS, dump_json, load_json

REG = VERSIONS / "registry.json"


def load_registry():
    return load_json(REG)


def save_registry(r):
    dump_json(r, REG)


def load_version(name, apply_override=True, registry=None):
    cfg = load_json(VERSIONS / f"{name}.json")
    reg = registry or load_registry()
    ov = reg.get("overrides", {}).get(name)
    if apply_override and ov:
        cfg = {**cfg, **ov}
        cfg["name"] = name
        cfg["live_override"] = ov
    return cfg


def active_config():
    reg = load_registry()
    return load_version(reg["active"], registry=reg)


def _event(reg, kind, **kw):
    reg["history"].append({"t": time.strftime("%H:%M:%S"), "event": kind, **kw})


def promote(name, reason="manual"):
    reg = load_registry()
    if name == reg["active"]:
        return reg
    reg["previous"], reg["active"] = reg["active"], name
    _event(reg, "promote", to=name, frm=reg["previous"], reason=reason)
    save_registry(reg)
    return reg


def push_override(name, patch, reason="config push"):
    reg = load_registry()
    reg.setdefault("overrides", {})[name] = {**reg.get("overrides", {}).get(name, {}), **patch}
    _event(reg, "override", version=name, patch=patch, reason=reason)
    save_registry(reg)
    return reg


def rollback(reason="manual", to=None):
    """Switch the active pointer back (default: the version it replaced) and drop live overrides
    on the version being abandoned, so a later re-promote starts from the reviewed config."""
    reg = load_registry()
    target = to or reg["previous"]
    abandoned = reg["active"]
    reg["overrides"].pop(abandoned, None)
    reg["previous"], reg["active"] = abandoned, target
    _event(reg, "rollback", frm=abandoned, to=target, reason=reason)
    save_registry(reg)
    return reg


def gate_check(candidate_metrics, baseline_metrics, gate):
    """Return (passed, [violations]). FN = fraud approved; the costliest error in the cost matrix."""
    v = []
    if candidate_metrics["fn_rate"] > baseline_metrics["fn_rate"] + gate["max_fn_rate_increase"]:
        v.append(f"fn_rate {candidate_metrics['fn_rate']:.3f} > baseline {baseline_metrics['fn_rate']:.3f} "
                 f"+ {gate['max_fn_rate_increase']}")
    if candidate_metrics["accuracy"] < baseline_metrics["accuracy"] - gate["max_accuracy_drop"]:
        v.append(f"accuracy {candidate_metrics['accuracy']:.3f} < baseline {baseline_metrics['accuracy']:.3f} "
                 f"- {gate['max_accuracy_drop']}")
    if candidate_metrics["p95_modeled_s"] > gate["max_p95_modeled_s"]:
        v.append(f"p95 modeled latency {candidate_metrics['p95_modeled_s']}s > {gate['max_p95_modeled_s']}s")
    return (not v), v
