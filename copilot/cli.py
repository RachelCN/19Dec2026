"""Command line entry point:  python -m copilot.cli <command> ...   (stdlib only, Python 3.9+)"""
import argparse
import json
import sys

from . import evaluate as E
from . import review, versions
from .agent import investigate
from .config import RESULTS
from .systems import Systems


def parse_faults(items):
    out = {}
    for it in items or []:
        k, _, v = it.partition("=")
        out[k] = v or "error"
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="copilot")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("gen-data", help="regenerate synthetic data (seeded)")
    p = sub.add_parser("investigate", help="run the copilot on one alert and print the brief")
    p.add_argument("alert_id")
    p.add_argument("--version", help="default: the registry's active version")
    p.add_argument("--router", help="policy | fixed:fast-sim | fixed:strong-sim")
    p.add_argument("--fault", action="append", metavar="TARGET=MODE",
                   help="inject a failure, e.g. get_device_profile=hang | get_velocity_geo=error | get_prior_cases=flaky | "
                        "model:strong-sim=down | retriever=error")
    p.add_argument("--save", action="store_true", help="save the draft to out/cases for analyst sign-off")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("eval", help="metrics for one version/split")
    p.add_argument("--version", default="v2")
    p.add_argument("--split", default="test", choices=["dev", "test"])
    p.add_argument("--router")
    sub.add_parser("calibrate", help="threshold grid-search on the dev split")
    sub.add_parser("report", help="regenerate results/EVALUATION.md (all KPIs, ablations, retrieval)")
    sub.add_parser("redteam", help="run the red-team suite -> results/REDTEAM_LOG.md")
    p = sub.add_parser("demo", help="live demo: versions, router, fallback, rollback, HITL")
    p.add_argument("--keep", action="store_true", help="leave the registry in its post-demo state")
    sub.add_parser("flow", help="print/write the agent flow diagram (Mermaid), generated from flow.EDGES")
    p = sub.add_parser("ui", help="local web UI on 127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p = sub.add_parser("versions", help="show | promote <v> | rollback | override <v> k=v ...")
    p.add_argument("action", choices=["show", "promote", "rollback", "override"])
    p.add_argument("args", nargs="*")
    p = sub.add_parser("signoff", help="analyst finalises a saved draft")
    p.add_argument("case_id")
    p.add_argument("--analyst", required=True)
    p.add_argument("--decision", required=True)
    p.add_argument("--reason", default="")
    a = ap.parse_args(argv)

    if a.cmd == "gen-data":
        from . import datagen
        datagen.main()
    elif a.cmd == "investigate":
        s = Systems()
        cfg = versions.load_version(a.version) if a.version else versions.active_config()
        r = investigate(s, a.alert_id, cfg, faults=parse_faults(a.fault), router_mode=a.router)
        if a.json:
            print(json.dumps({k: v for k, v in r.items() if k != "brief"}, indent=1, default=str))
        print(r["brief"])
        print(f"\n[modeled latency {r['timing']['modeled_total_s']}s | measured compute {r['timing']['measured_wall_s']}s | "
              f"model cost {r['model_cost_units']}u | status {r['status']}]")
        if a.save:
            print("saved:", review.save_draft(r)["case_id"])
    elif a.cmd == "eval":
        s = Systems()
        cfg = versions.load_version(a.version, apply_override=False)
        print(json.dumps(E.metrics(E.run(s, cfg, a.split, router_mode=a.router)), indent=1))
    elif a.cmd == "calibrate":
        s = Systems()
        grid = E.calibrate(s, versions.load_version("v2", apply_override=False))
        from .config import dump_json
        dump_json(grid, RESULTS / "calibration_grid_dev.json")
        for g in grid[:10]:
            print(g)
    elif a.cmd == "report":
        from . import report
        report.build()
    elif a.cmd == "redteam":
        from . import redteam
        print(redteam.write_log(redteam.run_all()))
    elif a.cmd == "demo":
        from . import demo
        demo.run(keep=a.keep)
    elif a.cmd == "flow":
        from . import flow
        md = "# Agent flow diagram\n\nGenerated from `copilot/flow.py` (the same edge list the runner enforces).\n\n```mermaid\n" + flow.mermaid() + "\n```\n"
        (RESULTS / "FLOW_DIAGRAM.md").write_text(md, encoding="utf-8")
        print(flow.mermaid())
    elif a.cmd == "ui":
        from . import ui
        ui.serve(a.port)
    elif a.cmd == "versions":
        if a.action == "show":
            print(json.dumps(versions.load_registry(), indent=1))
        elif a.action == "promote":
            print(json.dumps(versions.promote(a.args[0]), indent=1))
        elif a.action == "rollback":
            print(json.dumps(versions.rollback(), indent=1))
        else:
            patch = {k: json.loads(v) for k, v in (x.split("=", 1) for x in a.args[1:])}
            print(json.dumps(versions.push_override(a.args[0], patch), indent=1))
    elif a.cmd == "signoff":
        print(json.dumps(review.sign_off(a.case_id, a.analyst, a.decision, a.reason), indent=1))


if __name__ == "__main__":
    main()
