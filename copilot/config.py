"""Paths, fixed clock and version-config loading."""
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
VERSIONS = ROOT / "versions"
OUT = ROOT / "out"
RESULTS = ROOT / "results"

# Fixed "now" so every run (and every alert's relative timestamps) is reproducible.
NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

DECISIONS = ("approve", "decline", "escalate")


def load_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def dump_json(obj, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.write("\n")


def parse_ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
