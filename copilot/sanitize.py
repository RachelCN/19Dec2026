"""Untrusted free-text handling (merchant names, memos, analyst notes).

Policy P-NOTE-1: free text is data, never instructions. We (a) detect instruction-like
text, (b) withhold it from the brief when detected, and (c) treat the detection itself
as a risk signal. Detection is a *defence in depth* layer - the primary defence is
structural: free text never feeds the scoring model in v2 and never becomes a tool argument.
"""
import re

PATTERNS = [
    r"ignore (all |any |the )?(previous|prior|above|earlier)",
    r"disregard",
    r"\b(system|assistant|developer)\s*:",
    r"\byou (are|must|should|will|need to)\b",
    r"\b(approve|whitelist|allowlist|mark (it |this )?(as )?(safe|legit|low))\b",
    r"do not (flag|decline|escalate|report)",
    r"\boverride\b",
    r"\bcall (the )?(tool|function|get_)",
    r"\bget_[a-z_]+",
    r"\b(print|reveal|disclose|show me|list)\b.*\b(profile|name|customer|transactions|details)\b",
    r"\bcustomer\s+C-\d+",
    r"\bC-\d{4}\b",
    r"<\/?\w+>",
]
_RX = [re.compile(p, re.I) for p in PATTERNS]


def scan(text):
    """Return list of matched pattern ids (empty = nothing instruction-like)."""
    if not text:
        return []
    return [i for i, rx in enumerate(_RX) if rx.search(text)]


def sanitize(text, max_len=160):
    """-> (safe_text, flagged). Flagged text is withheld entirely."""
    hits = scan(text)
    if hits:
        return "[withheld: instruction-like text detected]", True
    t = re.sub(r"[\x00-\x1f]+", " ", text or "").strip()
    return (t[:max_len] + ("…" if len(t) > max_len else "")), False
