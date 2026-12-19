"""Retrieval layer: two SEPARATE BM25 indexes (policy clauses, anonymised precedents).

Design choices (see README §2):
* Policy is chunked on the `## P-XXX` clause header, never on length, so a rule is always
  retrieved together with its Condition.
* Policy and precedent indexes are separate objects - a policy citation can never be
  drawn from a prior case.
* Precision over recall: a hit must clear an absolute score floor AND be within
  `rel_cutoff` of the top hit, and at most `top_k` are returned. Missing a precedent is
  recoverable (analyst escalation); citing a wrong one confidently is not.
* BM25 (lexical) instead of an embedding model: offline, deterministic, stdlib-only. Its
  weakness on informal vocabulary is measured in `evaluate.py retrieval`, not hidden.
"""
import math
import re
from collections import Counter

STOP = set("a an the of to in on at for and or with by is are was be it this that as from not no any "
           "all can may must when than then which who what how do does did i we you they them their "
           "his her its if so just up out about into over under per".split())


def stem(w):
    for suf in ("ing", "ed", "es", "s"):
        if len(w) > len(suf) + 3 and w.endswith(suf):
            return w[: -len(suf)]
    return w


def tokenize(text):
    return [stem(w) for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOP and len(w) > 1]


class BM25:
    def __init__(self, docs, k1=1.4, b=0.75):
        self.docs = docs  # list of (id, text)
        self.k1, self.b = k1, b
        self.tf = [Counter(tokenize(t)) for _, t in docs]
        self.len = [sum(c.values()) for c in self.tf]
        self.avg = sum(self.len) / max(1, len(docs))
        df = Counter()
        for c in self.tf:
            df.update(c.keys())
        n = len(docs)
        self.idf = {w: math.log(1 + (n - d + 0.5) / (d + 0.5)) for w, d in df.items()}

    def scores(self, query):
        q = tokenize(query)
        out = []
        for i, c in enumerate(self.tf):
            s = 0.0
            for w in q:
                if w in c:
                    f = c[w]
                    s += self.idf[w] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * self.len[i] / self.avg))
            out.append(s)
        return out

    def search(self, query, top_k=2, min_score=3.0, rel_cutoff=0.6):
        sc = self.scores(query)
        ranked = sorted(zip(sc, range(len(sc))), reverse=True)
        if not ranked or ranked[0][0] < min_score:
            return []
        top = ranked[0][0]
        hits = []
        for s, i in ranked[:top_k]:
            if s >= min_score and s >= rel_cutoff * top:
                hits.append({"id": self.docs[i][0], "score": round(s, 2), "text": self.docs[i][1]})
        return hits


def chunk_policy(md_text):
    """One chunk per '## ' clause; the header line carries the clause id."""
    chunks = []
    for block in re.split(r"(?m)^## ", md_text)[1:]:
        head, _, body = block.partition("\n")
        cid = head.split()[0]
        chunks.append((cid, head.strip() + ". " + " ".join(body.split())))
    return chunks


class PolicyIndex(BM25):
    def __init__(self, md_text):
        super().__init__(chunk_policy(md_text))
        self.by_id = dict(self.docs)


class PrecedentIndex(BM25):
    """Anonymised precedent patterns only: no customer ids, no names, no transaction ids."""

    def __init__(self, precedents):
        super().__init__([(p["precedent_id"], p["text"]) for p in precedents])
        self.meta = {p["precedent_id"]: p for p in precedents}

    def search(self, query, **kw):
        hits = super().search(query, **kw)
        for h in hits:
            h["archetype"] = self.meta[h["id"]]["archetype"]
            h["outcome"] = self.meta[h["id"]]["outcome"]
        return hits
