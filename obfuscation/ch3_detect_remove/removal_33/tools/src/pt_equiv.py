#!/usr/bin/env python3
"""Revised identity check for regenerated Tigress pass-throughs (dev log §3b, 21 Nov 2026).
Two pass-through files A, B of the same source are 'equivalent' iff
  (1) after replacing Tigress' per-run random 4-char prefix (_TIG_<K>_xxxx_  and  -TIG-<K>-xxxx-)
      by a fixed token, the two files contain the same multiset of lines (only order may differ), and
  (2) the text of the target function (without #line) is identical after the same replacement.
Prints counts only (no file content).  usage: pt_equiv.py <pairs.tsv: group\titem\tA\tB\ttarget>
"""
import collections, re, sys
P1 = re.compile(r"_TIG_([A-Za-z]+)_[A-Za-z0-9]{4}_")
P2 = re.compile(r"-TIG-([A-Za-z]+)-[A-Za-z0-9]{4}-")
def nrm(t): return P2.sub(r"-TIG-\1-XXXX-", P1.sub(r"_TIG_\1_XXXX_", t))
def body(text, name):
    m = re.search(r"\n[^\n;]*\b%s\s*\([^;{]*\)\s*\{" % re.escape(name), text)
    if not m: return None
    j = text.index("{", m.start()); d = 0
    for k in range(j, len(text)):
        if text[k] == "{": d += 1
        elif text[k] == "}":
            d -= 1
            if d == 0: return [l for l in text[m.start():k + 1].split("\n") if not l.startswith("#line")]
res = collections.defaultdict(collections.Counter)
for line in open(sys.argv[1]):
    g, item, a, b, tgt = line.rstrip("\n").split("\t")
    A, B = nrm(open(a, errors="replace").read()), nrm(open(b, errors="replace").read())
    c1 = collections.Counter(A.split("\n")) == collections.Counter(B.split("\n"))
    ba, bb = body(A, tgt), body(B, tgt)
    c2 = ba is not None and ba == bb
    r = res[g]; r["n"] += 1; r["bytes_identical"] += (A == B and open(a,'rb').read() == open(b,'rb').read())
    r["lines_equal_modulo_prefix_and_order"] += c1; r["target_text_equal"] += c2; r["both"] += (c1 and c2)
for g, r in res.items(): print(g, dict(r))
