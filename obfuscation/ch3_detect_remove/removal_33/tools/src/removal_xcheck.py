#!/usr/bin/env python3
"""Independent cross-check of removal_analyze.py (does not import it): McNemar and H17 p-values with
scipy.stats.binomtest, Holm re-implemented, counts recomputed from the JSONL.
usage: removal_xcheck.py <removal.jsonl> <analysis.json> [--detection <detect.json>]"""
import json, sys
from collections import defaultdict
from scipy.stats import binomtest

a = sys.argv[1:]
rows = [json.loads(l) for l in open(a[0])]; ref = json.load(open(a[1]))
det = json.load(open(a[a.index("--detection") + 1])) if "--detection" in a else None
GROUPS = {"H14": ({"F_sb", "F_sc", "F_gb", "F_sbS"}, "m2"), "H15": ({"AO_k1", "AO_k2", "AO_k4", "AO_k8"}, "m2"),
          "H16": ({"EA_R1", "EA_R2", "EA_R3", "EA_R4"}, "m3")}
COMP = {"AO-F", "AO-EA", "AO-SP", "F-AO", "F-EA", "F-SP", "EA-AO", "EA-F", "EA-SP", "SP-AO", "SP-F", "SP-EA",
        "AO1-F", "AO4-F", "AO8-F", "F-AO1", "F-AO4", "F-AO8", "AO-F-EA", "EA-AO-F",
        "AO-F_k1", "AO-F_k4", "AO-F_k8", "F-AO_k1", "F-AO_k4", "F-AO_k8"}

def good(x, kind):
    if not isinstance(x, dict) or "error" in x or x.get("m1") is not True: return False
    return x.get("m2") is True if kind == "m2" else (x.get("m3") is not None and x["m3"] <= 1.2)

allok = True
def cmp(name, mine, theirs):
    global allok
    g = abs(mine - theirs) < 1e-12 if isinstance(mine, float) else mine == theirs
    allok &= g; print(("OK  " if g else "BAD ") + f"{name}: xcheck={mine} main={theirs}")

ps = {}
for h, (scs, kind) in GROUPS.items():
    rr = [r for r in rows if r["scenario"] in scs]
    b = sum(good(r.get("pred"), kind) and not good(r.get("o2"), kind) for r in rr)
    c = sum((not good(r.get("pred"), kind)) and good(r.get("o2"), kind) for r in rr)
    p = binomtest(b, b + c, 0.5, alternative="greater").pvalue if b + c else 1.0
    cmp(f"{h} b", b, ref[h]["b"]); cmp(f"{h} c", c, ref[h]["c"]); cmp(f"{h} p", float(p), float(ref[h]["p_one_sided"]))
    ps[h] = p
o = defaultdict(list)
for r in rows:
    if r["scenario"] in COMP: o[r["unit"]].append(good(r.get("pred"), "m2"))
k = sum(1 for v in o.values() if 2 * sum(v) > len(v))
p17 = binomtest(k, len(o), 0.5, alternative="greater").pvalue if o else 1.0
cmp("H17 k", k, ref["H17"]["origins_success"]); cmp("H17 p", float(p17), float(ref["H17"]["p_one_sided"])); ps["H17"] = p17
if det:
    ps["H12"] = det["H12"]["p_one_sided"]; ps["H13"] = det["H13"]["p_one_sided"]
# Holm, written independently: reject H_(i) iff p_(j) <= alpha/(m-j+1) for all j <= i (1-based)
order = sorted(ps.items(), key=lambda kv: kv[1]); m = len(order); cont = True
for j, (h, p) in enumerate(order, 1):
    cont = cont and p <= 0.05 / (m - j + 1)
    cmp(f"Holm reject {h}", cont, ref["holm"][h]["reject_H0"])
print("REMOVAL XCHECK", "PASS" if allok else "FAIL"); sys.exit(0 if allok else 1)
