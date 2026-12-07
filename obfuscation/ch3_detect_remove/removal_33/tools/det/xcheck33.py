#!/usr/bin/env python3
"""Independent cross-check of detect33.py analyze (PREREG_3.3 §7). Does NOT import detect33.
Recomputes macro-F1 with sklearn.metrics.f1_score and repeats the bootstrap protocol written in the
detect33 docstring: random.Random(2026); for each of B resamples draw len(units) units with
rng.randrange over the sorted unit list (H12: one draw per resample; H13: confirm-restricted draw, then
real-layer draw).  Compares with <out_prefix>.json.   usage: xcheck33.py <pred_confirm> [<pred_real>] <json> [--B n]
"""
import csv, json, random, sys
import numpy as np
from sklearn.metrics import f1_score

FAM = ["AO", "F", "EA", "SP"]
R15 = {"AO_k1", "AO_k2", "AO_k4", "AO_k8", "F_sb", "F_sc", "F_gb", "F_sbS", "EA_R1", "EA_R2", "SP", "SP_top",
       "AO-F", "F-AO", "EA-F", "F-EA", "NONE"}

def table(path, keep=None):
    rows = [r for r in csv.DictReader(open(path)) if keep is None or r["scenario"] in keep]
    return rows

def mf1(rows, m):
    return float(np.mean([f1_score([int(r[f]) for r in rows], [int(r[f"{m}_{f}"]) for r in rows], zero_division=0) for f in FAM]))

def resample(rows, rng):
    by = {}
    for r in rows: by.setdefault(r["unit"], []).append(r)
    us = sorted(by)
    return [r for _ in us for r in by[us[rng.randrange(len(us))]]]

a = sys.argv[1:]
B = int(a[a.index("--B") + 1]) if "--B" in a else 10000
a = [x for i, x in enumerate(a) if x != "--B" and (i == 0 or a[i - 1] != "--B")]
pc, pr, js = (a[0], None, a[1]) if len(a) == 2 else (a[0], a[1], a[2])
ref = json.load(open(js))
rng = random.Random(2026)
C = table(pc)
ok = True
def cmp(name, x, y, tol=1e-9):
    global ok
    good = abs(x - y) <= tol
    ok &= good
    print(f"{'OK ' if good else 'BAD'} {name}: xcheck={x:.6f} main={y:.6f}")
for m in ("rf", "rule", "zero"):
    cmp(f"confirm macro-F1 {m}", mf1(C, m), ref["confirm"][m]["macro_f1"])
d = []
for _ in range(B):
    s = resample(C, rng); d.append(mf1(s, "rf") - mf1(s, "rule"))
d = np.array(d)
cmp("H12 ci lo", float(np.percentile(d, 2.5)), ref["H12"]["ci95"][0]); cmp("H12 ci hi", float(np.percentile(d, 97.5)), ref["H12"]["ci95"][1])
cmp("H12 p", float((1 + np.sum(d <= 0)) / (B + 1)), ref["H12"]["p_one_sided"])
if pr:
    R = table(pr); C15 = table(pc, R15)
    cmp("real macro-F1 rf", mf1(R, "rf"), ref["real"]["rf"]["macro_f1"])
    cmp("confirm15 macro-F1 rf", mf1(C15, "rf"), ref["confirm_restricted15"]["rf_macro_f1"])
    d = []
    for _ in range(B):
        s1 = resample(C15, rng); s2 = resample(R, rng); d.append(mf1(s2, "rf") - mf1(s1, "rf"))
    d = np.array(d)
    cmp("H13 ci lo", float(np.percentile(d, 2.5)), ref["H13"]["ci95"][0]); cmp("H13 ci hi", float(np.percentile(d, 97.5)), ref["H13"]["ci95"][1])
    cmp("H13 p", float((1 + np.sum(d >= 0)) / (B + 1)), ref["H13"]["p_one_sided"])
print("XCHECK", "PASS" if ok else "FAIL"); sys.exit(0 if ok else 1)
