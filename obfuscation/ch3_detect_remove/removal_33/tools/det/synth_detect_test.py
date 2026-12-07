#!/usr/bin/env python3
"""Known-answer test for detect33.py (PREREG_3.3 §7: synthetic data with a known answer).
Builds a training and a test feature table in the detect33 format:
  AO = x0 >= 5            (integer x0 in 0..9)    -> rule must pick x0, '>=', 4.5; rf F1 = 1
  F  = x1 <= 2            (integer x1 in 0..9)    -> rule must pick x1, '<=', 2.5; rf F1 = 1
  EA = (x2 > 0.5) & (x3 > 0.5)  (uniform)          -> one-feature rule is imperfect, rf close to 1
  SP = independent coin (p = 0.3), no feature informs it -> rf F1 well below 1
Then checks analyze() against a hand computation on a fixed prediction table.
"""
import csv, json, os, random, subprocess, sys, tempfile
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__))
D = [sys.executable, os.path.join(HERE, "detect33.py")]

def make(path, n_units, per_unit, seed):
    rng = random.Random(seed)
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["key", "unit", "layer", "scenario", "in_analysis", "AO", "F", "EA", "SP", "x0", "x1", "x2", "x3", "noise"])
        for u in range(n_units):
            for j in range(per_unit):
                x0, x1, x2, x3 = rng.randrange(10), rng.randrange(10), rng.random(), rng.random()
                ao, f, ea, sp = int(x0 >= 5), int(x1 <= 2), int(x2 > 0.5 and x3 > 0.5), int(rng.random() < 0.3)
                w.writerow([f"u{u}_{j}", f"u{u}", "synthetic", "AO_k1", 1, ao, f, ea, sp, x0, x1, round(x2, 6), round(x3, 6), round(rng.random(), 6)])

ok = True
def check(name, cond):
    global ok
    ok &= bool(cond); print(("PASS " if cond else "FAIL ") + name)

with tempfile.TemporaryDirectory() as td:
    tr, te = os.path.join(td, "tr.csv"), os.path.join(td, "te.csv")
    make(tr, 40, 20, 1); make(te, 30, 20, 2)
    subprocess.run(D + ["train", tr, os.path.join(td, "m.pkl")], check=True, capture_output=True)
    s = json.load(open(os.path.join(td, "m.pkl.json")))
    check("rule AO = x0 >= 4.5", s["rule"]["AO"]["feature"] == "x0" and s["rule"]["AO"]["direction"] == ">=" and s["rule"]["AO"]["threshold"] == 4.5)
    check("rule F = x1 <= 2.5", s["rule"]["F"]["feature"] == "x1" and s["rule"]["F"]["direction"] == "<=" and s["rule"]["F"]["threshold"] == 2.5)
    check("rule EA uses x2 or x3", s["rule"]["EA"]["feature"] in ("x2", "x3"))
    check("zero baseline SP = 0", s["zero"]["SP"] == 0)
    subprocess.run(D + ["predict", os.path.join(td, "m.pkl"), te, os.path.join(td, "p.csv")], check=True, capture_output=True)
    subprocess.run(D + ["analyze", os.path.join(td, "p.csv"), os.path.join(td, "a"), "--B", "200"], check=True, capture_output=True)
    a = json.load(open(os.path.join(td, "a.json")))
    f = a["confirm"]["rf"]["f1"]
    check(f"rf F1 AO = 1 ({f['AO']:.3f})", f["AO"] == 1.0)
    check(f"rf F1 F = 1 ({f['F']:.3f})", f["F"] == 1.0)
    check(f"rf F1 EA > 0.95 ({f['EA']:.3f})", f["EA"] > 0.95)
    check(f"rf F1 SP < 0.6 ({f['SP']:.3f})", f["SP"] < 0.6)
    check(f"rule F1 EA < rf F1 EA ({a['confirm']['rule']['f1']['EA']:.3f})", a["confirm"]["rule"]["f1"]["EA"] < f["EA"])
    # hand-computed analysis on a fixed prediction table (2 units, 4 rows)
    pc = os.path.join(td, "hand.csv")
    with open(pc, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["key", "unit", "layer", "scenario", "AO", "F", "EA", "SP"] + [f"{m}_{x}" for m in ("rf", "rule", "zero") for x in ("AO", "F", "EA", "SP")])
        #           truth        rf            rule          zero
        w.writerow(["a", "u1", "s", "AO_k1", 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0])
        w.writerow(["b", "u1", "s", "AO_k1", 1, 1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 1, 1, 0, 0])
        w.writerow(["c", "u2", "s", "AO_k1", 0, 1, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0])
        w.writerow(["d", "u2", "s", "AO_k1", 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 0, 1, 1, 0, 0])
    subprocess.run(D + ["analyze", pc, os.path.join(td, "h"), "--B", "100"], check=True, capture_output=True)
    h = json.load(open(os.path.join(td, "h.json")))
    # rf:  AO tp2 fp1 fn0 -> 0.8 ; F tp2 -> 1 ; EA tp2 -> 1 ; SP tp1 fp1 -> 2/3      macro = (0.8+1+1+0.6667)/4
    # rule: AO tp1 fp1 fn1 -> 0.5 ; F 1 ; EA tp1 fn1 -> 2/3 ; SP tp0 -> 0             macro = (0.5+1+0.6667+0)/4
    exp_rf, exp_rule = (0.8 + 1 + 1 + 2 / 3) / 4, (0.5 + 1 + 2 / 3 + 0) / 4
    check(f"hand macro-F1 rf {h['confirm']['rf']['macro_f1']:.6f} == {exp_rf:.6f}", abs(h["confirm"]["rf"]["macro_f1"] - exp_rf) < 1e-12)
    check(f"hand macro-F1 rule {h['confirm']['rule']['macro_f1']:.6f} == {exp_rule:.6f}", abs(h["confirm"]["rule"]["macro_f1"] - exp_rule) < 1e-12)
    check("hand H12 diff", abs(h["H12"]["diff"] - (exp_rf - exp_rule)) < 1e-12)
print("SYNTH TEST", "PASS" if ok else "FAIL"); sys.exit(0 if ok else 1)
