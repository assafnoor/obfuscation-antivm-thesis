#!/usr/bin/env python3
"""Known-answer test for removal_analyze.py and removal_xcheck.py (PREREG_3.3 §7)."""
import json, math, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
def arm(m1=True, m2=True, m3=1.0): return {"m1": m1, "m2": m2, "m3": m3, "m4": 1.0}
rows = []
# H14: 12 discordant pairs, 10 in favour of the pipeline (b=10, c=2) + 8 concordant
for i in range(20):
    u = f"o{i % 10}"
    if i < 10: p, o = arm(), arm(m2=False)
    elif i < 12: p, o = arm(m2=False), arm()
    else: p, o = arm(), arm()
    rows.append({"key": f"F{i}", "unit": u, "scenario": "F_sb", "pred": p, "oracle": p, "o2": o})
# H15: no discordant pairs -> p = 1
for i in range(6): rows.append({"key": f"A{i}", "unit": f"o{i}", "scenario": "AO_k1", "pred": arm(), "oracle": arm(), "o2": arm()})
# H16: m3 threshold; pred m3 1.1 (ok) vs o2 m3 2.0 (fail) in 5, the reverse in 0; one pred m1 failure
for i in range(6):
    p = arm(m3=1.1) if i < 5 else arm(m1=False, m3=1.0)
    rows.append({"key": f"E{i}", "unit": f"o{i}", "scenario": "EA_R2", "pred": p, "oracle": p, "o2": arm(m3=2.0)})
# H17: 10 origins x 2 composite samples; origin succeeds only if both succeed (> half): 7 origins succeed
for i in range(10):
    for j, sc in enumerate(("AO-F", "F-EA")):
        okk = i < 7 or (j == 0 and i == 7)          # origin 7: 1 of 2 -> not more than half
        rows.append({"key": f"C{i}{j}", "unit": f"o{i}", "scenario": sc, "pred": arm(m2=okk), "oracle": arm(), "o2": arm(m2=False)})
rows.append({"key": "err", "unit": "o0", "scenario": "AO_k2", "pred": {"error": "timeout", "m1": False}, "o2": arm()})
exp = {"H14": sum(math.comb(12, k) for k in range(10, 13)) / 4096, "H15": 1.0, "H16": 1 / 32,
       "H17": sum(math.comb(10, k) for k in range(7, 11)) / 1024}
ok = True
with tempfile.TemporaryDirectory() as td:
    f = os.path.join(td, "r.jsonl"); open(f, "w").write("\n".join(json.dumps(r) for r in rows) + "\n")
    det = os.path.join(td, "det.json"); json.dump({"H12": {"p_one_sided": 0.001}, "H13": {"p_one_sided": 0.2}}, open(det, "w"))
    subprocess.run([sys.executable, os.path.join(HERE, "removal_analyze.py"), f, os.path.join(td, "a"), "--detection", det, "--B", "200"], check=True, capture_output=True)
    a = json.load(open(os.path.join(td, "a.json")))
    for h, v in exp.items():
        g = abs(a[h]["p_one_sided"] - v) < 1e-12; ok &= g
        print(("PASS " if g else "FAIL ") + f"{h} p = {a[h]['p_one_sided']:.6g} (expected {v:.6g})")
    # Holm by hand: p sorted: H12 .001, H16 .03125, H14 .01929 -> order H12(.001), H14(.0193), H16(.03125), H13(.2), H17(.1719), H15(1)
    # thresholds .05/6=.00833 (H12 rej), .05/5=.01 (H14 .0193 > .01 -> stop): only H12 rejected
    want = {"H12": True, "H13": False, "H14": False, "H15": False, "H16": False, "H17": False}
    for h, v in want.items():
        g = a["holm"][h]["reject_H0"] == v; ok &= g; print(("PASS " if g else "FAIL ") + f"Holm {h} reject={a['holm'][h]['reject_H0']}")
    g = a["H17"]["origins_success"] == 7; ok &= g; print(("PASS " if g else "FAIL ") + "H17 origins = 7")
    r = subprocess.run([sys.executable, os.path.join(HERE, "removal_xcheck.py"), f, os.path.join(td, "a.json"), "--detection", det], capture_output=True, text=True)
    g = r.returncode == 0; ok &= g; print(("PASS " if g else "FAIL ") + "xcheck agrees"); 
    if not g: print(r.stdout)
print("REMOVAL SYNTH TEST", "PASS" if ok else "FAIL"); sys.exit(0 if ok else 1)
