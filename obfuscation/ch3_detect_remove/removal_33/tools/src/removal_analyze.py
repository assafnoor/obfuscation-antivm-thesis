#!/usr/bin/env python3
"""Analysis of the removal runs: H14–H17 and Holm over H12–H17 (PREREG_3.3 §6.3; Т2 draft in the dev log).

  removal_analyze.py <removal.jsonl> <out_prefix> [--detection <detect_analysis.json>] [--B 10000]

success (per sample and arm):
  H14 (F_sb, F_sc, F_gb, F_sbS), H15 (AO_k1, AO_k2, AO_k4, AO_k8):  m1 and m2
  H16 (EA_R1..EA_R4):                                              m1 and m3 <= 1.2
  arm 'pred' (detection-guided pipeline) vs arm 'o2'; an arm with an error counts as a failure.
  Test: exact McNemar, one-sided (H1: the pipeline succeeds more often):
        b = #(pred ok, o2 fail), c = #(pred fail, o2 ok), p = P[Bin(b+c, 1/2) >= b]  (p = 1 if b+c = 0)
H17: the 20 composite scenarios, arm 'pred', success = m1 and m2; an origin succeeds if MORE than half of
     its composite samples succeed; exact binomial over origins, one-sided, H1: rate > 0.5.
Holm (alpha 0.05) over the six one-sided p-values H12..H17 (H12/H13 from detect33 analyze).
Descriptive: per-scenario success of pred / oracle / o2; m3 at 1.0, 1.2, 1.5 for EA (Т1.2); m4 means;
bootstrap (origins, B = 10,000, random.Random(2026)) 95 % intervals of the success-rate differences.
"""
import json, math, random, sys
from collections import defaultdict

F_SC = ["F_sb", "F_sc", "F_gb", "F_sbS"]
AO_SC = ["AO_k1", "AO_k2", "AO_k4", "AO_k8"]
EA_SC = ["EA_R1", "EA_R2", "EA_R3", "EA_R4"]
COMPOSITE = ["AO-F", "AO-EA", "AO-SP", "F-AO", "F-EA", "F-SP", "EA-AO", "EA-F", "EA-SP", "SP-AO", "SP-F", "SP-EA",
             "AO1-F", "AO4-F", "AO8-F", "F-AO1", "F-AO4", "F-AO8", "AO-F-EA", "EA-AO-F",
             # folder spellings of the same six H8 recipes
             "AO-F_k1", "AO-F_k4", "AO-F_k8", "F-AO_k1", "F-AO_k4", "F-AO_k8"]
SEED = 2026


def ok(arm, kind):
    if not arm or arm.get("error") or not arm.get("m1"): return False
    if kind == "m2": return bool(arm.get("m2"))
    if kind == "m3": return arm.get("m3") is not None and arm["m3"] <= 1.2
    raise ValueError(kind)


def binom_tail(k, n):
    """P[Bin(n, 1/2) >= k], exact"""
    if n == 0: return 1.0
    return sum(math.comb(n, j) for j in range(k, n + 1)) / 2 ** n


def mcnemar(rows, kind):
    b = sum(1 for r in rows if ok(r.get("pred"), kind) and not ok(r.get("o2"), kind))
    c = sum(1 for r in rows if not ok(r.get("pred"), kind) and ok(r.get("o2"), kind))
    n = len(rows)
    sp = sum(ok(r.get("pred"), kind) for r in rows); so = sum(ok(r.get("o2"), kind) for r in rows)
    return {"n": n, "pred_success": sp, "o2_success": so, "b": b, "c": c, "p_one_sided": binom_tail(b, b + c)}


def boot_diff(rows, kind, B, rng):
    by = defaultdict(list)
    for r in rows: by[r["unit"]].append(r)
    units = sorted(by); d = []
    for _ in range(B):
        s = [r for _ in units for r in by[units[rng.randrange(len(units))]]]
        d.append((sum(ok(r.get("pred"), kind) for r in s) - sum(ok(r.get("o2"), kind) for r in s)) / len(s))
    d.sort()
    return [d[int(0.025 * B)], d[int(0.975 * B) - 1]]


def holm(ps):
    names = sorted(ps, key=lambda k: ps[k]); m = len(names); out = {}; prev = 0.0; stop = False
    for i, k in enumerate(names):
        adj = min(1.0, max(prev, (m - i) * ps[k])); prev = adj
        rej = (not stop) and ps[k] <= 0.05 / (m - i)
        if not rej: stop = True
        out[k] = {"p": ps[k], "p_holm": adj, "reject_H0": rej}
    return out


def main():
    a = sys.argv[1:]
    B = int(a[a.index("--B") + 1]) if "--B" in a else 10000
    det = a[a.index("--detection") + 1] if "--detection" in a else None
    rows = [json.loads(l) for l in open(a[0])]
    rows = [r for r in rows if "fatal" not in r] + [r for r in rows if "fatal" in r]   # fatal rows stay (= failures)
    rng = random.Random(SEED)
    res = {"n_rows": len(rows), "n_fatal": sum("fatal" in r for r in rows), "B": B}
    sel = lambda scs: [r for r in rows if r["scenario"] in scs]
    for h, scs, kind in (("H14", F_SC, "m2"), ("H15", AO_SC, "m2"), ("H16", EA_SC, "m3")):
        rr = sel(scs)
        res[h] = mcnemar(rr, kind)
        res[h]["diff_ci95_bootstrap"] = boot_diff(rr, kind, B, rng) if rr else None
    comp = sel(COMPOSITE)
    by = defaultdict(list)
    for r in comp: by[r["unit"]].append(ok(r.get("pred"), "m2"))
    k = sum(1 for v in by.values() if sum(v) * 2 > len(v))
    res["H17"] = {"n_origins": len(by), "origins_success": k, "rate": (k / len(by)) if by else None,
                  "p_one_sided": binom_tail(k, len(by)) if by else 1.0}
    # descriptive
    desc = {}
    for sc in sorted({r["scenario"] for r in rows}):
        rr = sel([sc]); kind = "m3" if sc in EA_SC else "m2"
        desc[sc] = {"n": len(rr), **{arm: sum(ok(r.get(arm), kind) for r in rr) / len(rr) for arm in ("pred", "oracle", "o2")},
                    "m1_pred": sum(bool((r.get("pred") or {}).get("m1")) for r in rr) / len(rr),
                    "m4_pred_mean": (lambda v: sum(v) / len(v) if v else None)([r["pred"]["m4"] for r in rr if r.get("pred") and r["pred"].get("m4") is not None])}
    res["per_scenario"] = desc
    ea = sel(EA_SC)
    res["H16_thresholds"] = {str(t): {arm: sum(1 for r in ea if (r.get(arm) or {}).get("m1") and (r[arm].get("m3") or 1e9) <= t) / max(1, len(ea))
                                      for arm in ("pred", "oracle", "o2")} for t in (1.0, 1.2, 1.5)}
    res["H16_m3_pred_values"] = sorted(round(r["pred"]["m3"], 4) for r in ea if r.get("pred") and r["pred"].get("m3") is not None)
    ps = {h: res[h]["p_one_sided"] for h in ("H14", "H15", "H16", "H17")}
    if det:
        d = json.load(open(det))
        if "H12" in d: ps["H12"] = d["H12"]["p_one_sided"]
        if "H13" in d: ps["H13"] = d["H13"]["p_one_sided"]
    res["holm"] = holm(ps)
    res["holm_family_size"] = len(ps)
    json.dump(res, open(a[1] + ".json", "w"), indent=1)
    print(json.dumps({h: res[h] for h in ("H14", "H15", "H16", "H17")}, indent=1)); print(json.dumps(res["holm"], indent=1))


if __name__ == "__main__":
    main()
