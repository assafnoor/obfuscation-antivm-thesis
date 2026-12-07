#!/usr/bin/env python3
"""cross_3b.py — independent re-computation of the main numbers of analysis_3b.py, written separately from it and
using numpy/scipy instead of hand-written statistics (cross-check required by PREREG_3.2b §9).
It does NOT import analysis_3b.py; it reads the same inputs and the JSON that analysis_3b.py wrote, and compares.
Usage: cross_3b.py --results results_3b.tsv --complexity complexity_3b.tsv --analysis analysis_3b.json [--tau 3600]
Checked: sample efforts and censoring, per-scenario counts, H10 Spearman point estimates (scipy.stats.spearmanr),
H10 bootstrap CIs (numpy generator, different random stream: tolerance 0.05), H11 k, n and exact binomial p
(scipy.stats.binomtest), Holm-adjusted p and decisions, per-scenario median slowdown where it is not censored.
"""
import argparse, csv, json, sys
import numpy as np
from scipy import stats

FAM = {"AO": ["AO_k1", "AO_k2", "AO_k4", "AO_k8"], "F": ["F_sb", "F_sc", "F_gb", "F_sbS"],
       "EA": ["EA_R1", "EA_R2", "EA_R3", "EA_R4"]}
TESTS = [("AO", "rho_V"), ("AO", "rho_N"), ("F", "rho_V"), ("F", "rho_N"), ("EA", "rho_N")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True); ap.add_argument("--complexity", required=True)
    ap.add_argument("--analysis", required=True); ap.add_argument("--tau", type=float, default=3600.0)
    a = ap.parse_args()
    tau = a.tau
    an = json.load(open(a.analysis))
    comp = {}
    with open(a.complexity) as f:
        for r in csv.DictReader(f, delimiter="\t"):
            comp[(r["origin"], r["scenario"])] = r
    per = {}
    with open(a.results) as f:
        for r in csv.DictReader(f, delimiter="\t"):
            per.setdefault((r["origin"], r["scenario"]), []).append(r)
    # sample effort: independent formulation of S1/S2
    eff = {}
    for k, rs in per.items():
        v = []
        for r in rs:
            if r["outcome"] == "solved" and r["verified"] == "True" and float(r["wall_s"]) <= tau:
                v.append(float(r["wall_s"]))
            elif r["outcome"] in ("timeout", "exhausted_no_solution") or (r["outcome"] == "solved" and r["verified"] == "True"):
                v.append(tau)
        eff[k] = float(np.median(v)) if v else None
    fails = []

    def check(name, ok, detail=""):
        print("%-5s %s %s" % ("OK" if ok else "DIFF", name, detail))
        if not ok:
            fails.append(name)

    # H10
    tests = {t["test"]: t for t in an["tests"]}
    for fam, met in TESTS:
        keys = sorted(k for k in eff if k[1] in FAM[fam] and eff[k] is not None)
        x = np.array([float(comp[k][met]) for k in keys]); y = np.array([eff[k] for k in keys])
        rho = stats.spearmanr(x, y).statistic
        t = tests["H10_%s_%s" % (fam, met)]
        check("H10_%s_%s spearman" % (fam, met), abs(rho - t["spearman"]) < 1e-9, "%.6f vs %.6f" % (rho, t["spearman"]))
        check("H10_%s_%s n" % (fam, met), len(keys) == t["n_samples"])
        origins = sorted({k[0] for k in keys})
        idx = {o: [i for i, k in enumerate(keys) if k[0] == o] for o in origins}
        g = np.random.default_rng(7)
        bs = []
        for _ in range(4000):
            pick = g.integers(0, len(origins), len(origins))
            ii = np.concatenate([idx[origins[j]] for j in pick])
            if np.ptp(x[ii]) == 0 or np.ptp(y[ii]) == 0:
                continue
            bs.append(stats.spearmanr(x[ii], y[ii]).statistic)
        lo, hi = np.percentile(bs, [2.5, 97.5])
        check("H10_%s_%s ci95" % (fam, met), abs(lo - t["ci95"][0]) < 0.05 and abs(hi - t["ci95"][1]) < 0.05,
              "[%.3f, %.3f] vs [%.3f, %.3f]" % (lo, hi, t["ci95"][0], t["ci95"][1]))
    # H11
    for s in ("F_sb", "EA_R1"):
        k_ok, n = 0, 0
        for (o, sc), e in eff.items():
            if sc != s or e is None:
                continue
            base = eff.get((o, "ORIG"))
            if base is None or base >= tau:
                continue
            n += 1
            if e < tau and e / base <= 10:
                k_ok += 1
        p = stats.binomtest(k_ok, n, 0.5, alternative="greater").pvalue
        t = tests["H11_%s" % s]
        check("H11_%s k,n" % s, (k_ok, n) == (t["k_r_le_10"], t["n"]), "%d/%d vs %d/%d" % (k_ok, n, t["k_r_le_10"], t["n"]))
        check("H11_%s p" % s, abs(p - t["p_one_sided"]) < 1e-12, "%.6g vs %.6g" % (p, t["p_one_sided"]))
    # Holm (independent implementation)
    names = [t["test"] for t in an["tests"]]
    p = np.array([tests[n]["p_one_sided"] for n in names])
    order = np.argsort(p, kind="stable"); m = len(p)
    adj = np.empty(m); cur = 0.0
    for rank, i in enumerate(order):
        cur = max(cur, min(1.0, (m - rank) * p[i])); adj[i] = cur
    for n, v in zip(names, adj):
        check("Holm %s" % n, abs(v - tests[n]["p_holm"]) < 1e-12 and (v <= 0.05) == tests[n]["reject_H0_holm_0.05"])
    # per-scenario median slowdown where no censoring is involved
    desc = an["descriptive_per_scenario"]
    for s, d in desc.items():
        if s == "ORIG":
            continue
        rs = []
        cens = False
        for (o, sc), e in eff.items():
            if sc != s or e is None:
                continue
            base = eff.get((o, "ORIG"))
            if base is None or base >= tau:
                continue
            if e >= tau:
                cens = True
            rs.append(np.inf if e >= tau else e / base)
        med = d["r_quartiles"]["0.5"]
        if rs and not isinstance(med, str) and not cens:
            mm = float(np.median(rs))
            check("median r %s" % s, abs(mm - med) < 1e-9, "%.6g vs %.6g" % (mm, med))
    print("\nCROSS-CHECK: %s (%d differences)" % ("PASS" if not fails else "FAIL", len(fails)))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
