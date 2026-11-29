#!/usr/bin/env python3
"""test_analysis_3b.py — tests of analysis_3b.py on synthetic data with known answers (PREREG_3.2b §9).
Run: python3 test_analysis_3b.py   (needs numpy/scipy only for the reference values; analysis_3b.py itself is stdlib)
"""
import csv, json, math, os, random, subprocess, sys, tempfile
import numpy as np
from scipy import stats

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import analysis_3b as A  # noqa: E402

TAU = 3600.0
COLS = ["source_id", "scenario", "rep", "seed", "outcome", "wall_s", "instructions", "queries", "max_rss_kb", "x_found",
        "verified", "klee_cmd_sha", "note", "origin", "cell", "sample_id", "file_sha256", "queries_incl_cache",
        "memory_kills", "query_timeouts", "swap_out_pages", "cpu", "order_index", "cpu_s"]
FAILS = []


def check(name, ok, detail=""):
    print("%-4s %s %s" % ("ok" if ok else "FAIL", name, detail))
    if not ok:
        FAILS.append(name)


def unit():
    rng = np.random.default_rng(1)
    for i in range(30):
        n = int(rng.integers(5, 80))
        x = rng.integers(0, 6, n).astype(float)       # many ties
        y = np.round(rng.normal(size=n), 1)
        ref = stats.spearmanr(x, y).statistic
        got = A.spearman(list(x), list(y))
        if np.isnan(ref):
            check("spearman undefined %d" % i, got is None)
        else:
            check("spearman vs scipy %d" % i, abs(got - ref) < 1e-12, "%.6f %.6f" % (got, ref))
    for n, k in [(1, 1), (10, 7), (55, 40), (60, 30), (57, 29), (30, 20)]:
        ref = stats.binomtest(k, n, 0.5, alternative="greater").pvalue
        check("binom %d/%d" % (k, n), abs(A.binom_sf(k, n) - ref) < 1e-12)
    p = [0.01, 0.04, 0.03, 0.005, 0.5, 0.2, 0.012]
    adj, rej = A.holm(p)
    # by hand: sorted 0.005*7=.035, .01*6=.06, .012*5=.06, .03*4=.12, .04*3=.12, .2*2=.4, .5*1=.5 (monotone)
    exp = [0.06, 0.12, 0.12, 0.035, 0.5, 0.4, 0.06]
    check("holm adjusted", all(abs(a - b) < 1e-12 for a, b in zip(adj, exp)), str(adj))
    check("holm decisions", rej == [False, False, False, True, False, False, False])
    v = sorted(rng.normal(size=41))
    for q in (0.025, 0.25, 0.5, 0.975):
        check("q7 vs numpy %.3f" % q, abs(A.q7(v, q) - np.percentile(v, q * 100)) < 1e-12)
    cq = A.censored_quantiles([(1, False), (2, False), (3, False), (50, True), (40, True)])
    check("censored median observed", cq["0.5"] == 3, str(cq))
    check("censored Q3 reported as > L", cq["0.75"] == "> 40", str(cq))
    cq = A.censored_quantiles([(1, False), (2, False), (30, True), (40, True)])
    check("censored median between obs and censored", cq["0.5"] == "> 30", str(cq))
    check("median", A.median([3, 1, 2]) == 2 and A.median([1, 2, 3, 4]) == 2.5)


def comp_rows():
    return list(csv.DictReader(open(os.path.join(HERE, "complexity_3b.tsv")), delimiter="\t"))


def write(rows, path):
    with open(path, "w") as f:
        f.write("\t".join(COLS) + "\n")
        for r in rows:
            f.write("\t".join(str(r.get(c, "")) for c in COLS) + "\n")


def synth(model, seed=11):
    """Known-answer synthetic results over the real complexity table.
    model 'pos': effort of family samples = base_o * rho^1.0 (AO, F on rho_V; EA on rho_N), tiny noise -> rho_S ~ 1.
    model 'null': effort independent of rho (lognormal), same for all scenarios.
    H11 is constructed exactly in both: see below."""
    rng = random.Random(seed)
    comp = comp_rows()
    origins = sorted({r["origin"] for r in comp})
    base = {o: 2.0 + 10 * rng.random() for o in origins}
    orig_timeout = set(origins[:3])                   # 3 origins whose ORIG never solves
    rows = []
    for r in comp:
        o, s = r["origin"], r["scenario"]
        for rep in (1, 2, 3):
            row = {"source_id": r["source_id"], "scenario": s, "rep": rep, "seed": rep, "origin": o, "cell": r["cell"],
                   "sample_id": r["sample_id"], "verified": "True", "outcome": "solved", "note": "", "cpu": rep % 2}
            if s == "ORIG":
                t = base[o] * (1 + 0.001 * rep)
                if o in orig_timeout:
                    row.update(outcome="timeout", verified="", wall_s=TAU + 300)
                else:
                    row["wall_s"] = round(t, 4)
            elif s == "F_sb":
                i = origins.index(o)                  # 3 ORIG-timeouts, then 40 with r = 5, 12 with r = 20, 5 censored
                if i < 3:
                    t = 50.0
                elif i < 43:
                    t = 5 * base[o]
                elif i < 55:
                    t = 20 * base[o]
                else:
                    t = None
                if t is None:
                    row.update(outcome="timeout", verified="", wall_s=TAU + 100)
                else:
                    row["wall_s"] = round(t * (1 + 0.001 * rep), 6)
            elif s == "EA_R1":
                i = origins.index(o)                  # all r = 3 except 10 censored and 2 excluded (tool_error)
                if 3 <= i < 13:
                    row.update(outcome="exhausted_no_solution", verified="", wall_s=900)
                elif 13 <= i < 15:
                    row.update(outcome="tool_error", verified="", wall_s="", note="compile failed")
                else:
                    row["wall_s"] = round(3 * base[o] * (1 + 0.001 * rep), 6)
            else:
                if model == "pos" and r["family"]:
                    rho = float(r["rho_N"] if r["family"] == "EA" else r["rho_V"])
                    t = base[o] * 0 + 10.0 * rho * math.exp(rng.gauss(0, 0.001))
                else:
                    t = math.exp(rng.gauss(3, 1))
                row["wall_s"] = round(min(t, TAU - 1), 6)
            if row["outcome"] == "solved":
                row["instructions"] = int(100 * float(row["wall_s"]) + 500)
                row["cpu_s"] = row["wall_s"]
            else:
                row["instructions"] = 99999
                row["cpu_s"] = row["wall_s"]
            rows.append(row)
    # one solved_unverified run and one sample with all reps invalid (AO_k1 of origin index 20)
    for row in rows:
        if row["origin"] == origins[20] and row["scenario"] == "AO_k1":
            row.update(outcome="tool_error", verified="", wall_s="", note="link failed")
        if row["origin"] == origins[21] and row["scenario"] == "AO_k2" and row["rep"] == 2:
            row.update(outcome="solved_unverified", verified="False")
    # two runs where the machine 'slept' (wall >> cpu)
    for row in rows:
        if row["origin"] == origins[30] and row["scenario"] in ("AO_k4", "F_sc") and row["rep"] == 1:
            row["wall_s"] = 2000.0; row["cpu_s"] = 20.0
    return rows, origins


def full(model):
    rows, origins = synth(model)
    d = tempfile.mkdtemp(prefix="a3b_%s_" % model)
    rp = os.path.join(d, "results_3b.tsv"); write(rows, rp)
    out = os.path.join(d, "out")
    r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "analysis_3b.py"), "--results", rp, "--complexity",
                        os.path.join(HERE, "complexity_3b.tsv"), "--out", out, "--B", "2000"], capture_output=True, text=True)
    check("[%s] analysis runs" % model, r.returncode == 0, r.stderr[-500:])
    an = json.load(open(os.path.join(out, "analysis_3b.json")))
    t = {x["test"]: x for x in an["tests"]}
    # H11 F_sb: n = 60 - 3 (orig not solved) = 57; k = 40; censored 5
    f = t["H11_F_sb"]
    check("[%s] H11 F_sb n,k,cens" % model, (f["n"], f["k_r_le_10"], f["n_censored"], f["excluded_orig_not_solved"]) == (57, 40, 5, 3),
          str((f["n"], f["k_r_le_10"], f["n_censored"], f["excluded_orig_not_solved"])))
    check("[%s] H11 F_sb p" % model, abs(f["p_one_sided"] - stats.binomtest(40, 57, 0.5, alternative="greater").pvalue) < 1e-12)
    e = t["H11_EA_R1"]
    # EA_R1: 57 with orig solved; 2 excluded (tool_error) -> n = 55; censored 10 (exhausted); k = 45
    check("[%s] H11 EA_R1 n,k,cens" % model, (e["n"], e["k_r_le_10"], e["n_censored"]) == (55, 45, 10),
          str((e["n"], e["k_r_le_10"], e["n_censored"])))
    ex = {(x["origin"], x["scenario"]) for x in an["excluded_samples"]}
    check("[%s] excluded samples" % model, (origins[20], "AO_k1") in ex and (origins[13], "EA_R1") in ex and len(ex) == 3, str(ex))
    check("[%s] unverified reported" % model, len(an["solved_unverified_runs"]) == 1)
    check("[%s] maybe-slept counted, sensitivity done" % model, an["maybe_slept_runs"] == 2 and an["sensitivity_without_maybe_slept"] is not None)
    if model == "pos":
        # AO: every dose follows effort = 10 * rho_V -> rank correlation ~ 1.
        # F and EA contain F_sb / EA_R1, which are built for H11 and do not follow the model -> positive but diluted;
        # their exact values are checked against scipy by cross_3b.py below.
        k = "H10_AO_rho_V"
        check("[pos] %s ~ 1" % k, t[k]["spearman"] > 0.95 and t[k]["ci95"][0] > 0.9 and t[k]["reject_H0_holm_0.05"],
              "%.3f %s p=%.4g" % (t[k]["spearman"], t[k]["ci95"], t[k]["p_holm"]))
        for k in ("H10_F_rho_V", "H10_EA_rho_N"):
            check("[pos] %s positive, rejected" % k, t[k]["spearman"] > 0.5 and t[k]["ci95"][0] > 0 and t[k]["reject_H0_holm_0.05"],
                  "%.3f %s p=%.4g" % (t[k]["spearman"], t[k]["ci95"], t[k]["p_holm"]))
    else:
        cover = sum(1 for k in t if k.startswith("H10") and t[k]["ci95"][0] <= 0 <= t[k]["ci95"][1])
        check("[null] H10 CIs cover 0 (>= 4 of 5)", cover >= 4, "%d of 5" % cover)
    # median slowdown F_sb: 57 values: 40 x 5, 12 x 20, 5 censored -> median = 5 (approx, tiny rep noise)
    med = an["descriptive_per_scenario"]["F_sb"]["r_quartiles"]["0.5"]
    check("[%s] F_sb median r = 5" % model, abs(med - 5) < 0.02, str(med))
    q3 = an["descriptive_per_scenario"]["F_sb"]["r_quartiles"]["0.75"]
    check("[%s] F_sb Q3 r = 20" % model, not isinstance(q3, str) and abs(q3 - 20) < 0.1, str(q3))
    r = subprocess.run([sys.executable, os.path.join(HERE, "cross_3b.py"), "--results", rp, "--complexity",
                        os.path.join(HERE, "complexity_3b.tsv"), "--analysis", os.path.join(out, "analysis_3b.json")],
                       capture_output=True, text=True)
    check("[%s] independent cross-check PASS" % model, r.returncode == 0, r.stdout[-800:])


if __name__ == "__main__":
    unit()
    full("pos")
    full("null")
    print("\nTESTS: %s (%d failures)" % ("PASS" if not FAILS else "FAIL", len(FAILS)))
    sys.exit(1 if FAILS else 0)
