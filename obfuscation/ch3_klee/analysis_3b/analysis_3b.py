#!/usr/bin/env python3
"""analysis_3b.py — the registered analysis of PREREG_3.2b §9 (with A3 and the specifications of A4).
Standard library only. Usage:
    python3 -I analysis_3b.py --results results_3b.tsv --complexity complexity_3b.tsv --out DIR [--tau 3600] [--B 10000]

Specifications (A4, fixed before results_3b.tsv is opened):
 S1 run value: solved & verified & wall_s <= tau -> wall_s (observed); timeout, exhausted_no_solution, or solved with
    wall_s > tau -> tau (right-censored); solved_unverified, tool_error, anything else -> invalid (excluded, reported).
 S2 sample effort (§6) = median of the valid runs' values (R = 3); the sample is censored iff that median equals tau.
    A sample with no valid run is excluded (reported). Instructions: median over the same runs (a lower bound when censored).
 S3 slowdown r = E_obf / E_orig for each (origin, scenario). Undefined if the origin's ORIG sample is censored or excluded
    (§9.1); censored when the obfuscated sample is censored (then r >= tau / E_orig).
 S4 quantiles: type-7 (linear) over the values sorted with censored ones placed above all observed ones; if a quantile
    uses a censored order statistic it is reported as "> L", L = the smallest censoring bound in that scenario (§9.1).
 S5 H10: per (family, metric) over all family samples (origins x 4 doses) with a valid effort: Spearman (average ranks;
    censored efforts are the common value tau, i.e. tied at the top, §9.2). 95 % CI: percentile cluster bootstrap over
    origins, 10,000 resamples, a fresh random.Random(2026) per test, origins drawn with replacement from the sorted list
    of origins in that test. One-sided p (rho > 0) = (1 + #{rho* <= 0}) / (1 + #defined rho*).
 S6 H11: for F_sb and EA_R1, over origins with r defined and a valid obfuscated sample: k = #{r <= 10, not censored};
    a censored r counts as "not r <= 10" (§2). Exact one-sided binomial p = P(X >= k), X ~ Bin(n, 0.5).
 S7 Holm–Bonferroni over the 7 p-values (H10 x 5, H11 x 2), alpha = 0.05.
 S8 descriptive only: outcome counts per scenario (runs); per-scenario effort, r and instruction-ratio quartiles; Spearman
    within each single scenario across origins (rho_V and rho_N vs effort); Spearman of ORIG effort vs N_H0;
    replicate spread; runs where the machine may have slept (wall_s - cpu_s > 60 and wall_s > 1.5 cpu_s) are counted,
    and H10/H11 are recomputed without them as a sensitivity analysis (the primary result does not change).
"""
import argparse, csv, hashlib, json, math, os, random, sys

VERSION = "analysis_3b v1 (2026-11-11)"
FAMILIES = {"AO": ["AO_k1", "AO_k2", "AO_k4", "AO_k8"], "F": ["F_sb", "F_sc", "F_gb", "F_sbS"],
            "EA": ["EA_R1", "EA_R2", "EA_R3", "EA_R4"]}
H10_TESTS = [("AO", "rho_V"), ("AO", "rho_N"), ("F", "rho_V"), ("F", "rho_N"), ("EA", "rho_N")]
H11_SCEN = ["F_sb", "EA_R1"]
SINGLES = FAMILIES["AO"] + FAMILIES["F"] + FAMILIES["EA"] + ["SP"]
CENSORED_OUTCOMES = ("timeout", "exhausted_no_solution")


# ----------------------------------------------------------------------------- basic statistics
def median(xs):
    s = sorted(xs); n = len(s)
    if n == 0:
        return None
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def q7(sorted_vals, p):
    """type-7 quantile of an already sorted list"""
    n = len(sorted_vals)
    h = (n - 1) * p; lo = int(math.floor(h)); hi = int(math.ceil(h))
    return sorted_vals[lo] + (h - lo) * (sorted_vals[hi] - sorted_vals[lo])


def avg_ranks(xs):
    idx = sorted(range(len(xs)), key=lambda i: xs[i])
    r = [0.0] * len(xs); i = 0
    while i < len(xs):
        j = i
        while j + 1 < len(xs) and xs[idx[j + 1]] == xs[idx[i]]:
            j += 1
        for k in range(i, j + 1):
            r[idx[k]] = (i + j) / 2.0 + 1.0
        i = j + 1
    return r


def spearman(x, y):
    if len(x) < 3:
        return None
    rx, ry = avg_ranks(x), avg_ranks(y)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    sxy = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    sxx = sum((a - mx) ** 2 for a in rx); syy = sum((b - my) ** 2 for b in ry)
    if sxx == 0 or syy == 0:
        return None
    return sxy / math.sqrt(sxx * syy)


def binom_sf(k, n):
    """P(X >= k), X ~ Bin(n, 1/2), exact"""
    if n == 0:
        return None
    return sum(math.comb(n, i) for i in range(k, n + 1)) / 2.0 ** n


def holm(pvals, alpha=0.05):
    m = len(pvals)
    order = sorted(range(m), key=lambda i: pvals[i])
    adj = [None] * m; running = 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * pvals[i]))
        adj[i] = running
    return adj, [a <= alpha for a in adj]


def censored_quantiles(items, ps=(0.25, 0.5, 0.75)):
    """items: list of (value, censored). Returns {p: value or '> L'}"""
    if not items:
        return {str(p): None for p in ps}
    obs = sorted(v for v, c in items if not c)
    cens = sorted(v for v, c in items if c)
    vals = obs + [math.inf] * len(cens)
    out = {}
    for p in ps:
        n = len(vals); h = (n - 1) * p; lo = int(math.floor(h)); hi = int(math.ceil(h))
        uses_cens = math.isinf(vals[lo]) or (h > lo and math.isinf(vals[hi]))
        out[str(p)] = ("> %.6g" % cens[0]) if uses_cens else q7(vals, p)
    return out


# ----------------------------------------------------------------------------- data
def load(results, complexity, tau):
    runs = list(csv.DictReader(open(results), delimiter="\t"))
    comp = {(r["origin"], r["scenario"]): r for r in csv.DictReader(open(complexity), delimiter="\t")}
    checks = {"rows": len(runs)}
    keyset = {}
    for r in runs:
        k = (r["origin"], r["scenario"], r["rep"])
        keyset[k] = keyset.get(k, 0) + 1
    checks["duplicate_run_keys"] = sum(1 for v in keyset.values() if v > 1)
    checks["unknown_samples"] = sum(1 for r in runs if (r["origin"], r["scenario"]) not in comp)
    return runs, comp, checks


def run_value(r, tau):
    """S1 -> (value, censored) or None (invalid) ; plus a category string"""
    o = r["outcome"]
    w = float(r["wall_s"]) if r.get("wall_s") not in (None, "") else None
    if o == "solved" and r.get("verified") == "True":
        if w is not None and w <= tau:
            return (w, False), "solved"
        return (float(tau), True), "solved_after_tau"
    if o in CENSORED_OUTCOMES:
        return (float(tau), True), o
    return None, o


def maybe_slept(r):
    try:
        w, c = float(r["wall_s"]), float(r["cpu_s"])
    except (KeyError, TypeError, ValueError):
        return False
    return (w - c) > 60 and w > 1.5 * c


def samples(runs, tau, drop=None):
    """S2: {(origin, scenario): {...}}"""
    by = {}
    for r in runs:
        by.setdefault((r["origin"], r["scenario"]), []).append(r)
    out = {}
    for k, rs in by.items():
        vals, ins, cats, excl = [], [], [], []
        for r in rs:
            if drop and drop(r):
                excl.append("dropped_sensitivity"); continue
            v, cat = run_value(r, tau)
            cats.append(cat)
            if v is None:
                excl.append(cat); continue
            vals.append(v[0])
            if r.get("instructions") not in (None, ""):
                ins.append(float(r["instructions"]))
        if not vals:
            out[k] = {"excluded": True, "reason": ",".join(sorted(set(excl))) or "no runs", "n_valid": 0, "cats": cats}
            continue
        e = median(vals)
        out[k] = {"excluded": False, "effort": e, "censored": e >= tau, "n_valid": len(vals),
                  "instructions": median(ins) if ins else None, "invalid_runs": excl, "cats": cats,
                  "rep_values": sorted(vals)}
    return out


def slowdowns(samp, tau):
    """S3: {(origin, scenario): {...}} for scenario != ORIG"""
    out = {}
    for (o, s), v in samp.items():
        if s == "ORIG":
            continue
        base = samp.get((o, "ORIG"))
        if base is None or base["excluded"]:
            out[(o, s)] = {"defined": False, "reason": "orig_excluded"}; continue
        if base["censored"]:
            out[(o, s)] = {"defined": False, "reason": "orig_not_solved"}; continue
        if v["excluded"]:
            out[(o, s)] = {"defined": False, "reason": "obf_excluded"}; continue
        r = v["effort"] / base["effort"]
        ri = (v["instructions"] / base["instructions"]) if v.get("instructions") and base.get("instructions") else None
        out[(o, s)] = {"defined": True, "r": r, "censored": v["censored"], "bound": tau / base["effort"], "r_instr": ri}
    return out


def h10(samp, comp, B, tau):
    res = []
    for fam, met in H10_TESTS:
        pts = [(o, float(comp[(o, s)][met]), v["effort"]) for (o, s), v in samp.items()
               if s in FAMILIES[fam] and not v["excluded"]]
        pts.sort()
        x = [p[1] for p in pts]; y = [p[2] for p in pts]
        rho = spearman(x, y)
        origins = sorted({p[0] for p in pts})
        by_o = {o: [(a, b) for (oo, a, b) in pts if oo == o] for o in origins}
        rng = random.Random(2026)
        boots = []; undefined = 0
        for _ in range(B):
            xs, ys = [], []
            for _o in range(len(origins)):
                for a, b in by_o[origins[rng.randrange(len(origins))]]:
                    xs.append(a); ys.append(b)
            rb = spearman(xs, ys)
            if rb is None:
                undefined += 1
            else:
                boots.append(rb)
        boots.sort()
        ci = (q7(boots, 0.025), q7(boots, 0.975)) if boots else (None, None)
        p = (1 + sum(1 for b in boots if b <= 0)) / (1 + len(boots)) if boots and rho is not None else None
        res.append({"test": "H10_%s_%s" % (fam, met), "family": fam, "metric": met, "n_samples": len(pts),
                    "n_origins": len(origins), "n_censored": sum(1 for v in y if v >= tau), "spearman": rho,
                    "ci95": ci, "p_one_sided": p, "bootstrap_defined": len(boots), "bootstrap_undefined": undefined})
    return res


def h11(slow):
    res = []
    for s in H11_SCEN:
        items = [v for (o, ss), v in slow.items() if ss == s]
        defined = [v for v in items if v["defined"]]
        k = sum(1 for v in defined if (not v["censored"]) and v["r"] <= 10)
        n = len(defined)
        res.append({"test": "H11_%s" % s, "scenario": s, "n": n, "k_r_le_10": k,
                    "n_censored": sum(1 for v in defined if v["censored"]),
                    "n_censored_with_bound_below_10": sum(1 for v in defined if v["censored"] and v["bound"] < 10),
                    "excluded_orig_not_solved": sum(1 for v in items if v.get("reason") == "orig_not_solved"),
                    "excluded_other": sum(1 for v in items if not v["defined"] and v.get("reason") != "orig_not_solved"),
                    "share": (k / n) if n else None, "p_one_sided": binom_sf(k, n)})
    return res


def describe(runs, samp, slow, comp, tau):
    scen = sorted({r["scenario"] for r in runs}, key=lambda s: (s != "ORIG", s))
    out = {}
    for s in scen:
        rr = [r for r in runs if r["scenario"] == s]
        oc = {}
        for r in rr:
            oc[r["outcome"]] = oc.get(r["outcome"], 0) + 1
        ss = [v for (o, x), v in samp.items() if x == s]
        eff = [(v["effort"], v["censored"]) for v in ss if not v["excluded"]]
        d = {"runs": len(rr), "outcomes": oc, "samples": len(ss), "samples_excluded": sum(v["excluded"] for v in ss),
             "samples_censored": sum(1 for v in ss if not v["excluded"] and v["censored"]),
             "effort_quartiles_s": censored_quantiles(eff)}
        if s != "ORIG":
            sl = [v for (o, x), v in slow.items() if x == s]
            d["r_defined"] = sum(v["defined"] for v in sl)
            d["r_undefined_reasons"] = {}
            for v in sl:
                if not v["defined"]:
                    d["r_undefined_reasons"][v["reason"]] = d["r_undefined_reasons"].get(v["reason"], 0) + 1
            d["r_quartiles"] = censored_quantiles([(v["bound"] if v["censored"] else v["r"], v["censored"]) for v in sl if v["defined"]])
            d["r_instr_quartiles"] = censored_quantiles([(v["r_instr"], v["censored"]) for v in sl
                                                         if v["defined"] and v["r_instr"] is not None])
        out[s] = d
    within = {}
    for s in SINGLES:
        pts = [(float(comp[(o, x)]["rho_V"]), float(comp[(o, x)]["rho_N"]), v["effort"])
               for (o, x), v in samp.items() if x == s and not v["excluded"]]
        within[s] = {"n": len(pts), "spearman_rho_V": spearman([p[0] for p in pts], [p[2] for p in pts]),
                     "spearman_rho_N": spearman([p[1] for p in pts], [p[2] for p in pts])}
    base = [(float(comp[(o, "ORIG")]["N_H0"]), v["effort"]) for (o, x), v in samp.items() if x == "ORIG" and not v["excluded"]]
    spread = []
    for v in samp.values():
        if not v["excluded"] and len(v["rep_values"]) >= 2 and not any(x >= tau for x in v["rep_values"]) and v["effort"] > 0:
            spread.append((v["rep_values"][-1] - v["rep_values"][0]) / v["effort"])
    spread.sort()
    return out, within, {"n": len(base), "spearman": spearman([b[0] for b in base], [b[1] for b in base])}, {
        "n_samples_all_reps_solved": len(spread),
        "relative_range_quartiles": [q7(spread, p) for p in (0.25, 0.5, 0.75)] if spread else None}


def analyse(runs, comp, tau, B, drop=None):
    samp = samples(runs, tau, drop)
    slow = slowdowns(samp, tau)
    t10 = h10(samp, comp, B, tau); t11 = h11(slow)
    tests = t10 + t11
    ps = [t["p_one_sided"] if t["p_one_sided"] is not None else 1.0 for t in tests]
    adj, rej = holm(ps)
    for t, a, r in zip(tests, adj, rej):
        t["p_holm"] = a; t["reject_H0_holm_0.05"] = r
    return samp, slow, tests


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True); ap.add_argument("--complexity", required=True)
    ap.add_argument("--out", required=True); ap.add_argument("--tau", type=float, default=3600.0)
    ap.add_argument("--B", type=int, default=10000)
    a = ap.parse_args()
    runs, comp, checks = load(a.results, a.complexity, a.tau)
    samp, slow, tests = analyse(runs, comp, a.tau, a.B)
    desc, within, base, spread = describe(runs, samp, slow, comp, a.tau)
    slept = [r for r in runs if maybe_slept(r)]
    sens = None
    if slept:
        _, _, st = analyse(runs, comp, a.tau, a.B, drop=maybe_slept)
        sens = [{k: t[k] for k in ("test", "spearman", "ci95", "p_one_sided", "p_holm", "k_r_le_10", "n") if k in t} for t in st]
    excluded = [{"origin": o, "scenario": s, "reason": v["reason"]} for (o, s), v in sorted(samp.items()) if v["excluded"]]
    unverified = [{k: r.get(k) for k in ("origin", "scenario", "rep", "x_found", "note")} for r in runs if r["outcome"] == "solved_unverified"]
    out = {"version": VERSION, "inputs": {"results": sha(a.results), "complexity": sha(a.complexity),
                                          "analysis_3b.py": sha(os.path.abspath(__file__))},
           "tau_s": a.tau, "bootstrap_B": a.B, "checks": checks, "tests": tests, "descriptive_per_scenario": desc,
           "within_single_scenario_spearman": within, "orig_effort_vs_N_H0": base, "replicate_spread": spread,
           "excluded_samples": excluded, "solved_unverified_runs": unverified, "maybe_slept_runs": len(slept),
           "sensitivity_without_maybe_slept": sens}
    os.makedirs(a.out, exist_ok=True)
    jp = os.path.join(a.out, "analysis_3b.json")
    json.dump(out, open(jp, "w"), indent=1, sort_keys=True, default=str)
    lines = [VERSION, "results sha256 %s" % out["inputs"]["results"], "checks %s" % checks, "",
             "%-14s %5s %5s %9s %20s %10s %10s %s" % ("test", "n", "cens", "estimate", "ci95 / k of n", "p", "p_holm", "reject")]
    for t in tests:
        if t["test"].startswith("H10"):
            est = "%.3f" % t["spearman"] if t["spearman"] is not None else "NA"
            ci = "[%.3f, %.3f]" % t["ci95"] if t["ci95"][0] is not None else "NA"
            lines.append("%-14s %5d %5d %9s %20s %10.4g %10.4g %s" % (t["test"], t["n_samples"], t["n_censored"], est, ci,
                         t["p_one_sided"] if t["p_one_sided"] is not None else float("nan"), t["p_holm"], t["reject_H0_holm_0.05"]))
        else:
            lines.append("%-14s %5d %5d %9s %20s %10.4g %10.4g %s" % (t["test"], t["n"], t["n_censored"],
                         "%.3f" % t["share"] if t["share"] is not None else "NA", "%d of %d" % (t["k_r_le_10"], t["n"]),
                         t["p_one_sided"] if t["p_one_sided"] is not None else float("nan"), t["p_holm"], t["reject_H0_holm_0.05"]))
    lines += ["", "excluded samples %d, solved_unverified runs %d, maybe-slept runs %d" % (len(excluded), len(unverified), len(slept))]
    open(os.path.join(a.out, "analysis_3b_report.txt"), "w").write("\n".join(lines) + "\n")
    with open(os.path.join(a.out, "per_scenario_3b.tsv"), "w") as f:
        f.write("scenario\truns\tsamples\texcluded\tcensored\tr_defined\teffort_Q1\teffort_med\teffort_Q3\tr_Q1\tr_med\tr_Q3\trI_med\toutcomes\n")
        for s, d in desc.items():
            e, rq, ri = d["effort_quartiles_s"], d.get("r_quartiles", {}), d.get("r_instr_quartiles", {})
            f.write("\t".join(str(x) for x in [s, d["runs"], d["samples"], d["samples_excluded"], d["samples_censored"],
                    d.get("r_defined", ""), e["0.25"], e["0.5"], e["0.75"], rq.get("0.25", ""), rq.get("0.5", ""),
                    rq.get("0.75", ""), ri.get("0.5", ""), json.dumps(d["outcomes"], sort_keys=True)]) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
