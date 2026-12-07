#!/usr/bin/env python3
"""plan_3b.py — PREREG_3.2b §7.3 budget rule with amendment A3 (O1 only). Writes plan_3b.json.

Expected time = sum over scenarios of (n_origins x R x median min(T, tau) from calibration) / J   (§7.3, as registered).
The same total with the mean instead of the median is reported for information only (it does not choose the plan).
Usage: plan_3b.py --calib calib_3b.json --runs calib_B_runs.tsv --tau-a3 tau_3b_A3.json --tau tau_3b.json --B-hours 96 --out DIR
"""
import argparse, csv, hashlib, json, os, statistics

PRIORITY = {"P1": "AO_k2 F_sb EA_R1 EA_R2 SP".split(),
            "P2": "AO_k1 AO_k4 AO_k8 F_sc F_gb F_sbS EA_R3 EA_R4".split(),
            "P3": "AO-F F-AO EA-F F-EA".split(),
            "P4": ("AO-EA AO-SP F-SP EA-AO EA-SP SP-AO SP-F SP-EA AO-F_k1 F-AO_k1 AO-F_k4 F-AO_k4 AO-F_k8 F-AO_k8 "
                   "AO-F-EA EA-AO-F").split()}
J = 2


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    for k in ("calib", "runs", "tau_a3", "tau", "out"):
        ap.add_argument("--" + k.replace("_", "-"), dest=k, required=True)
    ap.add_argument("--B-hours", dest="B", type=float, default=96.0)
    a = ap.parse_args()
    cal = json.load(open(a.calib)); tau = json.load(open(a.tau_a3))["tau_s"]
    assert cal["tau_s"] == tau
    med = {s: v["median_effort_s_budget"] for s, v in cal["scenarios"].items()}
    # mean (information only): same per-run values as the median (solved -> min(T, tau); not solved within cap -> tau)
    vals = {}
    for r in csv.DictReader(open(a.runs), delimiter="\t"):
        v = min(float(r["wall_s"]), tau) if r["outcome"] == "solved" and r["verified"] == "True" else float(tau)
        vals.setdefault(r["scenario"], []).append(v)
    treg = json.load(open(a.tau))["origins"]
    vals["ORIG"] = [min(treg[o]["wall_s"], tau) if treg[o]["outcome"] == "solved" and treg[o]["verified"] else float(tau)
                    for o in cal["origins"]]
    mean = {s: statistics.mean(v) for s, v in vals.items()}
    B = a.B * 3600

    def cost(n, R, tiers, stat):
        sc = ["ORIG"] + [s for t in tiers for s in PRIORITY[t]]
        return sum(n * R * stat[s] for s in sc) / J, sc

    steps = [("1", 30, 1, ["P1", "P2"]), ("2", 30, 1, ["P1", "P2", "P3"]), ("3", 30, 3, ["P1", "P2", "P3"]),
             ("4a", 45, 3, ["P1", "P2", "P3"]), ("4b", 60, 3, ["P1", "P2", "P3"]), ("5", 60, 3, ["P1", "P2", "P3", "P4"])]
    table, chosen = [], None
    for name, n, R, tiers in steps:
        t_med, sc = cost(n, R, tiers, med); t_mean, _ = cost(n, R, tiers, mean)
        fits = t_med <= B
        table.append({"step": name, "n_origins": n, "R": R, "tiers": ["P0"] + tiers, "n_scenarios": len(sc),
                      "n_runs": n * R * len(sc), "expected_h_median_rule": round(t_med / 3600, 3),
                      "expected_h_mean_info": round(t_mean / 3600, 3), "fits_B": fits})
        if not fits:
            break
        chosen = (name, n, R, tiers, sc)
    if chosen is None:   # §7.3 minimum: P0-P1 only
        t_med, sc = cost(30, 1, ["P1"], med)
        chosen = ("min", 30, 1, ["P1"], sc)
    name, n, R, tiers, sc = chosen
    plan = {"rule": "PREREG_3.2b §7.3 with A3 (§15): O1 only; step sizes 30, 45, 60 origins; first step over B stops",
            "B_hours": a.B, "J": J, "tau_s": tau, "chosen_step": name, "n_origins": n, "n_per_cell": n // 2,
            "cells": ["O1/b1", "O1/b3"], "R": R, "seeds": list(range(1, R + 1)), "tiers": ["P0"] + tiers,
            "scenarios": sc, "n_runs": n * R * len(sc),
            "expected_h_median_rule": round(cost(n, R, tiers, med)[0] / 3600, 3),
            "expected_h_mean_info": round(cost(n, R, tiers, mean)[0] / 3600, 3),
            "steps": table, "per_scenario_median_s": med, "per_scenario_mean_s_info": {s: round(v, 3) for s, v in mean.items()},
            "inputs": {"calib_3b.json": sha(a.calib), "calib_B_runs.tsv": sha(a.runs), "tau_3b_A3.json": sha(a.tau_a3),
                       "tau_3b.json": sha(a.tau), "plan_3b.py": sha(os.path.abspath(__file__))}}
    os.makedirs(a.out, exist_ok=True)
    p = os.path.join(a.out, "plan_3b.json")
    json.dump(plan, open(p, "w"), indent=1, sort_keys=True)
    open(p + ".sha256", "w").write("%s  plan_3b.json\n" % sha(p))
    for row in table:
        print(row)
    print("CHOSEN step %s: %d origins, R=%d, %d scenarios, %d runs, expected %.2f h (median rule), %.2f h (mean, info)" % (
        name, n, R, len(sc), plan["n_runs"], plan["expected_h_median_rule"], plan["expected_h_mean_info"]))
    print("plan_3b.json sha256", sha(p))


if __name__ == "__main__":
    main()
