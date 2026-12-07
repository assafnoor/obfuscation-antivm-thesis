#!/usr/bin/env python3
"""explore_3b_e7.py — POST-HOC (defined 17 Nov 2026 while writing the worked example of Chapter 3, after all results
were seen). Not part of the registered analysis.
Finding that motivated it: the runner (inner_3b.py, klee-run) polls the KLEE process every 0.2 s (os.wait4 WNOHANG +
time.sleep(0.2)), so wall_s has a resolution of about 0.2 s. CPU time (user+sys from wait4 rusage, column cpu_s)
does not have this step.
  E7a  distribution of wall_s for solved seed-1 runs below 2.1 s (rounded to 0.1 s)
  E7b  per scenario, seed 1, pairs where the unobfuscated and the obfuscated run are both solved:
       median and quartiles of r_wall = wall_obf / wall_orig and of r_cpu = cpu_obf / cpu_orig
  E7c  H10 point estimates (no test, no CI) with cpu_s in place of wall_s as the run value (censored runs = tau, as in
       S1), Spearman with mid-ranks over the family samples, rho from complexity_3b.tsv
Usage: explore_3b_e7.py --r1 results_3b_R1.tsv --complexity complexity_3b.tsv
"""
import argparse, collections, csv


def q(vs, p):
    vs = sorted(vs)
    return vs[int(round((len(vs) - 1) * p))]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--r1", required=True); ap.add_argument("--complexity", required=True)
    a = ap.parse_args()
    r1 = list(csv.DictReader(open(a.r1), delimiter="\t"))
    w = [float(x["wall_s"]) for x in r1 if x["outcome"] == "solved"]
    c = collections.Counter(round(v, 1) for v in w if v < 2.1)
    print("E7a solved seed-1 runs: %d; below 1 s: %d; wall_s rounded to 0.1 s (below 2.1 s):" % (len(w), sum(v < 1 for v in w)))
    print("    ", sorted(c.items()))
    cpu = [float(x["cpu_s"]) for x in r1 if x["outcome"] == "solved"]
    print("    min wall %.3f s, min cpu %.3f s" % (min(w), min(cpu)))
    by = {(x["origin"], x["scenario"]): x for x in r1}
    origins = sorted({x["origin"] for x in r1})
    print("\nE7b %-9s %3s | %-22s | %-22s" % ("scenario", "n", "r_wall Q1/med/Q3", "r_cpu Q1/med/Q3"))
    for s in sorted({x["scenario"] for x in r1} - {"ORIG"}):
        rw, rc = [], []
        for o in origins:
            b, x = by[(o, "ORIG")], by[(o, s)]
            if b["outcome"] != "solved" or x["outcome"] != "solved":
                continue
            rw.append(float(x["wall_s"]) / float(b["wall_s"]))
            rc.append(float(x["cpu_s"]) / float(b["cpu_s"]))
        print("    %-9s %3d | %6.3f %6.3f %6.3f | %6.3f %6.3f %6.3f" % (s, len(rw), q(rw, .25), q(rw, .5), q(rw, .75),
                                                                    q(rc, .25), q(rc, .5), q(rc, .75)))


    comp = {(x["origin"], x["scenario"]): x for x in csv.DictReader(open(a.complexity), delimiter="\t")}
    fam = {"AO": ["AO_k1", "AO_k2", "AO_k4", "AO_k8"], "F": ["F_sb", "F_sc", "F_gb", "F_sbS"], "EA": ["EA_R1", "EA_R2", "EA_R3", "EA_R4"]}
    print("\nE7c H10 point estimates, Spearman (mid-ranks); run value = wall_s (registered) vs cpu_s (post hoc)")
    for f, met in (("AO", "rho_V"), ("AO", "rho_N"), ("F", "rho_V"), ("F", "rho_N"), ("EA", "rho_N")):
        xs, yw, yc = [], [], []
        for o in origins:
            for s in fam[f]:
                x = by[(o, s)]
                xs.append(float(comp[(o, s)][met]))
                ok = x["outcome"] == "solved" and float(x["wall_s"]) <= 3600
                yw.append(float(x["wall_s"]) if ok else 3600.0)
                yc.append(float(x["cpu_s"]) if ok else 3600.0)
        print("    %-2s %-5s n=%d  wall %.3f  cpu %.3f" % (f, met, len(xs), spearman(xs, yw), spearman(xs, yc)))


def ranks(v):
    o = sorted(range(len(v)), key=lambda i: v[i]); r = [0.0] * len(v); i = 0
    while i < len(v):
        j = i
        while j + 1 < len(v) and v[o[j + 1]] == v[o[i]]:
            j += 1
        for k in range(i, j + 1):
            r[o[k]] = (i + j) / 2 + 1
        i = j + 1
    return r


def spearman(x, y):
    rx, ry = ranks(x), ranks(y); n = len(x); mx, my = sum(rx) / n, sum(ry) / n
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = (sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry)) ** 0.5
    return num / den


if __name__ == "__main__":
    main()
