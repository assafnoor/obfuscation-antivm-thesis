#!/usr/bin/env python3
"""explore_3b.py — POST-HOC exploratory descriptives (defined 17 Nov 2026 AFTER the frozen analysis was run).
Not part of the registered analysis (PREREG_3.2b §9 / A4); reported only as exploration.
  E1  slowdown r per scenario restricted to origins whose unobfuscated program needs >= 10 s (seed-1 file), to see whether
      r ~ 1 is only KLEE's fixed start-up time
  E2  replicate variability on the samples with all three seeds (all-runs file), as announced in A5
  E3  where the timeouts are (per origin)
Usage: explore_3b.py --r1 results_3b_R1.tsv --all results_3b.tsv
"""
import argparse, collections, csv, statistics

TAU = 3600.0


def q(vs, p):
    vs = sorted(vs)
    return vs[int(round((len(vs) - 1) * p))]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--r1", required=True); ap.add_argument("--all", required=True)
    a = ap.parse_args()
    r1 = list(csv.DictReader(open(a.r1), delimiter="\t"))
    E = {(x["origin"], x["scenario"]): (float(x["wall_s"]) if x["outcome"] == "solved" else TAU, x["outcome"] != "solved") for x in r1}
    orig = {o: v for (o, s), v in E.items() if s == "ORIG"}
    bins = collections.Counter()
    for o, (e, c) in orig.items():
        bins["censored" if c else ("<1s" if e < 1 else "1-10s" if e < 10 else "10-100s" if e < 100 else "100-3600s")] += 1
    print("E0 seed-1 ORIG effort bins:", dict(bins), "| min wall of any run: %.3f s" % min(float(x["wall_s"]) for x in r1))
    hard = sorted(o for o, (e, c) in orig.items() if not c and e >= 10)
    print("\nE1 origins with 10 s <= E_orig < tau: %d" % len(hard))
    print("%-9s %3s %7s %7s %7s %6s %5s" % ("scenario", "n", "r_Q1", "r_med", "r_Q3", "r<=10", "cens"))
    for s in sorted({s for (o, s) in E if s != "ORIG"}):
        vals, le, cens = [], 0, 0
        for o in hard:
            e, c = E[(o, s)]
            if c:
                cens += 1; vals.append(float("inf"))
            else:
                vals.append(e / orig[o][0]); le += e / orig[o][0] <= 10
        print("%-9s %3d %7.3g %7.3g %7.3g %6d %5d" % (s, len(vals), q(vals, .25), q(vals, .5), q(vals, .75), le, cens))
    allr = list(csv.DictReader(open(a.all), delimiter="\t"))
    by = collections.defaultdict(list)
    for x in allr:
        by[(x["origin"], x["scenario"])].append(x)
    three = [v for v in by.values() if len(v) == 3]
    solved = [v for v in three if all(x["outcome"] == "solved" for x in v)]
    rel = [(max(float(x["wall_s"]) for x in v) - min(float(x["wall_s"]) for x in v)) / statistics.median(float(x["wall_s"]) for x in v)
           for v in solved]
    big = [r for r, v in zip(rel, solved) if statistics.median(float(x["wall_s"]) for x in v) >= 10]
    print("\nE2 samples with 3 seeds: %d; outcome differs between seeds: %d; all solved: %d" % (
        len(three), sum(1 for v in three if len({x["outcome"] for x in v}) > 1), len(solved)))
    print("   relative range (max-min)/median, all solved: Q1 %.3f, median %.3f, Q3 %.3f" % (q(rel, .25), q(rel, .5), q(rel, .75)))
    print("   same, median >= 10 s (n = %d): median %.3f, Q3 %.3f" % (len(big), q(big, .5), q(big, .75)))
    print("   instructions identical across the 3 seeds: %d of %d" % (sum(1 for v in solved if len({x["instructions"] for x in v}) == 1), len(solved)))
    t = collections.Counter(x["origin"] for x in allr if x["outcome"] == "timeout")
    tr1 = collections.Counter(x["origin"] for x in r1 if x["outcome"] == "timeout")
    print("\nE3 timeouts per origin, all runs:", t.most_common(), "| seed 1:", tr1.most_common())


if __name__ == "__main__":
    main()
