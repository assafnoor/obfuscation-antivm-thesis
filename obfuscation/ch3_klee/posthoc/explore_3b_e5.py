#!/usr/bin/env python3
"""explore_3b_e5.py — POST-HOC exploratory descriptives (defined 17 Nov 2026, while writing Chapter 3,
AFTER the frozen analysis was run and its results were seen). Not part of the registered analysis.
  E5  per scenario, seed-1 file: median ratio of SolverQueries (`queries`) obfuscated / unobfuscated over the
      origins whose unobfuscated program is solved and whose obfuscated sample is solved (to check the reading
      "AO/F/SP add concrete execution, not new solver work"); and the same for the cache-inclusive `queries_incl_cache`
  E6  bookkeeping: total KLEE wall time over all finished runs; first/last order index in each file
Usage: explore_3b_e5.py --r1 results_3b_R1.tsv --all results_3b.tsv
"""
import argparse, csv, statistics


def q(vs, p):
    vs = sorted(vs)
    return vs[int(round((len(vs) - 1) * p))]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--r1", required=True); ap.add_argument("--all", required=True)
    a = ap.parse_args()
    r1 = list(csv.DictReader(open(a.r1), delimiter="\t"))
    by = {(x["origin"], x["scenario"]): x for x in r1}
    origins = sorted({x["origin"] for x in r1})
    scen = sorted({x["scenario"] for x in r1} - {"ORIG"})
    print("E5 seed 1: ratio obf/orig of SolverQueries (`queries`) and of cache-inclusive queries, both runs solved")
    print("%-9s %3s %8s %8s %8s | %8s %8s %8s | %s" % ("scenario", "n", "sq_Q1", "sq_med", "sq_Q3", "qc_Q1", "qc_med", "qc_Q3", "sq_equal"))
    orig_q = [int(by[(o, "ORIG")]["queries"]) for o in origins if by[(o, "ORIG")]["outcome"] == "solved"]
    print("ORIG SolverQueries (solved, n=%d): Q1 %d, median %d, Q3 %d, max %d" % (
        len(orig_q), q(orig_q, .25), q(orig_q, .5), q(orig_q, .75), max(orig_q)))
    for s in scen:
        sq, qc = [], []
        for o in origins:
            b, x = by[(o, "ORIG")], by[(o, s)]
            if b["outcome"] != "solved" or x["outcome"] != "solved":
                continue
            sq.append(int(x["queries"]) / int(b["queries"]))
            qc.append(int(x["queries_incl_cache"]) / int(b["queries_incl_cache"]))
        print("%-9s %3d %8.3g %8.3g %8.3g | %8.3g %8.3g %8.3g | %d" % (s, len(sq), q(sq, .25), q(sq, .5), q(sq, .75),
                                                               q(qc, .25), q(qc, .5), q(qc, .75), sum(1 for v in sq if v == 1)))
    allr = list(csv.DictReader(open(a.all), delimiter="\t"))
    tot = sum(float(x["wall_s"]) for x in allr if x["wall_s"])
    print("\nE6 runs %d; total KLEE wall time %.1f h (sum over runs; J = 2 in parallel)" % (len(allr), tot / 3600))
    to = [float(x["wall_s"]) for x in allr if x["outcome"] == "timeout"]
    print("   timeout runs %d: their wall time %.1f h (%.1f %% of the total); min %.1f s, max %.1f s" % (
        len(to), sum(to) / 3600, 100 * sum(to) / tot, min(to), max(to)))
    so = [float(x["wall_s"]) for x in allr if x["outcome"] == "solved"]
    print("   solved runs %d: their wall time %.1f h; longest solved %.1f s" % (len(so), sum(so) / 3600, max(so)))
    o1 = [x for x in r1 if x["scenario"] == "ORIG" and x["outcome"] != "solved"]
    print("   seed-1 ORIG not solved:", [(x["origin"], x["outcome"]) for x in o1])


if __name__ == "__main__":
    main()
