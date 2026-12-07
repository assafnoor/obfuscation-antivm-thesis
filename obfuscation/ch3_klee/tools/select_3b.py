#!/usr/bin/env python3
"""select_3b.py — PREREG_3.2b §8 draw with A2 (files from release 1.0.0) and A3 (cells O1/b1, O1/b3). Writes selection_3b.json.

Draw (§8, unchanged): for each cell "layer x BoolSize" of the confirmatory origins, in the order O1/b1, O1/b3, O2/b1, O2/b3,
O3/b1, O3/b3: sort by source_id, shuffle with ONE random.Random(20261102); take the first n/2 of each cell.
A3: only O1/b1 and O1/b3 are used (they are the first two cells, so their shuffles are exactly the registered ones).
For every selected sample the release file and its MANIFEST sha256 are listed (A2.2 start condition is checked again
on Kali before compiling).
Usage: select_3b.py --plan plan_3b.json --origins confirm_origins.txt --index samples.csv --meta-dir .../synthetic
                    --manifest MANIFEST.sha256 --release-index INDEX.csv --out DIR
"""
import argparse, csv, hashlib, json, os, random

CELLS = ["O1/b1", "O1/b3", "O2/b1", "O2/b3", "O3/b1", "O3/b3"]


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    for k in ("plan", "origins", "index", "meta_dir", "manifest", "release_index", "out"):
        ap.add_argument("--" + k.replace("_", "-"), dest=k, required=True)
    a = ap.parse_args()
    plan = json.load(open(a.plan))
    cell_of = {}
    for line in open(a.origins):
        p = line.split()
        if len(p) == 3:
            cell_of[p[1]] = p[2]
    idx = [r for r in csv.DictReader(open(a.index)) if r["run"] == "confirm"]
    src_of = {}
    for r in idx:
        src_of.setdefault(r["run_dir"].split("__")[0], set()).add(r["source_id"])
    assert all(len(v) == 1 for v in src_of.values()) and set(src_of) == set(cell_of)
    src_of = {o: next(iter(v)) for o, v in src_of.items()}
    rng = random.Random(20261102)
    shuffled = {}
    for c in CELLS:
        lst = sorted((o for o in cell_of if cell_of[o] == c), key=lambda o: src_of[o])
        rng.shuffle(lst)
        shuffled[c] = lst
    k = plan["n_per_cell"]
    chosen = [(c, o) for c in plan["cells"] for o in shuffled[c][:k]]
    man = {}
    for line in open(a.manifest):
        h, p = line.rstrip("\n").split("  ", 1); man[p] = h
    rel = {r["sample_id"]: r for r in csv.DictReader(open(a.release_index))}
    by_rd = {r["run_dir"]: r for r in idx}
    origins, samples = [], []
    for c, o in chosen:
        sid = src_of[o]
        g = "sources/%s/gen.c" % sid
        m0 = json.load(open(os.path.join(a.meta_dir, by_rd["%s__AO_k2" % o]["sample_id"], "meta.json")))
        assert man[g] == m0["source"]["sha256"]
        origins.append({"origin": o, "source_id": sid, "cell": c, "gen_c": g, "gen_c_sha256": man[g],
                        "rank_in_shuffled_cell": shuffled[c].index(o)})
        for s in plan["scenarios"]:
            if s == "ORIG":
                samples.append({"origin": o, "scenario": "ORIG", "sample_id": None, "file": g, "sha256": man[g]})
                continue
            r = by_rd["%s__%s" % (o, s)]
            f = "samples/%s/obfuscated.c" % r["sample_id"]
            m = json.load(open(os.path.join(a.meta_dir, r["sample_id"], "meta.json")))
            assert m["status"] == "ok" and rel[r["sample_id"]]["status"] == "ok" and m["source"]["sha256"] == man[g]
            samples.append({"origin": o, "scenario": s, "scenario_id_meta": r["scenario_id"], "sample_id": r["sample_id"],
                            "file": f, "sha256": man[f]})
    out = {"rule": "PREREG_3.2b §8 draw, A2 (release files), A3 (O1 cells only)", "seed": 20261102,
           "cells_order": CELLS, "shuffled_cells": shuffled, "n_per_cell": k, "origins": origins, "samples": samples,
           "n_origins": len(origins), "n_samples": len(samples), "release_asset": "dobf-outputs-synthetic-1.0.0.tar.zst",
           "release_asset_sha256": "2890adff43c73c8d09c0c4ed232e517975c57e156ba2f114fbcabd821fbc4ab3",
           "inputs": {"plan_3b.json": sha(a.plan), "confirm_origins.txt": sha(a.origins), "samples.csv": sha(a.index),
                      "MANIFEST.sha256": sha(a.manifest), "INDEX.csv": sha(a.release_index),
                      "select_3b.py": sha(os.path.abspath(__file__))}}
    os.makedirs(a.out, exist_ok=True)
    p = os.path.join(a.out, "selection_3b.json")
    json.dump(out, open(p, "w"), indent=1, sort_keys=True)
    open(p + ".sha256", "w").write("%s  selection_3b.json\n" % sha(p))
    print("origins %d, samples %d; selection_3b.json sha256 %s" % (len(origins), len(samples), sha(p)))


if __name__ == "__main__":
    main()
