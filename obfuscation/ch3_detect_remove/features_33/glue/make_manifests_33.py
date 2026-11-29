#!/usr/bin/env python3
"""Feature manifests for steps 5-6 of PREREG_3.3 (Т2.12, Т3).  Glue only: no methodological parameter.
Reads the release INDEX.csv files (status 'ok' only), the dataset metadata (complexity level; descriptive) and
writes one manifest per layer for build_features.py.  Paths start with @ROOT@ (replaced on the machine that runs
the features).  Real-layer rows point to a wrapper @ROOT@/work/wrap/<key>.c that includes gcc_compat.h and the
real file (Т3.1); the included file is listed in wrap_<layer>.tsv.
  pilot / confirm : every sample of the run (33 recipes) + one NONE row per origin (Tigress pass-through, Т2.1)
  coreutils       : every 'ok' sample (15 recipes, 56 functions) + one NONE row per function (pass-through of merged.c)
  sqlite          : every 'ok' sample (15 recipes, 60 functions) + one NONE row per function
usage: make_manifests_33.py <release_dir> <meta_dir> <pt_dir> <out_dir>
  release_dir : folder with dobf-outputs-{synthetic,coreutils,sqlite}-1.0.0/ (extracted)
  meta_dir    : folder with dobf_meta/samples/{synthetic,coreutils}/<id>/meta.json and lrg/dobf_meta/samples/large/
  pt_dir      : extracted pt_33.tgz (only used to check that every NONE file exists)
"""
import csv, json, os, sys

COLS = ["key", "unit", "layer", "scenario", "c_path", "target", "level", "sample_id"]


def level(meta_dir, kind, sid):
    sub = {"synthetic": "dobf_meta/samples/synthetic", "coreutils": "dobf_meta/samples/coreutils",
           "sqlite": "lrg/dobf_meta/samples/large"}[kind]
    p = os.path.join(meta_dir, sub, sid, "meta.json")
    if not os.path.exists(p):
        return "NA"
    m = json.load(open(p))
    return ((m.get("complexity") or {}).get("level")) or "NA"


def write(rows, path):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n"); w.writerow(COLS)
        for r in rows: w.writerow([r[c] for c in COLS])


def main():
    rel, meta, pt, out = sys.argv[1:5]
    os.makedirs(out, exist_ok=True)
    report = {}
    # ---- synthetic: pilot and confirm
    S = "dobf-outputs-synthetic-1.0.0"
    idx = list(csv.DictReader(open(os.path.join(rel, S, "INDEX.csv"))))
    for run in ("pilot", "confirm"):
        rows, origins = [], set()
        for r in sorted((x for x in idx if x["run"] == run and x["status"] == "ok"), key=lambda x: x["run_dir"]):
            o = r["run_dir"].split("__")[0]; origins.add(o)
            rows.append({"key": r["run_dir"], "unit": o, "layer": run, "scenario": r["scenario_id"],
                         "c_path": f"@ROOT@/data/release/{S}/samples/{r['sample_id']}/obfuscated.c", "target": "SECRET_1",
                         "level": level(meta, "synthetic", r["sample_id"]), "sample_id": r["sample_id"]})
        for o in sorted(origins):
            assert os.path.exists(os.path.join(pt, "synthetic", o, "passthrough.c")), o
            rows.append({"key": f"{o}__NONE", "unit": o, "layer": run, "scenario": "NONE",
                         "c_path": f"@ROOT@/data/pt_all/synthetic/{o}/passthrough.c", "target": "SECRET_1",
                         "level": "NA", "sample_id": "NA"})
        write(rows, os.path.join(out, f"features_{run}.tsv"))
        report[run] = {"rows": len(rows), "origins": len(origins)}
    # ---- real layers
    for layer, A in (("coreutils", "dobf-outputs-coreutils-1.0.0"), ("sqlite", "dobf-outputs-sqlite-1.0.0")):
        idx = list(csv.DictReader(open(os.path.join(rel, A, "INDEX.csv"))))
        rows, wraps, funcs = [], [], set()
        for r in sorted((x for x in idx if x["status"] == "ok"), key=lambda x: x["run_dir"]):
            prog = r.get("program", "sqlite3"); fn = r["function"]; funcs.add((prog, fn))
            rows.append({"key": r["run_dir"], "unit": f"{prog}:{fn}", "layer": layer, "scenario": r["scenario_id"],
                         "c_path": f"@ROOT@/work/wrap/{r['run_dir']}.c", "target": fn,
                         "level": level(meta, layer, r["sample_id"]), "sample_id": r["sample_id"]})
            wraps.append((r["run_dir"], f"@ROOT@/data/release/{A}/samples/{r['sample_id']}/obfuscated.c", r["sample_id"]))
        for prog, fn in sorted(funcs):
            ptf = f"coreutils/{prog}/passthrough.c" if layer == "coreutils" else "sqlite/sqlite3/passthrough.c"
            assert os.path.exists(os.path.join(pt, ptf)), ptf
            key = f"{prog}__{fn}__NONE" if layer == "coreutils" else f"sqlite3__sqlite3__{fn}__NONE"
            rows.append({"key": key, "unit": f"{prog}:{fn}", "layer": layer, "scenario": "NONE",
                         "c_path": f"@ROOT@/work/wrap/{key}.c", "target": fn, "level": "NA", "sample_id": "NA"})
            wraps.append((key, f"@ROOT@/data/pt_all/{ptf}", "NA"))
        write(rows, os.path.join(out, f"features_{layer}.tsv"))
        with open(os.path.join(out, f"wrap_{layer}.tsv"), "w", newline="") as fh:
            w = csv.writer(fh, delimiter="\t", lineterminator="\n"); w.writerow(["key", "include", "sample_id"]); w.writerows(wraps)
        report[layer] = {"rows": len(rows), "functions": len(funcs)}
    json.dump(report, open(os.path.join(out, "manifests_summary.json"), "w"), indent=1)
    print(json.dumps(report))


if __name__ == "__main__":
    main()
