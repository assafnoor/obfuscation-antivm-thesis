#!/usr/bin/env python3
"""Removal manifests for step 7 of PREREG_3.3 (Т2.11, Т2.12).  Glue only: no methodological parameter.
  removal_confirm.tsv   : every confirm sample (5,940); labels_pred = the frozen RF prediction (pred_confirm.csv)
                          -> arms pred, oracle, o2 (H14–H17)
  removal_pilot.tsv     : every pilot sample (5,280); labels_pred = NA (no pred arm: in-sample, Т2.12)
                          -> arms oracle, o2 (descriptive second evaluation)
  removal_stability.tsv : the EA samples (12 recipes with EA) of 30 confirm origins drawn with
                          random.Random(20261123).sample(sorted(origins), 30) (Т2.11) -> arm pred, run again
Paths start with @DATA@ (= features_33/data on Kali: release/ and pt_all/ unpacked by run_features_33).
usage: make_removal_manifests_33.py <synthetic_release_dir> <pred_confirm.csv> <labels33.py dir> <out_dir>
"""
import csv, os, random, sys

COLS = ["key", "unit", "scenario", "obf_c", "orig_c", "pt_c", "target", "labels_pred"]
FAM = ("AO", "F", "EA", "SP")


def main():
    rel, predp, ldir, out = sys.argv[1:5]
    sys.path.insert(0, ldir); import labels33
    os.makedirs(out, exist_ok=True)
    S = os.path.basename(os.path.normpath(rel))
    idx = [r for r in csv.DictReader(open(os.path.join(rel, "INDEX.csv"))) if r["status"] == "ok"]
    pred = {r["key"]: ",".join(f for f in FAM if r["rf_" + f] == "1") for r in csv.DictReader(open(predp))}

    def row(r, lp):
        o = r["run_dir"].split("__")[0]
        return {"key": r["run_dir"], "unit": o, "scenario": r["scenario_id"],
                "obf_c": f"@DATA@/release/{S}/samples/{r['sample_id']}/obfuscated.c",
                "orig_c": f"@DATA@/release/{S}/sources/{r['source_id']}/gen.c",
                "pt_c": f"@DATA@/pt_all/synthetic/{o}/passthrough.c", "target": "SECRET_1", "labels_pred": lp}

    def write(rows, name):
        with open(os.path.join(out, name), "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=COLS, delimiter="\t", lineterminator="\n"); w.writeheader(); w.writerows(rows)
        return len(rows)

    conf = sorted((x for x in idx if x["run"] == "confirm"), key=lambda x: x["run_dir"])
    missing = [r["run_dir"] for r in conf if r["run_dir"] not in pred]
    if missing: sys.exit(f"no prediction for {len(missing)} confirm samples, e.g. {missing[:3]}")
    n_c = write([row(r, pred[r["run_dir"]]) for r in conf], "removal_confirm.tsv")
    n_p = write([row(r, "NA") for r in sorted((x for x in idx if x["run"] == "pilot"), key=lambda x: x["run_dir"])], "removal_pilot.tsv")
    origins = sorted({r["run_dir"].split("__")[0] for r in conf})
    pick = sorted(random.Random(20261123).sample(origins, 30))
    stab = [row(r, pred[r["run_dir"]]) for r in conf
            if r["run_dir"].split("__")[0] in pick and "EA" in (labels33.labels(r["scenario_id"]) or set())]
    n_s = write(stab, "removal_stability.tsv")
    open(os.path.join(out, "stability_origins.txt"), "w").write("\n".join(pick) + "\n")
    print({"confirm": n_c, "pilot": n_p, "stability": n_s, "confirm_origins": len(origins), "stability_origins": len(pick)})


if __name__ == "__main__":
    main()
