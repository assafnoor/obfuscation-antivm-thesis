#!/usr/bin/env python3
"""Feature table for detection (PREREG_3.3 §3, §5.2).
manifest.tsv columns: key  unit  layer  scenario  c_path  target  [extra columns, e.g. level, copied as meta_<name>]
  unit     = statistical unit (origin for the synthetic layer, function for Coreutils/SQLite)
  scenario = scenario id, or NONE for the un-obfuscated sample (Tigress pass-through, dev log §3)
For each row: clang-18 -O0 -> IR (recorded command), then irfeat (names and annotation asm removed
inside irfeat; no feature reads a name).  Output CSV: key,unit,layer,scenario,AO,F,EA,SP,<features>.
usage: build_features.py <irfeat> <manifest.tsv> <out.csv> [--jobs N] [--keep-ll DIR]
"""
import csv, json, os, subprocess, sys, tempfile
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labels33

CLANG = ["clang-18", "-S", "-emit-llvm", "-O0", "-Xclang", "-disable-O0-optnone", "-D__malloc__(...)=__malloc__", "-w"]
# feature list v1 (dev log §5): everything irfeat prints except this module-level bookkeeping value
NOT_FEATURES = {"annot_asm_removed_module"}

def one(args):
    irfeat, row, keep = args
    with tempfile.TemporaryDirectory() as td:
        ll = os.path.join(keep, row["key"] + ".ll") if keep else os.path.join(td, "x.ll")
        p = subprocess.run(CLANG + [row["c_path"], "-o", ll], capture_output=True, text=True)
        if p.returncode != 0:
            return row, None, "clang: " + p.stderr[-300:]
        q = subprocess.run([irfeat, ll, row["target"]], capture_output=True, text=True)
        if q.returncode != 0:
            return row, None, "irfeat: " + q.stderr[-300:]
        return row, json.loads(q.stdout), None

def main():
    irfeat, man, out = sys.argv[1], sys.argv[2], sys.argv[3]
    jobs = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else 2
    keep = sys.argv[sys.argv.index("--keep-ll") + 1] if "--keep-ll" in sys.argv else None
    if keep: os.makedirs(keep, exist_ok=True)
    rows = list(csv.DictReader(open(man), delimiter="\t"))
    with Pool(jobs) as P:
        res = P.map(one, [(irfeat, r, keep) for r in rows], chunksize=4)
    fails = [(r["key"], e) for r, f, e in res if f is None]
    names = None
    with open(out, "w", newline="") as fh:
        w = None
        for r, f, e in res:
            if f is None: continue
            lab = labels33.labels(r["scenario"])
            feats = {k: v for k, v in f.items() if k not in NOT_FEATURES}
            if names is None:
                names = list(feats)
                extra = [c for c in r if c not in ("key", "unit", "layer", "scenario", "c_path", "target")]
                w = csv.writer(fh); w.writerow(["key", "unit", "layer", "scenario", *["meta_" + c for c in extra],
                                                "in_analysis", *labels33.FAMILIES, *names])
            assert list(feats) == names
            ina = int(lab is not None and (r["scenario"] == "NONE" or r["scenario"] in labels33.GRID))
            w.writerow([r["key"], r["unit"], r["layer"], r["scenario"], *[r[c] for c in extra], ina,
                        *[(int(fam in lab) if lab is not None else "") for fam in labels33.FAMILIES], *[feats[k] for k in names]])
    print(json.dumps({"rows": len(rows), "ok": len(rows) - len(fails), "failed": len(fails), "first_failures": fails[:3],
                      "n_features": len(names or [])}))
    sys.exit(1 if fails else 0)

if __name__ == "__main__":
    main()
