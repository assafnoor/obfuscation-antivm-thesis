#!/usr/bin/env python3
"""Removal check on the demo samples (development only; PREREG_3.3 §7: every removal method must keep
m1 = 100 % on the 216 demo samples).  For each sample and each arm:
  oracle : pipeline33 with the true labels
  all    : pipeline33 with all four steps (behaviour under any detection error)
  o2     : opt-18 -O2 on the -O0 IR (baseline)
records m1, and V_IR / n_instr of the target after normalisation N, with references N(PT) (pipeline arms)
and N(O2(PT)) (O2 arm).  usage: removal_demo.py <manifest_demo.tsv> <out.tsv> [--jobs 2]
"""
import csv, json, os, subprocess, sys, tempfile
from multiprocessing import Pool
sys.path.insert(0, "/home/claude/dev33/det"); import labels33
TOOLS, GAMBA = "/home/claude/dev33", "/home/claude/tools/GAMBA/src"
N = "mem2reg,instcombine<no-verify-fixpoint>,simplifycfg,dce"
CLANG = ["clang-18", "-S", "-emit-llvm", "-O0", "-Xclang", "-disable-O0-optnone", "-D__malloc__(...)=__malloc__", "-w"]
DEMO = "/home/claude/data/demo/samples_demo"

def vi(ll):
    x = json.loads(subprocess.run([f"{TOOLS}/irfeat", ll, "SECRET_1"], capture_output=True, text=True, check=True).stdout)
    return int(x["v_ir"]), int(x["n_instr"])

def norm(src, dst, pre=None):
    if pre:
        subprocess.run(["opt-18", pre, "-S", src, "-o", dst + ".pre.ll"], check=True, capture_output=True); src = dst + ".pre.ll"
    subprocess.run(["opt-18", f"-passes={N}", "-S", src, "-o", dst], check=True, capture_output=True)

def m1(orig_c, ll):
    r = subprocess.run([sys.executable, f"{TOOLS}/src/m1check.py", orig_c, ll, "--cache", "/home/claude/work/m1cache"], capture_output=True, text=True)
    return json.loads(r.stdout)["m1"] if r.stdout.strip() else False

def one(row):
    key, unit, sc, c = row["key"], row["unit"], row["scenario"], row["c_path"]
    lab = labels33.labels(sc)
    orig_c = f"{DEMO}/{unit}__F_sb/original.c"
    out = {"key": key, "unit": unit, "scenario": sc}
    with tempfile.TemporaryDirectory() as td:
        o0 = f"{td}/o0.ll"; subprocess.run(CLANG + [c, "-o", o0], check=True, capture_output=True)
        for arm, labs in (("oracle", ",".join(sorted(lab or []))), ("all", "AO,EA,F,SP")):
            o = f"{td}/{arm}.ll"
            r = subprocess.run([sys.executable, f"{TOOLS}/src/pipeline33.py", TOOLS, GAMBA, o0, "SECRET_1", labs, o], capture_output=True, text=True)
            if r.returncode != 0:
                out[arm] = {"error": r.stderr[-300:]}; continue
            st = json.loads(r.stdout); n = f"{td}/{arm}.n.ll"; norm(o, n)
            out[arm] = {"m1": m1(orig_c, o), "v_i": vi(n), "seconds": st["seconds"],
                        "steps": {k: v for k, v in st.items() if isinstance(v, dict)}}
        o2 = f"{td}/o2.ll"; subprocess.run(["opt-18", "-O2", "-S", o0, "-o", o2], check=True, capture_output=True)
        n = f"{td}/o2.n.ll"; norm(o2, n)
        out["o2"] = {"m1": m1(orig_c, o2), "v_i": vi(n)}
    return out

if __name__ == "__main__":
    man, outp = sys.argv[1], sys.argv[2]
    jobs = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else 2
    rows = [r for r in csv.DictReader(open(man), delimiter="\t") if r["scenario"] != "NONE"]
    with Pool(jobs) as P, open(outp, "w") as fh:
        for res in P.imap_unordered(one, rows):
            fh.write(json.dumps(res) + "\n"); fh.flush()
