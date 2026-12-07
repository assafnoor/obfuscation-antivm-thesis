#!/usr/bin/env python3
"""Removal runner (PREREG_3.3 §6; Т2 draft in the dev log).  One JSON line per sample, resumable.

  removal33.py <config.json> <manifest.tsv> <out.jsonl> [--jobs N] [--arms pred,oracle,o2,all]

config.json: {"tools": dir with irfeat/deflat/eatool/aoprune/spinline and src/, "gamba": GAMBA src dir,
              "m1cache": dir}
manifest.tsv columns: key unit scenario obf_c orig_c pt_c target labels_pred
  orig_c  = the program whose outputs define correct behaviour (m1) — gen.c / original.c
  pt_c    = Tigress pass-through of the same source (reference structure, dev log §3)
  labels_pred = predicted families "AO,F" ("" = none; "NA" = no prediction -> arm skipped)
Arms:
  pred   : pipeline33 with labels_pred              (the detection-guided pipeline, H14–H17)
  oracle : pipeline33 with the true labels          (separates detection errors from removal errors)
  o2     : opt-18 -O2 on the -O0 IR                 (baseline)
  all    : pipeline33 with all four steps           (demo safety check only)
  If pred == oracle labels the oracle result is reused (identical computation).
Per arm: m1 (m1check: 10 fixed + 100 random inputs), and after normalisation
N = mem2reg,instcombine<no-verify-fixpoint>,simplifycfg,dce: v_ir, n_instr and the CFG;
  m2 = v_ir == v_ir(reference),  m3 = n_instr / n_instr(reference),  m4 = 1 - delta/(|G1|+|G2|) (m4.py)
  reference = N(PT) for pipeline arms, N(O2(PT)) for the o2 arm (dev log §4).
"""
import csv, json, os, subprocess, sys, tempfile, time
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
CLANG = ["clang-18", "-S", "-emit-llvm", "-O0", "-Xclang", "-disable-O0-optnone", "-D__malloc__(...)=__malloc__", "-w"]
N = "mem2reg,instcombine<no-verify-fixpoint>,simplifycfg,dce"
T_PIPE = 1500          # s, hard cap per pipeline run (τ_EA = 300 and the AO runs, 100 s each, are inside)
FAM = ("AO", "F", "EA", "SP")
CFG = {}


def true_labels(scenario):
    import importlib.util
    spec = importlib.util.spec_from_file_location("labels33", os.path.join(CFG["tools"], "det", "labels33.py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    lab = m.labels(scenario)
    return None if lab is None else sorted(lab)


def structure(ll, target, td, tag, pre=None):
    src = ll
    if pre:
        src = os.path.join(td, tag + ".pre.ll")
        subprocess.run(["opt-18", pre, "-S", ll, "-o", src], check=True, capture_output=True)
    n = os.path.join(td, tag + ".n.ll")
    subprocess.run(["opt-18", f"-passes={N}", "-S", src, "-o", n], check=True, capture_output=True)
    cfg = os.path.join(td, tag + ".cfg")
    x = json.loads(subprocess.run([os.path.join(CFG["tools"], "irfeat"), n, target, "--cfg-out", cfg],
                                  capture_output=True, text=True, check=True).stdout)
    return {"v_ir": int(x["v_ir"]), "n_instr": int(x["n_instr"]), "cfg": open(cfg).read()}


def m4(cfg_a, cfg_b, td):
    a, b = os.path.join(td, "a.cfg"), os.path.join(td, "b.cfg")
    open(a, "w").write(cfg_a); open(b, "w").write(cfg_b)
    return json.loads(subprocess.run([sys.executable, os.path.join(HERE, "m4.py"), a, b], capture_output=True, text=True, check=True).stdout)["sim"]


def m1(orig_c, ll):
    r = subprocess.run([sys.executable, os.path.join(HERE, "m1check.py"), orig_c, ll, "--cache", CFG["m1cache"]],
                       capture_output=True, text=True)
    try: return json.loads(r.stdout)
    except Exception: return {"m1": False, "reason": "m1check_error", "stderr": r.stderr[-300:]}


def refs(row, td):
    pt = os.path.join(td, "pt.ll")
    subprocess.run(CLANG + [row["pt_c"], "-o", pt], check=True, capture_output=True)
    return {"pt": structure(pt, row["target"], td, "pt"), "pt_o2": structure(pt, row["target"], td, "pto2", "-O2")}


def one(row):
    t0 = time.monotonic()
    out = {"key": row["key"], "unit": row["unit"], "scenario": row["scenario"], "labels_true": true_labels(row["scenario"]),
           "labels_pred": None if row["labels_pred"] == "NA" else sorted(x for x in row["labels_pred"].split(",") if x)}
    arms = CFG["arms"]
    try:
        with tempfile.TemporaryDirectory() as td:
            R = refs(row, td)
            out["ref"] = {k: {"v_ir": v["v_ir"], "n_instr": v["n_instr"]} for k, v in R.items()}
            o0 = os.path.join(td, "o0.ll")
            subprocess.run(CLANG + [row["obf_c"], "-o", o0], check=True, capture_output=True)
            plan = []
            if "pred" in arms and out["labels_pred"] is not None: plan.append(("pred", out["labels_pred"]))
            if "oracle" in arms and out["labels_true"] is not None: plan.append(("oracle", out["labels_true"]))
            if "all" in arms: plan.append(("all", list(FAM)))
            done = {}
            for arm, labs in plan:
                key = ",".join(labs)
                if key in done:
                    out[arm] = dict(out[done[key]], reused_from=done[key]); continue
                res = os.path.join(td, arm + ".ll")
                t = time.monotonic()
                try:
                    r = subprocess.run([sys.executable, os.path.join(HERE, "pipeline33.py"), CFG["tools"], CFG["gamba"], o0,
                                        row["target"], key, res], capture_output=True, text=True, timeout=T_PIPE)
                    if r.returncode != 0: raise RuntimeError(r.stderr[-400:])
                    steps = json.loads(r.stdout.strip().splitlines()[-1])
                    s = structure(res, row["target"], td, arm)
                    mm = m1(row["orig_c"], res)
                    out[arm] = {"labels": labs, "m1": mm.get("m1", False), "m1_mismatches": mm.get("mismatches"),
                                "v_ir": s["v_ir"], "n_instr": s["n_instr"],
                                "m2": s["v_ir"] == R["pt"]["v_ir"], "m3": s["n_instr"] / R["pt"]["n_instr"],
                                "m4": m4(s["cfg"], R["pt"]["cfg"], td), "seconds": round(time.monotonic() - t, 1),
                                "steps": {k: v for k, v in steps.items() if isinstance(v, dict)}}
                except subprocess.TimeoutExpired:
                    out[arm] = {"labels": labs, "error": "timeout", "m1": False, "m2": False, "m3": None, "m4": None}
                except Exception as e:
                    out[arm] = {"labels": labs, "error": str(e)[-400:], "m1": False, "m2": False, "m3": None, "m4": None}
                done[key] = arm
            if "o2" in arms:
                o2 = os.path.join(td, "o2.ll")
                subprocess.run(["opt-18", "-O2", "-S", o0, "-o", o2], check=True, capture_output=True)
                s = structure(o2, row["target"], td, "o2"); mm = m1(row["orig_c"], o2)
                out["o2"] = {"m1": mm.get("m1", False), "v_ir": s["v_ir"], "n_instr": s["n_instr"],
                             "m2": s["v_ir"] == R["pt_o2"]["v_ir"], "m3": s["n_instr"] / R["pt_o2"]["n_instr"],
                             "m4": m4(s["cfg"], R["pt_o2"]["cfg"], td)}
    except Exception as e:
        out["fatal"] = str(e)[-400:]
    out["seconds"] = round(time.monotonic() - t0, 1)
    return out


def init(cfg):
    CFG.update(cfg)


def main():
    cfg = json.load(open(sys.argv[1])); man, outp = sys.argv[2], sys.argv[3]
    jobs = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else 2
    cfg["arms"] = (sys.argv[sys.argv.index("--arms") + 1] if "--arms" in sys.argv else "pred,oracle,o2").split(",")
    rows = list(csv.DictReader(open(man), delimiter="\t"))
    done = set()
    if os.path.exists(outp):
        for l in open(outp):
            try: done.add(json.loads(l)["key"])
            except Exception: pass
    todo = [r for r in rows if r["key"] not in done]
    print(f"{len(rows)} rows, {len(done)} done, {len(todo)} to do", file=sys.stderr, flush=True)
    with Pool(jobs, initializer=init, initargs=(cfg,)) as P, open(outp, "a") as fh:
        for k, res in enumerate(P.imap_unordered(one, todo), 1):
            fh.write(json.dumps(res) + "\n"); fh.flush()
            if k % 10 == 0: print(f"{k}/{len(todo)}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
