#!/usr/bin/env python3
"""A2 evidence (PREREG_3.2b): are the synthetic files of dataset release 1.0.0 the registered confirmatory/demo samples?

Inputs (all read-only):
  --release   unpacked dobf-outputs-synthetic-1.0.0/ (MANIFEST.sha256, INDEX.csv, sources/, samples/)
  --index     dobf_meta/index/samples.csv            (dobf_meta_25oct_part1_base.zip)
  --meta      dobf_meta/samples/synthetic/            (dobf_meta_25oct_part3_confirm.zip; demo meta only if present)
  --registered confirm_origins.sha256                 (pkg_24oct.zip, sha256 63c3844a…)
  --demo      samples_demo/ unpacked from samples_demo.tgz (optional)
Checks for every confirmatory sample: file sha256 = MANIFEST; gen.c = registered list = meta source.sha256;
metrics chain (V, N, E, N_H after every step) = meta; no metrics file beyond the chain; INDEX status/run_dir;
for Split samples, number of new functions = meta. For the demo samples: release files = samples_demo.tgz files.
"""
import argparse, csv, hashlib, json, os, sys
from collections import Counter


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    for k in ("release", "index", "meta", "registered"):
        ap.add_argument("--" + k, required=True)
    ap.add_argument("--demo")
    a = ap.parse_args()
    R = a.release
    man = {}
    for line in open(os.path.join(R, "MANIFEST.sha256")):
        h, p = line.rstrip("\n").split("  ", 1); man[p] = h
    reg = {}
    for line in open(a.registered):
        h, p = line.split(); reg[p.split("/")[1]] = h
    rel_idx = {r["sample_id"]: r for r in csv.DictReader(open(os.path.join(R, "INDEX.csv")))}
    idx = list(csv.DictReader(open(a.index)))
    c = Counter(); files_checked = 0; bad_files = []
    for r in (x for x in idx if x["run"] == "confirm"):
        sid = r["sample_id"]; origin = r["run_dir"].split("__")[0]; c["confirm samples"] += 1
        m = json.load(open(os.path.join(a.meta, sid, "meta.json")))
        sd = os.path.join(R, "samples", sid); g = os.path.join(R, "sources", r["source_id"], "gen.c")
        for p in [g] + [os.path.join(sd, f) for f in sorted(os.listdir(sd)) if os.path.isfile(os.path.join(sd, f))] + \
                 ([os.path.join(sd, "pass2", f) for f in sorted(os.listdir(os.path.join(sd, "pass2")))] if os.path.isdir(os.path.join(sd, "pass2")) else []):
            files_checked += 1
            if man.get(os.path.relpath(p, R)) != sha(p):
                bad_files.append(os.path.relpath(p, R))
        gs = sha(g)
        c["gen.c = registered list"] += gs == reg.get(origin)
        c["gen.c = meta source.sha256"] += gs == m["source"]["sha256"]
        c["obfuscated.c present"] += os.path.exists(os.path.join(sd, "obfuscated.c"))
        ok = True
        for st in m["metrics"]["chain"]:
            d = json.load(open(os.path.join(sd, f"metrics_s{st['step']}.json")))
            mc = [e for e in d if e.get("metric") == "McCabe" and e.get("name") == st["function"]]
            hs = [e for e in d if e.get("metric") == "Halstead" and e.get("name") == st["function"]]
            got = (mc[0]["value"], mc[0]["N"], mc[0]["E"], hs[0]["N"]) if len(mc) == 1 and len(hs) == 1 else None
            ok &= got == (st["V"], st["N"], st["E"], st["N_H"])
        ok &= not os.path.exists(os.path.join(sd, f"metrics_s{len(m['metrics']['chain'])}.json"))
        c["metrics chain = meta"] += ok
        c["meta status ok"] += m["status"] == "ok"
        ri = rel_idx.get(sid)
        c["INDEX: run_dir equal"] += bool(ri) and ri["run_dir"] == r["run_dir"]
        c["INDEX: status ok"] += bool(ri) and ri["status"] == "ok"
        if "SP" in r["scenario_id"]:
            c["Split samples"] += 1
            nf = os.path.join(sd, "new_functions.txt")
            c["Split: n_new = meta"] += os.path.exists(nf) and len(open(nf).read().split()) == len(m["metrics"]["program"]["functions"]) - 1
    lines = ["A2 evidence: dataset release 1.0.0 vs the registered confirmatory samples", f"python {sys.version.split()[0]}",
             f"release folder: {R}", f"MANIFEST.sha256 sha256 {sha(os.path.join(R, 'MANIFEST.sha256'))}",
             f"files checked against MANIFEST: {files_checked}, mismatches: {len(bad_files)}"]
    lines += [f"{k}: {v}" for k, v in c.items()]
    if a.demo:
        d = Counter()
        for r in (x for x in idx if x["run"] == "demo"):
            p = os.path.join(a.demo, r["run_dir"])
            d["demo samples"] += 1
            d["demo obfuscated.c = release"] += sha(os.path.join(p, "obfuscated.c")) == man.get(f"samples/{r['sample_id']}/obfuscated.c")
            d["demo original.c = release gen.c"] += sha(os.path.join(p, "original.c")) == man.get(f"sources/{r['source_id']}/gen.c")
        lines += [f"{k}: {v}" for k, v in d.items()]
    lines += [f"bad: {b}" for b in bad_files[:20]]
    print("\n".join(lines))


if __name__ == "__main__":
    main()
