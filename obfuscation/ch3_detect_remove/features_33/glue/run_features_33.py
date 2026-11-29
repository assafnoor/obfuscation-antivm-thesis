#!/usr/bin/env python3
"""Detection features of the four measurement layers on Kali (PREREG_3.3 steps 5-6; Т2.9, Т2.12, Т3).
Glue only: it checks the frozen tools, unpacks the release archives, writes the real-layer wrappers (Т3.1) and
runs the FROZEN build_features.py + irfeat on each layer.  SQLite (684 files of ~9.7 MB) is unpacked in batches
and deleted after each batch, so the disk never holds more than one batch of it.  Resumable.
usage: run_features_33.py <pkg_root> <tools_dir> <release_dir> <pt_33.tgz> [--jobs N] [--layers a,b] [--limit N]
  --limit N   : test run on the first N rows of each layer (verdict is then CHECK)
  pkg_root    : this package (glue/, manifests/); data/ and work/ are written here
  tools_dir   : tools/ of the installed removal_33 package (irfeat built by build_33.sh, det/*.py)
  release_dir : folder with dobf-outputs-{synthetic,coreutils,sqlite}-1.0.0.tar.zst
"""
import csv, hashlib, json, os, shutil, subprocess, sys

FROZEN = {"src/irfeat.cpp": "6d36946c52ba493786226b01cc1e8ccf345ffda595826d29a9fad1cc36c648a8",
          "det/build_features.py": "f4d4b3911e988008211ee2c8333f7b3d4a22d0249be3168d56a2cf5cb96153b2",
          "det/labels33.py": "fce3a82fa8e92e8e155e209effbb1f7a32742a46af176c3a91daa3f07227bf83"}
ARCH = {"synthetic": "2890adff43c73c8d09c0c4ed232e517975c57e156ba2f114fbcabd821fbc4ab3",
        "coreutils": "fa19390c22c43cc008eceafddc3dd83ec37e39db07c54aea7409ebe41906869b",
        "sqlite": "46cfd5511154b3fdb10cc4109b90bf81035d7d8c10b29409bab622ca9bf18a4e"}
PT_SHA = "5ff981cceef245763e3cb855b51cbf65395ef41738471b7b2f6c04287c99ce0e"
BATCH = 60


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()


def say(*a): print(*a, flush=True)


def rows_of(p):
    return list(csv.DictReader(open(p), delimiter="\t")) if p.endswith(".tsv") else list(csv.DictReader(open(p)))


def build(tools, man, out, jobs):
    r = subprocess.run([sys.executable, os.path.join(tools, "det", "build_features.py"), os.path.join(tools, "irfeat"),
                        man, out, "--jobs", str(jobs)], capture_output=True, text=True)
    last = [l for l in r.stdout.splitlines() if l.startswith("{")]
    res = json.loads(last[-1]) if last else {"error": r.stderr[-500:]}
    return res


def main():
    root, tools, rel, pt_tgz = [os.path.abspath(x) for x in sys.argv[1:5]]
    jobs = int(sys.argv[sys.argv.index("--jobs") + 1]) if "--jobs" in sys.argv else 3
    layers = (sys.argv[sys.argv.index("--layers") + 1] if "--layers" in sys.argv else "pilot,confirm,coreutils,sqlite").split(",")
    limit = int(sys.argv[sys.argv.index("--limit") + 1]) if "--limit" in sys.argv else None
    data, work = os.path.join(root, "data"), os.path.join(root, "work")
    for d in (data, work, os.path.join(work, "wrap"), os.path.join(work, "parts")): os.makedirs(d, exist_ok=True)
    # 0. frozen tools
    for f, h in FROZEN.items():
        got = sha(os.path.join(tools, f))
        if got != h: sys.exit(f"FROZEN FILE CHANGED: {f} {got}")
    if not os.access(os.path.join(tools, "irfeat"), os.X_OK): sys.exit("irfeat not built: run build_33.sh in removal_33 first")
    say("frozen tools: OK (irfeat.cpp, build_features.py, labels33.py)")
    if shutil.which("zstd") is None: sys.exit("zstd missing: sudo apt install zstd")
    free = shutil.disk_usage(root).free / 2**30
    say(f"free disk here: {free:.1f} GB")
    if free < 6: sys.exit("need at least 6 GB free in this folder")
    # 1. archives
    for k, h in ARCH.items():
        p = os.path.join(rel, f"dobf-outputs-{k}-1.0.0.tar.zst")
        if sha(p) != h: sys.exit(f"ARCHIVE SHA MISMATCH: {p}")
    if sha(pt_tgz) != PT_SHA: sys.exit("pt_33.tgz sha mismatch")
    say("archives: OK (3 release archives + pt_33.tgz)")
    R = os.path.join(data, "release")
    os.makedirs(R, exist_ok=True)
    for k in ("synthetic", "coreutils"):
        if not os.path.exists(os.path.join(R, f"dobf-outputs-{k}-1.0.0", "INDEX.csv.done")):
            say(f"unpacking {k} ...")
            subprocess.run(["tar", "--zstd", "-xf", os.path.join(rel, f"dobf-outputs-{k}-1.0.0.tar.zst"), "-C", R], check=True)
            open(os.path.join(R, f"dobf-outputs-{k}-1.0.0", "INDEX.csv.done"), "w").close()
    P = os.path.join(data, "pt_all")
    if not os.path.exists(os.path.join(P, ".done")):
        os.makedirs(P, exist_ok=True)
        subprocess.run(["tar", "-xzf", pt_tgz, "-C", P], check=True); open(os.path.join(P, ".done"), "w").close()
    os.makedirs(os.path.join(R, "dobf-outputs-sqlite-1.0.0", "samples"), exist_ok=True)
    compat = os.path.join(root, "glue", "gcc_compat.h")
    summary = {}
    for layer in layers:
        src = os.path.join(root, "manifests", f"features_{layer}.tsv")
        man = os.path.join(work, f"man_{layer}.tsv")
        with open(src) as fi, open(man, "w") as fo:
            lines = fi.read().replace("@ROOT@", root).splitlines(True)
            fo.writelines(lines if limit is None else lines[:limit + 1])
        M = rows_of(man)
        out = os.path.join(work, f"features_{layer}.csv")
        if os.path.exists(out) and len(rows_of(out)) == len(M):
            say(f"{layer}: done before ({len(M)} rows)"); summary[layer] = {"rows": len(M), "ok": len(M), "failed": 0, "resumed": True}; continue
        if layer in ("coreutils", "sqlite"):      # wrappers (Т3.1): compat header + the real file
            for w in rows_of(os.path.join(root, "manifests", f"wrap_{layer}.tsv")):
                with open(os.path.join(work, "wrap", w["key"] + ".c"), "w") as fh:
                    fh.write(f'#include "{compat}"\n#include "{w["include"].replace("@ROOT@", root)}"\n')
        say(f"{layer}: {len(M)} rows ...")
        if layer != "sqlite":
            summary[layer] = build(tools, man, out, jobs)
        else:
            inc = {w["key"]: w for w in rows_of(os.path.join(root, "manifests", "wrap_sqlite.tsv"))}
            hdr = list(M[0].keys()); parts = []; tot = {"rows": 0, "ok": 0, "failed": 0, "first_failures": []}
            for b in range(0, len(M), BATCH):
                part = os.path.join(work, "parts", f"sqlite_{b // BATCH:02d}.csv"); parts.append(part)
                chunk = M[b:b + BATCH]
                if os.path.exists(part) and len(rows_of(part)) == len(chunk):
                    tot["rows"] += len(chunk); tot["ok"] += len(chunk); continue
                mem = [f"dobf-outputs-sqlite-1.0.0/samples/{inc[r['key']]['sample_id']}/obfuscated.c" for r in chunk if r["scenario"] != "NONE"]
                if mem:
                    subprocess.run(["tar", "--zstd", "-xf", os.path.join(rel, "dobf-outputs-sqlite-1.0.0.tar.zst"), "-C", R, *mem], check=True)
                pm = os.path.join(work, "parts", f"sqlite_{b // BATCH:02d}.tsv")
                with open(pm, "w", newline="") as fh:
                    w = csv.DictWriter(fh, fieldnames=hdr, delimiter="\t", lineterminator="\n"); w.writeheader(); w.writerows(chunk)
                res = build(tools, pm, part, jobs)
                for m in mem: os.remove(os.path.join(R, m))
                tot["rows"] += res.get("rows", 0); tot["ok"] += res.get("ok", 0); tot["failed"] += res.get("failed", len(chunk))
                tot["first_failures"] += res.get("first_failures", [])[:3]
                say(f"  sqlite batch {b // BATCH + 1}/{(len(M) + BATCH - 1) // BATCH}: {res.get('ok')} ok")
            heads = {open(p, newline="").readline() for p in parts}      # newline="": keep build_features' line ends
            if len(heads) != 1: sys.exit("sqlite parts have different columns")
            with open(out, "w", newline="") as fo:
                fo.write(heads.pop())
                for p in parts: fo.writelines(open(p, newline="").readlines()[1:])
            summary[layer] = tot
        say(f"{layer}: {json.dumps(summary[layer])}")
    ok = all(summary[l].get("failed", 1) == 0 and summary[l].get("ok") == len(rows_of(os.path.join(work, f"man_{l}.tsv"))) for l in summary)
    summary["VERDICT"] = "PASS" if ok and limit is None and set(layers) == {"pilot", "confirm", "coreutils", "sqlite"} else "CHECK"
    json.dump(summary, open(os.path.join(work, "features_summary.json"), "w"), indent=1)
    say("VERDICT", summary["VERDICT"], "(all rows of the four layers have features)")


if __name__ == "__main__":
    main()
