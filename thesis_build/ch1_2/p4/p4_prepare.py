#!/usr/bin/env python3
"""P4 preparation (4.1_build_plan.md §3): checks the tool copies, then writes, from the frozen draw and the frozen
selections, everything the re-run needs. It runs nothing except hashing.

Usage, inside the NEW P4 folder (after copying tools/ and config/ there, see README_P4.md):
  python3 -I p4_prepare.py --draw p4_draw.json --sel-coreutils selection_coreutils.json --sel-large selection_large.json
Writes: p4_tools_check.txt, p4_generate.sh, pilot_origins.txt, confirm_origins.txt,
        selection_p4_coreutils.json, selection_p4_large.json, p4_plan.txt
"""
import argparse, hashlib, json, re, sys
from pathlib import Path

# registered hashes (2.1_results_log_part2.md R42 tool inventory; md5 for the shell script, as in R12)
EXPECTED = {
    "tools/run32a.sh": ("md5", "352c0ac6"),
    "tools/coreutils_layer.py": ("sha256", "fc6c2d19"),
    "tools/large_layer.py": ("sha256", "ffa81357"),
    "tools/dobf_newfuncs.py": ("either", "decb9f43"),
    "config/sqlite_cases.json": ("sha256", "ab480c83"),
}
FROZEN = {"p4_draw.json": "a6462896", "selection_coreutils.json": "c669fb75", "selection_large.json": "d480ae1d"}
ORIGIN_RE = re.compile(r"^(s\d\d|x\d)_seed(\d+)_b(\d)$")


def digest(path, kind):
    data = Path(path).read_bytes()
    return hashlib.md5(data).hexdigest() if kind == "md5" else hashlib.sha256(data).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--draw", required=True)
    ap.add_argument("--sel-coreutils", required=True)
    ap.add_argument("--sel-large", required=True)
    a = ap.parse_args()

    report, bad = [], 0
    for f, (kind, exp) in EXPECTED.items():
        if not Path(f).exists():
            report.append(f"MISSING {f}"); bad += 1; continue
        md5, sha = digest(f, "md5"), digest(f, "sha256")
        ok = (md5.startswith(exp) if kind == "md5" else sha.startswith(exp) if kind == "sha256" else md5.startswith(exp) or sha.startswith(exp))
        report.append(f"{'OK  ' if ok else 'DIFF'} {f}: md5 {md5[:8]} sha256 {sha[:8]} (registered {kind} {exp})"); bad += not ok
    for f in ("tools/generate_one.py",):
        if Path(f).exists():
            report.append(f"INFO {f}: sha256 {digest(f, 'sha256')[:8]} (no registered hash; recorded here)")
        else:
            report.append(f"MISSING {f}"); bad += 1
    for f, exp in zip((a.draw, a.sel_coreutils, a.sel_large), FROZEN.values()):
        sha = digest(f, "sha256"); ok = sha.startswith(exp)
        report.append(f"{'OK  ' if ok else 'DIFF'} {f}: sha256 {sha[:8]} (frozen {exp})"); bad += not ok
    Path("p4_tools_check.txt").write_text("\n".join(report) + "\n")
    print("\n".join(report))
    if bad:
        sys.exit("STOP: a tool or frozen file differs from the registered version; P4 must use the registered files.")

    draw = json.load(open(a.draw))["runs"]
    gen, plan = ["#!/usr/bin/env bash", "set -euo pipefail", ": \"${TIGRESS_HOME:?}\""], []
    lists = {"pilot": [], "confirm": []}
    for run in ("demo", "pilot", "confirm"):
        for u in draw[run]["units"]:
            origin = u["run_dir_prefix"][0]
            m = ORIGIN_RE.match(origin); assert m, origin
            struct, seed, bs = m.group(1), m.group(2), m.group(3)
            root = "validation_runs_quick" if run == "demo" else "validation_runs_p4"
            extra = " --extras" if struct.startswith("x") else ""
            gen.append(f"python3 tools/generate_one.py --structure {struct} --seed {seed} --boolsize {bs}{extra} "
                       f"--tigress-env x86_64:Linux:Gcc:15.2 --out {root}/{origin} > {root}_{origin}.genlog 2>&1 "
                       f"|| echo 'GENERATION FAILED {origin} (recorded as a P4 result)'")
            if run != "demo":
                lists[run].append(f"p4\t{origin}\tp4")
            plan.append(f"{run:8s} {u['unit']}  origin {origin}  samples {len(u['samples'])}")
    Path("p4_generate.sh").write_text("\n".join(gen) + "\n")
    for run in ("pilot", "confirm"):
        Path(f"{run}_origins.txt").write_text("\n".join(lists[run]) + "\n")

    for layer, src, out in (("coreutils", a.sel_coreutils, "selection_p4_coreutils.json"), ("large", a.sel_large, "selection_p4_large.json")):
        sel = json.load(open(src)); want = {u["unit"] for u in draw[layer]["units"]}
        keep = [f for f in sel["functions"] if f"{f['program']}/{f['function']}" in want]
        assert len(keep) == len(want), (layer, want, [f["function"] for f in keep])
        sub = {"frozen": True, "p4_subset_of": src, "p4_subset_sha256_of_source": digest(src, "sha256"), "functions": keep}
        json.dump(sub, open(out, "w"), indent=1)
        for f in keep:
            plan.append(f"{layer:8s} {f['program']}/{f['function']} ({f['stratum']})  samples 15")
    Path("p4_plan.txt").write_text("\n".join(plan) + "\n")
    print("\n".join(plan))


if __name__ == "__main__":
    main()
