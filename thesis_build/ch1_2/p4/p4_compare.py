#!/usr/bin/env python3
"""P4 comparison (4.1_build_plan.md §3): re-generated samples vs the registered meta.json records.

Criteria per sample (all required): (a) R-src, (b) R-met = (V, N, E, N_H) of the target after every step equal to
metrics.chain, and equal m (where recorded) and n_new, (c) same status (ok <-> ok; equivalence_failure with the same
number of mismatching cases; tigress_error with the same rc). R-norm is reported as not computed here.

Usage (python3 -I recommended):
  python3 p4_compare.py --draw p4_draw.json --meta META_ROOT [META_ROOT ...] \
      --rerun demo=samples_verify --rerun pilot=samples_pilot --rerun confirm=samples_confirm \
      --rerun coreutils=cu_p4/samples --rerun large=lrg_p4/samples \
      --gen-root validation_runs_quick --gen-root validation_runs_p4 \
      --archive coreutils=coreutils-9.10.tar.xz --archive large=sqlite-amalgamation-3540100.zip \
      [--all-in-rerun demo]   # testing only: compare every sample found in that rerun folder, not just the draw
Writes p4_report.txt and p4_rows.tsv next to the draw file unless --out is given. Exit code 0 = P4 passed.
"""
import argparse, csv, glob, hashlib, json, os, sys

ARCHIVE_SHA256 = {"coreutils": "16535a9adf0b10037364e2d612aad3d9f4eca3a344949ced74d12faf4bd51d25",   # coreutils_layer.py fc6c2d19
                  "large": "0a9c8e34352dad46006aa82836d5383bff9dc6bc9ce5a60553c05aa30e6ad1f9"}      # large_layer.py ffa81357 (R28)
# demo scenarios that tools/run32a.sh verify does not produce (4.1_build_plan.md §3: "compare everything produced")
NOT_IN_RUN32A = {"VZ1", "VZ2", "SP-Fall"}
LAYER_OF_RUN = {"demo": "synthetic", "pilot": "synthetic", "confirm": "synthetic", "coreutils": "coreutils", "large": "large"}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def core_metrics(path, fn):
    """(V, N, E, N_H) of function fn from a Tigress SoftwareMetrics JSON (kinds raw, halstead, mccabe)."""
    d = json.load(open(path))
    mc = [e for e in d if e.get("metric") == "McCabe" and e.get("name") == fn]
    hs = [e for e in d if e.get("metric") == "Halstead" and e.get("name") == fn]
    if len(mc) != 1 or len(hs) != 1:
        return None
    return {"V": mc[0]["value"], "N": mc[0]["N"], "E": mc[0]["E"], "N_H": hs[0]["N"]}


def status_of(row, layer):
    comp = row["compile_rc"] if layer == "synthetic" else row["compile_link_rc"]
    if row["tigress_rc"] != "0":
        return "tigress_error"
    if comp != "0":
        return "compile_failure"
    if row["equivalence"] == "pass":
        return "ok"
    return "timeout" if row["obf_timeouts"] not in ("0", "", "None") else "equivalence_failure"


def rerun_rows(folder, layer):
    """run_dir -> results.tsv row of a re-run folder (directory naming as in the layer tools)."""
    path = os.path.join(folder, "results.tsv")
    if not os.path.exists(path):
        return {}
    raw = open(path, "rb").read().replace(b"\x00", b"")
    rows = list(csv.DictReader(raw.decode("utf8").splitlines(), delimiter="\t"))
    out = {}
    for r in rows:
        if layer == "synthetic":
            k = f"{r['origin']}__{r['recipe']}"
        elif layer == "coreutils":
            k = f"{r['program']}__{r['function']}__{r['recipe']}"
        else:
            k = f"{r['program']}__{r['file'][:-2]}__{r['function']}__{r['recipe']}"
        out[k] = r
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--draw", required=True)
    ap.add_argument("--meta", nargs="+", required=True, help="roots that contain index/*.csv and samples/<layer>/<id>/meta.json")
    ap.add_argument("--rerun", action="append", default=[], help="run=folder with results.tsv and sample folders")
    ap.add_argument("--gen-root", action="append", default=[], help="folders holding re-generated <origin>/gen.c")
    ap.add_argument("--archive", action="append", default=[], help="layer=path of the registered source archive")
    ap.add_argument("--all-in-rerun", action="append", default=[], help="(testing) runs for which every re-run sample is compared")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    draw = json.load(open(a.draw))
    rerun = dict(x.split("=", 1) for x in a.rerun)
    archives = dict(x.split("=", 1) for x in a.archive)

    # registered records
    index, meta_path = {}, {}
    for root in a.meta:
        for f in glob.glob(os.path.join(root, "**", "index", "samples*.csv"), recursive=True):
            for r in csv.DictReader(open(f)):
                index[r["sample_id"]] = r
        for f in glob.glob(os.path.join(root, "**", "samples", "*", "*", "meta.json"), recursive=True):
            meta_path[os.path.basename(os.path.dirname(f))] = f

    # which samples to compare
    wanted = []
    for run, rd in draw["runs"].items():
        for u in rd["units"]:
            for sid in u["samples"]:
                wanted.append((run, u["unit"], sid))
    for run in a.all_in_rerun:
        drawn = {sid for r, _, sid in wanted}
        for sid, r in index.items():
            if r["run"] == run and sid not in drawn and os.path.isdir(os.path.join(rerun.get(run, ""), r["run_dir"])):
                wanted.append((run, "(all)", sid))

    rows_cache, out_rows, problems = {}, [], []
    src_checked = {}
    for run, unit, sid in wanted:
        layer = LAYER_OF_RUN[run]
        rec = {"run": run, "unit": unit, "sample_id": sid}
        if sid not in index or sid not in meta_path:
            rec.update(verdict="NO_RECORD"); out_rows.append(rec); problems.append(rec); continue
        ix = index[sid]; m = json.load(open(meta_path[sid]))
        rec.update(run_dir=ix["run_dir"], scenario=ix["scenario_id"])
        folder = rerun.get(run)
        if run not in rows_cache:
            rows_cache[run] = rerun_rows(folder, layer) if folder else {}
        row = rows_cache[run].get(ix["run_dir"])
        d = os.path.join(folder, ix["run_dir"]) if folder else None
        if row is None or not os.path.isdir(d):
            if run == "demo" and ix["scenario_id"] in NOT_IN_RUN32A:
                rec.update(verdict="OUT_OF_SCOPE"); out_rows.append(rec); continue
            rec.update(verdict="NOT_RERUN"); out_rows.append(rec); problems.append(rec); continue
        # (a) R-src
        if layer == "synthetic":
            origin = ix["run_dir"].split("__")[0]
            if origin not in src_checked:
                cands = [os.path.join(g, origin, "gen.c") for g in a.gen_root if os.path.exists(os.path.join(g, origin, "gen.c"))]
                src_checked[origin] = sha256(cands[0]) if cands else None
            got = src_checked[origin]; exp = m["source"]["sha256"]
        else:
            if layer not in src_checked:
                src_checked[layer] = sha256(archives[layer]) if layer in archives else None
            got = src_checked[layer]; exp = ARCHIVE_SHA256[layer]
        rec["R_src"] = "match" if got == exp else ("not_checked" if got is None else "MISMATCH")
        # (b) R-met
        chain = m["metrics"]["chain"]; fn = chain[0]["function"]
        mism = []
        for st in chain:
            f = os.path.join(d, f"metrics_s{st['step']}.json")
            got_m = core_metrics(f, fn) if os.path.exists(f) else None
            exp_m = {k: st[k] for k in ("V", "N", "E", "N_H")}
            if got_m != exp_m:
                mism.append(f"s{st['step']}: {got_m} != {exp_m}")
        extra = os.path.join(d, f"metrics_s{len(chain)}.json")
        if os.path.exists(extra):
            mism.append(f"re-run has {os.path.basename(extra)} beyond the recorded chain")
        m_rec = [st["m"] for st in chain if st.get("m") is not None]
        if m_rec and str(m_rec[-1]) != row["m_blocks"]:
            mism.append(f"m {row['m_blocks']} != {m_rec[-1]}")
        nn_rec = len(m["metrics"].get("program", {}).get("functions", ["x"])) - 1
        if "SP" in ix["scenario_id"] and m["status"] == "ok" and row["n_new"] != str(nn_rec):
            mism.append(f"n_new {row['n_new']} != {nn_rec}")
        rec["R_met"] = "match" if not mism else "MISMATCH: " + "; ".join(mism)
        rec["m_compared"] = "yes" if m_rec else "not recorded"
        # (c) status
        st_new = status_of(row, layer); st_old = m["status"]
        ok = st_new == st_old
        if ok and st_old == "equivalence_failure":
            ok = int(row["mismatches"]) == m["validation"]["equivalence"]["mismatches_without_timeout"]
        if ok and st_old == "tigress_error":
            ok = int(row["tigress_rc"]) == m["obfuscation"]["passes"][0]["rc"]
        rec["status"] = f"{st_new} (recorded {st_old})" + ("" if ok else " MISMATCH")
        rec["R_norm"] = "not computed"
        passed = rec["R_src"] == "match" and rec["R_met"] == "match" and ok
        rec["verdict"] = "PASS" if passed else "FAIL"
        out_rows.append(rec)
        if not passed:
            problems.append(rec)

    out = a.out or os.path.dirname(os.path.abspath(a.draw))
    cols = ["run", "unit", "sample_id", "run_dir", "scenario", "R_src", "R_met", "m_compared", "status", "R_norm", "verdict"]
    with open(os.path.join(out, "p4_rows.tsv"), "w") as f:
        w = csv.DictWriter(f, cols, delimiter="\t", extrasaction="ignore"); w.writeheader(); w.writerows(out_rows)
    by = {}
    for r in out_rows:
        by.setdefault(r["run"], {}).setdefault(r["verdict"], 0); by[r["run"]][r["verdict"]] += 1
    lines = [f"P4 comparison — draw {a.draw} (sha256 {sha256(a.draw)[:8]}…)", f"python {sys.version.split()[0]}", ""]
    for run in by:
        lines.append(f"{run:10s} " + ", ".join(f"{k} {v}" for k, v in sorted(by[run].items())))
    lines.append("")
    lines.append(f"samples compared: {len(out_rows)}; PASS {sum(r['verdict'] == 'PASS' for r in out_rows)}; other {len(problems)}")
    for r in problems[:200]:
        lines.append(f"  {r['verdict']}: {r['run']} {r.get('run_dir', r['sample_id'])} | R_src {r.get('R_src')} | {r.get('R_met')} | {r.get('status')}")
    verdict = "P4 PASSED" if not problems else "P4 NOT PASSED (every difference above is a result; no rule is changed)"
    lines += ["", verdict]
    open(os.path.join(out, "p4_report.txt"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines[:12])); print(verdict)
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
