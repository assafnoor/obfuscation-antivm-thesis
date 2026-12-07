#!/usr/bin/env bash
# run_demo_check_33.sh — PREREG_3.3 §7: every removal method must keep behaviour (m1) on the 216 demo
# samples.  Arms: oracle (true labels), all (all four steps on every sample), o2.  Resumable.
# Needs /mnt/hgfs/data_shaerd/samples_demo.tgz and pt_33.tgz.  Writes only inside this folder.
set -u
cd "$(dirname "$0")"; ROOT=$(pwd); T=$ROOT/tools; DS=${DS:-/mnt/hgfs/data_shaerd}
JOBS=${JOBS:-3}
if pgrep -x tigress >/dev/null || pgrep -x klee >/dev/null || pgrep -f removal33.py >/dev/null; then
  echo "tigress/klee/removal33 is running; stop it first"; exit 1; fi
[ -x "$T/deflat" ] || { echo "run build_33.sh first"; exit 2; }
mkdir -p data/demo data/pt work
if [ ! -d data/demo/samples_demo ]; then
  echo "38a1b943e3da116ec511f3302054629ddcc4d7e30e030fa83549706415802da9  $DS/samples_demo.tgz" | sha256sum -c - || exit 3
  tar -xzf "$DS/samples_demo.tgz" -C data/demo; fi
if [ ! -d data/pt/synthetic ]; then
  echo "5ff981cceef245763e3cb855b51cbf65395ef41738471b7b2f6c04287c99ce0e  $DS/pt_33.tgz" | sha256sum -c - || exit 4
  tar -xzf "$DS/pt_33.tgz" -C data/pt synthetic/s02_seed7_b1 synthetic/s10_seed6_b1 synthetic/s15_seed6_b1 \
      synthetic/s16_seed6_b1 synthetic/x1_seed8_b1 synthetic/x4_seed6_b3; fi
D=$ROOT/data/demo/samples_demo; P=$ROOT/data/pt/synthetic
printf 'key\tunit\tscenario\tobf_c\torig_c\tpt_c\ttarget\tlabels_pred\n' > work/manifest_demo.tsv
for d in "$D"/*/; do n=$(basename "$d"); o=${n%%__*}; s=${n#*__}
  printf '%s\t%s\t%s\t%s\t%s\t%s\tSECRET_1\tNA\n' "$n" "$o" "$s" "$d/obfuscated.c" "$D/${o}__F_sb/original.c" "$P/$o/passthrough.c" >> work/manifest_demo.tsv
done
if [ -n "${LIMIT:-}" ]; then head -n $((LIMIT + 1)) work/manifest_demo.tsv > work/m.tmp && mv work/m.tmp work/manifest_demo.tsv; fi
printf '{"tools": "%s", "gamba": "%s", "m1cache": "%s"}\n' "$T" "$ROOT/GAMBA/src" "$ROOT/work/m1cache" > work/config.json
# (a) detection features on Kali's LLVM (compared later with the development environment) + T-name
printf 'key\tunit\tlayer\tscenario\tc_path\ttarget\n' > work/manifest_features_demo.tsv
for d in "$D"/*/; do n=$(basename "$d"); o=${n%%__*}; s=${n#*__}
  printf '%s\t%s\tsynthetic\t%s\t%s\tSECRET_1\n' "$n" "$o" "$s" "$d/obfuscated.c" >> work/manifest_features_demo.tsv; done
for o in s02_seed7_b1 s10_seed6_b1 s15_seed6_b1 s16_seed6_b1 x1_seed8_b1 x4_seed6_b3; do
  printf '%s__NONE\t%s\tsynthetic\tNONE\t%s\tSECRET_1\n' "$o" "$o" "$P/$o/passthrough.c" >> work/manifest_features_demo.tsv; done
if [ ! -s work/features_demo_kali.csv ]; then
  python3 "$T/det/build_features.py" "$T/irfeat" work/manifest_features_demo.tsv work/features_demo_kali.csv --jobs "$JOBS" --keep-ll work/ll_demo
  python3 "$T/src/tname.py" "$T/irfeat" 20261120 SECRET_1 work/ll_demo/*.ll | tail -1 | tee work/tname_kali.txt
fi
echo "== demo check $(date -Iseconds), jobs=$JOBS"
python3 "$T/src/removal33.py" work/config.json work/manifest_demo.tsv work/demo_check.jsonl --jobs "$JOBS" --arms oracle,all,o2
python3 - "$ROOT/work/demo_check.jsonl" "$T/ref/demo_ref_container.json" <<'PY' | tee work/demo_check_summary.txt
import json, sys, collections
R = [json.loads(l) for l in open(sys.argv[1])]
REF = json.load(open(sys.argv[2]))   # container run of the same pipeline, oracle arm (dev log §14)
n_expected = sum(1 for _ in open(sys.argv[1].replace("demo_check.jsonl", "manifest_demo.tsv"))) - 1
print("rows", len(R), "of", n_expected, "| fatal", sum("fatal" in r for r in R))
for arm in ("oracle", "all", "o2"):
    xs = [r.get(arm) for r in R if r.get(arm)]
    print(f"{arm:7s} n={len(xs)} m1_ok={sum(bool(x.get('m1')) for x in xs)} errors={sum('error' in x for x in xs)}")
bad = [(r["key"], a) for r in R for a in ("oracle", "all", "o2") if r.get(a) and not r[a].get("m1")]
print("m1 failures:", bad[:20])
# EA must actually work: every sample where the container reference replaced >= 1 tree must do so here too
ea = {r["key"]: r["oracle"]["steps"]["EA"] for r in R if r.get("oracle") and "EA" in r["oracle"].get("steps", {})}
act = {k for k, e in ea.items() if e.get("replaced", 0) > 0}
ref_act = {k for k in ea if REF.get(k, {}).get("ea_replaced", 0) > 0}
miss = sorted(ref_act - act)
g = lambda d, f: sum(v.get(f, 0) for v in d)
print(f"EA oracle samples {len(ea)}: >=1 replacement here {len(act)}, in the container reference {len(ref_act)}; "
      f"reference-active but not here: {len(miss)} {miss[:10]}")
print(f"EA trees replaced: here {g(ea.values(), 'replaced')}, reference {sum(REF[k].get('ea_replaced', 0) for k in ea if k in REF)}; "
      f"GAMBA 40 s guard hits here {g(ea.values(), 'gamba_timeout')}, reference {sum(REF[k].get('gamba_timeout', 0) for k in ea if k in REF)}; "
      f"tau_EA deadline hits here {g(ea.values(), 'deadline_hit')}, reference {sum(REF[k].get('deadline_hit', 0) for k in ea if k in REF)}")
t = sorted(r["seconds"] for r in R); print("seconds per sample: median", t[len(t)//2] if t else None, "max", t[-1] if t else None)
tab = collections.defaultdict(lambda: [0, 0, 0, 0])
for r in R:
    o = r.get("oracle")
    if not o: continue
    x = tab[r["scenario"]]; x[0] += 1; x[1] += bool(o.get("m1") and o.get("m2"))
    x[2] += bool(REF.get(r["key"], {}).get("m1") and REF.get(r["key"], {}).get("m2")); x[3] += bool(r["o2"].get("m1") and r["o2"].get("m2"))
print("scenario: n / oracle m1&m2 here / oracle m1&m2 reference / o2 m1&m2 here")
print("  ".join(f"{k}:{v[0]}/{v[1]}/{v[2]}/{v[3]}" for k, v in sorted(tab.items())))
diff = sorted(r["key"] for r in R if r.get("oracle") and r["key"] in REF and
              bool(r["oracle"].get("m1") and r["oracle"].get("m2")) != bool(REF[r["key"]].get("m1") and REF[r["key"]].get("m2")))
print("oracle m1&m2 differs from the reference:", len(diff), diff[:20])
ok = len(R) == n_expected == 216 and not [b for b in bad if b[1] != "o2"] and len(ea) == 72 and not miss
print("VERDICT", "PASS" if ok else "CHECK",
      "(216 rows; m1 = 100 % in oracle and all; EA replaces >= 1 tree in every sample where the container reference does)")
PY
cd work && tar czf ../demo_check_33.tgz demo_check.jsonl demo_check_summary.txt manifest_demo.tsv config.json features_demo_kali.csv tname_kali.txt && cd ..
sha256sum demo_check_33.tgz; echo "copy demo_check_33.tgz and build_33.log to $DS"
