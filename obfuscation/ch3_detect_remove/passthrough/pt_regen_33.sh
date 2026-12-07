#!/usr/bin/env bash
# pt_regen_33.sh — Tigress "pass-through" of every source that was fed to the obfuscator
# (PREREG_3.3 Т1.6, amendment Т2 draft, 21 Nov 2026).
#
# Why: on the demo origins, gen.c (RandomFuns output) differs from what Tigress prints for the same
# program WITHOUT any transformation (CIL lowers `&&`/`||` into nested ifs, drops empty ifs).  Every
# obfuscated sample carries that CIL normalisation; gen.c does not.  The un-obfuscated class must
# therefore be the pass-through (SoftwareMetrics only = no code transformation), not gen.c.
# For pilot/demo origins the pass-through was kept (validation_runs_*/<origin>/metrics_passthrough.c);
# for the confirm origins run21_confirm.sh deleted it (rm -f metrics_out.c), so it is regenerated here.
#
# Usage (from the dobf-pipeline folder, TIGRESS_HOME set, nothing else running):
#     bash pt_regen_33.sh
# Writes ONLY into ./pt_33/ (new folder).  Reads gen.c / merged.c, never modifies them.
# Safe to re-run: finished items (with .done) are skipped.
set -u
: "${TIGRESS_HOME:?TIGRESS_HOME is not set}"
if pgrep -x tigress >/dev/null || pgrep -f run32a.sh >/dev/null || pgrep -f '_layer.py' >/dev/null; then
  echo "another tigress / pipeline process is running; stop it first"; pgrep -a -x tigress; exit 1; fi
for f in pilot_origins.txt confirm_origins.txt selection_coreutils.json selection_large.json; do [ -f "$f" ] || { echo "missing $f (run from the dobf-pipeline folder)"; exit 2; }; done
OUT=pt_33; mkdir -p "$OUT"
RES="$OUT/pt_results.tsv"
[ -f "$RES" ] || printf 'layer\tgroup\titem\tsource\ttigress_rc\tseconds\tmax_rss_kb\tpt_sha256\tstored_pt\tidentical_to_stored\n' > "$RES"
TG=(tigress --Verbosity=1 --Seed=1 --Environment=x86_64:Linux:Gcc:15.2)
SM() { echo "--Transform=SoftwareMetrics --Functions=$1 --SoftwareMetricsJsonFileName=pt_metrics.json --SoftwareMetricsKind=raw,halstead,mccabe"; }

run_one() {  # $1 layer  $2 group  $3 item  $4 source file (absolute)  $5 function  $6 stored pt or ""  $7.. extra tigress opts
  local layer=$1 group=$2 item=$3 src=$4 fn=$5 stored=$6; shift 6
  local d="$OUT/$layer/$item"
  [ -f "$d/.done" ] && return 0
  rm -rf "$d"; mkdir -p "$d"
  cp "$TIGRESS_HOME/tigress.h" "$d/"
  local base; base=$(basename "$src")
  [ "$layer" = synthetic ] && cp "$src" "$d/gen.c" && base=gen.c
  [ "$layer" != synthetic ] && cp "$src" "$d/$base"
  local t0 t1 rc rss
  t0=$(date +%s%N)
  local TIME=(); [ -x /usr/bin/time ] && TIME=(/usr/bin/time -f '%M' -o time.txt)   # peak RSS if GNU time exists
  ( cd "$d" && "${TIME[@]}" "${TG[@]}" "$@" $(SM "$fn") --out=passthrough.c "$base" < /dev/null > tigress.log 2>&1 ); rc=$?
  t1=$(date +%s%N)
  rss=$(tail -1 "$d/time.txt" 2>/dev/null || echo NA)
  local sha=NA same=NA has=no
  [ -s "$d/passthrough.c" ] && sha=$(sha256sum "$d/passthrough.c" | cut -d' ' -f1)
  if [ -n "$stored" ] && [ -f "$stored" ]; then has=yes; cmp -s "$stored" "$d/passthrough.c" && same=yes || same=no; fi
  rm -f "$d/$base"      # the copy of the source is not needed (the original stays where it was)
  rm -f "$d/tigress.h"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$layer" "$group" "$item" "$src" "$rc" \
         "$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f",(b-a)/1e9}')" "$rss" "$sha" "$has" "$same" >> "$RES"
  echo "[$layer/$group] $item rc=$rc identical_to_stored=$same"
  [ $rc -eq 0 ] && [ -s "$d/passthrough.c" ] && touch "$d/.done"
}

PIPE=$(pwd)
# --- A. synthetic: demo (6) + pilot (160) have a stored pass-through -> determinism check; confirm (180) -> new
DEMO="s02_seed7_b1 s10_seed6_b1 s15_seed6_b1 s16_seed6_b1 x1_seed8_b1 x4_seed6_b3"
for o in $DEMO; do
  v="validation_runs_quick/$o"
  run_one synthetic demo "$o" "$PIPE/$v/gen.c" SECRET_1 "$PIPE/$v/metrics_passthrough.c"
done
while read -r run dir cell; do [ -n "$dir" ] || continue
  v="validation_runs_${run}/$dir"
  run_one synthetic pilot "$dir" "$PIPE/$v/gen.c" SECRET_1 "$PIPE/$v/metrics_passthrough.c"
done < pilot_origins.txt
while read -r run dir cell; do [ -n "$dir" ] || continue
  v="validation_runs_${run}/$dir"
  run_one synthetic confirm "$dir" "$PIPE/$v/gen.c" SECRET_1 "$PIPE/$v/metrics_passthrough.c"
done < confirm_origins.txt

# --- B. Coreutils: one pass-through per program, same options as coreutils_layer.py obfuscate (TG + -std=gnu17)
FN1() { python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(next(f['function'] for f in d['functions'] if f['program']==sys.argv[2]))" "$1" "$2"; }
for p in $(python3 -c "import json; print(' '.join(sorted(json.load(open('selection_coreutils.json'))['by_program'])))"); do
  s="cu_work/screen/$p"; [ -f "$s/merged.c" ] || { echo "missing $s/merged.c (skipped)"; continue; }
  run_one coreutils programs "$p" "$PIPE/$s/merged.c" "$(FN1 selection_coreutils.json "$p")" "" -std=gnu17
done
# determinism check for the real layers: the first Coreutils program once more, compared with the first run
p=$(python3 -c "import json; print(sorted(json.load(open('selection_coreutils.json'))['by_program'])[0])")
[ -f "$OUT/coreutils/$p/.done" ] && run_one coreutils_repeat repeat "$p" "$PIPE/cu_work/screen/$p/merged.c" \
     "$(FN1 selection_coreutils.json "$p")" "$PIPE/$OUT/coreutils/$p/passthrough.c" -std=gnu17

# --- C. SQLite: one pass-through of merged.c, same options as large_layer.py (TG + -std=gnu17 -D_GNU_SOURCE)
s=lrg_work/screen/sqlite3
if [ -f "$s/merged.c" ]; then
  run_one sqlite program sqlite3 "$PIPE/$s/merged.c" "$(FN1 selection_large.json sqlite3)" "" -std=gnu17 -D_GNU_SOURCE
else echo "SQLite skipped ($s/merged.c not found)"; fi

echo; echo "=== summary"
awk -F'\t' 'NR>1{n[$1"/"$2]++; if($5!=0)f[$1"/"$2]++; if($10=="yes")s[$1"/"$2]++; if($10=="no")d[$1"/"$2]++}
  END{for(k in n) printf "%-26s items=%d tigress_fail=%d identical=%d different=%d\n",k,n[k],f[k]+0,s[k]+0,d[k]+0}' "$RES" | sort
cd "$OUT" && tar czf ../pt_33.tgz pt_results.tsv synthetic coreutils coreutils_repeat sqlite 2>/dev/null; cd ..
sha256sum pt_33.tgz; ls -la pt_33.tgz
echo "Send pt_33.tgz (or copy it to /mnt/hgfs/data_shaerd/)."
