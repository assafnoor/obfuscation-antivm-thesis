#!/usr/bin/env bash
# run_drift_3b.sh — drift test before amendment A2 (PREREG_3.2b.md, A1.10(a)). Version drift_3b v1 (2026-11-10).
#
# What it does (reads the old folders, writes ONLY into the new output folder):
#   1. records the environment;
#   2. inventory of the ORIGINAL confirmatory files (24 Oct) in the pipeline folder: 180 gen.c and 5940 samples;
#      inventory of the P4 re-run (1 Nov, old environment) for its 9 confirmatory origins;
#   3. re-generates the same 9 origins with the registered tools, exactly as P4 did
#      (generate_one.py, then run32a.sh confirm), twice: with gcc-15 first on PATH (variant gcc15) and with the
#      default gcc (variant gcc16);
#   4. compares every re-generated sample with the original one (and with the P4 one): bytes, structure, metrics
#      chain, status;
#   5. packs the results into drift_3b_results.tgz.
#
# Usage (from any folder; nothing else may be running on the VM):
#   bash run_drift_3b.sh [--pipe DIR] [--p4 DIR] [--out DIR] [--variants "gcc15 gcc16"]
# Defaults: --pipe "$HOME/dobf-schema/dobf-pipeline-step1-package (1)/dobf-pipeline"  --p4 "$HOME/p4_run"
#           --out "$PWD/drift_3b_out". Re-running the same command resumes (finished samples are skipped).
set -uo pipefail
KIT="$(cd "$(dirname "$0")" && pwd)"
PIPE="$HOME/dobf-schema/dobf-pipeline-step1-package (1)/dobf-pipeline"
P4="$HOME/p4_run"
OUT="$PWD/drift_3b_out"
VARIANTS="gcc15 gcc16"
while [ $# -gt 0 ]; do
  case "$1" in
    --pipe) PIPE="$2"; shift 2 ;;
    --p4) P4="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --variants) VARIANTS="$2"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1"; exit 2 ;;
  esac
done
die() { echo "STOP: $*" >&2; exit 1; }
PY=(python3 -I "$KIT/tools/drift_3b.py")

# ---- 0. guards ---------------------------------------------------------------------------------------------
exec 9>"$HOME/.drift_3b.lock"
flock -n 9 || die "another run_drift_3b.sh is already running (lock $HOME/.drift_3b.lock)"
busy=$( { pgrep -x klee; pgrep -x tigress; pgrep -f 'tools/run32a\.sh|tools/generate_one\.py|coreutils_layer\.py|large_layer\.py|install_checks_3b\.py|inner_3b\.py'; } 2>/dev/null | tr '\n' ' ')
[ -z "${busy// /}" ] || { ps -o pid=,args= -p "$(echo $busy | tr ' ' ',')" 2>/dev/null | cut -c1-150; die "a KLEE/Tigress/pipeline process is running (PIDs: $busy). Wait for it to finish."; }
[ -n "${TIGRESS_HOME:-}" ] || die "TIGRESS_HOME is not set (it was set for P4; see README_drift.md)"
[ -f "$TIGRESS_HOME/tigress.h" ] || die "\$TIGRESS_HOME/tigress.h not found ($TIGRESS_HOME)"
command -v tigress >/dev/null || die "tigress is not on PATH"
command -v python3 >/dev/null || die "python3 not found"
[ -d "$PIPE/samples_confirm" ] || die "pipeline folder not found or has no samples_confirm: $PIPE"
for f in run32a.sh dobf_newfuncs.py generate_one.py; do [ -f "$PIPE/tools/$f" ] || die "missing $PIPE/tools/$f"; done
case " $VARIANTS " in *" gcc15 "*) command -v gcc-15 >/dev/null || die "gcc-15 not found (variant gcc15)";; esac
if [ -e "$OUT" ] && [ ! -f "$OUT/.drift_started" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
  die "$OUT exists and is not a drift_3b folder; choose a new --out"
fi
mkdir -p "$OUT" && touch "$OUT/.drift_started"
avail_kb=$(df -Pk "$OUT" | awk 'NR==2{print $4}')
[ "${avail_kb:-0}" -ge 2000000 ] || die "less than 2 GB free on the disk of $OUT"
cd "$OUT" || die "cannot enter $OUT"
step() { echo "== $(date -u +%FT%TZ) $*" | tee -a steps.log; }
step "start ($(basename "$0") drift_3b v1; kit $KIT)"

# ---- 1. environment ----------------------------------------------------------------------------------------
{
  echo "date_utc: $(date -u +%FT%TZ)"; uname -a; grep -E '^(PRETTY_NAME|VERSION)=' /etc/os-release
  echo "nproc: $(nproc)"; free -k | head -2
  for c in gcc gcc-15 gcc-16 cpp cpp-15 python3; do printf '%-8s %-22s %s\n' "$c" "$(command -v $c)" "$($c --version 2>/dev/null | head -1)"; done
  echo "gcc -> $(readlink -f "$(command -v gcc)")"
  dpkg-query -W -f='${Package} ${Version}\n' libc6 libc6-dev linux-libc-dev gcc gcc-15 gcc-16 cpp-15 cpp-16 2>/dev/null
  echo "TIGRESS_HOME=$TIGRESS_HOME"; echo "tigress: $(command -v tigress) -> $(readlink -f "$(command -v tigress)")"
  echo "tigress --version: $(tigress --version 2>&1 | head -3 | tr '\n' ' ')"
  echo "tigress.h sha256: $(sha256sum "$TIGRESS_HOME/tigress.h" | cut -d' ' -f1)"
  echo "pipeline: $PIPE"; echo "p4: $P4"
  for f in confirm_origins.txt confirm_origins.sha256; do
    echo "$f in pipeline: $(sha256sum "$PIPE/$f" 2>/dev/null | cut -d' ' -f1) (kit copy: $(sha256sum "$KIT/ref/$f" | cut -d' ' -f1))"
  done
  echo "kit files:"; (cd "$KIT" && sha256sum run_drift_3b.sh tools/drift_3b.py ref/*)
} > drift_env.txt 2>&1
step "environment recorded (drift_env.txt)"

# ---- 2. inventories (read-only) ----------------------------------------------------------------------------
step "inventory O: original confirmatory files in the pipeline folder (180 origins, 5940 samples)"
"${PY[@]}" inventory --name O --root "$PIPE" --origins "$KIT/ref/confirm_origins.txt" \
  --registered "$KIT/ref/confirm_origins.sha256" --out inventory_O.tsv 2>&1 | tee -a steps.log
HAVE_P4=0
if [ -d "$P4/samples_confirm" ]; then
  HAVE_P4=1
  step "inventory P: P4 re-run of 1 Nov (9 origins)"
  "${PY[@]}" inventory --name P --root "$P4" --origins "$KIT/ref/confirm_origins.txt" --only "$KIT/ref/drift_origins.txt" \
    --gen-pattern 'validation_runs_p4/{dir}/gen.c' --registered "$KIT/ref/confirm_origins.sha256" --out inventory_P.tsv 2>&1 | tee -a steps.log
else
  step "WARN: $P4/samples_confirm not found; the P4 comparison is skipped"
fi

# ---- 3. re-generation, one variant at a time ---------------------------------------------------------------
make_shim() {   # $1 dir, $2 log, then name=real pairs
  local d="$1" log="$2"; shift 2; mkdir -p "$d"
  for pair in "$@"; do
    local name="${pair%%=*}" real="${pair#*=}"
    printf '#!/bin/sh\nprintf "%%s\\t%%s\\t%%s\\n" "$(date +%%s)" "%s" "$*" >> "%s"\nexec "%s" "$@"\n' "$name" "$log" "$real" > "$d/$name"
    chmod +x "$d/$name"
  done
}
REAL_GCC=$(command -v gcc); REAL_CC=$(command -v cc || command -v gcc); REAL_CPP=$(command -v cpp || true)
for V in $VARIANTS; do
  D="$OUT/$V"; mkdir -p "$D/tools" "$D/config"
  step "variant $V: copy and check the registered tools"
  for f in run32a.sh dobf_newfuncs.py generate_one.py; do cp -p "$PIPE/tools/$f" "$D/tools/"; done
  for f in structures.txt structures_x.txt; do cp -p "$PIPE/config/$f" "$D/config/"; done
  "${PY[@]}" toolcheck --dir "$D" | tee -a tools_check.txt || die "a registered tool differs (tools_check.txt); send it to Claude"
  case "$V" in
    gcc15) make_shim "$D/shim" "$D/shim_calls.log" "gcc=$(command -v gcc-15)" "cc=$(command -v gcc-15)" \
             "cpp=$(command -v cpp-15 || echo "$REAL_CPP")" ;;
    gcc16) make_shim "$D/shim" "$D/shim_calls.log" "gcc=$REAL_GCC" "cc=$REAL_CC" ${REAL_CPP:+"cpp=$REAL_CPP"} ;;
    *) die "unknown variant $V" ;;
  esac
  (
    cd "$D" || exit 1
    export PATH="$D/shim:$PATH"
    { echo "variant $V"; for c in gcc cc cpp; do echo "$c: $(command -v $c) -> $(sed -n 3p "$(command -v $c)")"; done
      gcc --version | head -1; } > compiler.txt 2>&1
    : > confirm_origins.txt
    t0=$(date +%s)
    while read -r run dir cell; do
      [ -n "${dir:-}" ] || continue
      [[ "$dir" =~ ^(s[0-9][0-9]|x[0-9])_seed([0-9]+)_b([0-9])$ ]] || { echo "BAD ORIGIN $dir"; continue; }
      st=${BASH_REMATCH[1]}; sd=${BASH_REMATCH[2]}; bs=${BASH_REMATCH[3]}
      extra=(); [[ $st == x* ]] && extra=(--extras)
      printf 'p4\t%s\tp4\n' "$dir" >> confirm_origins.txt
      [ -s "validation_runs_p4/$dir/gen.c" ] && continue
      python3 tools/generate_one.py --structure "$st" --seed "$sd" --boolsize "$bs" "${extra[@]}" \
        --tigress-env x86_64:Linux:Gcc:15.2 --out "validation_runs_p4/$dir" > "validation_runs_p4_$dir.genlog" 2>&1 \
        || echo "GENERATION FAILED $dir (recorded as a result)"
    done < "$KIT/ref/drift_origins.txt"
    echo "generation: $(( $(date +%s) - t0 )) s"
    t1=$(date +%s)
    bash tools/run32a.sh confirm >> confirm.log 2>&1; rc=$?
    echo "run32a confirm rc=$rc in $(( $(date +%s) - t1 )) s"
    tail -1 confirm.log
  ) 2>&1 | tee -a steps.log
  step "variant $V done"
done

# ---- 4. comparison -----------------------------------------------------------------------------------------
step "compare"
others=()
[ "$HAVE_P4" = 1 ] && others+=(--other "P=$P4")
for V in $VARIANTS; do others+=(--other "N_$V=$OUT/$V"); done
"${PY[@]}" compare --base "O=$PIPE" "${others[@]}" --origins "$KIT/ref/drift_origins.txt" \
  --registered "$KIT/ref/confirm_origins.sha256" --out "$OUT" 2>&1 | tee -a steps.log

# ---- 5. pack -------------------------------------------------------------------------------------------------
step "pack"
mkdir -p c_files
first=$(awk 'NF>=2{print $2; exit}' "$KIT/ref/drift_origins.txt")
while read -r run dir cell; do
  [ -n "${dir:-}" ] || continue
  cp -p "$PIPE/validation_runs_$run/$dir/gen.c" "c_files/O__${dir}__gen.c" 2>/dev/null
  [ "$HAVE_P4" = 1 ] && cp -p "$P4/validation_runs_p4/$dir/gen.c" "c_files/P__${dir}__gen.c" 2>/dev/null
  for V in $VARIANTS; do cp -p "$V/validation_runs_p4/$dir/gen.c" "c_files/N_${V}__${dir}__gen.c" 2>/dev/null; done
done < "$KIT/ref/drift_origins.txt"
for sd in "$PIPE/samples_confirm/${first}__"*; do
  rd=$(basename "$sd")
  cp -p "$sd/obfuscated.c" "c_files/O__${rd}__obfuscated.c" 2>/dev/null
  [ "$HAVE_P4" = 1 ] && cp -p "$P4/samples_confirm/$rd/obfuscated.c" "c_files/P__${rd}__obfuscated.c" 2>/dev/null
  for V in $VARIANTS; do cp -p "$V/samples_confirm/$rd/obfuscated.c" "c_files/N_${V}__${rd}__obfuscated.c" 2>/dev/null; done
done
for who in O P; do
  root="$PIPE"; [ $who = P ] && root="$P4"
  cp -p "$root/samples_confirm/${first}__F_sb/tigress.log" "c_files/${who}__${first}__F_sb__tigress.log" 2>/dev/null
done
for V in $VARIANTS; do cp -p "$V/samples_confirm/${first}__F_sb/tigress.log" "c_files/N_${V}__${first}__F_sb__tigress.log" 2>/dev/null; done
{
  ls drift_report.txt drift_rows.tsv drift_env.txt tools_check.txt steps.log inventory_*.tsv inventory_*_summary.txt 2>/dev/null
  find diffs c_files -type f 2>/dev/null
  for V in $VARIANTS; do
    ls "$V/compiler.txt" "$V/shim_calls.log" "$V/confirm.log" "$V/confirm_origins.txt" "$V/samples_confirm/results.tsv" 2>/dev/null
    ls "$V"/*.genlog 2>/dev/null; find "$V/validation_runs_p4" -name generation_manifest.json 2>/dev/null
  done
} > pack_list.txt
tar czf drift_3b_results.tgz -T pack_list.txt && sha256sum drift_3b_results.tgz | tee -a steps.log
step "done: put $OUT/drift_3b_results.tgz in data_shaerd"
