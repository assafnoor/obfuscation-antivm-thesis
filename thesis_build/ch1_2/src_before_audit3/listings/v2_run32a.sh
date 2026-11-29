#!/usr/bin/env bash
# run32a.sh — step 3.2a (pilot, metrics only) and its verification on the demo origins.
# Task sequences reconstructed on 21 Oct 2026 from the Tigress logs of samples_demo (2.1_results_log.md R11):
#   [InitEntropy+InitOpaque if the recipe has AddOpaque] SM0, step1, SM1, step2, SM2, ...
#   Split recipes: second pass = SoftwareMetrics on each function created by Split (names from UNIVERSE).
# Usage (from the dobf-pipeline folder, in bash or zsh):
#   bash tools/run32a.sh verify   -> 6 demo origins x 33 recipes  -> samples_verify/
#   bash tools/run32a.sh pilot    -> pilot_origins.txt x 33 recipes -> samples_pilot/
#   bash tools/run32a.sh confirm  -> confirm_origins.txt x 33 recipes -> samples_confirm/
# Re-running skips samples that already have a .done marker (safe to resume after interruption).
set -u
MODE="${1:?usage: run32a.sh verify|pilot|confirm}"
: "${TIGRESS_HOME:?TIGRESS_HOME is not set}"
TG=(tigress --Verbosity=1 --Seed=1 --Environment=x86_64:Linux:Gcc:15.2)
INPUTS="0 1 2 3 7 42 255 1000 65535 123456789"
NEWF="$(cd "$(dirname "$0")" && pwd)/dobf_newfuncs.py"

case "$MODE" in
  verify) OUT=samples_verify
          LIST=$(for s in s02_seed7_b1 s10_seed6_b1 s15_seed6_b1 s16_seed6_b1 x1_seed8_b1 x4_seed6_b3; do printf 'quick\t%s\tdemo\n' "$s"; done) ;;
  pilot)  OUT=samples_pilot; LIST=$(cat pilot_origins.txt) ;;
  confirm) OUT=samples_confirm; LIST=$(cat confirm_origins.txt) ;;   # added 22 Oct 2026 (PREREG_confirm_origins.md §7); nothing else changed
  *) echo "unknown mode $MODE"; exit 2 ;;
esac
mkdir -p "$OUT"; RES="$OUT/results.tsv"
[ -f "$RES" ] || printf 'origin\trun\tcell\trecipe\ttigress_rc\tcompile_rc\tequivalence\tmismatches\tobf_timeouts\tm_blocks\tn_new\n' > "$RES"

# 33 grid recipes (config/recipes.json; directory names as in samples_demo)
RECIPES="AO_k1:AO1 AO_k2:AO2 AO_k4:AO4 AO_k8:AO8 F_sb:Fsb F_sc:Fsc F_gb:Fgb F_sbS:FsbS
EA_R1:EA1s EA_R2:EA2s EA_R3:EA3s EA_R4:EA4s SP:SP
AO-F:AO2,Fsb AO-EA:AO2,EA2 AO-SP:AO2,SP F-AO:Fsb,AO2 F-EA:Fsb,EA2 F-SP:Fsb,SP
EA-AO:EA2,AO2 EA-F:EA2,Fsb EA-SP:EA2,SP SP-AO:SP,AO2 SP-F:SP,Fsb SP-EA:SP,EA2
AO-F_k1:AO1,Fsb F-AO_k1:Fsb,AO1 AO-F_k4:AO4,Fsb F-AO_k4:Fsb,AO4 AO-F_k8:AO8,Fsb F-AO_k8:Fsb,AO8
AO-F-EA:AO2,Fsb,EA2 EA-AO-F:EA2,AO2,Fsb"

sm() { echo "--Transform=SoftwareMetrics --Functions=$1 --SoftwareMetricsJsonFileName=$2 --SoftwareMetricsKind=raw,halstead,mccabe"; }
step() {
  case "$1" in
    AO*)  echo "--Transform=AddOpaque --Functions=SECRET_1 --AddOpaqueCount=${1#AO} --AddOpaqueKinds=true --AddOpaqueMaxSize=1" ;;
    Fsb)  echo "--Transform=Flatten --Functions=SECRET_1 --FlattenDispatch=switch --FlattenConditionalKinds=branch --FlattenSplitBasicBlocks=false --FlattenDumpBlocks=true" ;;
    Fsc)  echo "--Transform=Flatten --Functions=SECRET_1 --FlattenDispatch=switch --FlattenConditionalKinds=compute --FlattenSplitBasicBlocks=false --FlattenDumpBlocks=true" ;;
    Fgb)  echo "--Transform=Flatten --Functions=SECRET_1 --FlattenDispatch=goto --FlattenConditionalKinds=branch --FlattenSplitBasicBlocks=false --FlattenDumpBlocks=true" ;;
    FsbS) echo "--Transform=Flatten --Functions=SECRET_1 --FlattenDispatch=switch --FlattenConditionalKinds=branch --FlattenSplitBasicBlocks=true --FlattenDumpBlocks=true" ;;
    EA?s) r=${1#EA}; echo "--Transform=EncodeArithmetic --Functions=SECRET_1 --EncodeArithmeticRepeatTimes=${r%s} --EncodeArithmeticDumpFileName=ea_dump.json" ;;
    EA?)  echo "--Transform=EncodeArithmetic --Functions=SECRET_1 --EncodeArithmeticRepeatTimes=${1#EA}" ;;
    SP)   echo "--Transform=Split --Functions=SECRET_1 --SplitKinds=top --SplitCount=1" ;;
    *) echo "BAD_STEP_$1" ;;
  esac
}

total=$(( $(printf '%s\n' "$LIST" | grep -c .) * 33 )); k=0
while read -r run dir cell <&3; do
  [ -n "$dir" ] || continue
  src="validation_runs_${run}/${dir}/gen.c"
  [ -f "$src" ] || { echo "MISSING $src"; continue; }
  # reference outputs of the original, once per origin
  od="$OUT/_orig/$dir"; mkdir -p "$od"
  if [ ! -f "$od/expected.txt" ]; then
    cp "$src" "$od/original.c"; cp "$TIGRESS_HOME/tigress.h" "$od/"
    gcc -O0 -w -I"$od" -o "$od/orig_bin" "$od/original.c" || { echo "ORIG COMPILE FAIL $dir"; continue; }
    : > "$od/expected.txt"
    for x in $INPUTS; do echo "$(timeout 10 "$od/orig_bin" "$x" < /dev/null; echo "rc=$?")" | tr '\n' '|' >> "$od/expected.txt"; echo >> "$od/expected.txt"; done
  fi
  for spec in $RECIPES; do
    name=${spec%%:*}; IFS=',' read -r -a steps <<< "${spec#*:}"
    o="$OUT/${dir}__${name}"; k=$((k+1))
    [ -f "$o/.done" ] && continue
    rm -rf "$o"; mkdir -p "$o"
    cp "$src" "$o/original.c"; cp "$TIGRESS_HOME/tigress.h" "$o/"
    args=()
    case "${spec#*:}" in *AO*) args+=(--Transform=InitEntropy --Functions=main --InitEntropyKinds=vars --Transform=InitOpaque --Functions=main) ;; esac
    args+=($(sm SECRET_1 metrics_s0.json)); i=0
    for s in "${steps[@]}"; do i=$((i+1)); args+=($(step "$s")); args+=($(sm SECRET_1 "metrics_s$i.json")); done
    ( cd "$o" && "${TG[@]}" "${args[@]}" --out=obfuscated.c original.c < /dev/null > tigress.log 2>&1 ); trc=$?
    m=$(grep -c '^BLOCK [0-9]* {' "$o/tigress.log")
    # second pass for Split recipes: metrics of each new function
    nn=0
    case "${spec#*:}" in *SP*)
      if [ -f "$o/obfuscated.c" ]; then
        python3 "$NEWF" "$o/obfuscated.c" > "$o/new_functions.txt"
        mkdir -p "$o/pass2"; cp "$o/obfuscated.c" "$o/pass2/in.c"; cp "$TIGRESS_HOME/tigress.h" "$o/pass2/"
        { echo '#include "tigress.h"'; cat "$o/pass2/in.c"; } > "$o/pass2/in_th.c"
        for f in $(cat "$o/new_functions.txt"); do
          nn=$((nn+1))
          ( cd "$o/pass2" && "${TG[@]}" $(sm "$f" "m_$f.json") --out=p2_out.c in_th.c < /dev/null > "p2_$f.log" 2>&1 )
          rm -f "$o/pass2/p2_out.c"
        done
        rm -f "$o/pass2/tigress.h"
      fi ;;
    esac
    # equivalence on the 10 inputs (obfuscated timeout = 100 x original limit)
    gcc -O0 -w -I"$o" -o "$o/obf_bin" "$o/obfuscated.c" 2> "$o/compile.log"; crc=$?
    eq=pass; mm=0; to=0; j=0
    if [ $crc -eq 0 ]; then
      for x in $INPUTS; do
        j=$((j+1)); exp=$(sed -n "${j}p" "$od/expected.txt")
        got=$( (timeout 1000 "$o/obf_bin" "$x" < /dev/null; echo "rc=$?") | tr '\n' '|')
        case "$got" in *rc=124\|) to=$((to+1)) ;; esac
        [ "$got" != "$exp" ] && { eq=FAIL; mm=$((mm+1)); }
      done
    else eq=FAIL; mm=10; fi
    rm -f "$o/obf_bin" "$o/tigress.h"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$dir" "$run" "$cell" "$name" "$trc" "$crc" "$eq" "$mm" "$to" "$m" "$nn" >> "$RES"
    touch "$o/.done"
    echo "[$k/$total] $dir $name tigress=$trc compile=$crc eq=$eq m=$m new=$nn"
  done
done 3<<< "$LIST"
echo "DONE $MODE: $(($(wc -l < "$RES") - 1)) rows in $RES"
