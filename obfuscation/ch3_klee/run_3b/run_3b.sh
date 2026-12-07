#!/usr/bin/env bash
# run_3b.sh — KLEE measurement (PREREG_3.2b §8 with A1–A5). Version run_3b v2 (2026-11-15).
# Usage: bash run_3b.sh prepare|run|status|finalize|pack [--out DIR] [--release ASSET.tar.zst] [--reps 1]
# Defaults: --out ./run_3b_out   --release /mnt/hgfs/data_shaerd/release/dobf-outputs-synthetic-1.0.0.tar.zst
set -uo pipefail
KIT="$(cd "$(dirname "$0")" && pwd)"
PHASE="${1:-}"; shift || true
OUT="$PWD/run_3b_out"; REL="/mnt/hgfs/data_shaerd/release/dobf-outputs-synthetic-1.0.0.tar.zst"; REPS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --release) REL="$2"; shift 2 ;;
    --reps) REPS="$2"; shift 2 ;;
    *) echo "unknown argument: $1"; exit 2 ;;
  esac
done
case "$PHASE" in prepare|run|status|finalize|pack) ;; *) sed -n '2,4p' "$0"; exit 2 ;; esac
[ -x "$HOME/klee-3.3/bin/klee" ] && case ":$PATH:" in *":$HOME/klee-3.3/bin:"*) ;; *) export PATH="$HOME/klee-3.3/bin:$PATH" ;; esac
if [ "$PHASE" = pack ]; then
  cd "$OUT" || exit 1
  [ -f results_3b.tsv ] || { echo "STOP: results_3b.tsv not found (run finalize first)"; exit 1; }
  find runs -maxdepth 3 \( -name row.json -o -name run.json -o -name classify.json -o -name klee.log -o -name info \
       -o -name messages.txt -o -name warnings.txt -o -name '*.err' -o -name '*.ktest' \) -size -2000k | sort > pack_list.txt
  ls results_3b.tsv results_3b.tsv.sha256 results_3b_R1.tsv results_3b_R1.tsv.sha256 coverage_3b.json secrets_3b.json secrets_3b.json.sha256 run_order_3b.json run_order_3b.json.sha256 \
     env_3b.json run_3b_*.log 2>/dev/null >> pack_list.txt
  tar czf run_3b_results.tgz -T pack_list.txt && sha256sum run_3b_results.tgz
  tar czf klee_out_3b.tgz runs && sha256sum klee_out_3b.tgz
  echo "send run_3b_results.tgz ONLY after Claude confirms the analysis script is frozen; keep klee_out_3b.tgz"
  exit 0
fi
mkdir -p "$OUT"
args=("$PHASE" --out "$OUT" --release "$REL"); [ -n "$REPS" ] && args+=(--reps "$REPS")
python3 -I "$KIT/tools/run_3b.py" "${args[@]}" 2>&1 | tee -a "$OUT/run_3b_${PHASE}.log"
exit "${PIPESTATUS[0]}"
