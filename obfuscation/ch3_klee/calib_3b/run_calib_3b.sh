#!/usr/bin/env bash
# run_calib_3b.sh — calibration on the demo samples (PREREG_3.2b §7). Version calib_3b v2 (2026-11-11, A3).
# Usage:  bash run_calib_3b.sh phase-a|phase-b|status|pack [--demo samples_demo.tgz] [--out DIR] [--a3 a3_3b.json]
# Defaults: --demo ./samples_demo.tgz (or ../klee_install_3b/../samples_demo.tgz), --out ./calib_3b_out
set -uo pipefail
KIT="$(cd "$(dirname "$0")" && pwd)"
PHASE="${1:-}"; shift || true
DEMO=""; OUT="$PWD/calib_3b_out"; A3="$KIT/a3_3b.json"
while [ $# -gt 0 ]; do
  case "$1" in
    --demo) DEMO="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --a3) A3="$2"; shift 2 ;;
    *) echo "unknown argument: $1"; exit 2 ;;
  esac
done
case "$PHASE" in phase-a|phase-b|status|pack) ;; *) sed -n '2,4p' "$0"; exit 2 ;; esac
if [ -z "$DEMO" ]; then
  for c in "$PWD/samples_demo.tgz" "$KIT/../samples_demo.tgz" /mnt/hgfs/data_shaerd/samples_demo.tgz; do
    [ -f "$c" ] && { DEMO="$c"; break; }
  done
fi
[ -f "$DEMO" ] || { echo "STOP: samples_demo.tgz not found; pass --demo PATH"; exit 1; }
[ -x "$HOME/klee-3.3/bin/klee" ] && case ":$PATH:" in *":$HOME/klee-3.3/bin:"*) ;; *) export PATH="$HOME/klee-3.3/bin:$PATH" ;; esac
command -v klee >/dev/null || { echo "STOP: klee not found (expected ~/klee-3.3/bin/klee)"; exit 1; }
if [ "$PHASE" = pack ]; then
  cd "$OUT" || exit 1
  find runs -maxdepth 3 \( -name row.json -o -name run.json -o -name classify.json -o -name klee.log -o -name info \
       -o -name messages.txt -o -name warnings.txt -o -name '*.err' \) -size -2000k > pack_list.txt
  ls calib_env.json secrets_calib_3b.json tau_3b.json tau_3b.json.sha256 tau_3b_A3.json tau_3b_A3.json.sha256 calib_A_runs.tsv calib_B_runs.tsv calib_3b.json \
     calib_3b.json.sha256 a3_used.json calib_*.log 2>/dev/null >> pack_list.txt
  tar czf calib_3b_results.tgz -T pack_list.txt && sha256sum calib_3b_results.tgz && echo "put $OUT/calib_3b_results.tgz in data_shaerd"
  exit 0
fi
mkdir -p "$OUT"
args=("$PHASE" --demo "$DEMO" --out "$OUT")
[ "$PHASE" = phase-b ] && args+=(--a3 "$A3")
python3 -I "$KIT/tools/calib_3b.py" "${args[@]}" 2>&1 | tee -a "$OUT/calib_${PHASE}.log"
exit "${PIPESTATUS[0]}"
