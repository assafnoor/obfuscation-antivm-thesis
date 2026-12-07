#!/usr/bin/env bash
# run_install_3b.sh — wrapper for tools/install_checks_3b.py (PREREG_3.2b §11, checks I1–I7).
#
#   ./run_install_3b.sh host-only                                   # step 0: no KLEE needed
#   ./run_install_3b.sh docker --demo samples_demo.tgz --quick      # smoke test (~15 min)
#   ./run_install_3b.sh docker --demo samples_demo.tgz              # full run   (~45-60 min)
#   ./run_install_3b.sh native --demo samples_demo.tgz              # if KLEE is installed natively
#
# Extra options are passed through: --image IMAGE (default klee/klee:3.3), --out DIR,
# --workers N, --skip I5 I6 I7.  Nothing is installed or changed on the system.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:?usage: $0 host-only|native|docker [options]}"; shift

# ch3_start §6: never two runs of the same command at once; check before every long run.
if pgrep -x klee >/dev/null 2>&1; then
  echo "A klee process is already running:" >&2
  pgrep -a -x klee >&2
  exit 1
fi
if pgrep -af '^python[0-9.]* .*install_checks_3b\.py' >/dev/null 2>&1; then
  echo "install_checks_3b.py is already running:" >&2
  pgrep -af '^python[0-9.]* .*install_checks_3b\.py' >&2
  exit 1
fi

# KLEE built by install_klee_native.sh lives in ~/klee-3.3/bin; use it if klee is not on PATH.
if [ "$MODE" = "native" ] && ! command -v klee >/dev/null 2>&1 && [ -x "$HOME/klee-3.3/bin/klee" ]; then
  export PATH="$HOME/klee-3.3/bin:$PATH"
  echo "using KLEE from $HOME/klee-3.3/bin"
fi

OUT_DEFAULT="install_3b_out_$(date +%Y%m%d_%H%M%S)"
case " $* " in *" --out "*) OUTARG=() ;; *) OUTARG=(--out "$OUT_DEFAULT") ;; esac

exec python3 -I "$HERE/tools/install_checks_3b.py" --mode "$MODE" "${OUTARG[@]}" "$@"
