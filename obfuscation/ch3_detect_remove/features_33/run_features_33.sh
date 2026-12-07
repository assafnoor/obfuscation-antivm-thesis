#!/usr/bin/env bash
# run_features_33.sh — PREREG_3.3 steps 5–6: detection features of pilot, confirm, Coreutils and SQLite on Kali
# (Т2.9, Т2.12, Т3).  Uses the frozen tools of the installed removal_33 package.  Writes only inside this folder.
set -u
cd "$(dirname "$0")"; ROOT=$(pwd); DS=${DS:-/mnt/hgfs/data_shaerd}; TOOLS=${TOOLS:-$HOME/dobf-schema/removal_33/tools}
JOBS=${JOBS:-3}
if pgrep -f removal33.py >/dev/null || pgrep -f build_features.py >/dev/null || pgrep -x tigress >/dev/null || pgrep -x klee >/dev/null; then
  echo "removal33/build_features/tigress/klee is running; stop it first"; exit 1; fi
if [ -z "${LIMIT:-}" ] && [ -f work/.limit ]; then echo "removing the test run (work/)"; rm -rf work; fi
mkdir -p work; [ -n "${LIMIT:-}" ] && touch work/.limit
echo "== features_33 $(date -Iseconds) jobs=$JOBS limit=${LIMIT:-none}"
clang-18 --version | head -1; python3 --version; df -h . | tail -1
echo "-- sha256 of this package"; sha256sum glue/* manifests/* | sort -k2
python3 glue/run_features_33.py "$ROOT" "$TOOLS" "$DS/release" "$DS/pt_33.tgz" --jobs "$JOBS" ${LIMIT:+--limit $LIMIT}
if [ -z "${LIMIT:-}" ]; then
  (cd work && tar czf ../features_33.tgz features_*.csv features_summary.json man_*.tsv) && sha256sum features_33.tgz
  echo "copy features_33.tgz and features_33.log to $DS"
fi
