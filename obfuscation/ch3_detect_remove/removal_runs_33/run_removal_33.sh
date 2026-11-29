#!/usr/bin/env bash
# run_removal_33.sh — PREREG_3.3 step 7: removal on Kali with the frozen tools (Т2.11, Т2.12).
#   bash run_removal_33.sh confirm     arms pred, oracle, O2 on the 5,940 confirm samples (H14–H17)
#   bash run_removal_33.sh pilot       arms oracle, O2 on the 5,280 pilot samples (descriptive)
#   bash run_removal_33.sh stability   arm pred again on 360 EA samples of 30 confirm origins (after confirm)
# Resumable: run the same line again after an interruption.  LIMIT=n runs a test on the first n rows
# (in work/<part>_limit, kept apart from the real run).  Writes only inside this folder.
set -u
cd "$(dirname "$0")"; ROOT=$(pwd)
PART=${1:-}
case "$PART" in confirm) ARMS=pred,oracle,o2;; pilot) ARMS=oracle,o2;; stability) ARMS=pred;;
  *) echo "usage: bash run_removal_33.sh confirm|pilot|stability"; exit 1;; esac
RM=${RM:-$HOME/dobf-schema/removal_33}; T=$RM/tools; DATA=${DATA:-$HOME/dobf-schema/features_33/data}; JOBS=${JOBS:-3}
if pgrep -f removal33.py >/dev/null || pgrep -f build_features.py >/dev/null || pgrep -x tigress >/dev/null || pgrep -x klee >/dev/null; then
  echo "removal33/build_features/tigress/klee is running; stop it first"; exit 1; fi
W=work/$PART; [ -n "${LIMIT:-}" ] && W=work/${PART}_limit
mkdir -p "$W" work/m1cache
echo "== removal_33 $PART arms=$ARMS jobs=$JOBS limit=${LIMIT:-none} $(date -Iseconds)"
clang-18 --version | head -1; opt-18 --version | grep -m1 version; gcc --version | head -1; python3 --version; df -h . | tail -1
echo "-- sha256 of this package"; sha256sum run_removal_33.sh manifests/* FREEZE_33.sha256 | sort -k2
echo "-- frozen tools (Т2.13)"
( cd "$T" && grep -E '^[0-9a-f]{64}  (src|det|ref)/' "$ROOT/FREEZE_33.sha256" | sha256sum -c --quiet ) || { echo "FROZEN TOOLS CHANGED"; exit 2; }
for b in irfeat deflat eatool aoprune spinline; do [ -x "$T/$b" ] || { echo "missing $T/$b: run build_33.sh in removal_33"; exit 2; }; done
echo "frozen tools: OK"
python3 "$T/src/gamba_selftest.py" "$RM/GAMBA/src" || { echo "GAMBA does not answer"; exit 3; }
[ -f "$DATA/pt_all/.done" ] && [ -f "$DATA/release/dobf-outputs-synthetic-1.0.0/INDEX.csv" ] || { echo "data missing in $DATA: run features_33 first"; exit 4; }
if [ "$PART" = stability ] && [ -z "${LIMIT:-}" ]; then
  n=$(python3 -c "import json;print(len({json.loads(l)['key'] for l in open('work/confirm/out.jsonl') if l.strip().endswith('}')}))" 2>/dev/null || echo 0)
  [ "$n" = 5940 ] || { echo "stability runs after the whole confirm run (done: $n of 5940)"; exit 5; }
fi
sed "s#@DATA@#$DATA#g" "manifests/removal_$PART.tsv" > "$W/manifest_full.tsv"
if [ -n "${LIMIT:-}" ]; then head -n $((LIMIT + 1)) "$W/manifest_full.tsv" > "$W/manifest.tsv"; else cp "$W/manifest_full.tsv" "$W/manifest.tsv"; fi
printf '{"tools": "%s", "gamba": "%s", "m1cache": "%s"}\n' "$T" "$RM/GAMBA/src" "$ROOT/work/m1cache" > "$W/config.json"
# an interruption can leave a half-written last line: cut it before resuming
[ -f "$W/out.jsonl" ] && python3 - "$W/out.jsonl" <<'PY'
import sys
p = sys.argv[1]; b = open(p, "rb").read()
if b and not b.endswith(b"\n"):
    open(p, "wb").write(b[:b.rfind(b"\n") + 1]); print("cut a half-written last line")
PY
python3 "$T/src/removal33.py" "$W/config.json" "$W/manifest.tsv" "$W/out.jsonl" --jobs "$JOBS" --arms "$ARMS"
python3 - "$W" "$ARMS" <<'PY' | tee "$W/summary.txt"
import json, sys, collections, statistics as S
W, arms = sys.argv[1], sys.argv[2].split(",")
N = sum(1 for _ in open(f"{W}/manifest.tsv")) - 1
R = {}
for l in open(f"{W}/out.jsonl"):
    try: r = json.loads(l); R[r["key"]] = r
    except Exception: pass
print("rows", len(R), "of", N, "| fatal", sum("fatal" in r for r in R.values()))
for a in arms:
    xs = [r[a] for r in R.values() if a in r]
    print(f"{a:7s} n={len(xs)} m1_ok={sum(bool(x.get('m1')) for x in xs)} errors={sum('error' in x for x in xs)} "
          f"timeouts={sum(x.get('error') == 'timeout' for x in xs)}")
t = sorted(r["seconds"] for r in R.values())
if t: print("seconds per sample: median", t[len(t) // 2], "max", t[-1], "sum", round(sum(t)))
print("STATUS", "DONE" if len(R) == N and not any("fatal" in r for r in R.values()) else "INCOMPLETE")
PY
if [ -z "${LIMIT:-}" ]; then
  tar czf "removal_${PART}_33.tgz" -C work "$PART" && sha256sum "removal_${PART}_33.tgz"
  echo "copy removal_${PART}_33.tgz and removal_${PART}.log to /mnt/hgfs/data_shaerd"
fi
