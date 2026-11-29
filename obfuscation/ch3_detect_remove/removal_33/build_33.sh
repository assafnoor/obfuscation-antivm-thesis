#!/usr/bin/env bash
# build_33.sh — builds the removal tools of PREREG_3.3 on Kali and runs the self-tests (dev log §13).
# Run from the folder where this package was unpacked (it contains tools/).  Writes only inside it.
set -u
cd "$(dirname "$0")"
ROOT=$(pwd); T=$ROOT/tools; LOG=$ROOT/build_33.log
exec > >(tee "$LOG") 2>&1
echo "== build_33 $(date -Iseconds) in $ROOT"
if pgrep -x tigress >/dev/null || pgrep -x klee >/dev/null || pgrep -f removal33.py >/dev/null; then
  echo "tigress/klee/removal33 is running; stop it first"; exit 1; fi
for c in clang-18 clang++-18 opt-18 llvm-config-18 gcc python3 git; do
  command -v $c >/dev/null || { echo "MISSING: $c  (sudo apt install clang-18 llvm-18-dev)"; exit 2; }; done
echo "-- versions"; clang-18 --version | head -1; opt-18 --version | grep -i version | head -1; gcc --version | head -1; python3 --version
echo "-- python packages (pip, user site not used)"
python3 -c "import numpy, scipy, z3" 2>/dev/null || pip install --break-system-packages numpy scipy z3-solver
python3 -c "import numpy, scipy, z3; print('numpy', numpy.__version__, 'scipy', scipy.__version__, 'z3', z3.get_version_string())" || exit 3
echo "-- GAMBA at commit 96691c0f"
if [ ! -d "$ROOT/GAMBA" ]; then git clone -q https://github.com/DenuvoSoftwareSolutions/GAMBA "$ROOT/GAMBA" || exit 4; fi
git -C "$ROOT/GAMBA" checkout -q 96691c0f && git -C "$ROOT/GAMBA" log -1 --format='%H %s'
echo "-- C++ tools"
# The C++ compiler must be able to read the system's libstdc++ headers.  On Kali (gcc 16) clang++-18
# cannot (errors in stl_iterator.h, 21 Nov 2026), so g++ is tried first, then clang++-18 with an older
# gcc installation, then plain clang++-18.  The first one that compiles irfeat builds all five tools.
LLVMF="$(llvm-config-18 --cxxflags)"; LLVML="$(llvm-config-18 --ldflags --libs)"
CANDS=("g++")
for v in 15 14 13; do
  d=/usr/lib/gcc/x86_64-linux-gnu/$v
  [ -d "$d" ] && [ -d /usr/include/c++/$v ] && CANDS+=("clang++-18 --gcc-install-dir=$d")
done
CANDS+=("clang++-18")
CXX=""
for c in "${CANDS[@]}"; do
  command -v ${c%% *} >/dev/null || continue
  if $c -O2 $LLVMF "$T/src/irfeat.cpp" -o "$T/irfeat" $LLVML 2> "$ROOT/cxx_try.err"; then CXX="$c"; break; fi
  echo "   (compiler '$c' failed on irfeat: $(grep -m1 error "$ROOT/cxx_try.err" | cut -c1-150))"
done
[ -n "$CXX" ] || { echo "BUILD FAILED: no C++ compiler could build irfeat (see cxx_try.err)"; exit 5; }
echo "C++ compiler: $CXX  ($(${CXX%% *} --version | head -1))"
for n in irfeat deflat eatool aoprune spinline; do
  $CXX -O2 $LLVMF "$T/src/$n.cpp" -o "$T/$n" $LLVML || { echo "BUILD FAILED: $n"; exit 5; }
  echo "built $n  $(sha256sum "$T/src/$n.cpp" | cut -c1-16)"
done
echo "-- self-tests"
python3 "$T/src/prove_product_rule.py" || { echo "FAIL prove_product_rule"; exit 6; }
python3 "$T/src/removal_synth_test.py" > "$ROOT/synth_test.out" 2>&1; rc=$?; tail -1 "$ROOT/synth_test.out"; [ $rc -eq 0 ] || { echo "FAIL removal_synth_test"; exit 7; }
python3 "$T/src/gamba_selftest.py" "$ROOT/GAMBA/src" || { echo "FAIL gamba_selftest (GAMBA worker does not answer)"; exit 8; }
echo "-- sha256 of every tool source"
( cd "$T" && sha256sum src/* det/* ref/* | sort -k2 )
echo "== BUILD OK"
