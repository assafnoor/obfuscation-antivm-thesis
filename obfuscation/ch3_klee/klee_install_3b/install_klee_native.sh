#!/usr/bin/env bash
# install_klee_native.sh — build KLEE v3.3 from source on Kali, without Docker.
#
#   ./install_klee_native.sh            # asks before installing packages
#   ./install_klee_native.sh --yes      # no question
#
# What it does (and nothing else):
#   1. tries, in a fixed order, an LLVM version that KLEE 3.3 supports plus a C++ toolchain for clang:
#      18:default 18:gcc15 19:default 19:gcc15 17:default
#      (KLEE 3.3 NEWS: "recommended version is LLVM 18", "full support for LLVM 17-19");
#      for each option: installs its apt packages (asks first), runs a quick compiler probe, builds;
#      on failure it moves to the next option;
#   2. clones KLEE tag v3.3 and checks the commit hash;
#   3. builds with 2 parallel jobs and installs into ~/klee-3.3 (no sudo needed for that);
#   4. runs a 10-second smoke test (with inline asm, like the Tigress samples).
# If ~/klee-build-3.3/klee-src already exists it is reused (no new download).
# Everything is logged to ~/klee-build-3.3/install_klee_native.log
set -euo pipefail

KLEE_TAG="v3.3"
KLEE_COMMIT="74f49f1d243f0e1692a00ac688a7b805b37c5646"
PREFIX="${PREFIX:-$HOME/klee-3.3}"
WORK="${WORK:-$HOME/klee-build-3.3}"
JOBS="${JOBS:-2}"
YES=0
[ "${1:-}" = "--yes" ] && YES=1

mkdir -p "$WORK"
LOG="$WORK/install_klee_native.log"
exec > >(tee -a "$LOG") 2>&1
echo "=== install_klee_native.sh  $(date -Is)"
echo "PREFIX=$PREFIX  WORK=$WORK  JOBS=$JOBS"

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi

# ---------------------------------------------------------------- 0. checks
if pgrep -x klee >/dev/null 2>&1; then
  echo "A klee process is running; stop it first:"; pgrep -a -x klee; exit 1
fi
if [ -x "$PREFIX/bin/klee" ]; then
  echo "KLEE already installed in $PREFIX:"; "$PREFIX/bin/klee" --version | head -3
  echo "Delete $PREFIX first if you want to rebuild."; exit 0
fi
. /etc/os-release 2>/dev/null || true
echo "OS: ${PRETTY_NAME:-unknown}"
echo "RAM: $(awk '/MemTotal/{printf "%.1f GiB", $2/1048576}' /proc/meminfo)   CPUs: $(nproc)"
FREE_GB=$(df -Pk "$WORK" | awk 'NR==2{printf "%d", $4/1048576}')
echo "free disk at $WORK: ${FREE_GB} GiB"
if [ "$FREE_GB" -lt 5 ]; then echo "Need at least 5 GiB free disk."; exit 1; fi

# ---------------------------------------------------------------- 1. package index + LLVM version
# apt-get update exits 0 even when it cannot reach the mirror (it only warns and keeps the old,
# possibly months-old index). Treat any fetch error as fatal: nothing is installed in that case.
UPD="$WORK/apt_update.out"
{ $SUDO env LC_ALL=C apt-get update 2>&1 || true; } | tee "$UPD"
if grep -qE '^(Err:|W: Failed to fetch|E: )|Temporary failure resolving|Could not resolve|Network is unreachable' "$UPD"; then
  echo
  echo "STOP: apt could not reach the Kali mirror (no internet / DNS in the VM). Nothing was installed."
  echo "      Fix the VM network, check that 'sudo apt-get update' ends without Err/W: lines, then run this script again."
  exit 3
fi
cand() { apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/{print $2}'; }
have() { local x; x=$(cand "$1"); [ -n "$x" ] && [ "$x" != "(none)" ]; }

GCC_BEFORE=$(gcc --version 2>/dev/null | head -1 || true)
echo "gcc before: $GCC_BEFORE"
INSTALLED_FOR=""
ensure_packages() {   # $1 = LLVM version; installs build dependencies once per version
  local v=$1
  case " $INSTALLED_FOR " in *" $v "*) return 0 ;; esac
  local REQ="build-essential cmake ninja-build git python3 clang-$v llvm-$v llvm-$v-dev libz3-dev libsqlite3-dev zlib1g-dev"
  local OPT="llvm-$v-tools python3-tabulate z3 libgoogle-perftools-dev libffi-dev libxml2-dev libzstd-dev libedit-dev libncurses-dev libstdc++-15-dev libgcc-15-dev"
  local MISSING="" p PKGS SKIPPED="" UPG a
  for p in $REQ; do have "$p" || MISSING="$MISSING $p"; done
  if [ -n "$MISSING" ]; then echo "Required packages not offered by apt for LLVM $v:$MISSING"; return 2; fi
  PKGS="$REQ"
  for p in $OPT; do if have "$p"; then PKGS="$PKGS $p"; else SKIPPED="$SKIPPED $p"; fi; done
  [ -n "$SKIPPED" ] && echo "optional packages not available (skipped):$SKIPPED"
  echo "Packages for LLVM $v: $PKGS"
  echo "--- what apt would change (simulation, nothing installed yet):"
  # shellcheck disable=SC2086
  if ! LC_ALL=C apt-get install -s $PKGS > "$WORK/apt_sim_$v.out" 2>&1; then
    cat "$WORK/apt_sim_$v.out"
    echo "apt simulation failed; nothing installed. If it says 'Unmet dependencies', the system needs"
    echo "'sudo apt full-upgrade' first (take a VM snapshot before). Send me this log: $LOG"
    return 2
  fi
  grep -E 'upgraded,.*newly installed' "$WORK/apt_sim_$v.out" || true
  UPG=$(grep -E '^Inst \S+ \[' "$WORK/apt_sim_$v.out" | awk '{print $2}' | tr '\n' ' ' || true)
  [ -n "$UPG" ] && echo "already-installed packages that would be UPGRADED: $UPG"
  if echo " $UPG " | grep -qE ' (gcc-[0-9]+|g\+\+-[0-9]+|cpp-[0-9]+|gcc|cpp|libc6|libc6-dev|linux-libc-dev|libgcc-[0-9]+-dev) '; then
    echo "WARNING: this would upgrade gcc and/or libc headers. The chapter-2 environment (Tigress + gcc 15.2,"
    echo "         headers that end up inside the generated .c files) must stay reproducible from a snapshot"
    echo "         taken BEFORE this step. Make sure that snapshot exists before answering y."
  fi
  if [ $YES -eq 0 ]; then
    read -r -p "Install these packages with apt? [y/N] " a
    case "$a" in y|Y|yes) ;; *) echo "Stopped, nothing installed."; exit 1 ;; esac
  fi
  # shellcheck disable=SC2086
  $SUDO apt-get install -y $PKGS || return 2
  INSTALLED_FOR="$INSTALLED_FOR $v"
}

# C++ toolchain for building KLEE with clang++-V. Found on Kali (Nov 2026): after a full-upgrade the
# default libstdc++ is GCC 16's, and clang++-18 cannot compile those headers ("member access into
# incomplete type __normal_iterator"); clang++-18 works with GCC 15's libstdc++, and clang++-19 works
# with GCC 16's (tested on a full KLEE build). "-include cstdint": LLVM 18's SmallVector.h relies on a
# transitive <cstdint> that newer libstdc++ no longer provides.
# Fixed order of attempts (LLVM 18 is the version KLEE 3.3 recommends):
TC_ORDER="${TC_ORDER:-18:default 18:gcc15 19:default 19:gcc15 17:default}"
tc_flags() {   # $1 = default|gcc15
  case "$1" in
    default) echo "-include cstdint" ;;
    gcc15)   if [ -d /usr/lib/gcc/x86_64-linux-gnu/15 ] && [ -d /usr/include/c++/15 ]; then
               echo "--gcc-install-dir=/usr/lib/gcc/x86_64-linux-gnu/15 -include cstdint"; else return 1; fi ;;
    *) return 1 ;;
  esac
}
probe_tc() {   # $1 = LLVM version, $2 = flags: compile LLVM headers, then link and run a small C++ program
  local v=$1 f=$2 P="$WORK/probe"
  mkdir -p "$P"
  printf '#include <string>\n#include <vector>\n#include <stack>\n#include "llvm/ADT/SmallVector.h"\n#include "llvm/Support/FileSystem.h"\n#include "llvm/Support/Error.h"\n#include "llvm/IR/Module.h"\nint main(){return 0;}\n' > "$P/llvm.cpp"
  printf '#include <string>\n#include <vector>\nint main(){ std::vector<std::string> v{"a"}; return (int)v.size()-1; }\n' > "$P/run.cpp"
  # shellcheck disable=SC2086
  "/usr/bin/clang++-$v" $f -std=gnu++17 -I"/usr/lib/llvm-$v/include" -fsyntax-only "$P/llvm.cpp" > "$P/probe_$v.log" 2>&1 || return 1
  # shellcheck disable=SC2086
  "/usr/bin/clang++-$v" $f -o "$P/run" "$P/run.cpp" >> "$P/probe_$v.log" 2>&1 && "$P/run"
}

build_klee() {   # $1 = LLVM version, $2 = C/C++ flags; returns 0 on success
  local v=$1 f=$2 LD="/usr/lib/llvm-$v" AMODE KASSERT TCMALLOC
  cd "$WORK"
  if [ ! -d klee-src ]; then
    if ! git clone --depth 1 --branch "$KLEE_TAG" https://github.com/klee/klee.git klee-src; then
      echo "STOP: could not download KLEE from GitHub (internet?). Just run the script again."; exit 3
    fi
  fi
  GOT=$(git -C klee-src rev-parse HEAD)
  echo "KLEE source commit: $GOT"
  if [ "$GOT" != "$KLEE_COMMIT" ]; then echo "Unexpected commit for $KLEE_TAG (expected $KLEE_COMMIT). Stopping."; exit 1; fi
  # KLEE's own assertions must match LLVM's assertion mode. With ENABLE_KLEE_ASSERTS=ON KLEE compiles
  # LLVM headers with -UNDEBUG; LLVM 19's TargetLowering.h has a virtual method only under !NDEBUG
  # (verifyTargetSDNode), so against a release (no-assertions) libLLVM the vtables disagree and KLEE
  # segfaults on any inline asm (tested: LLVM 19.1.1, crash in RaiseAsmPass -> ParseConstraints).
  AMODE=$("$LD/bin/llvm-config" --assertion-mode 2>/dev/null || echo OFF)
  if [ "$AMODE" = "ON" ]; then KASSERT=ON; else KASSERT=OFF; fi
  if [ -e /usr/lib/x86_64-linux-gnu/libtcmalloc.so ] || [ -e /usr/lib/x86_64-linux-gnu/libtcmalloc_minimal.so ]; then TCMALLOC=ON; else TCMALLOC=OFF; fi
  echo "LLVM $v, assertion mode $AMODE -> ENABLE_KLEE_ASSERTS=$KASSERT, tcmalloc=$TCMALLOC, C/C++ flags: $f"
  rm -rf klee-build
  cmake -G Ninja -S klee-src -B klee-build \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo -DENABLE_KLEE_ASSERTS="$KASSERT" \
    -DCMAKE_C_COMPILER="/usr/bin/clang-$v" -DCMAKE_CXX_COMPILER="/usr/bin/clang++-$v" \
    -DCMAKE_CXX_FLAGS="$f" \
    -DLLVM_DIR="$LD/lib/cmake/llvm" -DLLVMCC="/usr/bin/clang-$v" -DLLVMCXX="/usr/bin/clang++-$v" \
    -DENABLE_SOLVER_Z3=ON -DENABLE_SOLVER_STP=OFF -DENABLE_SOLVER_METASMT=OFF \
    -DENABLE_POSIX_RUNTIME=OFF -DENABLE_KLEE_UCLIBC=OFF \
    -DENABLE_UNIT_TESTS=OFF -DENABLE_SYSTEM_TESTS=OFF -DENABLE_TCMALLOC="$TCMALLOC" \
    -DKLEE_RUNTIME_BUILD_TYPE=Debug+Asserts -DCMAKE_INSTALL_PREFIX="$PREFIX" || return 1
  ninja -C klee-build -j "$JOBS" || return 1
  ninja -C klee-build install || return 1
}

V=""; TCSEL=""
for c in $TC_ORDER; do
  v=${c%%:*}; tc=${c#*:}
  if ! have "llvm-$v-dev" || ! have "clang-$v"; then echo "[$c] LLVM $v not offered by apt, skipped"; continue; fi
  echo "=== [$c] trying LLVM $v with C++ toolchain '$tc'"
  ensure_packages "$v" || { echo "[$c] packages could not be installed, skipped"; continue; }
  if ! f=$(tc_flags "$tc"); then echo "[$c] toolchain '$tc' not present, skipped"; continue; fi
  if ! probe_tc "$v" "$f"; then
    echo "[$c] probe failed (clang++-$v cannot compile LLVM headers with this libstdc++); first errors:"
    grep -m3 'error:' "$WORK/probe/probe_$v.log" || true
    continue
  fi
  echo "[$c] probe OK, building KLEE"
  if build_klee "$v" "$f"; then V=$v; TCSEL=$tc; break; fi
  echo "[$c] BUILD FAILED, trying the next option"
done
GCC_AFTER=$(gcc --version 2>/dev/null | head -1 || true)
echo "gcc after:  $GCC_AFTER"
[ "$GCC_BEFORE" != "$GCC_AFTER" ] && echo "WARNING: gcc version changed by the installation (record this)."
if [ -z "$V" ]; then
  echo "No option in [$TC_ORDER] produced a working KLEE build. Send me this log: $LOG"; exit 1
fi
echo "SELECTED LLVM $V, C++ toolchain: $TCSEL"

# ---------------------------------------------------------------- 4. smoke test
T="$WORK/smoke"; rm -rf "$T"; mkdir -p "$T"
cat > "$T/s.c" <<'EOF'
#include "klee/klee.h"
int main(void) {
  unsigned x;
  __asm__ volatile ("##_ANNOTATION_SMOKE_TEST" :);   /* same kind of asm as Tigress annotations */
  __asm__ volatile ("" ::: "memory");
  klee_make_symbolic(&x, sizeof x, "x");
  klee_assert(x * 3u + 7u != 100u);
  return 0;
}
EOF
"/usr/bin/clang-$V" -emit-llvm -c -g -O0 -Xclang -disable-O0-optnone -I "$PREFIX/include" -o "$T/s.bc" "$T/s.c"
"$PREFIX/bin/klee" --output-dir="$T/out" --max-time=60s "$T/s.bc" > "$T/klee.log" 2>&1 || true
if ls "$T/out/"*.assert.err >/dev/null 2>&1; then
  echo "SMOKE TEST: OK (KLEE ran through inline asm and found the assertion failure)"
else
  echo "SMOKE TEST: FAILED"; tail -20 "$T/klee.log"; echo "Send me this log: $LOG"; exit 1
fi
"$PREFIX/bin/klee" --version
echo
echo "DONE. KLEE is in $PREFIX/bin (run_install_3b.sh finds it there by itself)."
echo "Build files in $WORK can be deleted later (about 1-2 GB)."
