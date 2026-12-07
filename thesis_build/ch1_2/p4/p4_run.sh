#!/usr/bin/env bash
# P4 re-generation on the registered random draw (4.1_build_plan.md §3). Run on the Kali/Tigress VM, as a normal user,
# from a NEW empty folder that contains only this kit and the frozen files (p4_draw.json, selection_coreutils.json,
# selection_large.json). Nothing from the old work folders is used except copies of the registered tools/config.
#   bash p4_run.sh <dobf-pipeline folder> <coreutils-9.10.tar.xz> <sqlite-amalgamation-3540100.zip> <folder with the unpacked dobf_meta zips>
# Every step logs to p4_*.log; a failing step is recorded and the next one still runs. Resumable: re-run the same command.
set -uo pipefail
PIPE=${1:?pipeline folder}; TARBALL=$(realpath "${2:?coreutils tarball}"); SQLZIP=$(realpath "${3:?sqlite zip}"); META=$(realpath "${4:?meta folder}")
: "${TIGRESS_HOME:?TIGRESS_HOME is not set}"
step() { echo "== $(date -u +%FT%TZ) $*" | tee -a p4_steps.log; }
mkdir -p tools config
for f in run32a.sh dobf_newfuncs.py generate_one.py coreutils_layer.py large_layer.py; do cp -n "$PIPE/tools/$f" tools/; done
for f in structures.txt structures_x.txt coreutils_inputs.json sqlite_cases.json recipes.json; do cp -n "$PIPE/config/$f" config/; done
step prepare
python3 -I p4_prepare.py --draw p4_draw.json --sel-coreutils selection_coreutils.json --sel-large selection_large.json || exit 1
{ date -u; uname -a; gcc --version | head -1; python3 --version; nproc; free -h; df -h .; } > p4_env.txt 2>&1
step "generate 18 synthetic origins";  bash p4_generate.sh            > p4_generate.log 2>&1 || echo "rc=$? (see log)"
step "run32a verify (demo origin)";    bash tools/run32a.sh verify    > p4_verify.log 2>&1   || echo "rc=$?"
step "run32a pilot (8 origins)";       bash tools/run32a.sh pilot     > p4_pilot.log 2>&1    || echo "rc=$?"
step "run32a confirm (9 origins)";     bash tools/run32a.sh confirm   > p4_confirm.log 2>&1  || echo "rc=$?"
step "coreutils build/screen/obfuscate (3 functions)"
python3 tools/coreutils_layer.py build --tarball "$TARBALL" --work cu_p4                                  > p4_cu.log 2>&1 || echo "build rc=$?"
python3 tools/coreutils_layer.py screen --work cu_p4 --programs cut,expr,seq                            >> p4_cu.log 2>&1 || echo "screen rc=$?"
python3 tools/coreutils_layer.py obfuscate --work cu_p4 --selection selection_p4_coreutils.json         >> p4_cu.log 2>&1 || echo "obfuscate rc=$?"
step "sqlite build/screen/obfuscate (3 functions; the Flatten samples took about 5.6 h in the original run)"
mkdir -p sqlite_src && unzip -o -q "$SQLZIP" -d sqlite_src
SRC=$(dirname "$(find sqlite_src -name sqlite3.c | head -1)")
python3 tools/large_layer.py build --src "$SRC" --work lrg_p4                                            > p4_lrg.log 2>&1 || echo "build rc=$?"
python3 tools/large_layer.py screen --work lrg_p4 --cases config/sqlite_cases.json                     >> p4_lrg.log 2>&1 || echo "screen rc=$?"
python3 tools/large_layer.py obfuscate --work lrg_p4 --selection selection_p4_large.json --cases config/sqlite_cases.json >> p4_lrg.log 2>&1 || echo "obfuscate rc=$?"
step compare
python3 -I p4_compare.py --draw p4_draw.json --meta "$META" \
  --rerun demo=samples_verify --rerun pilot=samples_pilot --rerun confirm=samples_confirm \
  --rerun coreutils=cu_p4/samples --rerun large=lrg_p4/samples \
  --gen-root validation_runs_quick --gen-root validation_runs_p4 \
  --archive coreutils="$TARBALL" --archive large="$SQLZIP"
step "done: send p4_report.txt, p4_rows.tsv, p4_tools_check.txt, p4_env.txt, p4_steps.log"
