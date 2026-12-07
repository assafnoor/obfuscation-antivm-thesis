#!/usr/bin/env bash
# deflat + simplifycfg on every demo sample (target SECRET_1), then m1 and normalized stats
D=/home/claude/data/demo/samples_demo; L=/home/claude/work/ir_check/ll
for f in $L/*.ll; do
  n=$(basename $f .ll); case $n in *__ORIG) continue;; esac
  o=${n%%__*}
  st=$(/home/claude/dev33/deflat $f SECRET_1 $n.df.ll 2>$n.err) || { echo -e "$n\tDEFLAT_FAIL\t$(head -c 200 $n.err)"; continue; }
  opt-18 -passes=simplifycfg -S $n.df.ll -o $n.out.ll 2>>$n.err || { echo -e "$n\tOPT_FAIL"; continue; }
  m1=$(python3 /home/claude/dev33/src/m1check.py $D/${o}__F_sb/original.c $n.out.ll --cache /home/claude/work/m1cache)
  echo -e "$n\t$st\t$m1"
done
