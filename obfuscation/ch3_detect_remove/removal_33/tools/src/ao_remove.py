#!/usr/bin/env python3
"""AO removal step, method (b) of PREREG_3.3 Т1.4 (dev log §8, §14).
  1. SSA copy: opt -passes=mem2reg;
  2. aoprune instrument (on the SSA copy): input-independent conditional branches of the target get a
     logging call;
  3. the instrumented program is built (clang-18 -O0 + ao_log.c) and run on N_OBS = 32 observation inputs
     (random.Random(20261121), disjoint from the m1 inputs), timeout 100 s per run;
  4. a candidate whose condition took ONE value in every run where it executed is decided; never-executed
     or varying candidates are left alone;
  5. the decisions are applied
       --memform : to the -O0 memory form, by block index (aoprune prune-blocks; mem2reg keeps blocks and
                   their order), then opt simplifycfg,dse,dce — used BEFORE the F step, because the F step
                   needs the memory form and opaque branches inside the dispatcher block it;
       default   : to the SSA copy (aoprune prune), then opt simplifycfg,dce — used AFTER the F step;
  6. steps 1-5 repeat (at most 4 rounds) while something is pruned (a predicate that read another one
     through a phi becomes a candidate once the first branch is gone).
usage: ao_remove.py <aoprune> <ao_log.c> <in.ll> <function> <out.ll> [--memform]  -> JSON stats
"""
import json, os, random, subprocess, sys, tempfile, time
T_RUN = 100
N_OBS = 32
_r = random.Random(20261121)
OBS = [str(_r.getrandbits(64)) for _ in range(N_OBS)]


def main():
    tool, logc, fin, fn, fout = sys.argv[1:6]
    memform = "--memform" in sys.argv
    t0 = time.time()
    st = {"mode": "memform" if memform else "ssa", "candidates": 0, "pruned": 0, "never_executed": 0, "varying": 0,
          "rounds": 0, "observation_inputs": N_OBS}
    with tempfile.TemporaryDirectory() as td:
        cur = os.path.join(td, "r0.ll")
        if memform:
            subprocess.run(["cp", fin, cur], check=True)
        else:
            subprocess.run(["opt-18", "-passes=mem2reg", "-S", fin, "-o", cur], check=True, capture_output=True)
        for rnd in range(1, 5):
            ssa = os.path.join(td, f"ssa{rnd}.ll")
            if memform:
                subprocess.run(["opt-18", "-passes=mem2reg", "-S", cur, "-o", ssa], check=True, capture_output=True)
            else:
                ssa = cur
            ins = os.path.join(td, f"ins{rnd}.ll"); exe = os.path.join(td, f"ins{rnd}")
            r = subprocess.run([tool, "instrument", ssa, fn, ins], capture_output=True, text=True, check=True)
            cands = json.loads(r.stdout)
            if rnd == 1: st["candidates"] = len(cands)
            dec_id, dec_blk = {}, {}; never = varying = 0
            if cands:
                subprocess.run(["clang-18", "-O0", "-w", ins, logc, "-o", exe], check=True, capture_output=True)
                seen = {}
                for k, x in enumerate(OBS):
                    lg = os.path.join(td, f"log{rnd}_{k}.txt")
                    try:
                        subprocess.run([exe, x], capture_output=True, timeout=T_RUN, env={**os.environ, "AO_LOG": lg},
                                       stdin=subprocess.DEVNULL)
                    except subprocess.TimeoutExpired:
                        pass
                    if os.path.exists(lg):
                        for line in open(lg):
                            i, v = map(int, line.split()); seen.setdefault(i, set()).add(v)
                for c in cands:
                    i = c["id"]
                    if i not in seen: never += 1
                    elif len(seen[i]) > 1: varying += 1
                    else:
                        v = next(iter(seen[i])); dec_id[str(i)] = v; dec_blk[str(c["block"])] = v
            st["never_executed"], st["varying"] = never, varying      # values of the last round
            if not dec_id:
                break
            pr = os.path.join(td, f"pr{rnd}.ll"); nxt = os.path.join(td, f"r{rnd}.ll")
            dj = os.path.join(td, f"dec{rnd}.json")
            if memform:
                json.dump(dec_blk, open(dj, "w"))
                subprocess.run([tool, "prune-blocks", cur, fn, dj, pr], check=True, capture_output=True)
                subprocess.run(["opt-18", "-passes=simplifycfg,dse,dce", "-S", pr, "-o", nxt], check=True, capture_output=True)
            else:
                json.dump(dec_id, open(dj, "w"))
                subprocess.run([tool, "prune", cur, fn, dj, pr], check=True, capture_output=True)
                subprocess.run(["opt-18", "-passes=simplifycfg,dce", "-S", pr, "-o", nxt], check=True, capture_output=True)
            st["pruned"] += len(dec_id); st["rounds"] = rnd; cur = nxt
        subprocess.run(["cp", cur, fout], check=True)
    st["seconds"] = round(time.time() - t0, 2)
    print(json.dumps(st))


if __name__ == "__main__":
    main()
