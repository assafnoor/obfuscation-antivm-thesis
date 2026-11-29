#!/usr/bin/env python3
"""m1 (PREREG_3.3 §6.2): behaviour of a deobfuscated program vs the original.
Inputs: the 10 fixed dataset inputs + 100 random 64-bit values from random.Random(20261120).
Original: gcc -O0 -w <original.c>  (as in the dataset).  Candidate: clang-18 -O0 -w <cand.ll|cand.c>.
A difference in stdout or exit code on ANY input = failure.
usage: m1check.py <original.c> <candidate.ll|.c> [--cache DIR]   -> prints JSON, exit 0 = equivalent
"""
import hashlib, json, os, random, subprocess, sys, tempfile

FIXED = ["0", "1", "2", "3", "7", "42", "255", "1000", "65535", "123456789"]
_r = random.Random(20261120)
RANDOM = [str(_r.getrandbits(64)) for _ in range(100)]
INPUTS = FIXED + RANDOM
T_ORIG, T_CAND = 10, 100

def run_all(binary, timeout):
    out = []
    for x in INPUTS:
        try:
            p = subprocess.run([binary, x], capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
            out.append((p.stdout.decode(errors="replace"), p.returncode))
        except subprocess.TimeoutExpired:
            out.append(("<timeout>", None))
    return out

def expected(original_c, cache):
    h = hashlib.sha256(open(original_c, "rb").read()).hexdigest()[:16]
    cf = os.path.join(cache, f"orig_{h}.json") if cache else None
    if cf and os.path.exists(cf):
        return json.load(open(cf))
    with tempfile.TemporaryDirectory() as td:
        b = os.path.join(td, "orig")
        subprocess.run(["gcc", "-O0", "-w", "-o", b, original_c], check=True, capture_output=True)
        res = run_all(b, T_ORIG)
    if cf:
        os.makedirs(cache, exist_ok=True); json.dump(res, open(cf, "w"))
    return res

def main():
    orig, cand = sys.argv[1], sys.argv[2]
    cache = sys.argv[sys.argv.index("--cache") + 1] if "--cache" in sys.argv else None
    exp = expected(orig, cache)
    with tempfile.TemporaryDirectory() as td:
        b = os.path.join(td, "cand")
        flags = ["-D__malloc__(...)=__malloc__"] if cand.endswith(".c") else []
        p = subprocess.run(["clang-18", "-O0", "-w", *flags, "-o", b, cand], capture_output=True, text=True)
        if p.returncode != 0:
            print(json.dumps({"m1": False, "reason": "build_failed", "stderr": p.stderr[-400:]})); sys.exit(1)
        got = run_all(b, T_CAND)
    exp = [tuple(e) for e in exp]
    bad = [INPUTS[i] for i in range(len(INPUTS)) if got[i] != exp[i]]
    print(json.dumps({"m1": not bad, "inputs": len(INPUTS), "mismatches": len(bad), "first_mismatch": bad[:3]}))
    sys.exit(0 if not bad else 1)

if __name__ == "__main__":
    main()
