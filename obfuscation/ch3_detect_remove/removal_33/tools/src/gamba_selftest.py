#!/usr/bin/env python3
"""Self-test of the GAMBA worker exactly as ea_simplify.py drives it (Gamba class, persistent process,
pipes).  The four s10_seed6_b1 EA_R1 expressions and GAMBA's outputs recorded in env_3.3.txt §4.
usage: gamba_selftest.py <gamba_src_dir>    exit 0 iff all four answers arrive in time and match."""
import sys, time, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ea_simplify as E
CASES = [("((~x & 790015903) + (x & ~790015903)) + 2*(x & 790015903)", "790015903+x"),
         ("(x ^ 416007498) - ((~x & 416007498) << 1)", "-416007498+x"),
         ("((x ^ y) + 2*(~x | y)) + 18446744073709551614*~x", "x+y"),
         ("((x ^ 287693057) & ~1626585122) + 1626585122", "1626585122+(-1626585123&(287693057^x))")]
g = E.Gamba(sys.argv[1]); ok = True
for expr, want in CASES:
    t = time.monotonic(); out, err = g(expr, 64); d = time.monotonic() - t
    good = (err is None and out == want); ok &= good
    print(f"{'PASS' if good else 'FAIL'} {d:5.1f}s  {expr}  ->  {out!r}{'' if good else '  expected ' + want + ' / ' + str(err)}")
g.close()
print("GAMBA SELFTEST", "PASS" if ok else "FAIL"); sys.exit(0 if ok else 1)
