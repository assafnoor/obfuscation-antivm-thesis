#!/usr/bin/env python3
"""Lemma used by ea_simplify.product_rule (dev log §12):  for all x, y in Z/2^w (w = 8, 16, 32, 64)
     (x & y) * (x | y) + (x & ~y) * (~x & y) == x * y
Direct SMT query is not solved by Z3 for w >= 16 within 5 min, so the proof is split in two sound steps:
  (1) bitwise facts, proved by Z3:  with a = x&y, b = x&~y, c = ~x&y:   x == a+b,  y == a+c,  x|y == a+b+c
  (2) ring identity:  A*(A+B+C) + B*C - (A+B)*(A+C) == 0  for all A, B, C  (true in every commutative ring;
      checked by Z3's sum-of-monomials normalisation, which must return the constant 0)
  Substituting (1) into (2) gives the lemma.  Prints one line per width; exit 0 iff all proved."""
import sys, z3
ok = True
for w in (8, 16, 32, 64):
    x, y = z3.BitVecs("x y", w)
    a, b, c = x & y, x & ~y, ~x & y
    s = z3.Solver(); s.set("timeout", 60000)
    s.add(z3.Not(z3.And(x == a + b, y == a + c, (x | y) == a + b + c)))
    r1 = s.check()
    A, B, C = z3.BitVecs("A B C", w)
    r2 = z3.simplify(A * (A + B + C) + B * C - (A + B) * (A + C), som=True)
    good = (r1 == z3.unsat) and z3.is_bv_value(r2) and r2.as_long() == 0
    ok &= good
    print(f"w={w}: bitwise facts {r1}; ring identity normal form {r2}; lemma {'PROVED' if good else 'NOT PROVED'}")
sys.exit(0 if ok else 1)
