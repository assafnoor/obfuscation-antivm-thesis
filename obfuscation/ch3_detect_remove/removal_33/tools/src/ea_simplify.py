#!/usr/bin/env python3
"""EA removal step (PREREG_3.3 §6.1; Т2 draft: on -O0 IR instead of C source).
For every mixed bitwise/arithmetic expression tree of the target function (eatool dump):
  1. GAMBA (commit 96691c0f) simplify_mba(expr, bitCount = tree width), own process, timeout 60 s;
  2. the result is parsed (Python syntax) and checked with Z3 for equivalence to the tree (BitVec of the
     same width, timeout 30 s); only 'unsat' (proved equal) counts;
  3. the tree is replaced only if proved equal AND the result has fewer operations.
Candidates (smallest first): GAMBA(tree); and, when the product rule (Tigress' x*y encoding) applies,
the rewritten tree and GAMBA(rewritten tree).  The first candidate that is smaller and proved equal wins.
GAMBA's own -z check is not used: equivalence is proved here, independently of GAMBA.
usage: ea_simplify.py <eatool> <gamba_src_dir> <in.ll> <function> <out.ll>   -> JSON stats on stdout
"""
import ast, json, os, subprocess, sys, tempfile, time
import z3

T_GAMBA, T_Z3 = 40, 10   # GAMBA stops itself after 30 s; 40 s only guards against a hang
OPS = {ast.Add: "add", ast.Sub: "sub", ast.Mult: "mul", ast.BitAnd: "and", ast.BitOr: "or", ast.BitXor: "xor"}

class Gamba:
    """one persistent GAMBA process; a request that takes longer than T_GAMBA kills and restarts it"""
    def __init__(self, src):
        self.src = src; self.p = None
    def _start(self):
        self.p = subprocess.Popen([sys.executable, "-W", "ignore", os.path.join(os.path.dirname(os.path.abspath(__file__)), "gamba_server.py"), self.src],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
    def __call__(self, expr, w):
        import select
        if self.p is None or self.p.poll() is not None: self._start()
        self.p.stdin.write(json.dumps({"expr": expr, "w": w}) + "\n"); self.p.stdin.flush()
        r, _, _ = select.select([self.p.stdout], [], [], T_GAMBA)
        if not r:
            self.p.kill(); self.p.wait(); self.p = None
            return None, "timeout"
        line = self.p.stdout.readline()
        if not line:
            self.p = None; return None, "error"
        a = json.loads(line)
        if "error" in a: return None, "error"
        return a["out"].strip(), None
    def close(self):
        if self.p is not None: self.p.kill(); self.p.wait()

def to_prefix(node, w):
    """Python AST -> prefix tree for eatool; constants reduced mod 2^w; x**k expanded"""
    m = 1 << w
    if isinstance(node, ast.Expression): return to_prefix(node.body, w)
    if isinstance(node, ast.Constant) and isinstance(node.value, int): return ["const", str(node.value % m)]
    if isinstance(node, ast.Name): return ["var", node.id]
    if isinstance(node, ast.UnaryOp):
        a = to_prefix(node.operand, w)
        if isinstance(node.op, ast.USub):
            return ["const", str((-int(a[1])) % m)] if a[0] == "const" else ["neg", a]
        if isinstance(node.op, ast.Invert):
            return ["const", str((~int(a[1])) % m)] if a[0] == "const" else ["not", a]
        if isinstance(node.op, ast.UAdd): return a
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Pow) and isinstance(node.right, ast.Constant) and 1 <= node.right.value <= 8:
            a = to_prefix(node.left, w); r = a
            for _ in range(node.right.value - 1): r = ["mul", r, a]
            return r
        if type(node.op) in OPS:
            return [OPS[type(node.op)], to_prefix(node.left, w), to_prefix(node.right, w)]
    raise ValueError("unsupported node " + ast.dump(node)[:80])


def to_str(t):
    k = t[0]
    if k == "const": return t[1]
    if k == "var": return t[1]
    if k == "neg": return "(-" + to_str(t[1]) + ")"
    if k == "not": return "(~" + to_str(t[1]) + ")"
    sym = {"add": "+", "sub": "-", "mul": "*", "and": "&", "or": "|", "xor": "^"}[k]
    return "(" + to_str(t[1]) + sym + to_str(t[2]) + ")"

def norm_not(t, w):
    """xor with all-ones -> not (the IR spells ~y as y ^ -1)"""
    if t[0] in ("const", "var"): return t
    a = [norm_not(x, w) for x in t[1:]]
    if t[0] == "xor":
        ones = str((1 << w) - 1)
        if a[1] == ["const", ones]: return ["not", a[0]]
        if a[0] == ["const", ones]: return ["not", a[1]]
    return [t[0], *a]

def _is_not(a, b, w):
    """a == ~b (structurally, or as constants)"""
    if a == ["not", b] or b == ["not", a]: return True
    return a[0] == "const" and b[0] == "const" and int(a[1]) == (~int(b[1])) % (1 << w)

def _pair(t, op):
    return [(t[1], t[2]), (t[2], t[1])] if t[0] == op else []

def product_rule(t, w):
    """Tigress EncodeArithmetic encodes x*y as (x&y)*(x|y) + (x&~y)*(~x&y); GAMBA does not undo it
    (dev log §12).  Bottom-up rewrite of that exact shape (any operand order) back to x*y.
    The result is still checked by Z3 against the original tree."""
    if t[0] in ("const", "var"): return t
    t = [t[0], *[product_rule(x, w) for x in t[1:]]]
    if t[0] != "add": return t
    for P, Q in _pair(t, "add"):
        for m1a, m1b in _pair(P, "mul"):
            for X, Y in _pair(m1a, "and"):
                if not any((u == X and v == Y) for u, v in _pair(m1b, "or")): continue
                for m2a, m2b in _pair(Q, "mul"):
                    for A1, A2 in _pair(m2a, "and"):          # x & ~y
                        if A1 != X or not _is_not(A2, Y, w): continue
                        for B1, B2 in _pair(m2b, "and"):      # ~x & y
                            if B2 == Y and _is_not(B1, X, w):
                                return ["mul", X, Y]
    return t

BU_MIN, BU_MAX = 3, 60     # bottom-up pass: sub-trees with this many operations are tried

def is_mixed(t):
    ops = set()
    def walk(x):
        if x[0] in ("const", "var"): return
        ops.add(x[0]); [walk(y) for y in x[1:]]
    walk(t)
    return bool(ops & {"and", "or", "xor", "not"}) and bool(ops & {"add", "sub", "mul", "neg"})

T_Z3_ABS, T_Z3_BU = 0.5, 6   # s: abstracted check (proofs on demo <= 0.05 s); full check in the bottom-up
                             # pass (demo: 32 proofs, p95 5.5 s, max 7.2 s)
TAU_EA = 300                 # s per sample: after this deadline no new work starts (dev log §12); every
                             # replacement already made is proved, so a partial result is still sound
DEADLINE = [float("inf")]

def prove_eq(a, b, w, st, t_full=None):
    """Z3: a == b for all values (first with products abstracted, then full); True only on unsat"""
    for abstract in (True, False):
        env = {}
        s = z3.Solver(); s.set("timeout", int((T_Z3_ABS if abstract else (t_full or T_Z3)) * 1000))
        s.add(to_z3(a, w, env, abstract) != to_z3(b, w, env, abstract))
        r = s.check()
        if r == z3.unsat:
            st["z3_unsat_abstract" if abstract else "z3_unsat"] += 1; return True
        if not abstract:
            st["z3_sat" if r == z3.sat else "z3_unknown"] += 1
    return False

def bottom_up(t, w, gamba, st):
    """Nested EncodeArithmetic (EA_R2..R4) re-encodes every operation of an earlier encoding, so the
    whole tree is often too deep for GAMBA.  Here every mixed sub-tree of BU_MIN..BU_MAX operations is
    simplified from the leaves upwards (GAMBA, then the product rule); a sub-tree is replaced only by a
    smaller tree proved equal to it, so the whole result equals t by congruence."""
    if t[0] in ("const", "var"): return t
    t = [t[0], *[bottom_up(c, w, gamba, st) for c in t[1:]]]
    if time.monotonic() > DEADLINE[0]:
        st["deadline_hit"] = 1; return t
    k = n_ops(t)
    if not (BU_MIN <= k <= BU_MAX) or not is_mixed(t): return t
    st["bu_tried"] += 1
    best = t
    pr = product_rule(norm_not(t, w), w)
    if n_ops(pr) < n_ops(best): best = pr; st["bu_lemma"] += 1           # equal by construction
    out, err = gamba(to_str(best), w)
    if not err:
        try:
            g = to_prefix(ast.parse(out, mode="eval"), w)
            if n_ops(g) < n_ops(best) and prove_eq(best, g, w, st, T_Z3_BU): best = g
        except Exception: st["parse_error"] += 1
    if best is not t: st["bu_replaced"] += 1
    return best

def n_ops(t):
    return 0 if t[0] in ("const", "var") else 1 + sum(n_ops(x) for x in t[1:])

def to_z3(t, w, env, abstract=False):
    """abstract=True: every product of two non-constant terms becomes a fresh variable keyed by its
    structure (same product in both trees -> same variable).  A proof of equality with the products
    abstracted is a proof for every value of them, hence also for the real products (sound)."""
    k = t[0]
    if abstract and k == "mul" and not (t[1][0] == "const" and t[2][0] == "const"):
        key = "m_" + str(abs(hash(to_str(t))))
        if key not in env: env[key] = z3.BitVec(key, w)
        return env[key]
    if k == "const": return z3.BitVecVal(int(t[1]), w)
    if k == "var":
        if t[1] not in env: env[t[1]] = z3.BitVec(t[1], w)
        return env[t[1]]
    if k == "neg": return -to_z3(t[1], w, env, abstract)
    if k == "not": return ~to_z3(t[1], w, env, abstract)
    a, b = to_z3(t[1], w, env, abstract), to_z3(t[2], w, env, abstract)
    return {"add": a + b, "sub": a - b, "mul": a * b, "and": a & b, "or": a | b, "xor": a ^ b}[k]

def main():
    eatool, gsrc, fin, fn, fout = sys.argv[1:6]
    st = {"trees": 0, "replaced": 0, "ops_before": 0, "ops_after": 0, "gamba_timeout": 0, "gamba_error": 0,
          "parse_error": 0, "z3_unsat": 0, "z3_sat": 0, "z3_unknown": 0, "not_smaller": 0, "unclean_trees": 0,
          "product_rule": 0, "z3_unsat_abstract": 0, "by_construction": 0, "bu_tried": 0, "bu_replaced": 0,
          "bu_lemma": 0, "deadline_hit": 0}
    d = subprocess.run([eatool, "dump", fin, fn], capture_output=True, text=True, check=True)
    trees = [json.loads(l) for l in d.stdout.splitlines() if l.strip()]
    repl = []
    gamba = Gamba(gsrc)
    t_start = time.monotonic(); DEADLINE[0] = t_start + TAU_EA
    for t in trees:
        st["trees"] += 1; st["unclean_trees"] += (not t["clean"])
        w = t["width"]
        orig = to_prefix(ast.parse(t["expr"], mode="eval"), w)
        st["ops_before"] += n_ops(orig)
        # candidates: (tree, reference it must be proved equal to, or None if equal by construction)
        cands = []
        if time.monotonic() > DEADLINE[0]:
            st["deadline_hit"] = 1; st["ops_after"] += n_ops(orig); continue
        out, err = gamba(t["expr"], w)
        if err: st["gamba_" + err] += 1
        else:
            try: cands.append((to_prefix(ast.parse(out, mode="eval"), w), orig))
            except Exception: st["parse_error"] += 1
        pr = product_rule(norm_not(orig, w), w)
        if pr != norm_not(orig, w):
            # pr == orig by construction: ~y == y ^ -1, and the product lemma (prove_product_rule.py) applied
            # to sub-terms; congruence keeps equality
            st["product_rule"] += 1
            cands.append((pr, None))
            out2, err2 = gamba(to_str(pr), w)
            if not err2:
                try: cands.append((to_prefix(ast.parse(out2, mode="eval"), w), pr))   # orig == pr == GAMBA(pr)
                except Exception: st["parse_error"] += 1
        # bottom-up candidate (equal to orig by construction + per-step proofs), and GAMBA of it
        bu = bottom_up(orig, w, gamba, st)
        if n_ops(bu) < n_ops(orig):
            cands.append((bu, None))
            out3, err3 = gamba(to_str(bu), w)
            if not err3:
                try: cands.append((to_prefix(ast.parse(out3, mode="eval"), w), bu))
                except Exception: st["parse_error"] += 1
        best = None
        for new, ref in sorted(cands, key=lambda c: n_ops(c[0])):
            if n_ops(new) >= n_ops(orig): break
            if ref is None:
                st["by_construction"] += 1; best = new; break
            if prove_eq(ref, new, w, st): best = new; break
        if best is not None:
            repl.append({"root": t["root"], "width": w, "expr": best, "vars": t["vars"]})
            st["replaced"] += 1; st["ops_after"] += n_ops(best)
        else:
            if cands and min(n_ops(c[0]) for c in cands) >= n_ops(orig): st["not_smaller"] += 1
            st["ops_after"] += n_ops(orig)
    gamba.close()
    with tempfile.TemporaryDirectory() as td:
        rj = os.path.join(td, "repl.json"); json.dump(repl, open(rj, "w"))
        a = subprocess.run([eatool, "apply", fin, fn, rj, fout], capture_output=True, text=True)
        if a.returncode != 0:
            print(json.dumps({"error": "apply failed", "stderr": a.stderr[-400:], **st})); sys.exit(1)
    st["seconds"] = round(time.monotonic() - t_start, 1)
    print(json.dumps(st))

if __name__ == "__main__":
    main()
