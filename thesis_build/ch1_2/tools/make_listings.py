"""Write Appendix A listings for s10_seed6_b1 from samples_demo (read-only).
Presentation-only changes: '#line' directives and BEGIN/END FUNCTION-DEF comments removed;
lines longer than 1000 characters (the opaque-predicate expressions) shortened with an explicit marker."""
import sys, os, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from funcs import funcs
D, OUT = sys.argv[1], sys.argv[2]
P = "s10_seed6_b1"
def short(l):
    if len(l) <= 1000: return l
    head, tail = l[:150], l[-40:]
    n = len(l) - 190
    return f"{head} /* … опущено {n:,} симв. … */ {tail}".replace(",", " ")
def write(name, chunks, src):
    lines = []
    for fn in chunks:
        if lines: lines.append("")
        lines += [short(x) for x in fn]
    while lines and not lines[-1].strip(): lines.pop()
    open(os.path.join(OUT, name), "w").write("\n".join(lines) + "\n")
    print(name, len(lines), "lines; source sha256", hashlib.sha256(open(src, "rb").read()).hexdigest()[:12])
o = os.path.join(D, P + "__F_sb", "original.c"); f = funcs(o)
write("a1_original.c", [f["SECRET_1"], f["main"]], o)
for name, scen, order in [("a2_AO_k2.c", "AO_k2", None), ("a3_F_sb.c", "F_sb", None), ("a4_EA_R1.c", "EA_R1", None),
                          ("a5_SP.c", "SP", "split"), ("a6_AO-F.c", "AO-F", None)]:
    p = os.path.join(D, P + "__" + scen, "obfuscated.c"); g = funcs(p)
    if order == "split":
        nf = sorted([k for k in g if "SECRET_1_split" in k])
        chunks = [g["SECRET_1"]] + [g[k] for k in nf]
    else:
        chunks = [g["SECRET_1"]]
    write(name, chunks, p)
