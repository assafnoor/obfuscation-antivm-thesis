import re, sys
def fn_body(ll, name):
    lines = open(ll).read().split("\n")
    out = []; inside = False
    for L in lines:
        if not inside and L.startswith("define") and re.search(r"@%s\(" % re.escape(name), L):
            inside = True; continue
        if inside:
            if L.startswith("}"): break
            out.append(L)
    return out
def stats(ll, name="SECRET_1"):
    b = fn_body(ll, name)
    blocks = 1; ins = []
    for L in b:
        s = L.strip()
        if not s or s.startswith(";"): continue
        if re.match(r"^[\w.\-]+:", s): blocks += 1; continue
        if s.startswith("]") or re.match(r"^i\d+ ", s) or s.startswith("label "): continue  # switch/indirectbr continuation lines
        ins.append(s)
    ops = {}
    for s in ins:
        m = re.match(r"(?:%[\w.\-]+\s*=\s*)?([a-z_]\w*)", s)
        op = m.group(1); ops[op] = ops.get(op, 0) + 1
    return blocks, len(ins), ops
if __name__ == "__main__":
    for f in sys.argv[1:]:
        bl, n, ops = stats(f)
        bit = sum(ops.get(k,0) for k in ("and","or","xor"))
        print(f"{f.split('/')[-1]:40s} blocks={bl:3d} instr={n:4d} and/or/xor={bit:3d} shl={ops.get('shl',0)} switch={ops.get('switch',0)} indirectbr={ops.get('indirectbr',0)}")
