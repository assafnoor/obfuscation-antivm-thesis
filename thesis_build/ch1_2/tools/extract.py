"""Metrics of SECRET_1 for the 6 demo origins before/after selected scenarios (read-only on samples_demo)."""
import json, sys, os, glob, re
D = sys.argv[1]
ORIG = ["s10_seed6_b1","s02_seed7_b1","s16_seed6_b1","s15_seed6_b1","x1_seed8_b1","x4_seed6_b3"]
SCEN = ["AO_k2","F_sb","EA_R1","SP","AO-F"]
def mc(path, name="SECRET_1"):
    d = json.load(open(path)); r = {}
    for e in d:
        if e.get("name") != name: continue
        if e["metric"] == "McCabe": r.update(V=e["value"], N=e["N"], E=e["E"])
        if e["metric"] == "Halstead": r["NH"] = e["N"]
    return r
def last_metrics(sd):
    fs = sorted(glob.glob(os.path.join(sd, "metrics_s*.json")), key=lambda p: int(re.search(r"s(\d+)\.json", p).group(1)))
    return fs[0], fs[-1]
def m_blocks(sd):
    return sum(1 for ln in open(os.path.join(sd, "tigress.log"), errors="replace") if re.match(r"\s*BLOCK \d+ \{", ln))
def level(r, axis):
    import math
    if axis == "C":
        if r == 1: return "C0"
        if r < 1: return "C<0"
        return "C%d" % min(4, math.ceil(math.log2(r)) if r > 1 else 0)
    if r <= 1: return "S0"
    return "S%d" % min(4, math.ceil(math.log2(r)))
out = {}
for o in ORIG:
    s0p, _ = last_metrics(os.path.join(D, f"{o}__F_sb"))
    base = mc(s0p); out[o] = {"orig": base}
    for s in SCEN:
        sd = os.path.join(D, f"{o}__{s}"); _, lp = last_metrics(sd)
        r = mc(lp); row = dict(r)
        if s == "SP":
            nf = open(os.path.join(sd, "new_functions.txt")).read().split()
            row["new"] = []
            for f in nf:
                mp = glob.glob(os.path.join(sd, "pass2", f"m_{f}.json"))[0]
                row["new"].append(mc(mp, f))
            row["sumV"] = r["V"] + sum(x["V"] for x in row["new"]); row["sumNH"] = r["NH"] + sum(x["NH"] for x in row["new"])
        if "F" in s.split("-") or s.startswith("F_"):
            row["m"] = m_blocks(sd)
        V = row.get("sumV", row["V"]); NH = row.get("sumNH", row["NH"])
        row["rhoV"] = V / base["V"]; row["rhoN"] = NH / base["NH"]
        row["C"] = level(row["rhoV"], "C"); row["S"] = level(row["rhoN"], "S")
        out[o][s] = row
json.dump(out, open(sys.argv[2], "w"), indent=1)
for o in ORIG:
    b = out[o]["orig"]; print(o, "orig V=%d N=%d E=%d NH=%d" % (b["V"], b["N"], b["E"], b["NH"]))
    for s in SCEN:
        r = out[o][s]
        extra = (" sumV=%d sumNH=%d new=%s" % (r["sumV"], r["sumNH"], [(x["V"], x["NH"]) for x in r["new"]])) if s == "SP" else ""
        print("   %-6s V=%-3d N=%-4d E=%-4d NH=%-5d m=%-3s rhoV=%.2f rhoN=%.2f %s %s%s" % (s, r["V"], r["N"], r["E"], r["NH"], r.get("m", "-"), r["rhoV"], r["rhoN"], r["C"], r["S"], extra))
