import json, subprocess, os, collections
IRF="/home/claude/dev33/irfeat"; L="/home/claude/work/ir_check"
N="mem2reg,instcombine<no-verify-fixpoint>,simplifycfg,dce"
def norm(src, dst, pre=None):
    if pre: subprocess.run(["opt-18", pre, "-S", src, "-o", dst+".pre.ll"], check=True, capture_output=True); src=dst+".pre.ll"
    subprocess.run(["opt-18", f"-passes={N}", "-S", src, "-o", dst], check=True, capture_output=True)
def st(p):
    x=json.loads(subprocess.run([IRF,p,"SECRET_1"],capture_output=True,text=True,check=True).stdout)
    return int(x["v_ir"]), int(x["n_instr"])
os.makedirs("n", exist_ok=True)
origins=["s02_seed7_b1","s10_seed6_b1","s15_seed6_b1","s16_seed6_b1","x1_seed8_b1","x4_seed6_b3"]
ref={}
for o in origins:
    norm(f"{L}/pt/{o}__PT.ll", f"n/{o}__PT.n.ll"); norm(f"{L}/pt/{o}__PT.ll", f"n/{o}__PT.o2n.ll", "-O2")
    norm(f"{L}/ll/{o}__ORIG.ll", f"n/{o}__GEN.n.ll")
    ref[o]=dict(pt=st(f"n/{o}__PT.n.ll"), pt_o2=st(f"n/{o}__PT.o2n.ll"), gen=st(f"n/{o}__GEN.n.ll"))
tab=collections.defaultdict(lambda: collections.Counter())
rows=[]
for sc in ["F_sb","F_sc","F_gb","F_sbS"]:
    for o in origins:
        n=f"{o}__{sc}"
        norm(f"{n}.out.ll", f"n/{n}.n.ll"); norm(f"{L}/ll/{n}.ll", f"n/{n}.o2n.ll", "-O2")
        d=st(f"n/{n}.n.ll"); b=st(f"n/{n}.o2n.ll"); r=ref[o]
        rows.append((n, d, b, r["pt"], r["pt_o2"], r["gen"]))
        t=tab[sc]; t["n"]+=1
        t["deflat==PT"]+= d[0]==r["pt"][0]; t["deflat==GEN"]+= d[0]==r["gen"][0]
        t["O2==PT"]+= b[0]==r["pt"][0]; t["O2==O2(PT)"]+= b[0]==r["pt_o2"][0]
for r in rows: print(f"{r[0]:22s} deflat V/I={r[1]}  O2 V/I={r[2]}  | ref N(PT)={r[3]} N(O2(PT))={r[4]} N(gen)={r[5]}")
print()
for sc,t in tab.items(): print(sc, dict(t))
