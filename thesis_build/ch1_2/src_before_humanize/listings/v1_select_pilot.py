import json, random, collections, hashlib
q=json.load(open('quick_rows.json')); f=json.load(open('full_rows.json'))
for x in q: x['run']='quick'
for x in f: x['run']='full'
demo={x['sha'] for x in json.load(open('selection_demo.json'))['demo']}
cand=[x for x in q+f if x['pool']=='pool' and x['status']=='valid' and x['sha'] not in demo]
TOTAL=160; rng=random.Random(2026)
cells=[('O1',1),('O1',3),('O2',1),('O2',3),('O3',1),('O3',3)]
byc={c:[x for x in cand if (x['stratum'],x['bs'])==c] for c in cells}
quota={c:TOTAL//len(cells) for c in cells}
for c in rng.sample(cells, TOTAL%len(cells)): quota[c]+=1
assert all(len(byc[c])>=quota[c] for c in cells)
sel=[]
for c in cells:
    groups={}
    for sid in sorted({x['sid'] for x in byc[c]}):
        g=sorted([x for x in byc[c] if x['sid']==sid], key=lambda x:x['seed']); rng.shuffle(g); groups[sid]=g
    taken=[]
    while len(taken)<quota[c]:
        for sid in sorted(groups):
            if groups[sid] and len(taken)<quota[c]: taken.append(groups[sid].pop(0))
    sel+= [dict(cell=f"{c[0]}/b{c[1]}", sid=x['sid'], seed=x['seed'], bs=x['bs'], run=x['run'], V=x['V'], N=x['N'], E=x['E'], NH=x['NH'], B=x['B'], Ea=x['Ea'], stratum=x['stratum'], sha=x['sha'], dir=f"{x['sid']}_seed{x['seed']}_b{x['bs']}") for x in taken]
out=dict(select_seed=2026, frozen=True, frozen_utc=__import__("datetime").datetime.now(__import__("datetime").timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
  rule="PREREG_3.2a §1.1 (21 Oct 2026): cells (O,BoolSize) quota 26 + remainder 4 via rng.sample; within cell round-robin over sorted structures, each structure's candidates sorted by seed then rng.shuffle; single random.Random(2026)",
  candidates=len(cand), quota={f"{k[0]}/b{k[1]}":v for k,v in quota.items()}, n=len(sel), sources=sel)
s=json.dumps(out,indent=1,ensure_ascii=False); open('selection_pilot.json','w').write(s)
print(len(cand), out['quota'], len(sel), len({x['sha'] for x in sel}))
print(collections.Counter(x['sid'] for x in sel)); print(collections.Counter(x['run'] for x in sel))
print("B>0:",sum(1 for x in sel if x['B']), "Ea>0:", sum(1 for x in sel if x['Ea']))
