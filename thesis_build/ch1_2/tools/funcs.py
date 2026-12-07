import re,sys,os
def funcs(path):
    t=open(path,errors='replace').read().split('\n'); out={}; cur=None
    for ln in t:
        m=re.match(r'/\* BEGIN FUNCTION-DEF (\S+) ',ln)
        if m: cur=m.group(1); out[cur]=[]; continue
        if re.match(r'/\* END FUNCTION-DEF ',ln): cur=None; continue
        if cur is not None and not ln.startswith('#line'): out[cur].append(ln)
    return out
if __name__=='__main__':
    D=sys.argv[1]
    for s in ['F_sb','AO_k2','EA_R1','SP','AO-F']:
        f=funcs(os.path.join(D+'__'+s,'obfuscated.c'))
        for n,l in f.items():
            if 'SECRET' in n:
                print(s,n,'lines',len(l),'chars',sum(len(x) for x in l),'maxline',max(len(x) for x in l))
    f=funcs(os.path.join(D+'__F_sb','original.c'))['SECRET_1']; print('orig lines',len(f))
