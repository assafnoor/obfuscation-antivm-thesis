#!/usr/bin/env python3
"""T-name test (PREREG_3.3 §3, §7): the feature vector must not change when every name in the IR is
replaced by a random one.  For each .ll file:
  A = irfeat(file, target)
  B = irfeat(instnamer(file), target)              # every value / block gets a name
  C = irfeat(random_rename(instnamer(file)), map(target))   # all names (values, blocks, globals,
                                                    # functions, struct types) replaced at random
PASS iff A == B == C for every file.
usage: tname.py <irfeat> <seed> <target> <file.ll>...
"""
import json, random, re, subprocess, sys, tempfile, os

ID = r'[-a-zA-Z$._][-a-zA-Z$._0-9]*'

def split_strings(line):
    """yield (is_code, text); quoted strings that are NOT identifiers (%"x", @"x") are not code."""
    out, i, n = [], 0, len(line)
    buf = ''
    while i < n:
        c = line[i]
        if c == ';' :                              # comment to end of line
            buf += line[i:]; break
        if c == '"':
            j = line.index('"', i + 1)
            if buf.endswith('%') or buf.endswith('@'):   # quoted identifier: keep as code token
                buf += line[i:j + 1]
            else:
                out.append((True, buf)); buf = ''
                out.append((False, line[i:j + 1]))
            i = j + 1; continue
        buf += c; i += 1
    out.append((True, buf))
    return out

def rename(text, rng, target):
    m = {}
    def new(old, sigil):
        if old.startswith('llvm.') or (sigil == '%' and old.isdigit()):
            return old
        k = (sigil, old)
        if k not in m:
            m[k] = 'n' + ''.join(rng.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(12))
        return m[k]
    def sub_code(code):
        code = re.sub(r'([%@])("(?:[^"]*)"|' + ID + ')',
                      lambda mm: mm.group(1) + new(mm.group(2).strip('"'), mm.group(1)), code)
        return code
    out = []
    for line in text.split('\n'):
        lm = re.match(r'^(' + ID + r'|"[^"]*"):(.*)$', line)     # label definition at line start
        if lm and not line.startswith(('define', 'declare', 'target', 'source_filename', 'attributes')):
            lab = new(lm.group(1).strip('"'), '%')
            rest = ''.join(sub_code(t) if code else t for code, t in split_strings(lm.group(2)))
            out.append(lab + ':' + rest); continue
        out.append(''.join(sub_code(t) if code else t for code, t in split_strings(line)))
    return '\n'.join(out), new(target, '@')

def feats(irfeat, ll, target):
    r = subprocess.run([irfeat, ll, target], capture_output=True, text=True)
    if r.returncode != 0: raise RuntimeError(r.stderr[:500])
    return json.loads(r.stdout)

def main():
    irfeat, seed, target, files = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4:]
    rng = random.Random(seed)
    bad = 0
    with tempfile.TemporaryDirectory() as td:
        for f in files:
            A = feats(irfeat, f, target)
            named = os.path.join(td, 'named.ll')
            subprocess.run(['opt-18', '-passes=instnamer', '-S', f, '-o', named], check=True)
            B = feats(irfeat, named, target)
            txt, t2 = rename(open(named).read(), rng, target)
            ren = os.path.join(td, 'ren.ll'); open(ren, 'w').write(txt)
            subprocess.run(['opt-18', '-passes=verify', '-disable-output', ren], check=True)  # still valid IR
            leftover = sorted(set(re.findall(r'_TIG_\w+|SECRET_1|OPAQUE\w*', txt)))
            C = feats(irfeat, ren, t2)
            ok = (A == B == C) and not leftover
            if not ok:
                bad += 1
                diff = {k: (A[k], B.get(k), C.get(k)) for k in A if not (A[k] == B.get(k) == C.get(k))}
                print('FAIL', f, 'diff', diff, 'leftover names', leftover[:5])
    print(f'T-name: files={len(files)} fail={bad} -> {"PASS" if bad == 0 else "FAIL"}')
    sys.exit(1 if bad else 0)

if __name__ == '__main__':
    main()
