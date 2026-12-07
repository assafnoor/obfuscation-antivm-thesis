#!/usr/bin/env python3
"""POST-HOC diagnostic (defined 11 Nov 2026 AFTER seeing the drift_3b results; not part of the pre-fixed classes).

Question: are the PROGRAM_DIFFERS differences in obfuscated.c explained only by the per-run random token that Tigress
puts in every generated identifier (_TIG_<tag>_<4 chars>_...)?
Method: in each file, replace that file's token(s) by XXXX, then apply the same pre-fixed classifier
(drift_3b.classify_pair) to the token-normalized copies.
Input: c_files/ from drift_3b_results.tgz (obfuscated.c of the 33 samples of the first drift origin, for O, P, N_gcc15,
N_gcc16; gen.c of the 9 origins). Usage: drift_token_check.py C_FILES_DIR DRIFT_3B_PY OUT_DIR
"""
import collections, importlib.util, os, re, sys

TOKEN = re.compile(r"_TIG_([A-Za-z]{2})_([A-Za-z0-9]{4})_")
TOKEN_ASM = re.compile(r"-TIG-([A-Za-z]{2})-([A-Za-z0-9]{4})-")   # same token inside the __asm__ annotation strings


def load_classifier(path):
    spec = importlib.util.spec_from_file_location("drift_3b", path)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod


def normalize(src, dst):
    text = open(src, encoding="utf8", errors="replace").read()
    toks = collections.Counter(m.group(2) for m in TOKEN.finditer(text))
    toks.update(m.group(2) for m in TOKEN_ASM.finditer(text))
    for t in toks:
        text = re.sub(r"(_TIG_[A-Za-z]{2}_)" + re.escape(t) + "_", r"\1XXXX_", text)
        text = re.sub(r"(-TIG-[A-Za-z]{2}-)" + re.escape(t) + "-", r"\1XXXX-", text)
    open(dst, "w", encoding="utf8").write(text)
    return sorted(toks)


def main():
    cdir, clf_path, out = sys.argv[1:4]
    d3 = load_classifier(clf_path)
    os.makedirs(out, exist_ok=True)
    files = sorted(os.listdir(cdir))
    obf = collections.defaultdict(dict)
    for f in files:
        m = re.match(r"^(O|P|N_gcc15|N_gcc16)__(.+)__obfuscated\.c$", f)
        if m:
            obf[m.group(2)][m.group(1)] = os.path.join(cdir, f)
    pairs = [("O", "P"), ("O", "N_gcc15"), ("O", "N_gcc16"), ("P", "N_gcc15"), ("N_gcc15", "N_gcc16")]
    tally = {p: collections.Counter() for p in pairs}
    tokens_per_file = collections.Counter()
    rows = ["run_dir\tpair\tclass_raw\tclass_token_normalized\tdetail\tprogram_items_differing"]
    for rd, who in sorted(obf.items()):
        norm = {}
        for w, p in who.items():
            norm[w] = os.path.join(out, f"{w}__{rd}.c")
            tokens_per_file[len(normalize(p, norm[w]))] += 1
        for a, b in pairs:
            if a in who and b in who:
                raw = d3.classify_pair(who[a], who[b])["class"]
                c = d3.classify_pair(norm[a], norm[b])
                tally[(a, b)][c["class"]] += 1
                rows.append(f"{rd}\t{a}-{b}\t{raw}\t{c['class']}\t{d3.counts_str(c)}\t{' '.join(c.get('program_changed', []))}")
    lines = ["POST-HOC token check (defined after seeing the drift results)",
             f"samples: {len(obf)} (origin {', '.join(sorted({k.split('__')[0] for k in obf}))}); "
             f"distinct run tokens per file: {dict(tokens_per_file)}"]
    for p, t in tally.items():
        lines.append(f"{p[0]} vs {p[1]}: " + ", ".join(f"{k} {v}" for k, v in sorted(t.items())))
    open(os.path.join(out, "token_check_rows.tsv"), "w").write("\n".join(rows) + "\n")
    open(os.path.join(out, "token_check_report.txt"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
