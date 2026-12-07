#!/usr/bin/env python3
"""Drift test before amendment A2 (PREREG_3.2b.md, A1.10(a)). Standard library only; run with python3 -I.

Sub-commands
  toolcheck  --dir D                       hashes of the tool copies in D/tools and D/config vs the registered ones
  inventory  --name O --root R ...         what exists of the confirmatory samples in R (read-only)
  compare    --base O=R --other N=R2 ...   sample-by-sample comparison of re-generated files with the base

Nothing here writes outside --out / stdout, and nothing here runs Tigress or a compiler.
"""
import argparse, csv, difflib, hashlib, json, os, re, sys

SCRIPT_VERSION = "drift_3b v1 (2026-11-10)"

# registered tools (2.1_results_log_part2.md R42 inventory, as checked by p4_prepare.py; full hashes where known)
TOOLS = [
    ("tools/run32a.sh", "md5", "352c0ac63c06ccb3f594b7afc8a0249d", True),
    ("tools/dobf_newfuncs.py", "md5", "decb9f43", True),
    ("tools/generate_one.py", "sha256", "beea2b377a4f599ad512110d87b317bd79a7b694482c3c98f9c74a1a38a2be5f", True),
    ("config/structures.txt", "sha256", "28ba5d7fca13b4bd42564a0c39c6f04f3f0d990f5c1018244b434e3debc4d325", False),
    ("config/structures_x.txt", "sha256", "05c1e2c449389fd3993ae819aaf814153827c84f9146f981da8f3610dfee64a8", False),
]
# the 33 grid recipes, in the order of tools/run32a.sh
RECIPES = ("AO_k1 AO_k2 AO_k4 AO_k8 F_sb F_sc F_gb F_sbS EA_R1 EA_R2 EA_R3 EA_R4 SP "
           "AO-F AO-EA AO-SP F-AO F-EA F-SP EA-AO EA-F EA-SP SP-AO SP-F SP-EA "
           "AO-F_k1 F-AO_k1 AO-F_k4 F-AO_k4 AO-F_k8 F-AO_k8 AO-F-EA EA-AO-F").split()
RES_FIELDS = ("tigress_rc", "compile_rc", "equivalence", "mismatches", "obf_timeouts", "m_blocks", "n_new")


# ---------------------------------------------------------------- small helpers
def digest(path, kind="sha256"):
    h = hashlib.md5() if kind == "md5" else hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def read_list(path):
    """lines 'run dir cell' (confirm_origins.txt format) -> list of (run, dir, cell)"""
    out = []
    for line in open(path, encoding="utf8"):
        p = line.split()
        if len(p) >= 2:
            out.append((p[0], p[1], p[2] if len(p) > 2 else ""))
    return out


def read_registered(path):
    reg = {}
    for line in open(path, encoding="utf8"):
        p = line.split()
        if len(p) == 2:
            reg[p[1].split("/")[1]] = p[0]
    return reg


def results_rows(path):
    """(dir, recipe) -> list of rows of a run32a results.tsv (NUL bytes dropped, as in p4_compare.py)"""
    if not os.path.exists(path):
        return {}
    raw = open(path, "rb").read().replace(b"\x00", b"")
    out = {}
    for r in csv.DictReader(raw.decode("utf8", "replace").splitlines(), delimiter="\t"):
        if r.get("origin") and r.get("recipe"):
            out.setdefault((r["origin"], r["recipe"]), []).append(r)
    return out


def secret_tuple(path, fn="SECRET_1"):
    """(V, N, E, N_H) of fn from a Tigress SoftwareMetrics JSON, as in p4_compare.core_metrics"""
    try:
        d = json.load(open(path))
    except (OSError, ValueError):
        return None
    mc = [e for e in d if e.get("metric") == "McCabe" and e.get("name") == fn]
    hs = [e for e in d if e.get("metric") == "Halstead" and e.get("name") == fn]
    if len(mc) != 1 or len(hs) != 1:
        return None
    return (mc[0]["value"], mc[0]["N"], mc[0]["E"], hs[0]["N"])


def load_json(path):
    try:
        return json.load(open(path))
    except (OSError, ValueError):
        return None


def chain_of(d):
    """metrics chain of a sample folder: 'V,N,E,N_H|...' for metrics_s0.json, s1, ... (stops at the first missing)"""
    parts, i = [], 0
    while os.path.exists(os.path.join(d, f"metrics_s{i}.json")):
        t = secret_tuple(os.path.join(d, f"metrics_s{i}.json"))
        parts.append(",".join(map(str, t)) if t else "unparsed")
        i += 1
    return "|".join(parts), i


# ---------------------------------------------------------------- Tigress output structure
MARK = re.compile(r"^/\* (BEGIN|END) ([A-Z][A-Z-]*[A-Z]) (\S+)(.*?)\*/\s*$")
LINE_DIR = re.compile(r'^\s*#\s*(line\s+)?\d+(\s+"[^"]*")?(\s+\d+)*\s*$')
META_BLOCK = re.compile(r"^(BEGIN|END)-([A-Z]+)\s*$")


def norm_marker(attrs):
    a = re.sub(r"\b[VC]KEY=\d+", "", attrs)
    a = re.sub(r"(LOC=[^\s:]+):\d+", r"\1", a)
    a = re.sub(r"\s\d+\s*$", "", a.rstrip())
    return " ".join(a.split())


def parse_tigress_c(path):
    """Split a Tigress-produced C file into items delimited by /* BEGIN KIND NAME ... */ ... /* END KIND NAME ... */.
    Returns dict with: items {(kind, name, k): {'loc', 'origin', 'norm', 'raw_first'}}, meta {block: norm text},
    order [keys], other (normalized lines outside items and outside comment blocks)."""
    items, order, meta, other = {}, [], {}, []
    seen = {}
    cur = None; buf = []; mblock = None; mbuf = []
    with open(path, encoding="utf8", errors="replace") as f:
        lines = f.read().split("\n")
    for line in lines:
        m = MARK.match(line)
        if cur is None and mblock is None:
            mb = META_BLOCK.match(line.strip())
            if mb and mb.group(1) == "BEGIN":
                mblock = mb.group(2); mbuf = []; continue
        if mblock is not None:
            mb = META_BLOCK.match(line.strip())
            if mb and mb.group(1) == "END" and mb.group(2) == mblock:
                meta[mblock] = "\n".join(mbuf); mblock = None
            else:
                mbuf.append(line.rstrip())
            continue
        if m and m.group(1) == "BEGIN" and cur is None:
            kind, name, attrs = m.group(2), m.group(3), m.group(4)
            k = seen.get((kind, name), 0); seen[(kind, name)] = k + 1
            locm = re.search(r"LOC=(\S+)", attrs)
            cur = (kind, name, k, locm.group(1) if locm else "", norm_marker(attrs)); buf = []
            continue
        if m and m.group(1) == "END" and cur is not None and m.group(2) == cur[0] and m.group(3) == cur[1]:
            kind, name, k, loc, nattrs = cur
            body = [l.rstrip() for l in buf if not LINE_DIR.match(l)]
            paths = [m2.group(1) for m2 in (re.match(r'^\s*#\s*(?:line\s+)?\d+\s+"([^"]*)"', l) for l in buf) if m2]
            if loc.startswith("/"):
                origin = "header"
            elif loc.startswith("BUILTIN"):
                origin = "builtin"
            elif "SECRET" in name or name.startswith("_TIG_") or name == "main":
                origin = "program"
            elif name.startswith("__") and (kind != "FUNCTION-DEF" or (paths and paths[0].startswith("/usr/"))):
                origin = "header-inline"     # glibc inline helpers (__bswap_64, __uint16_identity, ...)
            else:
                origin = "program"
            items[(kind, name, k)] = {"loc": loc, "origin": origin,
                                      "norm": nattrs + "\n" + "\n".join(body)}
            order.append((kind, name, k)); cur = None
            continue
        if cur is not None:
            buf.append(line)
        elif not LINE_DIR.match(line) and line.strip():
            other.append(line.rstrip())
    return {"items": items, "order": order, "meta": meta, "other": other, "unclosed": cur is not None}


def classify_pair(path_a, path_b):
    """IDENTICAL | EQUAL_AFTER_NORMALIZATION | HEADER_ONLY | PROGRAM_DIFFERS | MISSING_A | MISSING_B | BOTH_MISSING,
    plus counts and the names of program items that differ."""
    ea, eb = os.path.exists(path_a), os.path.exists(path_b)
    if not ea or not eb:
        return {"class": "BOTH_MISSING" if not ea and not eb else ("MISSING_A" if not ea else "MISSING_B")}
    if digest(path_a) == digest(path_b):
        return {"class": "IDENTICAL"}
    A, B = parse_tigress_c(path_a), parse_tigress_c(path_b)
    res = {"counts": {}, "program_changed": [], "meta_changed": [], "unclosed": A["unclosed"] or B["unclosed"],
           "n_items": (len(A["items"]), len(B["items"]))}
    keys = set(A["items"]) | set(B["items"])
    for key in keys:
        ia, ib = A["items"].get(key), B["items"].get(key)
        origin = (ia or ib)["origin"]
        if ia and ib and ia["origin"] != ib["origin"]:
            origin = "program" if "program" in (ia["origin"], ib["origin"]) else ia["origin"]
        st = "same" if ia and ib and ia["norm"] == ib["norm"] else ("only_a" if not ib else "only_b" if not ia else "changed")
        res["counts"].setdefault(origin, {}).setdefault(st, 0)
        res["counts"][origin][st] += 1
        if origin == "program" and st != "same":
            res["program_changed"].append(f"{key[0]}:{key[1]}#{key[2]}({st})")
    for blk in sorted(set(A["meta"]) | set(B["meta"])):
        if A["meta"].get(blk) != B["meta"].get(blk):
            res["meta_changed"].append(blk)
    other_same = A["other"] == B["other"]
    nonprog_diff = any(st != "same" for o, c in res["counts"].items() if o != "program" for st in c)
    if res["program_changed"] or not other_same or res["unclosed"]:
        res["class"] = "PROGRAM_DIFFERS"
        if not other_same:
            res["program_changed"].append("text-outside-items")
    elif nonprog_diff or res["meta_changed"]:
        res["class"] = "HEADER_ONLY"
    else:
        res["class"] = "EQUAL_AFTER_NORMALIZATION"
    res["order_same"] = [k for k in A["order"] if k in B["items"]] == [k for k in B["order"] if k in A["items"]]
    return res


def counts_str(res):
    if "counts" not in res:
        return ""
    parts = []
    for o, c in sorted(res["counts"].items()):
        nz = {s: n for s, n in c.items() if s != "same"}
        if nz:
            parts.append(f"{o}: " + ",".join(f"{s}={n}" for s, n in sorted(nz.items())))
    if res.get("meta_changed"):
        parts.append("comment blocks: " + ",".join(res["meta_changed"]))
    if res.get("order_same") is False:
        parts.append("item order differs")
    if 0 in res.get("n_items", (1, 1)):
        parts.insert(0, "items parsed A/B = %d/%d" % res["n_items"])
    return "; ".join(parts) or "items equal after normalization"


def item_diff(path_a, path_b, limit=60):
    """normalized unified diff of the program items that differ (for the report)"""
    A, B = parse_tigress_c(path_a), parse_tigress_c(path_b)
    out = []
    for key in sorted(set(A["items"]) | set(B["items"])):
        ia, ib = A["items"].get(key), B["items"].get(key)
        origin = (ia or ib)["origin"]
        if origin != "program" or (ia and ib and ia["norm"] == ib["norm"]):
            continue
        d = list(difflib.unified_diff((ia or {"norm": ""})["norm"].split("\n"), (ib or {"norm": ""})["norm"].split("\n"),
                                      f"A {key[0]} {key[1]}", f"B {key[0]} {key[1]}", lineterm="", n=2))
        out += d[:limit] + (["... (truncated)"] if len(d) > limit else [])
    return out


# ---------------------------------------------------------------- sub-commands
def cmd_toolcheck(a):
    bad = 0
    lines = [f"toolcheck {a.dir} ({SCRIPT_VERSION})"]
    for rel, kind, exp, hard in TOOLS:
        p = os.path.join(a.dir, rel)
        if not os.path.exists(p):
            lines.append(f"MISSING {rel}"); bad += hard; continue
        got = digest(p, kind); ok = got.startswith(exp)
        tag = "OK  " if ok else ("DIFF" if hard else "WARN")
        lines.append(f"{tag} {rel}: {kind} {got} (registered {exp[:16]})")
        bad += (not ok) and hard
    print("\n".join(lines))
    return 3 if bad else 0


def cmd_inventory(a):
    origins = read_list(a.origins)
    if a.only:
        want = {d for _, d, _ in read_list(a.only)}
        origins = [o for o in origins if o[1] in want]
    reg = read_registered(a.registered)
    res = results_rows(os.path.join(a.root, a.samples, "results.tsv"))
    cols = ["origin", "recipe", "run_dir", "gen_sha_ok", "dir", "done", "orig_sha_ok", "obf_sha256", "obf_bytes",
            "n_metrics", "chain", "newf_sha256", "pass2_json", "res_rows"] + list(RES_FIELDS)
    rows, summ = [], {"origins": len(origins), "gen_present": 0, "gen_ok": 0, "samples": 0, "dir": 0, "done": 0,
                      "orig_ok": 0, "obf": 0, "res_one_row": 0, "res_ok_status": 0}
    for run, d, cell in origins:
        gp = os.path.join(a.root, a.gen_pattern.format(run=run, dir=d))
        gsha = digest(gp) if os.path.exists(gp) else None
        summ["gen_present"] += gsha is not None
        gok = "yes" if gsha and gsha == reg.get(d) else ("missing" if gsha is None else "NO")
        summ["gen_ok"] += gok == "yes"
        for rc in RECIPES:
            summ["samples"] += 1
            sd = os.path.join(a.root, a.samples, f"{d}__{rc}")
            r = {"origin": d, "recipe": rc, "run_dir": f"{d}__{rc}", "gen_sha_ok": gok}
            if not os.path.isdir(sd):
                r["dir"] = "no"; rows.append(r); continue
            summ["dir"] += 1
            r["dir"] = "yes"; r["done"] = "yes" if os.path.exists(os.path.join(sd, ".done")) else "no"
            summ["done"] += r["done"] == "yes"
            oc = os.path.join(sd, "original.c")
            r["orig_sha_ok"] = ("yes" if digest(oc) == reg.get(d) else "NO") if os.path.exists(oc) else "missing"
            summ["orig_ok"] += r["orig_sha_ok"] == "yes"
            ob = os.path.join(sd, "obfuscated.c")
            if os.path.exists(ob):
                r["obf_sha256"] = digest(ob); r["obf_bytes"] = os.path.getsize(ob); summ["obf"] += 1
            else:
                r["obf_sha256"] = "missing"
            r["chain"], r["n_metrics"] = chain_of(sd)
            nf = os.path.join(sd, "new_functions.txt")
            r["newf_sha256"] = digest(nf)[:16] if os.path.exists(nf) else ""
            p2 = os.path.join(sd, "pass2")
            if os.path.isdir(p2):
                r["pass2_json"] = ";".join(f"{fn[2:-5]}={','.join(map(str, secret_tuple(os.path.join(p2, fn), fn[2:-5]) or ('?',)))}"
                                           for fn in sorted(os.listdir(p2)) if fn.startswith("m_") and fn.endswith(".json"))
            rr = res.get((d, rc), [])
            r["res_rows"] = len(rr)
            summ["res_one_row"] += len(rr) == 1
            if rr:
                for k in RES_FIELDS:
                    r[k] = rr[-1].get(k, "")
                summ["res_ok_status"] += rr[-1].get("tigress_rc") == "0" and rr[-1].get("compile_rc") == "0" and rr[-1].get("equivalence") == "pass"
            rows.append(r)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, cols, delimiter="\t", lineterminator="\n", extrasaction="ignore", restval=""); w.writeheader(); w.writerows(rows)
    txt = [f"inventory {a.name}: root {a.root} ({SCRIPT_VERSION})",
           f"origins {summ['origins']}: gen.c present {summ['gen_present']}, sha256 = registered list {summ['gen_ok']}",
           f"samples expected {summ['samples']}: folder {summ['dir']}, .done {summ['done']}, original.c = registered gen.c {summ['orig_ok']}, "
           f"obfuscated.c present {summ['obf']}",
           f"results.tsv: exactly one row {summ['res_one_row']}, row with tigress 0 / gcc 0 / equivalence pass {summ['res_ok_status']}",
           f"table: {a.out} (sha256 {digest(a.out)})"]
    open(a.out[:-4] + "_summary.txt", "w").write("\n".join(txt) + "\n")
    print("\n".join(txt))
    return 0


def cmd_compare(a):
    base_name, base_root = a.base.split("=", 1)
    others = [x.split("=", 1) for x in a.other]
    origins = read_list(a.origins)
    reg = read_registered(a.registered)
    gen_of = lambda root, name, run, d: os.path.join(root, (a.base_gen if name == base_name else "validation_runs_p4/{dir}/gen.c").format(run=run, dir=d))
    res = {n: results_rows(os.path.join(r, "samples_confirm", "results.tsv")) for n, r in [(base_name, base_root)] + others}
    os.makedirs(os.path.join(a.out, "diffs"), exist_ok=True)
    cols = ["pair", "origin", "recipe", "gen_reg", "gen_class", "obf_class", "obf_detail", "program_items_differing",
            "meta_blocks_differing", "R_met", "pass2", "newf", "status", "p4_criteria", "byte_identical"]
    rows, summ, ndiff = [], {}, 0
    for oname, oroot in others:
        s = summ.setdefault(oname, {"samples": 0, "gen_reg_match": 0, "origins": 0})
        for run, d, cell in origins:
            s["origins"] += 1
            gb, go = gen_of(base_root, base_name, run, d), gen_of(oroot, oname, run, d)
            gsha = digest(go) if os.path.exists(go) else None
            gen_reg = "match" if gsha and gsha == reg.get(d) else ("missing" if gsha is None else "MISMATCH")
            s["gen_reg_match"] += gen_reg == "match"
            gcls = classify_pair(gb, go)
            s.setdefault("gen_class", {}).setdefault(gcls["class"], 0); s["gen_class"][gcls["class"]] += 1
            if gcls["class"] in ("HEADER_ONLY", "PROGRAM_DIFFERS") and ndiff < a.diff_files:
                write_diff(a.out, f"{base_name}_vs_{oname}__{d}__gen.c", gb, go); ndiff += 1
            for rc in RECIPES:
                s["samples"] += 1
                sb, so = os.path.join(base_root, "samples_confirm", f"{d}__{rc}"), os.path.join(oroot, "samples_confirm", f"{d}__{rc}")
                r = {"pair": f"{base_name}-{oname}", "origin": d, "recipe": rc, "gen_reg": gen_reg, "gen_class": gcls["class"]}
                c = classify_pair(os.path.join(sb, "obfuscated.c"), os.path.join(so, "obfuscated.c"))
                r["obf_class"] = c["class"]; r["obf_detail"] = counts_str(c)
                r["program_items_differing"] = " ".join(c.get("program_changed", [])[:12])
                r["meta_blocks_differing"] = " ".join(c.get("meta_changed", []))
                if c["class"] == "PROGRAM_DIFFERS" and ndiff < a.diff_files:
                    write_diff(a.out, f"{base_name}_vs_{oname}__{d}__{rc}__obfuscated.c", os.path.join(sb, "obfuscated.c"),
                               os.path.join(so, "obfuscated.c"), program=True); ndiff += 1
                cb, nb = chain_of(sb); co, no = chain_of(so)
                r["R_met"] = "match" if nb and cb == co else f"DIFF {cb} vs {co}"
                p2b = pass2_of(sb); p2o = pass2_of(so)
                r["pass2"] = "match" if p2b == p2o else f"DIFF {p2b} vs {p2o}"
                nfb, nfo = read_text(os.path.join(sb, "new_functions.txt")), read_text(os.path.join(so, "new_functions.txt"))
                r["newf"] = "match" if nfb == nfo else f"DIFF {nfb!r} vs {nfo!r}"
                rb, ro = res[base_name].get((d, rc), []), res[oname].get((d, rc), [])
                if rb and ro:
                    vb = tuple(rb[-1].get(k) for k in RES_FIELDS); vo = tuple(ro[-1].get(k) for k in RES_FIELDS)
                    r["status"] = "match" if vb == vo else f"DIFF {dict(zip(RES_FIELDS, vb))} vs {dict(zip(RES_FIELDS, vo))}"
                else:
                    r["status"] = f"no row (base {len(rb)}, {oname} {len(ro)})"
                r["p4_criteria"] = "PASS" if gen_reg == "match" and r["R_met"] == "match" and r["status"] == "match" else "FAIL"
                r["byte_identical"] = "yes" if c["class"] == "IDENTICAL" else "no"
                for k in ("obf_class", "p4_criteria", "R_met", "status", "pass2", "newf", "byte_identical"):
                    v = r[k] if k in ("obf_class", "p4_criteria", "byte_identical") else ("match" if r[k] == "match" else "differs")
                    s.setdefault(k, {}).setdefault(v, 0); s[k][v] += 1
                rows.append(r)
    with open(os.path.join(a.out, "drift_rows.tsv"), "w", newline="") as f:
        w = csv.DictWriter(f, cols, delimiter="\t", lineterminator="\n", extrasaction="ignore", restval=""); w.writeheader(); w.writerows(rows)
    txt = [f"Drift test before A2 (PREREG_3.2b A1.10(a)) — {SCRIPT_VERSION}",
           f"base {base_name} = {base_root}", ""]
    for oname, oroot in others:
        s = summ[oname]
        txt += [f"== {base_name} vs {oname} ({oroot})",
                f"  origins {s['origins']}: re-generated gen.c sha256 = registered list (R-src): {s['gen_reg_match']}",
                f"  gen.c vs {base_name}: " + ", ".join(f"{k} {v}" for k, v in sorted(s.get('gen_class', {}).items())),
                f"  samples {s['samples']}:"]
        for k in ("byte_identical", "obf_class", "R_met", "pass2", "newf", "status", "p4_criteria"):
            txt.append(f"    {k:15s} " + ", ".join(f"{v} {n}" for v, n in sorted(s.get(k, {}).items())))
        txt.append("")
    txt += ["obf_class: IDENTICAL = same bytes; EQUAL_AFTER_NORMALIZATION = only #line lines, VKEY/CKEY counters, LOC line numbers",
            "  or item order differ; HEADER_ONLY = in addition, items from system headers (LOC=/usr/..., BUILTIN, header inline",
            "  functions) or the comment blocks (BEGIN-CONFIG/OPTIONS/UNIVERSE) differ, while every program item is equal after",
            "  normalization; PROGRAM_DIFFERS = some program item (SECRET_*, main, _TIG_*, any other LOC=UNKNOWN item that is not a",
            "  glibc inline helper named __*) differs.",
            "p4_criteria = the P4 rule of PREREG §4: R-src (gen.c sha256 = registered), R-met (metrics chain) and status all equal.",
            f"rows: drift_rows.tsv (sha256 {digest(os.path.join(a.out, 'drift_rows.tsv'))})"]
    open(os.path.join(a.out, "drift_report.txt"), "w").write("\n".join(txt) + "\n")
    print("\n".join(txt))
    return 0


def pass2_of(sd):
    p2 = os.path.join(sd, "pass2")
    if not os.path.isdir(p2):
        return ""
    return ";".join(f"{fn[2:-5]}={secret_tuple(os.path.join(p2, fn), fn[2:-5])}" for fn in sorted(os.listdir(p2))
                    if fn.startswith("m_") and fn.endswith(".json"))


def read_text(p):
    try:
        return open(p, encoding="utf8", errors="replace").read().strip()
    except OSError:
        return None


def write_diff(out, name, pa, pb, program=False):
    try:
        la = open(pa, encoding="utf8", errors="replace").read().split("\n")
        lb = open(pb, encoding="utf8", errors="replace").read().split("\n")
    except OSError:
        return
    d = list(difflib.unified_diff(la, lb, pa, pb, lineterm="", n=1))
    body = [f"raw diff: {len(d)} lines (first 300 shown)"] + d[:300]
    if program:
        body += ["", "normalized diff of the program items that differ:"] + item_diff(pa, pb)
    open(os.path.join(out, "diffs", name.replace("/", "_") + ".diff"), "w").write("\n".join(body) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    t = sp.add_parser("toolcheck"); t.add_argument("--dir", required=True)
    i = sp.add_parser("inventory")
    i.add_argument("--name", required=True); i.add_argument("--root", required=True)
    i.add_argument("--origins", required=True); i.add_argument("--registered", required=True)
    i.add_argument("--only"); i.add_argument("--samples", default="samples_confirm")
    i.add_argument("--gen-pattern", default="validation_runs_{run}/{dir}/gen.c"); i.add_argument("--out", required=True)
    c = sp.add_parser("compare")
    c.add_argument("--base", required=True); c.add_argument("--other", action="append", required=True)
    c.add_argument("--origins", required=True); c.add_argument("--registered", required=True)
    c.add_argument("--base-gen", default="validation_runs_{run}/{dir}/gen.c")
    c.add_argument("--diff-files", type=int, default=12); c.add_argument("--out", required=True)
    a = ap.parse_args()
    return {"toolcheck": cmd_toolcheck, "inventory": cmd_inventory, "compare": cmd_compare}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
