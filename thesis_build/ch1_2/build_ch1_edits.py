#!/usr/bin/env python3
"""Apply proposed §1.4–1.5 edits to Chapter 1 as Word tracked changes (author 'Claude')."""
import re, copy, difflib, sys
from pathlib import Path
from lxml import etree
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_ch2 as B  # reuse citation numbering and bibliography

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
def q(t): return "{%s}%s" % (W, t)
AUTHOR, DATE = "Claude", "2026-10-30T21:00:00Z"
DOC = HERE / "ch1u" / "word" / "document.xml"
_id = [9000]
def nid():
    _id[0] += 1; return str(_id[0])

tree = etree.parse(str(DOC)); body = tree.getroot().find(q("body"))
paras = [p for p in body if p.tag == q("p")]
def text(p): return "".join(t.text or "" for t in p.iter(q("t")))

def find(prefix):
    hits = [p for p in paras if text(p).startswith(prefix)]
    assert len(hits) == 1, (prefix, len(hits)); return hits[0]

P39 = find("Одним из направлений является применение символьного выполнения")
P47 = find("Анализ подходов, рассмотренных в §1.4")
P48 = find("Во-первых, поведенческие ML-детекторы")
P50 = find("Следует подчеркнуть, что идея сравнения поведения программы")
P51 = find("Таким образом, научная задача настоящего исследования")
REF19 = find("19. Cowan, C. StackGuard")

def mk_run(rpr, s, deleted=False):
    r = etree.Element(q("r"))
    if rpr is not None: r.append(copy.deepcopy(rpr))
    t = etree.SubElement(r, q("delText" if deleted else "t")); t.text = s
    t.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    return r

def wrap(kind, runs):
    w = etree.Element(q(kind)); w.set(q("id"), nid()); w.set(q("author"), AUTHOR); w.set(q("date"), DATE)
    for r in runs: w.append(r)
    return w

def inserted_paragraph(template_p, s):
    p = etree.Element(q("p"))
    ppr = copy.deepcopy(template_p.find(q("pPr")))
    rpr_mark = ppr.find(q("rPr"))
    if rpr_mark is None:
        rpr_mark = etree.SubElement(ppr, q("rPr"))
    ins = etree.Element(q("ins")); ins.set(q("id"), nid()); ins.set(q("author"), AUTHOR); ins.set(q("date"), DATE)
    rpr_mark.insert(0, ins)
    p.append(ppr)
    run_rpr = template_p.find(q("r")).find(q("rPr"))
    p.append(wrap("ins", [mk_run(run_rpr, s)]))
    return p

def replace_tracked(p, new):
    old = text(p); run = p.find(q("r")); rpr = run.find(q("rPr"))
    for r in p.findall(q("r")): p.remove(r)
    tok = lambda s: re.findall(r"\s+|[^\s]+", s)
    a, b = tok(old), tok(new)
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            p.append(mk_run(rpr, "".join(a[i1:i2])))
        else:
            if i2 > i1: p.append(wrap("del", [mk_run(rpr, "".join(a[i1:i2]), deleted=True)]))
            if j2 > j1: p.append(wrap("ins", [mk_run(rpr, "".join(b[j1:j2]))]))

# ---- parse the edit script ----
src = (HERE / "src" / "ch1_edits.md").read_text(encoding="utf8")
blocks = re.findall(r"@@(\w+)\n(.*?)\n@@END", src, re.S)
def paras_of(s): return [B.clean(x.strip()) for x in s.split("\n\n") if x.strip()]

for op, content in blocks:
    ps = paras_of(content)
    if op == "INSERT_AFTER_P39":
        anchor = P39
        for s in ps:
            np_ = inserted_paragraph(P39, s); anchor.addnext(np_); anchor = np_
    elif op == "INSERT_BEFORE_P48":
        for s in ps:
            P48.addprevious(inserted_paragraph(P48, s))
    elif op == "REPLACE_P47":
        replace_tracked(P47, ps[0])
    elif op == "REPLACE_P50":
        replace_tracked(P50, ps[0])
    elif op == "REPLACE_P51":
        replace_tracked(P51, ps[0])
    else:
        raise SystemExit(op)

# ---- Figures 1 and 4: tracked replacement of the images (new versions without embedded reference numbers) ----
import shutil
from PIL import Image
RELS = HERE / "ch1u" / "word" / "_rels" / "document.xml.rels"
R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
def replace_figure(old_rid, png, new_rid, media_name, docpr_id, title):
    shutil.copy(HERE / "fig" / png, HERE / "ch1u" / "word" / "media" / media_name)
    rels = RELS.read_text(encoding="utf8")
    if media_name not in rels:
        rels = rels.replace("</Relationships>", f'<Relationship Id="{new_rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/{media_name}"/></Relationships>')
        RELS.write_text(rels, encoding="utf8")
    pic_p = None
    for p in paras:
        for blip in p.iter("{http://schemas.openxmlformats.org/drawingml/2006/main}blip"):
            if blip.get("{%s}embed" % R) == old_rid: pic_p = p
    assert pic_p is not None, old_rid
    old_run = [r for r in pic_p.findall(q("r")) if r.find(q("drawing")) is not None][0]
    new_run = copy.deepcopy(old_run)
    w_px, h_px = Image.open(HERE / "fig" / png).size
    cx = 6120000; cy = int(cx * h_px / w_px)   # 17 cm wide
    for el in new_run.iter():
        tag = etree.QName(el).localname
        if tag == "blip": el.set("{%s}embed" % R, new_rid)
        if tag in ("extent", "ext") and el.get("cx"): el.set("cx", str(cx)); el.set("cy", str(cy))
        if tag == "docPr": el.set("id", str(docpr_id)); el.set("name", title)
    idx = list(pic_p).index(old_run)
    pic_p.remove(old_run)
    pic_p.insert(idx, wrap("del", [old_run]))
    pic_p.insert(idx + 1, wrap("ins", [new_run]))
replace_figure("rId9", "fig1_new.png", "rIdFig1v2", "fig1_ch1_v2.png", 101, "Рисунок 1 (новая редакция)")
replace_figure("rId12", "fig4_new.png", "rIdFig4v2", "fig4_ch1_v2.png", 104, "Рисунок 4 (новая редакция)")
P38 = find("Три выделенных направления и их общее ограничение")
replace_tracked(P38, "Три выделенных направления и ограничения, рассматриваемые далее в §1.5 отдельно для статической обфускации и для Anti-VM-поведения, обобщены на Рисунке 4.")

# ---- second round (31.10): source verification and review of §1.1–1.3 ----
import importlib.util
spec = importlib.util.spec_from_file_location("e2", HERE / "src" / "ch1_edits2.py"); E2 = importlib.util.module_from_spec(spec); spec.loader.exec_module(E2)
def cur_paras(): return [p for p in body if p.tag == q("p")]
def find_cur(prefix):
    hits = [p for p in cur_paras() if text(p).startswith(prefix)]
    assert len(hits) == 1, (prefix, len(hits)); return hits[0]
for prefix, pairs in E2.SUBS:
    p = find_cur(prefix); new = text(p)
    for old, nw in pairs:
        assert new.count(old) == 1, (prefix, old[:50]); new = new.replace(old, nw)
    replace_tracked(p, new)
for prefix, new in E2.REPLACE:
    replace_tracked(find_cur(prefix), new)
HEAD = find("1.5. Анализ ограничений")
anchor = find_cur(E2.CONCLUSIONS_AFTER)
for i, s in enumerate(E2.CONCLUSIONS):
    np_ = inserted_paragraph(HEAD if i == 0 else P51, s); anchor.addnext(np_); anchor = np_

# ---- fourth round (11.11): audit fixes and readability; re-diffs each paragraph against its ORIGINAL text ----
spec4 = importlib.util.spec_from_file_location("e4", HERE / "src" / "ch1_edits4.py"); E4 = importlib.util.module_from_spec(spec4); spec4.loader.exec_module(E4)
def retrack(p, new):
    ppr = p.find(q("pPr"))
    mark = ppr.find(q("rPr")) if ppr is not None else None
    is_new = mark is not None and mark.find(q("ins")) is not None
    rpr = next(p.iter(q("r"))).find(q("rPr"))
    if is_new:                                   # paragraph inserted by an earlier round: just change its text
        for ch in list(p):
            if ch is not ppr: p.remove(ch)
        p.append(wrap("ins", [mk_run(rpr, new)])); return
    orig = ""
    for ch in p:
        if ch.tag == q("r"): orig += "".join(t.text or "" for t in ch.iter(q("t")))
        elif ch.tag == q("del"): orig += "".join(t.text or "" for t in ch.iter(q("delText")))
        elif ch.tag not in (q("ins"), q("pPr")): raise SystemExit("unexpected child %s in %r" % (ch.tag, text(p)[:40]))
    for ch in list(p):
        if ch is not ppr: p.remove(ch)
    tok = lambda s: re.findall(r"\s+|[^\s]+", s)
    a_, b_ = tok(orig), tok(new)
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a_, b=b_, autojunk=False).get_opcodes():
        if op == "equal": p.append(mk_run(rpr, "".join(a_[i1:i2])))
        else:
            if i2 > i1: p.append(wrap("del", [mk_run(rpr, "".join(a_[i1:i2]), deleted=True)]))
            if j2 > j1: p.append(wrap("ins", [mk_run(rpr, "".join(b_[j1:j2]))]))
n4 = 0
for prefix, pairs in E4.R4:
    p = find_cur(prefix); new = text(p)
    for old, nw in pairs:
        assert new.count(old) == 1, (prefix, old[:50], new.count(old)); new = new.replace(old, nw); n4 += 1
    retrack(p, new)
print("round 4 replacements:", n4)

# ---- references first cited in the edits: append after [19] ----
used = []
for m in B.KEYRE.finditer(src):
    k = m.group(1)
    if k in B.NUM and k not in used: used.append(k)
anchor = REF19
for k in used:
    np_ = inserted_paragraph(REF19, f"{B.NUM[k]}. {B.BIB[k]}"); anchor.addnext(np_); anchor = np_

tree.write(str(DOC), xml_declaration=True, encoding="UTF-8", standalone=True)
print("refs added:", [B.NUM[k] for k in used])
