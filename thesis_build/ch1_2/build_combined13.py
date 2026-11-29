#!/usr/bin/env python3
"""Chapters 1-3 in one file (29 Nov 2026): Chapter 1 (edits accepted) + Chapter 2 + Chapter 3 + one GOST reference list [1]-[73]
+ appendices А, Б, В (Chapter 2) and Г (Chapter 3). Chapter 3 is rendered by its own builder (CH3_BUILD/build_ch3.py) from
CH3_BUILD/src/chapter3_ru_text.md. Usage: CH3_BUILD=<dir of ch3_build> python3 build_combined13.py"""
import re, sys, subprocess
from pathlib import Path
from docx import Document
from docx.oxml.ns import qn
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_ch2 as B
import os, importlib.util
CH3 = Path(os.environ.get("CH3_BUILD", HERE.parent / "ch3_build"))
_spec = importlib.util.spec_from_file_location("build_ch3", CH3 / "build_ch3.py")
C = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(C)

SKILL = Path("/root/.claude/skills/synced/c6e21852-fe5c-49f0-ba4b-34e8a09ccd8c_76861492-cae0-4531-aa91-aa753f0e6cbd/docx/scripts")
OUT = HERE / "out"
acc = OUT / "ch1_accepted.docx"
# Accept the tracked changes directly in the XML (no LibreOffice round-trip, so Chapter 1 formatting stays as in Word)
import zipfile, shutil
from lxml import etree
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
def accept_xml(xml):
    root = etree.fromstring(xml)
    for d in list(root.iter("{%s}del" % W)):
        d.getparent().remove(d)
    for ins in list(root.iter("{%s}ins" % W)):
        par = ins.getparent()
        if par.tag in ("{%s}rPr" % W, "{%s}pPr" % W):      # paragraph-mark revision marker
            par.remove(ins); continue
        i = list(par).index(ins)
        for k, ch in enumerate(list(ins)): par.insert(i + k, ch)
        par.remove(ins)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)
with zipfile.ZipFile(OUT / "chapter1_edits.docx") as zin, zipfile.ZipFile(acc, "w", zipfile.ZIP_DEFLATED) as zout:
    for it in zin.infolist():
        data = zin.read(it.filename)
        if it.filename == "word/document.xml": data = accept_xml(data)
        zout.writestr(it, data)

doc = Document(str(acc))
body = doc.element.body
# Chapter 1 paragraphs carry w:spacing w:line without w:lineRule; Word reads that as "auto" (1.5 lines for 360),
# LibreOffice does not. Make it explicit so both render the same.
fixed = 0
for sp in body.iter(qn("w:spacing")):
    if sp.get(qn("w:line")) and not sp.get(qn("w:lineRule")):
        sp.set(qn("w:lineRule"), "auto"); fixed += 1
print("lineRule made explicit:", fixed)
paras = [p for p in body if p.tag == qn("w:p")]
txt = lambda p: "".join(t.text or "" for t in p.iter(qn("w:t")))
# Chapter 1 reference list: heading + numbered entries -> collected, removed from body
head = [p for p in paras if txt(p).startswith("СПИСОК ИСПОЛЬЗОВАННЫХ ИСТОЧНИКОВ")]
assert len(head) == 1
i0 = paras.index(head[0])
ch1_refs = []
for p in paras[i0:]:
    t = txt(p).strip()
    if re.match(r"^\d+\. ", t): ch1_refs.append(t)
    body.remove(p)
nums = [int(t.split(".")[0]) for t in ch1_refs]
assert nums == list(range(1, 31)), nums           # [1]–[19] original + [20]–[30] added with the §1.4–1.5 edits
# check that [20]–[30] in Chapter 1 match the bibliography used for Chapter 2
for t in ch1_refs[19:]:
    n = int(t.split(".")[0]); k = B.ORDER[n - 20]
    assert t == f"{n}. {B.BIB[k]}", (n, t[:60])
blocks = B.parse("\n".join(p.read_text(encoding="utf8") for p in B.PARTS))
B.render_blocks(doc, blocks, break_before_h1=True)
# Chapter 3: main text | its reference list (55-73) | appendix Г
c3 = C.parse(C.SRC.read_text(encoding="utf8"))
i_refs = next(i for i, b in enumerate(c3) if b[0] in ("h2", "h3") and b[1].startswith("СПИСОК ИСПОЛЬЗОВАННЫХ ИСТОЧНИКОВ"))
i_app = next(i for i, b in enumerate(c3) if b[0] == "h1" and b[1].startswith("ПРИЛОЖЕНИЕ"))
c3_main, c3_refs, c3_app = c3[:i_refs], [b[1] for b in c3[i_refs + 1:i_app] if b[0] == "ref"], c3[i_app:]
assert [int(t.split(".")[0]) for t in c3_refs] == list(range(19 + len(B.ORDER) + 1, 74)), [t[:4] for t in c3_refs]
n0 = len(doc.element.body)
C.render(doc, c3_main)
first = [p for p in doc.paragraphs if p.text.startswith("ГЛАВА 3")]
assert len(first) == 1
first[0].paragraph_format.page_break_before = True
p = doc.add_paragraph(); B.add_runs(p, "СПИСОК ИСПОЛЬЗОВАННЫХ ИСТОЧНИКОВ", 14, True)
B.fmt(p, "center", None, 1.5, 0, 12, keep_next=True); p.paragraph_format.page_break_before = True; B.set_outline(p, 0)
for t in ch1_refs[:19]:
    B.ref_paragraph(doc, t)
for k in B.ORDER:
    B.ref_paragraph(doc, f"{B.NUM[k]}. " + B.BIB[k])
for t in c3_refs:
    B.ref_paragraph(doc, t)
for ap in B.APPX:
    B.render_blocks(doc, B.parse(ap.read_text(encoding="utf8")), break_before_h1=True)
C.render(doc, c3_app)
# unique drawing ids (the original Chapter 1 file repeats docPr id="1")
WP = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
for i, dp in enumerate(doc.element.body.iter("{%s}docPr" % WP), 1):
    dp.set("id", str(i))
# the section properties must stay the last child of the body
sect = doc.element.body.find(qn("w:sectPr"))
if sect is not None and doc.element.body[-1] is not sect:
    doc.element.body.remove(sect); doc.element.body.append(sect)
doc.core_properties.title = "Главы 1–3 ВКР: обфускация кода, её автоматизированное выявление и преодоление"
doc.core_properties.author = "Noor"
doc.save(str(OUT / "chapters_1_3.docx"))
print("ch1 refs:", len(ch1_refs), "ch2 blocks:", len(blocks), "ch3 blocks:", len(c3_main), "+ app", len(c3_app),
      "total refs:", 19 + len(B.ORDER) + len(c3_refs))
