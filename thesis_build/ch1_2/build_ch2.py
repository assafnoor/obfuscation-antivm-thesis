#!/usr/bin/env python3
"""Build Chapter 2 (DOCX in Chapter-1 style + numbered Markdown) from src/*.md.
Citation keys {key} are numbered by first appearance: §1.4–1.5 edits first, then Chapter 2, starting at 20."""
import re, sys, copy, os
from pathlib import Path
from docx import Document
from docx.shared import Pt, Cm, Emu, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT, WD_LINE_SPACING
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from bib import BIB

SRC = HERE / "src"
OUT = HERE / "out"; OUT.mkdir(exist_ok=True)
FIG = HERE / "fig"
TEMPLATE = HERE / "ch1" / "ch1.docx"
PARTS = [SRC / f"ch2_part{n}.md" for n in ("1", "2", "3", "3p", "3s", "4", "5")]
APPX = [SRC / "appA.md", SRC / "appB.md", SRC / "appV.md"]
EDITS = SRC / "ch1_edits.md"
FIRST_NUM = 20

KEYRE = re.compile(r"(?<![_^])\{([a-z][a-z0-9_]*|ch1:\d+)\}")

def number_citations():
    order = []
    for f in [EDITS] + PARTS:
        for m in KEYRE.finditer(f.read_text(encoding="utf8")):
            k = m.group(1)
            if k.startswith("ch1:") or k not in BIB:
                if not k.startswith("ch1:") and k not in BIB and len(k) > 3:
                    raise SystemExit(f"unknown citation key {k} in {f.name}")
                continue
            if k not in order:
                order.append(k)
    unused = set(BIB) - set(order)
    if unused:
        raise SystemExit(f"bib entries never cited: {unused}")
    return {k: FIRST_NUM + i for i, k in enumerate(order)}, order

NUM, ORDER = number_citations()

def cite(text):
    def rep(m):
        k = m.group(1)
        if k.startswith("ch1:"):
            return f"[{k[4:]}]"
        if k in NUM:
            return f"[{NUM[k]}]"
        return m.group(0)
    return KEYRE.sub(rep, text)

def nbsp(text):
    # '‿' marks thousands separators; drop it for 4-digit numbers (GOST practice), else NBSP
    text = re.sub(r"(?<![\d‿])(\d)‿(\d{3})(?![\d‿])", r"\1\2", text)
    return text.replace("‿", " ")

def compress(text):
    def rep(m):
        nums = [int(x) for x in re.findall(r"\[(\d+)\]", m.group(0))]
        if len(nums) >= 3 and all(b == a + 1 for a, b in zip(nums, nums[1:])):
            return f"[{nums[0]}–{nums[-1]}]"
        return m.group(0)
    return re.sub(r"\[\d+\](?:, \[\d+\])+", rep, text)

def clean(text):
    text = text.replace("\\|", "|").replace("\\_", "_")
    return nbsp(compress(cite(text)))

# ---------- parsing ----------
def parse(md):
    lines = md.split("\n"); i = 0; blocks = []
    while i < len(lines):
        ln = lines[i]
        if not ln.strip(): i += 1; continue
        if ln.startswith("::table "):
            cap = ln[len("::table "):].strip(); rows = []; i += 1
            while not lines[i].startswith("::end"):
                r = lines[i].strip()
                if r and not re.match(r"^\|[-| ]+\|$", r):
                    cells = re.split(r"(?<!\\)\|", r.strip("|"))
                    rows.append([c.strip() for c in cells])
                i += 1
            blocks.append(("table", cap, rows)); i += 1; continue
        if ln.startswith("::listing "):
            f, cap = ln[len("::listing "):].split("|", 1)
            code = (SRC / f.strip()).read_text(encoding="utf8").rstrip("\n").split("\n")
            blocks.append(("listing", cap.strip(), code)); i += 1; continue
        if ln.startswith("::centerb ") or ln.startswith("::center "):
            bold = ln.startswith("::centerb ")
            blocks.append(("center", ln.split(" ", 1)[1].strip(), bold)); i += 1; continue
        if ln.startswith("::figure "):
            f, cap = ln[len("::figure "):].split("|", 1)
            blocks.append(("figure", f.strip(), cap.strip())); i += 1; continue
        if ln.startswith("$$"):
            m = re.match(r"^\$\$(.*)\$\$\s*(\(\d+(?:\.\d+)?\))?", ln)
            blocks.append(("formula", m.group(1).strip(), m.group(2) or "")); i += 1; continue
        m = re.match(r"^(#{1,3}) (.*)", ln)
        if m:
            blocks.append(("h%d" % len(m.group(1)), m.group(2).strip())); i += 1; continue
        blocks.append(("p", ln.strip())); i += 1
    return blocks

# ---------- docx helpers ----------
def set_run_font(run, size=14, bold=None, italic=None):
    run.font.name = "Times New Roman"
    rpr = run._r.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts"); rpr.insert(0, rf)
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rf.set(qn(a), "Times New Roman")
    run.font.size = Pt(size)
    if bold is not None: run.font.bold = bold
    if italic is not None: run.font.italic = italic
    run.font.color.rgb = RGBColor(0, 0, 0)

INLINE = re.compile(r"_\{([^}]*)\}|\^\{([^}]*)\}")

def add_runs(par, text, size=14, bold=None):
    pos = 0
    for m in INLINE.finditer(text):
        if m.start() > pos:
            r = par.add_run(text[pos:m.start()]); set_run_font(r, size, bold)
        sub, sup = m.group(1), m.group(2)
        r = par.add_run(sub if sub is not None else sup); set_run_font(r, size, bold)
        if sub is not None: r.font.subscript = True
        else: r.font.superscript = True
        pos = m.end()
    if pos < len(text):
        r = par.add_run(text[pos:]); set_run_font(r, size, bold)

def fmt(par, align="justify", first=1.27, spacing=1.5, before=0, after=0, left=None, keep_next=False):
    pf = par.paragraph_format
    pf.alignment = {"justify": WD_ALIGN_PARAGRAPH.JUSTIFY, "center": WD_ALIGN_PARAGRAPH.CENTER,
                    "left": WD_ALIGN_PARAGRAPH.LEFT}[align]
    pf.first_line_indent = Cm(first) if first is not None else None
    if left is not None: pf.left_indent = Cm(left)
    pf.line_spacing = spacing
    pf.space_before = Pt(before); pf.space_after = Pt(after)
    if keep_next: pf.keep_with_next = True
    pf.widow_control = True

def set_outline(par, level):
    ppr = par._p.get_or_add_pPr()
    ol = OxmlElement("w:outlineLvl"); ol.set(qn("w:val"), str(level)); ppr.append(ol)

def cell_borders(table):
    tbl = table._tbl; tblPr = tbl.tblPr
    b = OxmlElement("w:tblBorders")
    for e in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{e}"); el.set(qn("w:val"), "single"); el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0"); el.set(qn("w:color"), "000000"); b.append(el)
    tblPr.append(b)
    lay = OxmlElement("w:tblLayout"); lay.set(qn("w:type"), "fixed"); tblPr.append(lay)

def repeat_header(row):
    trPr = row._tr.get_or_add_trPr()
    h = OxmlElement("w:tblHeader"); h.set(qn("w:val"), "true"); trPr.append(h)
    cs = OxmlElement("w:cantSplit"); cs.set(qn("w:val"), "true"); trPr.append(cs)

TEXT_W = 17.0  # cm (A4 210 − 30 − 10 mm)

WIDTHS = {1:[2.3,3.0,2.2,2.3,2.6,2.2,2.4], 2:[1.1,6.3,5.6,4.0], 3:[3.0,4.5,4.5,5.0], 4:[2.3,5.6,3.0,6.1],
          5:[2.4,7.0,4.0,3.6], 6:[3.0,7.6,3.2,3.2], 7:[3.9,3.0,6.1,4.0], 8:[2.7,3.5,4.1,3.7,3.0],
          9:[3.4,9.2,4.4], 10:[3.2,3.2,1.8,1.9,2.1,2.2,2.6],
          11:[5.0,2.6,3.4,3.0,3.0], 12:[1.3,5.2,3.6,3.6,3.3], 13:[2.9,2.2,2.4,2.3,2.3,2.3,2.6], 14:[4.2,5.6,4.4,2.8]}

def col_widths(rows, cap=""):
    m = re.match(r"Таблица (\d+)", cap)
    if m and int(m.group(1)) in WIDTHS:
        w = WIDTHS[int(m.group(1))]; assert len(w) == len(rows[0]), cap; return w
    n = len(rows[0])
    L = [max(len(clean(r[j])) if j < len(r) else 0 for r in rows) for j in range(n)]
    # dampen very long columns, keep a minimum
    w = [max(2.0, min(l, 70) ** 0.75) for l in L]
    s = sum(w); return [TEXT_W * x / s for x in w]

# ---------- build ----------
def build_docx(blocks, out_path):
    doc = Document(str(TEMPLATE))
    body = doc.element.body
    for el in list(body):
        if el.tag != qn("w:sectPr"):
            body.remove(el)
    for rid, rel in list(doc.part.rels.items()):
        if rel.reltype.endswith("/image"):
            doc.part.drop_rel(rid)
    render_blocks(doc, blocks)
    add_references(doc)
    for ap in APPX:
        render_blocks(doc, parse(ap.read_text(encoding="utf8")), break_before_h1=True)
    doc.core_properties.title = "Глава 2. Методология формирования датасета для оценки деобфускации"
    doc.core_properties.author = "Noor"
    doc.save(str(out_path))

def render_blocks(doc, blocks, break_before_h1=False):
    for b in blocks:
        kind = b[0]
        if kind == "h1":
            p = doc.add_paragraph(); add_runs(p, clean(b[1]), 14, True)
            fmt(p, "center", None, 1.5, 12, 12, keep_next=True); set_outline(p, 0)
            if break_before_h1: p.paragraph_format.page_break_before = True
        elif kind in ("h2", "h3"):
            p = doc.add_paragraph(); add_runs(p, clean(b[1]), 14, True)
            fmt(p, "left", 1.27, 1.5, 12, 6, keep_next=True); set_outline(p, 1 if kind == "h2" else 2)
        elif kind == "p":
            t = b[1]
            p = doc.add_paragraph(); add_runs(p, clean(t), 14)
            fmt(p, "justify", 1.27, 1.5)
            if re.match(r"^(Примечание к таблице|Валидность|Внутренняя|Внешняя|Статистические|Отступления)", t):
                pass
        elif kind == "formula":
            p = doc.add_paragraph()
            pf = p.paragraph_format
            pf.tab_stops.add_tab_stop(Cm(TEXT_W / 2), WD_TAB_ALIGNMENT.CENTER)
            pf.tab_stops.add_tab_stop(Cm(TEXT_W), WD_TAB_ALIGNMENT.RIGHT)
            add_runs(p, "\t" + clean(b[1]) + "\t" + b[2], 14)
            fmt(p, "left", 0, 1.5, 6, 6)
        elif kind == "figure":
            p = doc.add_paragraph(); fmt(p, "center", 0, 1.0, 10, 4, keep_next=True)
            width = Cm(15.5) if "fig5" in b[1] else (Cm(14.5) if "fig8" in b[1] else Cm(14.0))
            p.add_run().add_picture(str(FIG / b[1]), width=width)
            c = doc.add_paragraph(); add_runs(c, clean(b[2]), 12, True); fmt(c, "center", 0, 1.0, 0, 10)
        elif kind == "table":
            cap, rows = b[1], b[2]
            c = doc.add_paragraph(); add_runs(c, clean(cap), 12, True)
            fmt(c, "left", 0, 1.0, 10, 4, keep_next=True)
            n = len(rows[0])
            t = doc.add_table(rows=len(rows), cols=n)
            t.alignment = WD_TABLE_ALIGNMENT.CENTER
            cell_borders(t)
            tw = OxmlElement("w:tblW"); tw.set(qn("w:w"), str(int(TEXT_W / 2.54 * 1440))); tw.set(qn("w:type"), "dxa")
            old = t._tbl.tblPr.find(qn("w:tblW"))
            if old is not None: t._tbl.tblPr.remove(old)
            t._tbl.tblPr.append(tw)
            ws = col_widths(rows, cap)
            for i, r in enumerate(rows):
                for j in range(n):
                    cell = t.cell(i, j); cell.width = Cm(ws[j])
                    txt = clean(r[j]) if j < len(r) else ""
                    cp = cell.paragraphs[0]; add_runs(cp, txt, 10 if n >= 5 else 11, True if i == 0 else None)
                    fmt(cp, "center" if i == 0 else "left", 0, 1.0, 0, 0)
                if i == 0: repeat_header(t.rows[0])
                else:
                    trPr = t.rows[i]._tr.get_or_add_trPr()
                    cs = OxmlElement("w:cantSplit"); cs.set(qn("w:val"), "true"); trPr.append(cs)
            ORDER_TBLPR = ["tblStyle","tblpPr","tblOverlap","bidiVisual","tblStyleRowBandSize","tblStyleColBandSize","tblW","jc",
                           "tblCellSpacing","tblInd","tblBorders","shd","tblLayout","tblCellMar","tblLook","tblCaption","tblDescription"]
            tp = t._tbl.tblPr; kids = list(tp)
            for k in kids: tp.remove(k)
            kids.sort(key=lambda e: ORDER_TBLPR.index(e.tag.split("}")[1]) if e.tag.split("}")[1] in ORDER_TBLPR else 99)
            for k in kids: tp.append(k)
            # grid widths
            grid = t._tbl.tblGrid
            for j, gc in enumerate(grid.findall(qn("w:gridCol"))):
                gc.set(qn("w:w"), str(int(ws[j] / 2.54 * 1440)))
            sp = doc.add_paragraph(); fmt(sp, "left", 0, 1.0, 0, 0)
        elif kind == "center":
            p = doc.add_paragraph(); add_runs(p, clean(b[1]), 14, True if b[2] else None)
            fmt(p, "center", 0, 1.5, 0, 6 if b[2] else 0, keep_next=True)
        elif kind == "listing":
            c = doc.add_paragraph(); add_runs(c, clean(b[1]), 12, True)
            fmt(c, "left", 0, 1.0, 10, 4, keep_next=True)
            keep = len(b[2]) <= 40   # short listings are kept on one page
            for li, ln in enumerate(b[2]):
                p = doc.add_paragraph(); r = p.add_run(ln.replace("\t", "    ") if ln else "")
                r.font.size = Pt(9); r.font.name = "Courier New"
                rpr = r._element.get_or_add_rPr(); rf = rpr.find(qn("w:rFonts"))
                if rf is None: rf = OxmlElement("w:rFonts"); rpr.insert(0, rf)
                for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"): rf.set(qn(a), "Courier New")
                fmt(p, "left", 0, 1.0, 0, 0, keep_next=keep and li < len(b[2]) - 1)
            sp = doc.add_paragraph(); fmt(sp, "left", 0, 1.0, 0, 0)
        else:
            raise ValueError(kind)

def ref_paragraph(doc, text):
    p = doc.add_paragraph(); add_runs(p, text, 14)
    pf = p.paragraph_format; pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    pf.left_indent = Cm(1.27); pf.first_line_indent = Cm(-1.27); pf.line_spacing = 1.15
    pf.space_after = Pt(3)
    return p

def add_references(doc):
    p = doc.add_paragraph(); add_runs(p, "СПИСОК ИСПОЛЬЗОВАННЫХ ИСТОЧНИКОВ К ГЛАВЕ 2", 14, True)
    fmt(p, "center", None, 1.5, 12, 6, keep_next=True)
    p = doc.add_paragraph(); add_runs(p, "Нумерация продолжает список источников Главы 1 (источники [1]–[19] приведены в нём). Источники [20]–[30] впервые цитируются в предлагаемых дополнениях к §1.4–1.5.", 12)
    fmt(p, "justify", 1.27, 1.15, 0, 6)
    for k in ORDER:
        ref_paragraph(doc, f"{NUM[k]}. " + BIB[k])

def plain(text):
    t = clean(text)
    t = INLINE.sub(lambda m: (m.group(1) if m.group(1) is not None else "^" + m.group(2)), t)
    return t.replace(" ", " ")

def build_md(blocks, out_path):
    out = []
    for b in blocks:
        k = b[0]
        if k == "h1": out.append("# " + plain(b[1]))
        elif k == "h2": out.append("## " + plain(b[1]))
        elif k == "h3": out.append("### " + plain(b[1]))
        elif k == "p": out.append(plain(b[1]))
        elif k == "formula": out.append(f"    {plain(b[1])}    {b[2]}")
        elif k == "figure": out.append(f"[{plain(b[2])}]")
        elif k == "center": out.append(plain(b[1]))
        elif k == "listing":
            out.append(plain(b[1])); out.append("```c"); out += b[2]; out.append("```")
        elif k == "table":
            out.append(plain(b[1])); rows = b[2]
            out.append("| " + " | ".join(plain(c) for c in rows[0]) + " |")
            out.append("|" + "---|" * len(rows[0]))
            for r in rows[1:]:
                out.append("| " + " | ".join(plain(c).replace("|", "\\|") for c in r) + " |")
        out.append("")
    out.append("## СПИСОК ИСПОЛЬЗОВАННЫХ ИСТОЧНИКОВ К ГЛАВЕ 2 (нумерация продолжает список Главы 1)")
    out.append("")
    for k in ORDER:
        out.append(f"{NUM[k]}. {BIB[k]}"); out.append("")
    for b in [x for ap in APPX for x in parse(ap.read_text(encoding="utf8"))]:
        k = b[0]
        if k == "h1": out.append("# " + plain(b[1]))
        elif k == "center": out.append(plain(b[1]))
        elif k == "p": out.append(plain(b[1]))
        elif k == "listing":
            out.append(plain(b[1])); out.append("```c"); out += b[2]; out.append("```")
        out.append("")
    Path(out_path).write_text("\n".join(out), encoding="utf8")

if __name__ == "__main__":
    md = "\n".join(p.read_text(encoding="utf8") for p in PARTS)
    blocks = parse(md)
    build_docx(blocks, OUT / "chapter2.docx")
    build_md(blocks, OUT / "chapter2_ru_text.md")
    print("citations:", len(ORDER), "first", ORDER[:3], "->", NUM[ORDER[0]], "last", NUM[ORDER[-1]])
    print("blocks:", len(blocks), "tables:", sum(1 for b in blocks if b[0]=="table"), "figures:", sum(1 for b in blocks if b[0]=="figure"))
