#!/usr/bin/env python3
"""Build Chapter 3 (DOCX in the Chapter-1/2 style) from src/chapter3_ru_text.md.
Formatting helpers are copied from thesis_build/build_ch2.py (11 Nov 2026) so the three chapters look the same:
Times New Roman 14, 1.5 spacing, 1.27 cm indent, captions 12 bold, tables 10 pt, listings Courier New 9 pt.
The Markdown source is the project file claude/chapter3_ru_text.md; this script only lays it out:
  '# '/'## '/'### ' headings; 'Таблица N – …' line + pipe table; 'Листинг N – …' line + ``` fence;
  '[Рисунок N – …]' -> picture from fig/; '<br>' inside a table cell -> line break; lines starting with 4 spaces + '(N)' at the end -> formula;
  'NN. …' after the reference heading -> reference list paragraph.
Usage: python3 build_ch3.py   ->  out/chapter3.docx
"""
import re, sys
from pathlib import Path
from docx import Document
from docx.shared import Pt, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

HERE = Path(__file__).resolve().parent
SRC = HERE / "src" / "chapter3_ru_text.md"
OUT = HERE / "out"; OUT.mkdir(exist_ok=True)
FIG = {"8": HERE / "fig" / "fig8_r_by_scenario.png", "9": HERE / "fig" / "fig9_removal_pipeline.png"}
TEMPLATE = HERE / "ch1" / "ch1.docx"
TEXT_W = 17.0

# subscripts written as plain letters in the Markdown source
SUBS = [(r"ρ\*b\b", "ρ*_{b}"), (r"ρV\b", "ρ_{V}"), (r"ρN\b", "ρ_{N}"), (r"\bNH0\b", "N_{H0}"), (r"\bNH\b", "N_{H}"),
        (r"Eобф\b", "E_{обф}"), (r"Eисх\b", "E_{исх}"), (r"T̃исх\b", "T̃_{исх}"),
        # §3.10–3.11 (27 Nov 2026)
        (r"\bV_IR\b", "V_{IR}"), (r"\bF1f\b", "F1_{f}"), (r"\bTPf\b", "TP_{f}"), (r"\bFPf\b", "FP_{f}"), (r"\bFNf\b", "FN_{f}"),
        (r"Σf\b", "Σ_{f}"), (r"Δ\*b\b", "Δ*_{b}")]


def sub_marks(t):
    for a, b in SUBS:
        t = re.sub(a, b, t)
    return t


def strip_md(t):
    return t.replace("**", "").replace("\\|", "|")


# ---------- docx helpers (from build_ch2.py) ----------
def set_run_font(run, size=14, bold=None, italic=None, font="Times New Roman"):
    run.font.name = font
    rpr = run._r.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts"); rpr.insert(0, rf)
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rf.set(qn(a), font)
    run.font.size = Pt(size)
    if bold is not None: run.font.bold = bold
    if italic is not None: run.font.italic = italic
    run.font.color.rgb = RGBColor(0, 0, 0)


INLINE = re.compile(r"_\{([^}]*)\}|\^\{([^}]*)\}")


def add_runs(par, text, size=14, bold=None):
    text = sub_marks(strip_md(text))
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
    tblPr = table._tbl.tblPr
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


# explicit widths (cm) where the automatic rule would be poor; must sum to ~17.
# 27 Nov 2026: widths fitted so that no word is wider than its column (Liberation Serif metrics, tools/fit_widths.py)
WIDTHS = {15: [1.9, 1.6, 6.7, 2.6, 4.2], 16: [5.2, 11.8], 17: [4.0, 7.0, 6.0], 18: [3.2, 2.3, 2.2, 2.4, 3.2, 3.7],
          19: [2.7, 3.0, 1.5, 2.6, 2.7, 4.5], 20: [4.6, 5.0, 4.4, 3.0], 21: [4.3, 3.0, 5.7, 4.0],
          22: [2.4, 1.3, 1.1, 1.1, 2.0, 1.4, 1.8, 1.9, 3.1, 0.9], 23: [9.0, 8.0], 24: [2.8, 3.8, 4.0, 3.6, 2.8],
          25: [2.8, 1.0, 2.4, 1.5, 3.0, 2.2, 2.2, 1.9], 26: [3.4, 4.6, 4.6, 4.4], 27: [3.4, 4.0, 4.8, 4.8],
          28: [2.6, 6.4, 4.0, 4.0], 29: [2.6, 8.2, 3.7, 2.5], 30: [4.8, 5.3, 4.3, 2.6], 31: [3.6, 11.8, 1.6],
          32: [3.2, 3.6, 3.4, 2.4, 2.8, 1.6], 33: [5.0, 3.2, 1.6, 1.6, 1.6, 1.6, 2.4],
          34: [1.9, 4.6, 2.0, 2.4, 2.2, 1.8, 2.1], 35: [1.7, 2.4, 3.2, 7.1, 2.6],
          36: [2.1, 1.6, 2.1, 1.9, 1.4, 2.2, 1.9, 1.9, 1.9], 39: [2.6, 3.4, 4.2, 2.6, 4.2]}


# per-table font size (pt) and left/right cell margin (cm) where the 10-column table 22 would otherwise break words
SIZE = {22: 7.5}
CELL_MAR = {22: 0.1}


def col_widths(rows, cap):
    m = re.match(r"Таблица (\d+)", cap)
    if m and int(m.group(1)) in WIDTHS:
        w = WIDTHS[int(m.group(1))]; assert len(w) == len(rows[0]), (cap, len(rows[0])); return w
    n = len(rows[0])
    L = [max(len(r[j]) if j < len(r) else 0 for r in rows) for j in range(n)]
    w = [max(2.0, min(l, 70) ** 0.75) for l in L]
    s = sum(w); return [TEXT_W * x / s for x in w]


# ---------- parsing ----------
def parse(md):
    lines = md.split("\n"); i = 0; blocks = []; in_refs = False
    while i < len(lines):
        ln = lines[i]
        if not ln.strip():
            i += 1; continue
        m = re.match(r"^(#{1,3}) (.*)", ln)
        if m:
            title = m.group(2).strip()
            in_refs = title.startswith("СПИСОК ИСПОЛЬЗОВАННЫХ ИСТОЧНИКОВ")
            blocks.append(("h%d" % len(m.group(1)), title)); i += 1; continue
        if re.match(r"^(Таблица \d+|Листинг [\dА-ЯЁ.]+) – ", ln) and i + 1 < len(lines):
            cap = ln.strip(); nxt = lines[i + 1]
            if nxt.startswith("|"):
                rows = []; i += 1
                while i < len(lines) and lines[i].startswith("|"):
                    r = lines[i].strip()
                    if not re.match(r"^\|[-| ]+\|$", r):
                        rows.append([c.strip() for c in re.split(r"(?<!\\)\|", r.strip("|"))])
                    i += 1
                blocks.append(("table", cap, rows)); continue
            if nxt.startswith("```"):
                code = []; i += 2
                while not lines[i].startswith("```"):
                    code.append(lines[i]); i += 1
                blocks.append(("listing", cap, code)); i += 1; continue
        m = re.match(r"^\[(Рисунок (\d+) – .*)\]$", ln.strip())
        if m:
            blocks.append(("figure", m.group(2), m.group(1))); i += 1; continue
        m = re.match(r"^    (\S.*?)\s{2,}(\(\d+\))\s*$", ln)
        if m:
            blocks.append(("formula", m.group(1), m.group(2))); i += 1; continue
        if ln.strip() == "(справочное)":
            blocks.append(("center", ln.strip(), False)); i += 1; continue
        if in_refs and re.match(r"^\d+\. ", ln):
            blocks.append(("ref", ln.strip())); i += 1; continue
        blocks.append(("p", ln.strip())); i += 1
    return blocks


def render(doc, blocks):
    appendix_title_next = False
    for b in blocks:
        kind = b[0]
        if kind == "h1":
            p = doc.add_paragraph(); add_runs(p, b[1], 14, True)
            fmt(p, "center", None, 1.5, 12, 12, keep_next=True); set_outline(p, 0)
            if b[1].startswith("ПРИЛОЖЕНИЕ"):
                p.paragraph_format.page_break_before = True; appendix_title_next = True
        elif kind in ("h2", "h3"):
            if b[1].startswith("СПИСОК ИСПОЛЬЗОВАННЫХ ИСТОЧНИКОВ"):
                p = doc.add_paragraph(); add_runs(p, "СПИСОК ИСПОЛЬЗОВАННЫХ ИСТОЧНИКОВ К ГЛАВЕ 3", 14, True)
                fmt(p, "center", None, 1.5, 12, 6, keep_next=True)
                p = doc.add_paragraph()
                add_runs(p, "Нумерация продолжает список источников глав 1 и 2 (источники [1]–[54] приведены в них).", 12)
                fmt(p, "justify", 1.27, 1.15, 0, 6)
                continue
            p = doc.add_paragraph(); add_runs(p, b[1], 14, True)
            fmt(p, "left", 1.27, 1.5, 12, 6, keep_next=True); set_outline(p, 1 if kind == "h2" else 2)
        elif kind == "center":
            p = doc.add_paragraph(); add_runs(p, b[1], 14, None); fmt(p, "center", 0, 1.5, 0, 0, keep_next=True)
        elif kind == "p":
            p = doc.add_paragraph(); add_runs(p, b[1], 14)
            if appendix_title_next:
                fmt(p, "center", 0, 1.5, 0, 6, keep_next=True); p.runs[0].font.bold = True
                for r in p.runs: r.font.bold = True
                appendix_title_next = False
            else:
                fmt(p, "justify", 1.27, 1.5)
        elif kind == "ref":
            p = doc.add_paragraph(); add_runs(p, b[1], 14)
            pf = p.paragraph_format; pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            pf.left_indent = Cm(1.27); pf.first_line_indent = Cm(-1.27); pf.line_spacing = 1.15; pf.space_after = Pt(3)
        elif kind == "formula":
            p = doc.add_paragraph(); pf = p.paragraph_format
            pf.tab_stops.add_tab_stop(Cm(TEXT_W / 2), WD_TAB_ALIGNMENT.CENTER)
            pf.tab_stops.add_tab_stop(Cm(TEXT_W), WD_TAB_ALIGNMENT.RIGHT)
            add_runs(p, "\t" + b[1] + "\t" + b[2], 14)
            fmt(p, "left", 0, 1.5, 6, 6)
        elif kind == "figure":
            p = doc.add_paragraph(); fmt(p, "center", 0, 1.0, 10, 4, keep_next=True)
            p.add_run().add_picture(str(FIG[b[1]]), width=Cm(14.0))
            c = doc.add_paragraph(); add_runs(c, b[2], 12, True); fmt(c, "center", 0, 1.0, 0, 10)
        elif kind == "table":
            cap, rows = b[1], b[2]
            c = doc.add_paragraph(); add_runs(c, cap, 12, True); fmt(c, "left", 0, 1.0, 10, 4, keep_next=True)
            n = len(rows[0])
            t = doc.add_table(rows=len(rows), cols=n); t.alignment = WD_TABLE_ALIGNMENT.CENTER
            cell_borders(t)
            tw = OxmlElement("w:tblW"); tw.set(qn("w:w"), str(int(TEXT_W / 2.54 * 1440))); tw.set(qn("w:type"), "dxa")
            old = t._tbl.tblPr.find(qn("w:tblW"))
            if old is not None: t._tbl.tblPr.remove(old)
            t._tbl.tblPr.append(tw)
            ws = col_widths(rows, cap)
            num = int(re.match(r"Таблица (\d+)", cap).group(1))
            size = SIZE.get(num, 8 if n >= 8 else (10 if n >= 5 else 11))
            if num in CELL_MAR:
                mar = OxmlElement("w:tblCellMar")
                for side in ("left", "right"):
                    el = OxmlElement(f"w:{side}"); el.set(qn("w:w"), str(int(CELL_MAR[num] / 2.54 * 1440))); el.set(qn("w:type"), "dxa")
                    mar.append(el)
                t._tbl.tblPr.append(mar)
            for i, r in enumerate(rows):
                for j in range(n):
                    cell = t.cell(i, j); cell.width = Cm(ws[j])
                    cp = cell.paragraphs[0]
                    for k, part in enumerate((r[j] if j < len(r) else "").split("<br>")):  # '<br>' = line break in a cell
                        if k: cp.add_run().add_break()
                        add_runs(cp, part, size, True if i == 0 else None)
                    fmt(cp, "center" if i == 0 else "left", 0, 1.0, 0, 0)
                if i == 0: repeat_header(t.rows[0])
                else:
                    trPr = t.rows[i]._tr.get_or_add_trPr()
                    cs = OxmlElement("w:cantSplit"); cs.set(qn("w:val"), "true"); trPr.append(cs)
            order = ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize", "tblStyleColBandSize", "tblW", "jc",
                     "tblCellSpacing", "tblInd", "tblBorders", "shd", "tblLayout", "tblCellMar", "tblLook", "tblCaption", "tblDescription"]
            tp = t._tbl.tblPr; kids = list(tp)
            for k in kids: tp.remove(k)
            kids.sort(key=lambda e: order.index(e.tag.split("}")[1]) if e.tag.split("}")[1] in order else 99)
            for k in kids: tp.append(k)
            for j, gc in enumerate(t._tbl.tblGrid.findall(qn("w:gridCol"))):
                gc.set(qn("w:w"), str(int(ws[j] / 2.54 * 1440)))
            sp = doc.add_paragraph(); fmt(sp, "left", 0, 1.0, 0, 0)
        elif kind == "listing":
            c = doc.add_paragraph(); add_runs(c, b[1], 12, True); fmt(c, "left", 0, 1.0, 10, 4, keep_next=True)
            keep = len(b[2]) <= 40
            for li, ln in enumerate(b[2]):
                p = doc.add_paragraph(); r = p.add_run(ln.replace("\t", "    ") if ln else "")
                set_run_font(r, 9, font="Courier New")
                fmt(p, "left", 0, 1.0, 0, 0, keep_next=keep and li < len(b[2]) - 1)
            sp = doc.add_paragraph(); fmt(sp, "left", 0, 1.0, 0, 0)
        else:
            raise ValueError(kind)


def main():
    md = SRC.read_text(encoding="utf8")
    blocks = parse(md)
    doc = Document(str(TEMPLATE))
    body = doc.element.body
    for el in list(body):
        if el.tag != qn("w:sectPr"):
            body.remove(el)
    for rid, rel in list(doc.part.rels.items()):
        if rel.reltype.endswith("/image"):
            doc.part.drop_rel(rid)
    render(doc, blocks)
    doc.core_properties.title = "Глава 3. Экспериментальная оценка автоматизированного выявления и преодоления обфускации на датасете"
    doc.core_properties.author = "Noor"
    out = OUT / "chapter3.docx"
    doc.save(str(out))
    kinds = {}
    for b in blocks:
        kinds[b[0]] = kinds.get(b[0], 0) + 1
    print("blocks", len(blocks), kinds)
    print("tables", [b[1].split(" –")[0] for b in blocks if b[0] == "table"])
    print("listings", [b[1].split(" –")[0] for b in blocks if b[0] == "listing"])


if __name__ == "__main__":
    main()
