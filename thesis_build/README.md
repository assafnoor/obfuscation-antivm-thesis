# Thesis text builders (Chapters 1–3)

Scripts that build the Word/PDF files of the thesis chapters from their sources. Generated files (`out/`) are not
stored here.

| Folder | Builds | Main scripts |
|---|---|---|
| `ch1_2/` | Chapter 1 (original docx + tracked-change edits), Chapter 2 (from Markdown), `chapters_1_2.docx`; and **`chapters_1_3.docx`** — Chapters 1–3 with one reference list [1]–[73] and appendices А–Г | `build_ch2.py`, `build_ch1_edits.py`, `build_combined.py`, `build_combined13.py`, `bib.py`; edits that follow from Chapter 3: `tools/ch3sync_ch2.py` |
| `ch3/` | Chapter 3 alone (`chapter3.docx`) | `build_ch3.py`; figure 9: `fig/fig9_pipeline.py`; column widths: `tools/fit_widths.py`; v2 edits: `tools/ch3_v2_edits.py`; merge of §3.10–3.11: `tools/merge_ch3.py` |

Build order and checks: `ch1_2/README_build.md` (Arabic) and `ch3/README_build_ch3.md` (Arabic).

```bash
cd ch1_2
python3 build_ch2.py
rm -rf ch1u && mkdir ch1u && (cd ch1u && unzip -q ../ch1/ch1.docx) && python3 build_ch1_edits.py \
  && (cd ch1u && zip -Xqr ../out/chapter1_edits.docx .)
python3 build_combined.py                                   # out/chapters_1_2.docx
CH3_BUILD=../ch3 python3 build_combined13.py                # out/chapters_1_3.docx
cd ../ch3 && python3 build_ch3.py                           # out/chapter3.docx
```

Requirements: Python 3 with python-docx, lxml, Pillow, matplotlib; LibreOffice for PDF conversion.
