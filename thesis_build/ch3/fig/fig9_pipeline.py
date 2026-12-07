#!/usr/bin/env python3
"""Figure 9 of chapter 3: removal pipeline guided by detection (§3.10–3.11), drawn from the frozen design (Т2.4)."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

BLUE, ORANGE, GREY, DARK = "#2a73d1", "#e8692e", "#8c8c8c", "#333333"
fig, ax = plt.subplots(figsize=(10.4, 10.0), dpi=200)
ax.set_xlim(0, 124); ax.set_ylim(0, 118); ax.axis("off")
LINE = 2.7  # vertical space per text line (data units)


def box(x, y, w, title, sub=(), ec=BLUE, fc="#eef4fc", fs=10.5):
    n = len(sub); h = 4.6 + LINE * n
    ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle="round,pad=0.3,rounding_size=1.2",
                                linewidth=1.6, edgecolor=ec, facecolor=fc))
    top = y + (LINE * n) / 2
    ax.text(x, top, title, ha="center", va="center", fontsize=fs, color=DARK, weight="bold")
    for i, s in enumerate(sub):
        ax.text(x, top - LINE * (i + 1), s, ha="center", va="center", fontsize=8.8, color="#444444")
    return h


def arrow(x1, y1, x2, y2, color=DARK, ls="-", lw=1.4, cs=None):
    p = dict(arrowstyle="-|>", color=color, lw=lw, linestyle=ls, shrinkA=0, shrinkB=0, mutation_scale=12)
    if cs: p["connectionstyle"] = cs
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=p)


X, W = 58, 54          # pipeline column
DX, DW = 108, 28       # detection column
BX, BW = 14, 24        # baseline column
G = 3.2                # gap between boxes

y = 112
h = box(X, y, W, "obfuscated.c (образец датасета)", (), ec=GREY, fc="#f4f4f4")
yb = y - h / 2
y = yb - G - (4.6 + LINE) / 2
arrow(X, yb, X, y + (4.6 + LINE) / 2 + 0.3)
h = box(X, y, W, "IR целевой функции", ("clang-18 -O0 -Xclang -disable-O0-optnone",), ec=GREY, fc="#f4f4f4")
yIR, hIR = y, h

# detection
hd = box(DX, yIR, DW, "Выявление (§3.10)", ("38 признаков IR,", "случайный лес"), ec=ORANGE, fc="#fdf0e9")
arrow(X + W / 2 + 0.3, yIR, DX - DW / 2 - 0.3, yIR, color=ORANGE)
yL = yIR - hd / 2 - 6 - (4.6 + 2 * LINE) / 2
hl = box(DX, yL, DW, "Метки AO, F, EA, SP", ("предсказанные (pred)", "или истинные (oracle)"), ec=ORANGE, fc="#fdf0e9", fs=10)
arrow(DX, yIR - hd / 2 - 0.3, DX, yL + hl / 2 + 0.3, color=ORANGE)
ax.text(DX, yL - hl / 2 - 1.5, "шаг выполняется, только\nесли метка его семейства\nприсутствует", ha="center", va="top",
        fontsize=8.8, color=ORANGE)

# pipeline steps
steps = [
    ("SP: встраивание функций", ("spinline; форма -O0",)),
    ("AO: отсечение непрозрачных предикатов", ("aoprune; форма -O0 при метке F, иначе SSA",)),
    ("F: восстановление переходов", ("deflat и simplifycfg; форма -O0",)),
    ("AO: повторный шаг", ("aoprune на SSA; при метках AO и F",)),
    ("EA: упрощение выражений", ("eatool и GAMBA; замена при доказательстве Z3",)),
]
prev_bottom = yIR - hIR / 2
for t, s in steps:
    hh = 4.6 + LINE * len(s)
    y = prev_bottom - G - hh / 2
    arrow(X, prev_bottom, X, y + hh / 2 + 0.3)
    box(X, y, W, t, s)
    # dashed link from the labels box
    ax.plot([DX - DW / 2 - 0.3, X + W / 2 + 0.6], [yL, y], color=ORANGE, lw=0.9, ls=(0, (3, 2)), alpha=0.8)
    prev_bottom = y - hh / 2

# normalisation and comparison
hh = 4.6 + LINE
y = prev_bottom - G - hh / 2
arrow(X, prev_bottom, X, y + hh / 2 + 0.3)
box(X, y, W, "Нормализация N", ("mem2reg, instcombine, simplifycfg, dce",), ec=GREY, fc="#f4f4f4")
yN = y; prev_bottom = y - hh / 2
hh = 4.6 + 2 * LINE
y = prev_bottom - G - hh / 2
arrow(X, prev_bottom, X, y + hh / 2 + 0.3)
box(X, y, W, "Сравнение с эталоном N(PT)", ("m1 — поведение (10 + 100 входов), m2 — V_IR,", "m3 — размер, m4 — сходство графов"))
yM = y

# baseline column (left)
hb = box(BX, yN, BW, "Базовый уровень", ("opt -O2, затем N",), ec=GREY, fc="#f4f4f4", fs=10)
arrow(X - W / 2 - 0.3, yIR, BX, yN + hb / 2 + 0.3, color=GREY, cs="angle,angleA=0,angleB=90,rad=4")
hc = box(BX, yM, BW, "Сравнение", ("с эталоном N(O2(PT)),", "те же m1–m4"), ec=GREY, fc="#f4f4f4", fs=10)
arrow(BX, yN - hb / 2 - 0.3, BX, yM + hc / 2 + 0.3, color=GREY)
ax.text(X, yM - hh / 2 - 2.2, "PT — вывод Tigress без преобразований", ha="center", va="top", fontsize=8.8, color="#555555")

ax.set_ylim(yM - hh / 2 - 6, 118)
fig.savefig("fig9_removal_pipeline.png", bbox_inches="tight", facecolor="white")
print("ok")
