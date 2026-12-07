#!/usr/bin/env python3
"""fig_r_3b.py — Figure for Chapter 3: median and quartiles of the slowdown r per scenario (seed 1),
taken unchanged from the registered output per_scenario_3b.tsv (frozen analysis, A4/A5).
Usage: fig_r_3b.py per_scenario_3b.tsv out.png
"""
import csv, sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FixedLocator, FixedFormatter, NullLocator

NO_EA = ["AO_k1", "AO_k2", "AO_k4", "AO_k8", "F_sb", "F_sc", "F_gb", "F_sbS", "SP",
         "AO-F", "F-AO", "AO-SP", "F-SP", "SP-AO", "SP-F",
         "AO-F_k1", "F-AO_k1", "AO-F_k4", "F-AO_k4", "AO-F_k8", "F-AO_k8"]
WITH_EA = ["EA_R1", "EA_R2", "EA_R3", "EA_R4", "AO-EA", "EA-AO", "EA-F", "F-EA", "EA-SP", "SP-EA",
           "AO-F-EA", "EA-AO-F"]
BLUE, ORANGE = "#2a78d6", "#eb6834"
INK, INK2, GRID, AXIS = "#0b0b0b", "#52514e", "#e1e0d9", "#c3c2b7"


def main():
    rows = {r["scenario"]: r for r in csv.DictReader(open(sys.argv[1]), delimiter="\t")}
    assert set(NO_EA) | set(WITH_EA) | {"ORIG"} == set(rows), "scenario list mismatch"
    order = NO_EA + WITH_EA
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9})
    fig, ax = plt.subplots(figsize=(6.7, 8.6), dpi=200)
    fig.patch.set_facecolor("white"); ax.set_facecolor("white")
    n = len(order)
    for i, s in enumerate(order):
        y = n - 1 - i - (0.6 if s in WITH_EA else 0)
        q1, md, q3 = (float(rows[s][k]) for k in ("r_Q1", "r_med", "r_Q3"))
        col, mk = (ORANGE, "s") if s in WITH_EA else (BLUE, "o")
        ax.plot([q1, q3], [y, y], color=col, lw=2, solid_capstyle="round", zorder=2)
        ax.plot([md], [y], marker=mk, ms=6, color=col, mec="white", mew=1.2, zorder=3)
        ax.text(-0.02, y, s, ha="right", va="center", color=INK, fontsize=8.5,
                transform=ax.get_yaxis_transform())
    for xv, lab in ((1, "r = 1"), (10, "r = 10 (H11)")):
        ax.axvline(xv, color=AXIS if xv == 1 else INK2, lw=1, ls="-" if xv == 1 else "--", zorder=1)
        ax.text(xv * 1.03, -1.1, lab, color=INK2, fontsize=8, va="bottom")
    ax.set_xscale("log")
    ticks = [0.5, 1, 2, 5, 10, 20]
    ax.xaxis.set_major_locator(FixedLocator(ticks))
    ax.xaxis.set_major_formatter(FixedFormatter(["0,5", "1", "2", "5", "10", "20"]))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.set_xlim(0.5, 20)
    ax.set_ylim(-1.3, n + 0.4)
    ax.set_yticks([])
    ax.grid(axis="x", color=GRID, lw=0.6, zorder=0)
    for sp in ("top", "right", "left"):
        ax.spines[sp].set_visible(False)
    ax.spines["bottom"].set_color(AXIS)
    ax.tick_params(axis="x", colors=INK2)
    ax.set_xlabel("Замедление r = E_обф / E_исх\n(точка — медиана, отрезок — от Q1 до Q3; логарифмическая шкала)", color=INK2)
    h1, = ax.plot([], [], marker="o", color=BLUE, lw=2, ms=6, mec="white", label="Сценарии без EncodeArithmetic")
    h2, = ax.plot([], [], marker="s", color=ORANGE, lw=2, ms=6, mec="white", label="Сценарии с EncodeArithmetic")
    ax.legend(handles=[h1, h2], loc="lower left", bbox_to_anchor=(0, 1.0), ncol=2, frameon=False, fontsize=8.5, labelcolor=INK)
    plt.subplots_adjust(left=0.17, right=0.97, top=0.95, bottom=0.08)
    fig.savefig(sys.argv[2], facecolor="white")


if __name__ == "__main__":
    main()
