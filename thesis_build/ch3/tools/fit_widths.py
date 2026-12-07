"""Propose column widths (sum 17 cm) so that no word is wider than its column; words split after '-'."""
import re, sys, importlib.util
from PIL import ImageFont
spec = importlib.util.spec_from_file_location("b", sys.argv[1]); b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
blocks = b.parse(b.SRC.read_text(encoding="utf8"))
F = "/usr/share/fonts/truetype/liberation/LiberationSerif-%s.ttf"
def wcm(word, size, bold):
    return ImageFont.truetype(F % ("Bold" if bold else "Regular"), size * 20).getlength(word) / 20 / 72 * 2.54
def needs(rows, size, num):
    n = len(rows[0]); need = [0.0] * n; worst = [""] * n
    for i, r in enumerate(rows):
        for j in range(n):
            t = b.sub_marks(b.strip_md((r[j] if j < len(r) else "").replace("<br>", " ")))
            t = re.sub(r"_\{([^}]*)\}|\^\{([^}]*)\}", lambda m: m.group(1) or m.group(2), t)
            for w in re.split(r"\s+|(?<=-)", t):
                if not w: continue
                x = wcm(w, size, i == 0) + 2 * getattr(b, "CELL_MAR", {}).get(num, 0.19) + 0.08
                if x > need[j]: need[j], worst[j] = x, w
    return need, worst
out = {}
for bl in blocks:
    if bl[0] != "table": continue
    cap, rows = bl[1], bl[2]; num = int(re.match(r"Таблица (\d+)", cap).group(1)); n = len(rows[0])
    size = getattr(b, "SIZE", {}).get(num, 8 if n >= 8 else (10 if n >= 5 else 11))
    ws = b.col_widths(rows, cap); need, worst = needs(rows, size, num)
    if all(ws[j] >= need[j] for j in range(n)): continue
    if sum(need) > b.TEXT_W:
        print(num, "INFEASIBLE size", size, "sum need", round(sum(need), 2), [(round(x, 2), w) for x, w in zip(need, worst)]); continue
    w = [max(ws[j], need[j]) for j in range(n)]
    excess = sum(w) - b.TEXT_W
    slack = [w[j] - need[j] for j in range(n)]; S = sum(slack)
    w = [w[j] - excess * slack[j] / S for j in range(n)]
    w = [round(x, 1) for x in w]; w[max(range(n), key=lambda j: w[j])] += round(b.TEXT_W - sum(w), 1)
    w = [round(x, 1) for x in w]
    assert all(w[j] >= need[j] - 0.05 for j in range(n)), (num, w, need)
    out[num] = w
    print(num, "size", size, "old", [round(x, 1) for x in ws], "->", w, "sum", round(sum(w), 2))
print(out)
