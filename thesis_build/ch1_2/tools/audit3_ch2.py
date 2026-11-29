#!/usr/bin/env python3
"""Third check (11 Nov 2026, evening): two fixes in Chapter 2. Every old string must occur exactly once."""
from pathlib import Path
SRC = Path(__file__).resolve().parent.parent / "src"
R = {
"ch2_part5": [
 # wrong cross-reference: the peak-memory comparison is described in 2.8.3 (2.8 is the results section as a whole)
 ("с конфигурацией машины, записанной при проверке воспроизводимости (§2.8).",
  "с конфигурацией машины, записанной при проверке воспроизводимости (§2.8.3)."),
],
"ch2_part3p": [
 # "(2)" could be read as a reference to formula (2)
 ("| H5: ΔΣV = числу новых функций (2) |", "| H5: ΔΣV = числу новых функций |"),
],
}
for part, pairs in R.items():
    p = SRC / f"{part}.md"; s = p.read_text(encoding="utf-8")
    for old, new in pairs:
        n = s.count(old)
        if n != 1: raise SystemExit(f"{part}: expected 1 occurrence, got {n}: {old[:60]}")
        s = s.replace(old, new)
    p.write_text(s, encoding="utf-8")
print("audit3 ch2: ok")
