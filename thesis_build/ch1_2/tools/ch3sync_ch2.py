#!/usr/bin/env python3
"""Chapter 2 edits that follow from Chapter 3 (29 Nov 2026; note_ch3_to_ch1_2.md items (e)-(h)).
Each `old` must occur exactly once in its file; every number and {key} of `old` must survive in `new`.
Usage: python3 tools/ch3sync_ch2.py src   (a copy of the previous text is kept in src_before_ch3sync/)."""
import re, sys, shutil
from pathlib import Path

SRC = Path(sys.argv[1] if len(sys.argv) > 1 else "src")
EDITS = [
    # sentence introducing Table 4: where the H10 result is
    ("ch2_part2.md",
     "а результаты, на которых основаны решения, — в §2.8.",
     "а результаты, на которых основаны решения, — в §2.8 (для H10 — в §3.6.3)."),
    # (e) Table 4, H10: decision taken in Chapter 3
    ("ch2_part2.md",
     "| Второго уровня | Отнесена к Главе 3; априорное ожидание — слабая связь {banescu17} |",
     "| Второго уровня | Проверена в Главе 3 (§3.6.3): подтверждена только для EncodeArithmetic как слабая связь (0,13), "
     "для AddOpaque и Flatten не подтверждена; априорное ожидание — слабая связь {banescu17} |"),
    # §2.9: wider check of the normalisation rule, made in Chapter 3
    ("ch2_part5.md",
     "Уровень R-norm сообщается, но не требуется, так как правило нормализации проверено только на одном преобразовании.",
     "Уровень R-norm сообщается, но не требуется, так как правило нормализации проверено только на одном преобразовании. "
     "Более широкая проверка выполнена в Главе 3. Файлы obfuscated.c 297 образцов девяти исходных программ подтверждающего "
     "этапа, повторно сформированные в прежней среде, побайтно отличались от исходных во всех 297 образцах при совпадении "
     "исходных текстов, цепочек метрик и статусов, а после замены случайной метки файлы 33 образцов одной исходной программы "
     "совпали с точностью до порядка элементов (§3.2.1). Вывод Tigress без преобразований, повторно сформированный с тем же "
     "--Seed, побайтно не совпал с сохранёнными копиями ни в одном случае (223 файла синтетического слоя и вывод программы "
     "Coreutils); после замены случайного префикса у всех этих файлов совпали набор строк и текст целевой функции (§3.10.3)."),
    # (g) §2.10: train/test split used in Chapter 3 and related programs across stages
    ("ch2_part5.md",
     "Фиксированное разбиение датасета на обучающую и тестовую части не сформировано (требование Д12 выполнено частично).",
     "Фиксированное разбиение датасета на обучающую и тестовую части не сформировано (требование Д12 выполнено частично). "
     "В Главе 3 в роли обучающей и тестовой частей использованы пилотный и подтверждающий этапы (§3.10.4). Исходные программы "
     "этих этапов различны, однако у 27 из 180 исходных программ подтверждающего этапа в пилотном этапе есть программы с той же "
     "структурой управления и тем же seed генератора, но другим BoolSize."),
    # (f) §2.10: the correctness filter used only the ten fixed inputs
    ("ch2_part5.md",
     "программы с ошибками неопределённого поведения сосредоточены у отдельных seed генератора.",
     "программы с ошибками неопределённого поведения сосредоточены у отдельных seed генератора. Фильтр корректности проверял "
     "детерминированность и сообщения UBSan только на десяти фиксированных входах. В Главе 3 (§3.11.4) выявлены две исходные "
     "программы подтверждающего этапа, s15_seed20_b3 и x1_seed20_b3, с чтением за границей локального массива; их вывод "
     "различается между запусками на части случайных входов."),
]


def tokens(t):
    return re.findall(r"\d+(?:[.,]\d+)?|\{[a-z0-9_]+\}", t)


def main():
    bak = SRC.parent / "src_before_ch3sync"
    if not bak.exists():
        shutil.copytree(SRC, bak)
    texts = {}
    for f, old, new in EDITS:
        s = texts.setdefault(f, (SRC / f).read_text(encoding="utf8"))
        n = s.count(old)
        assert n == 1, (f, n, old[:60])
        lost = [x for x in tokens(old) if tokens(new).count(x) < tokens(old).count(x)]
        assert not lost, (f, lost)
        texts[f] = s.replace(old, new)
    for f, s in texts.items():
        (SRC / f).write_text(s, encoding="utf8")
    print("ch3sync edits applied:", len(EDITS))


if __name__ == "__main__":
    main()
