#!/usr/bin/env python3
"""Chapter 3 edits of 29 Nov 2026 (cross-chapter review). Usage: python3 ch3_v2_edits.py chapter3_ru_text.md
1) text edits: each `old` must occur exactly once; numbers and [n] of `old` must survive in `new`;
2) references [56]-[60] renumbered in order of first appearance (as in Chapters 1-2), list re-sorted."""
import re, sys
from pathlib import Path

P = Path(sys.argv[1])
EDITS = [
    # §3.10.2: the detection study already cited in Chapter 2 (§2.1.1) as [27]
    ("Каждое преобразование в их композициях применялось один раз, а повторное применение отнесено к дальнейшей работе [63].",
     "Каждое преобразование в их композициях применялось один раз, а повторное применение отнесено к дальнейшей работе [63]. "
     "Cohen и соавторы рассматривают выявление на уровне функций двоичного кода: определяется, обфусцирована ли функция и "
     "какая техника к ней применена, по признакам графовых представлений функций, от простых базовых методов до графовых "
     "нейронных сетей; в их эксперименте решалась в том числе задача классификации с 11 классами [27]. Набор данных этой "
     "работы рассмотрен в §2.1.1."),
    ("Используется разметка на уровне функции, композиции преобразований в двух порядках, измеренные уровни сложности",
     "Разметка, как и в [27], [63], задана на уровне функции. Отличие состоит в том, что используются композиции "
     "преобразований в двух порядках, измеренные уровни сложности"),
    # §3.2.4: Chapter 2 (§2.4) fixed four outcome categories in advance
    ("Каждый прогон относится к одному из классов исхода, определённых в протоколе до эксперимента (таблица 17).",
     "Каждый прогон относится к одному из классов исхода, определённых в протоколе до эксперимента (таблица 17). Классы "
     "solved, timeout, exhausted_no_solution и tool_error соответствуют четырём категориям исхода, заранее зафиксированным "
     "в Главе 2 (§2.4); класс solved_unverified добавлен протоколом для случая, когда найденный вход не подтверждается "
     "исходной программой."),
    # §3.11.9: no ablation of the pipeline steps
    ("– методы и порядок шагов разработаны на шести демонстрационных программах, параметры (32 наблюдательных входа, "
     "ограничения времени) выбраны на них же;",
     "– методы и порядок шагов разработаны на шести демонстрационных программах, параметры (32 наблюдательных входа, "
     "ограничения времени) выбраны на них же;\n\n"
     "– вклад отдельных шагов конвейера (например, повторного шага AddOpaque после Flatten) на данных измерений не "
     "оценивался: абляционный анализ не проводился, а сравнение вариантов pred и oracle оценивает только влияние ошибок "
     "выявления;"),
    # measurable wording instead of intensifiers
    ("Фактическое время измерений оказалось значительно больше оценки (§3.5).",
     "Фактическое время измерений оказалось больше оценки: более 110 ч календарного времени на 4193 из 6120 прогонов против 15,65 ч, оценённых для всех 6120 (§3.5)."),
    ("Ошибки выявления существенно повлияли только на сценарий AO-SP.",
     "Ошибки выявления изменили долю успеха только в сценарии AO-SP (0,567 против 0,822 при истинных метках)."),
    # §3.11.1: link the term to «деобфускация» of Chapters 1-2
    ("Для каждого из четырёх семейств известны специализированные методы удаления.",
     "Под удалением обфускации в настоящей работе понимается деобфускация в узком смысле: преобразование кода "
     "обфусцированной функции, после которого её структура совпадает со структурой исходной функции при сохранении "
     "поведения программы (критерии — §3.11.3). Для каждого из четырёх семейств известны специализированные методы удаления."),
]
REMAP = {56: 57, 57: 56, 58: 60, 59: 58, 60: 59}


def toks(t):
    return re.findall(r"\d+(?:[.,]\d+)?", t)


def main():
    s = P.read_text(encoding="utf8")
    for old, new in EDITS:
        assert s.count(old) == 1, (s.count(old), old[:70])
        lost = [x for x in set(toks(old)) if toks(new).count(x) < toks(old).count(x)]
        assert not lost, lost
        s = s.replace(old, new)
    head = "## СПИСОК ИСПОЛЬЗОВАННЫХ ИСТОЧНИКОВ"
    body, rest = s.split(head, 1)
    refs_part, tail = rest.split("\n# ПРИЛОЖЕНИЕ Г", 1)
    # citations in the text (code fences contain no [56]-[60]; checked before)
    parts = re.split(r"(```.*?```)", body, flags=re.S)
    def fix(m):
        return "[" + re.sub(r"\d+", lambda k: str(REMAP.get(int(k.group(0)), int(k.group(0)))), m.group(1)) + "]"
    parts = [p if p.startswith("```") else re.sub(r"\[(\d+(?:,\s*\d+)*)\]", fix, p) for p in parts]
    body = "".join(parts)
    # reference list: renumber and sort
    lines = refs_part.split("\n")
    entries = {}
    other = []
    for ln in lines:
        m = re.match(r"^(\d+)\. (.*)$", ln)
        if m:
            n = int(m.group(1)); entries[REMAP.get(n, n)] = m.group(2)
        else:
            other.append(ln)
    assert sorted(entries) == list(range(55, 74)), sorted(entries)
    title = other[0]
    refs_part = title + "\n\n" + "\n\n".join(f"{n}. {entries[n]}" for n in sorted(entries)) + "\n"
    s = body + head + refs_part + "\n# ПРИЛОЖЕНИЕ Г" + tail
    P.write_text(s, encoding="utf8")
    # check first-appearance order of [55]-[73]
    seen = []
    for m in re.finditer(r"\[(\d+(?:,\s*\d+)*)\]", "".join(p for p in re.split(r"(```.*?```)", body, flags=re.S) if not p.startswith("```"))):
        for n in map(int, re.split(r",\s*", m.group(1))):
            if n >= 55 and n not in seen: seen.append(n)
    assert seen == list(range(55, 74)), seen
    print("edits:", len(EDITS), "| refs 55-73 now in first-appearance order")


if __name__ == "__main__":
    main()
