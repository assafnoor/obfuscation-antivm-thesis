"""
Coverage-guided fuzzing of static triage (ЛР 3, ТБ-2, quality gate 5 — nightly).

    python fuzz/fuzz_static_triage.py fuzz/corpus/static_triage -max_total_time=600

Any exception escaping StaticTriager.analyze_bytes() is a bug: the triage
step must survive arbitrary (malicious) PE files.
"""
import sys
from pathlib import Path

import atheris

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

with atheris.instrument_imports():
    import pefile  # noqa: F401 — instrument the parser as well
    from core.static_triage import StaticTriager

TRIAGER = StaticTriager()


def TestOneInput(data: bytes) -> None:
    TRIAGER.analyze_bytes(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
