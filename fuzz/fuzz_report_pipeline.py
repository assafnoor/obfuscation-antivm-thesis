"""
Coverage-guided fuzzing of the report path: JSON → sanitizer → HATA → CEDBA
(ЛР 2, boundary Г4; ЛР 3, ТБ-2 — nightly).

    python fuzz/fuzz_report_pipeline.py fuzz/corpus/report -max_total_time=600

Only ReportValidationError (a clean rejection) may leave the harness.
"""
import json
import sys
from pathlib import Path

import atheris

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

with atheris.instrument_imports():
    from core.differential_analyzer import DifferentialAnalyzer
    from core.taint_approximator import HeuristicTaintApproximator
    from security.report_sanitizer import ReportSanitizer, ReportValidationError

SANITIZER = ReportSanitizer()
TAINT = HeuristicTaintApproximator()
DIFF = DifferentialAnalyzer()


def TestOneInput(data: bytes) -> None:
    try:
        report = ReportSanitizer.parse_json_bytes(data)
        clean, _ = SANITIZER.sanitize_reports({"env_vanilla": report, "env_hardened": report,
                                               "env_baremetal_mimic": {"behavior": {}}})
    except ReportValidationError:
        return
    if not clean:
        return
    TAINT.extract(clean.get("env_vanilla", next(iter(clean.values()))))
    DIFF.extract_features(DIFF.analyze(clean))


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
