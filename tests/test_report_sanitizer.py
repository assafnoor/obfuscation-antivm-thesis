"""
Boundary Г4 — CAPE reports are attacker-controlled (ЛР 2; ЛР 3, ТБ-2).

Includes a seeded structural fuzz test: thousands of random / mutated
report shapes must never crash the sanitizer or the feature extractors.
"""

import copy
import json
import random

import pytest

from core.differential_analyzer import DifferentialAnalyzer
from core.taint_approximator import HeuristicTaintApproximator
from security.report_sanitizer import ReportLimits, ReportSanitizer, ReportValidationError


def _features(reports):
    vanilla = reports.get("env_vanilla", next(iter(reports.values())))
    taint = HeuristicTaintApproximator().extract(vanilla)
    da = DifferentialAnalyzer()
    return {**taint, **da.extract_features(da.analyze(reports))}


def test_features_unchanged_for_wellformed_reports(synthetic_samples):
    """The sanitizer must not change what the trained model sees."""
    s = ReportSanitizer()
    for sample in synthetic_samples:
        clean, stats = s.sanitize_reports(sample["reports"])
        assert not stats.modified
        assert _features(clean) == _features(sample["reports"])


def test_non_dict_report_is_rejected():
    with pytest.raises(ReportValidationError):
        ReportSanitizer().sanitize(["not", "a", "dict"])


def test_malformed_parts_are_dropped_not_crashed():
    report = {
        "behavior": {
            "processes": [
                "junk",
                {"pid": "12", "calls": [
                    {"api": "RegOpenKeyExA", "arguments": [{"value": "no name"}, {"name": "SubKey", "value": {"nested": 1}}]},
                    {"api": 42},
                    "not-a-call",
                    {"api": "ExitProcess", "timestamp": {"bad": True}},
                ]},
            ],
            "summary": {"executed_commands": ["vmtoolsd.exe", 5]},
        }
    }
    clean, stats = ReportSanitizer().sanitize(report)
    calls = clean["behavior"]["processes"][0]["calls"]
    assert [c["api"] for c in calls] == ["RegOpenKeyExA", "", "ExitProcess"]
    assert calls[0]["arguments"] == [{"name": "SubKey", "value": "{'nested': 1}"}]
    assert calls[2]["timestamp"] == "0"
    assert clean["behavior"]["processes"][0]["pid"] == 12
    assert stats.entries_dropped >= 3
    _features({"env_vanilla": clean})              # must not raise


def test_limits_are_enforced():
    limits = ReportLimits(max_total_calls=10, max_str_len=16, max_args_per_call=2)
    calls = [{"api": "A" * 100, "arguments": [{"name": f"a{i}", "value": "x" * 100} for i in range(5)]}
             for _ in range(50)]
    clean, stats = ReportSanitizer(limits).sanitize({"behavior": {"processes": [{"calls": calls}]}})
    kept = clean["behavior"]["processes"][0]["calls"]
    assert len(kept) == 10 and stats.calls_truncated == 40
    assert len(kept[0]["arguments"]) == 2
    assert all(len(a["value"]) <= 16 for a in kept[0]["arguments"])


def test_unknown_env_names_are_ignored():
    good = {"behavior": {"processes": []}}
    clean, stats = ReportSanitizer().sanitize_reports(
        {"env_vanilla": good, "../../etc": good, "label": good, 3: good, "env_hardened": "bad"})
    assert list(clean) == ["env_vanilla"]
    assert set(stats.envs_ignored) == {"../../etc", "label", "3", "env_hardened"}


def test_file_size_limit_and_bad_json(tmp_path):
    f = tmp_path / "env_vanilla.json"
    f.write_text(json.dumps({"behavior": {}}))
    s = ReportSanitizer(ReportLimits(max_file_bytes=5))
    with pytest.raises(ReportValidationError, match="exceeds"):
        s.load_file(f)
    with pytest.raises(ReportValidationError, match="invalid report JSON"):
        ReportSanitizer.parse_json_bytes(b"{not json")
    with pytest.raises(ReportValidationError):
        ReportSanitizer.parse_json_bytes(b"[" * 100_000 + b"]" * 100_000)


# ── seeded fuzzing ───────────────────────────────────────────────────

_KEYS = ["behavior", "processes", "calls", "api", "arguments", "name", "value",
         "timestamp", "pid", "summary", "executed_commands", "return_value", "x"]
_APIS = ["RegOpenKeyExA", "ExitProcess", "GetTickCount", "cpuid", "CreateRemoteThread", "Sleep", ""]


def _random_value(rng, depth=0):
    roll = rng.random()
    if depth > 4 or roll < 0.25:
        return rng.choice([None, True, 0, -1, 2**70, 3.5, float("nan"), "", "a" * rng.randint(0, 50),
                           rng.choice(_APIS), "2024-01-15 12:34:56.789", "x:y:z"])
    if roll < 0.6:
        return {rng.choice(_KEYS): _random_value(rng, depth + 1) for _ in range(rng.randint(0, 5))}
    return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 6))]


def _mutate(rng, obj):
    obj = copy.deepcopy(obj)
    for _ in range(rng.randint(1, 8)):
        node = obj
        for _ in range(rng.randint(0, 6)):
            if isinstance(node, dict) and node:
                node = node[rng.choice(list(node))]
            elif isinstance(node, list) and node:
                node = node[rng.randrange(len(node))]
        if isinstance(node, dict) and node:
            node[rng.choice(list(node))] = _random_value(rng)
        elif isinstance(node, list) and node:
            node[rng.randrange(len(node))] = _random_value(rng)
    return obj


def _assert_pipeline_survives(reports_like):
    s = ReportSanitizer()
    try:
        clean, _ = s.sanitize_reports(reports_like)
    except ReportValidationError:
        return
    if clean:
        _features(clean)


@pytest.mark.parametrize("seed", range(4))
def test_fuzz_random_structures(seed):
    rng = random.Random(seed)
    for _ in range(500):
        _assert_pipeline_survives({"env_vanilla": _random_value(rng), "env_hardened": _random_value(rng)})


@pytest.mark.parametrize("seed", range(4))
def test_fuzz_mutated_real_reports(seed, synthetic_samples):
    rng = random.Random(1000 + seed)
    for _ in range(150):
        sample = rng.choice(synthetic_samples)
        _assert_pipeline_survives(_mutate(rng, sample["reports"]))
