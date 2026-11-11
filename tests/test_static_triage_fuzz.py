"""
ТБ-2: static triage must survive any input (ЛР 3, quality gate 5).

Seeded mutation fuzzing of a minimal PE runs on every CI build; the
coverage-guided Atheris harness in fuzz/ runs nightly.
"""

import random

import pytest

from core.static_triage import StaticTriager
from security.input_validation import ValidationError


def test_minimal_pe_parses(pe_bytes):
    r = StaticTriager().analyze_bytes(pe_bytes)
    assert r.num_sections == 1
    assert r.priority in {"high", "normal", "low"}


def _mutate(rng, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 40)):
        op = rng.random()
        if op < 0.6 and buf:
            buf[rng.randrange(len(buf))] = rng.randrange(256)
        elif op < 0.75:
            pos = rng.randrange(len(buf) + 1)
            buf[pos:pos] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 64)))
        elif op < 0.9 and len(buf) > 2:
            cut = rng.randrange(2, len(buf))
            del buf[cut:cut + rng.randint(1, 128)]
        else:
            # Typical parser killers: huge counts / offsets in header fields
            off = rng.choice([0x3C, 0x46, 0x54, 0x58, 0x74, 0xB4, 0x13C, 0x140])
            if off + 4 <= len(buf):
                buf[off:off + 4] = rng.choice([b"\xff\xff\xff\xff", b"\x00\x00\x00\x80", b"\x00\x00\x00\x00"])
    return bytes(buf)


@pytest.mark.parametrize("seed", range(3))
def test_fuzz_mutated_pe(seed, pe_bytes):
    rng = random.Random(seed)
    triager = StaticTriager()
    for _ in range(100):
        result = triager.analyze_bytes(_mutate(rng, pe_bytes))
        assert result.priority in {"high", "normal", "low"}


def test_size_limit_checked_before_reading(tmp_path, monkeypatch, pe_bytes):
    f = tmp_path / "s.exe"
    f.write_bytes(pe_bytes)
    monkeypatch.setenv("ANTIVM_MAX_SAMPLE_BYTES", "100")
    with pytest.raises(ValidationError):
        StaticTriager().analyze(f)
