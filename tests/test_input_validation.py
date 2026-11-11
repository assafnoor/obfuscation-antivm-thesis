"""Boundary Г1 — sample checks (ЛР 2, Таблица 1; ЛР 3, ТБ-2)."""

import hashlib
import os

import pytest

from security.input_validation import (
    ValidationError, is_sha256, safe_child, sample_dir, validate_sample_file, validate_sha256,
)


def test_valid_pe_is_accepted(tmp_path, pe_bytes):
    f = tmp_path / "sample.exe"
    f.write_bytes(pe_bytes)
    info = validate_sample_file(f)
    assert info.file_type == "pe"
    assert info.size == len(pe_bytes)
    assert info.sha256 == hashlib.sha256(pe_bytes).hexdigest()


def test_wrong_type_is_rejected(tmp_path):
    f = tmp_path / "doc.pdf"
    f.write_bytes(b"%PDF-1.7 not an executable")
    with pytest.raises(ValidationError, match="unsupported file type"):
        validate_sample_file(f)


def test_elf_only_when_allowed(tmp_path):
    f = tmp_path / "a.out"
    f.write_bytes(b"\x7fELF" + b"\x00" * 60)
    with pytest.raises(ValidationError):
        validate_sample_file(f)
    assert validate_sample_file(f, allowed_types=("pe", "elf")).file_type == "elf"


def test_empty_and_oversized_are_rejected(tmp_path, monkeypatch, pe_bytes):
    empty = tmp_path / "empty.exe"
    empty.write_bytes(b"")
    with pytest.raises(ValidationError, match="empty"):
        validate_sample_file(empty)

    big = tmp_path / "big.exe"
    big.write_bytes(pe_bytes)
    monkeypatch.setenv("ANTIVM_MAX_SAMPLE_BYTES", str(len(pe_bytes) - 1))
    with pytest.raises(ValidationError, match="limit"):
        validate_sample_file(big)


def test_directory_and_missing_are_rejected(tmp_path):
    with pytest.raises(ValidationError, match="regular file"):
        validate_sample_file(tmp_path)
    with pytest.raises(ValidationError, match="not found"):
        validate_sample_file(tmp_path / "nope.exe")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_fifo_is_rejected(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValidationError, match="regular file"):
        validate_sample_file(fifo)


def test_hash_is_normalised():
    assert validate_sha256(" " + "A" * 64 + "\n") == "a" * 64


@pytest.mark.parametrize("value", [
    "0" * 63, "g" * 64, "../" + "0" * 61, "", None, 123, "0" * 64 + "\n/etc",
])
def test_bad_hashes(value):
    assert not is_sha256(value)


@pytest.mark.parametrize("name", ["../escape", "/etc/passwd", "..", ".", "", "a/../../b"])
def test_safe_child_blocks_traversal(tmp_path, name):
    with pytest.raises(ValidationError):
        safe_child(tmp_path, name)


def test_sample_dir_inside_base(tmp_path):
    h = hashlib.sha256(b"x").hexdigest()
    d = sample_dir(tmp_path, h.upper())
    assert d.parent == tmp_path.resolve() and d.name == h
