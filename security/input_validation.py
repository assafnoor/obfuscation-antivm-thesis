"""
security/input_validation.py — Trust boundary Г1 (analyst → pipeline).

Every binary that enters the system is treated as hostile. Before it is
hashed, triaged or uploaded to CAPE it must pass these checks:

    * the path resolves to a regular file (not a directory, device or FIFO);
    * size is within (0, ANTIVM_MAX_SAMPLE_BYTES];
    * the file type is in the allow-list (PE by default, ELF optional);
    * the SHA-256 is computed by streaming, never by loading the whole file.

Helpers for SHA-256 strings and for building directory names from hashes
protect against path traversal (CWE-22) when a hash comes from an external
API or from a file name.

Threats addressed (ЛР 1): CWE-20 Improper Input Validation, CWE-22 Path
Traversal, CWE-400 Uncontrolled Resource Consumption.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

DEFAULT_MAX_SAMPLE_BYTES = 64 * 1024 * 1024          # 64 MiB
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

FILE_TYPE_PE = "pe"
FILE_TYPE_ELF = "elf"
_MAGIC = {
    FILE_TYPE_PE: b"MZ",
    FILE_TYPE_ELF: b"\x7fELF",
}


class ValidationError(ValueError):
    """Raised when input fails a trust-boundary check. The message is safe to show."""


@dataclass(frozen=True)
class SampleInfo:
    path: Path
    size: int
    sha256: str
    file_type: str


def max_sample_bytes() -> int:
    """Upper size limit for a sample, configurable via ANTIVM_MAX_SAMPLE_BYTES."""
    raw = os.getenv("ANTIVM_MAX_SAMPLE_BYTES", "")
    if raw.strip():
        try:
            value = int(raw)
        except ValueError as exc:
            raise ValidationError("ANTIVM_MAX_SAMPLE_BYTES must be an integer") from exc
        if value <= 0:
            raise ValidationError("ANTIVM_MAX_SAMPLE_BYTES must be positive")
        return value
    return DEFAULT_MAX_SAMPLE_BYTES


def detect_file_type(header: bytes) -> Optional[str]:
    """Return 'pe' / 'elf' from the first bytes of a file, or None."""
    for name, magic in _MAGIC.items():
        if header.startswith(magic):
            return name
    return None


def sha256_file(path: Path, chunk: int = 1 << 16) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def validate_sample_file(
    path: Path | str,
    allowed_types: Iterable[str] = (FILE_TYPE_PE,),
    max_bytes: Optional[int] = None,
) -> SampleInfo:
    """
    Validate a sample before analysis. Raises ValidationError on any failure.

    Symlinks are resolved first so that the checks apply to the real target.
    """
    limit = max_bytes if max_bytes is not None else max_sample_bytes()
    allowed = set(allowed_types)
    try:
        real = Path(path).resolve(strict=True)
    except (FileNotFoundError, RuntimeError) as exc:
        raise ValidationError(f"sample not found: {path}") from exc

    st = real.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValidationError(f"sample is not a regular file: {real}")
    if st.st_size == 0:
        raise ValidationError("sample is empty")
    if st.st_size > limit:
        raise ValidationError(
            f"sample is {st.st_size} bytes, limit is {limit} "
            f"(raise ANTIVM_MAX_SAMPLE_BYTES if this is intended)"
        )

    with real.open("rb") as fh:
        header = fh.read(8)
    file_type = detect_file_type(header)
    if file_type is None or file_type not in allowed:
        raise ValidationError(
            f"unsupported file type (allowed: {', '.join(sorted(allowed))})"
        )

    return SampleInfo(path=real, size=st.st_size, sha256=sha256_file(real), file_type=file_type)


def validate_sha256(value: object) -> str:
    """Normalise and validate a hex SHA-256 string (64 lowercase hex chars)."""
    if not isinstance(value, str):
        raise ValidationError("sha256 must be a string")
    norm = value.strip().lower()
    if not _SHA256_RE.match(norm):
        raise ValidationError(f"not a valid SHA-256: {value[:80]!r}")
    return norm


def is_sha256(value: object) -> bool:
    try:
        validate_sha256(value)
        return True
    except ValidationError:
        return False


def safe_child(base: Path | str, name: str) -> Path:
    """
    Return base/name, guaranteeing the result stays inside base.

    Rejects absolute names, '..' components and anything that resolves
    outside the base directory (CWE-22).
    """
    if not name or name in (".", ".."):
        raise ValidationError("empty or relative-only path component")
    candidate = Path(name)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ValidationError(f"unsafe path component: {name!r}")
    base_real = Path(base).resolve()
    target = (base_real / candidate).resolve()
    if target != base_real and base_real not in target.parents:
        raise ValidationError(f"path escapes base directory: {name!r}")
    return target


def sample_dir(base: Path | str, sha256: object) -> Path:
    """Directory for a sample, named by its validated SHA-256."""
    return safe_child(base, validate_sha256(sha256))
