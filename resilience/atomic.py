"""
resilience/atomic.py — crash-consistent file updates (ЛР 6).

A file that is rewritten in place can be left half-written by a crash, a power
loss or a full disk. For a checkpoint this means "hash does not match the
manifest" → the fail-closed loader refuses it → the service is down (ЛР 2 table,
row 2). The fix is the classic sequence:

    write a temporary file in the same directory → flush → fsync
    → os.replace (atomic on POSIX and on NTFS) → fsync the directory

After a crash a reader sees either the old content or the new content, never a
mix. `swap_directory` does the same for a whole directory (registry versions,
restored backups): build it under a temporary name, then rename it into place.

Locks are POSIX advisory locks (fcntl). On Windows they degrade to no-ops, as in
security/audit.py.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import shutil
from pathlib import Path
from typing import Any, Iterator

try:                                   # POSIX advisory locking; absent on Windows
    import fcntl
except ImportError:                    # pragma: no cover
    fcntl = None


def fsync_dir(d: Path | str) -> None:
    """Persist a rename: fsync the directory entry (no-op where unsupported)."""
    try:
        fd = os.open(str(d), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _tmp_name(dst: Path) -> Path:
    return dst.with_name(f".{dst.name}.{secrets.token_hex(4)}.tmp")


def atomic_write_bytes(dst: Path | str, data: bytes, mode: int = 0o600) -> Path:
    dst = Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = _tmp_name(dst)
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dst)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    fsync_dir(dst.parent)
    return dst


def atomic_write_json(dst: Path | str, obj: Any, mode: int = 0o600) -> Path:
    data = json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return atomic_write_bytes(dst, data + b"\n", mode)


def atomic_copy(src: Path | str, dst: Path | str, mode: int = 0o600) -> Path:
    """Copy a file so that `dst` is either absent/old or complete (streams, no full read)."""
    src, dst = Path(src), Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = _tmp_name(dst)
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as out, src.open("rb") as fin:
            shutil.copyfileobj(fin, out, 1 << 20)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, dst)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    fsync_dir(dst.parent)
    return dst


def fsync_tree(root: Path | str) -> None:
    """fsync every file and directory under root (before a directory swap)."""
    root = Path(root)
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            p = Path(dirpath) / name
            with contextlib.suppress(OSError):
                fd = os.open(str(p), os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        fsync_dir(dirpath)


def swap_directory(staged: Path | str, final: Path | str) -> None:
    """Rename a fully written directory into place. `final` must not exist."""
    staged, final = Path(staged), Path(final)
    fsync_tree(staged)
    os.rename(staged, final)            # fails if final exists — never overwrite a version
    fsync_dir(final.parent)


@contextlib.contextmanager
def file_lock(path: Path | str, shared: bool = False) -> Iterator[None]:
    """Advisory lock on a separate lock file (the data file may be renamed)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(path), "a+b") as lk:
        if fcntl is not None:
            fcntl.flock(lk.fileno(), fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(lk.fileno(), fcntl.LOCK_UN)


@contextlib.contextmanager
def try_lock(path: Path | str) -> Iterator[bool]:
    """Non-blocking exclusive lock: yields False if another process holds it."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(path), "a+b") as lk:
        if fcntl is None:              # pragma: no cover
            yield True
            return
        try:
            fcntl.flock(lk.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(lk.fileno(), fcntl.LOCK_UN)
