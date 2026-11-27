"""
security/audit.py — audit log: ЛР 2 scheme, extended in ЛР 5 («Реализация схемы аудита»).

ЛР 2 (kept, API-compatible):
    * append-only JSON Lines (default logs/audit.jsonl, env ANTIVM_AUDIT_LOG);
    * every record carries `prev` (hash of the previous record) and `hash`;
      deleting, reordering or editing a record breaks the chain;
    * HMAC-SHA-256 instead of SHA-256 when a key is configured;
    * fail closed: AuditError stops the calling operation.

ЛР 5 adds (measures РСБ.1–РСБ.8, see docs/security/05_audit.md):
    РСБ.1/2  only events from the catalogue (security/audit_events.py) are accepted;
             record format v2: category, RFC 5424 severity, host, pid, correlation id,
             log_id, segment number, key id;
    РСБ.3    size-based rotation into numbered segments; the chain continues across
             segments (log_rotated → log_continued); closed segments can be gzip-archived;
    РСБ.4    critical free-space threshold → fail closed; warning threshold → event;
             every write failure is also reported out of band (stderr + collector);
    РСБ.6    UTC timestamps with milliseconds; a clock that goes backwards produces a
             clock_anomaly record, and verify reports time regressions;
    РСБ.7    HMAC keys from the ЛР 4 key store with key ids (rotation keeps old records
             verifiable); Ed25519-signed anchors detect tail truncation and replacement of
             the log (security/audit_anchor.py); a replica on a collector
             (security/audit_forward.py) is cross-checked by `verify --replica`;
    РСБ.5/8  monitoring rules, alerts and per-user reports: security/audit_monitor.py.

Configuration (environment):
    ANTIVM_AUDIT_LOG              path of the active segment
    ANTIVM_AUDIT_HMAC_KEY         HMAC key as a string (ЛР 2 mode, key id "static")
    ANTIVM_AUDIT_KEYSTORE         ЛР 4 key store path → "audit-hmac" keys with ids;
                                  passphrase from ANTIVM_KEYSTORE_PASSPHRASE (never prompted)
    ANTIVM_AUDIT_ANCHOR_KEY/_PUB  Ed25519 keys for anchors; ANTIVM_AUDIT_ANCHOR_DIR — their store
    ANTIVM_AUDIT_ANCHOR_EVERY     anchor every N records (default 100)
    ANTIVM_AUDIT_MAX_BYTES        rotation size of a segment (default 50 MiB)
    ANTIVM_AUDIT_WARN_FREE_MB / ANTIVM_AUDIT_MIN_FREE_MB   free-space thresholds (512 / 64)
    ANTIVM_AUDIT_FORWARD          collector host:port (+ _CA/_CERT/_KEY for TLS 1.3 / mTLS)
    ANTIVM_CORRELATION_ID         correlation id for all records of one run

CLI:
    ANTIVM_ROLE=auditor      python -m security.audit verify [LOG] [--anchors DIR --anchor-pub PEM] [--replica FILE]
    ANTIVM_ROLE=auditor      python -m security.audit status [LOG]
    ANTIVM_ROLE=svc_pipeline python -m security.audit anchor|rotate [LOG]
    ANTIVM_ROLE=svc_pipeline python -m security.audit archive [LOG] --older-than-days 30
                             python -m security.audit keygen --out-dir ~/antivm-keys
                             python -m security.audit catalogue
"""

from __future__ import annotations

import argparse
import contextlib
import contextvars
import functools
import gzip
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Protocol, Tuple

from security.audit_events import CATALOGUE, SEVERITY, UnknownEventError, lookup

try:                                   # POSIX advisory locking; absent on Windows
    import fcntl
except ImportError:                    # pragma: no cover
    fcntl = None

DEFAULT_AUDIT_PATH = "logs/audit.jsonl"
ENV_AUDIT_LOG = "ANTIVM_AUDIT_LOG"
ENV_AUDIT_KEY = "ANTIVM_AUDIT_HMAC_KEY"
ENV_AUDIT_KEYSTORE = "ANTIVM_AUDIT_KEYSTORE"
ENV_ANCHOR_EVERY = "ANTIVM_AUDIT_ANCHOR_EVERY"
ENV_MAX_BYTES = "ANTIVM_AUDIT_MAX_BYTES"
ENV_WARN_FREE_MB = "ANTIVM_AUDIT_WARN_FREE_MB"
ENV_MIN_FREE_MB = "ANTIVM_AUDIT_MIN_FREE_MB"
ENV_CORRELATION = "ANTIVM_CORRELATION_ID"

GENESIS = "0" * 64
FORMAT_VERSION = 2
DEFAULT_ANCHOR_EVERY = 100
DEFAULT_MAX_BYTES = 50 * 1024 * 1024
DEFAULT_WARN_FREE = 512 * 1024 * 1024
DEFAULT_MIN_FREE = 64 * 1024 * 1024
CLOCK_TOLERANCE_S = 1.0
STORAGE_WARNING_INTERVAL_S = 600.0
_MAX_STR = 512
_ENV = object()                        # "take this component from the environment"


class AuditError(RuntimeError):
    """The audit record could not be written — the operation must not continue."""


# ─────────────────────────────────────────────
#  Correlation id (РСБ.8: link all records of one operation)
# ─────────────────────────────────────────────

_cid: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("antivm_audit_cid", default=None)


@contextlib.contextmanager
def correlation(cid: Optional[str] = None) -> Iterator[str]:
    """Records written inside the block share one correlation id. Nested blocks reuse the outer id."""
    current = _cid.get()
    if current is not None and cid is None:
        yield current
        return
    token = _cid.set(cid or os.getenv(ENV_CORRELATION) or uuid.uuid4().hex[:16])
    try:
        yield _cid.get()                # type: ignore[misc]
    finally:
        _cid.reset(token)


def current_correlation() -> Optional[str]:
    return _cid.get() or os.getenv(ENV_CORRELATION) or None


def correlated(fn):
    """Decorator: every record written during the call shares one correlation id."""
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with correlation():
            return fn(*args, **kwargs)
    return wrapper


# ─────────────────────────────────────────────
#  HMAC keys (РСБ.7, integration with the ЛР 4 key store)
# ─────────────────────────────────────────────

class AuditKeys(Protocol):
    def active(self) -> Tuple[str, bytes]: ...
    def get(self, kid: Optional[str]) -> bytes: ...


class StaticAuditKey:
    """One key from the environment or a caller (ЛР 2 mode). Its id is a label, not a fingerprint."""

    def __init__(self, key: bytes, kid: str = "static"):
        if not key:
            raise ValueError("empty HMAC key")
        self.key, self.kid = key, kid

    def active(self) -> Tuple[str, bytes]:
        return self.kid, self.key

    def get(self, kid: Optional[str]) -> bytes:
        if kid in (None, self.kid):
            return self.key
        raise KeyError(f"key {kid!r} is not available (only {self.kid!r} is configured)")


class KeystoreAuditKeys:
    """"audit-hmac" keys of the ЛР 4 key store: the active key signs, retired keys still verify."""

    def __init__(self, keystore):
        self.ks = keystore

    def active(self) -> Tuple[str, bytes]:
        return self.ks.active("audit-hmac")

    def get(self, kid: Optional[str]) -> bytes:
        from security.keystore import KeyStoreError
        if not kid:
            raise KeyError("record has no key id")
        try:
            return self.ks.get(kid, "audit-hmac")
        except KeyStoreError as exc:
            raise KeyError(str(exc)) from exc


def keys_from_env() -> Optional[AuditKeys]:
    raw = os.getenv(ENV_AUDIT_KEY, "")
    if raw:
        return StaticAuditKey(raw.encode("utf-8"))
    store = os.getenv(ENV_AUDIT_KEYSTORE, "")
    if store:
        from security.keystore import ENV_PASSPHRASE, KeyStore
        passphrase = os.getenv(ENV_PASSPHRASE)
        if not passphrase:
            raise AuditError(f"{ENV_AUDIT_KEYSTORE} is set but {ENV_PASSPHRASE} is empty")
        return KeystoreAuditKeys(KeyStore.open(store, passphrase))
    return None


def _key_from_env() -> Optional[bytes]:        # ЛР 2 helper, kept for callers of the old API
    raw = os.getenv(ENV_AUDIT_KEY, "")
    return raw.encode("utf-8") if raw else None


# ─────────────────────────────────────────────
#  Encoding helpers
# ─────────────────────────────────────────────

def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _clean(value: Any, depth: int = 0) -> Any:
    if depth > 3:
        return "<truncated>"
    if isinstance(value, str):
        return value if len(value) <= _MAX_STR else value[:_MAX_STR] + "…"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, dict):
        return {str(k)[:64]: _clean(v, depth + 1) for k, v in list(value.items())[:50]}
    if isinstance(value, (list, tuple, set)):
        return [_clean(v, depth + 1) for v in list(value)[:50]]
    return _clean(str(value), depth + 1)


def _digest(record_without_hash: dict, key: Optional[bytes]) -> str:
    data = _canonical(record_without_hash)
    if key:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def _parse_ts(ts: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None


def _last_line(fh) -> Optional[str]:
    fh.seek(0, os.SEEK_END)
    end = fh.tell()
    if end == 0:
        return None
    pos, chunk, buf = end, 4096, b""
    while pos > 0:
        step = min(chunk, pos)
        pos -= step
        fh.seek(pos)
        buf = fh.read(step) + buf
        stripped = buf.rstrip(b"\n")
        if b"\n" in stripped:
            return stripped.rsplit(b"\n", 1)[1].decode("utf-8")
    return buf.rstrip(b"\n").decode("utf-8") or None


# ─────────────────────────────────────────────
#  Segments (РСБ.3)
# ─────────────────────────────────────────────

def segment_files(active: Path | str) -> List[Tuple[int, Path]]:
    """Closed segments `<name>.000001[.gz]`, `<name>.000002[.gz]`, … sorted by number."""
    active = Path(active)
    pat = re.compile(re.escape(active.name) + r"\.(\d{6})(\.gz)?")
    found: Dict[int, Path] = {}
    if active.parent.exists():
        for p in active.parent.iterdir():
            m = pat.fullmatch(p.name)
            if not m:
                continue
            n = int(m.group(1))
            if n in found:
                raise AuditError(f"segment {n:06d} exists twice ({found[n].name}, {p.name})")
            found[n] = p
    return sorted(found.items())


def all_log_files(active: Path | str) -> List[Tuple[int, Path]]:
    active = Path(active)
    files = segment_files(active)
    if active.exists():
        files.append(((files[-1][0] + 1) if files else 1, active))
    return files


def _read_lines(path: Path) -> Iterator[str]:
    if path.name.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            yield from fh
    else:
        with path.open("r", encoding="utf-8") as fh:
            yield from fh


def _last_record_of(path: Path) -> Optional[dict]:
    if path.name.endswith(".gz"):
        last = None
        for line in _read_lines(path):
            if line.strip():
                last = line
        return json.loads(last) if last else None
    with path.open("rb") as fh:
        line = _last_line(fh)
    return json.loads(line) if line else None


def _first_record(files: List[Tuple[int, Path]]) -> Optional[dict]:
    for _, p in files:
        for line in _read_lines(p):
            if line.strip():
                return json.loads(line)
    return None


def _legacy_log_id(first: dict) -> str:
    """ЛР 2 logs had no log_id; derive a stable one from the first record."""
    return "legacy-" + str(first.get("hash", ""))[:24]


def iter_records(path: Path | str) -> Iterator[Tuple[int, int, dict]]:
    """(segment number, line number, record) over all segments, without verification."""
    for seg, p in all_log_files(path):
        for lineno, line in enumerate(_read_lines(p), start=1):
            if line.strip():
                yield seg, lineno, json.loads(line)


# ─────────────────────────────────────────────
#  Writer
# ─────────────────────────────────────────────

@dataclass
class _Tail:
    seq: int
    prev: str
    log_id: str
    seg: int
    last_ts: Optional[str]
    continuation_from: Optional[str] = None     # active segment missing after a closed one


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    try:
        return int(raw) if raw else default
    except ValueError:
        raise AuditError(f"{name} must be an integer") from None


class AuditLogger:
    def __init__(
        self,
        path: Optional[Path | str] = None,
        key: Optional[bytes] = None,
        *,
        keys: Optional[AuditKeys] = None,
        anchor_signer: Any = _ENV,
        anchor_every: Optional[int] = None,
        max_bytes: Optional[int] = None,
        forwarder: Any = _ENV,
        warn_free_bytes: Optional[int] = None,
        min_free_bytes: Optional[int] = None,
    ):
        if key and keys is not None:
            raise ValueError("pass either key or keys")
        self.path = Path(path or os.getenv(ENV_AUDIT_LOG, "") or DEFAULT_AUDIT_PATH)
        self._keys: Optional[AuditKeys] = StaticAuditKey(key) if key else keys
        self._keys_resolved = bool(key) or keys is not None
        self._anchor_arg = anchor_signer
        self._forward_arg = forwarder
        self.anchor_every = anchor_every if anchor_every is not None else _env_int(ENV_ANCHOR_EVERY, DEFAULT_ANCHOR_EVERY)
        self.max_bytes = max_bytes if max_bytes is not None else _env_int(ENV_MAX_BYTES, DEFAULT_MAX_BYTES)
        self.warn_free = warn_free_bytes if warn_free_bytes is not None else \
            _env_int(ENV_WARN_FREE_MB, DEFAULT_WARN_FREE // 2**20) * 2**20
        self.min_free = min_free_bytes if min_free_bytes is not None else \
            _env_int(ENV_MIN_FREE_MB, DEFAULT_MIN_FREE // 2**20) * 2**20
        self.host = socket.gethostname()[:255]
        self._last_storage_warning = -1e18

    # ── lazily resolved components ────────────────────────────────────────
    @property
    def keys(self) -> Optional[AuditKeys]:
        if not self._keys_resolved:
            try:
                self._keys = keys_from_env()
            except AuditError:
                raise
            except Exception as exc:  # noqa: BLE001 — any key-store failure stops auditing
                raise AuditError(f"audit HMAC key unavailable: {exc}") from exc
            self._keys_resolved = True
        return self._keys

    @property
    def key(self) -> Optional[bytes]:              # ЛР 2 attribute
        k = self.keys
        return k.active()[1] if k else None

    @property
    def anchor_signer(self):
        if self._anchor_arg is _ENV:
            from security.audit_anchor import AnchorError, AnchorSigner
            try:
                self._anchor_arg = AnchorSigner.from_env(self.path)
            except AnchorError as exc:
                raise AuditError(str(exc)) from exc
        return self._anchor_arg

    @property
    def forwarder(self):
        if self._forward_arg is _ENV:
            from security.audit_forward import ForwardError, SyslogForwarder
            try:
                self._forward_arg = SyslogForwarder.from_env(self.path)
            except ForwardError as exc:
                raise AuditError(str(exc)) from exc
        return self._forward_arg

    # ── locking ───────────────────────────────────────────────────────────
    @contextlib.contextmanager
    def _locked(self):
        # A separate lock file: rotation renames the data file, so it cannot carry the lock
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(str(self.path) + ".lock", "a+b") as lk:
            if fcntl is not None:
                fcntl.flock(lk.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(lk.fileno(), fcntl.LOCK_UN)

    # ── state of the chain ────────────────────────────────────────────────
    def _tail(self) -> _Tail:
        closed = segment_files(self.path)
        last = None
        if self.path.exists():
            with self.path.open("rb") as fh:
                line = _last_line(fh)
            last = json.loads(line) if line else None
        if last is not None:
            log_id = last.get("log_id")
            if not log_id:
                first = _first_record(closed + [(0, self.path)])
                log_id = _legacy_log_id(first or last)
            seg = int(last.get("seg") or (len(closed) + 1))
            return _Tail(int(last["seq"]), last["hash"], log_id, seg, last.get("ts"))
        if closed:
            # Active segment missing or empty after a closed one: continue the chain from it
            n, p = closed[-1]
            prev_last = _last_record_of(p)
            if prev_last is None:
                raise AuditError(f"closed segment {p.name} is empty")
            log_id = prev_last.get("log_id") or _legacy_log_id(_first_record(closed) or prev_last)
            return _Tail(int(prev_last["seq"]), prev_last["hash"], log_id, n + 1, prev_last.get("ts"),
                         continuation_from=p.name)
        return _Tail(0, GENESIS, uuid.uuid4().hex, 1, None)

    def _append(self, tail: _Tail, event: str, sev: int, outcome: str, actor: Optional[str],
                role: Optional[str], details: dict, ts: str) -> Tuple[dict, bytes]:
        spec = CATALOGUE[event]
        keys = self.keys
        rec: Dict[str, Any] = {
            "v": FORMAT_VERSION,
            "seq": tail.seq + 1,
            "ts": ts,
            "log_id": tail.log_id,
            "seg": tail.seg,
            "event": event,
            "cat": spec.category,
            "sev": sev,
            "outcome": str(outcome)[:32],
            "actor": (actor or "")[:128],
            "role": (role or "")[:64],
            "host": self.host,
            "pid": os.getpid(),
            "cid": current_correlation(),
            "details": _clean(details),
            "prev": tail.prev,
            "alg": "HMAC-SHA256" if keys else "SHA-256",
        }
        key = None
        if keys:
            kid, key = keys.active()
            rec["kid"] = kid
        rec["hash"] = _digest(rec, key)
        line = _canonical(rec) + b"\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        with os.fdopen(fd, "ab") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        tail.seq, tail.prev, tail.last_ts = rec["seq"], rec["hash"], ts
        return rec, line

    def _system(self, tail: _Tail, event: str, details: dict, ts: str) -> Tuple[dict, bytes]:
        return self._append(tail, event, CATALOGUE[event].severity_code, "success",
                            "svc_audit", "audit_subsystem", details, ts)

    def _rotate(self, tail: _Tail, signer) -> List[Tuple[dict, bytes]]:
        archived = self.path.with_name(f"{self.path.name}.{tail.seg:06d}")
        if archived.exists() or Path(str(archived) + ".gz").exists():
            raise AuditError(f"cannot rotate: {archived.name} already exists")
        now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        out = [self._system(tail, "log_rotated", {"segment": tail.seg, "archived_as": archived.name,
                                                  "size_bytes": self.path.stat().st_size}, now)]
        if signer is not None:
            signer.anchor(tail.log_id, tail.seq, tail.prev, tail.seg)
        os.replace(self.path, archived)
        _fsync_dir(self.path.parent)
        tail.seg += 1
        out.append(self._system(tail, "log_continued", {"previous_segment": archived.name,
                                                        "previous_last_seq": tail.seq}, now))
        return out

    # ── public API ────────────────────────────────────────────────────────
    def record(self, event: str, outcome: str = "success", actor: Optional[str] = None,
               role: Optional[str] = None, **details: Any) -> dict:
        """Append one record. Raises AuditError on any failure (fail closed)."""
        return self.write(event, outcome=outcome, actor=actor, role=role, details=details)

    def write(self, event: str, *, outcome: str = "success", actor: Optional[str] = None,
              role: Optional[str] = None, details: Optional[dict] = None,
              severity: Optional[str] = None) -> dict:
        try:
            spec = lookup(event)
        except UnknownEventError as exc:
            raise AuditError(str(exc)) from exc
        if severity is not None:
            if not spec.variable_severity:
                raise AuditError(f"severity of {event!r} is fixed by the catalogue")
            if severity not in SEVERITY:
                raise AuditError(f"unknown severity {severity!r}")
        sev = SEVERITY[severity] if severity else spec.severity_code

        written: List[Tuple[dict, bytes]] = []
        try:
            signer = self.anchor_signer
            forwarder = self.forwarder
            with self._locked():
                low_space = self._check_storage()
                tail = self._tail()
                now = datetime.now(timezone.utc)
                ts = now.isoformat(timespec="milliseconds")
                if tail.continuation_from:
                    written.append(self._system(tail, "log_continued", {
                        "previous_segment": tail.continuation_from, "previous_last_seq": tail.seq,
                        "reason": "active segment was missing"}, ts))
                if low_space is not None:
                    written.append(self._system(tail, "audit_storage_low", low_space, ts))
                prev_dt = _parse_ts(tail.last_ts) if tail.last_ts else None
                if prev_dt is not None and (prev_dt - now).total_seconds() > CLOCK_TOLERANCE_S:
                    written.append(self._system(tail, "clock_anomaly", {
                        "previous_ts": tail.last_ts, "behind_s": round((prev_dt - now).total_seconds(), 3)}, ts))
                main = self._append(tail, event, sev, outcome, actor, role, details or {}, ts)
                written.append(main)
                if signer is not None and self.anchor_every > 0 and any(
                        r["seq"] % self.anchor_every == 0 for r, _ in written):
                    signer.anchor(tail.log_id, tail.seq, tail.prev, tail.seg)
                if self.max_bytes > 0 and self.path.stat().st_size >= self.max_bytes:
                    written.extend(self._rotate(tail, signer))
        except AuditError as exc:
            self._report_failure(event, exc)
            raise
        except Exception as exc:  # noqa: BLE001 — OSError, JSON errors, anchor store errors …
            self._report_failure(event, exc)
            raise AuditError(f"cannot write audit record to {self.path}: {exc}") from exc
        if forwarder is not None:
            forwarder.submit(written)
        return main[0]

    def _check_storage(self) -> Optional[dict]:
        usage = shutil.disk_usage(self.path.parent)
        if usage.free < self.min_free:
            raise AuditError(f"free space {usage.free // 2**20} MiB below the critical threshold "
                             f"{self.min_free // 2**20} MiB — audit stops, operation refused (РСБ.4)")
        if usage.free < self.warn_free and time.monotonic() - self._last_storage_warning > STORAGE_WARNING_INTERVAL_S:
            self._last_storage_warning = time.monotonic()
            return {"free_mib": usage.free // 2**20, "warn_threshold_mib": self.warn_free // 2**20,
                    "critical_threshold_mib": self.min_free // 2**20}
        return None

    def _report_failure(self, event: str, exc: Exception) -> None:
        """РСБ.4: the local log is not the only channel that learns about its own failure."""
        msg = f"AUDIT FAILURE while writing {event!r} to {self.path}: {exc}"
        print(f"[audit] {msg}", file=sys.stderr)
        try:
            fw = self._forward_arg if self._forward_arg is not _ENV else self.forwarder
            if fw is not None:
                fw.notice("audit_failure", SEVERITY["critical"], {"event": event, "error": str(exc)[:300],
                                                                  "log": str(self.path)})
        except Exception:  # noqa: BLE001 — best effort only
            pass

    def rotate(self) -> List[dict]:
        """Close the active segment now (CLI / schedule)."""
        signer, forwarder = self.anchor_signer, self.forwarder
        with self._locked():
            if not self.path.exists() or self.path.stat().st_size == 0:
                return []
            written = self._rotate(self._tail(), signer)
        if forwarder is not None:
            forwarder.submit(written)
        return [r for r, _ in written]

    def anchor_now(self):
        """Sign the current end of the chain (CLI / cron: bounds the window between anchors)."""
        signer = self.anchor_signer
        if signer is None:
            raise AuditError("no anchor signing key configured (ANTIVM_AUDIT_ANCHOR_KEY)")
        with self._locked():
            tail = self._tail()
            if tail.seq == 0:
                raise AuditError("the log is empty")
            return signer.anchor(tail.log_id, tail.seq, tail.prev, tail.seg)


def _fsync_dir(d: Path) -> None:
    try:
        fd = os.open(d, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def archive_segments(path: Path | str, older_than_days: float = 30.0) -> List[Path]:
    """gzip closed segments older than N days. Content is unchanged, so verification still passes."""
    out = []
    limit = time.time() - older_than_days * 86400
    for _n, p in segment_files(path):
        if p.name.endswith(".gz") or p.stat().st_mtime > limit:
            continue
        gz = p.with_name(p.name + ".gz")
        tmp = p.with_name(p.name + ".gz.tmp")
        with p.open("rb") as src, gzip.open(tmp, "wb") as dst:
            shutil.copyfileobj(src, dst)
        with gzip.open(tmp, "rb") as chk, p.open("rb") as src:
            if hashlib.sha256(chk.read()).digest() != hashlib.sha256(src.read()).digest():
                tmp.unlink()
                raise AuditError(f"archive of {p.name} does not match the original")
        os.replace(tmp, gz)
        p.unlink()
        out.append(gz)
    return out


# ─────────────────────────────────────────────
#  Verification
# ─────────────────────────────────────────────

@dataclass
class VerifyResult:
    ok: bool
    records: int
    message: str
    segments: int = 0
    log_id: Optional[str] = None
    last_seq: int = 0
    anchors_checked: int = 0
    replica_records: int = 0
    warnings: List[str] = field(default_factory=list)

    def as_tuple(self) -> Tuple[bool, int, str]:
        return self.ok, self.records, self.message

    def as_dict(self) -> dict:
        return {"ok": self.ok, "records": self.records, "message": self.message, "segments": self.segments,
                "log_id": self.log_id, "last_seq": self.last_seq, "anchors_checked": self.anchors_checked,
                "replica_records": self.replica_records, "warnings": self.warnings}


def verify_log(path: Path | str, key: Optional[bytes] = None, **kwargs) -> Tuple[bool, int, str]:
    """ЛР 2 interface: (ok, records_checked, message). Keyword arguments as in verify_chain()."""
    return verify_chain(path, key, **kwargs).as_tuple()


def verify_chain(
    path: Path | str,
    key: Optional[bytes] = None,
    *,
    keys: Optional[AuditKeys] = None,
    anchor_dir: Optional[Path | str] = None,
    anchor_pub: Optional[Path | str] = None,
    replica: Optional[Path | str] = None,
    require_anchors: bool = False,
) -> VerifyResult:
    """
    Check every record (hash/HMAC, link, sequence, segment, log id) across all segments,
    then — when given — the signed anchors (tail truncation, replacement) and the
    collector replica (records deleted or rewritten locally after the last anchor).
    """
    if key and keys is not None:
        raise ValueError("pass either key or keys")
    keyring: Optional[AuditKeys] = StaticAuditKey(key) if key else keys
    p = Path(path)
    try:
        files = all_log_files(p)
    except AuditError as exc:
        return VerifyResult(False, 0, str(exc))
    if not files:
        return VerifyResult(False, 0, f"{p} does not exist")
    numbers = [n for n, _ in files]
    if numbers != list(range(1, len(files) + 1)):
        missing = sorted(set(range(1, max(numbers) + 1)) - set(numbers))
        return VerifyResult(False, 0, f"segment(s) {', '.join(f'{m:06d}' for m in missing)} missing", len(files))

    try:
        first = _first_record(files)
    except (json.JSONDecodeError, OSError) as exc:
        return VerifyResult(False, 0, f"first record unreadable: {exc}", len(files))
    if first is None:
        return VerifyResult(False, 0, f"{p} is empty", len(files))
    log_id = first.get("log_id") or _legacy_log_id(first)
    res = VerifyResult(False, 0, "", len(files), log_id)

    anchors: Dict[int, Any] = {}
    if anchor_dir is not None and anchor_pub is not None:
        from security.audit_anchor import load_and_verify_anchors
        chk = load_and_verify_anchors(anchor_dir, log_id, anchor_pub)
        if not chk.ok:
            msg, others = chk.message, []
            if not chk.anchors and "no anchors" in msg and Path(anchor_dir).is_dir():
                others = sorted(f.name.split(".anchors")[0] for f in Path(anchor_dir).glob("*.anchors.jsonl"))
                if others:
                    # the anchor store knows other logs but not this one: not the log that was anchored
                    msg += f" — anchors exist for other log(s) {', '.join(others)}: was the log replaced?"
            if chk.anchors or require_anchors or others or "no anchors" not in chk.message:
                res.message = f"anchors: {msg}"
                return res
            res.warnings.append(f"anchors: {msg}")
        anchors = {a.seq: a for a in chk.anchors}
    elif require_anchors:
        res.message = "anchors required but no anchor directory / public key given"
        return res

    local: Dict[int, str] = {}
    prev, expected_seq, n = GENESIS, 1, 0
    prev_dt: Optional[datetime] = None
    v2 = False
    for idx, (seg_no, f) in enumerate(files):
        is_last_file = idx == len(files) - 1
        first_in_seg, last_event = True, None
        try:
            lines = list(_read_lines(f))
        except OSError as exc:
            res.message = f"{f.name}: unreadable ({exc})"
            return res
        for lineno, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            where = f"line {lineno}" if len(files) == 1 else f"{f.name} line {lineno}"
            try:
                rec = json.loads(line)
                stored = rec.pop("hash")
            except (json.JSONDecodeError, KeyError, AttributeError):
                res.message = f"{where}: not a valid audit record"
                return res
            if rec.get("seq") != expected_seq:
                res.message = (f"{where}: sequence {rec.get('seq')} (expected {expected_seq}) — "
                               f"record missing or reordered")
                return res
            if rec.get("prev") != prev:
                res.message = f"{where}: chain link broken — previous record was changed or removed"
                return res
            uses_hmac = rec.get("alg") == "HMAC-SHA256"
            if uses_hmac and not keyring:
                res.message = f"{where}: HMAC chain but no {ENV_AUDIT_KEY} / {ENV_AUDIT_KEYSTORE} provided"
                return res
            if keyring and not uses_hmac:
                # Otherwise an attacker could rewrite the log with a keyless SHA-256 chain
                res.message = f"{where}: record is not HMAC-protected although a key is configured"
                return res
            try:
                rkey = keyring.get(rec.get("kid")) if uses_hmac else None
            except KeyError as exc:
                res.message = f"{where}: HMAC key {rec.get('kid')!r} unavailable — {exc}"
                return res
            if not hmac.compare_digest(str(stored), _digest(rec, rkey)):
                res.message = f"{where}: hash mismatch — record was modified"
                return res
            if rec.get("v", 1) >= 2:
                v2 = True
                if rec.get("log_id") != log_id:
                    res.message = f"{where}: record belongs to log {rec.get('log_id')} (expected {log_id})"
                    return res
                if rec.get("seg") != seg_no:
                    res.message = f"{where}: record of segment {rec.get('seg')} found in segment {seg_no}"
                    return res
                if first_in_seg and seg_no > 1 and rec.get("event") != "log_continued":
                    res.message = f"{where}: segment {seg_no} does not start with log_continued"
                    return res
            if rec.get("event") not in CATALOGUE:
                res.warnings.append(f"{where}: event {rec.get('event')!r} is not in the catalogue")
            dt = _parse_ts(rec.get("ts", ""))
            if dt is not None and prev_dt is not None and (prev_dt - dt).total_seconds() > CLOCK_TOLERANCE_S:
                res.warnings.append(f"{where}: time goes backwards by {(prev_dt - dt).total_seconds():.1f} s")
            if dt is not None:
                prev_dt = dt
            a = anchors.get(rec["seq"])
            if a is not None:
                if a.hash != stored:
                    res.message = (f"anchor #{a.n}: record seq {a.seq} differs from the anchored one — "
                                   f"log rewritten after the anchor was signed")
                    return res
                res.anchors_checked += 1
            if replica is not None:
                local[rec["seq"]] = stored
            prev, expected_seq, n = stored, expected_seq + 1, n + 1
            res.records, res.last_seq = n, rec["seq"]
            first_in_seg, last_event = False, rec.get("event")
        if v2 and not is_last_file and last_event != "log_rotated":
            res.message = f"{f.name}: closed segment does not end with log_rotated — its tail was cut"
            return res
    res.records, res.last_seq = n, expected_seq - 1

    if anchors:
        newest = max(anchors.values(), key=lambda x: x.seq)
        if newest.seq > res.last_seq:
            res.message = (f"tail truncated: anchor #{newest.n} vouches for seq {newest.seq}, "
                           f"the log ends at seq {res.last_seq}")
            return res
    if replica is not None:
        ok, msg, count, warns = _check_replica(Path(replica), local, log_id, res.last_seq, keyring)
        res.replica_records = count
        res.warnings.extend(warns)
        if not ok:
            res.message = msg
            return res

    res.ok = True
    extra = []
    if anchors:
        extra.append(f"{res.anchors_checked} anchors matched")
    if replica is not None:
        extra.append(f"replica consistent ({res.replica_records} records)")
    res.message = f"OK — {n} records, chain intact" + (f", {', '.join(extra)}" if extra else "")
    return res


def _check_replica(replica: Path, local: Dict[int, str], log_id: str, last_seq: int,
                   keyring: Optional[AuditKeys]) -> Tuple[bool, str, int, List[str]]:
    if not replica.exists():
        return False, f"replica {replica} does not exist", 0, []
    count, warns = 0, []
    for lineno, line in enumerate(replica.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return False, f"replica line {lineno}: not JSON", count, warns
        if rec.get("log_id") != log_id:
            continue
        count += 1
        stored = rec.pop("hash", None)
        seq = rec.get("seq")
        uses_hmac = rec.get("alg") == "HMAC-SHA256"
        try:
            rkey = keyring.get(rec.get("kid")) if (uses_hmac and keyring) else None
        except KeyError:
            rkey = None
        if (not uses_hmac or rkey is not None) and (stored is None or
                                                    not hmac.compare_digest(str(stored), _digest(rec, rkey))):
            return False, f"replica record seq {seq} fails its own hash — collector copy corrupted", count, warns
        if seq not in local:
            if isinstance(seq, int) and seq > last_seq:
                return False, (f"tail truncated: the collector holds seq {seq}, "
                               f"the local log ends at seq {last_seq}"), count, warns
            return False, f"record seq {seq} exists at the collector but not in the local log", count, warns
        if local[seq] != stored:
            return False, f"record seq {seq} differs from the collector copy — rewritten locally", count, warns
    missing = len(local) - count
    if missing > 0:
        warns.append(f"replication gap: {missing} local records are not at the collector yet")
    return True, "", count, warns


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

def _enforce(action: str) -> Optional[Any]:
    from security.access_control import AccessDenied, Principal, get_controller
    principal = Principal.from_env()
    try:
        get_controller().enforce(principal, "audit_logs", action)
    except AccessDenied as exc:
        print(f"ACCESS DENIED: {exc}", file=sys.stderr)
        return None
    return principal


def main(argv: Optional[list] = None) -> int:
    default_log = os.getenv(ENV_AUDIT_LOG, "") or DEFAULT_AUDIT_PATH
    p = argparse.ArgumentParser(description="Audit log tools (ЛР 2, ЛР 5)")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify chain, anchors and replica")
    v.add_argument("path", nargs="?", default=default_log)
    v.add_argument("--anchors", default=os.getenv("ANTIVM_AUDIT_ANCHOR_DIR") or None)
    v.add_argument("--anchor-pub", default=os.getenv("ANTIVM_AUDIT_ANCHOR_PUB") or None)
    v.add_argument("--replica", default=None)
    v.add_argument("--require-anchors", action="store_true")
    v.add_argument("--json", action="store_true")
    st = sub.add_parser("status", help="segments, sizes, free space, forwarding")
    st.add_argument("path", nargs="?", default=default_log)
    for name in ("anchor", "rotate"):
        sub.add_parser(name).add_argument("path", nargs="?", default=default_log)
    ar = sub.add_parser("archive", help="gzip closed segments")
    ar.add_argument("path", nargs="?", default=default_log)
    ar.add_argument("--older-than-days", type=float, default=30.0)
    kg = sub.add_parser("keygen", help="Ed25519 key pair for anchors")
    kg.add_argument("--out-dir", required=True)
    cat = sub.add_parser("catalogue", help="print the event catalogue")
    cat.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    if args.cmd == "keygen":
        from security.audit_anchor import keygen
        k, pub = keygen(args.out_dir)
        print(f"anchor signing key: {k} (keep on the logging host, mode 0600)\npublic key: {pub} (auditor)")
        return 0
    if args.cmd == "catalogue":
        from security.audit_events import as_table
        rows = as_table()
        if args.json:
            print(json.dumps(rows, indent=2, ensure_ascii=False))
        else:
            for r in rows:
                print(f"{r['event']:<28} {r['category']:<9} {r['severity']:<9} {r['retention_days']:>5} d  {r['description']}")
        return 0

    if args.cmd in ("verify", "status"):
        principal = _enforce("read")
        if principal is None:
            return 3
        if args.cmd == "status":
            files = all_log_files(args.path)
            usage = shutil.disk_usage(Path(args.path).parent if Path(args.path).parent.exists() else ".")
            info = {"segments": [{"n": n, "file": f.name, "bytes": f.stat().st_size} for n, f in files],
                    "free_mib": usage.free // 2**20}
            try:
                from security.audit_forward import SyslogForwarder
                fw = SyslogForwarder.from_env(Path(args.path))
                info["forwarding"] = fw.status() if fw else "off"
            except Exception as exc:  # noqa: BLE001
                info["forwarding"] = f"misconfigured: {exc}"
            print(json.dumps(info, indent=2, ensure_ascii=False))
            return 0
        try:
            keyring = keys_from_env()
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR: audit key unavailable: {exc}", file=sys.stderr)
            return 4
        res = verify_chain(args.path, keys=keyring, anchor_dir=args.anchors, anchor_pub=args.anchor_pub,
                           replica=args.replica, require_anchors=args.require_anchors)
        if args.json:
            print(json.dumps(res.as_dict(), indent=2, ensure_ascii=False))
        else:
            print(("OK: " if res.ok else "TAMPERED: ") + res.message)
            for w in res.warnings:
                print(f"  warning: {w}")
        try:
            AuditLogger().record("audit_verified" if res.ok else "audit_integrity_failure",
                                 outcome="success" if res.ok else "failure", actor=principal.user,
                                 role=principal.role_label, log=Path(args.path).name, records=res.records,
                                 anchors_checked=res.anchors_checked, message=res.message,
                                 warnings=len(res.warnings))
        except AuditError as exc:
            print(f"warning: verification result not recorded: {exc}", file=sys.stderr)
        return 0 if res.ok else 2

    principal = _enforce("append")
    if principal is None:
        return 3
    try:
        if args.cmd == "anchor":
            a = AuditLogger(args.path).anchor_now()
            print(f"anchor #{a.n}: seq {a.seq}, hash {a.hash[:16]}…, segment {a.seg}")
        elif args.cmd == "rotate":
            recs = AuditLogger(args.path).rotate()
            print(f"rotated: {recs[0]['details']['archived_as']}" if recs else "nothing to rotate")
        else:
            for gz in archive_segments(args.path, args.older_than_days):
                print(f"archived {gz.name}")
    except AuditError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
