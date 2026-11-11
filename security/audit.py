"""
security/audit.py — audit log from the ЛР 2 audit scheme.

Properties:
    * append-only JSON Lines file (default logs/audit.jsonl, env ANTIVM_AUDIT_LOG);
    * every record carries `prev` (hash of the previous record) and `hash`, so
      deleting, reordering or editing a line breaks the chain (STRIDE "R");
    * with ANTIVM_AUDIT_HMAC_KEY set, the hash is HMAC-SHA256 — an attacker who
      can edit the file but does not know the key cannot rebuild the chain.
      Without the key a plain SHA-256 chain is used (tamper-evident only);
    * fail closed: if a record cannot be written, AuditError is raised and the
      calling operation stops (ЛР 2, fault-tolerance plan);
    * details are size-limited; callers must never pass secrets (API keys,
      tokens) — only hashes, verdicts, roles and counters.

CLI (requires the auditor role, see security/access_control.py):
    ANTIVM_ROLE=auditor python -m security.audit verify [logs/audit.jsonl]
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Tuple

try:                                   # POSIX advisory locking; absent on Windows
    import fcntl
except ImportError:                    # pragma: no cover
    fcntl = None

DEFAULT_AUDIT_PATH = "logs/audit.jsonl"
ENV_AUDIT_LOG = "ANTIVM_AUDIT_LOG"
ENV_AUDIT_KEY = "ANTIVM_AUDIT_HMAC_KEY"
GENESIS = "0" * 64
_MAX_STR = 512


class AuditError(RuntimeError):
    """The audit record could not be written — the operation must not continue."""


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


def _key_from_env() -> Optional[bytes]:
    raw = os.getenv(ENV_AUDIT_KEY, "")
    return raw.encode("utf-8") if raw else None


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


class AuditLogger:
    def __init__(self, path: Optional[Path | str] = None, key: Optional[bytes] = None):
        self.path = Path(path or os.getenv(ENV_AUDIT_LOG, "") or DEFAULT_AUDIT_PATH)
        self.key = key if key is not None else _key_from_env()

    def record(
        self,
        event: str,
        outcome: str = "success",
        actor: Optional[str] = None,
        role: Optional[str] = None,
        **details: Any,
    ) -> dict:
        """Append one record. Raises AuditError on any failure (fail closed)."""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a+b") as fh:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    last = _last_line(fh)
                    if last:
                        prev_rec = json.loads(last)
                        prev_hash, seq = prev_rec["hash"], int(prev_rec["seq"]) + 1
                    else:
                        prev_hash, seq = GENESIS, 1
                    rec = {
                        "seq": seq,
                        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                        "event": str(event)[:64],
                        "outcome": str(outcome)[:32],
                        "actor": (actor or "")[:128],
                        "role": (role or "")[:64],
                        "details": _clean(details),
                        "prev": prev_hash,
                        "alg": "HMAC-SHA256" if self.key else "SHA-256",
                    }
                    rec["hash"] = _digest(rec, self.key)
                    fh.seek(0, os.SEEK_END)
                    fh.write(_canonical(rec) + b"\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                finally:
                    if fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            return rec
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise AuditError(f"cannot write audit record to {self.path}: {exc}") from exc


def verify_log(path: Path | str, key: Optional[bytes] = None) -> Tuple[bool, int, str]:
    """
    Check the whole chain. Returns (ok, records_checked, message).
    A record fails if its hash, its link to the previous record or its
    sequence number is wrong.
    """
    p = Path(path)
    if not p.exists():
        return False, 0, f"{p} does not exist"
    prev, expected_seq, n = GENESIS, 1, 0
    with p.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                stored = rec.pop("hash")
            except (json.JSONDecodeError, KeyError, AttributeError):
                return False, n, f"line {lineno}: not a valid audit record"
            if rec.get("seq") != expected_seq:
                return False, n, f"line {lineno}: sequence {rec.get('seq')} (expected {expected_seq}) — record missing or reordered"
            if rec.get("prev") != prev:
                return False, n, f"line {lineno}: chain link broken — previous record was changed or removed"
            uses_hmac = rec.get("alg") == "HMAC-SHA256"
            if uses_hmac and not key:
                return False, n, f"line {lineno}: HMAC chain but no {ENV_AUDIT_KEY} provided"
            if key and not uses_hmac:
                # Otherwise an attacker could rewrite the log with a keyless SHA-256 chain
                return False, n, f"line {lineno}: record is not HMAC-protected although a key is configured"
            if not hmac.compare_digest(stored, _digest(rec, key if uses_hmac else None)):
                return False, n, f"line {lineno}: hash mismatch — record was modified"
            prev, expected_seq, n = stored, expected_seq + 1, n + 1
    return True, n, f"OK — {n} records, chain intact"


def main(argv: Optional[list] = None) -> int:
    from security.access_control import AccessDenied, Principal, get_controller

    p = argparse.ArgumentParser(description="Audit log tools")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify the hash chain of an audit log")
    v.add_argument("path", nargs="?", default=os.getenv(ENV_AUDIT_LOG, "") or DEFAULT_AUDIT_PATH)
    args = p.parse_args(argv)

    try:
        principal = Principal.from_env()
        get_controller().enforce(principal, "audit_logs", "read")
    except AccessDenied as exc:
        print(f"ACCESS DENIED: {exc}", file=sys.stderr)
        return 3

    ok, _n, msg = verify_log(args.path, _key_from_env())
    print(("OK: " if ok else "TAMPERED: ") + msg)
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
