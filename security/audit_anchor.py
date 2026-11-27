"""
security/audit_anchor.py — signed anchors (checkpoints) of the audit chain (ЛР 5, РСБ.7).

Why: the hash/HMAC chain of ЛР 2 detects editing, deleting or reordering
records *inside* the log, but it cannot detect a log whose tail was cut off,
or a log replaced by a shorter one: what remains is still a valid chain
(shown in bench/audit_attack_demo.py). An anchor fixes the state of the chain
from outside:

    anchor = Sign_Ed25519( log_id, seq, hash(record seq), segment, ts, hash(previous anchor) )

Anchors are appended to a separate file per log (`<anchor_dir>/<log_id>.anchors.jsonl`),
which in deployment lives on another host or on WORM storage. Anchors are
numbered and hash-linked, so removing one from the middle of the store is
detected. The verifier requires that for every anchor the log still holds a
record with that seq and hash, and that the log does not end before the
newest anchor.

Threat model (stated explicitly in the report): protection holds against a
party that can rewrite the log file — including someone who knows the HMAC
key — but cannot both rewrite the anchor store and sign with the anchor key.
Records written after the newest anchor are covered only by the forwarded
replica (security/audit_forward.py); the anchor interval bounds that window.

Keys: Ed25519, a separate key pair from the model-signing key of ЛР 3
(one key — one purpose). Generate with
    python -m security.audit keygen --out-dir ~/antivm-keys
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from security.model_integrity import (IntegrityError, _load_private_key, _load_public_key,
                                      _public_fingerprint)

try:
    import fcntl
except ImportError:                    # pragma: no cover
    fcntl = None

ANCHOR_GENESIS = "0" * 64
ENV_ANCHOR_KEY = "ANTIVM_AUDIT_ANCHOR_KEY"      # private key (PEM) on the logging host
ENV_ANCHOR_PUB = "ANTIVM_AUDIT_ANCHOR_PUB"      # public key (PEM) for verification
ENV_ANCHOR_DIR = "ANTIVM_AUDIT_ANCHOR_DIR"


class AnchorError(RuntimeError):
    pass


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def anchor_file(anchor_dir: Path | str, log_id: str) -> Path:
    safe = "".join(c for c in log_id if c.isalnum() or c in "-_:")[:80].replace(":", "_")
    if not safe:
        raise AnchorError("invalid log_id")
    return Path(anchor_dir) / f"{safe}.anchors.jsonl"


@dataclass
class Anchor:
    n: int
    log_id: str
    seq: int
    hash: str
    seg: int
    ts: str
    prev: str
    key_fp: str
    sig: str

    def body(self) -> dict:
        return {"v": 1, "n": self.n, "log_id": self.log_id, "seq": self.seq, "hash": self.hash,
                "seg": self.seg, "ts": self.ts, "prev": self.prev, "key_fp": self.key_fp}

    def line(self) -> bytes:
        return _canonical({**self.body(), "sig": self.sig}) + b"\n"

    def digest(self) -> str:
        return hashlib.sha256(_canonical(self.body())).hexdigest()


def _read_anchors(path: Path) -> List[Anchor]:
    if not path.exists():
        return []
    out = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            d = json.loads(raw)
            out.append(Anchor(n=int(d["n"]), log_id=str(d["log_id"]), seq=int(d["seq"]), hash=str(d["hash"]),
                              seg=int(d["seg"]), ts=str(d["ts"]), prev=str(d["prev"]),
                              key_fp=str(d["key_fp"]), sig=str(d["sig"])))
        except (ValueError, KeyError, TypeError) as exc:
            raise AnchorError(f"{path.name} line {lineno}: malformed anchor ({exc})") from exc
    return out


class AnchorSigner:
    """Writes signed anchors. Used by AuditLogger every N records, at rotation and by the CLI."""

    def __init__(self, private_key_path: Path | str, anchor_dir: Path | str):
        try:
            self._priv = _load_private_key(private_key_path)
        except (OSError, ValueError, IntegrityError) as exc:
            raise AnchorError(f"cannot load anchor signing key: {exc}") from exc
        self.key_fp = _public_fingerprint(self._priv.public_key())
        self.anchor_dir = Path(anchor_dir)

    @classmethod
    def from_env(cls, log_path: Path) -> Optional["AnchorSigner"]:
        key = os.getenv(ENV_ANCHOR_KEY, "")
        if not key:
            return None
        return cls(key, os.getenv(ENV_ANCHOR_DIR, "") or (Path(log_path).parent / "anchors"))

    def anchor(self, log_id: str, seq: int, record_hash: str, seg: int) -> Anchor:
        path = anchor_file(self.anchor_dir, log_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a+b") as fh:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.seek(0)
                existing = [ln for ln in fh.read().decode("utf-8").splitlines() if ln.strip()]
                if existing:
                    last = json.loads(existing[-1])
                    last_body = {k: v for k, v in last.items() if k != "sig"}
                    prev, n = hashlib.sha256(_canonical(last_body)).hexdigest(), int(last["n"]) + 1
                    if int(last["seq"]) >= seq:          # nothing new since the last anchor
                        return Anchor(**{k: last[k] for k in ("n", "log_id", "seq", "hash", "seg", "ts",
                                                              "prev", "key_fp", "sig")})
                else:
                    prev, n = ANCHOR_GENESIS, 1
                a = Anchor(n=n, log_id=log_id, seq=int(seq), hash=record_hash, seg=int(seg),
                           ts=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                           prev=prev, key_fp=self.key_fp, sig="")
                a.sig = base64.b64encode(self._priv.sign(_canonical(a.body()))).decode("ascii")
                fh.seek(0, os.SEEK_END)
                fh.write(a.line())
                fh.flush()
                os.fsync(fh.fileno())
                return a
            finally:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@dataclass
class AnchorCheck:
    ok: bool
    anchors: List[Anchor]
    message: str


def load_and_verify_anchors(anchor_dir: Path | str, log_id: str, public_key_path: Path | str) -> AnchorCheck:
    """Signature of every anchor, continuity of the anchor chain, one log_id and growing seq."""
    path = anchor_file(anchor_dir, log_id)
    try:
        anchors = _read_anchors(path)
        pub = _load_public_key(public_key_path)
    except (AnchorError, OSError, ValueError, IntegrityError) as exc:
        return AnchorCheck(False, [], f"anchors unusable: {exc}")
    if not anchors:
        return AnchorCheck(False, [], f"no anchors for log {log_id} in {Path(anchor_dir)}")
    fp = _public_fingerprint(pub)
    prev, last_seq = ANCHOR_GENESIS, 0
    from cryptography.exceptions import InvalidSignature
    for i, a in enumerate(anchors, start=1):
        if a.n != i:
            return AnchorCheck(False, anchors, f"anchor #{i}: numbering broken (found {a.n}) — anchor removed")
        if a.prev != prev:
            return AnchorCheck(False, anchors, f"anchor #{i}: link to previous anchor broken")
        if a.log_id != log_id:
            return AnchorCheck(False, anchors, f"anchor #{i}: belongs to log {a.log_id}")
        if a.key_fp != fp:
            return AnchorCheck(False, anchors, f"anchor #{i}: signed by another key ({a.key_fp})")
        try:
            pub.verify(base64.b64decode(a.sig), _canonical(a.body()))
        except (InvalidSignature, ValueError):
            return AnchorCheck(False, anchors, f"anchor #{i}: signature invalid")
        if a.seq <= last_seq:
            return AnchorCheck(False, anchors, f"anchor #{i}: sequence does not grow")
        prev, last_seq = a.digest(), a.seq
    return AnchorCheck(True, anchors, f"{len(anchors)} anchors, signatures valid")


def keygen(out_dir: Path | str) -> tuple:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    key_path, pub_path = out / "audit_anchor.key", out / "audit_anchor.pub"
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    pub_path.write_bytes(priv.public_key().public_bytes(serialization.Encoding.PEM,
                                                        serialization.PublicFormat.SubjectPublicKeyInfo))
    return key_path, pub_path
