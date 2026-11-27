"""
security/keystore.py — key hierarchy and key life cycle (ЛР 4).

Hierarchy (envelope encryption, NIST SP 800-57 Part 1 Rev. 5):

    passphrase ──Argon2id──► root secret ──HKDF──► store-encryption key (SEK)
                                               └──► store-MAC key     (SMK)
    SEK ──AES-256-GCM──► master keys, one purpose each:
          "kek"         wraps per-object data keys (DEK), see encrypted_storage.py
          "audit-hmac"  HMAC-SHA-256 key of the audit chain (security/audit.py)
    KEK ──AES-256-GCM──► DEK ──AEAD──► samples, reports, datasets, models

Neither the root secret nor SEK/SMK is ever written to disk. In the target
deployment (ЛР 2) the same KeyProvider interface is served by a secrets
manager (Vault Transit / cloud KMS): wrap/unwrap calls go to the service and
the KEK never leaves it.

Key states (NIST SP 800-57 §7.3):
    active     — encrypt (wrap) and decrypt (unwrap); one active key per purpose
    retired    — decrypt only; kept until all objects are re-wrapped
    destroyed  — key material erased; objects under this key are unreadable
                 (crypto-shredding at decommissioning, ЛР 3 stage 7)

Integrity of the store itself:
    * every key's material is AES-GCM-encrypted with AAD = {id, purpose, created}
      — a key cannot be moved to another purpose or id;
    * the whole key list (including states) is covered by HMAC-SHA-256 with SMK
      — re-activating a retired key or deleting a record is detected.

CLI:
    python -m security.keystore init    keys/keystore.json
    python -m security.keystore list    keys/keystore.json
    python -m security.keystore rotate  keys/keystore.json --purpose kek
    python -m security.keystore destroy keys/keystore.json KEY_ID
The passphrase is read from ANTIVM_KEYSTORE_PASSPHRASE or asked interactively.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

STORE_FORMAT = "antivm-keystore"
STORE_VERSION = 1
KEY_BYTES = 32                      # 256-bit keys for every purpose
PURPOSES = ("kek", "audit-hmac")
ENV_PASSPHRASE = "ANTIVM_KEYSTORE_PASSPHRASE"

# RFC 9106 §4, second recommended option (memory-constrained environments)
DEFAULT_KDF = {"alg": "Argon2id", "iterations": 3, "lanes": 4, "memory_cost": 64 * 1024}
MIN_PASSPHRASE_LEN = 12


class KeyStoreError(RuntimeError):
    """Wrong passphrase, tampered store or invalid operation."""


class KeyDestroyedError(KeyStoreError):
    """The requested key was destroyed; data protected by it is unrecoverable."""


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"), validate=True)


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _new_key_id(purpose: str) -> str:
    return f"{purpose}-{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(4)}"


def _hkdf(secret: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=None, info=info).derive(secret)


@dataclass
class KeyRecord:
    id: str
    purpose: str
    state: str
    created_utc: str
    material: Optional[str]                     # base64(nonce || ciphertext || tag); None once destroyed
    retired_utc: Optional[str] = None
    destroyed_utc: Optional[str] = None

    def binding(self) -> bytes:
        """AAD for the key material: the key cannot be relabelled."""
        return _canonical({"id": self.id, "purpose": self.purpose, "created_utc": self.created_utc})

    def public(self) -> dict:
        d = dict(self.__dict__)
        d.pop("material")
        return d


@dataclass
class KeyStore:
    path: Path
    kdf: dict
    salt: bytes
    keys: List[KeyRecord] = field(default_factory=list)
    _sek: bytes = field(default=b"", repr=False)
    _smk: bytes = field(default=b"", repr=False)
    audit: Any = field(default=None, repr=False)    # optional security.audit.AuditLogger

    # ── construction ───────────────────────────────────────────────────────
    @staticmethod
    def _derive(passphrase: str, salt: bytes, kdf: dict) -> Tuple[bytes, bytes]:
        if kdf.get("alg") != "Argon2id":
            raise KeyStoreError(f"unsupported KDF {kdf.get('alg')!r}")
        root = Argon2id(
            salt=salt, length=KEY_BYTES, iterations=int(kdf["iterations"]),
            lanes=int(kdf["lanes"]), memory_cost=int(kdf["memory_cost"]),
        ).derive(passphrase.encode("utf-8"))
        # domain separation: one secret, two independent keys
        return _hkdf(root, b"antivm/keystore/enc"), _hkdf(root, b"antivm/keystore/mac")

    @classmethod
    def create(cls, path: Path | str, passphrase: str, kdf: Optional[dict] = None,
               audit: Any = None) -> "KeyStore":
        path = Path(path)
        if path.exists():
            raise KeyStoreError(f"{path} already exists")
        if len(passphrase) < MIN_PASSPHRASE_LEN:
            raise KeyStoreError(f"passphrase must be at least {MIN_PASSPHRASE_LEN} characters")
        kdf = dict(kdf or DEFAULT_KDF)
        salt = secrets.token_bytes(16)
        sek, smk = cls._derive(passphrase, salt, kdf)
        ks = cls(path=path, kdf=kdf, salt=salt, _sek=sek, _smk=smk, audit=audit)
        for purpose in PURPOSES:
            ks._add_key(purpose)
        ks.save()
        return ks

    @classmethod
    def open(cls, path: Path | str, passphrase: Optional[str] = None, audit: Any = None) -> "KeyStore":
        path = Path(path)
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise KeyStoreError(f"cannot read key store {path}: {exc}") from exc
        if doc.get("format") != STORE_FORMAT or doc.get("version") != STORE_VERSION:
            raise KeyStoreError("unsupported key store format")
        if passphrase is None:
            passphrase = os.getenv(ENV_PASSPHRASE) or getpass.getpass("Key store passphrase: ")
        salt = _unb64(doc["salt"])
        sek, smk = cls._derive(passphrase, salt, doc["kdf"])
        body = {k: v for k, v in doc.items() if k != "mac"}
        expected = hmac.new(smk, _canonical(body), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _unb64(doc.get("mac", ""))):
            # wrong passphrase and tampering are deliberately indistinguishable
            _record_unlock_failure(audit, path)
            raise KeyStoreError("key store authentication failed (wrong passphrase or modified file)")
        keys = [KeyRecord(**r) for r in doc["keys"]]
        return cls(path=path, kdf=doc["kdf"], salt=salt, keys=keys, _sek=sek, _smk=smk, audit=audit)

    # ── persistence ────────────────────────────────────────────────────────
    def _document(self) -> dict:
        body = {
            "format": STORE_FORMAT,
            "version": STORE_VERSION,
            "kdf": self.kdf,
            "salt": _b64(self.salt),
            "keys": [dict(r.__dict__) for r in self.keys],
        }
        body["mac"] = _b64(hmac.new(self._smk, _canonical(body), hashlib.sha256).digest())
        return body

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(self._document(), fh, indent=2, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

    def _log(self, event: str, **details: Any) -> None:
        if self.audit is not None:          # fail closed: AuditError propagates
            self.audit.record(event, actor="svc_keystore", role="key_manager", **details)

    # ── key operations ─────────────────────────────────────────────────────
    def _add_key(self, purpose: str) -> KeyRecord:
        if purpose not in PURPOSES:
            raise KeyStoreError(f"unknown key purpose {purpose!r}")
        rec = KeyRecord(id=_new_key_id(purpose), purpose=purpose, state="active",
                        created_utc=_now(), material=None)
        nonce = secrets.token_bytes(12)
        ct = AESGCM(self._sek).encrypt(nonce, secrets.token_bytes(KEY_BYTES), rec.binding())
        rec.material = _b64(nonce + ct)
        self.keys.append(rec)
        return rec

    def _find(self, key_id: str) -> KeyRecord:
        for r in self.keys:
            if r.id == key_id:
                return r
        raise KeyStoreError(f"unknown key id {key_id!r}")

    def _material(self, rec: KeyRecord) -> bytes:
        if rec.state == "destroyed" or rec.material is None:
            raise KeyDestroyedError(f"key {rec.id} was destroyed on {rec.destroyed_utc}")
        blob = _unb64(rec.material)
        try:
            return AESGCM(self._sek).decrypt(blob[:12], blob[12:], rec.binding())
        except InvalidTag as exc:
            raise KeyStoreError(f"key {rec.id}: material failed authentication") from exc

    def active(self, purpose: str) -> Tuple[str, bytes]:
        recs = [r for r in self.keys if r.purpose == purpose and r.state == "active"]
        if len(recs) != 1:
            raise KeyStoreError(f"expected exactly one active {purpose!r} key, found {len(recs)}")
        return recs[0].id, self._material(recs[0])

    def get(self, key_id: str, purpose: str) -> bytes:
        """Key for decryption/verification: active or retired, never destroyed."""
        rec = self._find(key_id)
        if rec.purpose != purpose:
            raise KeyStoreError(f"key {key_id} has purpose {rec.purpose!r}, not {purpose!r}")
        return self._material(rec)

    def rotate(self, purpose: str) -> str:
        old = [r for r in self.keys if r.purpose == purpose and r.state == "active"]
        for r in old:
            r.state, r.retired_utc = "retired", _now()
        new = self._add_key(purpose)
        self.save()
        self._log("key_rotated", purpose=purpose, new_key=new.id, retired=[r.id for r in old])
        return new.id

    def destroy(self, key_id: str) -> None:
        rec = self._find(key_id)
        if rec.state == "active":
            raise KeyStoreError("rotate the key before destroying it; an active key cannot be destroyed")
        rec.state, rec.material, rec.destroyed_utc = "destroyed", None, _now()
        self.save()
        self._log("key_destroyed", key=key_id, purpose=rec.purpose)

    def change_passphrase(self, new_passphrase: str) -> None:
        if len(new_passphrase) < MIN_PASSPHRASE_LEN:
            raise KeyStoreError(f"passphrase must be at least {MIN_PASSPHRASE_LEN} characters")
        plain = {r.id: self._material(r) for r in self.keys if r.state != "destroyed"}
        self.salt = secrets.token_bytes(16)
        self._sek, self._smk = self._derive(new_passphrase, self.salt, self.kdf)
        for r in self.keys:
            if r.id in plain:
                nonce = secrets.token_bytes(12)
                r.material = _b64(nonce + AESGCM(self._sek).encrypt(nonce, plain[r.id], r.binding()))
        self.save()
        self._log("keystore_passphrase_changed")

    def listing(self) -> List[dict]:
        return [r.public() for r in self.keys]

    # ── KeyProvider interface used by encrypted_storage ────────────────────
    def wrap(self, dek: bytes, aad: bytes) -> Tuple[str, bytes]:
        kek_id, kek = self.active("kek")
        nonce = secrets.token_bytes(12)
        return kek_id, nonce + AESGCM(kek).encrypt(nonce, dek, b"antivm/dek-wrap|" + kek_id.encode() + b"|" + aad)

    def unwrap(self, kek_id: str, blob: bytes, aad: bytes) -> bytes:
        kek = self.get(kek_id, "kek")
        try:
            return AESGCM(kek).decrypt(blob[:12], blob[12:], b"antivm/dek-wrap|" + kek_id.encode() + b"|" + aad)
        except InvalidTag as exc:
            raise KeyStoreError("data key unwrap failed (wrong key or modified header)") from exc

    def audit_hmac_key(self) -> bytes:
        """Key for security.audit.AuditLogger(key=...) instead of a raw env string."""
        return self.active("audit-hmac")[1]


def _record_unlock_failure(audit: Any, path: Path) -> None:
    """ЛР 5: a failed unlock is a security event (rule R4 — passphrase guessing).

    If the audit log is keyed from this very store, it cannot be written without
    unlocking it; then the event goes out of band (stderr + collector) instead.
    """
    if audit is None:
        return
    actor = os.getenv("ANTIVM_USER", "").strip()
    if not actor:
        try:
            actor = getpass.getuser()
        except Exception:  # noqa: BLE001
            actor = "unknown"
    try:
        audit.record("keystore_unlock_failed", outcome="failure", actor=actor, role="key_manager",
                     store=path.name)
    except Exception as exc:  # noqa: BLE001 — AuditError: the caller fails anyway
        notice = getattr(audit, "_report_failure", None)
        if notice is not None:
            notice("keystore_unlock_failed", exc)


def _cli_audit(store_path: Path) -> Any:
    """Audit logger for the key store CLI: independent key from the environment if configured."""
    from security.audit import AuditLogger
    return AuditLogger()


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

def _passphrase(confirm: bool = False) -> str:
    env = os.getenv(ENV_PASSPHRASE)
    if env:
        return env
    p1 = getpass.getpass("Key store passphrase: ")
    if confirm and getpass.getpass("Repeat passphrase: ") != p1:
        raise KeyStoreError("passphrases do not match")
    return p1


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="Anti-VM key store")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("init", "list"):
        sub.add_parser(name).add_argument("store", type=Path)
    r = sub.add_parser("rotate")
    r.add_argument("store", type=Path)
    r.add_argument("--purpose", choices=PURPOSES, default="kek")
    d = sub.add_parser("destroy")
    d.add_argument("store", type=Path)
    d.add_argument("key_id")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "init":
            ks = KeyStore.create(args.store, _passphrase(confirm=True))
            print(f"created {args.store}")
        else:
            audit = _cli_audit(args.store)
            ks = KeyStore.open(args.store, _passphrase(), audit=audit)
            ks.audit = audit
            if args.cmd == "rotate":
                print(f"new active {args.purpose} key: {ks.rotate(args.purpose)}")
            elif args.cmd == "destroy":
                ks.destroy(args.key_id)
                print(f"destroyed {args.key_id}")
        for rec in ks.listing():
            print(f"{rec['id']:<32} {rec['purpose']:<11} {rec['state']:<10} created {rec['created_utc']}")
    except KeyStoreError as exc:
        print(f"KEYSTORE ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
