"""
resilience/backup.py — backups and recovery (ЛР 6, ОДТ.4 / ОДТ.5).

ЛР 2 plan had no backups at all. Losing the disk of the analysis server meant
losing, with no way back:
    * the model registry (hours of CPU training, and the signed release);
    * the key store of ЛР 4 — and with it every AVENC-encrypted model, dataset
      and sample (crypto-shredding by accident);
    * the audit log of ЛР 5 with its anchors (evidence for investigations).

What is backed up (components; paths from the environment, see BackupPlan):
    models    model registry (all versions + manifests + CURRENT/revoked)
    keystore  keys/keystore.json — already sealed by the passphrase (Argon2id, ЛР 4)
    audit     audit log segments, anchors, alert journal — copied under the audit
              lock, so the copy is a consistent cut of the hash chain
    + extra   any `--include name=path` (e.g. datasets)
Code and configuration are not backed up here: they live in git (and the
policy files are reviewed there).

Format of one backup <id>:
    <id>.tar.gz.avenc     tar.gz of all components, encrypted as an AVENC container
                          (ЛР 4, chunked AEAD) for a *recipient public key*:
                          the data key is wrapped with X25519 → HKDF-SHA256 → AES-256-GCM.
                          The analysis host holds only the public key, so it can create
                          backups but cannot read them; the private key stays offline.
                          Losing the key store does not make the backups unreadable.
    <id>.manifest.json    id, time, components, sizes, SHA-256 of the archive and of the
                          plaintext tar, signed with Ed25519. The list of files and their
                          hashes is *inside* the encrypted archive (no metadata leak).

Verification levels (ОДТ.5 — "the ability to restore" has to be tested, not assumed):
    shallow   signature of the manifest, size and SHA-256 of the archive and of its
              mirror copy — needs no secret, run by the auditor (role: backups/read_hash);
    deep      decrypt into a sandbox directory, SHA-256 of every file, then the same
              checks as in production: model manifests/signatures, the audit hash chain,
              the structure of the key store. This is a restore test without touching
              the live system.

Restore: deep verification first; components are swapped into place by rename, the
previous content is kept as <path>.pre-restore-<time>. Time to restore (RTO) and age
of the restored data (RPO) are measured and written to the audit log.

Retention: grandfather–father–son (7 daily, 4 weekly, 6 monthly by default). Backups
are never pruned while an incident is open (condition П-5 of ЛР 3: the retention
period has expired *and* there is no open incident) — they may be evidence.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import secrets
import shutil
import socket
import sys
import tarfile
import tempfile
import time
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from resilience.atomic import atomic_copy, atomic_write_json, file_lock, fsync_dir
from security import encrypted_storage as es

SCHEMA = 1
ARCHIVE_SUFFIX = ".tar.gz.avenc"
MANIFEST_SUFFIX = ".manifest.json"
INNER_LIST = "BACKUP_FILES.json"
DEFAULT_BACKUP_DIR = "backups"
MAX_ENTRY_BYTES = 8 * 1024 ** 3           # refuse absurd members when extracting (CWE-409)


class BackupError(RuntimeError):
    """A backup could not be created, verified or restored. Nothing was changed."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_file(path: Path) -> str:
    return es.sha256_file(path)


# ─────────────────────────────────────────────
#  Keys: X25519 recipient (confidentiality) + Ed25519 (authenticity of manifests)
# ─────────────────────────────────────────────

def _raw_pub(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(pub) -> str:
    return hashlib.sha256(_raw_pub(pub)).hexdigest()


class RecipientKeyProvider:
    """
    AVENC KeyProvider (security.encrypted_storage) for public-key encryption.

    wrap:   ephemeral X25519 key e; K = HKDF-SHA256(e·R, salt = e_pub ‖ R_pub,
            info = "antivm/backup-dek-wrap|" ‖ kek_id); blob = e_pub ‖ nonce ‖ AES-GCM_K(DEK, aad)
    unwrap: needs the recipient private key — only on the offline restore host.
    The AAD binds the wrapped key to the container header (object type and id).
    """

    def __init__(self, public_key: Optional[X25519PublicKey] = None,
                 private_key: Optional[X25519PrivateKey] = None):
        if public_key is None and private_key is None:
            raise BackupError("no backup recipient key configured")
        self.private_key = private_key
        self.public_key = public_key or private_key.public_key()
        self.kek_id = "x25519:" + fingerprint(self.public_key)[:16]

    def _kek(self, shared: bytes, eph_pub: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + _raw_pub(self.public_key),
                    info=b"antivm/backup-dek-wrap|" + self.kek_id.encode()).derive(shared)

    def wrap(self, dek: bytes, aad: bytes) -> Tuple[str, bytes]:
        eph = X25519PrivateKey.generate()
        eph_pub = _raw_pub(eph.public_key())
        kek = self._kek(eph.exchange(self.public_key), eph_pub)
        nonce = secrets.token_bytes(12)
        return self.kek_id, eph_pub + nonce + AESGCM(kek).encrypt(nonce, dek, b"antivm/backup|" + aad)

    def unwrap(self, kek_id: str, blob: bytes, aad: bytes) -> bytes:
        if self.private_key is None:
            raise BackupError("backup identity (private key) is required to decrypt — use the restore host")
        if kek_id != self.kek_id:
            raise BackupError(f"backup was encrypted for {kek_id}, this identity is {self.kek_id}")
        if len(blob) < 32 + 12 + 16:
            raise BackupError("wrapped key too short")
        eph_pub, nonce, ct = blob[:32], blob[32:44], blob[44:]
        kek = self._kek(self.private_key.exchange(X25519PublicKey.from_public_bytes(eph_pub)), eph_pub)
        try:
            return AESGCM(kek).decrypt(nonce, ct, b"antivm/backup|" + aad)
        except InvalidTag as exc:
            raise BackupError("data key unwrap failed (wrong identity or modified header)") from exc


def keygen(out_dir: Path | str) -> Dict[str, Path]:
    """Recipient (X25519) and signing (Ed25519) key pairs. Private keys mode 0600."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rec, sig = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    files = {
        "recipient_key": (out / "backup_recipient.key", rec.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())),
        "recipient_pub": (out / "backup_recipient.pub", rec.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)),
        "signing_key": (out / "backup_signing.key", sig.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())),
        "signing_pub": (out / "backup_signing.pub", sig.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)),
    }
    result = {}
    for name, (path, data) in files.items():
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if name.endswith("key") else 0o644)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        result[name] = path
    return result


def _load_pem(path: Path | str, private: bool):
    data = Path(path).read_bytes()
    return (serialization.load_pem_private_key(data, password=None) if private
            else serialization.load_pem_public_key(data))


# ─────────────────────────────────────────────
#  Plan: what to back up and where
# ─────────────────────────────────────────────

@dataclass
class BackupPlan:
    components: Dict[str, Path]
    target: Path
    mirror: Optional[Path] = None
    recipient: Optional[X25519PublicKey] = None
    identity: Optional[X25519PrivateKey] = None
    signing_key: Optional[Ed25519PrivateKey] = None
    verify_key: Optional[Ed25519PublicKey] = None
    audit_log: Optional[Path] = None          # active audit segment: its lock is held while copying
    rpo_hours: float = 24.0
    rto_minutes: float = 60.0

    @classmethod
    def from_env(cls, extra: Optional[Dict[str, str]] = None) -> "BackupPlan":
        audit_log = Path(os.getenv("ANTIVM_AUDIT_LOG", "") or "logs/audit.jsonl")
        comps = {
            "models": Path(os.getenv("ANTIVM_MODEL_REGISTRY", "") or "checkpoints/registry"),
            "keystore": Path(os.getenv("ANTIVM_KEYSTORE", "") or "keys/keystore.json"),
            "audit": audit_log.parent,
        }
        for k, v in (extra or {}).items():
            comps[k] = Path(v)

        def key(name: str, private: bool):
            p = os.getenv(name, "").strip()
            return _load_pem(p, private) if p else None

        def num(name: str, default: float) -> float:
            try:
                return float(os.getenv(name, "").strip())
            except ValueError:
                return default

        mirror = os.getenv("ANTIVM_BACKUP_MIRROR", "").strip()
        identity = key("ANTIVM_BACKUP_IDENTITY", True)
        signing = key("ANTIVM_BACKUP_SIGNING_KEY", True)
        return cls(
            components=comps,
            target=Path(os.getenv("ANTIVM_BACKUP_DIR", "") or DEFAULT_BACKUP_DIR),
            mirror=Path(mirror) if mirror else None,
            recipient=key("ANTIVM_BACKUP_RECIPIENT", False) or (identity.public_key() if identity else None),
            identity=identity,
            signing_key=signing,
            verify_key=key("ANTIVM_BACKUP_VERIFY_KEY", False) or (signing.public_key() if signing else None),
            audit_log=audit_log,
            rpo_hours=num("ANTIVM_BACKUP_RPO_H", 24.0),
            rto_minutes=num("ANTIVM_BACKUP_RTO_MIN", 60.0),
        )


# ─────────────────────────────────────────────
#  Create
# ─────────────────────────────────────────────

class _HashingReader:
    def __init__(self, fh, size: int):
        self.fh, self.left, self.h = fh, size, hashlib.sha256()

    def read(self, n: int = -1) -> bytes:
        if self.left <= 0:
            return b""
        n = self.left if n is None or n < 0 else min(n, self.left)
        data = self.fh.read(n)
        self.left -= len(data)
        self.h.update(data)
        return data


def _iter_files(root: Path):
    """Regular files only — symlinks, devices and sockets are never followed or stored."""
    if root.is_symlink():
        return
    if root.is_file():
        yield root, Path(root.name)
        return
    if not root.is_dir():
        return
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(dirpath) / d).is_symlink())
        for name in sorted(files):
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file() or name.endswith(".lock"):
                continue
            yield p, p.relative_to(root)


def _add_component(tar: tarfile.TarFile, name: str, root: Path, listing: List[dict]) -> Tuple[int, int, float]:
    count = total = 0
    newest = 0.0
    for path, rel in _iter_files(root):
        arc = f"{name}/{rel.as_posix()}"
        with path.open("rb") as fh:
            st = os.fstat(fh.fileno())
            info = tarfile.TarInfo(arc)
            info.size, info.mtime, info.mode = st.st_size, int(st.st_mtime), 0o600
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            reader = _HashingReader(fh, st.st_size)
            tar.addfile(info, reader)
        listing.append({"path": arc, "size": st.st_size, "sha256": reader.h.hexdigest()})
        count, total, newest = count + 1, total + st.st_size, max(newest, st.st_mtime)
    return count, total, newest


def _new_id(now: datetime) -> str:
    return now.strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)


def create_backup(plan: BackupPlan, label: str = "scheduled") -> dict:
    if plan.recipient is None:
        raise BackupError("ANTIVM_BACKUP_RECIPIENT (X25519 public key) is not configured")
    started = time.monotonic()
    now = _now()
    bid = _new_id(now)
    plan.target.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f".{bid}.", dir=plan.target))
    try:
        tar_path = work / "backup.tar.gz"
        listing: List[dict] = []
        comps: Dict[str, dict] = {}
        newest = 0.0
        with tarfile.open(tar_path, "w:gz", compresslevel=6, format=tarfile.PAX_FORMAT) as tar:
            for name, root in sorted(plan.components.items()):
                if not root.exists():
                    comps[name] = {"source": str(root), "files": 0, "bytes": 0, "present": False}
                    continue
                lock = (file_lock(str(plan.audit_log) + ".lock")
                        if name == "audit" and plan.audit_log is not None else nullcontext())
                with lock:                                  # consistent cut of the audit chain
                    n, size, last = _add_component(tar, name, root, listing)
                comps[name] = {"source": str(root), "files": n, "bytes": size, "present": True}
                newest = max(newest, last)
            inner = _canonical({"id": bid, "files": listing})
            info = tarfile.TarInfo(INNER_LIST)
            info.size, info.mtime, info.mode = len(inner), int(now.timestamp()), 0o600
            tar.addfile(info, io.BytesIO(inner))
        plain_sha = _sha256_file(tar_path)

        archive = plan.target / f"{bid}{ARCHIVE_SUFFIX}"
        provider = RecipientKeyProvider(public_key=plan.recipient)
        es.encrypt_file(tar_path, archive, provider, object_type="backup", object_id=bid)
        body = {
            "schema": SCHEMA, "id": bid, "label": str(label)[:64], "created_utc": _iso(now),
            "host": socket.gethostname()[:255], "components": comps, "files": len(listing),
            "plaintext_bytes": tar_path.stat().st_size, "plaintext_sha256": plain_sha,
            "archive": {"name": archive.name, "size": archive.stat().st_size, "sha256": _sha256_file(archive)},
            "recipient": provider.kek_id,
            "newest_source_mtime_utc": _iso(datetime.fromtimestamp(newest, timezone.utc)) if newest else None,
        }
        manifest = {**body, "signature": _sign(plan.signing_key, body)}
        atomic_write_json(plan.target / f"{bid}{MANIFEST_SUFFIX}", manifest, mode=0o644)
    except BaseException:
        for leftover in (plan.target / f"{bid}{ARCHIVE_SUFFIX}",):
            leftover.unlink(missing_ok=True)
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)

    mirrored = None
    if plan.mirror is not None:
        mirrored = _mirror(plan, bid)
    return {**manifest, "mirrored": mirrored, "duration_s": round(time.monotonic() - started, 3)}


def _sign(key: Optional[Ed25519PrivateKey], body: dict) -> Optional[dict]:
    if key is None:
        return None
    return {"alg": "Ed25519", "public_key_sha256": fingerprint(key.public_key()),
            "value": base64.b64encode(key.sign(_canonical(body))).decode("ascii")}


def _mirror(plan: BackupPlan, bid: str) -> str:
    """Second copy on another medium (3-2-1). The copy is read back and compared."""
    plan.mirror.mkdir(parents=True, exist_ok=True)
    for suffix in (ARCHIVE_SUFFIX, MANIFEST_SUFFIX):
        src = plan.target / f"{bid}{suffix}"
        dst = plan.mirror / src.name
        atomic_copy(src, dst, mode=0o600 if suffix == ARCHIVE_SUFFIX else 0o644)
        if _sha256_file(dst) != _sha256_file(src):
            raise BackupError(f"mirror copy of {src.name} differs from the original")
    return str(plan.mirror)


# ─────────────────────────────────────────────
#  Listing and verification
# ─────────────────────────────────────────────

@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class VerifyReport:
    backup_id: str
    level: str
    ok: bool = True
    checks: List[Check] = field(default_factory=list)
    manifest: dict = field(default_factory=dict)
    duration_s: float = 0.0

    def add(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append(Check(name, ok, str(detail)[:300]))
        self.ok = self.ok and ok
        return ok

    def as_dict(self) -> dict:
        return {"id": self.backup_id, "level": self.level, "ok": self.ok, "duration_s": self.duration_s,
                "checks": [c.__dict__ for c in self.checks]}


def list_backups(directory: Path | str) -> List[dict]:
    """Manifests found in a directory, newest first (unverified — for listing only)."""
    out = []
    d = Path(directory)
    if not d.is_dir():
        return out
    for m in d.glob(f"*{MANIFEST_SUFFIX}"):
        try:
            doc = json.loads(m.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and doc.get("schema") == SCHEMA and isinstance(doc.get("id"), str):
                out.append(doc)
        except (OSError, ValueError):
            continue
    return sorted(out, key=lambda d: (d.get("created_utc", ""), d["id"]), reverse=True)


def _check_manifest(plan: BackupPlan, directory: Path, bid: str, rep: VerifyReport) -> Optional[dict]:
    mpath = directory / f"{bid}{MANIFEST_SUFFIX}"
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        rep.add("manifest", False, f"{mpath.name}: {exc}")
        return None
    if not (isinstance(manifest, dict) and manifest.get("schema") == SCHEMA and manifest.get("id") == bid):
        rep.add("manifest", False, "unsupported schema or id mismatch")
        return None
    rep.manifest = manifest
    sig = manifest.get("signature")
    body = {k: v for k, v in manifest.items() if k != "signature"}
    if plan.verify_key is None:
        rep.add("signature", True, "not checked: no verification key configured (required in production)")
    elif not sig:
        rep.add("signature", False, "manifest is not signed but a verification key is configured")
    else:
        try:
            if sig.get("public_key_sha256") != fingerprint(plan.verify_key):
                raise InvalidSignature("signed with another key")
            plan.verify_key.verify(base64.b64decode(sig.get("value", "")), _canonical(body))
            rep.add("signature", True, "Ed25519 OK")
        except (InvalidSignature, ValueError) as exc:
            rep.add("signature", False, f"invalid manifest signature: {exc}")
    arch = directory / str((manifest.get("archive") or {}).get("name", ""))
    if arch.name != f"{bid}{ARCHIVE_SUFFIX}" or not arch.is_file():
        rep.add("archive", False, f"archive {arch.name} missing")
        return manifest
    expect = manifest["archive"]
    size_ok = arch.stat().st_size == expect.get("size")
    hash_ok = size_ok and _sha256_file(arch) == expect.get("sha256")
    rep.add("archive", hash_ok, "size and SHA-256 match" if hash_ok else "archive modified or truncated")
    return manifest


def verify_backup(plan: BackupPlan, bid: str, deep: bool = False, directory: Optional[Path] = None,
                  keep_extracted: Optional[Path] = None) -> VerifyReport:
    started = time.monotonic()
    directory = Path(directory or plan.target)
    rep = VerifyReport(bid, "deep" if deep else "shallow")
    manifest = _check_manifest(plan, directory, bid, rep)
    if plan.mirror is not None and directory != plan.mirror:
        mrep = VerifyReport(bid, "mirror")
        _check_manifest(plan, plan.mirror, bid, mrep)
        rep.add("mirror", mrep.ok, "; ".join(f"{c.name}: {c.detail}" for c in mrep.checks if not c.ok) or "OK")
    if deep and manifest is not None and rep.ok:
        _deep_verify(plan, directory, manifest, rep, keep_extracted)
    rep.duration_s = round(time.monotonic() - started, 3)
    return rep


def _safe_extract(tar_path: Path, dest: Path) -> List[str]:
    """Extract regular files only; refuse absolute paths, '..', links and devices (zip-slip, ЛР 1)."""
    names = []
    dest_resolved = dest.resolve()
    with tarfile.open(tar_path, "r:gz") as tar:
        for m in tar:
            name = m.name
            if not m.isfile():
                raise BackupError(f"archive member {name!r} is not a regular file")
            parts = Path(name).parts
            if Path(name).is_absolute() or ".." in parts or not parts:
                raise BackupError(f"unsafe path in archive: {name!r}")
            if m.size > MAX_ENTRY_BYTES:
                raise BackupError(f"archive member {name!r} is too large")
            out = (dest / name).resolve()
            if dest_resolved not in out.parents:
                raise BackupError(f"unsafe path in archive: {name!r}")
            out.parent.mkdir(parents=True, exist_ok=True)
            src = tar.extractfile(m)
            with open(os.open(str(out), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
                shutil.copyfileobj(src, fh, 1 << 20)
            names.append(name)
    return names


def _deep_verify(plan: BackupPlan, directory: Path, manifest: dict, rep: VerifyReport,
                 keep_extracted: Optional[Path]) -> None:
    if plan.identity is None:
        rep.add("decrypt", False, "deep verification needs the backup identity (ANTIVM_BACKUP_IDENTITY)")
        return
    bid = manifest["id"]
    sandbox = Path(tempfile.mkdtemp(prefix=f".verify-{bid}.", dir=keep_extracted.parent if keep_extracted else None))
    try:
        tar_path = sandbox / "backup.tar.gz"
        try:
            es.decrypt_file(directory / manifest["archive"]["name"], tar_path,
                            RecipientKeyProvider(private_key=plan.identity),
                            expected_type="backup", expected_id=bid)
        except (es.DecryptionError, BackupError) as exc:
            rep.add("decrypt", False, str(exc))
            return
        rep.add("decrypt", True, "AVENC authenticated (all chunks)")
        if not rep.add("plaintext", _sha256_file(tar_path) == manifest.get("plaintext_sha256"),
                       "tar SHA-256 matches the manifest"):
            return
        root = sandbox / "root"
        root.mkdir()
        try:
            names = _safe_extract(tar_path, root)
        except (BackupError, tarfile.TarError, OSError) as exc:
            rep.add("extract", False, str(exc))
            return
        try:
            inner = json.loads((root / INNER_LIST).read_text(encoding="utf-8"))
            files = inner["files"] if inner.get("id") == bid else None
        except (OSError, ValueError, KeyError, TypeError):
            files = None
        if not rep.add("file_list", isinstance(files, list), f"{len(files or [])} files listed"):
            return
        bad = [f["path"] for f in files if not (root / f["path"]).is_file()
               or _sha256_file(root / f["path"]) != f["sha256"]]
        extra = sorted(set(names) - {f["path"] for f in files} - {INNER_LIST})
        rep.add("files", not bad and not extra,
                f"{len(files)} files, SHA-256 OK" if not bad and not extra
                else f"mismatch: {bad[:5]} unexpected: {extra[:5]}")
        _semantic_checks(root, manifest, rep, plan.audit_log.name if plan.audit_log else "audit.jsonl")
        if keep_extracted is not None and rep.ok:
            os.rename(root, keep_extracted)
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


def _semantic_checks(root: Path, manifest: dict, rep: VerifyReport, audit_name: str) -> None:
    """The restored data must pass the same checks the production code applies."""
    comps = manifest.get("components") or {}
    if (comps.get("models") or {}).get("present"):
        from resilience.model_registry import ModelRegistry
        reg = ModelRegistry(root / "models")
        listing = reg.listing()
        failed = [v["version"] for v in listing if v.get("integrity") != "ok"]
        rep.add("models", bool(listing) and not failed,
                f"{len(listing)} version(s) verified, active {(reg.current() or {}).get('version')}"
                if not failed else f"versions failing verification: {failed}")
    if (comps.get("keystore") or {}).get("present"):
        try:
            ks_files = list((root / "keystore").iterdir())
            doc = json.loads(ks_files[0].read_text(encoding="utf-8"))
            ok = isinstance(doc, dict) and isinstance(doc.get("keys"), list) and "kdf" in doc and "mac" in doc
            rep.add("keystore", ok, "structure OK (sealed by passphrase; not opened)" if ok else "unexpected format")
        except (OSError, ValueError, IndexError) as exc:
            rep.add("keystore", False, str(exc))
    if (comps.get("audit") or {}).get("present"):
        from security.audit import keys_from_env, verify_chain
        logs = [p for p in (root / "audit" / audit_name, root / "audit" / "alerts.jsonl") if p.exists()]
        try:
            keyring = keys_from_env()
        except Exception:  # noqa: BLE001 — key store locked / absent: check SHA-256 chains only
            keyring = None
        anchors = root / "audit" / "anchors"
        anchor_pub = os.getenv("ANTIVM_AUDIT_ANCHOR_PUB", "").strip() or None
        results = []
        for log in logs:
            use_anchors = anchors.is_dir() and anchor_pub and log.name == audit_name
            res = verify_chain(log, keys=keyring, anchor_dir=anchors if use_anchors else None,
                               anchor_pub=anchor_pub if use_anchors else None)
            results.append((log.name, res.ok, res.message))
        rep.add("audit", all(ok for _, ok, _ in results),
                "; ".join(f"{n}: {'OK' if ok else msg}" for n, ok, msg in results) or "no active log in backup")


# ─────────────────────────────────────────────
#  Restore
# ─────────────────────────────────────────────

def restore_backup(plan: BackupPlan, bid: Optional[str] = None, components: Optional[List[str]] = None,
                   apply: bool = True) -> dict:
    """
    Deep-verify, then swap components into place. With bid=None the newest backup
    that passes deep verification is used (an older one if the newest is damaged).
    """
    started = time.monotonic()
    candidates = [bid] if bid else [m["id"] for m in list_backups(plan.target)]
    if not candidates and plan.mirror is not None:
        candidates = [m["id"] for m in list_backups(plan.mirror)]
    rejected: List[Tuple[str, str]] = []
    for cand in candidates:
        for directory in [plan.target] + ([plan.mirror] if plan.mirror is not None else []):
            if not (directory / f"{cand}{MANIFEST_SUFFIX}").exists():
                continue
            staging_parent = _staging_parent(plan)
            staged = staging_parent / f".restore-{cand}-{secrets.token_hex(3)}"
            rep = verify_backup(plan, cand, deep=True, directory=directory, keep_extracted=staged)
            if not rep.ok:
                rejected.append((f"{cand}@{directory}", "; ".join(f"{c.name}: {c.detail}"
                                                                  for c in rep.checks if not c.ok)))
                shutil.rmtree(staged, ignore_errors=True)
                continue
            try:
                applied = _apply(plan, rep.manifest, staged, components) if apply else []
            finally:
                shutil.rmtree(staged, ignore_errors=True)
            created = datetime.fromisoformat(rep.manifest["created_utc"])
            rto = round(time.monotonic() - started, 3)
            rpo_h = round((_now() - created).total_seconds() / 3600, 3)
            return {"id": cand, "source": str(directory), "applied": applied, "rto_s": rto,
                    "rpo_hours": rpo_h, "rto_target_min": plan.rto_minutes, "rpo_target_h": plan.rpo_hours,
                    "within_targets": rto <= plan.rto_minutes * 60 and rpo_h <= plan.rpo_hours,
                    "rejected": rejected}
    raise BackupError("no backup passed deep verification: " +
                      ("; ".join(f"{b}: {r}" for b, r in rejected) or "no backups found"))


def _staging_parent(plan: BackupPlan) -> Path:
    """Stage next to the live data (not on the backup medium), so the final move is a rename."""
    for root in plan.components.values():
        if root.parent.exists():
            return root.parent
    return plan.target


def _apply(plan: BackupPlan, manifest: dict, staged: Path, only: Optional[List[str]]) -> List[str]:
    applied = []
    stamp = _now().strftime("%Y%m%dT%H%M%SZ")
    for name, meta in sorted((manifest.get("components") or {}).items()):
        if only and name not in only:
            continue
        if not meta.get("present") or name not in plan.components:
            continue
        target = plan.components[name]
        src = staged / name
        if not src.exists():
            continue
        if target.suffix and not target.is_dir() and src.is_dir():     # single-file component
            files = list(src.iterdir())
            if len(files) != 1:
                raise BackupError(f"component {name}: expected one file")
            src = files[0]
        target.parent.mkdir(parents=True, exist_ok=True)
        lock = (file_lock(str(plan.audit_log) + ".lock")
                if name == "audit" and plan.audit_log is not None else nullcontext())
        with lock:
            if target.exists():
                os.rename(target, target.with_name(f"{target.name}.pre-restore-{stamp}"))
            shutil.move(str(src), str(target))
            fsync_dir(target.parent)
        applied.append(name)
    return applied


# ─────────────────────────────────────────────
#  Retention (GFS) and status
# ─────────────────────────────────────────────

def gfs_keep(manifests: List[dict], daily: int = 7, weekly: int = 4, monthly: int = 6) -> set:
    """Ids to keep: newest per day / ISO week / month, up to the given counts; the newest always."""
    keep, days, weeks, months = set(), [], [], []
    for m in sorted(manifests, key=lambda d: d["created_utc"], reverse=True):
        dt = datetime.fromisoformat(m["created_utc"])
        d, w, mo = dt.date(), tuple(dt.isocalendar()[:2]), (dt.year, dt.month)
        if not keep:
            keep.add(m["id"])
        if d not in days and len(days) < daily:
            days.append(d)
            keep.add(m["id"])
        if w not in weeks and len(weeks) < weekly:
            weeks.append(w)
            keep.add(m["id"])
        if mo not in months and len(months) < monthly:
            months.append(mo)
            keep.add(m["id"])
    return keep


def incident_open(state_dir: Optional[Path] = None) -> bool:
    flag = os.getenv("ANTIVM_INCIDENT_OPEN", "").strip().lower() in ("1", "true", "yes")
    marker = Path(state_dir or os.getenv("ANTIVM_STATE_DIR", "") or "state") / "INCIDENT_OPEN"
    return flag or marker.exists()


def prune(plan: BackupPlan, daily: int = 7, weekly: int = 4, monthly: int = 6, dry_run: bool = False) -> List[str]:
    removed = []
    for directory in [plan.target] + ([plan.mirror] if plan.mirror is not None else []):
        manifests = list_backups(directory)
        keep = gfs_keep(manifests, daily, weekly, monthly)
        for m in manifests:
            if m["id"] in keep:
                continue
            if not dry_run:
                for suffix in (ARCHIVE_SUFFIX, MANIFEST_SUFFIX):
                    (directory / f"{m['id']}{suffix}").unlink(missing_ok=True)
            removed.append(f"{m['id']}@{directory.name}")
    return removed


def status(plan: BackupPlan) -> dict:
    ms = list_backups(plan.target)
    if not ms:
        return {"backups": 0, "latest": None, "age_hours": None, "rpo_target_h": plan.rpo_hours,
                "within_rpo": False}
    latest = ms[0]
    age = (_now() - datetime.fromisoformat(latest["created_utc"])).total_seconds() / 3600
    return {"backups": len(ms), "latest": latest["id"], "age_hours": round(age, 2),
            "rpo_target_h": plan.rpo_hours, "within_rpo": age <= plan.rpo_hours,
            "mirror": str(plan.mirror) if plan.mirror else None,
            "mirror_copies": len(list_backups(plan.mirror)) if plan.mirror else 0}


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

def _cli_flags() -> dict:
    flag = lambda n: os.getenv(n, "").strip().lower() in ("1", "true", "yes")   # noqa: E731
    return {"from_mgmt_network": flag("ANTIVM_MGMT_NETWORK"), "mfa": flag("ANTIVM_MFA_VERIFIED")}


def main(argv: Optional[list] = None) -> int:
    from security.access_control import AccessDenied, Principal, get_controller
    from security.audit import AuditError

    p = argparse.ArgumentParser(description="Backups: create, verify, restore, prune (ЛР 6, ОДТ.4/ОДТ.5)")
    sub = p.add_subparsers(dest="cmd", required=True)
    kg = sub.add_parser("keygen", help="X25519 recipient + Ed25519 signing key pairs")
    kg.add_argument("--out-dir", required=True)
    cr = sub.add_parser("create")
    cr.add_argument("--label", default="scheduled")
    cr.add_argument("--include", action="append", default=[], metavar="NAME=PATH")
    cr.add_argument("--prune", action="store_true", help="apply GFS retention afterwards")
    sub.add_parser("list")
    sub.add_parser("status")
    vf = sub.add_parser("verify")
    vf.add_argument("id", nargs="?", help="default: newest")
    vf.add_argument("--deep", action="store_true", help="decrypt and check everything (restore test)")
    rs = sub.add_parser("restore")
    rs.add_argument("id", nargs="?", help="default: newest backup that passes deep verification")
    rs.add_argument("--component", action="append", default=None)
    rs.add_argument("--dry-run", action="store_true", help="verify and stage, do not replace anything")
    pr = sub.add_parser("prune")
    pr.add_argument("--daily", type=int, default=7)
    pr.add_argument("--weekly", type=int, default=4)
    pr.add_argument("--monthly", type=int, default=6)
    pr.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)

    if args.cmd == "keygen":
        for name, path in keygen(args.out_dir).items():
            print(f"{name:14} {path}")
        print("Keep backup_recipient.key OFFLINE (restore host / safe). The analysis host needs only "
              "backup_recipient.pub and backup_signing.key.")
        return 0

    extra = dict(i.split("=", 1) for i in getattr(args, "include", []) if "=" in i)
    plan = BackupPlan.from_env(extra)
    principal = Principal.from_env()
    ctl = get_controller()
    actor = dict(actor=principal.user, role=principal.role_label)
    try:
        if args.cmd == "create":
            ctl.enforce(principal, "backups", "create")
            try:
                res = create_backup(plan, args.label)
            except Exception as exc:
                ctl.audit.record("backup_failed", outcome="failure", reason=f"{type(exc).__name__}: {exc}"[:300],
                                 **actor)
                print(f"BACKUP FAILED: {exc}", file=sys.stderr)
                return 6
            ctl.audit.record("backup_created", id=res["id"], components=sorted(
                k for k, v in res["components"].items() if v["present"]), files=res["files"],
                bytes=res["archive"]["size"], sha256=res["archive"]["sha256"], mirrored=bool(res["mirrored"]),
                signed=bool(res["signature"]), duration_s=res["duration_s"], **actor)
            print(json.dumps({k: res[k] for k in ("id", "files", "components", "archive", "mirrored",
                                                  "duration_s")}, indent=2, ensure_ascii=False))
            if args.prune:
                return _prune_cli(ctl, principal, plan, 7, 4, 6, False, actor)
            return 0
        if args.cmd in ("list", "status"):
            ctl.enforce(principal, "backups", "read_hash")
            out = status(plan) if args.cmd == "status" else [
                {k: m.get(k) for k in ("id", "created_utc", "label", "files")} for m in list_backups(plan.target)]
            print(json.dumps(out, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "verify":
            ctl.enforce(principal, "backups", "read_hash")
            bid = args.id or next((m["id"] for m in list_backups(plan.target)), None)
            if bid is None:
                print("no backups found", file=sys.stderr)
                return 2
            rep = verify_backup(plan, bid, deep=args.deep)
            ctl.audit.record("backup_verified" if rep.ok else "backup_verify_failed",
                             outcome="success" if rep.ok else "failure", id=bid, level=rep.level,
                             failed=[c.name for c in rep.checks if not c.ok], **actor)
            print(json.dumps(rep.as_dict(), indent=2, ensure_ascii=False))
            return 0 if rep.ok else 2
        if args.cmd == "restore":
            ctl.enforce(principal, "backups", "execute", _cli_flags())
            try:
                res = restore_backup(plan, args.id, args.component, apply=not args.dry_run)
            except BackupError as exc:
                ctl.audit.record("restore_failed", outcome="failure", reason=str(exc)[:300], **actor)
                print(f"RESTORE FAILED: {exc}", file=sys.stderr)
                return 2
            ctl.audit.record("restore_completed", id=res["id"], applied=res["applied"], rto_s=res["rto_s"],
                             rpo_hours=res["rpo_hours"], within_targets=res["within_targets"],
                             dry_run=args.dry_run, rejected=[b for b, _ in res["rejected"]], **actor)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "prune":
            return _prune_cli(ctl, principal, plan, args.daily, args.weekly, args.monthly, args.dry_run, actor)
    except AccessDenied as exc:
        print(f"ACCESS DENIED: {exc}", file=sys.stderr)
        return 3
    except AuditError as exc:
        print(f"AUDIT FAILURE: {exc}", file=sys.stderr)
        return 4
    return 1


def _prune_cli(ctl, principal, plan, daily, weekly, monthly, dry_run, actor) -> int:
    # П-5: retention expired (decided by GFS for each candidate) and no open incident
    ctl.enforce(principal, "backups", "delete", {"retention_expired": True, "open_incident": incident_open()})
    removed = prune(plan, daily, weekly, monthly, dry_run)
    if removed and not dry_run:
        ctl.audit.record("backups_pruned", removed=removed[:50], count=len(removed), **actor)
    print(json.dumps({"removed": removed, "dry_run": dry_run}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
