"""
security/encrypted_storage.py — encryption at rest with envelope encryption (ЛР 4).

Closes the gap left after ЛР 2/3: "Модели и датасеты — шифрование «в покое»
не реализовано", "Образцы — ZIP с общеизвестным паролем", requirement ТБ-6
(CWE-311, CWE-312; OWASP A04:2025 Cryptographic Failures).

Container format AVENC v1
    MAGIC   b"AVENC\\x00\\x01\\x00"                                   8 bytes
    u32     length of the fixed header (big endian)                  4 bytes
    fixed   canonical JSON: format, suite, object_type, object_id,
            chunk_size, nonce_prefix (7 random bytes), created_utc
    slot A  key slot, 256 bytes: {"seq", "kek_id", "wrapped_dek"} padded with spaces
    slot B  key slot, 256 bytes                ← slots are the only part changed by rotation
    body    chunk_0 || ... || chunk_n,  chunk_i = ciphertext_i || tag_i (16 bytes)

Construction (STREAM, Hoang–Reyhanitabar–Rogaway–Vizár 2015; as in Google Tink):
    * a fresh 256-bit data key (DEK) per object — the pair (key, nonce) never repeats
      across objects, and re-encrypting an object always generates a new DEK;
    * nonce_i = nonce_prefix(7) || i (u32) || last_flag (1)
      → reordering, dropping or duplicating chunks changes the nonce → tag fails;
      → truncation: the last remaining chunk carries last_flag = 0 → tag fails;
    * AAD of every chunk = SHA-256(MAGIC || fixed header)
      → suite, object type and object id are authenticated; a valid container of
        another object cannot be substituted (checked against the expected id);
    * the DEK is wrapped by the KEK (KeyProvider) with the same digest as AAD;
      rotation re-wraps the DEK into the inactive key slot in place (one 256-byte
      write + fsync), so its cost does not depend on the object size; a torn write
      leaves the previous slot intact and decryption falls back to it.

Decryption is fail closed: plaintext is written to a temporary file and only
renamed into place after the final chunk has been authenticated.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import secrets
import struct
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Optional, Protocol, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

MAGIC = b"AVENC\x00\x01\x00"
FORMAT_VERSION = 1
TAG_BYTES = 16
DEK_BYTES = 32
NONCE_PREFIX_BYTES = 7
DEFAULT_CHUNK = 64 * 1024
MAX_CHUNK = 16 * 1024 * 1024
MAX_HEADER = 64 * 1024
SLOT_BYTES = 256
OBJECT_TYPES = ("sample", "report", "dataset", "model", "verdict", "backup")   # "backup": ЛР 6
SUITES = ("AES-256-GCM", "ChaCha20-Poly1305", "GOST-Kuznyechik-CTR-OMAC")
DEFAULT_SUITE = "AES-256-GCM"


class DecryptionError(RuntimeError):
    """Container failed authentication or does not match the expected object. Nothing was released."""


class KeyProvider(Protocol):
    """Implemented by security.keystore.KeyStore; in production — by Vault Transit / KMS."""

    def wrap(self, dek: bytes, aad: bytes) -> Tuple[str, bytes]: ...

    def unwrap(self, kek_id: str, blob: bytes, aad: bytes) -> bytes: ...


@dataclass(frozen=True)
class Header:
    fixed: dict
    slots: tuple            # (slot_a, slot_b); a slot is a dict or None if empty/unreadable
    slots_offset: int
    body_offset: int

    @property
    def digest(self) -> bytes:
        return header_digest(self.fixed)

    def candidates(self) -> list:
        """(position, slot) pairs, newest first."""
        found = [(i, s) for i, s in enumerate(self.slots) if s is not None]
        return sorted(found, key=lambda x: x[1]["seq"], reverse=True)

    @property
    def key(self) -> dict:
        """Newest key slot (unauthenticated until unwrap succeeds)."""
        c = self.candidates()
        if not c:
            raise DecryptionError("no usable key slot")
        return c[0][1]


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def header_digest(fixed: dict) -> bytes:
    return hashlib.sha256(MAGIC + _canonical(fixed)).digest()


def _aead(suite: str, dek: bytes, digest: bytes):
    if suite == "AES-256-GCM":
        return AESGCM(dek)
    if suite == "ChaCha20-Poly1305":
        return ChaCha20Poly1305(dek)
    if suite == "GOST-Kuznyechik-CTR-OMAC":
        from security.gost_suite import GostCtrOmac
        return GostCtrOmac(dek, digest)
    raise DecryptionError(f"unsupported suite {suite!r}")


def _nonce(prefix: bytes, index: int, last: bool) -> bytes:
    if index >= 2 ** 32:
        raise ValueError("object too large for the chunk counter")
    return prefix + struct.pack(">IB", index, 1 if last else 0)


# ─────────────────────────────────────────────
#  Header I/O
# ─────────────────────────────────────────────

def _slot_bytes(seq: int, kek_id: str, wrapped: bytes) -> bytes:
    raw = _canonical({"seq": seq, "kek_id": kek_id, "wrapped_dek": base64.b64encode(wrapped).decode("ascii")})
    if len(raw) > SLOT_BYTES:
        raise ValueError("key slot overflow (kek_id too long)")
    return raw.ljust(SLOT_BYTES, b" ")


def _parse_slot(raw: bytes) -> Optional[dict]:
    try:
        doc = json.loads(raw.rstrip(b" ") or b"null")
        if (isinstance(doc, dict) and isinstance(doc.get("seq"), int) and isinstance(doc.get("kek_id"), str)
                and isinstance(doc.get("wrapped_dek"), str)):
            return doc
    except (ValueError, UnicodeDecodeError):
        pass
    return None                         # empty, torn or garbage slot


def _write_header(out: BinaryIO, fixed: dict, slot_a: bytes, slot_b: bytes = b" " * SLOT_BYTES) -> None:
    raw = _canonical(fixed)
    out.write(MAGIC + struct.pack(">I", len(raw)) + raw + slot_a + slot_b)


def read_header(src: BinaryIO) -> Header:
    if src.read(len(MAGIC)) != MAGIC:
        raise DecryptionError("not an AVENC v1 container")
    (n,) = struct.unpack(">I", src.read(4).rjust(4, b"\x00"))
    if not 0 < n <= MAX_HEADER:
        raise DecryptionError("invalid header length")
    raw = src.read(n)
    try:
        fixed = json.loads(raw)
        ok = (
            fixed["format"] == FORMAT_VERSION and fixed["suite"] in SUITES
            and fixed["object_type"] in OBJECT_TYPES and isinstance(fixed["object_id"], str)
            and 0 < int(fixed["chunk_size"]) <= MAX_CHUNK
            and len(base64.b64decode(fixed["nonce_prefix"], validate=True)) == NONCE_PREFIX_BYTES
        )
    except (ValueError, KeyError, TypeError) as exc:
        raise DecryptionError("malformed header") from exc
    if not ok:
        raise DecryptionError("malformed header")
    slots_raw = src.read(2 * SLOT_BYTES)
    if len(slots_raw) != 2 * SLOT_BYTES:
        raise DecryptionError("container truncated: key slots missing")
    slots = (_parse_slot(slots_raw[:SLOT_BYTES]), _parse_slot(slots_raw[SLOT_BYTES:]))
    off = len(MAGIC) + 4 + n
    return Header(fixed=fixed, slots=slots, slots_offset=off, body_offset=off + 2 * SLOT_BYTES)


def _unwrap_any(h: Header, provider: KeyProvider) -> Tuple[bytes, int, dict]:
    """Try key slots newest first → (dek, position, slot). Older slot = fallback after a torn write."""
    errors = []
    for pos, slot in h.candidates():
        try:
            return provider.unwrap(slot["kek_id"], base64.b64decode(slot["wrapped_dek"]), h.digest), pos, slot
        except Exception as exc:                   # KeyStoreError, KeyDestroyedError, KMS errors
            errors.append(str(exc))
    raise DecryptionError("data key unavailable: " + ("; ".join(errors) or "no usable key slot"))


def inspect(path: Path | str) -> dict:
    """Public, unauthenticated header fields — for listing only, never for decisions."""
    with Path(path).open("rb") as fh:
        h = read_header(fh)
    return {**h.fixed, "key_slots": [s and {"seq": s["seq"], "kek_id": s["kek_id"]} for s in h.slots],
            "size": Path(path).stat().st_size}


# ─────────────────────────────────────────────
#  Stream encryption / decryption
# ─────────────────────────────────────────────

def encrypt_stream(src: BinaryIO, out: BinaryIO, provider: KeyProvider, object_type: str,
                   object_id: str, suite: str = DEFAULT_SUITE, chunk_size: int = DEFAULT_CHUNK) -> dict:
    if object_type not in OBJECT_TYPES:
        raise ValueError(f"object_type must be one of {OBJECT_TYPES}")
    if suite not in SUITES:
        raise ValueError(f"suite must be one of {SUITES}")
    if not 0 < chunk_size <= MAX_CHUNK:
        raise ValueError("invalid chunk size")
    dek = secrets.token_bytes(DEK_BYTES)
    prefix = secrets.token_bytes(NONCE_PREFIX_BYTES)
    fixed = {
        "format": FORMAT_VERSION,
        "suite": suite,
        "object_type": object_type,
        "object_id": object_id,
        "chunk_size": chunk_size,
        "nonce_prefix": base64.b64encode(prefix).decode("ascii"),
        "created_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }
    digest = header_digest(fixed)
    kek_id, wrapped = provider.wrap(dek, digest)
    _write_header(out, fixed, _slot_bytes(1, kek_id, wrapped))

    aead = _aead(suite, dek, digest)
    index, total = 0, 0
    current = src.read(chunk_size)
    while True:
        nxt = src.read(chunk_size) if len(current) == chunk_size else b""
        last = not nxt
        out.write(aead.encrypt(_nonce(prefix, index, last), current, digest))
        total += len(current)
        if last:
            break
        current, index = nxt, index + 1
    return {"kek_id": kek_id, "chunks": index + 1, "plaintext_bytes": total, **fixed}


def decrypt_stream(src: BinaryIO, out: BinaryIO, provider: KeyProvider,
                   expected_type: Optional[str] = None, expected_id: Optional[str] = None,
                   max_bytes: Optional[int] = None) -> Header:
    h = read_header(src)
    if expected_type is not None and h.fixed["object_type"] != expected_type:
        raise DecryptionError(f"container holds a {h.fixed['object_type']!r}, expected {expected_type!r}")
    if expected_id is not None and h.fixed["object_id"] != expected_id:
        raise DecryptionError("container belongs to another object (substitution attempt?)")
    digest = h.digest
    dek, _, _ = _unwrap_any(h, provider)

    aead = _aead(h.fixed["suite"], dek, digest)
    prefix = base64.b64decode(h.fixed["nonce_prefix"])
    step = int(h.fixed["chunk_size"]) + TAG_BYTES
    index, total = 0, 0
    current = src.read(step)
    if len(current) < TAG_BYTES:
        raise DecryptionError("container truncated: no data chunks")
    while True:
        nxt = src.read(step) if len(current) == step else b""
        last = not nxt
        try:
            pt = aead.decrypt(_nonce(prefix, index, last), current, digest)
        except InvalidTag:
            raise DecryptionError(f"authentication failed at chunk {index}: data modified, "
                                  f"truncated, reordered or wrong key") from None
        total += len(pt)
        if max_bytes is not None and total > max_bytes:
            raise DecryptionError(f"plaintext exceeds limit of {max_bytes} bytes")
        out.write(pt)
        if last:
            return h
        current, index = nxt, index + 1


# ─────────────────────────────────────────────
#  File and bytes helpers
# ─────────────────────────────────────────────

def _tmp_for(dst: Path) -> Path:
    return dst.with_name(f".{dst.name}.{secrets.token_hex(4)}.part")


def encrypt_file(src: Path | str, dst: Path | str, provider: KeyProvider, object_type: str,
                 object_id: Optional[str] = None, suite: str = DEFAULT_SUITE,
                 chunk_size: int = DEFAULT_CHUNK) -> dict:
    src, dst = Path(src), Path(dst)
    if object_id is None:
        object_id = sha256_file(src) if object_type == "sample" else src.name
    tmp = _tmp_for(dst)
    try:
        with src.open("rb") as fin, open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fout:
            info = encrypt_stream(fin, fout, provider, object_type, object_id, suite, chunk_size)
            fout.flush()
            os.fsync(fout.fileno())
        os.replace(tmp, dst)
        return info
    finally:
        tmp.unlink(missing_ok=True)


def _audit_failure(audit: Any, src: Path | str, expected_type: Optional[str], exc: Exception) -> None:
    """ЛР 5: a container that fails authentication is a security event (rule R5)."""
    if audit is not None:
        audit.record("decryption_failed", outcome="failure", actor="svc_pipeline", role="svc_pipeline",
                     object=Path(src).name, expected_type=expected_type, reason=str(exc)[:200])


def decrypt_file(src: Path | str, dst: Path | str, provider: KeyProvider,
                 expected_type: Optional[str] = None, expected_id: Optional[str] = None,
                 audit: Any = None) -> Header:
    src, dst = Path(src), Path(dst)
    tmp = _tmp_for(dst)
    try:
        with src.open("rb") as fin, open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fout:
            h = decrypt_stream(fin, fout, provider, expected_type, expected_id)
        os.replace(tmp, dst)                  # released only after the final tag verified
        return h
    except DecryptionError as exc:
        _audit_failure(audit, src, expected_type, exc)
        raise
    except Exception as exc:  # noqa: BLE001 — KeyStoreError from unwrap
        if type(exc).__name__ in ("KeyStoreError", "KeyDestroyedError"):
            _audit_failure(audit, src, expected_type, exc)
        raise
    finally:
        tmp.unlink(missing_ok=True)


def encrypt_bytes(data: bytes, provider: KeyProvider, object_type: str, object_id: str,
                  suite: str = DEFAULT_SUITE, chunk_size: int = DEFAULT_CHUNK) -> bytes:
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(data), out, provider, object_type, object_id, suite, chunk_size)
    return out.getvalue()


def decrypt_bytes(blob: bytes, provider: KeyProvider, expected_type: Optional[str] = None,
                  expected_id: Optional[str] = None, max_bytes: Optional[int] = None) -> bytes:
    out = io.BytesIO()
    decrypt_stream(io.BytesIO(blob), out, provider, expected_type, expected_id, max_bytes)
    return out.getvalue()


def decrypt_file_to_bytes(src: Path | str, provider: KeyProvider, expected_type: Optional[str] = None,
                          expected_id: Optional[str] = None, max_bytes: Optional[int] = None,
                          audit: Any = None) -> bytes:
    out = io.BytesIO()
    try:
        with Path(src).open("rb") as fin:
            decrypt_stream(fin, out, provider, expected_type, expected_id, max_bytes)
    except DecryptionError as exc:
        _audit_failure(audit, src, expected_type, exc)
        raise
    except Exception as exc:  # noqa: BLE001
        if type(exc).__name__ in ("KeyStoreError", "KeyDestroyedError"):
            _audit_failure(audit, src, expected_type, exc)
        raise
    return out.getvalue()


def rewrap(path: Path | str, provider: KeyProvider, audit: Any = None) -> Tuple[str, str]:
    """
    Scheduled key rotation: re-wrap the DEK under the currently active KEK, in place.
      1. write the new slot into the inactive position (seq + 1), fsync;
      2. read it back and unwrap it — the new slot is proven usable;
      3. blank the old slot, fsync — the DEK no longer exists under the old KEK.
    A crash during step 1 leaves the old slot intact (fallback); a crash after it
    leaves two valid slots. The body is neither re-encrypted nor copied.
    Use reencrypt() instead if the old KEK may be compromised.
    """
    path = Path(path)
    with path.open("r+b") as fh:
        h = read_header(fh)
        dek, pos, slot = _unwrap_any(h, provider)
        new_id, wrapped = provider.wrap(dek, h.digest)
        if new_id == slot["kek_id"]:
            return new_id, new_id
        other = 1 - pos
        fh.seek(h.slots_offset + other * SLOT_BYTES)
        fh.write(_slot_bytes(slot["seq"] + 1, new_id, wrapped))
        fh.flush()
        os.fsync(fh.fileno())
        fh.seek(0)
        check = read_header(fh)
        new_slot = check.slots[other]
        if new_slot is None or provider.unwrap(new_id, base64.b64decode(new_slot["wrapped_dek"]), h.digest) != dek:
            raise DecryptionError("new key slot could not be verified; old slot kept")
        fh.seek(h.slots_offset + pos * SLOT_BYTES)
        fh.write(b" " * SLOT_BYTES)
        fh.flush()
        os.fsync(fh.fileno())
    if audit is not None:
        audit.record("object_rewrapped", actor="svc_keystore", role="key_manager",
                     object=path.name, old_kek=slot["kek_id"], new_kek=new_id)
    return slot["kek_id"], new_id


def reencrypt(path: Path | str, provider: KeyProvider) -> dict:
    """
    Unscheduled rotation after a (suspected) KEK compromise: decrypt and encrypt again
    with a fresh DEK and nonce prefix under the active KEK. Cost grows with object size.
    """
    path = Path(path)
    with path.open("rb") as fh:
        h = read_header(fh)
    plain = _tmp_for(path)
    try:
        decrypt_file(path, plain, provider, h.fixed["object_type"], h.fixed["object_id"])
        return encrypt_file(plain, path, provider, h.fixed["object_type"], h.fixed["object_id"],
                            h.fixed["suite"], int(h.fixed["chunk_size"]))
    finally:
        plain.unlink(missing_ok=True)


def sha256_file(path: Path | str) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


# ─────────────────────────────────────────────
#  Model loading: decrypt → verify manifest/signature → torch.load(weights_only)
# ─────────────────────────────────────────────

def load_encrypted_verified_checkpoint(enc_path: Path | str, provider: KeyProvider, map_location: Any = "cpu",
                                       verify_key_path: Optional[Path | str] = None,
                                       require_signature: Optional[bool] = None, audit: Any = None):
    """
    `checkpoints/best_model.pt.avenc` is decrypted in memory, then the plaintext is
    checked against `checkpoints/best_model.pt.manifest.json` (SHA-256 + Ed25519,
    security/model_integrity.py) and only then deserialised with weights_only=True.
    AEAD protects against outsiders without the key; the signature also protects
    against insiders who can decrypt but do not hold the CI signing key.
    """
    from security import model_integrity as mi
    enc_path = Path(enc_path)
    with enc_path.open("rb") as fh:
        object_id = read_header(fh).fixed["object_id"]
    logical = enc_path.with_name(object_id)
    data = decrypt_file_to_bytes(enc_path, provider, expected_type="model", expected_id=object_id,
                                 max_bytes=mi._max_model_bytes(), audit=audit)
    result = mi._verify_bytes(logical, data, verify_key_path, require_signature)
    return mi.torch_load_weights_only(data, map_location), result


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

def main(argv: Optional[list] = None) -> int:
    from security.audit import AuditError
    from security.keystore import ENV_PASSPHRASE, KeyStore, KeyStoreError

    ap = argparse.ArgumentParser(description="AVENC containers: encryption at rest")
    ap.add_argument("--keystore", type=Path, default=Path(os.getenv("ANTIVM_KEYSTORE", "keys/keystore.json")))
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("encrypt")
    e.add_argument("src", type=Path)
    e.add_argument("dst", type=Path)
    e.add_argument("--type", choices=OBJECT_TYPES, required=True)
    e.add_argument("--id", default=None, help="object id (default: file name; SHA-256 for samples)")
    e.add_argument("--suite", choices=SUITES, default=DEFAULT_SUITE)
    d = sub.add_parser("decrypt")
    d.add_argument("src", type=Path)
    d.add_argument("dst", type=Path)
    d.add_argument("--type", choices=OBJECT_TYPES, required=True)
    d.add_argument("--id", required=True)
    r = sub.add_parser("rewrap")
    r.add_argument("paths", type=Path, nargs="+")
    i = sub.add_parser("inspect")
    i.add_argument("path", type=Path)
    args = ap.parse_args(argv)

    try:
        if args.cmd == "inspect":
            print(json.dumps(inspect(args.path), indent=2, ensure_ascii=False))
            return 0
        from security.audit import AuditLogger, KeystoreAuditKeys, keys_from_env
        independent = keys_from_env() if os.getenv("ANTIVM_AUDIT_HMAC_KEY") else None
        ks = KeyStore.open(args.keystore, os.getenv(ENV_PASSPHRASE),
                           audit=AuditLogger(keys=independent) if independent else None)
        # ЛР 5: events of this run are HMAC'ed with the store's own "audit-hmac" key
        audit = AuditLogger(keys=independent or KeystoreAuditKeys(ks))
        ks.audit = audit
        if args.cmd == "encrypt":
            info = encrypt_file(args.src, args.dst, ks, args.type, args.id, args.suite)
            print(f"encrypted {args.src} → {args.dst}: {info['plaintext_bytes']} bytes, "
                  f"{info['chunks']} chunks, {info['suite']}, kek {info['kek_id']}")
        elif args.cmd == "decrypt":
            decrypt_file(args.src, args.dst, ks, args.type, args.id, audit=audit)
            print(f"OK — {args.dst} authenticated and written")
        else:
            for p in args.paths:
                old, new = rewrap(p, ks, audit=audit)
                print(f"{p}: {old} → {new}" if old != new else f"{p}: already under {new}")
    except (DecryptionError, KeyStoreError, ValueError, AuditError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
