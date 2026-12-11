"""
security/model_integrity.py — Trust boundary Г5 (pipeline ↔ model storage).

Threats (ЛР 1 / ЛР 3): a swapped or tampered checkpoint (CWE-494, OWASP
A08:2025) and code execution while unpickling a checkpoint (CWE-502).

Controls:
    * every checkpoint gets a sidecar manifest  <name>.manifest.json  with its
      SHA-256, size and metadata (feature names, vocabulary size, …);
    * the manifest can be signed with Ed25519. In the target process (ЛР 3,
      SoD rule 6) only the CI release job holds the private key; inference
      hosts hold the public key only, so they can verify but not forge;
    * loading reads the file once, checks size + hash on those exact bytes
      (no TOCTOU window), then calls torch.load(..., weights_only=True), which
      refuses to execute arbitrary pickled code (condition П-4);
    * fail closed: missing manifest, hash mismatch or bad signature raise
      IntegrityError and nothing is loaded.

Environment variables:
    ANTIVM_MODEL_SIGNING_KEY     path to Ed25519 private key (PEM) — signing only
    ANTIVM_MODEL_VERIFY_KEY      path to Ed25519 public key (PEM)
    ANTIVM_REQUIRE_SIGNED_MODEL  "1" → an unsigned manifest is rejected
    ANTIVM_MAX_MODEL_BYTES       size limit for a checkpoint (default 1 GiB)

CLI:
    python -m security.model_integrity keygen  --out-dir keys/
    python -m security.model_integrity sign    checkpoints/best_model.pt [--key keys/model_signing.key]
    python -m security.model_integrity verify  checkpoints/best_model.pt [--pubkey keys/model_signing.pub]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Tuple

MANIFEST_SUFFIX = ".manifest.json"
MANIFEST_SCHEMA = 1
DEFAULT_MAX_MODEL_BYTES = 1024 * 1024 * 1024

ENV_SIGNING_KEY = "ANTIVM_MODEL_SIGNING_KEY"
ENV_VERIFY_KEY = "ANTIVM_MODEL_VERIFY_KEY"
ENV_REQUIRE_SIG = "ANTIVM_REQUIRE_SIGNED_MODEL"


class IntegrityError(RuntimeError):
    """Checkpoint failed an integrity or authenticity check. Nothing was loaded."""


@dataclass(frozen=True)
class VerificationResult:
    manifest: dict
    sha256: str
    signature_verified: bool


# ─────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────

def manifest_path(checkpoint: Path | str) -> Path:
    p = Path(checkpoint)
    return p.with_name(p.name + MANIFEST_SUFFIX)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _max_model_bytes() -> int:
    raw = os.getenv("ANTIVM_MAX_MODEL_BYTES", "").strip()
    return int(raw) if raw.isdigit() and int(raw) > 0 else DEFAULT_MAX_MODEL_BYTES


def _read_limited(path: Path) -> bytes:
    size = path.stat().st_size
    limit = _max_model_bytes()
    if size > limit:
        raise IntegrityError(f"{path.name}: {size} bytes exceeds ANTIVM_MAX_MODEL_BYTES={limit}")
    return path.read_bytes()


def _env_flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in ("1", "true", "yes", "on")


def _load_private_key(path: Path | str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise IntegrityError("signing key must be an Ed25519 private key")
    return key


def _load_public_key(path: Path | str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise IntegrityError("verification key must be an Ed25519 public key")
    return key


def _public_fingerprint(public_key) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


# ─────────────────────────────────────────────
#  Manifest
# ─────────────────────────────────────────────

def write_manifest(
    checkpoint: Path | str,
    metadata: Optional[dict] = None,
    signing_key_path: Optional[Path | str] = None,
) -> Path:
    """Create (or replace) the manifest for `checkpoint`; sign it if a key is configured."""
    ckpt = Path(checkpoint)
    data = _read_limited(ckpt)
    body = {
        "schema": MANIFEST_SCHEMA,
        "artifact": ckpt.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "created_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "metadata": metadata or {},
    }
    key_path = signing_key_path or os.getenv(ENV_SIGNING_KEY, "").strip() or None
    signature = None
    if key_path:
        priv = _load_private_key(key_path)
        signature = {
            "alg": "Ed25519",
            "public_key_sha256": _public_fingerprint(priv.public_key()),
            "value": base64.b64encode(priv.sign(canonical_json(body))).decode("ascii"),
        }
    manifest = {**body, "signature": signature}

    out = manifest_path(ckpt)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, out)
    return out


def _verify_bytes(
    checkpoint: Path,
    data: bytes,
    verify_key_path: Optional[Path | str],
    require_signature: Optional[bool],
) -> VerificationResult:
    mpath = manifest_path(checkpoint)
    if not mpath.exists():
        raise IntegrityError(
            f"no manifest for {checkpoint.name}. If you trust this checkpoint, create one with:\n"
            f"    python -m security.model_integrity sign {checkpoint}"
        )
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise IntegrityError(f"manifest {mpath.name} is not valid JSON") from exc
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        raise IntegrityError(f"manifest {mpath.name}: unsupported schema")
    if manifest.get("artifact") != checkpoint.name:
        raise IntegrityError(f"manifest {mpath.name} describes {manifest.get('artifact')!r}, not {checkpoint.name!r}")

    digest = hashlib.sha256(data).hexdigest()
    if manifest.get("size") != len(data) or manifest.get("sha256") != digest:
        raise IntegrityError(f"{checkpoint.name}: SHA-256/size does not match its manifest — refusing to load")

    key_path = verify_key_path or os.getenv(ENV_VERIFY_KEY, "").strip() or None
    require = require_signature if require_signature is not None else (_env_flag(ENV_REQUIRE_SIG) or bool(key_path))
    signature = manifest.get("signature")

    if not signature:
        if require:
            raise IntegrityError(f"{checkpoint.name}: manifest is not signed, but a signature is required")
        return VerificationResult(manifest, digest, signature_verified=False)

    if not key_path:
        if require:
            raise IntegrityError("signature required but no verification key (ANTIVM_MODEL_VERIFY_KEY) is configured")
        return VerificationResult(manifest, digest, signature_verified=False)

    if signature.get("alg") != "Ed25519":
        raise IntegrityError(f"unsupported signature algorithm {signature.get('alg')!r}")
    pub = _load_public_key(key_path)
    if signature.get("public_key_sha256") != _public_fingerprint(pub):
        raise IntegrityError("manifest was signed with a different key than the configured verification key")
    body = {k: v for k, v in manifest.items() if k != "signature"}
    from cryptography.exceptions import InvalidSignature
    try:
        pub.verify(base64.b64decode(signature.get("value", "")), canonical_json(body))
    except (InvalidSignature, ValueError) as exc:
        raise IntegrityError(f"{checkpoint.name}: invalid manifest signature") from exc
    return VerificationResult(manifest, digest, signature_verified=True)


def verify_checkpoint(
    checkpoint: Path | str,
    verify_key_path: Optional[Path | str] = None,
    require_signature: Optional[bool] = None,
) -> VerificationResult:
    ckpt = Path(checkpoint)
    return _verify_bytes(ckpt, _read_limited(ckpt), verify_key_path, require_signature)


# ─────────────────────────────────────────────
#  Safe loading
# ─────────────────────────────────────────────

def _numpy_safe_globals() -> list:
    """
    Checkpoints written before this change stored val_auc as a numpy float64.
    These numpy reconstructors only rebuild scalars/dtypes, so they are added
    to torch's weights_only allow-list; arbitrary callables stay forbidden.
    """
    import numpy as np
    allowed = [np.dtype]
    for mod_name in ("numpy._core.multiarray", "numpy.core.multiarray"):
        try:
            mod = __import__(mod_name, fromlist=["scalar"])
            allowed.append(mod.scalar)
            break
        except (ImportError, AttributeError):
            continue
    dtypes = getattr(np, "dtypes", None)
    if dtypes is not None:
        for name in ("Float64DType", "Float32DType", "Int64DType", "Int32DType"):
            if hasattr(dtypes, name):
                allowed.append(getattr(dtypes, name))
    return allowed


def torch_load_weights_only(data: bytes, map_location: Any = "cpu") -> Any:
    import torch
    buf = io.BytesIO(data)
    with torch.serialization.safe_globals(_numpy_safe_globals()):
        return torch.load(buf, map_location=map_location, weights_only=True)


def load_verified_checkpoint(
    checkpoint: Path | str,
    map_location: Any = "cpu",
    verify_key_path: Optional[Path | str] = None,
    require_signature: Optional[bool] = None,
) -> Tuple[Any, VerificationResult]:
    """Read once → verify hash/signature on those bytes → torch.load(weights_only=True)."""
    ckpt = Path(checkpoint)
    data = _read_limited(ckpt)
    result = _verify_bytes(ckpt, data, verify_key_path, require_signature)
    return torch_load_weights_only(data, map_location), result


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

def _keygen(out_dir: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    out_dir.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    priv_path = out_dir / "model_signing.key"
    pub_path = out_dir / "model_signing.pub"
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(priv.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    pub_path.write_bytes(priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    print(f"private key: {priv_path}  (keep secret; in CI store it as a protected secret)")
    print(f"public key:  {pub_path}  (distribute to inference hosts)")


def main(argv: Optional[list] = None) -> int:
    p = argparse.ArgumentParser(description="Checkpoint manifest: keygen / sign / verify")
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="generate an Ed25519 key pair")
    k.add_argument("--out-dir", type=Path, default=Path("keys"))
    s = sub.add_parser("sign", help="write (and sign, if a key is given) the manifest")
    s.add_argument("checkpoint", type=Path)
    s.add_argument("--key", type=Path, default=None, help=f"private key (default: ${ENV_SIGNING_KEY})")
    v = sub.add_parser("verify", help="check a checkpoint against its manifest")
    v.add_argument("checkpoint", type=Path)
    v.add_argument("--pubkey", type=Path, default=None, help=f"public key (default: ${ENV_VERIFY_KEY})")
    v.add_argument("--require-signature", action="store_true")
    args = p.parse_args(argv)

    try:
        if args.cmd == "keygen":
            _keygen(args.out_dir)
        elif args.cmd == "sign":
            meta = {}
            old = manifest_path(args.checkpoint)
            if old.exists():
                try:
                    meta = json.loads(old.read_text(encoding="utf-8")).get("metadata", {}) or {}
                except (json.JSONDecodeError, OSError):
                    meta = {}
            out = write_manifest(args.checkpoint, metadata=meta, signing_key_path=args.key)
            signed = json.loads(out.read_text(encoding="utf-8")).get("signature") is not None
            print(f"manifest written: {out} ({'signed' if signed else 'UNSIGNED — hash only'})")
        else:
            res = verify_checkpoint(args.checkpoint, args.pubkey, True if args.require_signature else None)
            print(f"OK  sha256={res.sha256}  signature_verified={res.signature_verified}")
    except IntegrityError as exc:
        print(f"INTEGRITY ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
