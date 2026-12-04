"""
resilience/model_registry.py — versioned model store with verified rollback (ЛР 6, ОДТ.2 / ОДТ.3).

ЛР 2 plan, row "Контрольная точка не совпадает с манифестом…": the model is not
loaded (fail closed) — and with a single file checkpoints/best_model.pt nothing
else can be loaded either, so the whole service stops until somebody retrains
or copies a file by hand. "Автоматический откат на прошлую версию" was listed as
«Проект». Two more problems were found in models/train.py:

    * torch.save() wrote best_model.pt in place, then write_manifest() — a crash
      between the two (or during the save) leaves a checkpoint that no longer
      matches its manifest: the next start is refused (self-inflicted outage);
    * every improvement overwrote the previous good model.

Layout (root = checkpoints/registry):

    versions/v000001/best_model.pt               ← immutable once published
    versions/v000001/best_model.pt.manifest.json ← SHA-256 (+ Ed25519 signature)
    CURRENT.json                                 ← {"version", "sha256", …}, replaced atomically
    revoked.json                                 ← versions that must never load again

Publishing builds the version directory under a temporary name and renames it
into place (resilience.atomic.swap_directory), then flips CURRENT.json with an
atomic replace — a crash at any point leaves the previous active version intact.

Loading tries the active version; if it fails verification, it falls back to the
newest *older* version that passes the very same checks (hash, signature when
required, torch.load(weights_only=True)). Integrity is not relaxed: an
unverifiable model is never loaded, the fallback only adds redundancy.

Rollback is also an attack (downgrade to an old, weaker model). Limits:
    * revoked versions are skipped (revoked.json, CLI `revoke`);
    * ANTIVM_MODEL_MIN_VERSION — versions below it are never loaded;
    * if the manifest carries metadata.registry_version (written when the
      registry publishes and signs), it must equal the directory number, so an
      old signed version cannot be renamed into a newer slot;
    * ANTIVM_MODEL_FALLBACK=0 disables automatic rollback (strict mode).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional, Tuple

from resilience.atomic import atomic_write_bytes, atomic_write_json, file_lock, swap_directory
from security.model_integrity import (
    IntegrityError, VerificationResult, load_verified_checkpoint, manifest_path, verify_checkpoint,
    write_manifest,
)

DEFAULT_REGISTRY = "checkpoints/registry"
ARTIFACT = "best_model.pt"
_VERSION_RE = re.compile(r"^v(\d{6})$")
ENV_REGISTRY = "ANTIVM_MODEL_REGISTRY"
ENV_MIN_VERSION = "ANTIVM_MODEL_MIN_VERSION"
ENV_FALLBACK = "ANTIVM_MODEL_FALLBACK"
ENV_KEEP = "ANTIVM_MODEL_KEEP_VERSIONS"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def vname(n: int) -> str:
    return f"v{n:06d}"


def vnum(name: str) -> int:
    m = _VERSION_RE.match(name or "")
    if not m:
        raise ValueError(f"invalid version name {name!r}")
    return int(m.group(1))


@dataclass
class LoadedModel:
    checkpoint: Any
    verification: VerificationResult
    version: str
    rolled_back: bool = False
    active: Optional[str] = None
    failures: List[Tuple[str, str]] = field(default_factory=list)


class ModelRegistry:
    def __init__(self, root: Path | str = None, keep: Optional[int] = None):
        self.root = Path(root or os.getenv(ENV_REGISTRY, "") or DEFAULT_REGISTRY)
        self.versions_dir = self.root / "versions"
        try:
            self.keep = keep if keep is not None else max(2, int(os.getenv(ENV_KEEP, "5")))
        except ValueError:
            self.keep = 5

    # ── paths and state ───────────────────────────────────────────────────
    def path(self, version: str) -> Path:
        return self.versions_dir / vname(vnum(version)) / ARTIFACT

    def versions(self) -> List[str]:
        if not self.versions_dir.is_dir():
            return []
        out = [d.name for d in self.versions_dir.iterdir() if d.is_dir() and _VERSION_RE.match(d.name)]
        return sorted(out, key=vnum)

    def exists(self) -> bool:
        return bool(self.versions())

    def current(self) -> Optional[dict]:
        """The active-version pointer, or None if it is missing or damaged."""
        try:
            doc = json.loads((self.root / "CURRENT.json").read_text(encoding="utf-8"))
            if isinstance(doc, dict) and _VERSION_RE.match(str(doc.get("version", ""))):
                return doc
        except (OSError, ValueError):
            pass
        return None

    def revoked(self) -> dict:
        try:
            doc = json.loads((self.root / "revoked.json").read_text(encoding="utf-8"))
            if isinstance(doc, dict) and isinstance(doc.get("versions"), dict):
                return {k: v for k, v in doc["versions"].items() if _VERSION_RE.match(k)}
        except (OSError, ValueError):
            pass
        return {}

    @staticmethod
    def min_version() -> int:
        raw = os.getenv(ENV_MIN_VERSION, "").strip().lstrip("v")
        return int(raw) if raw.isdigit() else 0

    @staticmethod
    def fallback_enabled() -> bool:
        return os.getenv(ENV_FALLBACK, "1").strip().lower() not in ("0", "false", "no", "off")

    def _lock(self):
        return file_lock(self.root / "registry.lock")

    def _set_current(self, version: str, sha256: str, actor: str, reason: str) -> dict:
        prev = self.current()
        doc = {"version": version, "sha256": sha256, "activated_utc": _now(), "by": actor,
               "reason": reason, "previous": prev.get("version") if prev else None}
        atomic_write_json(self.root / "CURRENT.json", doc)
        return doc

    # ── checks shared by load / activate ─────────────────────────────────
    def _admissible(self, version: str) -> Optional[str]:
        """Reason why a version must not be loaded, or None."""
        if version in self.revoked():
            return "revoked"
        if vnum(version) < self.min_version():
            return f"below minimum version {vname(self.min_version())}"
        return None

    def _check_binding(self, version: str, ver: VerificationResult) -> None:
        bound = (ver.manifest.get("metadata") or {}).get("registry_version")
        if bound is not None and bound != vnum(version):
            raise IntegrityError(f"{version}: manifest is bound to registry version {bound} "
                                 f"(renamed or copied version directory)")

    def verify(self, version: str, verify_key_path=None, require_signature=None) -> VerificationResult:
        reason = self._admissible(version)
        if reason:
            raise IntegrityError(f"{version}: {reason}")
        ver = verify_checkpoint(self.path(version), verify_key_path, require_signature)
        self._check_binding(version, ver)
        return ver

    # ── publish ───────────────────────────────────────────────────────────
    def publish(self, src: Path | str, metadata: Optional[dict] = None, *, activate: bool = True,
                actor: str = "svc_pipeline", signing_key_path=None) -> str:
        """Copy a checkpoint into a new immutable version (optionally make it active)."""
        src = Path(src)
        data = src.read_bytes()
        src_manifest = {}
        if manifest_path(src).exists():
            src_ver = verify_checkpoint(src, require_signature=False)        # do not publish a damaged file
            src_manifest = src_ver.manifest
        self.versions_dir.mkdir(parents=True, exist_ok=True)
        with self._lock():
            existing = self.versions()
            n = (vnum(existing[-1]) + 1) if existing else 1
            version = vname(n)
            stage = self.versions_dir / f".{version}.{secrets.token_hex(4)}.staging"
            stage.mkdir()
            try:
                ckpt = stage / ARTIFACT
                atomic_write_bytes(ckpt, data)
                key = signing_key_path or os.getenv("ANTIVM_MODEL_SIGNING_KEY", "").strip() or None
                if src_manifest.get("signature") and not key:
                    # keep the CI release signature intact instead of replacing it by an unsigned manifest
                    atomic_write_json(manifest_path(ckpt), src_manifest)
                else:
                    meta = {**(src_manifest.get("metadata") or {}), **(metadata or {}), "registry_version": n}
                    write_manifest(ckpt, metadata=meta, signing_key_path=key)
                ver = verify_checkpoint(ckpt, require_signature=False)
                swap_directory(stage, self.versions_dir / version)
            except BaseException:
                shutil.rmtree(stage, ignore_errors=True)
                raise
            if activate:
                self._set_current(version, ver.sha256, actor, "published")
            self._prune_locked()
        return version

    def _prune_locked(self) -> List[str]:
        """Keep the newest `keep` versions plus the active one; revoked ones go first."""
        cur = (self.current() or {}).get("version")
        vs = self.versions()
        keep = set(vs[-self.keep:]) | ({cur} if cur else set())
        removed = []
        for v in vs:
            if v not in keep:
                shutil.rmtree(self.versions_dir / v, ignore_errors=True)
                removed.append(v)
        return removed

    # ── load with fallback ───────────────────────────────────────────────
    def candidates(self) -> Tuple[Optional[str], List[str]]:
        """(active version, ordered list to try). Fallback only goes to older versions."""
        vs = self.versions()
        cur = self.current()
        active = cur["version"] if cur and cur["version"] in vs else None
        if active is None:                       # pointer lost/damaged: newest first
            return None, list(reversed(vs))
        older = [v for v in reversed(vs) if vnum(v) < vnum(active)]
        return active, [active] + older

    def load(self, map_location: Any = "cpu", verify_key_path=None, require_signature=None,
             allow_fallback: Optional[bool] = None) -> LoadedModel:
        allow = self.fallback_enabled() if allow_fallback is None else allow_fallback
        active, order = self.candidates()
        if not order:
            raise IntegrityError(f"model registry {self.root} holds no versions")
        failures: List[Tuple[str, str]] = []
        for v in order:
            reason = self._admissible(v)
            if reason:
                failures.append((v, reason))
                if not allow:
                    break
                continue
            try:
                ckpt, ver = load_verified_checkpoint(self.path(v), map_location, verify_key_path, require_signature)
                self._check_binding(v, ver)
            except Exception as exc:  # noqa: BLE001 — IntegrityError, OSError, weights_only UnpicklingError …
                failures.append((v, f"{type(exc).__name__}: {exc}"[:300]))
                if not allow:
                    break
                continue
            return LoadedModel(ckpt, ver, v, rolled_back=(v != active), active=active, failures=failures)
        detail = "; ".join(f"{v}: {r}" for v, r in failures)
        raise IntegrityError(f"no verified model version could be loaded ({detail})")

    # ── administration ───────────────────────────────────────────────────
    def activate(self, version: str, actor: str, reason: str = "manual activation",
                 verify_key_path=None, require_signature=None) -> dict:
        version = vname(vnum(version))
        with self._lock():
            ver = self.verify(version, verify_key_path, require_signature)
            return self._set_current(version, ver.sha256, actor, reason)

    def revoke(self, version: str, actor: str, reason: str) -> Optional[str]:
        """Revoke a version; if it was active, activate the newest older verified one."""
        version = vname(vnum(version))
        with self._lock():
            rev = self.revoked()
            rev[version] = {"reason": str(reason)[:300], "by": actor, "ts": _now()}
            atomic_write_json(self.root / "revoked.json", {"versions": rev})
            cur = self.current()
            if not cur or cur.get("version") != version:
                return None
            for v in reversed(self.versions()):
                if vnum(v) >= vnum(version):
                    continue
                try:
                    ver = self.verify(v)
                except IntegrityError:
                    continue
                self._set_current(v, ver.sha256, actor, f"{version} revoked")
                return v
            return None

    def listing(self) -> List[dict]:
        cur = (self.current() or {}).get("version")
        rev = self.revoked()
        out = []
        for v in self.versions():
            entry = {"version": v, "active": v == cur, "revoked": v in rev}
            try:
                ver = verify_checkpoint(self.path(v), require_signature=False)
                self._check_binding(v, ver)
                entry.update(sha256=ver.sha256, signed=bool(ver.manifest.get("signature")),
                             created=ver.manifest.get("created_utc"), integrity="ok",
                             val_auc=(ver.manifest.get("metadata") or {}).get("val_auc"))
            except (IntegrityError, OSError) as exc:
                entry.update(integrity=f"FAILED: {exc}"[:200])
            out.append(entry)
        return out


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

def _cli_context() -> dict:
    """П-3 attributes for the CLI. Like ANTIVM_ROLE they are taken from the environment and are
    NOT proof (ЛР 3 limitation); a web API gateway will set them from the session."""
    flag = lambda n: os.getenv(n, "").strip().lower() in ("1", "true", "yes")   # noqa: E731
    return {"from_mgmt_network": flag("ANTIVM_MGMT_NETWORK"), "mfa": flag("ANTIVM_MFA_VERIFIED")}


def main(argv: Optional[list] = None) -> int:
    from security.access_control import AccessDenied, Principal, get_controller
    from security.audit import AuditError

    p = argparse.ArgumentParser(description="Model registry: versions, activation, rollback (ЛР 6)")
    p.add_argument("--registry", default=None, help=f"default: ${ENV_REGISTRY} or {DEFAULT_REGISTRY}")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    pub = sub.add_parser("publish", help="copy a checkpoint into a new version and activate it")
    pub.add_argument("checkpoint")
    pub.add_argument("--no-activate", action="store_true")
    act = sub.add_parser("activate", help="make a version active (manual rollback / promotion)")
    act.add_argument("version")
    act.add_argument("--reason", default="manual activation")
    rv = sub.add_parser("revoke", help="never load this version again")
    rv.add_argument("version")
    rv.add_argument("--reason", required=True)
    args = p.parse_args(argv)

    reg = ModelRegistry(args.registry)
    principal = Principal.from_env()
    ctl = get_controller()
    try:
        if args.cmd == "list":
            # the listing shows hashes and metadata, not weights → "Ч (хэш)" is enough
            action = "read_hash" if ctl.is_allowed(principal, "model_checkpoints", "read_hash") else "read"
            ctl.enforce(principal, "model_checkpoints", action)
            print(json.dumps({"current": reg.current(), "versions": reg.listing()}, indent=2, ensure_ascii=False))
            return 0
        if args.cmd == "publish":
            ctl.enforce(principal, "model_checkpoints", "create")
            v = reg.publish(args.checkpoint, actor=principal.user, activate=not args.no_activate)
            ctl.audit.record("model_published", actor=principal.user, role=principal.role_label, version=v,
                             source=Path(args.checkpoint).name, activated=not args.no_activate)
            print(f"published {v}")
            return 0
        if args.cmd == "activate":
            try:
                reg.verify(args.version)
                verified = True
            except IntegrityError as exc:
                print(f"REJECTED: {exc}", file=sys.stderr)
                verified = False
            ctl.enforce(principal, "model_checkpoints", "execute", {"integrity_verified": verified})
            prev = (reg.current() or {}).get("version")
            doc = reg.activate(args.version, principal.user, args.reason)
            ctl.audit.record("model_activated", actor=principal.user, role=principal.role_label,
                             version=doc["version"], previous=prev, reason=args.reason)
            print(f"active version: {doc['version']} (was {prev})")
            return 0
        if args.cmd == "revoke":
            ctl.enforce(principal, "model_checkpoints", "update", _cli_context())
            new = reg.revoke(args.version, principal.user, args.reason)
            ctl.audit.record("model_revoked", actor=principal.user, role=principal.role_label,
                             version=args.version, reason=args.reason, new_active=new)
            print(f"revoked {args.version}" + (f"; active version is now {new}" if new else ""))
            return 0
    except AccessDenied as exc:
        print(f"ACCESS DENIED: {exc}", file=sys.stderr)
        return 3
    except IntegrityError as exc:
        print(f"REJECTED: {exc}", file=sys.stderr)
        return 2
    except AuditError as exc:
        print(f"AUDIT FAILURE: {exc}", file=sys.stderr)
        return 4
    return 1


if __name__ == "__main__":
    sys.exit(main())
