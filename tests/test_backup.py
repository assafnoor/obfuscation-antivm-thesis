"""
ЛР 6 — backups (ОДТ.4) and recovery (ОДТ.5): public-key encryption, signed
manifests, mirror copy, deep verification as a restore test, timed restore,
fallback to an older backup, GFS retention and the access rules around it.
"""

import io
import json
import os
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from resilience import backup as B
from resilience.backup import BackupError, BackupPlan
from security.audit import AuditLogger, verify_log


@pytest.fixture
def live(tmp_path, keystore):
    """A small live system: registry with two versions, key store, audit log with anchors."""
    from resilience.model_registry import ModelRegistry
    from security.model_integrity import write_manifest
    src = tmp_path / "src" / "best_model.pt"
    src.parent.mkdir()
    src.write_bytes(os.urandom(4096))
    write_manifest(src)
    reg = ModelRegistry(tmp_path / "checkpoints" / "registry")
    reg.publish(src)
    reg.publish(src)
    log = AuditLogger(tmp_path / "logs" / "audit.jsonl")
    for i in range(5):
        log.record("analysis_completed", sha256=f"{i:064d}")
    return {"registry": reg.root, "keystore": keystore.path, "log": log.path, "root": tmp_path}


@pytest.fixture
def keys(tmp_path):
    return B.keygen(tmp_path / "backup-keys")


def _plan(live, keys, tmp_path, identity=True, signing=True, mirror=True) -> BackupPlan:
    from cryptography.hazmat.primitives import serialization as ser
    load = lambda p, priv: (ser.load_pem_private_key(p.read_bytes(), None) if priv     # noqa: E731
                            else ser.load_pem_public_key(p.read_bytes()))
    sk = load(keys["signing_key"], True)
    return BackupPlan(
        components={"models": live["registry"], "keystore": live["keystore"], "audit": live["log"].parent},
        target=tmp_path / "backups", mirror=(tmp_path / "mirror") if mirror else None,
        recipient=load(keys["recipient_pub"], False),
        identity=load(keys["recipient_key"], True) if identity else None,
        signing_key=sk if signing else None, verify_key=sk.public_key(), audit_log=live["log"])


def test_create_and_shallow_verify(live, keys, tmp_path):
    plan = _plan(live, keys, tmp_path, identity=False)       # the analysis host has no private key
    res = B.create_backup(plan)
    assert res["mirrored"] and res["components"]["models"]["files"] >= 4
    arch = plan.target / f"{res['id']}{B.ARCHIVE_SUFFIX}"
    assert b"best_model.pt" not in arch.read_bytes() and b"analysis_completed" not in arch.read_bytes()
    manifest = json.loads((plan.target / f"{res['id']}{B.MANIFEST_SUFFIX}").read_text())
    assert "files" in manifest and not isinstance(manifest["files"], list)   # file list only inside
    rep = B.verify_backup(plan, res["id"])
    assert rep.ok and {c.name for c in rep.checks} == {"signature", "archive", "mirror"}
    assert not B.verify_backup(plan, res["id"], deep=True).ok       # deep needs the identity


def test_deep_verify_is_a_restore_test(live, keys, tmp_path):
    plan = _plan(live, keys, tmp_path)
    rep = B.verify_backup(plan, B.create_backup(plan)["id"], deep=True)
    assert rep.ok, rep.as_dict()
    names = [c.name for c in rep.checks]
    for n in ("decrypt", "plaintext", "files", "models", "keystore", "audit"):
        assert n in names


@pytest.mark.parametrize("attack", ["flip_archive", "truncate_archive", "edit_manifest", "forged_unsigned",
                                    "tamper_mirror"])
def test_tampering_is_detected(live, keys, tmp_path, attack):
    plan = _plan(live, keys, tmp_path)
    bid = B.create_backup(plan)["id"]
    arch = plan.target / f"{bid}{B.ARCHIVE_SUFFIX}"
    man = plan.target / f"{bid}{B.MANIFEST_SUFFIX}"
    if attack == "flip_archive":
        b = bytearray(arch.read_bytes())
        b[-100] ^= 1
        arch.write_bytes(bytes(b))
    elif attack == "truncate_archive":
        arch.write_bytes(arch.read_bytes()[:-500])
    elif attack == "edit_manifest":                          # re-point hashes to a swapped archive
        doc = json.loads(man.read_text())
        doc["archive"]["size"] += 0
        doc["label"] = "innocent"
        man.write_text(json.dumps(doc))
    elif attack == "forged_unsigned":                        # attacker knows the public recipient key only
        forger = _plan(live, keys, tmp_path / "forger", signing=False, mirror=False)
        forged = B.create_backup(forger)
        for suffix in (B.ARCHIVE_SUFFIX, B.MANIFEST_SUFFIX):
            os.replace(forger.target / f"{forged['id']}{suffix}", plan.target / f"{forged['id']}{suffix}")
        bid = forged["id"]
    elif attack == "tamper_mirror":
        m = plan.mirror / arch.name
        m.write_bytes(m.read_bytes()[:-1] + b"\x00")
    assert not B.verify_backup(plan, bid).ok


def test_restore_after_disk_loss(live, keys, tmp_path):
    plan = _plan(live, keys, tmp_path)
    B.create_backup(plan)
    import shutil
    shutil.rmtree(live["registry"])
    live["keystore"].unlink()
    res = B.restore_backup(plan)
    assert sorted(res["applied"]) == ["audit", "keystore", "models"] and res["within_targets"]
    from resilience.model_registry import ModelRegistry
    reg = ModelRegistry(live["registry"])
    assert reg.current()["version"] == "v000002" and all(v["integrity"] == "ok" for v in reg.listing())
    from security.keystore import KeyStore
    KeyStore.open(live["keystore"], "correct horse battery staple")         # still opens with the passphrase
    assert verify_log(live["log"])[0]
    assert list(live["log"].parent.parent.glob("logs.pre-restore-*"))       # newer records kept aside


def test_restore_falls_back_to_an_older_backup(live, keys, tmp_path):
    plan = _plan(live, keys, tmp_path, mirror=False)
    good = B.create_backup(plan)["id"]
    reg_file = live["registry"] / "versions" / "v000002" / "best_model.pt"
    reg_file.write_bytes(reg_file.read_bytes() + b"x")                       # ransomware/bit rot before the next backup
    os.utime(reg_file)
    import time
    time.sleep(1.1)
    bad = B.create_backup(plan)["id"]
    assert not B.verify_backup(plan, bad, deep=True).ok                     # the backup is intact, its content is not
    res = B.restore_backup(plan, apply=False)
    assert res["id"] == good and res["rejected"] and res["rejected"][0][0].startswith(bad)


def test_unsafe_archive_members_are_refused(tmp_path):
    for i, name in enumerate(("../../etc/cron.d/evil", "/abs/path", "models/../../x")):
        t = tmp_path / f"evil{i}.tar.gz"
        with tarfile.open(t, "w:gz") as tar:
            info = tarfile.TarInfo(name)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        with pytest.raises(BackupError, match="unsafe path"):
            B._safe_extract(t, tmp_path / f"out{i}")
    assert not (tmp_path.parent / "x").exists()
    t2 = tmp_path / "link.tar.gz"
    with tarfile.open(t2, "w:gz") as tar:
        info = tarfile.TarInfo("models/link")
        info.type, info.linkname = tarfile.SYMTYPE, "/etc/shadow"
        tar.addfile(info)
    with pytest.raises(BackupError, match="not a regular file"):
        B._safe_extract(t2, tmp_path / "out2")


def test_symlinks_are_not_followed_when_backing_up(live, keys, tmp_path):
    secret = tmp_path / "outside.txt"
    secret.write_text("not part of the system")
    (live["registry"] / "evil").symlink_to(secret)
    plan = _plan(live, keys, tmp_path)
    rep = B.verify_backup(plan, B.create_backup(plan)["id"], deep=True)
    assert rep.ok
    assert not any("evil" in c.detail for c in rep.checks)


def test_gfs_retention():
    base = datetime(2026, 12, 4, 2, 0, tzinfo=timezone.utc)
    ms = [{"id": f"b{i}", "created_utc": (base - timedelta(days=i)).isoformat()} for i in range(120)]
    keep = B.gfs_keep(ms, daily=7, weekly=4, monthly=6)
    assert {f"b{i}" for i in range(7)} <= keep                         # last 7 days
    assert len(keep) <= 7 + 4 + 6 and "b119" not in keep
    months = {datetime.fromisoformat(m["created_utc"]).strftime("%Y-%m") for m in ms if m["id"] in keep}
    assert len(months) == 5                                            # 7 Aug … 4 Dec: one per month


def test_cli_roles_and_incident_hold(live, keys, tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVM_MODEL_REGISTRY", str(live["registry"]))
    monkeypatch.setenv("ANTIVM_KEYSTORE", str(live["keystore"]))
    monkeypatch.setenv("ANTIVM_AUDIT_LOG", str(live["log"]))
    monkeypatch.setenv("ANTIVM_BACKUP_DIR", str(tmp_path / "bk"))
    monkeypatch.setenv("ANTIVM_BACKUP_RECIPIENT", str(keys["recipient_pub"]))
    monkeypatch.setenv("ANTIVM_BACKUP_SIGNING_KEY", str(keys["signing_key"]))
    monkeypatch.setenv("ANTIVM_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("ANTIVM_ROLE", "analyst")
    assert B.main(["create"]) == 3
    monkeypatch.setenv("ANTIVM_ROLE", "svc_pipeline")
    assert B.main(["create"]) == 0
    monkeypatch.setenv("ANTIVM_ROLE", "auditor")
    assert B.main(["verify"]) == 0                                   # shallow: no secret needed
    assert B.main(["restore"]) == 3                                  # auditor never restores
    monkeypatch.setenv("ANTIVM_ROLE", "administrator")
    assert B.main(["restore", "--dry-run"]) == 3                     # П-3: management network + MFA
    monkeypatch.setenv("ANTIVM_MGMT_NETWORK", "1")
    monkeypatch.setenv("ANTIVM_MFA_VERIFIED", "1")
    monkeypatch.setenv("ANTIVM_BACKUP_IDENTITY", str(keys["recipient_key"]))
    assert B.main(["restore", "--dry-run"]) == 0
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "INCIDENT_OPEN").touch()                    # П-5: evidence must be kept
    assert B.main(["prune"]) == 3
    (tmp_path / "state" / "INCIDENT_OPEN").unlink()
    assert B.main(["prune", "--dry-run"]) == 0
    ev = [json.loads(line)["event"] for line in Path(live["log"]).read_text().splitlines()]
    for e in ("backup_created", "backup_verified", "restore_completed"):
        assert e in ev
