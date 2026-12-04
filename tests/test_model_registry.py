"""
ЛР 6 — model registry: immutable versions, atomic activation, verified rollback,
revocation / minimum version against downgrade, and the pipeline integration.
"""

import json
import os

import pytest

torch = pytest.importorskip("torch")

from config import (  # noqa: E402
    DROPOUT, MAX_SEQUENCE_LEN, TABULAR_HIDDEN_DIM, TRANSFORMER_D_MODEL,
    TRANSFORMER_FFN_DIM, TRANSFORMER_LAYERS, TRANSFORMER_NHEAD,
)
from models.detector import APIVocabulary, HybridAntiVMDetector  # noqa: E402
from models.train import FeatureExtractor  # noqa: E402
from pipeline import AntiVMPipeline  # noqa: E402
from resilience.model_registry import ModelRegistry, main as registry_cli  # noqa: E402
from security.audit import AuditLogger  # noqa: E402
from security.model_integrity import IntegrityError, write_manifest  # noqa: E402


@pytest.fixture(scope="module")
def ckpt_bytes(synthetic_samples, tmp_path_factory):
    ext = FeatureExtractor()
    feats = [ext.extract_one(s) for s in synthetic_samples]
    vocab = APIVocabulary().build([f["api_sequence"] for f in feats])
    torch.manual_seed(0)
    model = HybridAntiVMDetector(
        vocab_size=vocab.size, num_tabular=ext.num_tabular_features,
        d_model=TRANSFORMER_D_MODEL, nhead=TRANSFORMER_NHEAD, num_layers=TRANSFORMER_LAYERS,
        ffn_dim=TRANSFORMER_FFN_DIM, tabular_hidden=TABULAR_HIDDEN_DIM,
        dropout=DROPOUT, max_seq_len=MAX_SEQUENCE_LEN,
    )
    p = tmp_path_factory.mktemp("ck") / "best_model.pt"
    torch.save({"epoch": 1, "model": model.state_dict(), "val_auc": 0.9, "vocab": vocab.api_to_idx,
                "feature_names": list(ext.tabular_feature_names)}, p)
    write_manifest(p, metadata={"val_auc": 0.9})
    return p


@pytest.fixture
def reg(tmp_path):
    return ModelRegistry(tmp_path / "registry", keep=5)


def _events(path):
    return [json.loads(line)["event"] for line in path.read_text().splitlines()]


def _corrupt(path):
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 0xFF
    path.write_bytes(bytes(data))


def test_publish_creates_immutable_versions(reg, ckpt_bytes):
    assert reg.publish(ckpt_bytes) == "v000001"
    assert reg.publish(ckpt_bytes) == "v000002"
    assert reg.current()["version"] == "v000002" and reg.current()["previous"] == "v000001"
    assert [v["integrity"] for v in reg.listing()] == ["ok", "ok"]
    meta = json.loads((reg.path("v000002").with_name("best_model.pt.manifest.json")).read_text())["metadata"]
    assert meta["registry_version"] == 2 and meta["val_auc"] == 0.9


def test_publish_refuses_a_damaged_source(reg, ckpt_bytes, tmp_path):
    bad = tmp_path / "bad" / "best_model.pt"
    bad.parent.mkdir()
    bad.write_bytes(ckpt_bytes.read_bytes())
    write_manifest(bad)
    _corrupt(bad)
    with pytest.raises(IntegrityError):
        reg.publish(bad)
    assert reg.versions() == []


def test_interrupted_publish_leaves_no_half_version(reg, ckpt_bytes):
    reg.publish(ckpt_bytes)
    stage = reg.versions_dir / ".v000002.dead.staging"       # crash before the rename
    stage.mkdir()
    (stage / "best_model.pt").write_bytes(b"partial")
    assert reg.versions() == ["v000001"]
    assert reg.load().version == "v000001"


def test_rollback_to_newest_verified_version(reg, ckpt_bytes):
    for _ in range(3):
        reg.publish(ckpt_bytes)
    _corrupt(reg.path("v000003"))
    m = reg.load()
    assert m.version == "v000002" and m.rolled_back and m.active == "v000003"
    assert m.failures[0][0] == "v000003" and "SHA-256" in m.failures[0][1]


def test_strict_mode_and_nothing_verifiable(reg, ckpt_bytes, monkeypatch):
    reg.publish(ckpt_bytes)
    reg.publish(ckpt_bytes)
    _corrupt(reg.path("v000002"))
    monkeypatch.setenv("ANTIVM_MODEL_FALLBACK", "0")
    with pytest.raises(IntegrityError):
        reg.load()
    monkeypatch.delenv("ANTIVM_MODEL_FALLBACK")
    _corrupt(reg.path("v000001"))
    with pytest.raises(IntegrityError, match="no verified model version"):
        reg.load()


def test_rollback_never_goes_to_revoked_or_old_versions(reg, ckpt_bytes, monkeypatch):
    for _ in range(3):
        reg.publish(ckpt_bytes)
    reg.revoke("v000002", "alice", "weak against evasion E3")
    _corrupt(reg.path("v000003"))
    assert reg.load().version == "v000001"
    monkeypatch.setenv("ANTIVM_MODEL_MIN_VERSION", "2")      # downgrade floor
    with pytest.raises(IntegrityError, match="below minimum"):
        reg.load()


def test_renamed_version_directory_is_detected(reg, ckpt_bytes):
    """An old version copied into a newer slot keeps its signed/hashed registry_version."""
    reg.publish(ckpt_bytes)
    reg.publish(ckpt_bytes)
    import shutil
    shutil.copytree(reg.versions_dir / "v000001", reg.versions_dir / "v000009")
    with pytest.raises(IntegrityError, match="bound to registry version 1"):
        reg.verify("v000009")


def test_revoking_the_active_version_activates_the_previous(reg, ckpt_bytes):
    reg.publish(ckpt_bytes)
    reg.publish(ckpt_bytes)
    assert reg.revoke("v000002", "bob", "incident 17") == "v000001"
    assert reg.current()["version"] == "v000001" and "v000002" in reg.revoked()


def test_damaged_current_pointer(reg, ckpt_bytes):
    reg.publish(ckpt_bytes)
    reg.publish(ckpt_bytes)
    (reg.root / "CURRENT.json").write_text("{garbage")
    m = reg.load()
    assert m.version == "v000002" and m.active is None


def test_prune_keeps_recent_and_active(tmp_path, ckpt_bytes):
    reg = ModelRegistry(tmp_path / "r", keep=2)
    for _ in range(4):
        reg.publish(ckpt_bytes)
    assert reg.versions() == ["v000003", "v000004"]


def test_activate_requires_verification(reg, ckpt_bytes):
    reg.publish(ckpt_bytes)
    reg.publish(ckpt_bytes)
    _corrupt(reg.path("v000001"))
    with pytest.raises(IntegrityError):
        reg.activate("v000001", "admin")
    assert reg.current()["version"] == "v000002"


def test_pipeline_rolls_back_and_says_so(reg, ckpt_bytes, synthetic_samples, tmp_path):
    reg.publish(ckpt_bytes)
    reg.publish(ckpt_bytes)
    _corrupt(reg.path("v000002"))
    log = tmp_path / "audit.jsonl"
    p = AntiVMPipeline.load_from_registry(str(reg.root), use_cape=False, audit=AuditLogger(log))
    s = synthetic_samples[0]
    v = p.analyze_from_reports(s["sha256"], s["reports"])
    assert v.model_version == "v000001" and v.model_rolled_back
    assert any("model fallback" in w for w in v.warnings)
    assert json.loads(v.to_json())["model"] == {"version": "v000001", "rolled_back": True}
    ev = _events(log)
    assert ev[:4] == ["model_integrity_failure", "access_granted", "model_rollback", "model_loaded"]
    last = json.loads(log.read_text().splitlines()[-1])
    assert last["event"] == "analysis_completed" and last["details"]["model_version"] == "v000001"


def test_pipeline_fails_closed_without_any_verified_version(reg, ckpt_bytes, tmp_path):
    reg.publish(ckpt_bytes)
    _corrupt(reg.path("v000001"))
    log = tmp_path / "audit.jsonl"
    with pytest.raises(IntegrityError):
        AntiVMPipeline.load_from_registry(str(reg.root), use_cape=False, audit=AuditLogger(log))
    assert set(_events(log)) == {"model_integrity_failure"}


def test_cli_access_rules(reg, ckpt_bytes, monkeypatch, capsys):
    monkeypatch.setenv("ANTIVM_ROLE", "analyst")
    assert registry_cli(["--registry", str(reg.root), "publish", str(ckpt_bytes)]) == 3
    monkeypatch.setenv("ANTIVM_ROLE", "ml_engineer")
    assert registry_cli(["--registry", str(reg.root), "publish", str(ckpt_bytes)]) == 0
    assert registry_cli(["--registry", str(reg.root), "publish", str(ckpt_bytes)]) == 0
    assert registry_cli(["--registry", str(reg.root), "activate", "v000001"]) == 3     # not an admin
    monkeypatch.setenv("ANTIVM_ROLE", "administrator")
    assert registry_cli(["--registry", str(reg.root), "list"]) == 0
    assert registry_cli(["--registry", str(reg.root), "activate", "v000001", "--reason", "rollback"]) == 0
    assert reg.current()["version"] == "v000001"
    # revoke needs П-3: management network + MFA
    assert registry_cli(["--registry", str(reg.root), "revoke", "v000002", "--reason", "x"]) == 3
    monkeypatch.setenv("ANTIVM_MGMT_NETWORK", "1")
    monkeypatch.setenv("ANTIVM_MFA_VERIFIED", "1")
    assert registry_cli(["--registry", str(reg.root), "revoke", "v000002", "--reason", "x"]) == 0
    events = _events(__import__("pathlib").Path(os.environ["ANTIVM_AUDIT_LOG"]))
    for e in ("model_published", "model_activated", "model_revoked"):
        assert e in events
