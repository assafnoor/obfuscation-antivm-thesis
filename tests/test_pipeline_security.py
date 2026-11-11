"""
End-to-end security behaviour of AntiVMPipeline (ЛР 2: Г4, Г5, audit,
fault tolerance). Uses an untrained model — we test the controls, not accuracy.
"""

import json

import pytest

torch = pytest.importorskip("torch")

from config import (  # noqa: E402
    DROPOUT, MAX_SEQUENCE_LEN, TABULAR_HIDDEN_DIM, TRANSFORMER_D_MODEL,
    TRANSFORMER_FFN_DIM, TRANSFORMER_LAYERS, TRANSFORMER_NHEAD,
)
from models.detector import APIVocabulary, HybridAntiVMDetector  # noqa: E402
from models.train import FeatureExtractor  # noqa: E402
from pipeline import AntiVMPipeline  # noqa: E402
from security.audit import AuditError, AuditLogger, verify_log  # noqa: E402
from security.model_integrity import IntegrityError, write_manifest  # noqa: E402
from security.report_sanitizer import ReportValidationError  # noqa: E402


@pytest.fixture(scope="module")
def parts(synthetic_samples):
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
    return model, vocab, list(ext.tabular_feature_names)


@pytest.fixture
def pipe(parts, tmp_path):
    model, vocab, names = parts
    return AntiVMPipeline(model, vocab, names, use_cape=False, audit=AuditLogger(tmp_path / "audit.jsonl"))


def _events(path):
    return [json.loads(line)["event"] for line in path.read_text().splitlines()]


def test_complete_reports(pipe, synthetic_samples, tmp_path):
    s = synthetic_samples[0]
    v = pipe.analyze_from_reports(s["sha256"], s["reports"])
    assert v.degraded is False and v.warnings == []
    assert "analysis_completed" in _events(tmp_path / "audit.jsonl")
    assert verify_log(tmp_path / "audit.jsonl")[0]


def test_missing_environment_is_flagged(pipe, synthetic_samples):
    s = synthetic_samples[0]
    v = pipe.analyze_from_reports(s["sha256"], {"env_vanilla": s["reports"]["env_vanilla"]})
    assert v.degraded is True
    assert "env_hardened" in v.warnings[0] and '"degraded": true' in v.to_json()


def test_malformed_report_is_sanitized_and_audited(pipe, synthetic_samples, tmp_path):
    s = synthetic_samples[1]
    reports = json.loads(json.dumps(s["reports"]))
    reports["env_vanilla"]["behavior"]["processes"].append("garbage")
    reports["../../etc/passwd"] = {}
    v = pipe.analyze_from_reports(s["sha256"], reports)
    assert any("report sanitized" in w for w in v.warnings)
    assert "report_sanitized" in _events(tmp_path / "audit.jsonl")


def test_no_usable_reports(pipe):
    with pytest.raises(ReportValidationError):
        pipe.analyze_from_reports("x", {"label": {}, "env_vanilla": "not a dict"})
    with pytest.raises(ReportValidationError):
        pipe.analyze_from_reports("x", {})


def test_fail_closed_without_audit(parts, synthetic_samples, tmp_path):
    model, vocab, names = parts
    broken = tmp_path / "audit_dir"
    broken.mkdir()
    p = AntiVMPipeline(model, vocab, names, use_cape=False, audit=AuditLogger(broken))
    s = synthetic_samples[0]
    with pytest.raises(AuditError):
        p.analyze_from_reports(s["sha256"], s["reports"])


def _save_ckpt(parts, path, names=None):
    model, vocab, feature_names = parts
    torch.save({"epoch": 1, "model": model.state_dict(), "val_auc": 0.9,
                "vocab": vocab.api_to_idx, "feature_names": names or feature_names}, path)


def test_load_verified_checkpoint(parts, tmp_path, synthetic_samples):
    ck = tmp_path / "best_model.pt"
    _save_ckpt(parts, ck)
    write_manifest(ck)
    audit = AuditLogger(tmp_path / "audit.jsonl")
    p = AntiVMPipeline.load(str(ck), feature_names_path=None, use_cape=False, audit=audit)
    assert p.feature_names == parts[2]
    events = _events(tmp_path / "audit.jsonl")
    assert events[:2] == ["access_granted", "model_loaded"]
    s = synthetic_samples[2]
    p.analyze_from_reports(s["sha256"], s["reports"])


def test_load_rejects_tampered_checkpoint(parts, tmp_path):
    ck = tmp_path / "best_model.pt"
    _save_ckpt(parts, ck)
    write_manifest(ck)
    ck.write_bytes(ck.read_bytes() + b"\x00")
    audit = AuditLogger(tmp_path / "audit.jsonl")
    with pytest.raises(IntegrityError):
        AntiVMPipeline.load(str(ck), use_cape=False, audit=audit)
    assert _events(tmp_path / "audit.jsonl") == ["model_integrity_failure"]


def test_load_rejects_mismatched_feature_file(parts, tmp_path):
    ck = tmp_path / "best_model.pt"
    _save_ckpt(parts, ck)
    write_manifest(ck)
    names_file = tmp_path / "feature_names.json"
    names_file.write_text(json.dumps(list(reversed(parts[2]))))
    with pytest.raises(IntegrityError, match="does not match"):
        AntiVMPipeline.load(str(ck), str(names_file), use_cape=False, audit=AuditLogger(tmp_path / "a.jsonl"))
