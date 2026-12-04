"""
ЛР 6 — the pipeline end to end with a fake CAPE: degraded verdicts instead of
failures, fail closed when nothing is left, audit trail of every availability event,
resuming an interrupted analysis, and the CLI exit code for "service unavailable".
"""

import json

import pytest

torch = pytest.importorskip("torch")

from config import (  # noqa: E402
    DROPOUT, MAX_SEQUENCE_LEN, TABULAR_HIDDEN_DIM, TRANSFORMER_D_MODEL,
    TRANSFORMER_FFN_DIM, TRANSFORMER_LAYERS, TRANSFORMER_NHEAD,
)
from fake_cape import FakeCape  # noqa: E402  tests/fake_cape.py
from models.detector import APIVocabulary, HybridAntiVMDetector  # noqa: E402
from models.train import FeatureExtractor  # noqa: E402
from pipeline import AntiVMPipeline  # noqa: E402
from resilience.cape_failover import CapeCluster, CapeUnavailable  # noqa: E402
from resilience.jobs import JobJournal  # noqa: E402
from resilience.retry import RetryPolicy  # noqa: E402
from security.audit import AuditError, AuditLogger, verify_log  # noqa: E402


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
def cape(synthetic_samples):
    nodes = [FakeCape(synthetic_samples[0]["reports"], name=f"n{i}") for i in range(2)]
    yield nodes
    for n in nodes:
        n.stop()


@pytest.fixture
def sample(tmp_path, pe_bytes):
    p = tmp_path / "sample.exe"
    p.write_bytes(pe_bytes)
    return p


def _pipe(parts, tmp_path, nodes, log=None, journal=True):
    model, vocab, names = parts
    audit = AuditLogger(log or tmp_path / "audit.jsonl")
    p = AntiVMPipeline(model, vocab, names, use_cape=False, audit=audit)
    p.cape = CapeCluster([n.url for n in nodes], token="", state_dir=tmp_path / "state", poll_interval=0.01,
                         retry=RetryPolicy(max_attempts=3, base_delay=0.01, max_delay=0.02, deadline_s=5),
                         timeout_s=10, on_event=p._availability_event)
    p.journal = JobJournal(tmp_path / "state" / "jobs", allowed_endpoints=p.cape.urls) if journal else None
    return p


def _events(path):
    return [json.loads(line)["event"] for line in path.read_text().splitlines()]


def test_full_verdict_through_the_cluster(parts, tmp_path, cape, sample):
    v = _pipe(parts, tmp_path, cape).analyze(sample)
    assert not v.degraded and v.verdict in ("ANTI_VM_DETECTED", "BENIGN", "UNCERTAIN")
    assert verify_log(tmp_path / "audit.jsonl")[0]


def test_primary_down_still_gives_a_full_verdict(parts, tmp_path, cape, sample):
    cape[0].stop()
    v = _pipe(parts, tmp_path, cape).analyze(sample)
    assert not v.degraded
    assert any("standby node" in w for w in v.warnings)
    ev = _events(tmp_path / "audit.jsonl")
    assert "circuit_opened" in ev and "cape_failover" in ev and ev[-1] == "analysis_completed"


def test_lost_environment_gives_a_degraded_verdict(parts, tmp_path, cape, sample):
    """ЛР 2 raised CapeError here, although its own plan said: degraded verdict."""
    for n in cape:
        n.env_failures = {"env_baremetal_mimic": 9}
    v = _pipe(parts, tmp_path, cape).analyze(sample)
    assert v.degraded
    assert any("env_baremetal_mimic" in w and "unavailable" in w for w in v.warnings)
    assert "environment_failed" in _events(tmp_path / "audit.jsonl")


def test_no_cape_at_all_fails_closed_and_is_audited(parts, tmp_path, cape, sample):
    for n in cape:
        n.stop()
    with pytest.raises(CapeUnavailable):
        _pipe(parts, tmp_path, cape).analyze(sample)
    log = tmp_path / "audit.jsonl"
    ev = _events(log)
    assert ev[-1] == "analysis_failed" and "analysis_completed" not in ev
    rec = json.loads(log.read_text().splitlines()[-1])
    assert set(rec["details"]["failures"]) == {"env_vanilla", "env_hardened", "env_baremetal_mimic"}


def test_audit_failure_keeps_the_job_for_resuming(parts, tmp_path, cape, sample):
    """Fail closed (no verdict) — but the sandbox results are not thrown away."""
    class DiskFullAtVerdict(AuditLogger):                          # log fills up during the analysis
        def write(self, event, **kw):
            if event == "analysis_completed":
                raise AuditError("free space below the critical threshold")
            return super().write(event, **kw)

    p = _pipe(parts, tmp_path, cape)
    p.audit = DiskFullAtVerdict(tmp_path / "audit.jsonl")
    with pytest.raises(AuditError):
        p.analyze(sample)
    submitted = sum(cape[0].submissions.values())
    p2 = _pipe(parts, tmp_path, cape, log=tmp_path / "audit2.jsonl")
    v = p2.analyze(sample)
    assert sum(cape[0].submissions.values()) == submitted          # no second sandbox run
    assert any("resumed" in w for w in v.warnings)
    assert "job_resumed" in _events(tmp_path / "audit2.jsonl")


def test_offline_mode_unchanged(parts, tmp_path, synthetic_samples):
    model, vocab, names = parts
    p = AntiVMPipeline(model, vocab, names, use_cape=False, audit=AuditLogger(tmp_path / "a.jsonl"))
    s = synthetic_samples[1]
    v = p.analyze_from_reports(s["sha256"], s["reports"])
    assert v.model_version is None and not v.model_rolled_back and p.journal is None
