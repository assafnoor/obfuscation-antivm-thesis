import csv
import json
from pathlib import Path

import numpy as np
import pytest
import torch

from log_sequence_dl.data import (
    build_vocab, encode_sessions, load_sessions, sessionize_records, _words,
)
from log_sequence_dl.synthetic import generate
from log_sequence_dl.models import (
    DeepLogLSTM, LogAnomalyLSTM, LogBERT,
    PLELogGRUAttention, LogRobustBiLSTMAttention, CNNSequenceClassifier,
)
from log_sequence_dl.engine import run_benchmark, _best_f1_threshold, _stratified_seed_mask
from log_sequence_dl.cli import _verify_synthetic_chain

def test_sessionization_preserves_order_inside_correlation_id():
    records = [
        {"ts": "2026-02-01T10:00:02Z", "seq": 2, "cid": "run-1", "actor": "a", "host": "h", "event": "analysis_completed"},
        {"ts": "2026-02-01T10:00:01Z", "seq": 1, "cid": "run-1", "actor": "a", "host": "h", "event": "sample_submitted"},
        {"ts": "2026-02-01T10:01:00Z", "seq": 3, "cid": "run-2", "actor": "a", "host": "h", "event": "access_granted"},
        {"ts": "2026-02-01T10:01:02Z", "seq": 4, "cid": "run-2", "actor": "a", "host": "h", "event": "sample_submitted"},
    ]
    sessions = sessionize_records(records)
    assert len(sessions) == 2
    assert sessions[0]["events"] == ["sample_submitted", "analysis_completed"]
    assert sessions[1]["events"] == ["access_granted", "sample_submitted"]

def test_vocabulary_covers_registered_events_and_semantics():
    from security.audit_events import CATALOGUE
    from log_sequence_dl.data import _words
    assert "доступ" in _words(CATALOGUE["access_granted"].description)
    vocab = build_vocab()
    assert set(CATALOGUE).issubset(vocab["event_to_id"])
    assert vocab["vocab_size"] == len(CATALOGUE) + 3
    assert len(vocab["description_ids"]) == vocab["vocab_size"]
    assert vocab["word_vocab_size"] > 2
    assert "доступ" in vocab["word_to_id"]

def test_synthetic_sessions_are_separate_from_event_label_records(tmp_path):
    result = generate(tmp_path, normal_sessions=60, anomaly_sessions=36, seed=7)
    assert result["sessions"] == 96
    assert result["label_counts"] == {"0": 60, "1": 36}
    _verify_synthetic_chain(result["log"])
    labels = list(csv.DictReader(Path(result["labels"]).open(encoding="utf-8")))
    assert len(labels) == 96
    first_event = json.loads(Path(result["log"]).read_text(encoding="utf-8").splitlines()[0])
    assert "label" not in first_event

def test_all_model_families_return_expected_shapes():
    vocab = build_vocab()
    x = torch.tensor([
        [vocab["event_to_id"]["access_granted"], vocab["event_to_id"]["sample_submitted"], vocab["event_to_id"]["analysis_completed"], 0],
        [vocab["event_to_id"]["log_rotated"], vocab["event_to_id"]["log_continued"], vocab["event_to_id"]["audit_verified"], 0],
    ], dtype=torch.long)
    desc = vocab["description_ids"]
    assert DeepLogLSTM(vocab["vocab_size"])(x).shape == (2, 4, vocab["vocab_size"])
    assert LogAnomalyLSTM(vocab["vocab_size"], desc, vocab["word_vocab_size"])(x).shape == (2, 4, vocab["vocab_size"])
    logits, _ = LogBERT(vocab["vocab_size"], max_length=4)(x)
    assert logits.shape == (2, 4, vocab["vocab_size"])
    ple, _ = PLELogGRUAttention(desc, vocab["word_vocab_size"])(x)
    robust, _ = LogRobustBiLSTMAttention(desc, vocab["word_vocab_size"])(x)
    cnn = CNNSequenceClassifier(vocab["vocab_size"])(x)
    assert ple.shape == robust.shape == cnn.shape == (2, 2)

def test_end_to_end_six_model_benchmark(tmp_path):
    generated = tmp_path / "source"
    result = generate(generated, normal_sessions=80, anomaly_sessions=24, seed=19)
    sessions = load_sessions(result["log"], result["labels"])
    vocab = build_vocab()
    encoded = encode_sessions(sessions, vocab, max_length=32)
    report = run_benchmark(
        encoded, vocab, tmp_path / "benchmark",
        epochs=1, batch_size=16, test_size=0.25,
        contamination=0.05, seed=5, device_name="cpu", max_length=32,
    )
    expected = {
        "deeplog", "loganomaly", "logbert", "plelog_gru_attention",
        "logrobust_bilstm_attention", "cnn_sequence",
    }
    assert set(report["results"]) == expected
    assert Path(report["predictions_csv"]).exists()
    assert all("f1" in report["results"][name] for name in expected)
    assert report["unsupervised_fit_normal_sessions"] >= 20
    assert report["normal_threshold_calibration_sessions"] >= 5
    assert all((tmp_path / "benchmark" / "models" / f"{name}.pt").exists()
               for name in expected)


def test_generated_session_timestamps_match_ordered_event_stream(tmp_path):
    result = generate(tmp_path, normal_sessions=40, anomaly_sessions=24, seed=23)
    sessions = load_sessions(result["log"], result["labels"])
    assert len(sessions) == 64
    for session in sessions:
        parsed = [item for item in session["timestamps"]]
        assert parsed == sorted(parsed)


def test_validation_threshold_calibration_and_stratified_plelog_seed():
    threshold, metrics = _best_f1_threshold(
        [0, 0, 0, 1, 1],
        [0.10, 0.25, 0.70, 0.71, 0.90],
    )
    assert 0.70 < threshold <= 0.71
    assert metrics["validation_f1"] == 1.0

    mask = _stratified_seed_mask(
        np.asarray([0] * 20 + [1] * 10), fraction=0.30, seed=41
    )
    assert mask.sum() == 9
    assert mask[:20].sum() >= 1
    assert mask[20:].sum() >= 1


def test_correlation_id_keeps_a_distributed_operation_in_one_sequence():
    records = [
        {"ts": "2026-02-01T10:00:01Z", "seq": 1, "log_id": "stream-1",
         "cid": "distributed-1", "actor": "api", "host": "node-a",
         "event": "access_granted"},
        {"ts": "2026-02-01T10:00:02Z", "seq": 2, "log_id": "stream-1",
         "cid": "distributed-1", "actor": "worker", "host": "node-b",
         "event": "analysis_completed"},
    ]
    sessions = sessionize_records(records)
    assert len(sessions) == 1
    assert sessions[0]["events"] == ["access_granted", "analysis_completed"]
    assert sessions[0]["actors"] == ["api", "worker"]
    assert sessions[0]["hosts"] == ["node-a", "node-b"]


def test_threshold_calibration_avoids_extreme_all_positive_boundary():
    threshold, calibration = _best_f1_threshold(
        [0, 0, 0, 1, 1],
        [0.10, 0.25, 0.70, 0.71, 0.90],
    )
    assert 0.70 < threshold < 0.71
    assert calibration["validation_f1"] == 1.0
    assert calibration["validation_predicted_positive_rate"] == 0.4
    assert calibration["degenerate_validation_prediction"] is False


def test_context_mismatch_uses_registered_but_out_of_context_events():
    import random
    from security.audit_events import CATALOGUE
    from log_sequence_dl.synthetic import _mutate
    base = ["access_granted", "sample_submitted", "analysis_completed"]
    mutated = _mutate(base, "context_mismatch", random.Random(12))
    assert len(mutated) == len(base) + 1
    assert all(event in CATALOGUE for event in mutated)


def test_logrobust_bilstm_is_invariant_to_batch_padding():
    vocab = build_vocab()
    names = [
        "access_granted", "sample_submitted", "analysis_completed",
        "model_loaded", "audit_verified", "backup_created",
    ]
    ids = [vocab["event_to_id"][name] for name in names]
    short = torch.tensor([[ids[0], ids[1], ids[2]]], dtype=torch.long)
    padded_batch = torch.tensor([
        [ids[0], ids[1], ids[2], 0, 0],
        [ids[3], ids[4], ids[5], ids[0], ids[1]],
    ], dtype=torch.long)
    model = LogRobustBiLSTMAttention(
        vocab["description_ids"], vocab["word_vocab_size"]
    ).eval()
    with torch.no_grad():
        alone_logits, _ = model(short)
        batch_logits, batch_attention = model(padded_batch)
    assert torch.allclose(alone_logits[0], batch_logits[0], atol=1e-6)
    assert torch.all(batch_attention[0, 3:] == 0)


def test_semantic_tokenizer_handles_latin_cyrillic_and_numbers():
    assert _words("Access_granted ДОСТУП: ключи-key 42") == [
        "access", "granted", "доступ", "ключи", "key", "42"
    ]


def test_benchmark_integrity_dispatches_for_synthetic_and_real_logs(tmp_path, monkeypatch):
    from log_sequence_dl import cli
    synthetic = generate(tmp_path / "synthetic", normal_sessions=40, anomaly_sessions=20)
    calls = []
    monkeypatch.setattr(cli, "_verify_synthetic_chain", lambda path: calls.append("synthetic"))
    monkeypatch.setattr(cli, "_verify_real_log", lambda path: calls.append("real"))
    cli._verify_benchmark_log(synthetic["log"])
    assert calls == ["synthetic"]

    real_log = tmp_path / "real.jsonl"
    real_log.write_text(json.dumps({
        "ts": "2026-02-01T10:00:00Z", "event": "access_granted",
        "kid": "production-key-1"
    }) + "\n", encoding="utf-8")
    cli._verify_benchmark_log(real_log)
    assert calls == ["synthetic", "real"]
