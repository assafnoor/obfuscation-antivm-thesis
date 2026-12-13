import csv,json
from pathlib import Path
from types import SimpleNamespace
import numpy as np
import pytest
from log_anomaly.features import FEATURES,extract
from log_anomaly.synthetic import generate,TEST_KEY
from log_anomaly.model import fit,PortableIsolationForest
from log_anomaly.pca_model import fit_pca,PortablePCADetector
from log_anomaly.cli import benchmark_cmd

def test_window_aggregation_excludes_identifiers():
    rows=extract([{"ts":"2026-01-01T10:00:00Z","event":"access_denied","actor":"a","host":"h","outcome":"denied","sev":4},
                  {"ts":"2026-01-01T10:01:00Z","event":"access_denied","actor":"a","host":"h","outcome":"denied","sev":4}])
    assert len(rows)==1 and rows[0]["event_count"]==2
    assert "hash" not in FEATURES and "seq" not in FEATURES and "actor" not in FEATURES

def test_generator_creates_separate_labels_and_valid_hmac_chain(tmp_path):
    result=generate(tmp_path,normal=90,anomalies=18,seed=8)
    assert result["label_counts"]=={"0":90,"1":18}
    records=[json.loads(x) for x in Path(tmp_path,"synthetic_audit.jsonl").read_text().splitlines()]
    previous="0"*64
    import hashlib,hmac
    for i,r in enumerate(records,1):
        digest=r.pop("hash")
        assert r["seq"]==i and r["prev"]==previous
        expected=hmac.new(TEST_KEY,json.dumps(r,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode(),hashlib.sha256).hexdigest()
        assert digest==expected
        previous=digest

def test_portable_model_roundtrip(tmp_path):
    rng=np.random.default_rng(7); x=rng.normal(size=(80,len(FEATURES)))
    rows=[dict(zip(FEATURES,map(float,row))) for row in x]
    model=fit(rows,trees=25,seed=3); path=tmp_path/"model.json.gz"; model.save(path)
    loaded=PortableIsolationForest.load(path)
    assert np.allclose(model.score(rows[:8]),loaded.score(rows[:8]),atol=1e-10)

def test_schema_drift_rejected(tmp_path):
    rng=np.random.default_rng(2); rows=[dict(zip(FEATURES,map(float,x))) for x in rng.normal(size=(30,len(FEATURES)))]
    model=fit(rows,trees=20); p=tmp_path/"m.json"; model.save(p)
    data=json.loads(p.read_text()); data["feature_names"][0]="bad"; p.write_text(json.dumps(data))
    with pytest.raises(ValueError): PortableIsolationForest.load(p)


def test_sequence_matrix_pca_roundtrip_and_four_method_benchmark(tmp_path):
    result = generate(tmp_path, normal=90, anomalies=18, seed=13)
    sequence_path = Path(tmp_path, "synthetic_sequences.csv")
    assert sequence_path.exists() and result["sequence_features"] >= 2

    with sequence_path.open(newline="", encoding="utf-8") as handle:
        sequence_rows = list(csv.DictReader(handle))
    names = [name for name in sequence_rows[0] if name.startswith("seq_")]
    baseline = [row for row in sequence_rows if int(row["label"]) == 0]
    detector = fit_pca(baseline, names, contamination=0.05)
    model_path = Path(tmp_path, "pca.json")
    detector.save(model_path)
    loaded = PortablePCADetector.load(model_path)
    assert loaded.components.shape[0] < len(names)
    assert np.allclose(detector.score(sequence_rows[:8]), loaded.score(sequence_rows[:8]))

    report_path = Path(tmp_path, "benchmark.json")
    predictions_path = Path(tmp_path, "predictions.csv")
    benchmark_cmd(SimpleNamespace(
        dataset=str(Path(tmp_path, "synthetic_windows.csv")),
        sequence_dataset=str(sequence_path),
        report_out=str(report_path),
        predictions_out=str(predictions_path),
        contamination=0.05,
        trees=30,
        test_size=0.25,
        variance_retained=0.95,
        seed=42,
    ))
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert set(report["results"]) == {
        "isolation_forest", "one_class_svm",
        "local_outlier_factor", "pca_reconstruction_error",
    }
    assert predictions_path.exists()
    assert report["test_windows"] > 0


def test_generator_keeps_long_baseline_and_anomaly_windows_separate(tmp_path):
    result = generate(tmp_path, normal=180, anomalies=18, seed=21)
    assert result["windows"] == 198
    assert result["label_counts"] == {"0": 180, "1": 18}


def test_unknown_sequence_ngrams_are_counted(tmp_path):
    from log_anomaly.sequences import extract_sequence_windows
    records = [
        {"ts": "2026-01-01T10:00:00Z", "event": "access_granted", "actor": "a", "host": "h"},
        {"ts": "2026-01-01T10:00:01Z", "event": "brand_new_event", "actor": "a", "host": "h"},
    ]
    rows, _ = extract_sequence_windows(
        records, vocabulary=["seq_2::access_granted=>analysis_completed", "seq_unknown_count"]
    )
    assert rows[0]["seq_2::access_granted=>analysis_completed"] == 0
    assert rows[0]["seq_unknown_count"] == 1
