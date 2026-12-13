"""CLI for four classical audit-log anomaly detectors."""
import argparse
import csv
import gzip
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.metrics import (
    precision_score, recall_score, f1_score, roc_auc_score,
    average_precision_score, confusion_matrix,
)
from sklearn.model_selection import train_test_split
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import RobustScaler

from log_anomaly.features import FEATURES, META, extract_file, read_jsonl
from log_anomaly.model import fit, PortableIsolationForest
from log_anomaly.pca_model import fit_pca, PortablePCADetector
from log_anomaly.sequences import extract_sequence_file, write_sequence_csv
from log_anomaly.synthetic import generate


def read_csv(path):
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError("CSV has no header")
        rows = list(reader)
        if not rows:
            raise ValueError("empty dataset")
        return rows


def write_csv(path, rows, columns):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def verify_log(path, skip=False):
    if skip:
        return
    from security.audit import verify_chain, keys_from_env
    result = verify_chain(path, keys=keys_from_env())
    if not result.ok:
        raise ValueError("audit log integrity check failed: " +
                         str(getattr(result, "message", "invalid chain")))


def metrics(y_true, prediction, normality_score):
    """All scores passed here use the convention: lower means more anomalous."""
    matrix = confusion_matrix(y_true, prediction, labels=[0, 1])
    result = {
        "precision": float(precision_score(y_true, prediction, zero_division=0)),
        "recall": float(recall_score(y_true, prediction, zero_division=0)),
        "f1": float(f1_score(y_true, prediction, zero_division=0)),
        "confusion_matrix": {
            "tn": int(matrix[0, 0]), "fp": int(matrix[0, 1]),
            "fn": int(matrix[1, 0]), "tp": int(matrix[1, 1]),
        },
    }
    if len(np.unique(y_true)) == 2:
        result["roc_auc"] = float(roc_auc_score(y_true, -normality_score))
        result["average_precision"] = float(
            average_precision_score(y_true, -normality_score)
        )
    return result


def _window_key(row):
    return (row["window_start"], row["actor"], row["host"])


def train_cmd(args):
    rows = read_csv(args.dataset)
    labelled = "label" in rows[0]
    if labelled:
        labels = np.asarray([int(row["label"]) for row in rows], dtype=np.int8)
        if set(np.unique(labels)) - {0, 1} or min(np.bincount(labels, minlength=2)) < 2:
            raise ValueError("labels must include both 0 and 1")
        train_idx, test_idx = train_test_split(
            np.arange(len(rows)), test_size=args.test_size,
            random_state=args.seed, stratify=labels,
        )
        baseline = [rows[i] for i in train_idx if labels[i] == 0]
        if len(baseline) < 20:
            raise ValueError("need >=20 normal training windows")
        model = fit(baseline, args.contamination, args.trees, args.seed)
        test_rows = [rows[i] for i in test_idx]
        scores = model.score(test_rows)
        report = metrics(labels[test_idx], (scores < model.threshold).astype(int), scores)
        report.update(test_windows=len(test_idx), test_anomalies=int(labels[test_idx].sum()))
    else:
        model = fit(rows, args.contamination, args.trees, args.seed)
        report = None
    model.metadata.update(
        dataset=args.dataset, labelled_evaluation=labelled,
        training_mode="normal_only_holdout" if labelled else "baseline_assumed_normal",
    )
    model.save(args.model_out)
    result = {
        "algorithm": "IsolationForest", "model": args.model_out,
        "training_windows": model.metadata["training_windows"],
        "threshold": model.threshold, "metrics": report,
        "warning": "Synthetic metrics are not real-world performance.",
    }
    Path(args.report_out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.report_out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


def train_pca_cmd(args):
    rows = read_csv(args.dataset)
    feature_names = [name for name in rows[0] if name.startswith("seq_")]
    if len(feature_names) < 2:
        raise ValueError("sequence dataset must contain at least two seq_* columns")
    baseline = [row for row in rows if "label" not in row or int(row["label"]) == 0]
    detector = fit_pca(
        baseline, feature_names, contamination=args.contamination,
        variance_retained=args.variance_retained,
    )
    detector.metadata.update(dataset=args.dataset, training_mode="normal_only")
    detector.save(args.model_out)
    result = {
        "algorithm": "PCA_Reconstruction_Error", "model": args.model_out,
        "training_windows": len(baseline),
        "input_features": len(feature_names),
        "components": int(detector.components.shape[0]),
        "threshold": detector.threshold,
        "warning": "Synthetic metrics are not real-world performance.",
    }
    Path(args.report_out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.report_out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


def benchmark_cmd(args):
    feature_rows = read_csv(args.dataset)
    if "label" not in feature_rows[0]:
        raise ValueError("benchmark requires labelled feature windows")
    sequence_path = args.sequence_dataset or str(
        Path(args.dataset).with_name("synthetic_sequences.csv")
    )
    sequence_rows = read_csv(sequence_path)
    sequence_features = [name for name in sequence_rows[0] if name.startswith("seq_")]
    if len(sequence_features) < 2:
        raise ValueError("sequence dataset needs at least two seq_* columns")
    sequence_map = {}
    for row in sequence_rows:
        key = _window_key(row)
        if key in sequence_map:
            raise ValueError("duplicate window in sequence dataset: " + repr(key))
        sequence_map[key] = row
    if len(sequence_map) != len(feature_rows):
        raise ValueError("feature and sequence datasets have different window counts")

    labels = np.asarray([int(row["label"]) for row in feature_rows], dtype=np.int8)
    if set(np.unique(labels)) - {0, 1} or min(np.bincount(labels, minlength=2)) < 2:
        raise ValueError("benchmark labels must contain both classes")
    keys = [_window_key(row) for row in feature_rows]
    if any(key not in sequence_map for key in keys):
        raise ValueError("feature and sequence windows do not align by actor/host/time")
    aligned_sequences = [sequence_map[key] for key in keys]

    train_idx, test_idx = train_test_split(
        np.arange(len(feature_rows)), test_size=args.test_size,
        random_state=args.seed, stratify=labels,
    )
    baseline_idx = [i for i in train_idx if labels[i] == 0]
    if len(baseline_idx) < 20:
        raise ValueError("need >=20 normal training windows")
    baseline = [feature_rows[i] for i in baseline_idx]
    test_rows = [feature_rows[i] for i in test_idx]
    y_test = labels[test_idx]

    # Isolation Forest
    forest = fit(baseline, args.contamination, args.trees, args.seed)
    forest_scores = forest.score(test_rows)
    forest_pred = (forest_scores < forest.threshold).astype(int)

    # Shared robust scaling for LOF and One-Class SVM.
    x_train = np.asarray([[float(row.get(name, 0)) for name in FEATURES]
                          for row in baseline], dtype=float)
    x_test = np.asarray([[float(row.get(name, 0)) for name in FEATURES]
                         for row in test_rows], dtype=float)
    if not np.all(np.isfinite(x_train)) or not np.all(np.isfinite(x_test)):
        raise ValueError("feature matrix contains non-finite values")
    scaler = RobustScaler(quantile_range=(10, 90)).fit(x_train)
    x_train_scaled = scaler.transform(x_train)
    x_test_scaled = scaler.transform(x_test)

    # Local Outlier Factor in novelty mode scores unseen windows.
    lof = LocalOutlierFactor(
        n_neighbors=min(20, len(baseline) - 1), novelty=True
    ).fit(x_train_scaled)
    lof_train = lof.score_samples(x_train_scaled)
    lof_scores = lof.score_samples(x_test_scaled)
    lof_threshold = float(np.quantile(lof_train, args.contamination))
    lof_pred = (lof_scores < lof_threshold).astype(int)

    # One-Class SVM learns the normal region; its lower decision scores are atypical.
    svm = OneClassSVM(nu=args.contamination, kernel="rbf", gamma="scale").fit(
        x_train_scaled
    )
    svm_train = svm.decision_function(x_train_scaled).ravel()
    svm_scores = svm.decision_function(x_test_scaled).ravel()
    svm_threshold = float(np.quantile(svm_train, args.contamination))
    svm_pred = (svm_scores < svm_threshold).astype(int)

    # PCA is fitted only on normal training windows of the sequence-frequency matrix.
    sequence_train = [aligned_sequences[i] for i in baseline_idx]
    sequence_test = [aligned_sequences[i] for i in test_idx]
    pca = fit_pca(
        sequence_train, sequence_features,
        contamination=args.contamination,
        variance_retained=args.variance_retained,
    )
    pca_errors = pca.score(sequence_test)
    pca_pred = (pca_errors > pca.threshold).astype(int)

    results = {
        "isolation_forest": metrics(y_test, forest_pred, forest_scores),
        "one_class_svm": metrics(y_test, svm_pred, svm_scores),
        "local_outlier_factor": metrics(y_test, lof_pred, lof_scores),
        "pca_reconstruction_error": metrics(y_test, pca_pred, -pca_errors),
    }
    predictions = []
    for pos, index in enumerate(test_idx):
        row = feature_rows[index]
        predictions.append({
            "window_start": row["window_start"], "actor": row["actor"],
            "host": row["host"], "label": int(labels[index]),
            "isolation_forest_score": float(forest_scores[pos]),
            "isolation_forest_anomaly": int(forest_pred[pos]),
            "one_class_svm_score": float(svm_scores[pos]),
            "one_class_svm_anomaly": int(svm_pred[pos]),
            "lof_score": float(lof_scores[pos]),
            "lof_anomaly": int(lof_pred[pos]),
            "pca_reconstruction_error": float(pca_errors[pos]),
            "pca_anomaly": int(pca_pred[pos]),
        })
    prediction_columns = list(predictions[0])
    write_csv(args.predictions_out, predictions, prediction_columns)

    report = {
        "dataset": args.dataset, "sequence_dataset": sequence_path,
        "training_normal_windows": len(baseline_idx),
        "test_windows": len(test_idx), "test_anomalies": int(y_test.sum()),
        "sequence_features": len(sequence_features),
        "pca_components": int(pca.components.shape[0]),
        "thresholds": {
            "isolation_forest": forest.threshold,
            "one_class_svm": svm_threshold,
            "local_outlier_factor": lof_threshold,
            "pca_reconstruction_error": pca.threshold,
        },
        "results": results, "predictions_csv": args.predictions_out,
        "warning": "Synthetic benchmark only; do not report these metrics as real-world accuracy.",
    }
    Path(args.report_out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.report_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


def main():
    parser = argparse.ArgumentParser(
        description="Detect audit-log anomalies with four classical ML methods."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    gen = sub.add_parser("generate", help="generate synthetic audit and sequence datasets")
    gen.add_argument("--output-dir", default="data/log_anomaly/generated")
    gen.add_argument("--normal-windows", type=int, default=300)
    gen.add_argument("--anomaly-windows", type=int, default=30)
    gen.add_argument("--seed", type=int, default=42)

    prepare = sub.add_parser("prepare", help="extract behavioural features from a verified audit log")
    prepare.add_argument("--log", required=True)
    prepare.add_argument("--output", required=True)
    prepare.add_argument("--window-minutes", type=int, default=5)
    prepare.add_argument("--utc-offset-hours", type=int, default=3)
    prepare.add_argument("--skip-integrity-check", action="store_true")

    prepare_seq = sub.add_parser("prepare-sequences", help="build sequence-frequency matrix")
    prepare_seq.add_argument("--log", required=True)
    prepare_seq.add_argument("--output", required=True)
    prepare_seq.add_argument("--window-minutes", type=int, default=5)
    prepare_seq.add_argument("--min-n", type=int, default=2)
    prepare_seq.add_argument("--max-n", type=int, default=3)
    prepare_seq.add_argument("--max-features", type=int, default=256)
    prepare_seq.add_argument("--skip-integrity-check", action="store_true")

    train = sub.add_parser("train", help="train the Isolation Forest model")
    train.add_argument("--dataset", required=True)
    train.add_argument("--model-out", default="models/artifacts/log_anomaly/isolation_forest.json.gz")
    train.add_argument("--report-out", default="data/log_anomaly/training_report.json")
    train.add_argument("--contamination", type=float, default=0.02)
    train.add_argument("--trees", type=int, default=120)
    train.add_argument("--test-size", type=float, default=0.25)
    train.add_argument("--seed", type=int, default=42)

    train_pca = sub.add_parser("train-pca", help="train portable PCA on normal sequence windows")
    train_pca.add_argument("--dataset", required=True)
    train_pca.add_argument("--model-out", default="models/artifacts/log_anomaly/pca_sequences.json")
    train_pca.add_argument("--report-out", default="data/log_anomaly/pca_training_report.json")
    train_pca.add_argument("--contamination", type=float, default=0.02)
    train_pca.add_argument("--variance-retained", type=float, default=0.95)

    benchmark = sub.add_parser("benchmark", help="compare all four methods on one holdout split")
    benchmark.add_argument("--dataset", required=True)
    benchmark.add_argument("--sequence-dataset", default=None)
    benchmark.add_argument("--report-out", default="data/log_anomaly/benchmark.json")
    benchmark.add_argument("--predictions-out", default="data/log_anomaly/predictions.csv")
    benchmark.add_argument("--contamination", type=float, default=0.05)
    benchmark.add_argument("--trees", type=int, default=120)
    benchmark.add_argument("--test-size", type=float, default=0.25)
    benchmark.add_argument("--variance-retained", type=float, default=0.95)
    benchmark.add_argument("--seed", type=int, default=42)

    score = sub.add_parser("score", help="score a verified audit log with Isolation Forest")
    score.add_argument("--log", required=True)
    score.add_argument("--model", required=True)
    score.add_argument("--output", required=True)
    score.add_argument("--window-minutes", type=int, default=5)
    score.add_argument("--utc-offset-hours", type=int, default=3)
    score.add_argument("--skip-integrity-check", action="store_true")

    score_pca = sub.add_parser("score-pca", help="score event sequences with a saved PCA detector")
    score_pca.add_argument("--log", required=True)
    score_pca.add_argument("--model", required=True)
    score_pca.add_argument("--output", required=True)
    score_pca.add_argument("--window-minutes", type=int, default=5)
    score_pca.add_argument("--skip-integrity-check", action="store_true")

    args = parser.parse_args()
    if args.cmd == "generate":
        print(json.dumps(generate(
            args.output_dir, args.normal_windows, args.anomaly_windows, args.seed
        ), indent=2))
    elif args.cmd == "train":
        train_cmd(args)
    elif args.cmd == "train-pca":
        train_pca_cmd(args)
    elif args.cmd == "benchmark":
        benchmark_cmd(args)
    elif args.cmd in ("prepare", "score"):
        verify_log(args.log, args.skip_integrity_check)
        rows = extract_file(
            args.log, window_minutes=args.window_minutes,
            utc_offset_hours=args.utc_offset_hours,
        )
        if args.cmd == "prepare":
            write_csv(args.output, rows, [*META, *FEATURES])
        else:
            model = PortableIsolationForest.load(args.model)
            scores = model.score(rows)
            out = [{
                "window_start": row["window_start"], "actor": row["actor"],
                "host": row["host"], "score": float(value),
                "is_anomaly": bool(value < model.threshold),
            } for row, value in zip(rows, scores)]
            write_csv(args.output, out, ["window_start", "actor", "host", "score", "is_anomaly"])
        print(json.dumps({"windows": len(rows), "output": args.output}))
    elif args.cmd == "prepare-sequences":
        verify_log(args.log, args.skip_integrity_check)
        rows, names = extract_sequence_file(
            args.log, window_minutes=args.window_minutes,
            min_n=args.min_n, max_n=args.max_n, max_features=args.max_features,
        )
        write_sequence_csv(args.output, rows, names)
        print(json.dumps({"windows": len(rows), "sequence_features": len(names), "output": args.output}))
    elif args.cmd == "score-pca":
        verify_log(args.log, args.skip_integrity_check)
        model = PortablePCADetector.load(args.model)
        rows, _ = extract_sequence_file(
            args.log, window_minutes=args.window_minutes,
            vocabulary=model.feature_names,
        )
        errors = model.score(rows)
        output = [{
            "window_start": row["window_start"], "actor": row["actor"],
            "host": row["host"], "reconstruction_error": float(error),
            "is_anomaly": bool(error > model.threshold),
        } for row, error in zip(rows, errors)]
        write_csv(args.output, output, [
            "window_start", "actor", "host", "reconstruction_error", "is_anomaly"
        ])
        print(json.dumps({"windows": len(rows), "output": args.output}))
    else:
        parser.error("unsupported command")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as error:
        print("ERROR:", error, file=sys.stderr)
        raise SystemExit(2)
