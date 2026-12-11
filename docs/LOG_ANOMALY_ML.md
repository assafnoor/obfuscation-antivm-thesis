# Classic ML anomaly detection for audit logs

This module is an unsupervised behavioural companion to the deterministic
rules in `security/audit_monitor.py`. It must not replace the audit hash/HMAC
verification or existing rules.

## Pipeline

1. Verify the JSONL audit chain.
2. Aggregate records into non-overlapping five-minute windows by actor and host.
3. Extract counts, category/event frequencies, failure/denial rates, severity,
   event entropy, repeated-event runs, role switches, event timing and off-hour
   activity.
4. Fit Isolation Forest only on a reviewed normal baseline.
5. Score later windows and review the alerts. The model uses a portable JSON
   tree representation; inference does not deserialize pickle/joblib files.

Hash-chain fields (`hash`, `prev`, `seq`, `log_id`), process IDs, correlation
IDs, actor names and host names are excluded from the feature matrix. Actor and
host are grouping/report metadata only.

## Run

```bash
python -m log_anomaly.cli generate --output-dir data/log_anomaly/generated
python -m log_anomaly.cli train --dataset data/log_anomaly/generated/synthetic_windows.csv
python -m log_anomaly.cli benchmark --dataset data/log_anomaly/generated/synthetic_windows.csv
python -m log_anomaly.cli prepare --log logs/audit.jsonl --output data/log_anomaly/baseline.csv
python -m log_anomaly.cli score --log logs/audit.jsonl --model models/artifacts/log_anomaly/isolation_forest.json.gz --output data/log_anomaly/scores.csv
pytest tests/test_log_anomaly.py -q
```

HMAC verification uses the configured repository audit key provider. The
synthetic generator contains a public test-only key; never use it for production.
`--skip-integrity-check` is only for disposable test fixtures.

## Algorithms and evaluation

Isolation Forest is the reference model. The benchmark also compares Local
Outlier Factor (`novelty=True`) and One-Class SVM on the same split. Labelled
synthetic examples use labels for held-out evaluation only; training excludes
anomalous rows. Metrics include precision, recall, F1, ROC-AUC, average
precision and confusion matrix.

Synthetic data validates wiring, not real-world detection quality. The
scenarios are intentionally injected and easier to distinguish than real
incidents. Production evaluation needs verified, privacy-reviewed logs,
chronological splits, false-positive review and drift monitoring. Contamination
is a baseline threshold quantile, not a claim about actual incident prevalence.
