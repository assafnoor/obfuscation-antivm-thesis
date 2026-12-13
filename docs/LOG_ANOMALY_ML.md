# Classic ML anomaly detection for audit logs

This module implements the four methods requested in Laboratory Work 7:
**One-Class SVM, Isolation Forest, Local Outlier Factor (LOF), and PCA**.
It complements the deterministic rules in \`security/audit_monitor.py\`;
it must not replace hash/HMAC chain verification or the existing rules.

## Data pipeline

1. Verify the JSONL audit chain before processing a real audit log.
2. Aggregate records into non-overlapping five-minute windows by actor and host.
3. Build two aligned representations of every window:
   - **Behavioural feature matrix**: event/category counts and rates, failures,
     denials, severity, entropy, event timing, repeated-event runs and role switches.
   - **Sequence-frequency matrix**: counts of consecutive event n-grams
     (default bigrams and trigrams), e.g.
     \`access_granted=>analysis_started\`.
4. Fit detectors using only reviewed normal training windows.
5. Score a held-out set and compare all four methods using the same split.

Hash-chain fields (\`hash\`, \`prev\`, \`seq\`, \`log_id\`), process IDs and
correlation IDs are excluded from behavioural features. Actor and host are
grouping/report metadata only.

## Methods

- **Isolation Forest** operates on the behavioural feature matrix. The portable
  JSON model stores its tree representation and scaler values.
- **One-Class SVM** learns a boundary around normal behavioural windows.
- **LOF** (\`novelty=True\`) compares the local density of unseen windows with
  the density around the normal training observations.
- **PCA** operates on the sequence-frequency matrix. It scales the count matrix,
  fits PCA on normal training windows, reconstructs the input from the retained
  components, and flags large mean-squared reconstruction errors. The PCA model
  stores its vocabulary, scaler and components in JSON.

The benchmark uses a stratified holdout split for reproducible comparison. It
does not use anomaly labels to fit any detector: labels are used only to create
the test metrics. For the PCA vocabulary, sequence columns are constructed
without using labels. The PCA component count is selected to retain the
requested variance (95% by default), subject to the available training rank and
the requirement that dimensionality is actually reduced.

## Run with synthetic data

\`\`\`bash
python -m log_anomaly.cli generate --output-dir data/log_anomaly/generated
\`\`\`

This creates:
- \`synthetic_audit.jsonl\`: synthetic JSONL audit records with a test-only HMAC chain.
- \`synthetic_windows.csv\`: labelled behavioural feature windows.
- \`synthetic_sequences.csv\`: aligned labelled sequence-frequency windows.
- \`manifest.json\`: seed, record/window counts, scenario and label summaries.

Run the unified comparison (all four algorithms use the same test windows):

\`\`\`bash
python -m log_anomaly.cli benchmark \\
  --dataset data/log_anomaly/generated/synthetic_windows.csv \\
  --sequence-dataset data/log_anomaly/generated/synthetic_sequences.csv \\
  --report-out data/log_anomaly/benchmark.json \\
  --predictions-out data/log_anomaly/predictions.csv
\`\`\`

The JSON report contains Precision, Recall, F1, ROC-AUC, Average Precision,
confusion matrices and thresholds for each method. The predictions CSV contains
the per-window score and anomaly decision from all four methods.

## Run against a real audit log

Prepare behavioural features and sequence frequencies separately:

\`\`\`bash
python -m log_anomaly.cli prepare \\
  --log logs/audit.jsonl \\
  --output data/log_anomaly/real_windows.csv

python -m log_anomaly.cli prepare-sequences \\
  --log logs/audit.jsonl \\
  --output data/log_anomaly/real_sequences.csv
\`\`\`

Train deployable Isolation Forest and PCA models on a reviewed normal baseline:

\`\`\`bash
python -m log_anomaly.cli train \\
  --dataset data/log_anomaly/real_windows.csv

python -m log_anomaly.cli train-pca \\
  --dataset data/log_anomaly/real_sequences.csv
\`\`\`

Score subsequent audit logs:

\`\`\`bash
python -m log_anomaly.cli score \\
  --log logs/new_audit.jsonl \\
  --model models/artifacts/log_anomaly/isolation_forest.json.gz \\
  --output data/log_anomaly/isolation_forest_scores.csv

python -m log_anomaly.cli score-pca \\
  --log logs/new_audit.jsonl \\
  --model models/artifacts/log_anomaly/pca_sequences.json \\
  --output data/log_anomaly/pca_scores.csv
\`\`\`

The SVM and LOF implementations are included in the unified labelled
benchmark. Their current comparison path evaluates the held-out windows; the
separately exported online scoring artifacts are Isolation Forest and PCA.

## Integrity and limitations

HMAC verification uses the configured repository audit key provider. The
synthetic generator contains a public test-only key; never use it for production.
Do not bypass integrity verification for production logs. The
\`--skip-integrity-check\` option is intended only for disposable local fixtures.

Synthetic data validates the implementation path, not real-world detection
quality. Injected scenarios may be easier to separate than genuine incidents.
Real evaluation requires privacy-reviewed logs, a manually reviewed normal
baseline, chronological holdout periods, false-positive analysis, and drift
monitoring. A random stratified split is used only for the current synthetic
benchmark; do not present it as a chronological production evaluation.
