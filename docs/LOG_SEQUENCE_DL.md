# Laboratory Work 8 — Deep learning and sequence analysis for audit-log anomaly detection

This module extends the JSONL audit pipeline from Laboratory Work 5 and the
classical detectors from Laboratory Work 7. The main change is the unit of
analysis: instead of reducing every fixed time window to a frequency vector,
the deep-learning pipeline preserves the ordered event sequence of each
correlated operation.

## 1. Existing audit data

The input is the repository's version-2 JSON Lines audit format. Each record
contains an event key and its metadata (timestamp, category, severity, actor,
host, process and correlation identifiers). The event catalogue in
\`security/audit_events.py\` currently defines 41 event types across seven
categories.

The pipeline groups records by \`(log_id, cid)\`, sorts each group by UTC
timestamp and sequence number, and treats it as an ordered session. Actor and
host are retained as metadata and may change inside a correlated operation;
they do not split a valid correlation chain. If a record has no correlation ID,
a fallback session is formed from actor/host records separated by a configurable
time gap. This fallback is a practical heuristic, not a replacement for
correct correlation IDs in production.

The event vocabulary is fixed from the registered audit catalogue plus three
reserved tokens: PAD, MASK and UNK. Each registered event also receives a
semantic representation built from its name, category, severity and catalogue
description. Unknown event names map to UNK rather than crashing the pipeline.

## 2. Synthetic experiment design

The generator creates two files:

- \`synthetic_audit.jsonl\`: ordered version-2 audit records with a test-only
  HMAC chain. Labels are deliberately not inserted into these event records.
- \`labels.csv\`: a separate mapping from correlation ID to sequence label and
  scenario name.

The normal baseline contains recurring operation flows, for example:

\`\`\`text
access_granted
  -> sample_submitted
  -> report_sanitized
  -> analysis_completed
\`\`\`

Other normal patterns model model publication, key rotation, audit-log
rotation, failover recovery and backup verification.

Anomalous sequences are produced by perturbing otherwise valid flows. The
scenarios include an adjacent event-order swap, a repetition burst, a missing
intermediate step, a foreign transition from another operation, a reversed
subsequence and a context-mismatched event drawn from another registered operation. The
context-mismatch mutation deliberately uses an event that is individually
legitimate; the anomaly is in where it appears in the event chain. This directly reflects the assignment's premise that
an anomaly may be a sequence rather than a single message.

The synthetic HMAC key is public and test-only. It must never be used to sign
production audit logs.

## 3. Implemented models

All models consume the same event sequences and use one train/test split.

| Method | Implemented architecture | Training signal |
|---|---|---|
| DeepLog | Event embedding + unidirectional LSTM + next-event output | Next-event prediction on normal sessions |
| LogAnomaly | Semantic event vectors + cumulative event-count vectors + LSTM | Next-event prediction on normal sessions |
| LogBERT | Bidirectional Transformer encoder + masked-event head | Masked event prediction on normal sessions, with a normal-representation compactness stage |
| PLELog-inspired | Semantic GRU + temporal attention + classifier | Probabilistic pseudo-labels from a normal-only DeepLog teacher, with a small labelled seed subset |
| LogRobust-inspired | Semantic Bi-LSTM + temporal attention + classifier | Supervised sequence classification |
| CNN | Multi-kernel 1-D convolutions over event embeddings | Supervised sequence classification |

### DeepLog

For every normal session, the LSTM receives the previous event keys and learns
to predict the next event. At detection time, the mean negative log-likelihood
of the observed next events becomes the sequence anomaly score. A large score
means that the observed order was poorly predicted by the normal model.

### LogAnomaly

The sequence stream is represented with semantic event embeddings derived from
the event catalogue. A second stream represents the cumulative frequency of
event keys observed up to each position. The streams are fused before the LSTM.
This is an audit-catalogue adaptation of the sequential-plus-quantitative idea:
event descriptions provide lightweight template semantics, while prefix counts
provide quantitative context.

### LogBERT

A bidirectional Transformer is trained by hiding selected event keys and
predicting the masked values. At inference, each event is masked in turn and
its recovery loss is measured from the surrounding context. The detector also
uses the distance of a sequence representation from the centre of normal
training representations as a compactness signal. The combined score is
calibrated using only normal training sessions.

### PLELog-inspired GRU with attention

The GRU reads event semantic vectors and an attention layer assigns weights to
the positions that are most informative for the final sequence decision. To
reflect the probabilistic-label-estimation component, a DeepLog teacher is
trained on normal training sessions. Its sequence scores are converted into
pseudo-label probabilities; 30% of the training labels from each class are retained as a
labelled seed set and the remaining training examples use confidence-weighted
pseudo-labels.

This is an explicitly documented practical adaptation of PLELog. It does not
reimplement the original paper's HDBSCAN clustering and original probabilistic
label-estimation procedure.

### LogRobust-inspired Bi-LSTM with attention

The model uses semantic event vectors, a bidirectional LSTM and temporal
attention. The forward and backward directions provide context from both sides
of the sequence. In this repository the classifier is trained using labels
available in the synthetic experiment. This is a supervised adaptation of the
attention-based Bi-LSTM architecture.

### CNN

The convolutional model applies multiple one-dimensional kernels of different
widths to the event-embedding sequence, then uses global max pooling and a
classifier. Different kernel widths capture local event transitions and short
subsequences.

## 4. Training and evaluation protocol

The labelled synthetic sessions are divided into a stratified random training
and test partition at the session level. Labels are not included in the raw
audit records. The test labels are used only for metric calculation.

- DeepLog, LogAnomaly and LogBERT are fitted only on normal sessions from the
  training partition. A separate normal-only calibration subset is held out
  from model fitting, and the decision threshold is the configured upper
  quantile of its anomaly scores.
- The PLELog-inspired variant uses the normal-only DeepLog teacher plus a
  limited labelled seed subset and confidence-weighted pseudo-labels.
- LogRobust-inspired Bi-LSTM and CNN use the classifier-training labels.
- The supervised/pseudo-supervised methods reserve a validation subset from
  the outer training fold. Their decision thresholds are selected by validation
  F1; that validation subset is never used to update classifier weights.
- No test session is used to fit weights, vocabularies, score thresholds or
  pseudo-labels.

The benchmark reports Precision, Recall, F1, ROC-AUC, Average Precision and the
confusion matrix. It also writes a per-session CSV containing each model's
score and decision, and saves each model's \`state_dict\` checkpoint.

## 5. Run the experiment

Install the repository dependencies (including the pinned PyTorch version used
by the project CI), then generate the synthetic audit sequences:

\`\`\`bash
python -m log_sequence_dl.cli generate \\
  --output-dir data/log_sequence_dl/generated \\
  --normal-sessions 300 \\
  --anomaly-sessions 75
\`\`\`

Run the six-model comparison:

\`\`\`bash
python -m log_sequence_dl.cli benchmark \\
  --log data/log_sequence_dl/generated/synthetic_audit.jsonl \\
  --labels data/log_sequence_dl/generated/labels.csv \\
  --output-dir data/log_sequence_dl/benchmark \\
  --epochs 5 \\
  --batch-size 32
\`\`\`

Outputs:

- \`data/log_sequence_dl/benchmark/benchmark.json\`
- \`data/log_sequence_dl/benchmark/predictions.csv\`
- \`data/log_sequence_dl/benchmark/models/*.pt\`

For a real audit log, first extract ordered sessions. Integrity verification is
enabled by default and uses the repository's configured audit key provider:

\`\`\`bash
python -m log_sequence_dl.cli prepare \\
  --log logs/audit.jsonl \\
  --output data/log_sequence_dl/real_sessions.jsonl
\`\`\`

The \`prepare\` command exports sessions without inventing anomaly labels. The
supervised LogRobust/CNN variants and the PLELog-style labelled seed stage need
reviewed labels or an explicitly designed pseudo-labelling policy before they
can be evaluated on operational data.

## 6. Limitations and interpretation

1. Current evaluation uses generated data. The reported metrics are software
   experiment results, not estimates of accuracy on a production audit log.
2. The synthetic mutations are controlled and may be easier to detect than
   real incidents. A separate dataset of genuine, privacy-reviewed audit
   sequences is required for external validity.
3. The random stratified split is appropriate for a repeatable synthetic
   comparison, but production evaluation should also use a chronological split
   and a later time period as an unseen test set. For the three normal-only
   detectors, threshold calibration uses a separate normal-only subset carved
   out of the training partition rather than the samples used to fit weights.
4. DeepLog, LogAnomaly and LogBERT are normal-only sequence detectors. The
   PLELog-inspired, LogRobust-inspired and CNN classifiers use labelled or
   pseudo-labelled training and therefore have different supervision
   assumptions. Their metric values should be interpreted with this difference
   in mind.
5. The semantic representation uses event names and catalogue descriptions,
   not a pretrained natural-language model over arbitrary free-text details.
6. Model checkpoints are research artefacts. A production scoring service,
   threshold review process, model signing and drift monitoring remain separate
   integration tasks. The existing audit HMAC verification and rule-based
   monitor remain authoritative and are not replaced by neural models.

## 7. References

1. M. Du, F. Li, G. Zheng and V. Srikumar, “DeepLog: Anomaly Detection and
   Diagnosis from System Logs through Deep Learning,” ACM CCS, 2017.
   DOI: 10.1145/3133956.3134015.
   https://doi.org/10.1145/3133956.3134015
2. W. Meng et al., “LogAnomaly: Unsupervised Detection of Sequential and
   Quantitative Anomalies in Unstructured Logs,” IJCAI, 2019, pp. 4739–4745.
   DOI: 10.24963/ijcai.2019/658.
   https://doi.org/10.24963/ijcai.2019/658
3. H. Guo et al., “LogBERT: Log Anomaly Detection via BERT,” IJCNN, 2021.
   DOI: 10.1109/IJCNN52387.2021.9534113.
   https://doi.org/10.1109/IJCNN52387.2021.9534113
4. L. Yang et al., “PLELog: Semi-Supervised Log-Based Anomaly Detection via
   Probabilistic Label Estimation,” ICSE Companion, 2021.
   DOI: 10.1109/ICSE-Companion52605.2021.00106.
   https://doi.org/10.1109/ICSE-Companion52605.2021.00106
5. X. Zhang et al., “Robust Log-Based Anomaly Detection on Unstable Log Data,”
   ESEC/FSE, 2019, pp. 807–817.
   DOI: 10.1145/3338906.3338931.
   https://doi.org/10.1145/3338906.3338931
