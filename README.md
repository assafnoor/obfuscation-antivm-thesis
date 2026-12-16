# Anti-VM Detector — AI-based detection of VM-evasion in malware from CAPE sandbox behaviour

Detects whether a Windows sample **checks if it is running inside a virtual machine and changes its behaviour** (exits, sleeps, hides its payload). The system runs the sample in **CAPE Sandbox**, extracts behavioural features from the API traces — **HATA** (heuristic API-level taint approximation) and **CEDBA** (cross-environment differential behavioural analysis) — and classifies it with **HybridAntiVMDetector**, a Transformer + MLP model.

Master's thesis project · Mordovia State University (МГУ им. Н.П. Огарёва) · Direction 02.04.02

---

## نظرة سريعة

نظام لكشف تقنيات Anti-VM في البرمجيات الخبيثة اعتماداً على سلوكها داخل CAPE Sandbox: نشغّل العيّنة في ثلاث بيئات (VM عادية، VM مقوّاة، بيئة تحاكي جهازاً حقيقياً)، نستخرج 49 ميزة من تتبّع استدعاءات الـAPI (سلاسل probe → sink عبر HATA، والفروقات بين البيئات عبر CEDBA) مع تسلسل الـAPI نفسه، ثم يصنّفها نموذج هجين Transformer + MLP.

---

## How it works

```
 Binary ──► Static triage (entropy, PE, packer, Anti-VM strings)
              │
              ▼
        CAPE Sandbox — same sample in 3 environments
        ┌──────────────┬──────────────────┬────────────────────────┐
        │ env_vanilla  │ env_hardened     │ env_baremetal_mimic    │
        │ default VM   │ randomized MAC,  │ VM artefacts disabled, │
        │ artefacts    │ BIOS, RDTSC…     │ real hardware values   │
        └──────┬───────┴────────┬─────────┴───────────┬────────────┘
               ▼                ▼                     ▼
        HATA: probe → sink taint chains        CEDBA: divergence between
        (CPUID, registry, timing, process       the three API traces
        enumeration, disk/file/network probes)  (who exits early, who reaches
               │                                the payload, edit distance)
               └──────────────┬───────────────────────┘
                              ▼
          49 tabular features  +  API-call sequence (≤ 512 calls)
                              ▼
          HybridAntiVMDetector:  Transformer encoder (sequence)
                                 + residual MLP (tabular) → fusion → P(anti-VM)
                              ▼
                  Verdict + explanation (which probes, which chains, which env)
```

![pipeline](docs/antivm_detection_pipeline.png)

### Features (49)

| Group | # | Examples |
|---|---|---|
| Taint chains (HATA) | 8 | `taint_chain_count`, `taint_chain_to_exit`, `max_chain_confidence`, `fastest_probe_to_sink_ms` |
| Probe statistics | 9 | hypervisor / registry / timing / system-info / process-enum / disk / file / network probe counts |
| VM artefact hits | 3 | `vm_registry_hits`, `vm_file_hits`, `vm_process_hits` |
| Causal pair rates | 3 | `probe_leads_to_exit_rate`, `probe_leads_to_payload_rate` |
| Timing + differential (CEDBA) | 26 | sleep/timing calls, early termination, per-environment-pair divergence (×3), `any_environment_aware` |

Full definitions: [`docs/GUIDE.md` §11](docs/GUIDE.md).

### Model & training

* **Sequence branch:** token embedding (128) + sinusoidal positions → 4 pre-LayerNorm Transformer encoder layers (4 heads) → `[CLS]` pooling.
* **Tabular branch:** two Linear-LayerNorm-GELU blocks with a residual projection.
* **Fusion:** concatenation → MLP → 2 logits.
* **Training (`models/train.py`):** JSONL is streamed into an HDF5 feature cache (works on large datasets), Focal Loss (γ = 2) + `WeightedRandomSampler` for class imbalance, gradient accumulation, early stopping, and a decision threshold calibrated on the validation set.

## Repository layout

```
├── config.py                 All constants: CAPE URL/token (env vars), environments, API lists, thresholds, training params
├── pipeline.py               End-to-end inference: live CAPE submission or pre-saved reports → verdict
├── demo.py                   Full demo without CAPE: synthetic data → train → evaluate → feature importance
├── core/
│   ├── cape_client.py          CAPE REST API client (submit to the 3 environments, fetch reports)
│   ├── static_triage.py        Entropy, PE parsing, packer and Anti-VM string detection
│   ├── taint_approximator.py   HATA — probe → sink chains from API traces
│   └── differential_analyzer.py CEDBA — cross-environment divergence
├── models/
│   ├── detector.py             HybridAntiVMDetector (Transformer + MLP)
│   └── train.py                Training, evaluation, checkpointing
├── data/
│   ├── avast_cape_processor.py Avast-CTU CAPEv2 reports → labelled 3-environment samples
│   ├── data_pipeline.py        Hybrid Analysis / MalwareBazaar reports → 3-environment samples → dataset (download/convert/stats/full)
│   ├── hybrid_downloader.py    Sample download from MalwareBazaar + Hybrid Analysis
│   └── Collect_Malware_Samples.py  Minimal MalwareBazaar downloader by tag
├── security/                 Security controls from ЛР 1–3 (validation, sanitizer, integrity, audit, access policy)
├── tests/                    Security test-suite (pytest)
├── fuzz/                     Atheris harnesses + seed corpora (nightly)
├── scripts/                  CI quality gates: SCA with exceptions register, model check
├── utils/
│   ├── data_generator.py       Synthetic CAPE-like traces with 6 Anti-VM profiles
│   ├── cape_converter.py       Raw CAPE reports → training JSONL; dataset stats
│   ├── evaluator.py            AUC/F1/AP, confusion matrix per family, permutation importance, SHAP, threshold analysis
│   ├── ablation.py             Ablation: full / no CEDBA / no HATA / tabular-only / sequence-only
│   └── thesis_figures.py       Figures for the thesis
└── docs/
    ├── GUIDE.md                Complete guide: setup, both execution paths, configuration, dataset format, troubleshooting
    └── antivm_detection_pipeline.(png|drawio)
```

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

**Path A — no CAPE needed (synthetic data):**

```bash
python demo.py --samples 100 --epochs 5              # quick functional test
python demo.py                                       # full demo (300 samples)

# or step by step
python utils/data_generator.py --n-antivm 400 --n-benign 400 --output data/synthetic_dataset.jsonl
ANTIVM_ROLE=ml_engineer python -m models.train data/synthetic_dataset.jsonl
python utils/ablation.py --data data/synthetic_dataset.jsonl
python utils/thesis_figures.py
```

**Path B — real reports (Avast-CTU Public CAPEv2 dataset):**

```bash
# one report per sample → synthesizes the hardened / bare-metal variants and labels them
python data/avast_cape_processor.py full --input extracted_samples/ --output data/
python data/avast_cape_processor.py stats --data data/dataset.jsonl
ANTIVM_ROLE=ml_engineer python -m models.train data/dataset.jsonl
```

**Path C — live CAPE:**

```bash
export CAPE_API_URL=https://<cape-host>:8000   # plain http to a remote host is refused while a token is set
export CAPE_API_TOKEN=...
export MB_API_KEY=...            # MalwareBazaar, for sample collection
export HYBRID_API_KEY=...        # Hybrid Analysis (optional)
export ANTIVM_ROLE=analyst       # access matrix: who may submit samples / read verdicts
python pipeline.py --binary sample.exe
python pipeline.py --reports reports/<sha256>/ --no-cape   # offline, from saved reports
```

Step-by-step details for every path are in [`docs/GUIDE.md` §7](docs/GUIDE.md).

> **Known issue:** `demo.py` still targets the previous training API (`AntiVMDataset`,
> `FeatureExtractor.extract_all`) and fails at import with the current `models/train.py`.
> Use Path A step by step until it is updated.


## Classical ML for audit-log anomaly detection

Laboratory Work 7 is implemented in \`log_anomaly/\` with all four requested
methods: **One-Class SVM, Isolation Forest, Local Outlier Factor, and PCA**.
The first three operate on behavioural windows; PCA operates on an aligned
sequence-frequency matrix of consecutive event bigrams and trigrams.

Quick start:

\`\`\`bash
python -m log_anomaly.cli generate --output-dir data/log_anomaly/generated
python -m log_anomaly.cli benchmark --dataset data/log_anomaly/generated/synthetic_windows.csv --sequence-dataset data/log_anomaly/generated/synthetic_sequences.csv
pytest tests/test_log_anomaly.py -q
\`\`\`

The benchmark uses a shared stratified holdout split, trains only on normal
training windows, and reports Precision, Recall, F1, ROC-AUC, Average Precision,
confusion matrices, thresholds, and per-window predictions for all four methods.
It writes \`benchmark.json\` and \`predictions.csv\` under \`data/log_anomaly/\`.

For real logs, use \`prepare\` and \`prepare-sequences\`; the deployable
Isolation Forest and PCA models can then be trained and used with \`score\`
and \`score-pca\`. SVM and LOF are currently included in the unified comparison
benchmark. Synthetic data is a pipeline check, not evidence of real-world
accuracy; use reviewed logs and chronological evaluation before operational use.


## Deep learning for audit-log sequence anomalies — Laboratory Work 8

A separate experimental pipeline is available in \`log_sequence_dl/\`. It
preserves event order inside correlated audit sessions and compares six
sequence models: **DeepLog, LogAnomaly, LogBERT, PLELog-inspired GRU attention,
LogRobust-inspired Bi-LSTM attention, and a multi-kernel CNN**.

Quick start:

\`\`\`bash
python -m log_sequence_dl.cli generate --output-dir data/log_sequence_dl/generated
python -m log_sequence_dl.cli benchmark --log data/log_sequence_dl/generated/synthetic_audit.jsonl --labels data/log_sequence_dl/generated/labels.csv --output-dir data/log_sequence_dl/benchmark
python -m pytest tests/test_log_sequence_dl.py -q
\`\`\`

The report and per-session predictions are written to
\`data/log_sequence_dl/benchmark/\`. DeepLog, LogAnomaly and LogBERT train on
normal sessions only; the PLELog-inspired model uses a probabilistic
pseudo-label stage; LogRobust-inspired Bi-LSTM and CNN use labelled synthetic
training sessions. The implementation adaptations and research limitations
are documented in [docs/LOG_SEQUENCE_DL.md](docs/LOG_SEQUENCE_DL.md).
Synthetic results are not production accuracy claims.

## Security

The security labs (ЛР 1–3: threat model, security architecture, access-control matrix and
SSDLC; ЛР 4 cryptography; ЛР 5 audit; ЛР 6 fault tolerance) are applied to this code base —
see **[`docs/security/`](docs/security/README.md)**.

* `security/` — sample validation, CAPE-report sanitizer, signed model manifests with safe
  `torch.load`, hash-chained audit log, deny-by-default role/attribute access control.
* `resilience/` (ЛР 6) — several CAPE nodes with retries, circuit breakers and resumable
  jobs; versioned model registry with verified rollback; resumable training; encrypted,
  signed backups with tested restore; health checks (`python -m resilience.health`).
* `.github/workflows/security.yml` — eight quality gates: secrets, locked build, SAST, SCA + SBOM,
  tests and fuzzing, model check, signing and verification of releases.
* `python -m pytest` runs the security test-suite (including one test per cell of the access matrix).

Report vulnerabilities as described in [`SECURITY.md`](SECURITY.md).

## Results and limitations

* On **synthetic** data the model separates the classes perfectly (AUC = 1.0). This validates the pipeline end to end; it is **not** an estimate of real-world performance.
* The Avast-CTU dataset contains a single CAPE report per sample; the hardened and bare-metal environments are **synthesized** from it (`EnvironmentSynthesizer`), and labels come from behavioural heuristics, not ground truth. Real three-environment CAPE runs are needed for a definitive evaluation.

## Safety

Defensive malware-analysis research. The scripts in `data/` can download **live malware** (password-protected archives) — run them only inside an isolated analysis VM. `Collect_Malware_Samples.py` keeps samples as encrypted ZIPs unless `--extract` is given. API keys are read from environment variables only; never commit them.

## License

No license has been chosen yet; until one is added, all rights are reserved by the author.
