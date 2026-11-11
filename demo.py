"""
demo.py — Full End-to-End Demo.

Runs the complete Anti-VM detection pipeline from scratch:
    1. Generate synthetic training data
    2. Extract features
    3. Build vocabulary
    4. Train the model
    5. Evaluate on test set
    6. Analyze feature importance (top 10)
    7. Demo inference on a synthetic Anti-VM sample
    8. Demo inference on a synthetic benign sample

No real malware required. No CAPE instance required.
Takes ~2–3 minutes on CPU.

Usage:
    python demo.py
    python demo.py --samples 200 --epochs 10
"""

import sys
import json
import logging
import argparse
from pathlib import Path

# ── setup path ───────────────────────────────
sys.path.insert(0, str(Path(__file__).parent))

import numpy as np
import torch
from torch.utils.data import DataLoader
from sklearn.model_selection import train_test_split

from utils.data_generator import DatasetGenerator, AntiVMProfile, SyntheticReportBuilder
from core.taint_approximator import HeuristicTaintApproximator
from core.differential_analyzer import DifferentialAnalyzer
from core.static_triage import StaticTriager
from models.detector import HybridAntiVMDetector, APIVocabulary, AdversarialAugmenter
from models.train import FeatureExtractor, AntiVMDataset, Trainer
from utils.evaluator import (
    Evaluator, FeatureImportanceAnalyzer, print_evaluation_report
)
from config import MAX_SEQUENCE_LEN, VERDICT_THRESHOLD, DIFFERENTIAL_HIGH_THRESHOLD

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)

SEPARATOR = "─" * 60


def section(title: str):
    print(f"\n{SEPARATOR}")
    print(f"  {title}")
    print(SEPARATOR)


# ─────────────────────────────────────────────
#  Step 1: Generate Data
# ─────────────────────────────────────────────

def step_generate(n: int, output_path: str) -> list:
    section("STEP 1 — Generating synthetic dataset")

    gen = DatasetGenerator(seed=42)
    samples = gen.generate(
        n_antivm = n,
        n_benign  = n,
        output_path = output_path,
    )

    families = {}
    for s in samples:
        f = s.get("family", "?")
        families[f] = families.get(f, 0) + 1

    print(f"\nLabel distribution:")
    for fam, count in sorted(families.items()):
        print(f"  {fam:<35} {count}")

    return samples


# ─────────────────────────────────────────────
#  Step 2: Feature Extraction
# ─────────────────────────────────────────────

def step_extract(raw_samples: list) -> tuple:
    section("STEP 2 — Feature extraction")

    extractor = FeatureExtractor()
    processed = extractor.extract_all(raw_samples)

    print(f"\nProcessed: {len(processed)} samples")
    print(f"Tabular features: {extractor.num_tabular_features}")

    # Show a few important feature values for an Anti-VM sample
    antivm_ex = next((s for s in processed if s["label"] == 1), None)
    if antivm_ex:
        print("\nExample Anti-VM sample features (top non-zero):")
        feat_dict = antivm_ex["tabular_dict"]
        top = sorted(
            [(k, v) for k, v in feat_dict.items() if float(v) > 0],
            key=lambda x: -abs(float(x[1]))
        )[:10]
        for k, v in top:
            print(f"  {k:<45} {float(v):>8.4f}")

    return processed, extractor


# ─────────────────────────────────────────────
#  Step 3: Build Vocabulary & Split
# ─────────────────────────────────────────────

def step_split_and_vocab(processed: list, extractor: FeatureExtractor) -> tuple:
    section("STEP 3 — Vocabulary & data split")

    labels = [s["label"] for s in processed]
    train_val, test = train_test_split(
        processed, test_size=0.15, stratify=labels, random_state=42
    )
    tv_labels = [s["label"] for s in train_val]
    train, val = train_test_split(
        train_val, test_size=0.18, stratify=tv_labels, random_state=42
    )

    print(f"  Train: {len(train):>4}  Val: {len(val):>4}  Test: {len(test):>4}")

    vocab = APIVocabulary()
    vocab.build([s["api_sequence"] for s in train])
    print(f"  Vocabulary size: {vocab.size}")

    # Encode sequences for all splits
    for s in processed:
        s["tokens"] = vocab.encode(s["api_sequence"], MAX_SEQUENCE_LEN)

    return train, val, test, vocab


# ─────────────────────────────────────────────
#  Step 4: Training
# ─────────────────────────────────────────────

def step_train(
    train: list, val: list,
    vocab: APIVocabulary,
    extractor: FeatureExtractor,
    max_epochs: int,
) -> HybridAntiVMDetector:

    section("STEP 4 — Training")

    trainer = Trainer(device="cuda" if torch.cuda.is_available() else "cpu")

    model = trainer.fit(
        train_samples  = train,
        val_samples    = val,
        vocab          = vocab,
        num_tabular    = extractor.num_tabular_features,
        checkpoint_dir = "checkpoints/",
    )
    return model, trainer


# ─────────────────────────────────────────────
#  Step 5: Full Evaluation
# ─────────────────────────────────────────────

def step_evaluate(
    model: HybridAntiVMDetector,
    test: list,
    vocab: APIVocabulary,
    raw_samples: list,
) -> dict:

    section("STEP 5 — Evaluation on test set")

    test_ds = AntiVMDataset(test, vocab, augmenter=None)
    test_dl = DataLoader(test_ds, batch_size=64, shuffle=False)

    # Map sha256 → family label
    sha_to_family = {s["sha256"]: s.get("family", "?") for s in raw_samples}
    family_labels = [sha_to_family.get(s["sha256"], "?") for s in test]

    evaluator = Evaluator(model, vocab,
                          device="cuda" if torch.cuda.is_available() else "cpu")

    metrics = evaluator.evaluate(test_dl, family_labels=family_labels)
    print_evaluation_report(metrics)
    return metrics


# ─────────────────────────────────────────────
#  Step 6: Feature Importance
# ─────────────────────────────────────────────

def step_feature_importance(
    model: HybridAntiVMDetector,
    test: list,
    vocab: APIVocabulary,
    feature_names: list,
) -> list:

    section("STEP 6 — Feature importance (permutation)")

    device = "cuda" if torch.cuda.is_available() else "cpu"
    test_ds = AntiVMDataset(test, vocab)

    # Collect all tensors
    all_tokens  = torch.stack([test_ds[i]["tokens"]       for i in range(len(test_ds))])
    all_tabular = torch.stack([test_ds[i]["tabular"]      for i in range(len(test_ds))])
    all_pad     = torch.stack([test_ds[i]["padding_mask"] for i in range(len(test_ds))])
    all_labels  = np.array([test_ds[i]["label"].item()    for i in range(len(test_ds))])

    analyzer = FeatureImportanceAnalyzer(model, vocab, device=device, n_repeats=3)
    importance = analyzer.compute(
        all_tokens, all_tabular, all_pad, all_labels, feature_names
    )

    print("\nTop 15 most important features (AUC drop when permuted):")
    print(f"  {'Feature':<45} {'Importance':>12}  {'Std':>8}")
    print("  " + "-" * 68)
    for feat in importance[:15]:
        bar_len = max(0, int(feat["importance"] * 200))
        bar = "█" * bar_len
        print(f"  {feat['feature']:<45} {feat['importance']:>12.5f}  "
              f"{feat['std']:>8.5f}  {bar}")

    return importance


# ─────────────────────────────────────────────
#  Step 7: Inference Demo
# ─────────────────────────────────────────────

def step_inference_demo(
    model: HybridAntiVMDetector,
    vocab: APIVocabulary,
    feature_names: list,
):
    section("STEP 7 — Inference demo on new samples")

    from pipeline import AntiVMPipeline

    pipeline = AntiVMPipeline(
        model         = model,
        vocab         = vocab,
        feature_names = feature_names,
        device        = "cuda" if torch.cuda.is_available() else "cpu",
        use_cape      = False,
    )

    rng     = __import__("random").Random(99)
    builder = SyntheticReportBuilder(rng)

    demo_cases = [
        {
            "name":    "Multi-technique APT (Anti-VM)",
            "profile": AntiVMProfile.MULTI_TECHNIQUE,
            "label":   1,
        },
        {
            "name":    "CPUID hypervisor check (Anti-VM)",
            "profile": AntiVMProfile.CPUID_HYPERVISOR,
            "label":   1,
        },
        {
            "name":    "Registry VirtualBox check (Anti-VM)",
            "profile": AntiVMProfile.REGISTRY_VBOX,
            "label":   1,
        },
        {
            "name":    "Legitimate business software (benign)",
            "profile": None,
            "label":   0,
        },
    ]

    print()
    for case in demo_cases:
        builder._call_idx = 0
        builder._time     = 1.0

        if case["label"] == 1:
            reports = {
                "env_vanilla":         builder.build_antivm_vanilla(case["profile"]),
                "env_hardened":        builder.build_antivm_hardened(case["profile"]),
                "env_baremetal_mimic": builder.build_antivm_baremetal(case["profile"]),
            }
        else:
            r = builder.build_benign(complexity=2)
            reports = {
                "env_vanilla":         r,
                "env_hardened":        r,
                "env_baremetal_mimic": r,
            }

        sha = __import__("hashlib").sha256(case["name"].encode()).hexdigest()

        result = pipeline.analyze_from_reports(sha, reports)

        correct = (
            (result.verdict == "ANTI_VM_DETECTED" and case["label"] == 1) or
            (result.verdict == "BENIGN"            and case["label"] == 0)
        )
        mark = "✓" if correct else "✗"

        print(f"  {mark}  [{result.verdict:<22}] conf={result.confidence:.3f}"
              f"  ← {case['name']}")

        if result.techniques:
            print(f"      Techniques: {', '.join(result.techniques[:3])}")

        if result.differential:
            for d in result.differential:
                score = d.get("diff_env_vanilla_vs_env_hardened_score", None)
                if score is not None:
                    print(f"      Divergence (vanilla vs hardened): {score:.3f}")
                    break
        print()


# ─────────────────────────────────────────────
#  Step 8: Save artifacts
# ─────────────────────────────────────────────

def step_save_artifacts(
    model: HybridAntiVMDetector,
    vocab: APIVocabulary,
    feature_names: list,
    metrics: dict,
    importance: list,
):
    section("STEP 8 — Saving artifacts")

    Path("checkpoints").mkdir(exist_ok=True)

    # Feature names (needed for inference)
    with open("checkpoints/feature_names.json", "w") as fh:
        json.dump(feature_names, fh, indent=2)

    # Evaluation metrics
    with open("checkpoints/test_metrics.json", "w") as fh:
        # Convert numpy types for JSON serialization
        def convert(obj):
            if isinstance(obj, (np.integer,)):  return int(obj)
            if isinstance(obj, (np.floating,)):  return float(obj)
            if isinstance(obj, np.ndarray):      return obj.tolist()
            return obj

        def clean(d):
            if isinstance(d, dict):
                return {k: clean(v) for k, v in d.items()}
            if isinstance(d, list):
                return [clean(x) for x in d]
            return convert(d)

        json.dump(clean(metrics), fh, indent=2)

    # Feature importance
    with open("checkpoints/feature_importance.json", "w") as fh:
        json.dump(importance, fh, indent=2)

    print(f"  Saved: checkpoints/feature_names.json")
    print(f"  Saved: checkpoints/test_metrics.json")
    print(f"  Saved: checkpoints/feature_importance.json")
    print(f"  Model: checkpoints/best_model.pt  (saved during training)")


# ─────────────────────────────────────────────
#  Main
# ─────────────────────────────────────────────

def main():
    p = argparse.ArgumentParser(description="Anti-VM Detector — Full Pipeline Demo")
    p.add_argument("--samples",  type=int, default=300,
                   help="Samples per class (default: 300)")
    p.add_argument("--epochs",   type=int, default=None,
                   help="Override max training epochs")
    p.add_argument("--data",     default="data/synthetic_dataset.jsonl",
                   help="Output path for synthetic dataset")
    p.add_argument("--skip-importance", action="store_true",
                   help="Skip feature importance (slow on large test sets)")
    args = p.parse_args()

    if args.epochs:
        import config as cfg
        cfg.MAX_EPOCHS = args.epochs

    print("\n╔══════════════════════════════════════════════════════════╗")
    print("║        Anti-VM Detection System — Full Demo              ║")
    print("╚══════════════════════════════════════════════════════════╝")

    # Run all steps
    raw_samples     = step_generate(args.samples, args.data)
    processed, ext  = step_extract(raw_samples)
    train, val, test, vocab = step_split_and_vocab(processed, ext)
    model, trainer  = step_train(train, val, vocab, ext, args.epochs or 20)
    metrics         = step_evaluate(model, test, vocab, raw_samples)

    if not args.skip_importance:
        importance  = step_feature_importance(model, test, vocab, ext.feature_names)
    else:
        importance  = []

    step_inference_demo(model, vocab, ext.feature_names)
    step_save_artifacts(model, vocab, ext.feature_names, metrics, importance)

    section("COMPLETE")
    print(f"\n  Final AUC-ROC:      {metrics.get('auc_roc', 0):.4f}")
    print(f"  Final F1 (Anti-VM): {metrics.get('anti_vm', {}).get('f1', 0):.4f}")
    print(f"  Final Accuracy:     {metrics.get('accuracy', 0):.4f}")
    print()
    print("  Next steps for the thesis:")
    print("  1. Replace synthetic data with real labeled CAPE reports")
    print("  2. Run ablation study: models/train.py with feature subsets")
    print("  3. Analyze per-family detection rates in the results")
    print()


if __name__ == "__main__":
    main()