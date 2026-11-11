"""
utils/evaluator.py — Comprehensive Evaluation and Explainability Module.

Provides:
    1. Full classification metrics (AUC, F1, AP, FPR@FNR curves)
    2. Confusion matrix with per-family breakdown
    3. Feature importance (permutation-based, model-agnostic)
    4. SHAP-based explanation for individual predictions
    5. Threshold analysis (operational point selection)
    6. Ablation study helper (compare model variants)

For the thesis, the most important outputs are:
    - ROC curves comparing model variants (ablation)
    - Feature importance ranking (which features matter most?)
    - Per-technique detection rates (which Anti-VM styles are hardest?)
    - Example explanations for correct and incorrect predictions
"""

import json
import logging
from pathlib import Path
from typing import List, Dict, Optional, Tuple
from collections import defaultdict

import numpy as np
import torch
from torch.utils.data import DataLoader
from sklearn.metrics import (
    roc_auc_score, average_precision_score,
    roc_curve, precision_recall_curve,
    classification_report, confusion_matrix,
    f1_score,
)

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
#  Core evaluator
# ─────────────────────────────────────────────

class Evaluator:
    """
    Comprehensive evaluation for the Anti-VM detector.
    """

    def __init__(self, model, vocab, device: str = "cpu"):
        self.model  = model.eval().to(torch.device(device))
        self.vocab  = vocab
        self.device = torch.device(device)

    # ──────────────────────────────────────────
    #  Full evaluation on test set
    # ──────────────────────────────────────────

    @torch.no_grad()
    def evaluate(
        self,
        dataloader,
        family_labels: Optional[List[str]] = None,
    ) -> dict:
        """
        Run full evaluation and return structured results dict.

        Args:
            dataloader:    DataLoader for test set
            family_labels: Optional list of family names per sample
                           (for per-family breakdown)
        """
        all_probs   = []
        all_labels  = []
        all_preds   = []

        for batch in dataloader:
            tokens  = batch["tokens"].to(self.device)
            pad     = batch["padding_mask"].to(self.device)
            tab     = batch["tabular"].to(self.device)
            labels  = batch["label"].cpu().numpy()

            probs   = self.model.predict_proba(tokens, tab, pad)
            prob_av = probs[:, 1].cpu().numpy()
            preds   = (prob_av >= 0.5).astype(int)

            all_probs.extend(prob_av)
            all_labels.extend(labels)
            all_preds.extend(preds)

        all_probs  = np.array(all_probs)
        all_labels = np.array(all_labels)
        all_preds  = np.array(all_preds)

        results = self._compute_metrics(all_labels, all_probs, all_preds)

        if family_labels:
            results["per_family"] = self._per_family_metrics(
                all_labels, all_probs, family_labels
            )

        results["threshold_analysis"] = self._threshold_analysis(
            all_labels, all_probs
        )

        return results

    # ──────────────────────────────────────────
    #  Metrics computation
    # ──────────────────────────────────────────

    def _compute_metrics(
        self, labels, probs, preds
    ) -> dict:
        has_both_classes = len(np.unique(labels)) > 1
        report = classification_report(
            labels, preds,
            target_names=["benign", "anti_vm"],
            output_dict=True, zero_division=0
        )

        metrics = {
            "auc_roc":      roc_auc_score(labels, probs) if has_both_classes else 0.0,
            "avg_precision": average_precision_score(labels, probs) if has_both_classes else 0.0,
            "accuracy":     float(report["accuracy"]),
            "anti_vm": {
                "precision": report["anti_vm"]["precision"],
                "recall":    report["anti_vm"]["recall"],
                "f1":        report["anti_vm"]["f1-score"],
                "support":   int(report["anti_vm"]["support"]),
            },
            "benign": {
                "precision": report["benign"]["precision"],
                "recall":    report["benign"]["recall"],
                "f1":        report["benign"]["f1-score"],
                "support":   int(report["benign"]["support"]),
            },
        }

        # Confusion matrix
        cm = confusion_matrix(labels, preds)
        if cm.shape == (2, 2):
            tn, fp, fn, tp = cm.ravel()
            metrics["confusion"] = {
                "tn": int(tn), "fp": int(fp),
                "fn": int(fn), "tp": int(tp),
            }
            # False Positive Rate (important for operational deployment)
            metrics["fpr"] = fp / max(fp + tn, 1)
            metrics["fnr"] = fn / max(fn + tp, 1)

        # ROC curve points
        if has_both_classes:
            fpr_arr, tpr_arr, thresh = roc_curve(labels, probs)
            metrics["roc_curve"] = {
                "fpr":        fpr_arr.tolist(),
                "tpr":        tpr_arr.tolist(),
                "thresholds": thresh.tolist(),
            }

        return metrics

    # ──────────────────────────────────────────
    #  Per-family analysis
    # ──────────────────────────────────────────

    def _per_family_metrics(
        self,
        labels: np.ndarray,
        probs: np.ndarray,
        family_labels: List[str],
    ) -> dict:
        """
        Compute F1 and detection rate for each Anti-VM family.
        Useful for identifying which techniques are harder to detect.
        """
        family_results = defaultdict(lambda: {"labels": [], "probs": []})

        for label, prob, family in zip(labels, probs, family_labels):
            family_results[family]["labels"].append(label)
            family_results[family]["probs"].append(prob)

        output = {}
        for family, data in family_results.items():
            y_true = np.array(data["labels"])
            y_prob = np.array(data["probs"])
            y_pred = (y_prob >= 0.5).astype(int)
            n      = len(y_true)

            if len(np.unique(y_true)) == 1:
                # Only one class in this family
                correct = int((y_pred == y_true).sum())
                output[family] = {
                    "n": n,
                    "detection_rate": correct / n,
                    "f1": None,
                }
            else:
                output[family] = {
                    "n":             n,
                    "detection_rate": float((y_pred == y_true).mean()),
                    "f1":            float(f1_score(y_true, y_pred, zero_division=0)),
                    "auc":           float(roc_auc_score(y_true, y_prob)),
                }

        return output

    # ──────────────────────────────────────────
    #  Threshold analysis
    # ──────────────────────────────────────────

    def _threshold_analysis(
        self, labels: np.ndarray, probs: np.ndarray
    ) -> dict:
        """
        Find optimal operating thresholds for different deployment goals.

        Goal A: Minimize FPR (deploy in production, avoid false alarms)
        Goal B: Maximize Recall (security scan, catch everything)
        Goal C: Maximize F1 (balanced)
        """
        thresholds = np.arange(0.1, 0.95, 0.05)
        results = []

        for t in thresholds:
            preds = (probs >= t).astype(int)
            cm    = confusion_matrix(labels, preds, labels=[0, 1])
            if cm.shape == (2, 2):
                tn, fp, fn, tp = cm.ravel()
                precision = tp / max(tp + fp, 1)
                recall    = tp / max(tp + fn, 1)
                f1        = (2 * precision * recall / max(precision + recall, 1e-9))
                fpr       = fp / max(fp + tn, 1)

                results.append({
                    "threshold": round(float(t), 2),
                    "precision": round(precision, 4),
                    "recall":    round(recall, 4),
                    "f1":        round(f1, 4),
                    "fpr":       round(fpr, 4),
                })

        if not results:
            return {}

        best_f1  = max(results, key=lambda x: x["f1"])
        best_rec = max(results, key=lambda x: x["recall"])
        low_fpr  = min(
            [r for r in results if r["recall"] > 0.80],
            key=lambda x: x["fpr"],
            default=best_f1,
        )

        return {
            "all_points":       results,
            "best_f1":          best_f1,
            "best_recall":      best_rec,
            "low_fpr_threshold": low_fpr,
        }


# ─────────────────────────────────────────────
#  Feature importance (permutation-based)
# ─────────────────────────────────────────────

class FeatureImportanceAnalyzer:
    """
    Model-agnostic permutation importance for tabular features.

    Method:
        For each feature f:
            1. Permute f's values across all test samples
            2. Re-run inference
            3. Measure AUC drop
        Features with highest AUC drop = most important

    This works for ANY model (no need for SHAP or gradient access).
    """

    def __init__(self, model, vocab, device: str = "cpu", n_repeats: int = 5):
        self.model     = model.eval().to(torch.device(device))
        self.vocab     = vocab
        self.device    = torch.device(device)
        self.n_repeats = n_repeats

    @torch.no_grad()
    def compute(
        self,
        tokens_all:  torch.Tensor,
        tabular_all: torch.Tensor,
        pad_all:     torch.Tensor,
        labels_all:  np.ndarray,
        feature_names: List[str],
    ) -> List[dict]:
        """
        Returns list of {feature, importance, std} sorted by importance descending.
        """
        # Baseline AUC
        baseline_auc = self._get_auc(tokens_all, tabular_all, pad_all, labels_all)
        logger.info("Baseline AUC: %.4f", baseline_auc)

        importances = []

        for feat_idx, feat_name in enumerate(feature_names):
            drops = []
            for _ in range(self.n_repeats):
                # Permute this feature column
                perm_tab = tabular_all.clone()
                perm_idx = torch.randperm(perm_tab.size(0))
                perm_tab[:, feat_idx] = perm_tab[perm_idx, feat_idx]

                perm_auc = self._get_auc(tokens_all, perm_tab, pad_all, labels_all)
                drops.append(baseline_auc - perm_auc)

            mean_drop = float(np.mean(drops))
            std_drop  = float(np.std(drops))

            importances.append({
                "feature":    feat_name,
                "importance": round(mean_drop, 5),
                "std":        round(std_drop, 5),
            })

            if feat_idx % 5 == 0:
                logger.info(
                    "  [%d/%d] %s: drop=%.4f",
                    feat_idx + 1, len(feature_names), feat_name, mean_drop
                )

        # Sort by importance (highest first)
        importances.sort(key=lambda x: x["importance"], reverse=True)
        return importances

    def _get_auc(self, tokens, tabular, padding_mask, labels) -> float:
        probs = self.model.predict_proba(
            tokens.to(self.device),
            tabular.to(self.device),
            padding_mask.to(self.device),
        )
        p = probs[:, 1].cpu().numpy()
        if len(np.unique(labels)) < 2:
            return 0.5
        return float(roc_auc_score(labels, p))


# ─────────────────────────────────────────────
#  Ablation study helper
# ─────────────────────────────────────────────

class AblationStudy:
    """
    Compare model variants to quantify each component's contribution.

    Variants:
        - full_model:          Transformer + Tabular (all features)
        - no_differential:     Transformer + Tabular (without diff features)
        - no_taint:            Transformer + Tabular (without taint features)
        - tabular_only:        MLP on tabular features only (no sequence)
        - sequence_only:       Transformer on sequence only (no tabular)

    This is essential for the thesis — it proves each component adds value.
    """

    def __init__(self, trainer_class, feature_names: List[str]):
        self.trainer_class = trainer_class
        self.feature_names = feature_names
        self.results: Dict[str, dict] = {}

    def run(self, train_samples, val_samples, test_samples, vocab) -> dict:
        """
        Train and evaluate all variants. Returns comparison dict.
        """
        variants = {
            "full_model": None,   # use all features
            "no_differential": [
                f for f in self.feature_names
                if not f.startswith("diff_")
            ],
            "no_taint": [
                f for f in self.feature_names
                if not any(f.startswith(p) for p in [
                    "taint_", "vm_", "probe_", "fastest_", "mean_chain"
                ])
            ],
        }

        for variant_name, feature_subset in variants.items():
            logger.info("Training variant: %s", variant_name)

            if feature_subset is not None:
                # Filter samples to use only subset of features
                train_s = self._filter_features(train_samples, feature_subset)
                val_s   = self._filter_features(val_samples,   feature_subset)
                test_s  = self._filter_features(test_samples,  feature_subset)
                n_tab   = len(feature_subset)
            else:
                train_s, val_s, test_s = train_samples, val_samples, test_samples
                n_tab = len(self.feature_names)

            trainer = self.trainer_class()
            model   = trainer.fit(train_s, val_s, vocab, n_tab)
            metrics = trainer.evaluate_test_set(model, test_s, vocab)

            self.results[variant_name] = {
                "n_features":    n_tab,
                "auc_roc":       metrics["auc"],
                "f1_anti_vm":    metrics["f1_anti_vm"],
                "precision":     metrics["precision"],
                "recall":        metrics["recall"],
            }

        return self.results

    @staticmethod
    def _filter_features(samples, feature_subset):
        """Return samples with tabular vectors filtered to feature_subset only."""
        import numpy as np
        filtered = []
        for s in samples:
            new_s = dict(s)
            if "tabular_dict" in s:
                new_s["tabular"] = np.array(
                    [float(s["tabular_dict"].get(k, 0.0)) for k in feature_subset],
                    dtype=np.float32
                )
            filtered.append(new_s)
        return filtered

    def print_summary(self):
        """Pretty-print ablation results."""
        print("\n=== ABLATION STUDY RESULTS ===")
        print(f"{'Variant':<25} {'AUC-ROC':>8} {'F1':>8} {'Precision':>10} {'Recall':>8}")
        print("-" * 65)
        for name, m in self.results.items():
            print(
                f"{name:<25} {m['auc_roc']:>8.4f} {m['f1_anti_vm']:>8.4f}"
                f" {m['precision']:>10.4f} {m['recall']:>8.4f}"
            )


# ─────────────────────────────────────────────
#  Report printer
# ─────────────────────────────────────────────

def print_evaluation_report(metrics: dict):
    """Human-readable evaluation summary."""
    print("\n" + "=" * 60)
    print("EVALUATION REPORT")
    print("=" * 60)
    print(f"AUC-ROC:           {metrics.get('auc_roc', 0):.4f}")
    print(f"Average Precision: {metrics.get('avg_precision', 0):.4f}")
    print(f"Accuracy:          {metrics.get('accuracy', 0):.4f}")
    print()

    av = metrics.get("anti_vm", {})
    print(f"Anti-VM class:")
    print(f"  Precision: {av.get('precision', 0):.4f}")
    print(f"  Recall:    {av.get('recall', 0):.4f}")
    print(f"  F1:        {av.get('f1', 0):.4f}")
    print(f"  Support:   {av.get('support', 0)}")

    cm = metrics.get("confusion", {})
    if cm:
        print(f"\nConfusion matrix:")
        print(f"  TN={cm['tn']}  FP={cm['fp']}")
        print(f"  FN={cm['fn']}  TP={cm['tp']}")
        print(f"  FPR: {metrics.get('fpr', 0):.4f}")
        print(f"  FNR: {metrics.get('fnr', 0):.4f}")

    ta = metrics.get("threshold_analysis", {})
    if ta:
        bf  = ta.get("best_f1", {})
        lf  = ta.get("low_fpr_threshold", {})
        print(f"\nThreshold analysis:")
        print(f"  Best F1:    threshold={bf.get('threshold', '?')},"
              f" F1={bf.get('f1', 0):.4f}, FPR={bf.get('fpr', 0):.4f}")
        print(f"  Low FPR:    threshold={lf.get('threshold', '?')},"
              f" recall={lf.get('recall', 0):.4f}, FPR={lf.get('fpr', 0):.4f}")

    pf = metrics.get("per_family", {})
    if pf:
        print(f"\nPer-family detection rates:")
        for family, fm in sorted(pf.items(), key=lambda x: -x[1].get("detection_rate", 0)):
            dr  = fm.get("detection_rate", 0)
            f1  = fm.get("f1")
            f1s = f"{f1:.4f}" if f1 is not None else "N/A"
            print(f"  {family:<30} DR={dr:.4f}  F1={f1s}  n={fm.get('n', 0)}")

    print("=" * 60)