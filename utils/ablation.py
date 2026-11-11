"""
utils/ablation.py — Ablation Study Runner.

Trains 5 model variants and compares them. This is the most important
experiment for the thesis — it proves that EACH component adds value.

Variants:
  full_model        : Transformer(sequence) + MLP(all tabular)
  no_differential   : Transformer + MLP(tabular WITHOUT diff features)
  no_taint          : Transformer + MLP(tabular WITHOUT taint features)
  tabular_only      : MLP(all tabular) — no sequence modeling
  sequence_only     : Transformer(sequence) — no tabular features

Expected outcome (with real data):
  full_model        ~AUC 0.92–0.96
  no_differential   ~AUC 0.88–0.93   ← proves diff analysis adds ~0.03–0.05
  no_taint          ~AUC 0.86–0.91   ← proves taint features add ~0.05–0.07
  tabular_only      ~AUC 0.83–0.90   ← proves Transformer adds value
  sequence_only     ~AUC 0.78–0.86   ← proves tabular features add value

Run:
    python utils/ablation.py --data data/dataset.jsonl
    python utils/ablation.py --data data/synthetic_dataset.jsonl  # quick test
"""

import sys
import json
import logging
import argparse
from pathlib import Path
from typing import List, Dict, Optional
from copy import deepcopy

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader
from sklearn.model_selection import train_test_split

sys.path.insert(0, str(Path(__file__).parent.parent))

from models.detector import HybridAntiVMDetector, APIVocabulary, AdversarialAugmenter
from models.train import FeatureExtractor, StreamingAntiVMDataset, Trainer
from utils.evaluator import Evaluator
from config import (
    MAX_SEQUENCE_LEN, TRANSFORMER_D_MODEL, TRANSFORMER_NHEAD,
    TRANSFORMER_LAYERS, TRANSFORMER_FFN_DIM, TABULAR_HIDDEN_DIM,
    DROPOUT, LEARNING_RATE, BATCH_SIZE, MAX_EPOCHS, EARLY_STOPPING_PATIENCE
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
#  Variant definitions
# ─────────────────────────────────────────────

VARIANTS = {
    "full_model": {
        "description":        "Transformer + MLP (all features)",
        "exclude_feat_prefix": [],
        "use_sequence":        True,
        "use_tabular":         True,
    },
    "no_differential": {
        "description":         "No differential-analysis features",
        "exclude_feat_prefix": ["diff_", "max_divergence", "any_environment", "num_environment"],
        "use_sequence":        True,
        "use_tabular":         True,
    },
    "no_taint": {
        "description":         "No taint-approximation features",
        "exclude_feat_prefix": [
            "taint_", "vm_registry", "vm_file", "vm_process",
            "probe_leads", "probes_before", "fastest_probe",
            "mean_chain", "max_chain", "hypervisor_probe",
            "registry_probe", "timing_probe", "system_info_probe",
            "process_enum", "disk_probe", "file_probe", "network_probe",
            "total_probe", "unique_probe", "sleep_", "rdtsc_", "early_term",
        ],
        "use_sequence":        True,
        "use_tabular":         True,
    },
    "tabular_only": {
        "description":         "MLP on tabular features only (no Transformer)",
        "exclude_feat_prefix": [],
        "use_sequence":        False,   # sequence replaced with zeros
        "use_tabular":         True,
    },
    "sequence_only": {
        "description":         "Transformer on sequence only (no tabular features)",
        "exclude_feat_prefix": [],
        "use_sequence":        True,
        "use_tabular":         False,   # tabular replaced with zeros
    },
}


# ─────────────────────────────────────────────
#  Variant-specific dataset
# ─────────────────────────────────────────────

class AblationDataset(StreamingAntiVMDataset):
    """
    Dataset that supports masking out sequence or tabular modalities.
    """

    def __init__(
        self,
        samples: List[dict],
        vocab: APIVocabulary,
        active_feature_indices: List[int],
        use_sequence: bool = True,
        use_tabular:  bool = True,
        num_tabular_out: int = None,
        **kwargs
    ):
        super().__init__(samples, vocab, **kwargs)
        self.active_indices     = active_feature_indices
        self.use_sequence       = use_sequence
        self.use_tabular        = use_tabular
        self.num_tabular_out    = num_tabular_out or len(active_feature_indices)

    def __getitem__(self, idx: int) -> dict:
        item = super().__getitem__(idx)

        if not self.use_sequence:
            # Zero out the sequence — model only sees [CLS] token
            item["tokens"] = torch.zeros_like(item["tokens"])
            item["tokens"][0] = APIVocabulary.CLS_IDX

        if not self.use_tabular:
            # Zero out all tabular features
            item["tabular"] = torch.zeros(self.num_tabular_out)
        else:
            # Select only active features
            full = item["tabular"]
            item["tabular"] = full[self.active_indices]

        return item


# ─────────────────────────────────────────────
#  Ablation runner
# ─────────────────────────────────────────────

class AblationRunner:

    def __init__(self, device: str = "cpu"):
        self.device  = torch.device(device)
        self.results: Dict[str, dict] = {}

    def run(
        self,
        train: List[dict],
        val:   List[dict],
        test:  List[dict],
        vocab: APIVocabulary,
        feature_names: List[str],
        output_dir: str = "checkpoints/ablation/",
    ) -> Dict[str, dict]:
        Path(output_dir).mkdir(parents=True, exist_ok=True)

        for variant_name, config in VARIANTS.items():
            logger.info("\n%s", "═" * 55)
            logger.info("  VARIANT: %s", variant_name)
            logger.info("  %s", config["description"])
            logger.info("═" * 55)

            result = self._run_variant(
                variant_name, config,
                train, val, test, vocab, feature_names,
                output_dir
            )
            self.results[variant_name] = result

        # Save summary
        summary_path = Path(output_dir) / "ablation_results.json"
        with open(summary_path, "w") as fh:
            json.dump(self.results, fh, indent=2)

        self._print_table()
        return self.results

    def _run_variant(
        self,
        name:    str,
        config:  dict,
        train:   List[dict],
        val:     List[dict],
        test:    List[dict],
        vocab:   APIVocabulary,
        all_features: List[str],
        output_dir: str,
    ) -> dict:

        # Which feature indices are active?
        exclude = config["exclude_feat_prefix"]
        active_indices = [
            i for i, f in enumerate(all_features)
            if not any(f.startswith(p) for p in exclude)
        ]
        active_features = [all_features[i] for i in active_indices]
        num_tabular = len(active_features)

        logger.info("  Active tabular features: %d / %d",
                    num_tabular, len(all_features))
        if exclude:
            excluded = [f for f in all_features if f not in active_features]
            logger.info("  Excluded: %s…", ", ".join(excluded[:5]))

        # Datasets
        def make_ds(samples, augment=False):
            return AblationDataset(
                samples, vocab,
                active_feature_indices = active_indices,
                use_sequence  = config["use_sequence"],
                use_tabular   = config["use_tabular"],
                num_tabular_out = num_tabular,
                augmenter     = AdversarialAugmenter() if augment else None,
            )

        train_dl = DataLoader(make_ds(train, augment=True),
                              batch_size=BATCH_SIZE, shuffle=True)
        val_dl   = DataLoader(make_ds(val),   batch_size=BATCH_SIZE)
        test_dl  = DataLoader(make_ds(test),  batch_size=BATCH_SIZE)

        # Model
        model = HybridAntiVMDetector(
            vocab_size     = vocab.size,
            num_tabular    = num_tabular,
            d_model        = TRANSFORMER_D_MODEL,
            nhead          = TRANSFORMER_NHEAD,
            num_layers     = TRANSFORMER_LAYERS,
            ffn_dim        = TRANSFORMER_FFN_DIM,
            tabular_hidden = TABULAR_HIDDEN_DIM,
            dropout        = DROPOUT,
            max_seq_len    = MAX_SEQUENCE_LEN,
        ).to(self.device)

        criterion = nn.CrossEntropyLoss(label_smoothing=0.1)
        optimizer = torch.optim.AdamW(
            model.parameters(), lr=LEARNING_RATE, weight_decay=1e-4
        )
        scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
            optimizer, T_max=MAX_EPOCHS, eta_min=1e-6
        )

        best_auc = 0.0
        patience = 0
        ckpt_path = Path(output_dir) / f"{name}.pt"
        evaluator = Evaluator(model, vocab, device=str(self.device))

        # Training loop
        for epoch in range(1, MAX_EPOCHS + 1):
            model.train()
            total_loss = 0.0
            for batch in train_dl:
                tok = batch["tokens"].to(self.device)
                pad = batch["padding_mask"].to(self.device)
                tab = batch["tabular"].to(self.device)
                lbl = batch["label"].to(self.device)

                optimizer.zero_grad()
                loss = criterion(model(tok, tab, pad), lbl)
                loss.backward()
                nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                optimizer.step()
                total_loss += loss.item()
            scheduler.step()

            # Validation
            val_m = evaluator.evaluate(val_dl)
            val_auc = val_m["auc_roc"]

            logger.info("  Epoch %2d | loss=%.4f | val_auc=%.4f",
                        epoch, total_loss / len(train_dl), val_auc)

            if val_auc > best_auc:
                best_auc = val_auc
                patience = 0
                torch.save(model.state_dict(), ckpt_path)
            else:
                patience += 1
                if patience >= EARLY_STOPPING_PATIENCE:
                    logger.info("  Early stopping.")
                    break

        # Load best and evaluate on test
        # weights_only=True: a state_dict needs no arbitrary unpickling (CWE-502)
        model.load_state_dict(torch.load(ckpt_path, map_location=self.device, weights_only=True))
        test_m = evaluator.evaluate(test_dl)

        result = {
            "description":    config["description"],
            "n_features":     num_tabular,
            "use_sequence":   config["use_sequence"],
            "use_tabular":    config["use_tabular"],
            "best_val_auc":   round(best_auc, 4),
            "test_auc":       round(test_m["auc_roc"], 4),
            "test_f1":        round(test_m.get("anti_vm", {}).get("f1", 0), 4),
            "test_precision": round(test_m.get("anti_vm", {}).get("precision", 0), 4),
            "test_recall":    round(test_m.get("anti_vm", {}).get("recall", 0), 4),
            "test_accuracy":  round(test_m.get("accuracy", 0), 4),
        }
        logger.info("  TEST → AUC=%.4f  F1=%.4f", result["test_auc"], result["test_f1"])
        return result

    def _print_table(self):
        print("\n" + "═" * 80)
        print("  ABLATION STUDY RESULTS")
        print("═" * 80)
        header = f"  {'Variant':<22} {'Description':<38} {'AUC':>6} {'F1':>6}"
        print(header)
        print("  " + "-" * 76)

        # Sort: full model first, then by AUC descending
        ordered = sorted(
            self.results.items(),
            key=lambda x: (x[0] != "full_model", -x[1]["test_auc"])
        )

        full_auc = self.results.get("full_model", {}).get("test_auc", 0)
        for name, m in ordered:
            delta = m["test_auc"] - full_auc
            delta_str = f"({delta:+.4f})" if name != "full_model" else "  baseline"
            print(
                f"  {name:<22} {m['description']:<38} "
                f"{m['test_auc']:>6.4f} {m['test_f1']:>6.4f}  {delta_str}"
            )
        print("═" * 80)
        print()
        print("  Interpretation:")
        print("  • Largest drop when removing a component → that component matters most")
        print("  • If full_model >> no_differential → differential analysis is critical")
        print("  • If full_model >> sequence_only → tabular taint features are critical")
        print()


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

def main():
    p = argparse.ArgumentParser(description="Ablation study for Anti-VM detector")
    p.add_argument("--data",    required=True, help="Path to dataset.jsonl")
    p.add_argument("--output",  default="checkpoints/ablation/")
    p.add_argument("--seed",    type=int, default=42)
    p.add_argument("--device",  default="cuda" if torch.cuda.is_available() else "cpu")
    args = p.parse_args()

    # Load and process data
    raw = []
    with open(args.data) as fh:
        for line in fh:
            line = line.strip()
            if line:
                raw.append(json.loads(line))
    logger.info("Loaded %d samples", len(raw))

    ext  = FeatureExtractor()
    proc = ext.extract_all(raw)
    logger.info("Extracted %d tabular features", ext.num_tabular_features)

    labels = [s["label"] for s in proc]
    tv, test = train_test_split(proc, test_size=0.15, stratify=labels,
                                random_state=args.seed)
    tv_l = [s["label"] for s in tv]
    train, val = train_test_split(tv, test_size=0.15/0.85, stratify=tv_l,
                                  random_state=args.seed)

    vocab = APIVocabulary()
    vocab.build([s["api_sequence"] for s in train])
    for s in proc:
        s["tokens"] = vocab.encode(s["api_sequence"], MAX_SEQUENCE_LEN)

    runner = AblationRunner(device=args.device)
    runner.run(train, val, test, vocab, ext.tabular_feature_names, args.output)


if __name__ == "__main__":
    main()