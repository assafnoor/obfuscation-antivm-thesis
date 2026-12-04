"""
models/train.py — Training pipeline for the Anti-VM detector.

Dataset format (JSON lines, one sample per line):
    {
      "sha256":  "abc123...",
      "label":   1,                     // 0=benign, 1=anti_vm
      "reports": {
          "env_vanilla":        {...cape_report...},
          "env_hardened":       {...cape_report...},
          "env_baremetal_mimic":{...cape_report...}
      }
    }

Memory model — RAM is O(1) with respect to dataset size:
    Pass 1 — stream JSONL line-by-line → extract → write HDF5 → discard
    Pass 2 — stream HDF5 train indices → build vocabulary
    Pass 3 — stream HDF5 → encode tokens in-place
    Pass 4 — train:  one batch at a time via StreamingAntiVMDataset
    Pass 5 — evaluate on held-out test set

At no point is a list of raw samples or processed dicts held in RAM.

Fixes applied (v2):
    [FIX-1] Class-weighted CrossEntropyLoss  — combats 89/11 imbalance
    [FIX-2] FocalLoss                        — optional, replaces CE for harder cases
    [FIX-3] WeightedRandomSampler            — balanced batches without data duplication
    [FIX-4] Threshold calibration on val set — decouples ranking from decision boundary
    [FIX-5] Deprecated torch.cuda.amp calls  — replaced with torch.amp.*
    [FIX-6] all_labels passed into Trainer.fit() for weight computation
"""

import gc
import json
import logging
import os
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

import h5py
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.amp import GradScaler, autocast          # [FIX-5] was torch.cuda.amp
from torch.optim import AdamW
from torch.optim.lr_scheduler import CosineAnnealingLR
from torch.utils.data import Dataset, DataLoader, WeightedRandomSampler  # [FIX-3]

from sklearn.metrics import (
    average_precision_score, classification_report, roc_auc_score,
)
from sklearn.model_selection import train_test_split

from core.taint_approximator import HeuristicTaintApproximator
from core.differential_analyzer import DifferentialAnalyzer
from models.detector import AdversarialAugmenter, APIVocabulary, HybridAntiVMDetector
from security.model_integrity import load_verified_checkpoint, write_manifest
from resilience.atomic import atomic_write_bytes
from resilience.training_state import TrainingCheckpointer, capture_rng, restore_rng
from security.report_sanitizer import ReportSanitizer
from config import (
    ACCUM_STEPS,
    BATCH_SIZE,
    DROPOUT,
    EARLY_STOPPING_PATIENCE,
    HDF5_FEATURES_PATH,
    LEARNING_RATE,
    MAX_EPOCHS,
    MAX_SEQUENCE_LEN,
    MODEL_CHECKPOINT_DIR,
    TABULAR_HIDDEN_DIM,
    TRANSFORMER_D_MODEL,
    TRANSFORMER_FFN_DIM,
    TRANSFORMER_LAYERS,
    TRANSFORMER_NHEAD,
)

logger = logging.getLogger(__name__)

# ЛР 6: register the LZ4 filter for *reading* too. Before, hdf5plugin was imported only
# while the cache was written, so any later run that reused the cache (and every resumed
# run) failed in the DataLoader with "can't open directory (/usr/local/lib/plugin)".
try:
    import hdf5plugin  # noqa: F401,E402
except ImportError:          # gzip fallback needs no plugin
    hdf5plugin = None


def _compression() -> dict:
    """
    Keyword arguments for h5py ``create_dataset`` compression.

    LZ4 (via hdf5plugin) when available, otherwise gzip. h5py does not accept
    the bare string "lz4" — the filter must be passed as hdf5plugin.LZ4(),
    otherwise dataset creation fails with 'Compression filter "lz4" is
    unavailable' whenever hdf5plugin is installed.
    """
    try:
        import hdf5plugin
        return dict(hdf5plugin.LZ4())
    except ImportError:
        return {"compression": "gzip"}


# ─────────────────────────────────────────────────────────────────────────────
#  [FIX-2]  Focal Loss
#  Reduces the relative loss for well-classified examples so that training
#  focuses on hard / minority-class samples.
#  alpha  : per-class weight tensor  (same as class_weights in CE)
#  gamma  : focusing parameter — 0 → plain weighted CE, 2 is a common default
# ─────────────────────────────────────────────────────────────────────────────

class FocalLoss(nn.Module):
    """
    Focal Loss for binary / multi-class imbalanced problems.

        FL(p_t) = -alpha_t * (1 - p_t)^gamma * log(p_t)

    Args:
        alpha  : 1-D tensor of per-class weights [w_benign, w_anti_vm]
        gamma  : focusing exponent (0 = weighted CE, 2 = standard focal)
        label_smoothing: forwarded to cross_entropy for consistency
    """

    def __init__(
        self,
        alpha: torch.Tensor,
        gamma: float = 2.0,
        label_smoothing: float = 0.1,
    ):
        super().__init__()
        self.register_buffer("alpha", alpha)
        self.gamma           = gamma
        self.label_smoothing = label_smoothing

    def forward(self, logits: torch.Tensor, labels: torch.Tensor) -> torch.Tensor:
        # Per-sample CE (no reduction) with class weights + label smoothing
        ce = F.cross_entropy(
            logits, labels,
            weight=self.alpha,
            reduction="none",
            label_smoothing=self.label_smoothing,
        )
        # p_t = probability of the correct class
        pt   = torch.exp(-ce)
        loss = ((1.0 - pt) ** self.gamma) * ce
        return loss.mean()


# ─────────────────────────────────────────────────────────────────────────────
#  [FIX-3]  Balanced sampler factory
# ─────────────────────────────────────────────────────────────────────────────

def make_balanced_sampler(
    indices:    List[int],
    all_labels: List[int],
) -> WeightedRandomSampler:
    """
    Build a WeightedRandomSampler so that every class is seen equally
    per epoch — without duplicating samples on disk or in RAM.

    Each sample gets weight = 1 / count(its_class).
    num_samples = len(indices)  →  same epoch length as before.
    replacement=True is required for oversampling the minority.
    """
    labels  = np.array([all_labels[i] for i in indices])
    counts  = np.bincount(labels)                    # e.g. [54, 446]
    weights = 1.0 / counts[labels]                   # shape: (N,)
    return WeightedRandomSampler(
        weights     = torch.tensor(weights, dtype=torch.float64),
        num_samples = len(indices),
        replacement = True,
    )


# ─────────────────────────────────────────────────────────────────────────────
#  [FIX-1]  Class-weight helper
# ─────────────────────────────────────────────────────────────────────────────

def compute_class_weights(
    indices:    List[int],
    all_labels: List[int],
    device:     torch.device,
) -> torch.Tensor:
    """
    Inverse-frequency class weights.
        w_c = N / (n_classes * count_c)

    For 446 anti_vm and 54 benign out of 500:
        w_benign   = 500 / (2 * 54)  ≈ 4.63
        w_anti_vm  = 500 / (2 * 446) ≈ 0.56

    Returns a float32 tensor on `device`.
    """
    labels  = [all_labels[i] for i in indices]
    n       = len(labels)
    counts  = np.bincount(labels, minlength=2).astype(float)   # [n_benign, n_anti_vm]
    weights = n / (2.0 * counts)                               # inverse-frequency
    logger.info(
        "Class weights — benign: %.3f  anti_vm: %.3f  (from %d train samples)",
        weights[0], weights[1], n,
    )
    return torch.tensor(weights, dtype=torch.float32, device=device)


# ─────────────────────────────────────────────────────────────────────────────
#  Feature extractor  (unchanged — O(1) RAM)
# ─────────────────────────────────────────────────────────────────────────────

class FeatureExtractor:
    """
    Stateless, single-sample feature extractor.
    tabular_feature_names is frozen after the first successful extraction.
    """

    def __init__(self):
        self.taint_approx  = HeuristicTaintApproximator()
        self.diff_analyzer = DifferentialAnalyzer()
        self.sanitizer     = ReportSanitizer()
        self.tabular_feature_names: List[str] = []

    @property
    def num_tabular_features(self) -> int:
        return len(self.tabular_feature_names)

    def extract_one(self, raw: dict) -> Optional[dict]:
        if not isinstance(raw, dict):
            return None
        # Training data is built from malware reports too (boundary Г4):
        # sanitize before the extractors see it. Identical features for
        # well-formed reports; malformed parts are dropped, not crashed on.
        reports, _stats = self.sanitizer.sanitize_reports(raw.get("reports", {}))
        if not reports:
            return None

        vanilla      = reports.get("env_vanilla", next(iter(reports.values())))
        taint_feats  = self.taint_approx.extract(vanilla)
        diff_results = self.diff_analyzer.analyze(reports)
        diff_feats   = self.diff_analyzer.extract_features(diff_results)
        tabular_dict = {**taint_feats, **diff_feats}

        if not self.tabular_feature_names:
            self.tabular_feature_names = list(tabular_dict.keys())

        tabular = np.array(
            [float(tabular_dict.get(k, 0.0)) for k in self.tabular_feature_names],
            dtype=np.float32,
        )
        return {
            "sha256":       raw.get("sha256", ""),
            "label":        int(raw["label"]),
            "api_sequence": self._get_api_sequence(vanilla),
            "tabular":      tabular,
        }

    @staticmethod
    def _get_api_sequence(report: dict, max_calls: int = MAX_SEQUENCE_LEN) -> List[str]:
        seq: List[str] = []
        for proc in report.get("behavior", {}).get("processes", []):
            for call in proc.get("calls", []):
                name = call.get("api", "")
                if name:
                    seq.append(name)
                if len(seq) >= max_calls:
                    return seq
        return seq


# ─────────────────────────────────────────────────────────────────────────────
#  Pass 1 — Stream JSONL → HDF5  (unchanged)
# ─────────────────────────────────────────────────────────────────────────────

def _stream_jsonl(path: str) -> Iterator[dict]:
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield json.loads(line)


def build_hdf5_from_jsonl(
    jsonl_path: str,
    h5_path:    str,
    extractor:  FeatureExtractor,
) -> List[int]:
    Path(h5_path).parent.mkdir(parents=True, exist_ok=True)
    compress = _compression()
    vlen_str = h5py.special_dtype(vlen=bytes)
    all_labels: List[int] = []
    stored = 0
    # ЛР 6: build under a temporary name and rename at the end. Before, a run killed
    # during this pass left a partial cache that the next run accepted as complete
    # ("HDF5 cache exists — skipping extraction").
    final_path = Path(h5_path)
    partial = final_path.with_name(final_path.name + ".partial")

    with h5py.File(partial, "w") as f:
        f.attrs["num_samples"]        = 0
        f.attrs["feature_names_json"] = "[]"

        for raw_idx, raw in enumerate(_stream_jsonl(jsonl_path)):
            try:
                feat = extractor.extract_one(raw)
            except Exception as exc:
                logger.warning("Sample %d (%s): extraction failed — %s",
                               raw_idx, raw.get("sha256", "?"), exc)
                del raw
                continue

            if feat is None:
                logger.debug("Sample %d: no features produced, skipped.", raw_idx)
                del raw
                continue

            key = str(stored)
            grp = f.create_group(key)

            grp.create_dataset("tabular",
                               data=feat["tabular"],
                               **compress)

            api_bytes = np.array(
                [s.encode("utf-8") for s in feat["api_sequence"]] or [],
                dtype=object,
            )
            grp.create_dataset("api_seq", data=api_bytes, dtype=vlen_str)
            grp.create_dataset("tokens", data=np.zeros(1, dtype=np.int32))
            grp.attrs["label"]  = feat["label"]
            grp.attrs["sha256"] = feat["sha256"]

            all_labels.append(feat["label"])
            stored += 1

            if stored % 500 == 0:
                logger.info("  … %d samples written to HDF5", stored)

            del raw, feat

        f.attrs["num_samples"]        = stored
        f.attrs["feature_names_json"] = json.dumps(extractor.tabular_feature_names)

    os.replace(partial, final_path)
    logger.info("Pass 1 complete: %d samples → %s", stored, h5_path)
    return all_labels


# ─────────────────────────────────────────────────────────────────────────────
#  Pass 2 — Build vocabulary  (unchanged)
# ─────────────────────────────────────────────────────────────────────────────

def build_vocab_from_hdf5(h5_path: str, train_indices: List[int]) -> APIVocabulary:
    sequences: List[List[str]] = []
    with h5py.File(h5_path, "r") as f:
        for idx in train_indices:
            raw_seq = [b.decode("utf-8") for b in f[str(idx)]["api_seq"][:]]
            sequences.append(raw_seq)

    vocab = APIVocabulary()
    vocab.build(sequences)
    del sequences
    gc.collect()
    return vocab


# ─────────────────────────────────────────────────────────────────────────────
#  Pass 3 — Encode tokens in HDF5  (unchanged)
# ─────────────────────────────────────────────────────────────────────────────

def encode_tokens_in_hdf5(
    h5_path:     str,
    vocab:       APIVocabulary,
    num_samples: int,
) -> None:
    compress = _compression()
    with h5py.File(h5_path, "a") as f:
        for i in range(num_samples):
            grp     = f[str(i)]
            api_seq = [b.decode("utf-8") for b in grp["api_seq"][:]]
            tokens  = vocab.encode(api_seq, MAX_SEQUENCE_LEN)
            del grp["tokens"]
            grp.create_dataset(
                "tokens",
                data=np.array(tokens, dtype=np.int32),
                **compress,
            )
            if (i + 1) % 1000 == 0:
                logger.info("  … encoded %d / %d tokens", i + 1, num_samples)
        # ЛР 6: the marker is set only after the last sample, so an interrupted
        # pass is repeated (encoding is idempotent) instead of being skipped.
        f.attrs["tokens_encoded"] = True

    logger.info("Pass 3 complete: token encoding done.")


def tokens_already_encoded(h5_path: str, num_samples: int) -> bool:
    """ЛР 6: the ЛР 2 check looked at sample 0 only — after a crash in Pass 3 it
    reported "done" while later samples still held placeholder tokens."""
    with h5py.File(h5_path, "r") as f:
        if "tokens_encoded" in f.attrs:
            return bool(f.attrs["tokens_encoded"])
        # cache written before ЛР 6: Pass 3 runs in index order, so the last sample decides
        return num_samples > 0 and f[str(num_samples - 1)]["tokens"].shape[0] > 1


# ─────────────────────────────────────────────────────────────────────────────
#  Streaming PyTorch Dataset  (unchanged)
# ─────────────────────────────────────────────────────────────────────────────

class StreamingAntiVMDataset(Dataset):
    def __init__(
        self,
        h5_path:   str,
        indices:   List[int],
        vocab:     APIVocabulary,
        augmenter: Optional[AdversarialAugmenter] = None,
        max_len:   int = MAX_SEQUENCE_LEN,
    ):
        self.h5_path   = h5_path
        self.indices   = indices
        self.vocab     = vocab
        self.augmenter = augmenter
        self.max_len   = max_len
        self._file: Optional[h5py.File] = None

    def _get_file(self) -> h5py.File:
        if self._file is None:
            self._file = h5py.File(self.h5_path, "r", swmr=True)
        return self._file

    def __len__(self) -> int:
        return len(self.indices)

    def __getitem__(self, pos: int) -> dict:
        grp = self._get_file()[str(self.indices[pos])]

        label   = int(grp.attrs["label"])
        tabular = grp["tabular"][:]
        tokens  = list(grp["tokens"][:self.max_len])

        if self.augmenter and label == 1:
            tokens = self.augmenter.augment_token_sequence(tokens, self.vocab)

        tokens  = tokens[:self.max_len]
        seq_len = len(tokens)
        pad_len = self.max_len - seq_len
        tokens  = tokens + [APIVocabulary.PAD_IDX] * pad_len

        return {
            "tokens":       torch.tensor(tokens,                            dtype=torch.long),
            "padding_mask": torch.tensor([False]*seq_len + [True]*pad_len,  dtype=torch.bool),
            "tabular":      torch.tensor(tabular,                           dtype=torch.float),
            "label":        torch.tensor(label,                             dtype=torch.long),
        }

    def __del__(self):
        if self._file is not None:
            try:
                self._file.close()
            except Exception:
                pass


# ─────────────────────────────────────────────────────────────────────────────
#  Trainer  — all four fixes integrated
# ─────────────────────────────────────────────────────────────────────────────

class Trainer:
    """
    Mixed Precision (AMP fp16) + Gradient Accumulation + Early Stopping.

    Changes vs v1:
        • fit() accepts all_labels to compute class weights          [FIX-1]
        • FocalLoss used as criterion instead of plain CE            [FIX-2]
        • WeightedRandomSampler balances each training batch         [FIX-3]
        • find_best_threshold() calibrates on val set post-training  [FIX-4]
        • torch.amp.* instead of deprecated torch.cuda.amp.*        [FIX-5]
    """

    def __init__(
        self,
        device:      str = "cuda" if torch.cuda.is_available() else "cpu",
        accum_steps: int = ACCUM_STEPS,
        focal_gamma: float = 2.0,       # 0 → weighted CE, 2 → standard focal
    ):
        self.device      = torch.device(device)
        self.accum_steps = max(1, accum_steps)
        self.use_amp     = self.device.type == "cuda"
        self.focal_gamma = focal_gamma

        # [FIX-5] correct constructor for non-deprecated API
        self.scaler = GradScaler(device=self.device.type, enabled=self.use_amp)

        logger.info(
            "Device: %s | AMP: %s | Accum steps: %d | Focal γ: %.1f",
            self.device, self.use_amp, self.accum_steps, self.focal_gamma,
        )

    # ── public ───────────────────────────────────────────────────────────

    def fit(
        self,
        h5_path:        str,
        train_indices:  List[int],
        val_indices:    List[int],
        vocab:          APIVocabulary,
        num_tabular:    int,
        all_labels:     List[int],       # [FIX-1, FIX-3] needed for weights & sampler
        checkpoint_dir: str = MODEL_CHECKPOINT_DIR,
        feature_names:  Optional[List[str]] = None,
        resume:         bool = False,
        state_dir:      Optional[str] = None,
    ) -> HybridAntiVMDetector:
        """
        ЛР 6: after every epoch the full training state is stored as a verifiable
        generation in `state_dir` (default <checkpoint_dir>/train_state); with
        resume=True training continues from the newest valid generation instead of
        epoch 1. The best checkpoint is written atomically (write → fsync → rename).
        """

        Path(checkpoint_dir).mkdir(parents=True, exist_ok=True)
        self.resumed_from_epoch: Optional[int] = None
        states = TrainingCheckpointer(state_dir or Path(checkpoint_dir) / "train_state")
        if not resume:
            states.clear()           # generations of an older run must not mix with this one
        augmenter = AdversarialAugmenter(drop_prob=0.15)
        n_workers = min(4, os.cpu_count() or 1)

        # [FIX-3] balanced sampler — replaces shuffle=True
        sampler = make_balanced_sampler(train_indices, all_labels)
        train_dl = DataLoader(
            StreamingAntiVMDataset(h5_path, train_indices, vocab, augmenter),
            batch_size  = BATCH_SIZE,
            sampler     = sampler,      # mutually exclusive with shuffle
            num_workers = n_workers,
            pin_memory  = self.use_amp,
            persistent_workers = (n_workers > 0),
        )
        val_dl = DataLoader(
            StreamingAntiVMDataset(h5_path, val_indices, vocab),
            batch_size  = BATCH_SIZE,
            shuffle     = False,
            num_workers = n_workers,
        )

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

        # [FIX-1] + [FIX-2] — class-weighted Focal Loss
        class_weights = compute_class_weights(train_indices, all_labels, self.device)
        criterion = FocalLoss(
            alpha           = class_weights,
            gamma           = self.focal_gamma,
            label_smoothing = 0.1,
        )

        optimizer = AdamW(model.parameters(), lr=LEARNING_RATE, weight_decay=1e-4)
        scheduler = CosineAnnealingLR(optimizer, T_max=MAX_EPOCHS, eta_min=1e-6)

        best_val_auc     = 0.0
        patience_counter = 0
        best_path        = Path(checkpoint_dir) / "best_model.pt"
        best_weights: Optional[dict] = None
        best_epoch       = 0
        start_epoch      = 1
        stopped          = False

        def _meta(epoch: int) -> dict:
            return {"epoch": epoch, "val_auc": round(best_val_auc, 6), "vocab_size": vocab.size,
                    "num_tabular": num_tabular, "producer": "models/train.py"}

        if resume:
            st, rejected = states.load_latest(map_location=self.device)
            for r in rejected:
                logger.warning("training state rejected: %s", r)
            if st is not None:
                model.load_state_dict(st["model"])
                optimizer.load_state_dict(st["optimizer"])
                scheduler.load_state_dict(st["scheduler"])
                self.scaler.load_state_dict(st["scaler"])
                best_val_auc     = float(st["best_val_auc"])
                patience_counter = int(st["patience"])
                best_weights     = st.get("best_model")
                best_epoch       = int(st.get("best_epoch", 0))
                stopped          = bool(st.get("stopped", False))
                restore_rng(st.get("rng"))
                start_epoch      = int(st["epoch"]) + 1
                self.resumed_from_epoch = int(st["epoch"])
                logger.info("Resuming training after epoch %d (best AUC %.4f)", st["epoch"], best_val_auc)
            else:
                logger.info("No valid training state found — starting from epoch 1")

        for epoch in range(start_epoch, MAX_EPOCHS + 1):
            if stopped:
                break
            train_loss  = self._train_epoch(model, train_dl, criterion, optimizer)
            val_metrics = self._evaluate(model, val_dl)
            scheduler.step()

            logger.info(
                "Epoch %3d | loss=%.4f | val_auc=%.4f | val_f1=%.4f | val_recall=%.4f",
                epoch, train_loss,
                val_metrics["auc"],
                val_metrics["f1_anti_vm"],
                val_metrics["recall"],
            )

            if val_metrics["auc"] > best_val_auc:
                best_val_auc     = float(val_metrics["auc"])
                patience_counter = 0
                best_epoch       = epoch
                best_weights     = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
                self._write_best(best_path, best_weights, epoch, best_val_auc, vocab, feature_names,
                                 _meta(epoch))
                logger.info("  ✓ Checkpoint saved (AUC=%.4f) + manifest", best_val_auc)
            else:
                patience_counter += 1
                if patience_counter >= EARLY_STOPPING_PATIENCE:
                    logger.info("Early stopping at epoch %d", epoch)
                    stopped = True

            # ЛР 6: one verifiable generation of the full state per epoch
            states.save({
                "epoch":        epoch,
                "model":        model.state_dict(),
                "optimizer":    optimizer.state_dict(),
                "scheduler":    scheduler.state_dict(),
                "scaler":       self.scaler.state_dict(),
                "best_val_auc": best_val_auc,
                "best_epoch":   best_epoch,
                "best_model":   best_weights,
                "patience":     patience_counter,
                "stopped":      stopped,
                "rng":          capture_rng(),
            })

        # ЛР 6: write the best checkpoint once more from memory, so a torn write of an
        # earlier epoch (crash between checkpoint and manifest) cannot survive the run.
        if best_weights is not None:
            self._write_best(best_path, best_weights, best_epoch, best_val_auc, vocab, feature_names,
                             _meta(best_epoch))

        # Reload through the same verified path used at inference (CWE-502 fix:
        # was weights_only=False, which can execute code from a crafted file).
        checkpoint, _ = load_verified_checkpoint(best_path, map_location=self.device)
        model.load_state_dict(checkpoint["model"])
        logger.info("Training complete. Best val AUC: %.4f", best_val_auc)
        return model

    @staticmethod
    def _write_best(best_path: Path, weights: dict, epoch: int, val_auc: float, vocab,
                    feature_names, metadata: dict) -> None:
        """
        Only plain Python / tensor types, so the checkpoint loads with
        torch.load(weights_only=True). Feature names travel inside the
        checkpoint and are therefore covered by the manifest hash.
        ЛР 6: checkpoint and manifest are both written (and hashed) in a staging
        directory first, then renamed into place one after the other. Before, the
        checkpoint was overwritten in place and the manifest computed afterwards,
        so a kill in between left a pair that failed verification. What remains
        is the gap between two renames; the serving side does not depend on it at
        all — it loads from the model registry (resilience/model_registry.py).
        """
        import io
        import secrets
        import shutil
        from resilience.atomic import fsync_dir
        from security.model_integrity import manifest_path
        buf = io.BytesIO()
        torch.save({
            "epoch":         epoch,
            "model":         weights,
            "val_auc":       val_auc,
            "vocab":         vocab.api_to_idx,
            "feature_names": list(feature_names or []),
        }, buf)
        stage = best_path.parent / f".{best_path.name}.{secrets.token_hex(4)}.staging"
        stage.mkdir(parents=True)
        try:
            staged = stage / best_path.name
            atomic_write_bytes(staged, buf.getvalue(), mode=0o644)
            write_manifest(staged, metadata=metadata)
            os.replace(staged, best_path)
            os.replace(manifest_path(staged), manifest_path(best_path))
            fsync_dir(best_path.parent)
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    # [FIX-4] ─────────────────────────────────────────────────────────────
    @torch.no_grad()
    def find_best_threshold(
        self,
        model:       HybridAntiVMDetector,
        h5_path:     str,
        val_indices: List[int],
        vocab:       APIVocabulary,
        metric:      str = "f1",        # "f1" | "precision" | "recall"
        beta:        float = 1.0,       # F-beta; 1=F1, 2=recall-biased
    ) -> float:
        """
        Sweep thresholds on the validation set and return the one that
        maximises F-beta for the anti_vm class.

        Why val and not test?
            Using test for threshold selection would leak test information.
            Val set is the correct split for post-training calibration.

        Args:
            metric : "f1" searches for best F-beta.
                     "recall" returns the threshold that hits recall ≥ 0.90
                     while keeping precision above a minimal floor (0.50).
            beta   : F-beta weight (1=F1, 2=weights recall more).

        Returns:
            best_threshold : float in (0, 1)
        """
        val_dl = DataLoader(
            StreamingAntiVMDataset(h5_path, val_indices, vocab),
            batch_size = BATCH_SIZE,
            shuffle    = False,
        )
        all_labels_list: List[int]   = []
        all_probs_list:  List[float] = []
        model.eval()

        for batch in val_dl:
            tokens = batch["tokens"].to(self.device, non_blocking=True)
            pmask  = batch["padding_mask"].to(self.device, non_blocking=True)
            tab    = batch["tabular"].to(self.device, non_blocking=True)

            # [FIX-5] correct autocast device argument
            with autocast(device_type=self.device.type, enabled=self.use_amp):
                probs = model.predict_proba(tokens, tab, pmask)

            all_labels_list.extend(batch["label"].numpy().tolist())
            all_probs_list.extend(probs[:, 1].cpu().float().numpy().tolist())

        y = np.array(all_labels_list)
        p = np.array(all_probs_list)

        best_t    = 0.5
        best_score = 0.0
        thresholds = np.arange(0.05, 0.96, 0.05)

        for t in thresholds:
            rep = classification_report(
                y, (p >= t).astype(int),
                target_names = ["benign", "anti_vm"],
                output_dict  = True,
                zero_division = 0,
            )["anti_vm"]

            prec  = rep["precision"]
            rec   = rep["recall"]

            if metric == "recall":
                # favour high recall; require at least 50% precision
                if rec >= 0.90 and prec >= 0.50:
                    logger.info(
                        "  threshold=%.2f → precision=%.3f recall=%.3f (recall≥0.90 hit)",
                        t, prec, rec,
                    )
                    best_t = t
                    break
                score = rec  # fallback: maximise recall
            else:
                # F-beta
                if (beta**2 * prec + rec) > 0:
                    score = (1 + beta**2) * prec * rec / (beta**2 * prec + rec)
                else:
                    score = 0.0

            if score > best_score:
                best_score, best_t = score, t

        logger.info(
            "Threshold calibration complete → best_t=%.2f  val_score=%.4f",
            best_t, best_score,
        )
        return float(best_t)

    def evaluate_test_set(
        self,
        model:        HybridAntiVMDetector,
        h5_path:      str,
        test_indices: List[int],
        vocab:        APIVocabulary,
        threshold:    float = 0.5,       # [FIX-4] accept calibrated threshold
    ) -> dict:
        test_dl = DataLoader(
            StreamingAntiVMDataset(h5_path, test_indices, vocab),
            batch_size = BATCH_SIZE,
        )
        metrics = self._evaluate(model, test_dl, threshold=threshold)
        logger.info("\n=== TEST SET RESULTS (threshold=%.2f) ===", threshold)
        for k, v in metrics.items():
            logger.info("  %-22s %.4f", k, v)
        return metrics

    # ── private ──────────────────────────────────────────────────────────

    def _train_epoch(
        self,
        model:      nn.Module,
        dataloader: DataLoader,
        criterion:  nn.Module,
        optimizer:  torch.optim.Optimizer,
    ) -> float:
        model.train()
        total_loss = 0.0
        optimizer.zero_grad()

        for step, batch in enumerate(dataloader):
            tokens       = batch["tokens"].to(self.device, non_blocking=True)
            padding_mask = batch["padding_mask"].to(self.device, non_blocking=True)
            tabular      = batch["tabular"].to(self.device, non_blocking=True)
            labels       = batch["label"].to(self.device, non_blocking=True)

            # [FIX-5] correct autocast API
            with autocast(device_type=self.device.type, enabled=self.use_amp):
                logits = model(tokens, tabular, padding_mask)
                loss   = criterion(logits, labels) / self.accum_steps

            self.scaler.scale(loss).backward()
            total_loss += loss.item() * self.accum_steps

            if (step + 1) % self.accum_steps == 0:
                self.scaler.unscale_(optimizer)
                nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                self.scaler.step(optimizer)
                self.scaler.update()
                optimizer.zero_grad()

        # Flush remaining gradients from last incomplete accumulation window
        if len(dataloader) % self.accum_steps != 0:
            self.scaler.unscale_(optimizer)
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            self.scaler.step(optimizer)
            self.scaler.update()
            optimizer.zero_grad()

        return total_loss / len(dataloader)

    @torch.no_grad()
    def _evaluate(
        self,
        model:      nn.Module,
        dataloader: DataLoader,
        threshold:  float = 0.5,         # [FIX-4] configurable threshold
    ) -> dict:
        model.eval()
        all_labels: List[int]   = []
        all_probs:  List[float] = []

        for batch in dataloader:
            tokens       = batch["tokens"].to(self.device, non_blocking=True)
            padding_mask = batch["padding_mask"].to(self.device, non_blocking=True)
            tabular      = batch["tabular"].to(self.device, non_blocking=True)

            # [FIX-5]
            with autocast(device_type=self.device.type, enabled=self.use_amp):
                probs = model.predict_proba(tokens, tabular, padding_mask)

            all_labels.extend(batch["label"].numpy().tolist())
            all_probs.extend(probs[:, 1].cpu().float().numpy().tolist())

        y     = np.array(all_labels)
        p     = np.array(all_probs)
        preds = (p >= threshold).astype(int)   # [FIX-4] use calibrated threshold
        both  = len(np.unique(y)) > 1

        report = classification_report(
            y, preds,
            target_names  = ["benign", "anti_vm"],
            output_dict   = True,
            zero_division = 0,
        )
        return {
            "auc":        roc_auc_score(y, p)            if both else 0.0,
            "ap":         average_precision_score(y, p)  if both else 0.0,
            "f1_anti_vm": report["anti_vm"]["f1-score"],
            "precision":  report["anti_vm"]["precision"],
            "recall":     report["anti_vm"]["recall"],
            "accuracy":   report["accuracy"],
            "threshold":  threshold,
        }


# ─────────────────────────────────────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────────────────────────────────────

def run_training(
    data_path: str,
    h5_path: str = HDF5_FEATURES_PATH,
    checkpoint_dir: str = MODEL_CHECKPOINT_DIR,
    resume: bool = False,
    publish: bool = True,
    actor: str = "ml_engineer",
) -> dict:
    """
    Full pipeline:
        Pass 1  extraction     O(1)  RAM
        Pass 2  vocab          O(V)  RAM  (freed after build)
        Pass 3  token encoding O(1)  RAM
        Pass 4  training       O(B)  RAM  (one batch at a time)
        Pass 5  evaluation     O(B)  RAM

    Fixes active in this run:
        [FIX-1] Class-weighted loss
        [FIX-2] FocalLoss (γ=2) instead of plain CrossEntropyLoss
        [FIX-3] WeightedRandomSampler for balanced batches
        [FIX-4] Threshold calibration on val set → applied to test evaluation
        [FIX-5] torch.amp.* (no deprecation warnings)
    """
    logging.basicConfig(
        level  = logging.INFO,
        format = "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    extractor = FeatureExtractor()

    # ── Pass 1 ───────────────────────────────────────────────────────────
    if Path(h5_path).exists():
        logger.info("HDF5 cache exists — skipping extraction.")
        with h5py.File(h5_path, "r") as f:
            num_samples = int(f.attrs["num_samples"])
            all_labels  = [int(f[str(i)].attrs["label"]) for i in range(num_samples)]
            extractor.tabular_feature_names = json.loads(
                f.attrs.get("feature_names_json", "[]")
            )
    else:
        logger.info("Pass 1 — streaming extraction from %s …", data_path)
        all_labels  = build_hdf5_from_jsonl(data_path, h5_path, extractor)
        num_samples = len(all_labels)

    pos = sum(all_labels)
    logger.info(
        "Dataset: %d samples | anti_vm: %d (%.1f%%)  benign: %d (%.1f%%) | %d tabular features",
        num_samples,
        pos,            100 * pos / num_samples,
        num_samples - pos, 100 * (num_samples - pos) / num_samples,
        extractor.num_tabular_features,
    )

    # ── Stratified split ─────────────────────────────────────────────────
    all_idx = list(range(num_samples))
    train_val_idx, test_idx = train_test_split(
        all_idx, test_size=0.15, stratify=all_labels, random_state=42,
    )
    tv_labels = [all_labels[i] for i in train_val_idx]
    train_idx, val_idx = train_test_split(
        train_val_idx, test_size=0.15 / 0.85, stratify=tv_labels, random_state=42,
    )
    logger.info(
        "Split — train: %d  val: %d  test: %d",
        len(train_idx), len(val_idx), len(test_idx),
    )

    # ── Pass 2 ───────────────────────────────────────────────────────────
    logger.info("Pass 2 — building vocabulary from training set…")
    vocab = build_vocab_from_hdf5(h5_path, train_idx)
    logger.info("Vocabulary size: %d", vocab.size)

    # ── Pass 3 ───────────────────────────────────────────────────────────
    tokens_encoded = tokens_already_encoded(h5_path, num_samples)

    if not tokens_encoded:
        logger.info("Pass 3 — encoding tokens into HDF5…")
        encode_tokens_in_hdf5(h5_path, vocab, num_samples)
    else:
        logger.info("Pass 3 — tokens already encoded, skipping.")

    # ── Pass 4: Train ────────────────────────────────────────────────────
    trainer = Trainer(focal_gamma=2.0)
    model   = trainer.fit(
        h5_path        = h5_path,
        train_indices  = train_idx,
        val_indices    = val_idx,
        vocab          = vocab,
        num_tabular    = extractor.num_tabular_features,
        all_labels     = all_labels,           # [FIX-1, FIX-3]
        checkpoint_dir = checkpoint_dir,
        feature_names  = extractor.tabular_feature_names,
        resume         = resume,
    )

    # ── [FIX-4] Threshold calibration ────────────────────────────────────
    logger.info("Calibrating decision threshold on validation set…")
    best_threshold = trainer.find_best_threshold(
        model       = model,
        h5_path     = h5_path,
        val_indices = val_idx,
        vocab       = vocab,
        metric      = "f1",     # change to "recall" if missing anti_vm is costlier
        beta        = 1.0,
    )

    # ── Pass 5: Evaluate ─────────────────────────────────────────────────
    test_metrics = trainer.evaluate_test_set(
        model        = model,
        h5_path      = h5_path,
        test_indices = test_idx,
        vocab        = vocab,
        threshold    = best_threshold,   # [FIX-4] calibrated, not 0.5
    )
    # ── ЛР 6: publish into the versioned registry (atomic activation, rollback) ──
    registry_version = None
    if publish:
        from resilience.model_registry import ModelRegistry
        registry_version = ModelRegistry(Path(checkpoint_dir) / "registry").publish(
            Path(checkpoint_dir) / "best_model.pt",
            metadata={"test_auc": round(float(test_metrics.get("auc", 0.0)), 6),
                      "threshold": float(best_threshold)},
            actor=actor,
        )
        logger.info("Published to model registry as %s", registry_version)
    TrainingCheckpointer(Path(checkpoint_dir) / "train_state").clear()   # the run is complete

    return {
        "test":       {k: float(v) for k, v in test_metrics.items()},
        "threshold":  float(best_threshold),
        "checkpoint": str(Path(checkpoint_dir) / "best_model.pt"),
        "registry_version": registry_version,
        "resumed_from_epoch": trainer.resumed_from_epoch,
    }


if __name__ == "__main__":
    import sys
    from security.access_control import AccessDenied, Principal, get_controller

    _flags = {a for a in sys.argv[1:] if a.startswith("--")}
    _pos   = [a for a in sys.argv[1:] if not a.startswith("--")]
    _data  = _pos[0] if len(_pos) > 0 else "data/dataset.jsonl"
    _cache = _pos[1] if len(_pos) > 1 else HDF5_FEATURES_PATH
    _resume = "--resume" in _flags          # ЛР 6: continue an interrupted run

    # ЛР 5: one correlation id for all records of this training run
    import uuid
    os.environ.setdefault("ANTIVM_CORRELATION_ID", uuid.uuid4().hex[:16])

    # ЛР 3, Таблица 3: only the ML engineer reads datasets and creates checkpoints
    _principal  = Principal.from_env()
    _controller = get_controller()
    try:
        _controller.enforce(_principal, "datasets", "read")
        _controller.enforce(_principal, "model_checkpoints", "create")
    except AccessDenied as exc:
        print(f"ACCESS DENIED: {exc}\nTraining requires ANTIVM_ROLE=ml_engineer", file=sys.stderr)
        sys.exit(3)

    _result = run_training(_data, _cache, resume=_resume, actor=_principal.user)
    if _result.get("resumed_from_epoch"):
        _controller.audit.record("training_resumed", actor=_principal.user, role=_principal.role_label,
                                 dataset=Path(_data).name, after_epoch=_result["resumed_from_epoch"])
    _controller.audit.record(
        "model_trained", actor=_principal.user, role=_principal.role_label,
        dataset=Path(_data).name, checkpoint=_result["checkpoint"],
        test_auc=round(_result["test"].get("auc", 0.0), 4), threshold=_result["threshold"],
    )
    if _result.get("registry_version"):
        _controller.audit.record("model_published", actor=_principal.user, role=_principal.role_label,
                                 version=_result["registry_version"], source="best_model.pt", activated=True)