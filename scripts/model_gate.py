#!/usr/bin/env python3
"""
Quality gate 6 — model check (ЛР 3, Таблица 11; requirement ТБ-3).

1. Train on a synthetic benchmark with models/train.py (the real training path).
2. Block if test AUC / F1 fall below the baseline in security/model_gate.json.
3. Load the checkpoint through the production path (manifest verification +
   weights_only), then score a fresh hold-out set twice: clean, and with
   benign "noise" API calls injected into every trace — a cheap stand-in for
   an evasion attempt that pads the trace to dilute probe → sink chains.
   Block if AUC drops by more than the allowed margin.

Writes a JSON report (for the CI artifact) and exits 1 on failure.

Usage:  python scripts/model_gate.py --workdir /tmp/model-gate --report model_gate_report.json
"""

import argparse
import copy
import hashlib
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sklearn.metrics import roc_auc_score  # noqa: E402

from models.train import run_training  # noqa: E402
from pipeline import AntiVMPipeline  # noqa: E402
from security.audit import AuditLogger  # noqa: E402
from utils.data_generator import DatasetGenerator  # noqa: E402

NOISE_APIS = ["GetSystemTimeAsFileTime", "HeapAlloc", "EnterCriticalSection",
              "LeaveCriticalSection", "GetLastError", "HeapFree"]


def inject_noise(reports: dict, rate: float, seed: int) -> dict:
    """Insert benign API calls after ~rate of calls; same random stream for every environment."""
    out = copy.deepcopy(reports)
    for env_report in out.values():
        rng = random.Random(seed)
        for proc in env_report.get("behavior", {}).get("processes", []):
            noisy = []
            for call in proc.get("calls", []):
                noisy.append(call)
                if rng.random() < rate:
                    noisy.append({"api": rng.choice(NOISE_APIS), "arguments": [],
                                  "return_value": "0", "timestamp": call.get("timestamp", "0")})
            proc["calls"] = noisy
    return out


def score(pipe: AntiVMPipeline, samples: list, noise_rate: float = 0.0) -> float:
    y, p = [], []
    for s in samples:
        reports = s["reports"]
        if noise_rate:
            seed = int(hashlib.sha256(s["sha256"].encode()).hexdigest()[:8], 16)
            reports = inject_noise(reports, noise_rate, seed)
        y.append(int(s["label"]))
        p.append(pipe.analyze_from_reports(s["sha256"], reports).confidence)
    return float(roc_auc_score(y, p))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", type=Path, default=Path("model_gate_work"))
    ap.add_argument("--report", type=Path, default=Path("model_gate_report.json"))
    ap.add_argument("--baseline", type=Path, default=ROOT / "security" / "model_gate.json")
    args = ap.parse_args()

    cfg = json.loads(args.baseline.read_text(encoding="utf-8"))
    work = args.workdir
    work.mkdir(parents=True, exist_ok=True)

    train_jsonl = work / "train.jsonl"
    DatasetGenerator(seed=42).generate(cfg["samples_per_class"], cfg["samples_per_class"], str(train_jsonl))
    holdout = DatasetGenerator(seed=4242).generate(cfg["holdout_per_class"], cfg["holdout_per_class"],
                                                   str(work / "holdout.jsonl"))

    h5 = work / "features.h5"
    if h5.exists():
        h5.unlink()
    result = run_training(str(train_jsonl), str(h5), checkpoint_dir=str(work / "checkpoints"))

    pipe = AntiVMPipeline.load(result["checkpoint"], feature_names_path=None, use_cape=False,
                               audit=AuditLogger(work / "audit.jsonl"))
    clean_auc = score(pipe, holdout)
    noisy_auc = score(pipe, holdout, cfg["noise_rate"])

    checks = {
        "test_auc":      (result["test"]["auc"], ">=", cfg["min_test_auc"]),
        "test_f1":       (result["test"]["f1_anti_vm"], ">=", cfg["min_test_f1"]),
        "auc_drop_noise": (round(clean_auc - noisy_auc, 4), "<=", cfg["max_auc_drop_under_noise"]),
    }
    passed = {
        name: (value >= limit if op == ">=" else value <= limit)
        for name, (value, op, limit) in checks.items()
    }
    report = {
        "passed": all(passed.values()),
        "checks": {k: {"value": v[0], "rule": f"{v[1]} {v[2]}", "ok": passed[k]} for k, v in checks.items()},
        "holdout_auc_clean": round(clean_auc, 4),
        "holdout_auc_noise": round(noisy_auc, 4),
        "threshold": result["threshold"],
        "checkpoint": result["checkpoint"],
    }
    args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        print("MODEL GATE FAILED", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
