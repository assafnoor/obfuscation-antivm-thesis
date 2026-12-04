"""
resilience/training_state.py — resumable training (ЛР 6, ОДТ.3: recovery of an interrupted job).

Training the HybridAntiVMDetector on CPU takes hours. In the ЛР 2 code an OOM
kill, a reboot or Ctrl-C threw all of it away: the next run started at epoch 1.

After every epoch the trainer stores a *generation* of its state:

    train_state.e0007.pt               model, optimiser, scheduler, AMP scaler,
                                       best weights, best AUC, patience, RNG states
    train_state.e0007.pt.manifest.json SHA-256 (security.model_integrity)

A new generation is written next to the old one (atomic write + manifest), and
only then are generations older than the last two removed. A crash at any moment
leaves at least one complete, verifiable generation. On resume the newest
generation that passes the hash check is loaded with torch.load(weights_only=True)
— a training-state file is an input like any checkpoint (CWE-502), so it gets the
same treatment.

RNG states are restored too, so the resumed run draws the same batches it would
have drawn without the interruption.
"""

from __future__ import annotations

import io
import random
import re
from pathlib import Path
from typing import Any, List, Optional, Tuple

from resilience.atomic import atomic_write_bytes
from security.model_integrity import load_verified_checkpoint, manifest_path, write_manifest

_GEN_RE = re.compile(r"^train_state\.e(\d{4,})\.pt$")


def capture_rng() -> dict:
    import numpy as np
    import torch
    name, keys, pos, has_gauss, cached = np.random.get_state()
    return {
        "torch": torch.get_rng_state(),
        "numpy": [str(name), [int(k) for k in keys], int(pos), int(has_gauss), float(cached)],
        "python": random.getstate(),
    }


def restore_rng(state: Optional[dict]) -> None:
    if not state:
        return
    import numpy as np
    import torch
    if state.get("torch") is not None:
        torch.set_rng_state(state["torch"])
    if state.get("numpy"):
        name, keys, pos, has_gauss, cached = state["numpy"]
        np.random.set_state((name, np.array(keys, dtype=np.uint32), pos, has_gauss, cached))
    if state.get("python"):
        py = state["python"]
        random.setstate((py[0], tuple(py[1]), py[2]))


class TrainingCheckpointer:
    def __init__(self, directory: Path | str, keep: int = 2):
        self.dir = Path(directory)
        self.keep = max(2, keep)

    def generations(self) -> List[Tuple[int, Path]]:
        if not self.dir.is_dir():
            return []
        out = []
        for p in self.dir.iterdir():
            m = _GEN_RE.match(p.name)
            if m:
                out.append((int(m.group(1)), p))
        return sorted(out)

    def save(self, state: dict) -> Path:
        import torch
        epoch = int(state["epoch"])
        buf = io.BytesIO()
        torch.save(state, buf)
        path = self.dir / f"train_state.e{epoch:04d}.pt"
        atomic_write_bytes(path, buf.getvalue())
        write_manifest(path, metadata={"kind": "training_state", "epoch": epoch}, signing_key_path=None)
        for _, old in self.generations()[:-self.keep]:
            for f in (old, manifest_path(old)):
                try:
                    f.unlink()
                except OSError:
                    pass
        return path

    def load_latest(self, map_location: Any = "cpu") -> Tuple[Optional[dict], List[str]]:
        """Newest generation that verifies → (state, rejected generations with reasons)."""
        rejected = []
        for _, path in reversed(self.generations()):
            try:
                state, _ = load_verified_checkpoint(path, map_location=map_location,
                                                    verify_key_path=None, require_signature=False)
            except Exception as exc:  # noqa: BLE001 — IntegrityError, UnpicklingError (weights_only), EOF …
                rejected.append(f"{path.name}: {type(exc).__name__}: {exc}"[:200])
                continue
            if isinstance(state, dict) and isinstance(state.get("epoch"), int):
                return state, rejected
            rejected.append(f"{path.name}: unexpected content")
        return None, rejected

    def clear(self) -> None:
        for _, p in self.generations():
            for f in (p, manifest_path(p)):
                try:
                    f.unlink()
                except OSError:
                    pass
