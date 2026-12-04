"""
ЛР 6 — resumable training and crash-safe training artefacts:
verifiable state generations, resume after a kill, the HDF5 cache passes and the
atomic best checkpoint.
"""

import json

import pytest

torch = pytest.importorskip("torch")
h5py = pytest.importorskip("h5py")

import models.train as T  # noqa: E402
from resilience.training_state import TrainingCheckpointer, capture_rng, restore_rng  # noqa: E402
from security.model_integrity import verify_checkpoint  # noqa: E402
from utils.data_generator import DatasetGenerator  # noqa: E402


def test_generations_and_torn_latest(tmp_path):
    ck = TrainingCheckpointer(tmp_path)
    for e in (1, 2, 3):
        ck.save({"epoch": e, "w": torch.full((4,), float(e))})
    assert [g for g, _ in ck.generations()] == [2, 3]               # only the last two are kept
    latest = ck.generations()[-1][1]
    latest.write_bytes(latest.read_bytes()[:-10])                  # crash while writing epoch 3
    state, rejected = ck.load_latest()
    assert state["epoch"] == 2 and len(rejected) == 1
    ck.clear()
    assert ck.load_latest() == (None, [])


def test_state_file_is_not_unpickled_blindly(tmp_path):
    """A training state is an input like a checkpoint: weights_only, hash-checked (CWE-502)."""
    import pickle
    from security.model_integrity import write_manifest

    class Evil:
        def __reduce__(self):
            return (print, ("pwned",))
    p = tmp_path / "train_state.e0005.pt"
    p.write_bytes(pickle.dumps({"epoch": 5, "x": Evil()}))
    write_manifest(p)                                              # even with a matching hash
    state, rejected = TrainingCheckpointer(tmp_path).load_latest()
    assert state is None and rejected


def test_rng_roundtrip():
    import random

    import numpy as np
    st = capture_rng()
    a = (torch.rand(3), np.random.rand(3), random.random())
    restore_rng(st)
    b = (torch.rand(3), np.random.rand(3), random.random())
    assert torch.equal(a[0], b[0]) and np.allclose(a[1], b[1]) and a[2] == b[2]


@pytest.fixture
def dataset(tmp_path):
    out = tmp_path / "d.jsonl"
    DatasetGenerator(seed=11).generate(n_antivm=14, n_benign=14, output_path=str(out))
    return out


def test_training_resumes_after_a_kill(dataset, tmp_path, monkeypatch):
    monkeypatch.setattr(T, "MAX_EPOCHS", 4)
    monkeypatch.setattr(T, "EARLY_STOPPING_PATIENCE", 10)
    calls = {"n": 0}
    real = T.Trainer._train_epoch

    def dying(self, *a, **k):
        calls["n"] += 1
        if calls["n"] == 3:
            raise KeyboardInterrupt("OOM killer")                   # dies during epoch 3
        return real(self, *a, **k)
    monkeypatch.setattr(T.Trainer, "_train_epoch", dying)
    ck = tmp_path / "ck"
    with pytest.raises(KeyboardInterrupt):
        T.run_training(str(dataset), str(tmp_path / "c.h5"), str(ck))
    assert [g for g, _ in TrainingCheckpointer(ck / "train_state").generations()] == [1, 2]

    calls["n"] = 100                                               # no more crashes
    monkeypatch.setattr(T.Trainer, "_train_epoch", lambda self, *a, **k: (calls.__setitem__("n", calls["n"] + 1),
                                                                            real(self, *a, **k))[1])
    res = T.run_training(str(dataset), str(tmp_path / "c.h5"), str(ck), resume=True)
    assert res["resumed_from_epoch"] == 2 and calls["n"] == 102     # only epochs 3 and 4 were trained
    assert res["registry_version"] == "v000001"
    assert verify_checkpoint(ck / "best_model.pt").sha256
    assert TrainingCheckpointer(ck / "train_state").generations() == []   # cleared after success


def test_fresh_run_ignores_stale_generations(dataset, tmp_path, monkeypatch):
    """Generations of an older, killed run must not mix with a new run (epoch 9 would win)."""
    monkeypatch.setattr(T, "MAX_EPOCHS", 2)
    ck = tmp_path / "ck"
    TrainingCheckpointer(ck / "train_state").save({"epoch": 9})
    seen = []
    real = TrainingCheckpointer.save

    def spy(self, state):
        out = real(self, state)
        seen.append([g for g, _ in self.generations()])
        return out
    monkeypatch.setattr(TrainingCheckpointer, "save", spy)
    T.run_training(str(dataset), str(tmp_path / "c.h5"), str(ck), publish=False)
    assert seen == [[1], [1, 2]]


def test_interrupted_hdf5_extraction_is_not_taken_as_a_cache(dataset, tmp_path, monkeypatch):
    h5 = tmp_path / "c.h5"
    ext = T.FeatureExtractor()
    real = ext.extract_one
    seen = {"n": 0}

    def dying(raw):
        seen["n"] += 1
        if seen["n"] == 10:
            raise KeyboardInterrupt()
        return real(raw)
    monkeypatch.setattr(ext, "extract_one", dying)
    with pytest.raises(KeyboardInterrupt):
        T.build_hdf5_from_jsonl(str(dataset), str(h5), ext)
    assert not h5.exists()                     # ЛР 2: a partial file here was accepted as complete


def test_interrupted_token_encoding_is_detected(tmp_path):
    h5 = tmp_path / "c.h5"
    with h5py.File(h5, "w") as f:
        for i in range(3):
            g = f.create_group(str(i))
            g.create_dataset("tokens", data=[1, 2, 3] if i == 0 else [0])   # crash after sample 0
    assert not T.tokens_already_encoded(str(h5), 3)                    # ЛР 2 looked at sample 0 only
    with h5py.File(h5, "a") as f:
        f.attrs["tokens_encoded"] = True
    assert T.tokens_already_encoded(str(h5), 3)


def test_cache_is_readable_in_a_fresh_process(tmp_path):
    """ЛР 6: a resumed run is a new process that reuses the LZ4-compressed HDF5 cache.
    hdf5plugin used to be imported only while writing, so reading failed in the DataLoader."""
    import subprocess
    import sys
    hdf5plugin = pytest.importorskip("hdf5plugin")
    h5 = tmp_path / "c.h5"
    with h5py.File(h5, "w") as f:
        f.create_dataset("x", data=list(range(100)), **dict(hdf5plugin.LZ4()))
    code = ("import sys, h5py; sys.path.insert(0, sys.argv[1]); import models.train; "
            "print(int(h5py.File(sys.argv[2], 'r')['x'][:].sum()))")
    root = str(__import__("pathlib").Path(__file__).resolve().parent.parent)
    out = subprocess.run([sys.executable, "-c", code, root, str(h5)], capture_output=True, text=True, timeout=300)
    assert out.returncode == 0, out.stderr[-500:]
    assert out.stdout.strip() == "4950"
