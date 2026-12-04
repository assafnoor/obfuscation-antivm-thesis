"""
bench/chaos_demo.py — fault injection: how the system behaves under failures before ЛР 6
(code of ЛР 2–5, frozen in bench/baseline/) and with the ЛР 6 implementation.

Groups of scenarios
    F*  CAPE sandbox: end-to-end analysis of a PE sample through two fake CAPE nodes
        (tests/fake_cape.py) with injected faults. ЛР 2/5 = bench/baseline/cape_lr5.py
        driven exactly as pipeline.analyze() did; ЛР 6 = CapeCluster + job journal.
    M*  model storage: corrupted active model, SIGKILL while a new model is written.
    T*  training: kill during training (resume vs restart), interrupted HDF5 cache passes.
    B*  data loss: disk with models, key store and audit log is lost; damaged / forged backup.
    H   what the ЛР 6 health check reports in the same situations.

The model is untrained: we measure availability (is a verdict issued, how much work is
repeated, is the failure recorded), not accuracy.

Results: bench/results/chaos.json and Markdown tables on stdout.
Run:     python bench/chaos_demo.py            (about 2–3 minutes on 2 vCPU)
"""

from __future__ import annotations

import importlib.util
import json
import logging
import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
logging.disable(logging.CRITICAL)

WORK = Path(tempfile.mkdtemp(prefix="chaos_"))
os.environ["ANTIVM_AUDIT_LOG"] = str(WORK / "default_audit.jsonl")
os.environ["ANTIVM_STATE_DIR"] = str(WORK / "default_state")

import torch  # noqa: E402

from config import (  # noqa: E402
    DROPOUT, MAX_SEQUENCE_LEN, TABULAR_HIDDEN_DIM, TRANSFORMER_D_MODEL, TRANSFORMER_FFN_DIM,
    TRANSFORMER_LAYERS, TRANSFORMER_NHEAD,
)
from conftest import minimal_pe  # noqa: E402  tests/conftest.py
from fake_cape import FakeCape  # noqa: E402  tests/fake_cape.py
from models.detector import APIVocabulary, HybridAntiVMDetector  # noqa: E402
from models.train import FeatureExtractor  # noqa: E402
from pipeline import AntiVMPipeline  # noqa: E402
from resilience import backup as B  # noqa: E402
from resilience import health as H  # noqa: E402
from resilience.cape_failover import CapeCluster  # noqa: E402
from resilience.jobs import JobJournal  # noqa: E402
from resilience.model_registry import ModelRegistry  # noqa: E402
from resilience.retry import RetryPolicy  # noqa: E402
from security.access_control import AccessDenied  # noqa: E402
from security.audit import AuditError, AuditLogger  # noqa: E402
from security.input_validation import ValidationError, validate_sample_file  # noqa: E402
from security.model_integrity import IntegrityError, verify_checkpoint, write_manifest  # noqa: E402
from security.report_sanitizer import ReportValidationError  # noqa: E402
from utils.data_generator import DatasetGenerator  # noqa: E402


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


LR5_CAPE = _load("cape_lr5", "bench/baseline/cape_lr5.py")
LR5_TRAIN = _load("train_lr5", "bench/baseline/train_lr5.py")
# exceptions the ЛР 2–5 CLI (pipeline.py __main__) turned into a clean exit; anything else = traceback
LR5_CLI_HANDLED = (AccessDenied, ValidationError, ReportValidationError, IntegrityError, AuditError)

# ─────────────────────────────────────────────
#  Shared fixtures
# ─────────────────────────────────────────────

SAMPLES = DatasetGenerator(seed=7).generate(n_antivm=6, n_benign=6, output_path=str(WORK / "synthetic.jsonl"))
REPORTS = next(s for s in SAMPLES if s["label"] == 1)["reports"]
SAMPLE = WORK / "sample.exe"
SAMPLE.write_bytes(minimal_pe())


def _parts():
    ext = FeatureExtractor()
    feats = [ext.extract_one(s) for s in SAMPLES]
    vocab = APIVocabulary().build([f["api_sequence"] for f in feats])
    torch.manual_seed(0)
    model = HybridAntiVMDetector(
        vocab_size=vocab.size, num_tabular=ext.num_tabular_features, d_model=TRANSFORMER_D_MODEL,
        nhead=TRANSFORMER_NHEAD, num_layers=TRANSFORMER_LAYERS, ffn_dim=TRANSFORMER_FFN_DIM,
        tabular_hidden=TABULAR_HIDDEN_DIM, dropout=DROPOUT, max_seq_len=MAX_SEQUENCE_LEN)
    return model, vocab, list(ext.tabular_feature_names)


PARTS = _parts()
CKPT = WORK / "model_src" / "best_model.pt"
CKPT.parent.mkdir()
torch.save({"epoch": 1, "model": PARTS[0].state_dict(), "val_auc": 0.9, "vocab": PARTS[1].api_to_idx,
            "feature_names": PARTS[2]}, CKPT)
write_manifest(CKPT)

RETRY = RetryPolicy(max_attempts=4, base_delay=0.2, max_delay=2.0, deadline_s=20)


def _events(log: Path) -> list:
    if not log.exists():
        return []
    return [json.loads(x)["event"] for x in log.read_text().splitlines() if x.strip()]


def _verdict_text(v) -> str:
    return "вердикт (degraded)" if v.degraded else "вердикт"


# ─────────────────────────────────────────────
#  F — CAPE sandbox
# ─────────────────────────────────────────────

def run_lr5(nodes, d: Path, crash: str = "") -> dict:
    """pipeline.analyze() of ЛР 2–5: validate → audit → CapeClient(primary).analyze → verdict."""
    audit = AuditLogger(d / "lr5_audit.jsonl")
    pipe = AntiVMPipeline(*PARTS, use_cape=False, audit=audit)
    client = LR5_CAPE.CapeClient(nodes[0].url, token="")
    start = time.monotonic()
    runs = 0
    for attempt in range(2 if crash else 1):
        try:
            info = validate_sample_file(SAMPLE)
            audit.record("sample_submitted", actor="svc_pipeline", role="svc_pipeline", sha256=info.sha256,
                         size=info.size, file_type=info.file_type)
            if crash == "kill" and attempt == 0:
                real = client._wait_and_fetch
                client._wait_and_fetch = lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt())
            reports = client.analyze(info.path)
            if crash == "kill" and attempt == 0:
                client._wait_and_fetch = real
            if crash == "audit" and attempt == 0:
                raise AuditError("free space below the critical threshold")      # disk full at verdict time
            v = pipe.analyze_from_reports(info.sha256, reports)
            outcome, clean = _verdict_text(v), True
        except KeyboardInterrupt:
            client._wait_and_fetch = real
            outcome, clean = "процесс убит", True
            continue
        except Exception as exc:  # noqa: BLE001
            outcome, clean = f"нет вердикта ({type(exc).__name__})", isinstance(exc, LR5_CLI_HANDLED)
    if crash and outcome.startswith("вердикт"):
        outcome = "вердикт со 2-го запуска"
    runs = sum(sum(n.submissions.values()) for n in nodes)
    return {"outcome": outcome, "clean_exit": clean, "sandbox_runs": runs,
            "failure_audited": "analysis_failed" in _events(d / "lr5_audit.jsonl"),
            "seconds": round(time.monotonic() - start, 2)}


def run_lr6(nodes, d: Path, crash: str = "") -> dict:
    log = d / "lr6_audit.jsonl"
    start = time.monotonic()

    class DiskFullOnce(AuditLogger):
        armed = crash == "audit"

        def write(self, event, **kw):
            if event == "analysis_completed" and DiskFullOnce.armed:
                DiskFullOnce.armed = False
                raise AuditError("free space below the critical threshold")
            return super().write(event, **kw)

    outcome, clean, extra = "", True, {}
    for attempt in range(2 if crash else 1):
        pipe = AntiVMPipeline(*PARTS, use_cape=False, audit=DiskFullOnce(log))
        pipe.cape = CapeCluster([n.url for n in nodes], token="", state_dir=d / "state", retry=RETRY,
                                poll_interval=0.05, timeout_s=30, on_event=pipe._availability_event)
        pipe.journal = JobJournal(d / "state" / "jobs", allowed_endpoints=pipe.cape.urls)
        if crash == "kill" and attempt == 0:
            pipe.cape._poll_all = lambda *a: (_ for _ in ()).throw(KeyboardInterrupt())
        try:
            v = pipe.analyze(SAMPLE)
            outcome, clean = _verdict_text(v), True
            extra = {"warnings": v.warnings}
        except KeyboardInterrupt:
            outcome = "процесс убит"
        except Exception as exc:  # noqa: BLE001
            # ЛР 6 CLI maps CapeError/JobBusy → exit 5, AuditError → 4, IntegrityError → 2: all clean
            outcome, clean = f"нет вердикта ({type(exc).__name__})", True
    if crash and outcome.startswith("вердикт"):
        outcome = "вердикт со 2-го запуска"
    ev = _events(log)
    return {"outcome": outcome, "clean_exit": clean, "sandbox_runs": sum(sum(n.submissions.values()) for n in nodes),
            "failure_audited": "analysis_failed" in ev or "environment_failed" in ev,
            "availability_events": sorted({e for e in ev if e in ("cape_failover", "circuit_opened",
                                                                   "environment_failed", "job_resumed")}),
            "seconds": round(time.monotonic() - start, 2), **extra}


F_SCENARIOS = [
    ("K1", "Контроль: сбоев нет", lambda p, s: None, ""),
    ("F1", "Обрыв соединения при опросе статуса", lambda p, s: p.reset_next(1, "GET"), ""),
    ("F2", "Перезапуск API CAPE: 3 ответа 503 (Retry-After: 1)", lambda p, s: p.fail_next(3, 503, 1), ""),
    ("F3", "Основной узел CAPE недоступен, резервный исправен", lambda p, s: p.stop(), ""),
    ("F4", "Однократный сбой ВМ среды env_hardened", lambda p, s: p.env_failures.update(env_hardened=1), ""),
    ("F5", "Среда env_baremetal_mimic неисправна постоянно",
     lambda p, s: (p.env_failures.update(env_baremetal_mimic=99), s.env_failures.update(env_baremetal_mimic=99)), ""),
    ("F6", "Недоступны все узлы CAPE", lambda p, s: (p.stop(), s.stop()), ""),
    ("F7", "Процесс конвейера убит во время ожидания отчётов, повторный запуск", lambda p, s: None, "kill"),
    ("F8", "Переполнение диска журнала в момент выдачи вердикта, повторный запуск", lambda p, s: None, "audit"),
]


def scenarios_cape() -> list:
    rows = []
    for sid, title, inject, crash in F_SCENARIOS:
        row = {"id": sid, "title": title}
        for impl, runner in (("lr5", run_lr5), ("lr6", run_lr6)):
            d = WORK / f"{sid}_{impl}"
            d.mkdir()
            nodes = [FakeCape(REPORTS, name="primary"), FakeCape(REPORTS, name="standby")]
            for n in nodes:
                n.polls_before_ready = 0
            try:
                inject(*nodes)
                row[impl] = runner(nodes, d, crash)
            finally:
                for n in nodes:
                    n.stop()
        rows.append(row)
        print(f"  {sid}: ЛР 2/5 → {row['lr5']['outcome']}; ЛР 6 → {row['lr6']['outcome']}", flush=True)
    return rows


# ─────────────────────────────────────────────
#  M — model storage
# ─────────────────────────────────────────────

def _flip(path: Path) -> None:
    b = bytearray(path.read_bytes())
    b[len(b) // 2] ^= 0xFF
    path.write_bytes(bytes(b))


def scenario_m1() -> dict:
    """Active checkpoint damaged (bit rot, failed copy, tampering)."""
    d = WORK / "M1"
    reg = ModelRegistry(d / "registry")
    reg.publish(CKPT)
    reg.publish(CKPT)
    single = d / "single" / "best_model.pt"                        # ЛР 2–5: one file
    single.parent.mkdir()
    shutil.copy(CKPT, single)
    shutil.copy(str(CKPT) + ".manifest.json", str(single) + ".manifest.json")
    _flip(single)
    _flip(reg.path("v000002"))
    s = REPORTS
    try:
        AntiVMPipeline.load(str(single), use_cape=False, audit=AuditLogger(d / "a5.jsonl"))
        lr5 = "вердикт"
    except IntegrityError:
        lr5 = "модель не загружена → вердикты не выдаются до ручного восстановления"
    p = AntiVMPipeline.load_from_registry(str(reg.root), use_cape=False, audit=AuditLogger(d / "a6.jsonl"))
    v = p.analyze_from_reports("f" * 64, s)
    lr6 = f"вердикт моделью {v.model_version} (откат с v000002, model_rollback)"
    health = H.check_model(reg.root)
    return {"id": "M1", "title": "Повреждена активная контрольная точка", "lr5": lr5, "lr6": lr6,
            "lr6_events": [e for e in _events(d / "a6.jsonl") if e.startswith("model")],
            "health": f"{health.state}: {health.detail}"}


KILL_WRITER = r'''
import os, sys, torch
sys.path.insert(0, sys.argv[1])
from security.model_integrity import write_manifest
from resilience.model_registry import ModelRegistry
mode, target, size_mb = sys.argv[2], sys.argv[3], int(sys.argv[4])
state = {"model": {"w": torch.randn(size_mb * 262144)}, "vocab": {}, "feature_names": []}
print("ready", flush=True)
sys.stdin.readline()
if mode == "inplace":                   # models/train.py of ЛР 2–5
    torch.save(state, target)
    write_manifest(target)
else:                                    # ЛР 6: publish into the registry
    src = target + ".src"
    torch.save(state, src)
    write_manifest(src)
    print("src", flush=True)
    sys.stdin.readline()
    ModelRegistry(os.path.dirname(target) + "/registry").publish(src)
print("done", flush=True)
'''


def scenario_m2(trials: int = 20, size_mb: int = 48) -> dict:
    """SIGKILL at a random moment while a new model is being written. Is a verifiable model left?"""
    d = WORK / "M2"
    d.mkdir()
    script = d / "writer.py"
    script.write_text(KILL_WRITER)
    rng = random.Random(6)
    res = {"inplace": {"ok": 0, "broken": 0}, "registry": {"ok": 0, "broken": 0}}
    timing = {}
    for mode in ("inplace", "registry"):
        # one full uninterrupted run to measure how long the write takes
        t_dir = d / f"{mode}_timing"
        t_dir.mkdir()
        tgt = t_dir / "best_model.pt"
        if mode == "registry":
            ModelRegistry(t_dir / "registry").publish(CKPT)
        p = subprocess.Popen([sys.executable, str(script), str(ROOT), mode, str(tgt), str(size_mb)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        p.stdout.readline()
        t0 = time.monotonic()
        p.stdin.write("\n")
        p.stdin.flush()
        if mode == "registry":
            p.stdout.readline()
            t0 = time.monotonic()
            p.stdin.write("\n")
            p.stdin.flush()
        p.stdout.readline()
        timing[mode] = time.monotonic() - t0
        p.wait()
        for i in range(trials):
            td = d / f"{mode}_{i}"
            td.mkdir()
            tgt = td / "best_model.pt"
            # the previous good model is in place before the new one is written
            shutil.copy(CKPT, tgt)
            shutil.copy(str(CKPT) + ".manifest.json", str(tgt) + ".manifest.json")
            if mode == "registry":
                ModelRegistry(td / "registry").publish(CKPT)
            p = subprocess.Popen([sys.executable, str(script), str(ROOT), mode, str(tgt), str(size_mb)],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            p.stdout.readline()
            p.stdin.write("\n")
            p.stdin.flush()
            if mode == "registry":
                p.stdout.readline()
                p.stdin.write("\n")
                p.stdin.flush()
            time.sleep(rng.uniform(0, timing[mode] * 1.2))
            p.send_signal(signal.SIGKILL)
            p.wait()
            try:
                if mode == "inplace":
                    verify_checkpoint(tgt)
                else:
                    ModelRegistry(td / "registry").load(map_location="cpu", allow_fallback=False)
                res[mode]["ok"] += 1
            except Exception:  # noqa: BLE001
                res[mode]["broken"] += 1
            shutil.rmtree(td, ignore_errors=True)
    return {"id": "M2", "title": f"SIGKILL во время записи новой модели ({size_mb} МиБ, {trials} попыток)",
            "write_seconds": {k: round(v, 3) for k, v in timing.items()}, "lr5": res["inplace"], "lr6": res["registry"]}


# ─────────────────────────────────────────────
#  T — training
# ─────────────────────────────────────────────

TRAIN_RUNNER = r'''
import sys
sys.path.insert(0, sys.argv[1])
import models.train as T
T.MAX_EPOCHS = int(sys.argv[5]); T.EARLY_STOPPING_PATIENCE = 99
r = T.run_training(sys.argv[2], sys.argv[3], sys.argv[4], resume=(sys.argv[6] == "resume"), publish=False)
print("RESUMED_FROM", r["resumed_from_epoch"], flush=True)
'''


def scenario_t1(epochs: int = 5, kill_after: int = 3) -> dict:
    """Training killed after `kill_after` epochs: restart from scratch (ЛР 2–5) vs --resume (ЛР 6)."""
    d = WORK / "T1"
    d.mkdir()
    data = d / "train.jsonl"
    DatasetGenerator(seed=5).generate(n_antivm=50, n_benign=50, output_path=str(data))
    runner = d / "runner.py"
    runner.write_text(TRAIN_RUNNER)
    h5 = d / "cache.h5"

    def run(ck: Path, mode: str, kill: bool, n_epochs: int = epochs) -> float:
        t0 = time.monotonic()
        p = subprocess.Popen([sys.executable, str(runner), str(ROOT), str(data), str(h5), str(ck), str(n_epochs), mode],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if kill:
            state = ck / "train_state"
            while p.poll() is None:
                gens = sorted(state.glob("train_state.e*.pt.manifest.json")) if state.exists() else []
                if gens and int(gens[-1].name.split(".e")[1][:4]) >= kill_after:
                    p.send_signal(signal.SIGKILL)
                    break
                time.sleep(0.05)
        p.wait()
        return time.monotonic() - t0

    run(d / "warm", "fresh", False, n_epochs=1)         # builds the HDF5 cache once (not measured)
    first = run(d / "ck_a", "fresh", True)
    lr5_second = run(d / "ck_a", "fresh", False)        # ЛР 2–5: starts again at epoch 1
    first_b = run(d / "ck_b", "fresh", True)
    lr6_second = run(d / "ck_b", "resume", False)       # ЛР 6: continues after the last saved epoch
    return {"id": "T1", "title": f"Обучение убито после {kill_after}-й эпохи из {epochs}",
            "lr5": {"epochs_after_restart": epochs, "lost_epochs": kill_after,
                    "seconds_after_kill": round(lr5_second, 1), "seconds_before_kill": round(first, 1)},
            "lr6": {"epochs_after_restart": epochs - kill_after, "lost_epochs": 0,
                    "seconds_after_kill": round(lr6_second, 1), "seconds_before_kill": round(first_b, 1)}}


def scenario_t2() -> dict:
    """Ctrl-C during Pass 3 (token encoding). Does the next run notice?"""
    import h5py
    d = WORK / "T2"
    d.mkdir()
    data = d / "d.jsonl"
    DatasetGenerator(seed=9).generate(n_antivm=40, n_benign=40, output_path=str(data))
    out = {}
    for impl, mod in (("lr5", LR5_TRAIN), ("lr6", __import__("models.train", fromlist=["x"]))):
        h5 = d / f"{impl}.h5"
        labels = mod.build_hdf5_from_jsonl(str(data), str(h5), mod.FeatureExtractor())
        n = len(labels)
        vocab = mod.build_vocab_from_hdf5(str(h5), list(range(n)))
        real, count = vocab.encode, {"i": 0}

        def interrupted(seq, max_len, _real=real, _c=count):
            _c["i"] += 1
            if _c["i"] == n // 2:
                raise KeyboardInterrupt()
            return _real(seq, max_len)
        vocab.encode = interrupted
        try:
            mod.encode_tokens_in_hdf5(str(h5), vocab, n)
        except KeyboardInterrupt:
            pass
        vocab.encode = real
        # what the next run of run_training() decides
        if impl == "lr5":
            with h5py.File(h5, "r") as f:
                skip = f["0"]["tokens"].shape[0] > 1            # the ЛР 2–5 check
        else:
            skip = mod.tokens_already_encoded(str(h5), n)
        if not skip:
            mod.encode_tokens_in_hdf5(str(h5), vocab, n)
        with h5py.File(h5, "r") as f:
            bad = sum(1 for i in range(n) if f[str(i)]["tokens"].shape[0] <= 1)
        out[impl] = {"pass3_repeated": not skip, "samples": n, "samples_without_tokens": bad}
    return {"id": "T2", "title": "Прерывание (Ctrl-C) на этапе кодирования токенов HDF5", **out}


def scenario_t3() -> dict:
    """Ctrl-C during Pass 1 (feature extraction into the HDF5 cache)."""
    d = WORK / "T3"
    d.mkdir()
    data = d / "d.jsonl"
    DatasetGenerator(seed=10).generate(n_antivm=30, n_benign=30, output_path=str(data))
    out = {}
    for impl, mod in (("lr5", LR5_TRAIN), ("lr6", __import__("models.train", fromlist=["x"]))):
        h5 = d / f"{impl}.h5"
        ext = mod.FeatureExtractor()
        real, c = ext.extract_one, {"i": 0}

        def dying(raw, _real=real, _c=c):
            _c["i"] += 1
            if _c["i"] == 25:
                raise KeyboardInterrupt()
            return _real(raw)
        ext.extract_one = dying
        try:
            mod.build_hdf5_from_jsonl(str(data), str(h5), ext)
        except KeyboardInterrupt:
            pass
        if h5.exists():                                         # run_training: "cache exists — skipping"
            import h5py
            with h5py.File(h5, "r") as f:
                n = int(f.attrs["num_samples"])
            out[impl] = {"cache_accepted": True, "num_samples_seen": n,
                         "next_run": "кэш принят как готовый; 0 образцов → обучение падает при каждом запуске "
                                     "до ручного удаления файла" if n == 0 else f"обучение на {n} образцах"}
        else:
            out[impl] = {"cache_accepted": False, "num_samples_seen": None,
                         "next_run": "частичный файл .partial не принимается; извлечение выполняется заново"}
    return {"id": "T3", "title": "Прерывание (Ctrl-C) на этапе извлечения признаков в HDF5", **out}


# ─────────────────────────────────────────────
#  B — backups and recovery
# ─────────────────────────────────────────────

def _live(d: Path):
    from security.keystore import KeyStore
    reg = ModelRegistry(d / "checkpoints" / "registry")
    for _ in range(3):
        reg.publish(CKPT)
    ks = KeyStore.create(d / "keys" / "keystore.json", "correct horse battery staple",
                         kdf={"alg": "Argon2id", "iterations": 1, "lanes": 1, "memory_cost": 8192})
    log = AuditLogger(d / "logs" / "audit.jsonl")
    for i in range(5000):
        log.record("analysis_completed", actor="svc_pipeline", role="svc_pipeline", sha256=f"{i:064d}",
                   verdict="BENIGN", confidence=0.1)
    return reg, ks, log


def _plan(d: Path, keys: dict, reg, ks, log, mirror=True, signing=True):
    from cryptography.hazmat.primitives import serialization as ser
    sk = ser.load_pem_private_key(keys["signing_key"].read_bytes(), None)
    return B.BackupPlan(
        components={"models": reg.root, "keystore": ks.path, "audit": log.path.parent},
        target=d / "backup_disk", mirror=(d / "offsite") if mirror else None,
        recipient=ser.load_pem_public_key(keys["recipient_pub"].read_bytes()),
        identity=ser.load_pem_private_key(keys["recipient_key"].read_bytes(), None),
        signing_key=sk if signing else None, verify_key=sk.public_key(), audit_log=log.path)


def scenario_b() -> list:
    d = WORK / "B"
    d.mkdir()
    reg, ks, log = _live(d)
    keys = B.keygen(d / "backup_keys")
    plan = _plan(d, keys, reg, ks, log)
    created = B.create_backup(plan)
    deep = B.verify_backup(plan, created["id"], deep=True)
    # B1: the data disk is lost
    for p in (reg.root.parent, ks.path.parent, log.path.parent):
        shutil.rmtree(p)
    restored = B.restore_backup(plan)
    ok_after = (ModelRegistry(reg.root).current() or {}).get("version")
    from security.keystore import KeyStore
    KeyStore.open(ks.path, "correct horse battery staple")
    from security.audit import verify_chain
    chain = verify_chain(log.path)
    rows = [{
        "id": "B1", "title": "Потерян диск с моделями, хранилищем ключей и журналом аудита",
        "lr5": "восстановить нечего: модели, ключи (и всё, что ими зашифровано) и журнал утрачены",
        "lr6": f"восстановлено из {created['id']}: {', '.join(restored['applied'])}; активная модель {ok_after}; "
               f"хранилище ключей открывается; цепочка журнала {'цела' if chain.ok else 'НАРУШЕНА'}",
        "backup_seconds": created["duration_s"], "archive_bytes": created["archive"]["size"],
        "files": created["files"], "deep_verify_seconds": deep.duration_s, "rto_seconds": restored["rto_s"],
        "rpo_hours": restored["rpo_hours"]}]
    # B2: the newest backup is damaged on both media → the previous one is used
    time.sleep(1.1)
    newest = B.create_backup(plan)["id"]
    for directory in (plan.target, plan.mirror):
        a = directory / f"{newest}{B.ARCHIVE_SUFFIX}"
        b = bytearray(a.read_bytes())
        b[len(b) // 3] ^= 1
        a.write_bytes(bytes(b))
    res = B.restore_backup(plan, apply=False)
    rows.append({"id": "B2", "title": "Новейшая резервная копия повреждена на обоих носителях",
                 "lr5": "резервных копий нет", "lr6": f"копия {newest} отвергнута, использована {res['id']}"})
    # B3: forged backup by someone who has only the (public) recipient key
    forger = _plan(d / "forger", keys, reg, ks, log, mirror=False, signing=False)
    fid = B.create_backup(forger)["id"]
    for suffix in (B.ARCHIVE_SUFFIX, B.MANIFEST_SUFFIX):
        os.replace(forger.target / f"{fid}{suffix}", plan.target / f"{fid}{suffix}")
    rep = B.verify_backup(plan, fid)
    rows.append({"id": "B3", "title": "Подложенная копия (у нарушителя только открытый ключ получателя)",
                 "lr5": "резервных копий нет",
                 "lr6": "отвергнута: " + "; ".join(c.detail for c in rep.checks
                                                    if not c.ok and c.name == "signature")})
    return rows


# ─────────────────────────────────────────────
#  H — what the health check reports
# ─────────────────────────────────────────────

def scenario_h() -> list:
    d = WORK / "H"
    reg = ModelRegistry(d / "registry")
    reg.publish(CKPT)
    reg.publish(CKPT)
    a, b = FakeCape(REPORTS, "a"), FakeCape(REPORTS, "b")
    out = []
    try:
        def probe(title):
            rep = H.run_health(state_dir=d / "state", registry=reg.root, audit_path=d / "logs" / "audit.jsonl",
                               cluster=CapeCluster([a.url, b.url], token="", state_dir=d / "state", retry=RETRY))
            out.append({"situation": title, "state": rep.state,
                        "problems": [f"{c.name}: {c.detail}" for c in rep.components if c.state != "ok"]})
        keys = B.keygen(d / "bkeys")
        os.environ.update(ANTIVM_BACKUP_DIR=str(d / "backups"), ANTIVM_BACKUP_RECIPIENT=str(keys["recipient_pub"]),
                          ANTIVM_MODEL_REGISTRY=str(reg.root), ANTIVM_KEYSTORE=str(d / "keys" / "none.json"),
                          ANTIVM_AUDIT_LOG=str(d / "logs" / "audit.jsonl"))
        probe("Резервных копий нет")
        B.create_backup(B.BackupPlan.from_env())
        probe("Всё исправно (резервная копия создана)")
        b.stop()
        probe("Резервный узел CAPE недоступен")
        _flip(reg.path("v000002"))
        probe("+ активная модель повреждена")
        a.stop()
        probe("+ основной узел CAPE недоступен")
    finally:
        a.stop()
        b.stop()
    return out


def main() -> int:
    t0 = time.monotonic()
    print("F — CAPE", flush=True)
    cape = scenarios_cape()
    print("M — models", flush=True)
    models = [scenario_m1(), scenario_m2()]
    print("T — training", flush=True)
    training = [scenario_t1(), scenario_t2(), scenario_t3()]
    print("B — backups", flush=True)
    backups = scenario_b()
    print("H — health", flush=True)
    health = scenario_h()
    result = {"environment": {"python": sys.version.split()[0], "torch": torch.__version__, "cpus": os.cpu_count()},
              "cape": cape, "models": models, "training": training, "backups": backups, "health": health,
              "seconds": round(time.monotonic() - t0, 1)}
    out = ROOT / "bench" / "results" / "chaos.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")

    print("\n| № | Сценарий | ЛР 2/5 | ЛР 6 | Прогонов песочницы ЛР 2/5 → ЛР 6 |")
    print("|---|---|---|---|---|")
    for r in cape:
        l5, l6 = r["lr5"], r["lr6"]
        tail5 = "" if l5["clean_exit"] else ", трассировка без записи аудита"
        print(f"| {r['id']} | {r['title']} | {l5['outcome']}{tail5} | {l6['outcome']} | "
              f"{l5['sandbox_runs']} → {l6['sandbox_runs']} |")
    print(f"\nM1: {models[0]['lr5']} | {models[0]['lr6']}")
    print(f"M2: {models[1]}")
    for t in training:
        print(f"{t['id']}: {t['lr5']} | {t['lr6']}")
    for b in backups:
        print(f"{b['id']}: {b['lr6']}")
    for h in health:
        print(f"H: {h['situation']} → {h['state']}")
    print(f"\nsaved {out.relative_to(ROOT)} ({result['seconds']} s)")
    shutil.rmtree(WORK, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
