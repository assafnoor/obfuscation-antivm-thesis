"""
bench/resilience_bench.py — what fault tolerance costs when nothing fails (ЛР 6).

    cape      CAPE stage of one analysis (validate + submit 3 tasks + poll + fetch) against
              a local fake node: ЛР 2/5 client vs ЛР 6 cluster, with and without the job journal
    breaker   one guarded call (before_call + record_success, state file on disk)
    model     loading the model: single file (ЛР 2/5) vs registry with verification (ЛР 6)
    backup    create / shallow verify / deep verify (restore test) / restore (RTO) for three
              data volumes: models + key store + 10 000 audit records, then + 100 MiB and
              + 500 MiB of incompressible data (worst case for gzip)
    health    one full health check with two CAPE nodes

Results: bench/results/resilience_bench.json and Markdown tables on stdout.
Run:     python bench/resilience_bench.py      (about 2 minutes on 2 vCPU)
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
logging.disable(logging.CRITICAL)
WORK = Path(tempfile.mkdtemp(prefix="rbench_"))
os.environ["ANTIVM_AUDIT_LOG"] = str(WORK / "audit.jsonl")

import torch  # noqa: E402

from bench.chaos_demo import CKPT, LR5_CAPE, REPORTS, SAMPLE  # noqa: E402  (shared fixtures)
from bench.chaos_demo import WORK as CHAOS_WORK  # noqa: E402
from fake_cape import FakeCape  # noqa: E402
from pipeline import AntiVMPipeline  # noqa: E402
from resilience import backup as B  # noqa: E402
from resilience import health as H  # noqa: E402
from resilience.cape_failover import CapeCluster  # noqa: E402
from resilience.circuit_breaker import CircuitBreaker  # noqa: E402
from resilience.jobs import JobJournal  # noqa: E402
from resilience.model_registry import ModelRegistry  # noqa: E402
from resilience.retry import RetryPolicy  # noqa: E402
from security.audit import AuditLogger  # noqa: E402
from security.input_validation import validate_sample_file  # noqa: E402


def stats(xs: list) -> dict:
    xs = sorted(xs)
    return {"n": len(xs), "mean_ms": round(statistics.mean(xs) * 1000, 2),
            "p50_ms": round(xs[len(xs) // 2] * 1000, 2), "p95_ms": round(xs[int(len(xs) * 0.95) - 1] * 1000, 2)}


def bench_cape(n: int = 30) -> dict:
    node = FakeCape(REPORTS)
    node.polls_before_ready = 0
    out = {}
    try:
        def lr5():
            info = validate_sample_file(SAMPLE)
            LR5_CAPE.CapeClient(node.url, token="").analyze(info.path)

        def lr6(journal: bool):
            d = WORK / f"cape_{time.monotonic_ns()}"
            c = CapeCluster([node.url], token="", state_dir=d, poll_interval=0.0, timeout_s=30,
                            retry=RetryPolicy(max_attempts=3, base_delay=0.1, max_delay=0.5, deadline_s=10))
            j = JobJournal(d / "jobs", allowed_endpoints=c.urls) if journal else None
            out_ = c.analyze(SAMPLE, journal=j)
            if j:
                j.close(validate_sample_file(SAMPLE).sha256, ok=True)
            return out_

        for name, fn in (("lr5_client", lr5), ("lr6_cluster", lambda: lr6(False)),
                         ("lr6_cluster_journal", lambda: lr6(True))):
            fn()                                                       # warm-up
            ts = []
            for _ in range(n):
                t = time.perf_counter()
                fn()
                ts.append(time.perf_counter() - t)
            out[name] = stats(ts)
    finally:
        node.stop()
    return out


def bench_breaker(n: int = 1000) -> dict:
    br = CircuitBreaker("cape:bench", WORK / "breakers")
    ts = []
    for _ in range(n):
        t = time.perf_counter()
        br.before_call()
        br.record_success()
        ts.append(time.perf_counter() - t)
    return stats(ts)


def bench_model(n: int = 20) -> dict:
    reg = ModelRegistry(WORK / "registry")
    for _ in range(3):
        reg.publish(CKPT)
    out = {"checkpoint_bytes": CKPT.stat().st_size}
    for name, fn in (("lr5_single_file", lambda: AntiVMPipeline.load(str(CKPT), use_cape=False,
                                                                       audit=AuditLogger(WORK / "m.jsonl"))),
                     ("lr6_registry", lambda: AntiVMPipeline.load_from_registry(str(reg.root), use_cape=False,
                                                                                 audit=AuditLogger(WORK / "m.jsonl")))):
        fn()
        ts = []
        for _ in range(n):
            t = time.perf_counter()
            fn()
            ts.append(time.perf_counter() - t)
        out[name] = stats(ts)
    _flip = reg.path("v000003")
    b = bytearray(_flip.read_bytes())
    b[len(b) // 2] ^= 1
    _flip.write_bytes(bytes(b))
    ts = []
    for _ in range(n):
        t = time.perf_counter()
        AntiVMPipeline.load_from_registry(str(reg.root), use_cape=False, audit=AuditLogger(WORK / "m.jsonl"))
        ts.append(time.perf_counter() - t)
    out["lr6_registry_with_rollback"] = stats(ts)
    return out


def bench_backup() -> list:
    from security.keystore import KeyStore
    base = WORK / "live"
    reg = ModelRegistry(base / "checkpoints" / "registry", keep=5)
    for _ in range(5):
        reg.publish(CKPT)
    ks = KeyStore.create(base / "keys" / "keystore.json", "correct horse battery staple",
                         kdf={"alg": "Argon2id", "iterations": 1, "lanes": 1, "memory_cost": 8192})
    log = AuditLogger(base / "logs" / "audit.jsonl")
    for i in range(10000):
        log.record("analysis_completed", actor="svc_pipeline", role="svc_pipeline", sha256=f"{i:064d}",
                   verdict="BENIGN", confidence=0.1, environments=["env_vanilla", "env_hardened"])
    keys = B.keygen(WORK / "bkeys")
    from cryptography.hazmat.primitives import serialization as ser
    sk = ser.load_pem_private_key(keys["signing_key"].read_bytes(), None)
    rows = []
    for extra_mb in (0, 100, 500):
        comps = {"models": reg.root, "keystore": ks.path, "audit": log.path.parent}
        if extra_mb:
            data = base / f"dataset_{extra_mb}"
            data.mkdir()
            with (data / "features.h5").open("wb") as fh:
                for _ in range(extra_mb):
                    fh.write(os.urandom(1 << 20))
            comps["datasets"] = data
        src_bytes = sum(f.stat().st_size for c in comps.values() for f in ([c] if c.is_file() else c.rglob("*"))
                        if f.is_file())
        plan = B.BackupPlan(components=comps, target=WORK / f"bk_{extra_mb}", mirror=WORK / f"mirror_{extra_mb}",
                            recipient=ser.load_pem_public_key(keys["recipient_pub"].read_bytes()),
                            identity=ser.load_pem_private_key(keys["recipient_key"].read_bytes(), None),
                            signing_key=sk, verify_key=sk.public_key(), audit_log=log.path)
        t = time.perf_counter()
        res = B.create_backup(plan)
        create_s = time.perf_counter() - t
        t = time.perf_counter()
        assert B.verify_backup(plan, res["id"]).ok
        shallow_s = time.perf_counter() - t
        t = time.perf_counter()
        assert B.verify_backup(plan, res["id"], deep=True).ok
        deep_s = time.perf_counter() - t
        restored = B.restore_backup(plan, res["id"])                   # replaces live data with the copy
        rows.append({"extra_mib": extra_mb, "source_mib": round(src_bytes / 2**20, 1),
                     "archive_mib": round(res["archive"]["size"] / 2**20, 1), "files": res["files"],
                     "create_s": round(create_s, 2), "create_mib_s": round(src_bytes / 2**20 / create_s, 1),
                     "shallow_verify_s": round(shallow_s, 2), "deep_verify_s": round(deep_s, 2),
                     "restore_rto_s": restored["rto_s"]})
        for p in list(base.glob("*.pre-restore-*")) + list((base / "checkpoints").glob("*.pre-restore-*")):
            shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink()
        shutil.rmtree(plan.target, ignore_errors=True)
        shutil.rmtree(plan.mirror, ignore_errors=True)
        print(f"  backup +{extra_mb} MiB: {rows[-1]}", flush=True)
    return rows


def bench_health(n: int = 10) -> dict:
    a, b = FakeCape(REPORTS, "a"), FakeCape(REPORTS, "b")
    reg = ModelRegistry(WORK / "hreg")
    reg.publish(CKPT)
    try:
        ts = []
        for _ in range(n):
            t = time.perf_counter()
            H.run_health(state_dir=WORK / "hstate", registry=reg.root, audit_path=WORK / "h.jsonl",
                         cluster=CapeCluster([a.url, b.url], token="", state_dir=WORK / "hstate"))
            ts.append(time.perf_counter() - t)
        return stats(ts)
    finally:
        a.stop()
        b.stop()


def main() -> int:
    t0 = time.monotonic()
    res = {"environment": {"python": sys.version.split()[0], "torch": torch.__version__, "cpus": os.cpu_count()}}
    print("cape", flush=True)
    res["cape"] = bench_cape()
    print("breaker", flush=True)
    res["breaker"] = bench_breaker()
    print("model", flush=True)
    res["model"] = bench_model()
    print("backup", flush=True)
    res["backup"] = bench_backup()
    print("health", flush=True)
    res["health"] = bench_health()
    res["seconds"] = round(time.monotonic() - t0, 1)
    out = ROOT / "bench" / "results" / "resilience_bench.json"
    out.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
    print("\n| Этап | среднее, мс | p50 | p95 |\n|---|---|---|---|")
    for k, v in list(res["cape"].items()) + [("breaker", res["breaker"])] + \
            [(k, v) for k, v in res["model"].items() if isinstance(v, dict)] + [("health", res["health"])]:
        print(f"| {k} | {v['mean_ms']} | {v['p50_ms']} | {v['p95_ms']} |")
    print("\n| Доп. данные, МиБ | Источник, МиБ | Архив, МиБ | Создание, с | МиБ/с | Проверка, с | Глубокая, с | RTO, с |")
    print("|---|---|---|---|---|---|---|---|")
    for r in res["backup"]:
        print(f"| {r['extra_mib']} | {r['source_mib']} | {r['archive_mib']} | {r['create_s']} | {r['create_mib_s']} | "
              f"{r['shallow_verify_s']} | {r['deep_verify_s']} | {r['restore_rto_s']} |")
    print(f"\nsaved {out.relative_to(ROOT)} ({res['seconds']} s)")
    shutil.rmtree(WORK, ignore_errors=True)
    shutil.rmtree(CHAOS_WORK, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
