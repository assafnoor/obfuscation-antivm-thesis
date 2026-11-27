"""
bench/audit_attack_demo.py — attacks on the audit log: what ЛР 2 detects and what ЛР 5 detects (ЛР 5).

Every scenario builds a fresh log of 55 records with an HMAC key, signed anchors
every 10 records and forwarding to a local collector, applies one attack, and
runs four checks:

    ЛР 2      the verifier exactly as committed for ЛР 2 (bench/baseline/audit_lr2.py)
    цепочка   ЛР 5 verify_chain without external evidence
    +якоря    ЛР 5 with the signed anchors
    +реплика  ЛР 5 with anchors and the collector replica
    монитор   ЛР 5 audit_monitor.run_scan (rules + state of the previous scan)

Results: bench/results/audit_attacks.json and a Markdown table on stdout.
Run: python bench/audit_attack_demo.py
"""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import security.audit as A  # noqa: E402
from security.audit import AuditLogger, verify_chain  # noqa: E402
from security.audit_anchor import AnchorSigner, keygen  # noqa: E402
from security.audit_forward import Collector, SyslogForwarder  # noqa: E402
from security.audit_monitor import run_scan  # noqa: E402

KEY = b"lab5-demo-hmac-key-32-bytes-long!"
N = 55


def _load_lr2():
    spec = importlib.util.spec_from_file_location("audit_lr2", ROOT / "bench" / "baseline" / "audit_lr2.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


LR2 = _load_lr2()


class Env:
    def __init__(self, base: Path, max_bytes: int = 0):
        self.base = base
        self.log = base / "logs" / "audit.jsonl"
        self.adir = base / "anchors"
        k, self.pub = keygen(base / "keys")
        self.collector = Collector(("127.0.0.1", 0), base / "collector" / "replica.jsonl")
        self.collector.start_background()
        fw = SyslogForwarder("127.0.0.1", self.collector.server_address[1], spool_path=base / "spool")
        self.logger = AuditLogger(self.log, key=KEY, anchor_signer=AnchorSigner(k, self.adir), anchor_every=10,
                                  max_bytes=max_bytes, forwarder=fw)

    def fill(self, n: int = N):
        for i in range(n):
            self.logger.record("analysis_completed", actor="svc_pipeline", role="svc_pipeline",
                               sha256=f"{i:064x}", verdict="ANTI_VM_DETECTED" if i % 3 else "BENIGN")

    def close(self):
        self.collector.shutdown()
        self.collector.server_close()

    def lines(self, p=None):
        return (p or self.log).read_text().splitlines()

    def write_lines(self, lines, p=None):
        (p or self.log).write_text("\n".join(lines) + "\n")

    def checks(self, rotation: bool = False) -> dict:
        if rotation:
            lr2_detected = None          # ЛР 2 had no segments: its verifier rejects every rotated log
        else:
            try:
                lr2_detected = not (LR2.verify_log(self.log, KEY)[0] if self.log.exists() else False)
            except Exception:  # noqa: BLE001 — a crash of the ЛР 2 verifier counts as "detected"
                lr2_detected = True
        r1 = verify_chain(self.log, KEY)
        r2 = verify_chain(self.log, KEY, anchor_dir=self.adir, anchor_pub=self.pub)
        r3 = verify_chain(self.log, KEY, anchor_dir=self.adir, anchor_pub=self.pub,
                          replica=self.collector.replica_path)
        alerts, _ = run_scan(self.log, keys=A.StaticAuditKey(KEY), anchor_dir=self.adir, anchor_pub=self.pub,
                             replica=self.collector.replica_path,
                             state_path=self.base / "monitor.state.json", alerts_path=self.base / "alerts.jsonl")
        return {"lr2": lr2_detected, "chain": not r1.ok, "anchors": not r2.ok, "replica": not r3.ok,
                "monitor": bool(alerts), "evidence": r3.message if not r3.ok else
                ("; ".join(f"{a.rule}: {a.title}" for a in alerts) if alerts else "—")}


def _rebuild(recs, key):
    prev = A.GENESIS
    for r in recs:
        r.pop("hash", None)
        r["prev"] = prev
        r["hash"] = A._digest(r, key)
        prev = r["hash"]
    return [A._canonical(r).decode() for r in recs]


# ── scenarios: each returns a short description of what was done ─────────────

def edit_record(e):
    lines = e.lines()
    r = json.loads(lines[20])
    r["details"]["verdict"] = "BENIGN"
    lines[20] = json.dumps(r, ensure_ascii=False)
    e.write_lines(lines)


def delete_middle(e):
    lines = e.lines()
    e.write_lines(lines[:20] + lines[21:])


def reorder(e):
    lines = e.lines()
    lines[20], lines[21] = lines[21], lines[20]
    e.write_lines(lines)


def truncate_before_anchor(e):
    e.write_lines(e.lines()[:42])                 # anchors at 10…50 → seq 43–55 removed


def truncate_after_anchor(e):
    e.write_lines(e.lines()[:52])                 # seq 53–55 removed, newest anchor is 50


def replace_keyless(e):
    e.log.unlink()
    AuditLogger(e.log, forwarder=None, anchor_signer=None).record("analysis_completed")


def replace_with_key(e):
    e.log.unlink()
    AuditLogger(e.log, key=KEY, forwarder=None, anchor_signer=None).record("analysis_completed")


def rewrite_with_key(e):
    recs = [json.loads(x) for x in e.lines()]
    recs[20]["details"]["verdict"] = "BENIGN"
    e.write_lines(_rebuild(recs, KEY))


def delete_closed_segment(e):
    A.segment_files(e.log)[0][1].unlink()


def delete_active_segment(e):
    e.log.unlink()


def forge_anchor(e):
    af = next(e.adir.glob("*.anchors.jsonl"))
    lines = af.read_text().splitlines()
    a = json.loads(lines[-1])
    a["seq"] = 40
    lines[-1] = json.dumps(a)
    af.write_text("\n".join(lines) + "\n")
    e.write_lines(e.lines()[:40])


def clock_rollback(e):
    real = A.datetime

    class Past(real):
        @classmethod
        def now(cls, tz=None):
            return real.now(tz) - timedelta(hours=2)

    A.datetime = Past
    try:
        e.logger.record("analysis_completed", actor="svc_pipeline")
    finally:
        A.datetime = real


def access_bruteforce(e):
    for _ in range(6):
        e.logger.record("access_denied", outcome="denied", actor="mallory", role="analyst",
                        resource="verdicts", action="read", reason="condition not satisfied: own_group")


def model_substitution(e):
    e.logger.record("model_integrity_failure", outcome="denied", actor="svc_pipeline", role="svc_pipeline",
                    checkpoint="best_model.pt", reason="SHA-256 does not match the manifest")


def no_attack(e):
    pass


SCENARIOS = [
    ("K1", "Контроль: атаки нет", no_attack, {}),
    ("K2", "Контроль: атаки нет, журнал с ротацией", no_attack, {"max_bytes": 6000}),
    ("A1", "Изменение записи (вердикт) без ключа HMAC", edit_record, {}),
    ("A2", "Удаление записи из середины", delete_middle, {}),
    ("A3", "Перестановка двух записей", reorder, {}),
    ("A4", "Усечение хвоста, перекрытого якорем", truncate_before_anchor, {}),
    ("A5", "Усечение хвоста после последнего якоря", truncate_after_anchor, {}),
    ("A6", "Замена журнала новым без ключа (SHA-256)", replace_keyless, {}),
    ("A7", "Замена журнала новым, нарушитель знает ключ HMAC", replace_with_key, {}),
    ("A8", "Переписывание истории с пересчётом цепочки HMAC", rewrite_with_key, {}),
    ("A9", "Удаление закрытого сегмента после ротации", delete_closed_segment, {"max_bytes": 6000}),
    ("A10", "Удаление открытого (активного) сегмента", delete_active_segment, {"max_bytes": 6000}),
    ("A11", "Подделка якоря без ключа подписи и усечение журнала", forge_anchor, {}),
    ("A12", "Откат системного времени", clock_rollback, {}),
    ("A13", "Подбор доступа: серия отказов одного субъекта", access_bruteforce, {}),
    ("A14", "Подмена модели (отказ проверки целостности)", model_substitution, {}),
]


def main() -> int:
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for sid, title, attack, opts in SCENARIOS:
            e = Env(Path(tmp) / sid, **opts)
            try:
                e.fill()
                # the monitor has already seen the clean log (state of the previous scan)
                run_scan(e.log, keys=A.StaticAuditKey(KEY), anchor_dir=e.adir, anchor_pub=e.pub,
                         replica=e.collector.replica_path, state_path=e.base / "monitor.state.json",
                         alerts_path=e.base / "alerts.jsonl")
                attack(e)
                r = e.checks(rotation=bool(opts.get("max_bytes")))
            finally:
                e.close()
            results.append({"id": sid, "attack": title, **r})

    out = ROOT / "bench" / "results" / "audit_attacks.json"
    out.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    mark = {True: "да", False: "нет", None: "н/п"}
    print("| № | Атака | ЛР 2 | ЛР 5: цепочка | + якоря | + реплика | монитор |")
    print("|---|---|---|---|---|---|---|")
    for r in results:
        print(f"| {r['id']} | {r['attack']} | {mark[r['lr2']]} | {mark[r['chain']]} | {mark[r['anchors']]} "
              f"| {mark[r['replica']]} | {mark[r['monitor']]} |")
    attacks = [r for r in results if r["id"].startswith("A")]
    controls = [r for r in results if r["id"].startswith("K")]
    fp = sum(r["chain"] or r["anchors"] or r["replica"] or r["monitor"] or bool(r["lr2"]) for r in controls)
    print(f"\nattacks: {sum(bool(r['lr2']) for r in attacks)}/{len(attacks)} detected by ЛР 2, "
          f"{sum(r['replica'] or r['monitor'] for r in attacks)}/{len(attacks)} by ЛР 5; "
          f"false positives on controls: {fp} → {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
