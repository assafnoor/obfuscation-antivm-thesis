"""ЛР 6 — health checks (ОДТ.3): component states, aggregation, state-change events, CLI."""

import json
import os

import pytest

from resilience import health as H
from resilience.health import DEGRADED, DOWN, OK, Component, HealthReport


def test_aggregation_rules():
    r = HealthReport([Component("a", OK, ""), Component("b", DEGRADED, "", critical=False)])
    assert r.state == DEGRADED
    r.components.append(Component("c", DOWN, "", critical=False))        # non-critical never takes it down
    assert r.state == DEGRADED
    r.components.append(Component("d", DOWN, ""))
    assert r.state == DOWN


def test_audit_check(tmp_path):
    assert H.check_audit(tmp_path / "logs" / "audit.jsonl").state == OK
    ro = tmp_path / "ro"
    ro.mkdir()
    (ro / "audit.jsonl").write_text("")
    os.chmod(ro / "audit.jsonl", 0o400)
    if os.geteuid() != 0:                                                # root ignores file modes
        assert H.check_audit(ro / "audit.jsonl").state == DOWN


def test_audit_check_disk_thresholds(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVM_AUDIT_MIN_FREE_MB", str(10**9))
    assert H.check_audit(tmp_path / "audit.jsonl").state == DOWN
    monkeypatch.setenv("ANTIVM_AUDIT_MIN_FREE_MB", "1")
    monkeypatch.setenv("ANTIVM_AUDIT_WARN_FREE_MB", str(10**9))
    assert H.check_audit(tmp_path / "audit.jsonl").state == DEGRADED


def test_model_check_follows_the_registry(tmp_path):
    from resilience.model_registry import ModelRegistry
    from security.model_integrity import write_manifest
    src = tmp_path / "best_model.pt"
    src.write_bytes(b"weights")
    write_manifest(src)
    reg = ModelRegistry(tmp_path / "registry")
    assert H.check_model(reg.root, tmp_path / "none.pt").state == DOWN       # nothing at all
    reg.publish(src)
    reg.publish(src)
    assert H.check_model(reg.root).state == OK
    reg.path("v000002").write_bytes(b"tampered")
    c = H.check_model(reg.root)
    assert c.state == DEGRADED and "fallback v000001" in c.detail
    reg.path("v000001").write_bytes(b"tampered")
    assert H.check_model(reg.root).state == DOWN


def test_backups_and_jobs_only_degrade(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVM_BACKUP_DIR", str(tmp_path / "none"))
    c = H.check_backups()
    assert c.state == DEGRADED and not c.critical
    jobs = tmp_path / "state" / "jobs"
    jobs.mkdir(parents=True)
    f = jobs / ("a" * 64 + ".json")
    f.write_text(json.dumps({"status": "running"}))
    os.utime(f, (1, 1))
    assert H.check_jobs(tmp_path / "state").state == DEGRADED


def test_state_change_is_reported_once(tmp_path):
    from security.audit import AuditLogger
    log = AuditLogger(tmp_path / "audit.jsonl")
    rep = HealthReport([Component("model", DOWN, "no verifiable model")])
    assert H.report_change(rep, tmp_path / "state", log) == "unknown"
    assert H.report_change(rep, tmp_path / "state", log) is None
    rep.components[0] = Component("model", OK, "fine")
    assert H.report_change(rep, tmp_path / "state", log) == DOWN
    recs = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [(r["event"], r["sev"]) for r in recs] == [("health_state_changed", 2), ("health_state_changed", 5)]
    assert recs[0]["details"]["to"] == "down" and recs[0]["details"]["problems"]


def test_monitor_rule_r16_fires_on_down(tmp_path):
    from security.audit import AuditLogger
    from security.audit_monitor import DEFAULT_RULES, Monitor, load_rules
    log = AuditLogger(tmp_path / "audit.jsonl")
    H.report_change(HealthReport([Component("audit", DOWN, "disk full")]), tmp_path / "s", log)
    mon = Monitor(load_rules(DEFAULT_RULES))
    alerts = mon.feed(json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines())
    assert any(a.rule == "R16" for a in alerts)


def test_cli_requires_a_role_and_returns_monitoring_codes(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ANTIVM_MODEL_REGISTRY", str(tmp_path / "registry"))
    monkeypatch.setenv("ANTIVM_BACKUP_DIR", str(tmp_path / "bk"))
    assert H.main(["--no-cape", "--state-dir", str(tmp_path / "s")]) == 3
    monkeypatch.setenv("ANTIVM_ROLE", "auditor")
    code = H.main(["--no-cape", "--json", "--state-dir", str(tmp_path / "s"),
                   "--registry", str(tmp_path / "registry")])
    out = json.loads(capsys.readouterr().out)
    assert code == H.EXIT[out["state"]] == 2 and out["state"] == DOWN          # no model at all
