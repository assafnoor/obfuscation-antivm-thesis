"""ЛР 5 — monitoring rules, alerts journal and auditor reports (РСБ.5, РСБ.8)."""

import json

import pytest

from security.audit import AuditLogger, correlation, verify_chain
from security.audit_events import SEVERITY
from security.audit_monitor import (DEFAULT_RULES, Monitor, RuleError, build_report, load_rules,
                                    render_markdown, run_scan)

KEY = b"k" * 32


def _deny(log, actor, n, resource="verdicts"):
    for _ in range(n):
        log.record("access_denied", outcome="denied", actor=actor, role="analyst",
                   resource=resource, action="read", reason="condition not satisfied: own_group")


def _alerts(path):
    return [json.loads(x)["details"] for x in path.read_text().splitlines()] if path.exists() else []


def test_policy_file_loads_and_is_valid():
    rules = load_rules(DEFAULT_RULES)
    assert len(rules) == 16 and len({r.id for r in rules}) == 16          # R12–R16: ЛР 6
    assert {r.type for r in rules} == {"match", "threshold"}


@pytest.mark.parametrize("bad, msg", [
    ({"id": "X", "type": "match", "events": ["nope"], "severity": "warning"}, "not in the catalogue"),
    ({"id": "X", "type": "threshold", "event": "access_denied", "severity": "warning", "count": 1,
      "window_s": 10, "group_by": "actor"}, "count >= 2"),
    ({"id": "X", "type": "sometimes", "events": ["access_denied"], "severity": "warning"}, "unknown type"),
    ({"id": "X", "type": "match", "events": ["access_denied"], "severity": "loud"}, "unknown severity"),
])
def test_invalid_rules_are_refused(tmp_path, bad, msg):
    f = tmp_path / "rules.json"
    f.write_text(json.dumps({"version": 1, "rules": [bad]}))
    with pytest.raises(RuleError, match=msg):
        load_rules(f)


def test_threshold_rule_fires_once_per_series(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLogger(p, key=KEY)
    _deny(log, "mallory", 4)
    alerts, vres = run_scan(p, keys=log.keys)
    assert vres.ok and not [a for a in alerts if a.rule == "R1"]       # 4 < 5
    _deny(log, "mallory", 3)
    _deny(log, "alice", 2)
    alerts, _ = run_scan(p, keys=log.keys)
    r1 = [a for a in alerts if a.rule == "R1"]
    assert len(r1) == 1 and r1[0].group == "mallory" and r1[0].count == 5
    assert len(r1[0].evidence) == 5
    alerts, _ = run_scan(p, keys=log.keys)                               # nothing new → no repeat
    assert alerts == []


def test_alerts_are_a_verifiable_journal(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLogger(p, key=KEY)
    log.record("model_integrity_failure", outcome="denied", actor="svc_pipeline", checkpoint="best_model.pt",
               reason="hash mismatch")
    run_scan(p, keys=log.keys)
    alerts_file = tmp_path / "alerts.jsonl"
    recs = [json.loads(x) for x in alerts_file.read_text().splitlines()]
    assert recs[0]["event"] == "alert_raised" and recs[0]["sev"] == SEVERITY["critical"]
    assert recs[0]["details"]["rule"] == "R3" and recs[0]["details"]["evidence"] == [1]
    assert verify_chain(alerts_file, KEY).ok


def test_where_condition_on_details(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLogger(p, key=KEY)
    _deny(log, "bob", 1, resource="verdicts")
    _deny(log, "bob", 1, resource="audit_logs")
    alerts, _ = run_scan(p, keys=log.keys)
    r2 = [a for a in alerts if a.rule == "R2"]
    assert len(r2) == 1 and r2[0].evidence == [2]


def test_outside_hours_rule():
    rules = [r for r in load_rules() if r.id == "R6"]
    m = Monitor(rules)
    base = {"event": "key_destroyed", "actor": "admin", "log_id": "L"}
    # 07:30 UTC = 10:30 MSK (working hours) → no alert; 20:30 UTC = 23:30 MSK → alert
    alerts = m.feed([{**base, "seq": 1, "ts": "2026-11-27T07:30:00.000+00:00"},
                     {**base, "seq": 2, "ts": "2026-11-27T20:30:00.000+00:00"}])
    assert [a.evidence for a in alerts] == [[2]]


def test_integrity_failure_becomes_critical_alert(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLogger(p, key=KEY)
    for _ in range(3):
        log.record("analysis_completed")
    lines = p.read_text().splitlines()
    p.write_text("\n".join([lines[0], lines[2]]) + "\n")
    alerts, vres = run_scan(p, keys=log.keys)
    assert not vres.ok
    assert alerts[0].rule == "R8" and alerts[0].severity == "critical"


def test_replaced_or_shortened_log_is_noticed_between_scans(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLogger(p, key=KEY)
    for _ in range(5):
        log.record("analysis_completed")
    run_scan(p, keys=log.keys)
    p.write_text("\n".join(p.read_text().splitlines()[:3]) + "\n")       # tail cut, chain still valid
    alerts, vres = run_scan(p, keys=log.keys)
    assert vres.ok and any("короче" in a.title for a in alerts)
    p.unlink()
    AuditLogger(p, key=KEY).record("analysis_completed")                  # a brand-new log
    alerts, _ = run_scan(p, keys=log.keys)
    assert any("другой log_id" in a.title for a in alerts)


def test_report_per_user_with_correlation(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLogger(p, key=KEY)
    with correlation("op-1"):
        log.record("access_granted", actor="alice", role="analyst", resource="samples", action="create",
                   reason="allowed by role")
        log.record("sample_submitted", actor="svc_pipeline", role="svc_pipeline", sha256="a" * 64)
        log.record("analysis_completed", actor="svc_pipeline", role="svc_pipeline", sha256="a" * 64,
                   verdict="ANTI_VM_DETECTED")
    _deny(log, "mallory", 5)
    run_scan(p, keys=log.keys)
    rep = build_report(p, actor="alice", verify_result=verify_chain(p, KEY))
    assert rep["total"] == 8 and rep["users"]["mallory"]["denied"] == 5
    assert [t["event"] for t in rep["timeline"]] == ["access_granted"]
    assert [r["event"] for r in rep["related"]] == ["sample_submitted", "analysis_completed"]
    md = render_markdown(rep)
    for heading in ("## Целостность", "## Сводка", "## Активность субъектов (РСБ.8)",
                    "## Действия субъекта `alice`", "## Оповещения"):
        assert heading in md
    rep_m = build_report(p, actor="mallory")
    assert rep_m["alerts"] and rep_m["alerts"][0]["rule"] == "R1"


def test_report_period_filter(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLogger(p, key=KEY)
    log.record("analysis_completed")
    assert build_report(p, since="2999-01-01T00:00:00+00:00")["total"] == 0
    assert build_report(p, until="2999-01-01T00:00:00+00:00")["total"] == 1


def test_cli_requires_auditor(tmp_path, monkeypatch, capsys):
    from security import audit_monitor
    p = tmp_path / "audit.jsonl"
    AuditLogger(p).record("analysis_completed")
    monkeypatch.setenv("ANTIVM_ROLE", "analyst")
    assert audit_monitor.main(["report", str(p)]) == 3
    import security.access_control as ac
    monkeypatch.setattr(ac, "_controller", None)
    monkeypatch.setenv("ANTIVM_ROLE", "auditor")
    # the analyst's denied attempt went into this very log (conftest points ANTIVM_AUDIT_LOG at it),
    # so the scan reports it: rule R2, exit code 1 (alerts below "critical")
    assert audit_monitor.main(["scan", str(p)]) == 1
    assert "R2" in capsys.readouterr().out
    assert audit_monitor.main(["report", str(p), "--out", str(tmp_path / "r.md")]) == 0
    assert "# Отчёт по журналу аудита" in (tmp_path / "r.md").read_text()
