"""ЛР 2 — audit scheme: tamper-evident chain, HMAC, fail closed."""

import json

import pytest

from security.audit import AuditError, AuditLogger, verify_log


def _write(path, n=5, key=None):
    log = AuditLogger(path, key=key)
    for i in range(n):
        log.record("analysis_completed", actor="svc_pipeline", role="svc_pipeline",
                   sha256="ab" * 32, verdict="BENIGN", i=i)
    return path.read_text().splitlines()


def test_chain_is_valid(tmp_path):
    p = tmp_path / "audit.jsonl"
    lines = _write(p)
    assert [json.loads(line)["seq"] for line in lines] == [1, 2, 3, 4, 5]
    ok, n, _ = verify_log(p)
    assert ok and n == 5


def test_edit_is_detected(tmp_path):
    p = tmp_path / "audit.jsonl"
    lines = _write(p)
    rec = json.loads(lines[2])
    rec["details"]["verdict"] = "ANTI_VM_DETECTED"
    lines[2] = json.dumps(rec)
    p.write_text("\n".join(lines) + "\n")
    ok, n, msg = verify_log(p)
    assert not ok and n == 2 and "modified" in msg


def test_deletion_and_reorder_are_detected(tmp_path):
    p = tmp_path / "audit.jsonl"
    lines = _write(p)
    p.write_text("\n".join(lines[:2] + lines[3:]) + "\n")
    assert not verify_log(p)[0]
    p.write_text("\n".join([lines[1], lines[0]] + lines[2:]) + "\n")
    assert not verify_log(p)[0]


def test_hmac_chain_needs_the_key(tmp_path):
    p = tmp_path / "audit.jsonl"
    _write(p, key=b"secret")
    assert verify_log(p, key=b"secret")[0]
    assert not verify_log(p, key=None)[0]
    assert not verify_log(p, key=b"wrong")[0]


def test_rebuilt_chain_without_key_fails(tmp_path):
    """An attacker who rewrites the log with a fresh keyless SHA-256 chain is caught when a key is configured."""
    p = tmp_path / "audit.jsonl"
    _write(p, n=3, key=b"secret")
    forged = tmp_path / "forged.jsonl"
    log = AuditLogger(forged, key=None)
    for line in p.read_text().splitlines():
        d = json.loads(line)
        d["details"]["verdict"] = "ANTI_VM_DETECTED"
        log.record(d["event"], actor=d["actor"], role=d["role"], **d["details"])
    assert verify_log(forged)[0]                         # self-consistent without a key …
    ok, _, msg = verify_log(forged, key=b"secret")       # … but rejected once the key is used
    assert not ok and "not HMAC-protected" in msg


def test_details_are_bounded(tmp_path):
    p = tmp_path / "audit.jsonl"
    AuditLogger(p).record("analysis_failed", note="a" * 10_000, nested={"a": {"b": {"c": {"d": {"e": 1}}}}})
    rec = json.loads(p.read_text())
    assert len(rec["details"]["note"]) < 600


def test_fail_closed_when_log_unwritable(tmp_path):
    target = tmp_path / "is_a_dir"
    target.mkdir()
    with pytest.raises(AuditError):
        AuditLogger(target).record("analysis_completed")


def test_cli_requires_auditor(tmp_path, monkeypatch, capsys):
    from security import audit
    p = tmp_path / "audit.jsonl"
    _write(p, n=2)
    monkeypatch.setenv("ANTIVM_AUDIT_LOG", str(tmp_path / "decisions.jsonl"))
    monkeypatch.setenv("ANTIVM_ROLE", "analyst")
    assert audit.main(["verify", str(p)]) == 3
    import security.access_control as ac
    monkeypatch.setattr(ac, "_controller", None)
    monkeypatch.setenv("ANTIVM_ROLE", "auditor")
    assert audit.main(["verify", str(p)]) == 0
    assert "chain intact" in capsys.readouterr().out
