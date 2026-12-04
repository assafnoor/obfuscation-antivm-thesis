"""ЛР 5 — audit scheme: event catalogue, record format, anchors, rotation, keys, time, storage."""

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import security.audit as audit_mod
from security.audit import (AuditError, AuditLogger, KeystoreAuditKeys, StaticAuditKey, archive_segments,
                            correlation, segment_files, verify_chain, verify_log)
from security.audit_anchor import AnchorSigner, anchor_file, keygen, load_and_verify_anchors
from security.audit_events import CATALOGUE, CATEGORIES, SEVERITY

ROOT = Path(__file__).resolve().parent.parent
KEY = b"k" * 32


@pytest.fixture
def anchor_keys(tmp_path):
    k, pub = keygen(tmp_path / "keys")
    return k, pub


def _log(path, n, logger=None, **kw):
    log = logger or AuditLogger(path, **kw)
    for i in range(n):
        log.record("analysis_completed", actor="svc_pipeline", role="svc_pipeline",
                   sha256=f"{i:064x}", verdict="BENIGN")
    return log


def _lines(p):
    return Path(p).read_text().splitlines()


# ── РСБ.1 / РСБ.2: catalogue and record format ─────────────────────────────

def test_catalogue_is_consistent():
    for e in CATALOGUE.values():
        assert e.category in CATEGORIES and e.severity in SEVERITY
        assert e.retention_days >= 365
    assert CATALOGUE["model_integrity_failure"].severity == "critical"


def test_every_recorded_event_is_in_the_catalogue():
    """Static check: an event name passed to the audit API anywhere in the code base is declared."""
    pattern = re.compile(r"""(?:\.record|\._log|\._system|\.write|_audit_failure)\(\s*(?:[a-z_]+,\s*)?["']([a-z_]+)["']""")
    found = set()
    for py in list(ROOT.glob("*.py")) + [p for d in ("security", "models", "core", "data", "scripts", "utils", "resilience")
                                          for p in (ROOT / d).rglob("*.py")]:
        found.update(pattern.findall(py.read_text(encoding="utf-8")))
    found.discard("ab")   # file mode strings
    assert found, "the scan found nothing — pattern broken"
    missing = sorted(e for e in found if e not in CATALOGUE)
    assert not missing, f"events used in code but missing in security/audit_events.py: {missing}"


def test_unknown_event_is_rejected(tmp_path):
    with pytest.raises(AuditError, match="not in the audit catalogue"):
        AuditLogger(tmp_path / "a.jsonl").record("something_new")
    assert not (tmp_path / "a.jsonl").exists()


def test_record_format_v2(tmp_path):
    p = tmp_path / "a.jsonl"
    with correlation("run-42"):
        AuditLogger(p, key=KEY).record("access_denied", outcome="denied", actor="alice", role="analyst",
                                       resource="audit_logs", action="read")
    rec = json.loads(_lines(p)[0])
    for field in ("v", "seq", "ts", "log_id", "seg", "event", "cat", "sev", "outcome", "actor", "role",
                  "host", "pid", "cid", "details", "prev", "alg", "kid", "hash"):
        assert field in rec, field
    assert rec["v"] == 2 and rec["cat"] == "access" and rec["sev"] == SEVERITY["warning"]
    assert rec["cid"] == "run-42" and rec["kid"] == "static" and rec["alg"] == "HMAC-SHA256"
    assert datetime.fromisoformat(rec["ts"]).tzinfo is not None          # РСБ.6: UTC with offset


def test_correlation_is_shared_and_nested(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLogger(p)
    with correlation() as outer:
        log.record("sample_submitted", sha256="0" * 64)
        with correlation():
            log.record("analysis_completed", sha256="0" * 64)
    log.record("analysis_completed", sha256="1" * 64)
    cids = [json.loads(line)["cid"] for line in _lines(p)]
    assert cids[0] == cids[1] == outer and cids[2] is None


def test_severity_fixed_except_alerts(tmp_path):
    log = AuditLogger(tmp_path / "a.jsonl")
    with pytest.raises(AuditError, match="fixed"):
        log.write("access_denied", severity="emergency")
    rec = log.write("alert_raised", severity="critical", details={"rule": "R3"})
    assert rec["sev"] == SEVERITY["critical"]


def test_legacy_v1_log_is_continued_and_verified(tmp_path):
    """A log written by the ЛР 2 code (v1 records) keeps verifying after v2 records are appended."""
    p = tmp_path / "a.jsonl"
    prev = audit_mod.GENESIS
    lines = []
    for i in range(1, 4):
        rec = {"seq": i, "ts": "2026-11-12T10:00:00.000+00:00", "event": "analysis_completed",
               "outcome": "success", "actor": "svc_pipeline", "role": "svc_pipeline", "details": {},
               "prev": prev, "alg": "SHA-256"}
        rec["hash"] = audit_mod._digest(rec, None)
        prev = rec["hash"]
        lines.append(json.dumps(rec))
    p.write_text("\n".join(lines) + "\n")
    _log(p, 2)
    recs = [json.loads(line) for line in _lines(p)]
    assert recs[3]["log_id"].startswith("legacy-") and recs[3]["seq"] == 4
    assert verify_log(p) == (True, 5, "OK — 5 records, chain intact")


# ── РСБ.7: anchors ───────────────────────────────────────────────────────────

def test_tail_truncation_is_detected_by_anchors(tmp_path, anchor_keys):
    key, pub = anchor_keys
    p, adir = tmp_path / "a.jsonl", tmp_path / "anchors"
    _log(p, 12, key=KEY, anchor_signer=AnchorSigner(key, adir), anchor_every=5)
    assert verify_chain(p, KEY, anchor_dir=adir, anchor_pub=pub).ok
    lines = _lines(p)
    p.write_text("\n".join(lines[:7]) + "\n")                    # cut records 8–12
    assert verify_log(p, KEY)[0]                                 # the ЛР 2 check does not see it …
    res = verify_chain(p, KEY, anchor_dir=adir, anchor_pub=pub)
    assert not res.ok and "tail truncated" in res.message        # … the anchor at seq 10 does


def test_window_after_last_anchor_is_not_covered(tmp_path, anchor_keys):
    """Honest limit: records after the newest anchor are covered only by the replica (test_audit_forward)."""
    key, pub = anchor_keys
    p, adir = tmp_path / "a.jsonl", tmp_path / "anchors"
    _log(p, 12, key=KEY, anchor_signer=AnchorSigner(key, adir), anchor_every=5)
    p.write_text("\n".join(_lines(p)[:11]) + "\n")               # cut seq 12 only
    assert verify_chain(p, KEY, anchor_dir=adir, anchor_pub=pub).ok


def test_insider_with_hmac_key_rewrites_log_but_anchor_catches_it(tmp_path, anchor_keys):
    key, pub = anchor_keys
    p, adir = tmp_path / "a.jsonl", tmp_path / "anchors"
    _log(p, 10, key=KEY, anchor_signer=AnchorSigner(key, adir), anchor_every=5)
    recs = [json.loads(line) for line in _lines(p)]
    recs[2]["details"]["verdict"] = "ANTI_VM_DETECTED"          # change history …
    prev = audit_mod.GENESIS
    for r in recs:                                               # … and rebuild the whole chain with the key
        r.pop("hash")
        r["prev"] = prev
        r["hash"] = audit_mod._digest(r, KEY)
        prev = r["hash"]
    p.write_text("".join(audit_mod._canonical(r).decode() + "\n" for r in recs))
    assert verify_log(p, KEY)[0]                                 # self-consistent HMAC chain
    res = verify_chain(p, KEY, anchor_dir=adir, anchor_pub=pub)
    assert not res.ok and "differs from the anchored one" in res.message


def test_replaced_log_is_detected(tmp_path, anchor_keys):
    key, pub = anchor_keys
    p, adir = tmp_path / "a.jsonl", tmp_path / "anchors"
    _log(p, 10, key=KEY, anchor_signer=AnchorSigner(key, adir), anchor_every=5)
    p.unlink()
    _log(p, 3, key=KEY)                                          # fresh log, valid HMAC chain, no anchors
    assert verify_log(p, KEY)[0]
    res = verify_chain(p, KEY, anchor_dir=adir, anchor_pub=pub)
    assert not res.ok and "was the log replaced" in res.message


def test_anchor_store_tampering(tmp_path, anchor_keys):
    key, pub = anchor_keys
    p, adir = tmp_path / "a.jsonl", tmp_path / "anchors"
    _log(p, 15, key=KEY, anchor_signer=AnchorSigner(key, adir), anchor_every=5)
    log_id = json.loads(_lines(p)[0])["log_id"]
    af = anchor_file(adir, log_id)
    good = _lines(af)
    assert len(good) == 3 and load_and_verify_anchors(adir, log_id, pub).ok
    af.write_text("\n".join([good[0], good[2]]) + "\n")          # remove the middle anchor
    assert "numbering broken" in load_and_verify_anchors(adir, log_id, pub).message
    forged = json.loads(good[2])
    forged["seq"] = 13                                           # move the anchor back without the key
    af.write_text("\n".join(good[:2] + [json.dumps(forged)]) + "\n")
    assert "signature invalid" in load_and_verify_anchors(adir, log_id, pub).message
    other_k, other_pub = keygen(tmp_path / "other")
    assert "another key" in load_and_verify_anchors(adir, log_id, other_pub).message or \
        not load_and_verify_anchors(adir, log_id, other_pub).ok


def test_anchor_now_and_no_signer(tmp_path, anchor_keys):
    key, pub = anchor_keys
    p, adir = tmp_path / "a.jsonl", tmp_path / "anchors"
    log = _log(p, 3, key=KEY, anchor_signer=AnchorSigner(key, adir), anchor_every=100)
    a = log.anchor_now()
    assert a.seq == 3 and a.n == 1
    assert log.anchor_now().n == 1                               # nothing new → same anchor
    with pytest.raises(AuditError, match="no anchor signing key"):
        AuditLogger(p, key=KEY, anchor_signer=None).anchor_now()


# ── РСБ.3: rotation and archiving ────────────────────────────────────────────

def test_rotation_keeps_one_chain(tmp_path, anchor_keys):
    key, pub = anchor_keys
    p, adir = tmp_path / "a.jsonl", tmp_path / "anchors"
    log = _log(p, 30, key=KEY, max_bytes=3000, anchor_signer=AnchorSigner(key, adir), anchor_every=1000)
    segs = segment_files(p)
    assert len(segs) >= 2 and [n for n, _ in segs] == list(range(1, len(segs) + 1))
    first_new = json.loads(_lines(p)[0])
    assert first_new["event"] == "log_continued" and first_new["seg"] == len(segs) + 1
    assert json.loads(_lines(segs[0][1])[-1])["event"] == "log_rotated"
    res = verify_chain(p, KEY, anchor_dir=adir, anchor_pub=pub)
    assert res.ok and res.segments == len(segs) + 1 and res.anchors_checked == len(segs)
    _log(p, 1, logger=log)
    assert verify_chain(p, KEY).ok


def test_missing_segment_is_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    _log(p, 30, key=KEY, max_bytes=3000)
    segs = segment_files(p)
    segs[0][1].unlink()
    res = verify_chain(p, KEY)
    assert not res.ok and "000001 missing" in res.message


def test_deleted_active_segment_is_detected_with_anchors(tmp_path, anchor_keys):
    key, pub = anchor_keys
    p, adir = tmp_path / "a.jsonl", tmp_path / "anchors"
    log = _log(p, 30, key=KEY, max_bytes=3000, anchor_signer=AnchorSigner(key, adir), anchor_every=3)
    p.unlink()                                                   # the open segment disappears
    res = verify_chain(p, KEY, anchor_dir=adir, anchor_pub=pub)
    assert not res.ok and "tail truncated" in res.message
    # the writer itself does not silently restart: it continues from the closed segment and says so
    log.record("analysis_completed", sha256="f" * 64)
    first = json.loads(_lines(p)[0])
    assert first["event"] == "log_continued" and first["details"]["reason"] == "active segment was missing"


def test_archive_keeps_verification(tmp_path):
    p = tmp_path / "a.jsonl"
    log = _log(p, 30, key=KEY, max_bytes=3000)
    archived = archive_segments(p, older_than_days=0)
    assert archived and all(a.name.endswith(".gz") for a in archived)
    assert verify_chain(p, KEY).ok
    _log(p, 40, logger=log)                                      # rotation continues after archived ones
    assert verify_chain(p, KEY).ok


def test_manual_rotate(tmp_path):
    p = tmp_path / "a.jsonl"
    log = _log(p, 3, key=KEY)
    recs = log.rotate()
    assert [r["event"] for r in recs] == ["log_rotated", "log_continued"]
    assert verify_chain(p, KEY).ok and verify_chain(p, KEY).segments == 2


# ── РСБ.7: HMAC keys from the ЛР 4 key store ─────────────────────────────────

def test_keystore_keys_survive_rotation(tmp_path, keystore):
    p = tmp_path / "a.jsonl"
    log = AuditLogger(p, keys=KeystoreAuditKeys(keystore))
    _log(p, 3, logger=log)
    old = keystore.active("audit-hmac")[0]
    keystore.rotate("audit-hmac")
    _log(p, 3, logger=log)
    kids = [json.loads(line)["kid"] for line in _lines(p)]
    assert kids[:3] == [old] * 3 and kids[3:] == [keystore.active("audit-hmac")[0]] * 3
    assert verify_chain(p, keys=KeystoreAuditKeys(keystore)).ok
    assert not verify_chain(p, keys=StaticAuditKey(keystore.active("audit-hmac")[1])).ok
    keystore.destroy(old)                                       # destroying an audit key too early …
    res = verify_chain(p, keys=KeystoreAuditKeys(keystore))
    assert not res.ok and "unavailable" in res.message          # … makes old records unverifiable


def test_keystore_from_environment_needs_passphrase(tmp_path, keystore, monkeypatch):
    monkeypatch.setenv("ANTIVM_AUDIT_KEYSTORE", str(keystore.path))
    with pytest.raises(AuditError, match="PASSPHRASE"):
        AuditLogger(tmp_path / "a.jsonl").record("analysis_completed")


def test_failed_unlock_is_recorded(tmp_path, keystore):
    from security.keystore import KeyStore, KeyStoreError
    p = tmp_path / "a.jsonl"
    with pytest.raises(KeyStoreError):
        KeyStore.open(keystore.path, "wrong passphrase!!", audit=AuditLogger(p, key=KEY))
    rec = json.loads(_lines(p)[0])
    assert rec["event"] == "keystore_unlock_failed" and rec["outcome"] == "failure"
    assert "wrong passphrase" not in p.read_text()               # never the secret itself


def test_decryption_failure_and_rewrap_are_recorded(tmp_path, keystore):
    from security.encrypted_storage import DecryptionError, decrypt_file, encrypt_file, rewrap
    p = tmp_path / "a.jsonl"
    log = AuditLogger(p, keys=KeystoreAuditKeys(keystore))
    src, enc = tmp_path / "m.bin", tmp_path / "m.bin.avenc"
    src.write_bytes(b"x" * 5000)
    encrypt_file(src, enc, keystore, "model", "m.bin")
    keystore.rotate("kek")
    rewrap(enc, keystore, audit=log)
    data = bytearray(enc.read_bytes())
    data[-10] ^= 1
    enc.write_bytes(bytes(data))
    with pytest.raises(DecryptionError):
        decrypt_file(enc, tmp_path / "out.bin", keystore, "model", "m.bin", audit=log)
    events = [json.loads(line)["event"] for line in _lines(p)]
    assert events == ["object_rewrapped", "decryption_failed"]
    assert verify_chain(p, keys=KeystoreAuditKeys(keystore)).ok


# ── РСБ.6: time ──────────────────────────────────────────────────────────────

def test_clock_going_back_is_recorded(tmp_path, monkeypatch):
    p = tmp_path / "a.jsonl"
    log = _log(p, 1)
    real = datetime

    class Past(datetime):
        @classmethod
        def now(cls, tz=None):
            return real.now(tz) - timedelta(minutes=5)

    monkeypatch.setattr(audit_mod, "datetime", Past)
    log.record("analysis_completed")
    events = [json.loads(line)["event"] for line in _lines(p)]
    assert events == ["analysis_completed", "clock_anomaly", "analysis_completed"]
    res = verify_chain(p)
    assert res.ok and any("time goes backwards" in w for w in res.warnings)


# ── РСБ.4: storage and failure handling ──────────────────────────────────────

def test_low_space_warning_once(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLogger(p, warn_free_bytes=10**18, min_free_bytes=0)
    _log(p, 3, logger=log)
    events = [json.loads(line)["event"] for line in _lines(p)]
    assert events.count("audit_storage_low") == 1 and events[0] == "audit_storage_low"


def test_critical_space_fails_closed(tmp_path, capsys):
    p = tmp_path / "a.jsonl"
    with pytest.raises(AuditError, match="critical threshold"):
        AuditLogger(p, min_free_bytes=10**18).record("analysis_completed")
    assert not p.exists()
    assert "AUDIT FAILURE" in capsys.readouterr().err


def test_failure_is_reported_out_of_band(tmp_path):
    class Fake:
        def __init__(self):
            self.notices = []

        def notice(self, event, sev, details):
            self.notices.append((event, sev, details))

        def submit(self, items):
            return True

    fw = Fake()
    target = tmp_path / "is_a_dir"
    target.mkdir()
    with pytest.raises(AuditError):
        AuditLogger(target, forwarder=fw).record("analysis_completed")
    assert fw.notices and fw.notices[0][0] == "audit_failure" and fw.notices[0][1] == SEVERITY["critical"]


# ── CLI ─────────────────────────────────────────────────────────────────────

def test_cli_verify_records_its_result(tmp_path, monkeypatch, capsys):
    from security import audit
    p = tmp_path / "data.jsonl"
    _log(p, 3)
    sink = tmp_path / "system.jsonl"
    monkeypatch.setenv("ANTIVM_AUDIT_LOG", str(sink))
    monkeypatch.setenv("ANTIVM_ROLE", "auditor")
    monkeypatch.setenv("ANTIVM_USER", "olga")
    assert audit.main(["verify", str(p)]) == 0
    events = [json.loads(line)["event"] for line in _lines(sink)]
    assert events == ["access_granted", "audit_verified"]
    lines = _lines(p)
    p.write_text("\n".join(lines[:1] + lines[2:]) + "\n")
    assert audit.main(["verify", str(p)]) == 2
    assert json.loads(_lines(sink)[-1])["event"] == "audit_integrity_failure"


def test_cli_service_commands_need_append_right(tmp_path, monkeypatch, anchor_keys):
    from security import audit
    key, pub = anchor_keys
    p = tmp_path / "a.jsonl"
    _log(p, 3)
    monkeypatch.setenv("ANTIVM_AUDIT_ANCHOR_KEY", str(key))
    monkeypatch.setenv("ANTIVM_AUDIT_ANCHOR_DIR", str(tmp_path / "anchors"))
    monkeypatch.setenv("ANTIVM_ROLE", "auditor")                 # reads, but does not write
    assert audit.main(["anchor", str(p)]) == 3
    monkeypatch.setenv("ANTIVM_ROLE", "svc_pipeline")
    assert audit.main(["anchor", str(p)]) == 0
    assert audit.main(["rotate", str(p)]) == 0
    monkeypatch.setenv("ANTIVM_ROLE", "administrator")           # SoD: the administrator has no access
    assert audit.main(["rotate", str(p)]) == 3


def test_cli_catalogue(capsys):
    from security import audit
    assert audit.main(["catalogue", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert {r["event"] for r in rows} == set(CATALOGUE)
