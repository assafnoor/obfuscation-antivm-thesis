"""ЛР 5 — forwarding to a collector: RFC 5424 / RFC 6587, spool, idempotent replica, TLS 1.3 + mTLS."""

import json
import socket

import pytest

import security.audit as audit_mod
from security.audit import AuditLogger, verify_chain
from security.audit_anchor import AnchorSigner, keygen
from security.audit_events import SEVERITY
from security.audit_forward import (BOM, Collector, ForwardError, SyslogForwarder, frame, parse_rfc5424,
                                    read_frames, to_rfc5424)
from security.tls import client_context, server_context
from test_tls import pki  # noqa: F401 — PKI fixture from ЛР 4

KEY = b"k" * 32


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def collector(tmp_path):
    srv = Collector(("127.0.0.1", 0), tmp_path / "collector" / "replica.jsonl")
    srv.start_background()
    yield srv
    srv.shutdown()
    srv.server_close()


def _fw(port, tmp_path, **kw):
    return SyslogForwarder("127.0.0.1", port, spool_path=tmp_path / "spool" / "forward.spool", timeout=2, **kw)


def _lines(p):
    return p.read_text().splitlines()


def test_rfc5424_message_format():
    rec = {"seq": 7, "hash": "ab" * 32, "log_id": "L", "seg": 1, "sev": SEVERITY["critical"],
           "ts": "2026-11-27T11:00:00.000+00:00", "host": "node 1", "pid": 42, "event": "model_integrity_failure"}
    msg = to_rfc5424(rec, b'{"x":1}')
    assert msg.startswith(b"<106>1 2026-11-27T11:00:00.000Z node1 antivm 42 model_integrity_failure ")
    assert b'[antivm@32473 seq="7" hash="' in msg and BOM + b'{"x":1}' in msg
    p = parse_rfc5424(msg)
    assert p["facility"] == 13 and p["severity"] == 2 and p["msgid"] == "model_integrity_failure"
    assert p["msg"] == b'{"x":1}'


def test_structured_data_is_escaped():
    msg = to_rfc5424({"seq": 1, "log_id": 'a"b]c\\', "event": "x"}, b"{}")
    assert b'log_id="a\\"b\\]c\\\\"' in msg
    assert parse_rfc5424(msg)["msg"] == b"{}"


def test_octet_counting_framing():
    buf = bytearray(frame(b"hello") + frame(b"world") + b"12 partial")
    assert read_frames(buf) == [b"hello", b"world"] and buf == bytearray(b"12 partial")
    with pytest.raises(ForwardError):
        read_frames(bytearray(b"99999999 x"))
    with pytest.raises(ForwardError):
        read_frames(bytearray(b"abc def"))


def test_records_reach_the_collector_unchanged(tmp_path, collector):
    p = tmp_path / "audit.jsonl"
    log = AuditLogger(p, key=KEY, forwarder=_fw(collector.server_address[1], tmp_path))
    for i in range(5):
        log.record("analysis_completed", sha256=f"{i:064x}")
    assert _lines(collector.replica_path) == _lines(p)           # byte-identical canonical lines
    res = verify_chain(p, KEY, replica=collector.replica_path)
    assert res.ok and res.replica_records == 5 and "replica consistent" in res.message


def test_spool_while_collector_is_down_then_catch_up(tmp_path):
    port = _free_port()
    p = tmp_path / "audit.jsonl"
    fw = _fw(port, tmp_path)
    log = AuditLogger(p, key=KEY, forwarder=fw)
    for _ in range(3):
        log.record("analysis_completed")                         # the operation itself is not blocked
    assert fw.status()["spool_bytes"] > 0 and fw.last_error
    srv = Collector(("127.0.0.1", port), tmp_path / "c" / "replica.jsonl")
    srv.start_background()
    try:
        log.record("analysis_completed")                          # flushes the spool first, in order
        assert fw.status()["spool_bytes"] == 0
        assert [json.loads(x)["seq"] for x in _lines(srv.replica_path)] == [1, 2, 3, 4]
        assert verify_chain(p, KEY, replica=srv.replica_path).ok
    finally:
        srv.shutdown()
        srv.server_close()


def test_collector_is_idempotent(tmp_path, collector):
    p = tmp_path / "audit.jsonl"
    fw = _fw(collector.server_address[1], tmp_path)
    rec = AuditLogger(p, key=KEY, forwarder=None).record("analysis_completed")
    line = audit_mod._canonical(rec) + b"\n"
    assert fw.submit([(rec, line)]) and fw.submit([(rec, line)])
    assert len(_lines(collector.replica_path)) == 1


def test_replica_catches_tail_cut_after_last_anchor(tmp_path, collector):
    k, pub = keygen(tmp_path / "keys")
    p, adir = tmp_path / "audit.jsonl", tmp_path / "anchors"
    log = AuditLogger(p, key=KEY, anchor_signer=AnchorSigner(k, adir), anchor_every=5,
                      forwarder=_fw(collector.server_address[1], tmp_path))
    for _ in range(12):
        log.record("analysis_completed")
    p.write_text("\n".join(_lines(p)[:11]) + "\n")                 # seq 12 is after the last anchor (10)
    assert verify_chain(p, KEY, anchor_dir=adir, anchor_pub=pub).ok
    res = verify_chain(p, KEY, anchor_dir=adir, anchor_pub=pub, replica=collector.replica_path)
    assert not res.ok and "tail truncated: the collector holds seq 12" in res.message


def test_replica_catches_local_rewrite_by_key_holder(tmp_path, collector):
    p = tmp_path / "audit.jsonl"
    log = AuditLogger(p, key=KEY, forwarder=_fw(collector.server_address[1], tmp_path))
    for _ in range(4):
        log.record("analysis_completed", verdict="ANTI_VM_DETECTED")
    recs = [json.loads(x) for x in _lines(p)]
    recs[1]["details"]["verdict"] = "BENIGN"
    prev = audit_mod.GENESIS
    for r in recs:
        r.pop("hash")
        r["prev"] = prev
        r["hash"] = audit_mod._digest(r, KEY)
        prev = r["hash"]
    p.write_text("".join(audit_mod._canonical(r).decode() + "\n" for r in recs))
    assert verify_chain(p, KEY).ok
    res = verify_chain(p, KEY, replica=collector.replica_path)
    assert not res.ok and "differs from the collector copy" in res.message


def test_corrupted_replica_is_reported(tmp_path, collector):
    p = tmp_path / "audit.jsonl"
    log = AuditLogger(p, key=KEY, forwarder=_fw(collector.server_address[1], tmp_path))
    log.record("analysis_completed", verdict="BENIGN")
    collector.replica_path.write_text(collector.replica_path.read_text().replace("BENIGN", "OTHER"))
    res = verify_chain(p, KEY, replica=collector.replica_path)
    assert not res.ok and "collector copy corrupted" in res.message


def test_replication_gap_is_a_warning(tmp_path, collector):
    p = tmp_path / "audit.jsonl"
    AuditLogger(p, key=KEY, forwarder=None).record("analysis_completed")
    log = AuditLogger(p, key=KEY, forwarder=_fw(collector.server_address[1], tmp_path))
    log.record("analysis_completed")
    res = verify_chain(p, KEY, replica=collector.replica_path)
    assert res.ok and any("replication gap: 1" in w for w in res.warnings)


def test_out_of_band_notice_goes_to_notices_file(tmp_path, collector):
    fw = _fw(collector.server_address[1], tmp_path)
    assert fw.notice("audit_failure", SEVERITY["critical"], {"error": "disk full"})
    notice = json.loads(collector.notices_path.read_text())
    assert notice["event"] == "audit_failure" and notice["oob"] is True
    assert not collector.replica_path.exists()


def test_forwarding_over_mutual_tls(tmp_path, pki):  # noqa: F811
    ca = pki["ca"][2]
    srv_crt, srv_key = pki["server"]
    cli_crt, cli_key = pki["client"]
    srv = Collector(("127.0.0.1", 0), tmp_path / "c" / "replica.jsonl",
                    ssl_context=server_context(srv_crt, srv_key, client_ca=ca))
    srv.start_background()
    try:
        port = srv.server_address[1]
        good = SyslogForwarder("127.0.0.1", port, client_context(ca, cli_crt, cli_key),
                               spool_path=tmp_path / "s1", server_hostname="localhost")
        p = tmp_path / "audit.jsonl"
        AuditLogger(p, key=KEY, forwarder=good).record("analysis_completed")
        assert len(_lines(srv.replica_path)) == 1
        anonymous = SyslogForwarder("127.0.0.1", port, client_context(ca), spool_path=tmp_path / "s2",
                                    server_hostname="localhost")
        AuditLogger(p, key=KEY, forwarder=anonymous).record("analysis_completed")
        assert len(_lines(srv.replica_path)) == 1                  # no client certificate → not accepted
        assert anonymous.status()["spool_bytes"] > 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_forwarder_from_environment(tmp_path, monkeypatch, collector):
    port = collector.server_address[1]
    monkeypatch.setenv("ANTIVM_AUDIT_FORWARD", f"127.0.0.1:{port}")
    p = tmp_path / "audit.jsonl"
    AuditLogger(p).record("analysis_completed")
    assert len(_lines(collector.replica_path)) == 1
    monkeypatch.setenv("ANTIVM_AUDIT_FORWARD", "no-port")
    with pytest.raises(audit_mod.AuditError, match="host:port"):
        AuditLogger(p).record("analysis_completed")
