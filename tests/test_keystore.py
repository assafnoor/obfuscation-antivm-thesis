"""Key store: hierarchy, life cycle, protection of the store itself."""

import json
import os

import pytest

from conftest import FAST_KDF, PASSPHRASE
from security.audit import AuditLogger, verify_log
from security.keystore import KeyDestroyedError, KeyStore, KeyStoreError


def test_create_and_open(keystore):
    ks = KeyStore.open(keystore.path, PASSPHRASE)
    assert ks.active("kek") == keystore.active("kek")
    assert ks.active("audit-hmac") == keystore.active("audit-hmac")
    assert ks.active("kek")[1] != ks.active("audit-hmac")[1]          # one key — one purpose
    if os.name == "posix":
        assert oct(keystore.path.stat().st_mode & 0o777) == "0o600"


def test_no_plaintext_key_on_disk(keystore):
    raw = keystore.path.read_bytes()
    for _, key in (keystore.active("kek"), keystore.active("audit-hmac")):
        assert key not in raw and key.hex().encode() not in raw


def test_wrong_passphrase(keystore):
    with pytest.raises(KeyStoreError, match="authentication failed"):
        KeyStore.open(keystore.path, "wrong passphrase 123")


def test_short_passphrase_rejected(tmp_path):
    with pytest.raises(KeyStoreError, match="at least"):
        KeyStore.create(tmp_path / "ks.json", "short", kdf=FAST_KDF)


def test_tampered_state_detected(keystore):
    old = keystore.active("kek")[0]
    keystore.rotate("kek")
    doc = json.loads(keystore.path.read_text())
    for rec in doc["keys"]:                       # attacker re-activates the retired key
        if rec["id"] == old:
            rec["state"] = "active"
    keystore.path.write_text(json.dumps(doc))
    with pytest.raises(KeyStoreError, match="modified file"):
        KeyStore.open(keystore.path, PASSPHRASE)


def test_deleted_record_detected(keystore):
    doc = json.loads(keystore.path.read_text())
    doc["keys"] = doc["keys"][:1]
    keystore.path.write_text(json.dumps(doc))
    with pytest.raises(KeyStoreError):
        KeyStore.open(keystore.path, PASSPHRASE)


def test_key_bound_to_purpose(keystore):
    rec = next(r for r in keystore.keys if r.purpose == "audit-hmac")
    rec.purpose = "kek"                           # relabel without the store MAC
    with pytest.raises(KeyStoreError, match="failed authentication"):
        keystore._material(rec)


def test_rotation_states(keystore):
    first = keystore.active("kek")[0]
    second = keystore.rotate("kek")
    states = {r.id: r.state for r in keystore.keys if r.purpose == "kek"}
    assert states == {first: "retired", second: "active"}
    assert keystore.get(first, "kek")                                   # retired: decrypt only
    with pytest.raises(KeyStoreError, match="cannot be destroyed"):
        keystore.destroy(second)
    keystore.destroy(first)
    with pytest.raises(KeyDestroyedError):
        keystore.get(first, "kek")
    reopened = KeyStore.open(keystore.path, PASSPHRASE)
    assert next(r for r in reopened.keys if r.id == first).material is None


def test_purpose_mismatch(keystore):
    hmac_id = keystore.active("audit-hmac")[0]
    with pytest.raises(KeyStoreError, match="purpose"):
        keystore.get(hmac_id, "kek")


def test_change_passphrase(keystore):
    kek = keystore.active("kek")
    keystore.change_passphrase("a brand new long passphrase")
    with pytest.raises(KeyStoreError):
        KeyStore.open(keystore.path, PASSPHRASE)
    assert KeyStore.open(keystore.path, "a brand new long passphrase").active("kek") == kek


def test_audit_integration(keystore, tmp_path):
    log = tmp_path / "audit.jsonl"
    keystore.audit = AuditLogger(log, key=keystore.audit_hmac_key())
    old = keystore.active("kek")[0]
    keystore.rotate("kek")
    keystore.destroy(old)
    ok, n, _ = verify_log(log, keystore.audit_hmac_key())
    assert ok and n == 2
    events = [json.loads(line)["event"] for line in log.read_text().splitlines()]
    assert events == ["key_rotated", "key_destroyed"]
    assert keystore.active("kek")[1].hex() not in log.read_text()     # no secrets in the log
    ok, _, msg = verify_log(log, os.urandom(32))
    assert not ok and "modified" in msg
