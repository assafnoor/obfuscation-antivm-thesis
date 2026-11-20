"""Г5: encrypted + signed checkpoint. AEAD stops outsiders, the Ed25519 manifest stops insiders."""

import os

import pytest

from security import encrypted_storage as es
from security import model_integrity as mi


@pytest.fixture
def signed_encrypted_model(tmp_path, keystore, monkeypatch):
    monkeypatch.setattr(mi, "torch_load_weights_only", lambda data, map_location="cpu": data)
    mi._keygen(tmp_path / "keys")
    ckpt = tmp_path / "best_model.pt"
    ckpt.write_bytes(os.urandom(655_000 * 4 // 10))
    mi.write_manifest(ckpt, {"params": 655_000}, signing_key_path=tmp_path / "keys" / "model_signing.key")
    enc = tmp_path / "best_model.pt.avenc"
    es.encrypt_file(ckpt, enc, keystore, "model")
    original = ckpt.read_bytes()
    ckpt.unlink()                                              # only ciphertext stays on disk
    return enc, original, tmp_path / "keys" / "model_signing.pub"


def test_load_encrypted_signed_model(signed_encrypted_model, keystore):
    enc, original, pub = signed_encrypted_model
    data, res = es.load_encrypted_verified_checkpoint(enc, keystore, verify_key_path=pub)
    assert data == original and res.signature_verified


def test_insider_reencrypts_modified_model(signed_encrypted_model, keystore, tmp_path):
    """Storage administrator can use the KEK, but not the CI signing key."""
    enc, original, pub = signed_encrypted_model
    poisoned = tmp_path / "poisoned" / "best_model.pt"
    poisoned.parent.mkdir()
    poisoned.write_bytes(original[:-4] + b"\x00\x00\x80\x7f")      # e.g. one weight set to +inf
    es.encrypt_file(poisoned, enc, keystore, "model")              # valid AEAD container
    with pytest.raises(mi.IntegrityError, match="does not match its manifest"):
        es.load_encrypted_verified_checkpoint(enc, keystore, verify_key_path=pub)


def test_outsider_modifies_ciphertext(signed_encrypted_model, keystore):
    enc, _, pub = signed_encrypted_model
    raw = bytearray(enc.read_bytes())
    raw[len(raw) // 2] ^= 0x04
    enc.write_bytes(bytes(raw))
    with pytest.raises(es.DecryptionError):
        es.load_encrypted_verified_checkpoint(enc, keystore, verify_key_path=pub)
