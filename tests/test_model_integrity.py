"""Boundary Г5 / condition П-4 — checkpoint integrity and safe deserialisation."""

import json
import os

import pytest

torch = pytest.importorskip("torch")

from security import model_integrity as mi  # noqa: E402


@pytest.fixture
def ckpt(tmp_path):
    p = tmp_path / "best_model.pt"
    torch.save({"epoch": 3, "model": {"w": torch.ones(2, 2)}, "val_auc": 0.97,
                "vocab": {"GetTickCount": 3}, "feature_names": ["a", "b"]}, p)
    return p


@pytest.fixture
def keys(tmp_path):
    mi.main(["keygen", "--out-dir", str(tmp_path / "keys")])
    return tmp_path / "keys" / "model_signing.key", tmp_path / "keys" / "model_signing.pub"


def test_missing_manifest_refuses_to_load(ckpt):
    with pytest.raises(mi.IntegrityError, match="no manifest"):
        mi.load_verified_checkpoint(ckpt)


def test_hash_only_manifest_roundtrip(ckpt):
    mi.write_manifest(ckpt, {"note": "x"})
    obj, res = mi.load_verified_checkpoint(ckpt)
    assert obj["epoch"] == 3 and res.signature_verified is False
    assert torch.equal(obj["model"]["w"], torch.ones(2, 2))


@pytest.mark.parametrize("tamper", ["append", "flip"])
def test_tampered_checkpoint_is_rejected(ckpt, tamper):
    mi.write_manifest(ckpt)
    data = bytearray(ckpt.read_bytes())
    if tamper == "append":
        data += b"x"
    else:
        data[len(data) // 2] ^= 0xFF
    ckpt.write_bytes(bytes(data))
    with pytest.raises(mi.IntegrityError, match="does not match"):
        mi.load_verified_checkpoint(ckpt)


def test_manifest_for_another_file_is_rejected(ckpt, tmp_path):
    mi.write_manifest(ckpt)
    other = tmp_path / "other.pt"
    other.write_bytes(ckpt.read_bytes())
    mi.manifest_path(other).write_text(mi.manifest_path(ckpt).read_text())
    with pytest.raises(mi.IntegrityError, match="describes"):
        mi.verify_checkpoint(other)


def test_signed_manifest(ckpt, keys):
    priv, pub = keys
    mi.write_manifest(ckpt, signing_key_path=priv)
    assert oct(os.stat(priv).st_mode & 0o777) == "0o600"
    res = mi.verify_checkpoint(ckpt, verify_key_path=pub, require_signature=True)
    assert res.signature_verified


def test_signature_required_but_missing(ckpt, keys, monkeypatch):
    _, pub = keys
    mi.write_manifest(ckpt)                       # unsigned
    with pytest.raises(mi.IntegrityError, match="not signed"):
        mi.verify_checkpoint(ckpt, verify_key_path=pub)
    monkeypatch.setenv("ANTIVM_REQUIRE_SIGNED_MODEL", "1")
    with pytest.raises(mi.IntegrityError, match="not signed"):
        mi.verify_checkpoint(ckpt)


def test_metadata_change_breaks_signature(ckpt, keys):
    priv, pub = keys
    mi.write_manifest(ckpt, {"val_auc": 0.5}, signing_key_path=priv)
    m = json.loads(mi.manifest_path(ckpt).read_text())
    m["metadata"]["val_auc"] = 0.99
    mi.manifest_path(ckpt).write_text(json.dumps(m))
    with pytest.raises(mi.IntegrityError, match="invalid manifest signature"):
        mi.verify_checkpoint(ckpt, verify_key_path=pub)


def test_wrong_key_is_rejected(ckpt, keys, tmp_path):
    priv, _ = keys
    mi.main(["keygen", "--out-dir", str(tmp_path / "other")])
    mi.write_manifest(ckpt, signing_key_path=priv)
    with pytest.raises(mi.IntegrityError, match="different key"):
        mi.verify_checkpoint(ckpt, verify_key_path=tmp_path / "other" / "model_signing.pub")


class _Exploit:
    """Pickle payload: unpickling would call os.getcwd (harmless stand-in for os.system)."""
    def __reduce__(self):
        return (os.getcwd, ())


def test_malicious_pickle_is_not_executed_even_with_valid_manifest(tmp_path):
    """CWE-502: a correct hash does not make a pickle safe — weights_only=True must still refuse it."""
    p = tmp_path / "evil.pt"
    torch.save({"model": {}, "payload": _Exploit()}, p)
    mi.write_manifest(p)
    with pytest.raises(Exception) as exc:
        mi.load_verified_checkpoint(p)
    assert "weights_only" in str(exc.value) or "Unsupported global" in str(exc.value)


def test_size_limit(ckpt, monkeypatch):
    mi.write_manifest(ckpt)
    monkeypatch.setenv("ANTIVM_MAX_MODEL_BYTES", "10")
    with pytest.raises(mi.IntegrityError, match="exceeds"):
        mi.load_verified_checkpoint(ckpt)


def test_cli(ckpt, keys, capsys):
    priv, pub = keys
    assert mi.main(["sign", str(ckpt), "--key", str(priv)]) == 0
    assert mi.main(["verify", str(ckpt), "--pubkey", str(pub), "--require-signature"]) == 0
    ckpt.write_bytes(ckpt.read_bytes() + b"!")
    assert mi.main(["verify", str(ckpt)]) == 2
    assert "INTEGRITY ERROR" in capsys.readouterr().err
