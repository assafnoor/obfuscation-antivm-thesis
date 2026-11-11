"""Sample collection (zip slip, integrity) and CAPE transport rules (Г2)."""

import hashlib
import importlib.util
import io
from pathlib import Path

import pytest

pyzipper = pytest.importorskip("pyzipper")

ROOT = Path(__file__).resolve().parent.parent


def _collector():
    spec = importlib.util.spec_from_file_location("collector", ROOT / "data" / "Collect_Malware_Samples.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _encrypted_zip(members):
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"infected")
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


def test_zip_slip_member_name_is_ignored(tmp_path):
    col = _collector()
    payload = b"MZ" + b"\x00" * 100
    sha = hashlib.sha256(payload).hexdigest()
    out = tmp_path / "samples"
    out.mkdir()
    target = col.extract_single_member(_encrypted_zip({"../../evil.exe": payload}), sha, out)
    assert target == out / f"{sha}.bin"
    assert not (tmp_path / "evil.exe").exists()
    assert [p.name for p in out.iterdir()] == [f"{sha}.bin"]


def test_hash_mismatch_is_rejected(tmp_path):
    col = _collector()
    with pytest.raises(ValueError, match="hash mismatch"):
        col.extract_single_member(_encrypted_zip({"a.exe": b"MZ123"}), "0" * 64, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_multi_member_archive_is_rejected(tmp_path):
    col = _collector()
    with pytest.raises(ValueError, match="exactly one"):
        col.extract_single_member(_encrypted_zip({"a": b"1", "b": b"2"}), "0" * 64, tmp_path)


def test_cape_token_not_sent_over_plain_http(monkeypatch):
    from core.cape_client import CapeClient, CapeError
    with pytest.raises(CapeError, match="plain HTTP"):
        CapeClient("http://10.0.0.5:8000", token="t0ken")
    CapeClient("http://127.0.0.1:8000", token="t0ken")          # loopback is fine
    CapeClient("https://cape.lab:8000", token="t0ken")          # TLS is fine
    monkeypatch.setenv("ANTIVM_ALLOW_INSECURE_CAPE", "1")
    CapeClient("http://10.0.0.5:8000", token="t0ken")           # explicit lab override
    with pytest.raises(CapeError, match="http"):
        CapeClient("file:///etc/passwd")


def test_cape_tls_settings(monkeypatch, tmp_path):
    from core.cape_client import CapeClient
    monkeypatch.setenv("CAPE_CA_BUNDLE", str(tmp_path / "ca.pem"))
    monkeypatch.setenv("CAPE_CLIENT_CERT", str(tmp_path / "c.pem"))
    monkeypatch.setenv("CAPE_CLIENT_KEY", str(tmp_path / "c.key"))
    c = CapeClient("https://cape.lab", token="t")
    assert c.session.verify == str(tmp_path / "ca.pem")
    assert c.session.cert == (str(tmp_path / "c.pem"), str(tmp_path / "c.key"))


def test_reports_loaded_from_disk_are_filtered(tmp_path, monkeypatch):
    from core.cape_client import load_reports_from_disk
    (tmp_path / "env_vanilla.json").write_text('{"behavior": {}}')
    (tmp_path / "label.json").write_text('{"x": 1}')
    (tmp_path / "env_hardened.json").write_text("{broken")
    (tmp_path / "env_baremetal_mimic.json").write_text('{"behavior": {}, "pad": "' + "x" * 200 + '"}')
    monkeypatch.setenv("ANTIVM_MAX_REPORT_BYTES", "100")
    assert list(load_reports_from_disk(tmp_path)) == ["env_vanilla"]
