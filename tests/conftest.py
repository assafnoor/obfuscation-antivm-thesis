"""
Shared fixtures for the security test-suite (ЛР 3, quality gate 5).

Every test runs with a clean security environment: no role, a temporary
audit log and a fresh access controller, so tests never write into the
repository and never depend on the developer's shell.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_SECURITY_ENV = (
    "ANTIVM_ROLE", "ANTIVM_USER", "ANTIVM_GROUP",
    "ANTIVM_AUDIT_LOG", "ANTIVM_AUDIT_HMAC_KEY",
    "ANTIVM_MODEL_SIGNING_KEY", "ANTIVM_MODEL_VERIFY_KEY", "ANTIVM_REQUIRE_SIGNED_MODEL",
    "ANTIVM_MAX_SAMPLE_BYTES", "ANTIVM_MAX_REPORT_BYTES", "ANTIVM_MAX_REPORT_CALLS",
    "ANTIVM_ALLOW_INSECURE_CAPE", "CAPE_CA_BUNDLE", "CAPE_CLIENT_CERT", "CAPE_CLIENT_KEY",
    "ANTIVM_KEYSTORE", "ANTIVM_KEYSTORE_PASSPHRASE",
    # ЛР 5
    "ANTIVM_AUDIT_KEYSTORE", "ANTIVM_AUDIT_ANCHOR_KEY", "ANTIVM_AUDIT_ANCHOR_PUB", "ANTIVM_AUDIT_ANCHOR_DIR",
    "ANTIVM_AUDIT_ANCHOR_EVERY", "ANTIVM_AUDIT_MAX_BYTES", "ANTIVM_AUDIT_WARN_FREE_MB", "ANTIVM_AUDIT_MIN_FREE_MB",
    "ANTIVM_AUDIT_FORWARD", "ANTIVM_AUDIT_FORWARD_CA", "ANTIVM_AUDIT_FORWARD_CERT", "ANTIVM_AUDIT_FORWARD_KEY",
    "ANTIVM_AUDIT_SPOOL", "ANTIVM_CORRELATION_ID",
    # ЛР 6
    "CAPE_API_URLS", "ANTIVM_STATE_DIR", "ANTIVM_MODEL_REGISTRY", "ANTIVM_MODEL_MIN_VERSION",
    "ANTIVM_MODEL_FALLBACK", "ANTIVM_MODEL_KEEP_VERSIONS", "ANTIVM_RETRY_ATTEMPTS", "ANTIVM_RETRY_BASE_S",
    "ANTIVM_RETRY_MAX_S", "ANTIVM_RETRY_DEADLINE_S", "ANTIVM_BREAKER_THRESHOLD", "ANTIVM_BREAKER_RESET_S",
    "ANTIVM_CAPE_TASK_ATTEMPTS", "ANTIVM_MIN_ENVIRONMENTS", "ANTIVM_BACKUP_DIR", "ANTIVM_BACKUP_MIRROR",
    "ANTIVM_BACKUP_RECIPIENT", "ANTIVM_BACKUP_IDENTITY", "ANTIVM_BACKUP_SIGNING_KEY", "ANTIVM_BACKUP_VERIFY_KEY",
    "ANTIVM_BACKUP_RPO_H", "ANTIVM_BACKUP_RTO_MIN", "ANTIVM_INCIDENT_OPEN", "ANTIVM_MGMT_NETWORK",
    "ANTIVM_MFA_VERIFIED",
)


@pytest.fixture(autouse=True)
def clean_security_env(monkeypatch, tmp_path):
    for name in _SECURITY_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANTIVM_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    import security.access_control as ac
    import security.report_sanitizer as rs
    monkeypatch.setattr(ac, "_controller", None)
    monkeypatch.setattr(rs, "_default", None)
    yield


@pytest.fixture(scope="session")
def synthetic_samples(tmp_path_factory):
    """A handful of synthetic CAPE-like samples (3 environments each)."""
    from utils.data_generator import DatasetGenerator
    out = tmp_path_factory.mktemp("synthetic") / "synthetic.jsonl"
    return DatasetGenerator(seed=7).generate(n_antivm=12, n_benign=12, output_path=str(out))


def minimal_pe() -> bytes:
    """A 1 KiB PE32 file with one section that pefile parses without warnings."""
    import struct
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x0102)
    std = struct.pack("<HBBIIIIII", 0x10B, 14, 0, 0x200, 0, 0, 0x1000, 0x1000, 0x1000)
    win = struct.pack("<IIIHHHHHHIIIIHHIIIIII",
                      0x400000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0,
                      0x2000, 0x200, 0, 2, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = b"\x00" * (16 * 8)
    section = struct.pack("<8sIIIIIIHHI", b".text", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    headers = bytes(dos) + b"PE\x00\x00" + coff + std + win + dirs + section
    headers += b"\x00" * (0x200 - len(headers))
    body = b"\xC3" + b"\x00" * 0x1FF
    return headers + body


@pytest.fixture
def pe_bytes() -> bytes:
    return minimal_pe()


# ── ЛР 4 fixtures ─────────────────────────────────────────────────────────
from security.keystore import KeyStore  # noqa: E402

# Reduced Argon2id cost so the test suite runs in seconds; production uses DEFAULT_KDF.
FAST_KDF = {"alg": "Argon2id", "iterations": 1, "lanes": 1, "memory_cost": 8 * 1024}
PASSPHRASE = "correct horse battery staple"


@pytest.fixture
def keystore(tmp_path):
    return KeyStore.create(tmp_path / "keys" / "keystore.json", PASSPHRASE, kdf=FAST_KDF)


@pytest.fixture
def other_keystore(tmp_path):
    return KeyStore.create(tmp_path / "other" / "keystore.json", PASSPHRASE, kdf=FAST_KDF)
