import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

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
