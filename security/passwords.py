"""
security/passwords.py — password storage for the future REST API (ЛР 2 plan: Argon2id).

    * Argon2id (RFC 9106), PHC string format: $argon2id$v=19$m=...,t=...,p=...$salt$hash
    * 16-byte random salt per password, 32-byte output;
    * parameters: RFC 9106 §4 second recommended option (t=3, p=4, m=64 MiB);
    * verification is constant-time (inside the library); a stored hash with weaker
      parameters is upgraded on the next successful login (needs_rehash).
CWE-916 (password hash with insufficient computational effort), CWE-759 (no salt).
"""

from __future__ import annotations

import os
import re
import unicodedata

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

PARAMS = {"iterations": 3, "lanes": 4, "memory_cost": 64 * 1024}
MIN_LENGTH = 12                     # policy value for the API; NIST SP 800-63B allows ≥ 8 with MFA
MAX_LENGTH = 256                    # protects against very long inputs (DoS)
_PHC = re.compile(r"^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$")


class PasswordPolicyError(ValueError):
    pass


def _encode(password: str) -> bytes:
    return unicodedata.normalize("NFKC", password).encode("utf-8")


def hash_password(password: str) -> str:
    if not MIN_LENGTH <= len(password) <= MAX_LENGTH:
        raise PasswordPolicyError(f"password length must be {MIN_LENGTH}..{MAX_LENGTH}")
    kdf = Argon2id(salt=os.urandom(16), length=32, **PARAMS)
    return kdf.derive_phc_encoded(_encode(password))


def verify_password(password: str, phc: str) -> bool:
    if len(password) > MAX_LENGTH:
        return False
    try:
        Argon2id.verify_phc_encoded(_encode(password), phc)
        return True
    except (InvalidKey, ValueError):
        return False


def needs_rehash(phc: str) -> bool:
    m = _PHC.match(phc)
    if not m:
        return True
    mem, t, p = map(int, m.groups())
    return mem < PARAMS["memory_cost"] or t < PARAMS["iterations"] or p < PARAMS["lanes"]
