import pytest

from security import passwords as pw


def test_hash_and_verify():
    h = pw.hash_password("Analyst-Passphrase-2026")
    assert h.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert pw.verify_password("Analyst-Passphrase-2026", h)
    assert not pw.verify_password("Analyst-Passphrase-2027", h)


def test_unique_salt():
    assert pw.hash_password("same password here") != pw.hash_password("same password here")


def test_unicode_normalisation():
    h = pw.hash_password("пароль-ё-long")          # е + combining diaeresis
    assert pw.verify_password("пароль-ё-long", h)          # precomposed ё


def test_policy_and_garbage():
    with pytest.raises(pw.PasswordPolicyError):
        pw.hash_password("short")
    assert not pw.verify_password("anything at all", "not-a-phc-string")


def test_needs_rehash():
    weak = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaA"
    assert pw.needs_rehash(weak)
    assert not pw.needs_rehash(pw.hash_password("a sufficiently long one"))
