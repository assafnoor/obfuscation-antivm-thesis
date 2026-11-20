"""Known-answer tests: reference examples of the standards (ГОСТ Р 34.12/34.13-2015, Р 50.1.113-2016, ГОСТ Р 34.11-2012, GCM)."""

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from security import gost_suite as g

K = bytes.fromhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
P = bytes.fromhex(
    "1122334455667700ffeeddccbbaa9988"
    "00112233445566778899aabbcceeff0a"
    "112233445566778899aabbcceeff0a00"
    "2233445566778899aabbcceeff0a0011"
)


def test_kuznyechik_ctr_gost_34_13_2015():
    c = g.kuznyechik_ctr(K, bytes.fromhex("1234567890abcef0"), P)
    assert c.hex() == (
        "f195d8bec10ed1dbd57b5fa240bda1b8"
        "85eee733f6a13e5df33ce4b33c45dee4"
        "a5eae88be6356ed3d5e877f13564a3a5"
        "cb91fab1f20cbab6d1c6d15820bdba73"
    )


def test_kuznyechik_mac_gost_34_13_2015():
    assert g.kuznyechik_omac(K, P, 8).hex() == "336f4d296059fbe3"


def test_kdf_gostr3411_2012_256_r_50_1_113_2016():
    key = bytes(range(32))
    out = g.kdf_gostr3411_2012_256(key, bytes.fromhex("26bdb878"), bytes.fromhex("af21434145656378"))
    assert out.hex() == "a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9"


def test_streebog256_gost_34_11_2012():
    m1 = b"012345678901234567890123456789012345678901234567890123456789012"
    assert g.streebog256(m1).hex() == "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500"


def test_aes256_gcm_mcgrew_viega_tc13_tc14():
    key, iv = bytes(32), bytes(12)
    assert AESGCM(key).encrypt(iv, b"", None).hex() == "530f8afbc74536b9a963b4f1c4cb738b"
    assert AESGCM(key).encrypt(iv, bytes(16), None).hex() == (
        "cea7403d4d606b6e074ec5d3baf39d18" "d0d1c8a799996bf0265b98b5d48ab919")
