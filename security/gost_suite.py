"""
security/gost_suite.py — Russian national algorithms for the crypto-agile profile (ЛР 4).

    ГОСТ Р 34.12-2015 «Кузнечик»   block cipher, 128-bit block, 256-bit key
    ГОСТ Р 34.13-2015              CTR (гаммирование) and MAC (имитовставка, OMAC)
    ГОСТ Р 34.11-2012 «Стрибог»    hash function, 256-bit output
    Р 50.1.113-2016                HMAC_GOSTR3411_2012_256 and KDF_GOSTR3411_2012_256

Authenticated encryption is built as encrypt-then-MAC (CTR + OMAC) with two
independent keys derived from the data key — the same combination as the
KUZNYECHIK_CTR_OMAC cipher suites of TLS 1.2 with GOST (RFC 9189). The MGM
AEAD mode (Р 1323565.1.026-2019, RFC 9058) is not available in the library used here.

The implementation (package `gostcrypto`) is pure Python and is used to show
crypto agility and to check the algorithms on the reference examples of the
standards. It is NOT a certified cryptographic tool (СКЗИ): where Russian
regulation requires one, a certified product (e.g. КриптоПро CSP) must be used.
"""

from __future__ import annotations

import hmac

from gostcrypto import gostcipher, gosthash, gosthmac

BLOCK = 16          # Kuznyechik block, bytes
TAG = 16            # full 128-bit OMAC


def streebog256(data: bytes) -> bytes:
    return bytes(gosthash.new("streebog256", data=bytearray(data)).digest())


def hmac_streebog256(key: bytes, data: bytes) -> bytes:
    return bytes(gosthmac.new("HMAC_GOSTR3411_2012_256", bytearray(key), data=bytearray(data)).digest())


def kdf_gostr3411_2012_256(key: bytes, label: bytes, seed: bytes) -> bytes:
    """Р 50.1.113-2016: KDF256(K, label, seed) = HMAC256(K, 01 || label || 00 || seed || 01 || 00)."""
    return hmac_streebog256(key, b"\x01" + label + b"\x00" + seed + b"\x01\x00")


def kuznyechik_ctr(key: bytes, iv8: bytes, data: bytes) -> bytes:
    if len(iv8) != BLOCK // 2:
        raise ValueError("CTR IV for Kuznyechik is half a block (8 bytes)")
    if not data:
        return b""
    c = gostcipher.new("kuznechik", bytearray(key), gostcipher.MODE_CTR, init_vect=bytearray(iv8))
    return bytes(c.encrypt(bytearray(data)))


def kuznyechik_omac(key: bytes, data: bytes, size: int = TAG) -> bytes:
    m = gostcipher.new("kuznechik", bytearray(key), gostcipher.MODE_MAC)
    m.update(bytearray(data))
    return bytes(m.digest(size))


class GostCtrOmac:
    """Encrypt-then-MAC AEAD over Kuznyechik bound to one data key and one header digest."""

    name = "GOST-Kuznyechik-CTR-OMAC"

    def __init__(self, dek: bytes, header_digest: bytes):
        self._k_enc = kdf_gostr3411_2012_256(dek, b"antivm-enc", header_digest)
        self._k_mac = kdf_gostr3411_2012_256(dek, b"antivm-mac", header_digest)

    def _mac(self, nonce: bytes, aad: bytes, ct: bytes) -> bytes:
        return kuznyechik_omac(self._k_mac, aad + nonce + len(ct).to_bytes(8, "big") + ct)

    def encrypt(self, nonce: bytes, pt: bytes, aad: bytes) -> bytes:
        ct = kuznyechik_ctr(self._k_enc, nonce[-8:], pt)
        return ct + self._mac(nonce, aad, ct)

    def decrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        from cryptography.exceptions import InvalidTag
        if len(data) < TAG:
            raise InvalidTag()
        ct, tag = data[:-TAG], data[-TAG:]
        if not hmac.compare_digest(tag, self._mac(nonce, aad, ct)):    # verify before decrypting
            raise InvalidTag()
        return kuznyechik_ctr(self._k_enc, nonce[-8:], ct)
