"""Encryption at rest: correctness and resistance to tampering (ЛР 4, section 5)."""

import base64
import io
import json
import os
import struct

import pytest

from security import encrypted_storage as es
from security.encrypted_storage import DecryptionError

CHUNK = 1024


def _enc(ks, data, suite="AES-256-GCM", oid="best_model.pt", otype="model"):
    return es.encrypt_bytes(data, ks, otype, oid, suite=suite, chunk_size=CHUNK)


def _split(blob):
    """→ (prefix bytes up to body, list of chunks)"""
    off = es.read_header(io.BytesIO(blob)).body_offset
    step = CHUNK + es.TAG_BYTES
    body = blob[off:]
    return blob[:off], [body[i:i + step] for i in range(0, len(body), step)]


@pytest.mark.parametrize("suite", es.SUITES)
@pytest.mark.parametrize("size", [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5])
def test_roundtrip_all_suites(keystore, suite, size):
    data = os.urandom(size)
    blob = _enc(keystore, data, suite)
    assert es.decrypt_bytes(blob, keystore, "model", "best_model.pt") == data
    expected_chunks = max(1, -(-size // CHUNK))
    assert len(_split(blob)[1]) == expected_chunks


def test_same_plaintext_gives_different_ciphertext(keystore):
    data = b"A" * 5000
    a, b = _enc(keystore, data), _enc(keystore, data)
    assert a != b
    ha = es.read_header(io.BytesIO(a))
    hb = es.read_header(io.BytesIO(b))
    dek_a = keystore.unwrap(ha.key["kek_id"], base64.b64decode(ha.key["wrapped_dek"]), ha.digest)
    dek_b = keystore.unwrap(hb.key["kek_id"], base64.b64decode(hb.key["wrapped_dek"]), hb.digest)
    assert dek_a != dek_b                                   # fresh DEK per object


def test_sample_signatures_hidden(keystore):
    pe = b"MZ\x90\x00" + b"This program cannot be run in DOS mode." + os.urandom(3000)
    blob = es.encrypt_bytes(pe, keystore, "sample", "deadbeef" * 8)
    assert b"This program cannot be run" not in blob and not blob[es.TAG_BYTES:].startswith(b"MZ")


@pytest.mark.parametrize("suite", ["AES-256-GCM", "GOST-Kuznyechik-CTR-OMAC"])
def test_bit_flip_in_ciphertext(keystore, suite):
    blob = bytearray(_enc(keystore, os.urandom(2 * CHUNK + 10), suite))
    blob[-20] ^= 0x01                                       # last chunk: 10 B ciphertext + 16 B tag
    with pytest.raises(DecryptionError, match="chunk 2"):
        es.decrypt_bytes(bytes(blob), keystore)


def test_bit_flip_in_tag(keystore):
    blob = bytearray(_enc(keystore, os.urandom(500)))
    blob[-1] ^= 0x80
    with pytest.raises(DecryptionError, match="authentication failed"):
        es.decrypt_bytes(bytes(blob), keystore)


def _rewrite_fixed(blob, **changes):
    h = es.read_header(io.BytesIO(blob))
    raw = es._canonical({**h.fixed, **changes})
    slots = blob[h.slots_offset:h.body_offset]
    return es.MAGIC + struct.pack(">I", len(raw)) + raw + slots + blob[h.body_offset:]


@pytest.mark.parametrize("field,value", [("object_id", "other_model.pt"), ("object_type", "report"),
                                         ("suite", "ChaCha20-Poly1305"), ("chunk_size", 2048)])
def test_header_modification_detected(keystore, field, value):
    forged = _rewrite_fixed(_enc(keystore, os.urandom(3000)), **{field: value})
    with pytest.raises(DecryptionError):
        es.decrypt_bytes(forged, keystore)


def test_truncation_last_chunk_removed(keystore):
    head, chunks = _split(_enc(keystore, os.urandom(3 * CHUNK + 7)))
    with pytest.raises(DecryptionError, match="chunk 2"):
        es.decrypt_bytes(head + b"".join(chunks[:-1]), keystore)


def test_truncation_inside_chunk(keystore):
    blob = _enc(keystore, os.urandom(3 * CHUNK))
    with pytest.raises(DecryptionError):
        es.decrypt_bytes(blob[:-100], keystore)


def test_truncation_all_chunks(keystore):
    head, _ = _split(_enc(keystore, os.urandom(10)))
    with pytest.raises(DecryptionError, match="no data chunks"):
        es.decrypt_bytes(head, keystore)


def test_chunk_reordering(keystore):
    head, c = _split(_enc(keystore, os.urandom(3 * CHUNK + 7)))
    with pytest.raises(DecryptionError, match="chunk 0"):
        es.decrypt_bytes(head + c[1] + c[0] + c[2] + c[3], keystore)


def test_chunk_dropped_from_middle(keystore):
    head, c = _split(_enc(keystore, os.urandom(3 * CHUNK + 7)))
    with pytest.raises(DecryptionError, match="chunk 1"):
        es.decrypt_bytes(head + c[0] + c[2] + c[3], keystore)


def test_data_appended_after_final_chunk(keystore):
    blob = _enc(keystore, os.urandom(CHUNK))
    with pytest.raises(DecryptionError):
        es.decrypt_bytes(blob + os.urandom(CHUNK + 16), keystore)


def test_chunk_spliced_from_other_container(keystore):
    head_a, ca = _split(_enc(keystore, os.urandom(2 * CHUNK + 1)))
    _, cb = _split(_enc(keystore, os.urandom(2 * CHUNK + 1)))
    with pytest.raises(DecryptionError, match="chunk 1"):
        es.decrypt_bytes(head_a + ca[0] + cb[1] + ca[2], keystore)


def test_substitution_of_whole_container(keystore):
    other = _enc(keystore, os.urandom(100), oid="old_model.pt")
    with pytest.raises(DecryptionError, match="another object"):
        es.decrypt_bytes(other, keystore, "model", "best_model.pt")
    with pytest.raises(DecryptionError, match="expected 'report'"):
        es.decrypt_bytes(other, keystore, "report")


def test_foreign_keystore_cannot_decrypt(keystore, other_keystore):
    blob = _enc(keystore, os.urandom(100))
    with pytest.raises(DecryptionError, match="data key unavailable"):
        es.decrypt_bytes(blob, other_keystore)


def test_decrypt_file_is_fail_closed(keystore, tmp_path):
    src = tmp_path / "report.json"
    src.write_bytes(os.urandom(5 * CHUNK))
    enc = tmp_path / "report.json.avenc"
    es.encrypt_file(src, enc, keystore, "report", chunk_size=CHUNK)
    raw = bytearray(enc.read_bytes())
    raw[-10] ^= 1
    enc.write_bytes(bytes(raw))
    out = tmp_path / "restored.json"
    with pytest.raises(DecryptionError):
        es.decrypt_file(enc, out, keystore, "report", "report.json")
    assert not out.exists()
    assert not list(tmp_path.glob("*.part"))               # no partial plaintext left


def test_file_roundtrip_and_permissions(keystore, tmp_path):
    src = tmp_path / "train.parquet"
    src.write_bytes(os.urandom(200_000))
    enc = tmp_path / "train.parquet.avenc"
    info = es.encrypt_file(src, enc, keystore, "dataset")
    assert info["object_id"] == "train.parquet" and info["chunks"] == 4
    if os.name == "posix":
        assert oct(enc.stat().st_mode & 0o777) == "0o600"
    out = tmp_path / "restored.parquet"
    es.decrypt_file(enc, out, keystore, "dataset", "train.parquet")
    assert out.read_bytes() == src.read_bytes()


def test_rotation_rewraps_without_reencrypting(keystore, tmp_path):
    src = tmp_path / "best_model.pt"
    src.write_bytes(os.urandom(300_000))
    enc = tmp_path / "best_model.pt.avenc"
    es.encrypt_file(src, enc, keystore, "model")
    before = es.read_header(enc.open("rb"))
    body_before = enc.read_bytes()[before.body_offset:]

    new_kek = keystore.rotate("kek")
    old_id, new_id = es.rewrap(enc, keystore)
    assert (old_id, new_id) == (before.key["kek_id"], new_kek)

    after = es.read_header(enc.open("rb"))
    assert enc.read_bytes()[after.body_offset:] == body_before          # body untouched
    assert after.body_offset == before.body_offset                        # rewritten in place
    assert after.slots[0] is None and after.slots[1]["seq"] == 2           # old wrapped DEK erased
    keystore.destroy(old_id)                                             # old KEK erased
    assert es.decrypt_file_to_bytes(enc, keystore, "model", "best_model.pt") == src.read_bytes()


def test_crypto_shredding(keystore):
    blob = _enc(keystore, b"sample to be destroyed at decommissioning")
    old = keystore.active("kek")[0]
    keystore.rotate("kek")
    keystore.destroy(old)                                                # not re-wrapped
    with pytest.raises(DecryptionError, match="destroyed"):
        es.decrypt_bytes(blob, keystore)


def test_plaintext_size_limit(keystore):
    blob = _enc(keystore, os.urandom(4 * CHUNK))
    with pytest.raises(DecryptionError, match="exceeds limit"):
        es.decrypt_bytes(blob, keystore, max_bytes=2 * CHUNK)


def test_torn_slot_write_falls_back_to_previous_slot(keystore, tmp_path):
    src = tmp_path / "report.json"
    src.write_bytes(os.urandom(10_000))
    enc = tmp_path / "report.json.avenc"
    es.encrypt_file(src, enc, keystore, "report")
    keystore.rotate("kek")
    h = es.read_header(enc.open("rb"))
    raw = bytearray(enc.read_bytes())
    start = h.slots_offset + es.SLOT_BYTES                               # slot B is being written…
    raw[start:start + 120] = b'{"kek_id":"kek-2026' + os.urandom(101)    # …and the process crashes
    enc.write_bytes(bytes(raw))
    assert es.decrypt_file_to_bytes(enc, keystore, "report", "report.json") == src.read_bytes()
    assert es.rewrap(enc, keystore)[1] == keystore.active("kek")[0]      # next run repairs it
    assert es.decrypt_file_to_bytes(enc, keystore, "report", "report.json") == src.read_bytes()


def test_reencrypt_after_compromise(keystore, tmp_path):
    src = tmp_path / "train.parquet"
    src.write_bytes(os.urandom(150_000))
    enc = tmp_path / "train.parquet.avenc"
    es.encrypt_file(src, enc, keystore, "dataset")
    before = es.read_header(enc.open("rb"))
    body_before = enc.read_bytes()[before.body_offset:]
    old = keystore.active("kek")[0]
    keystore.rotate("kek")
    es.reencrypt(enc, keystore)
    keystore.destroy(old)
    after = es.read_header(enc.open("rb"))
    assert enc.read_bytes()[after.body_offset:] != body_before          # new DEK → new ciphertext
    assert after.fixed["nonce_prefix"] != before.fixed["nonce_prefix"]
    assert es.decrypt_file_to_bytes(enc, keystore, "dataset", "train.parquet") == src.read_bytes()


def test_both_slots_unusable(keystore):
    blob = bytearray(_enc(keystore, os.urandom(100)))
    h = es.read_header(io.BytesIO(bytes(blob)))
    blob[h.slots_offset:h.body_offset] = b" " * (2 * es.SLOT_BYTES)
    with pytest.raises(DecryptionError, match="no usable key slot"):
        es.decrypt_bytes(bytes(blob), keystore)
