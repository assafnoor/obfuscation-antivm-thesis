"""
Attack scenarios against the protected storage and the key store, with the system's reaction.
Output: bench/results/attacks.json and a console table (used in the ЛР 4 report, table 9).

    python bench/attack_demo.py
"""

from __future__ import annotations

import io
import json
import os
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from security import encrypted_storage as es            # noqa: E402
from security.keystore import KeyStore, KeyStoreError   # noqa: E402

CHUNK = 64 * 1024
KDF = {"alg": "Argon2id", "iterations": 3, "lanes": 4, "memory_cost": 64 * 1024}


def split(blob):
    off, step = es.read_header(io.BytesIO(blob)).body_offset, CHUNK + es.TAG_BYTES
    return blob[:off], [blob[off + i: off + i + step] for i in range(0, len(blob) - off, step)]


def attempt(fn):
    try:
        fn()
        return "ACCEPTED", ""
    except (es.DecryptionError, KeyStoreError) as exc:
        return "REJECTED", f"{type(exc).__name__}: {exc}"


def main():
    tmp = Path(tempfile.mkdtemp())
    ks = KeyStore.create(tmp / "keystore.json", "lab4 demo passphrase 2026", kdf=KDF)
    model = os.urandom(2_620_000)                          # ≈ 655 k float32 parameters
    blob = es.encrypt_bytes(model, ks, "model", "best_model.pt")
    head, c = split(blob)
    rows = []

    def add(name, fn):
        verdict, msg = attempt(fn)
        rows.append({"scenario": name, "result": verdict, "message": msg})

    dec = lambda b, **kw: es.decrypt_bytes(b, ks, "model", "best_model.pt", **kw)   # noqa: E731
    add("Корректный контейнер", lambda: dec(blob))
    flipped = bytearray(blob); flipped[len(head) + 1000] ^= 1
    add("Изменён 1 бит шифртекста", lambda: dec(bytes(flipped)))
    tag = bytearray(blob); tag[-1] ^= 1
    add("Изменён 1 бит имитовставки (тега)", lambda: dec(bytes(tag)))
    add("Отброшен последний фрагмент", lambda: dec(head + b"".join(c[:-1])))
    add("Удалён фрагмент из середины", lambda: dec(head + c[0] + b"".join(c[2:])))
    add("Переставлены фрагменты 0 и 1", lambda: dec(head + c[1] + c[0] + b"".join(c[2:])))
    add("Дописаны данные в конец", lambda: dec(blob + os.urandom(100)))
    other = es.encrypt_bytes(os.urandom(1000), ks, "model", "old_model.pt")
    add("Подмена контейнером другой модели", lambda: dec(other))

    oh = es.read_header(io.BytesIO(other))
    raw = es._canonical({**oh.fixed, "object_id": "best_model.pt"})
    forged = es.MAGIC + struct.pack(">I", len(raw)) + raw + other[oh.slots_offset:]
    add("Подмена с исправленным object_id в заголовке", lambda: dec(forged))

    ks2 = KeyStore.create(tmp / "foreign.json", "another passphrase 2026", kdf=KDF)
    add("Расшифрование чужим хранилищем ключей", lambda: es.decrypt_bytes(blob, ks2))
    add("Превышение лимита размера открытого текста", lambda: dec(blob, max_bytes=1_000_000))

    old = ks.active("kek")[0]
    ks.rotate("kek")
    p = tmp / "best_model.pt.avenc"; p.write_bytes(blob)
    h = es.read_header(io.BytesIO(blob))
    torn = bytearray(blob)
    torn[h.slots_offset + es.SLOT_BYTES: h.slots_offset + es.SLOT_BYTES + 90] = os.urandom(90)
    pt = tmp / "torn.avenc"; pt.write_bytes(bytes(torn))
    add("Сбой при записи нового слота ключа (старый слот не тронут)",
        lambda: es.decrypt_file_to_bytes(pt, ks, "model", "best_model.pt"))
    es.rewrap(p, ks)
    ks.destroy(old)
    add("После ротации KEK и уничтожения старого ключа (DEK переобёрнут)",
        lambda: es.decrypt_file_to_bytes(p, ks, "model", "best_model.pt"))
    add("Контейнер под уничтоженным KEK (crypto-shredding)", lambda: dec(blob))

    add("Открытие хранилища ключей с неверной парольной фразой",
        lambda: KeyStore.open(tmp / "keystore.json", "wrong passphrase 2026"))
    d = json.loads((tmp / "keystore.json").read_text())
    for rec in d["keys"]:
        if rec["id"] == old:
            rec["state"] = "active"
    (tmp / "tampered.json").write_text(json.dumps(d))
    add("Изменено состояние ключа в файле хранилища",
        lambda: KeyStore.open(tmp / "tampered.json", "lab4 demo passphrase 2026"))

    out = ROOT / "bench" / "results"
    out.mkdir(parents=True, exist_ok=True)
    (out / "attacks.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    for r in rows:
        print(f"{r['result']:<9} {r['scenario']:<70} {r['message']}")


if __name__ == "__main__":
    main()
