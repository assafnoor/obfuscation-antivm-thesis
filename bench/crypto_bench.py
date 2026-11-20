"""
Performance of the cryptographic mechanisms (ЛР 4, section 5.3).
Output: bench/results/bench.json

    python bench/crypto_bench.py
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import socket
import ssl
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # noqa: E402
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # noqa: E402

from security import encrypted_storage as es  # noqa: E402
from security import gost_suite as g  # noqa: E402
from security.keystore import KeyStore  # noqa: E402

MiB = 1024 * 1024
RESULTS = {}


def timeit(fn, repeat=5, warmup=1):
    for _ in range(warmup):
        fn()
    ts = []
    for _ in range(repeat):
        t = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t)
    return statistics.median(ts)


def env_info():
    cpu = "unknown"
    flags = ""
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name") and cpu == "unknown":
                cpu = line.split(":", 1)[1].strip()
            if line.startswith("flags") and not flags:
                flags = line
    except OSError:
        pass
    import cryptography
    return {"cpu": cpu, "cores": os.cpu_count(), "aes_ni": " aes " in flags + " ",
            "python": platform.python_version(), "cryptography": cryptography.__version__,
            "openssl": ssl.OPENSSL_VERSION}


def bench_aead():
    out = []
    for size in (64 * 1024, MiB, 16 * MiB, 64 * MiB):
        data = os.urandom(size)
        for name, cls in (("AES-256-GCM", AESGCM), ("ChaCha20-Poly1305", ChaCha20Poly1305)):
            aead, nonce = cls(os.urandom(32)), os.urandom(12)
            ct = aead.encrypt(nonce, data, None)
            te = timeit(lambda: aead.encrypt(nonce, data, None), repeat=7 if size < 16 * MiB else 3)
            td = timeit(lambda: aead.decrypt(nonce, ct, None), repeat=7 if size < 16 * MiB else 3)
            out.append({"alg": name, "bytes": size, "enc_MiBps": size / MiB / te, "dec_MiBps": size / MiB / td})
    size = 256 * 1024
    data = os.urandom(size)
    gost = g.GostCtrOmac(os.urandom(32), os.urandom(32))
    nonce = os.urandom(12)
    ct = gost.encrypt(nonce, data, b"")
    te = timeit(lambda: gost.encrypt(nonce, data, b""), repeat=3)
    td = timeit(lambda: gost.decrypt(nonce, ct, b""), repeat=3)
    out.append({"alg": "GOST-Kuznyechik-CTR-OMAC (pure Python)", "bytes": size,
                "enc_MiBps": size / MiB / te, "dec_MiBps": size / MiB / td})
    RESULTS["aead"] = out


def bench_container(ks, tmp):
    out = []
    for label, size in (("модель 2,6 МБ", 2_620_000), ("датасет 64 МиБ", 64 * MiB), ("датасет 256 МиБ", 256 * MiB)):
        src = tmp / f"plain_{size}"
        src.write_bytes(os.urandom(size))
        for suite in ("AES-256-GCM", "ChaCha20-Poly1305"):
            enc, dst = tmp / "c.avenc", tmp / "restored"
            te = timeit(lambda: es.encrypt_file(src, enc, ks, "dataset", suite=suite), repeat=3)
            td = timeit(lambda: es.decrypt_file(enc, dst, ks, "dataset", src.name), repeat=3)
            overhead = enc.stat().st_size - size
            out.append({"object": label, "bytes": size, "suite": suite, "enc_s": te, "dec_s": td,
                        "enc_MiBps": size / MiB / te, "dec_MiBps": size / MiB / td,
                        "overhead_bytes": overhead, "overhead_pct": 100 * overhead / size})
        src.unlink()
    RESULTS["container"] = out


def bench_chunk_size(ks, tmp):
    size = 64 * MiB
    src = tmp / "plain"
    src.write_bytes(os.urandom(size))
    out = []
    for chunk in (4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024, MiB):
        enc, dst = tmp / "c.avenc", tmp / "restored"
        te = timeit(lambda: es.encrypt_file(src, enc, ks, "dataset", chunk_size=chunk), repeat=3)
        td = timeit(lambda: es.decrypt_file(enc, dst, ks, "dataset", src.name), repeat=3)
        out.append({"chunk": chunk, "enc_MiBps": size / MiB / te, "dec_MiBps": size / MiB / td,
                    "overhead_pct": 100 * (enc.stat().st_size - size) / size})
    src.unlink()
    RESULTS["chunk_size"] = out


def bench_rotation(ks, tmp):
    out = []
    for size in (16 * MiB, 64 * MiB, 256 * MiB, 1024 * MiB):
        src = tmp / "plain"
        src.write_bytes(os.urandom(size))
        enc = tmp / "c.avenc"
        es.encrypt_file(src, enc, ks, "dataset")
        src.unlink()

        def rewrap():
            ks.rotate("kek")
            es.rewrap(enc, ks)

        def reencrypt():
            ks.rotate("kek")
            es.reencrypt(enc, ks)

        out.append({"bytes": size, "rewrap_s": timeit(rewrap, repeat=5, warmup=1),
                    "reencrypt_s": timeit(reencrypt, repeat=3, warmup=0)})
        enc.unlink()
    RESULTS["rotation"] = out


def bench_argon2():
    out = []
    configs = [
        ("OWASP (m=19 МиБ, t=2, p=1)", 2, 1, 19 * 1024),
        ("RFC 9106 вариант 2 (m=64 МиБ, t=3, p=4)", 3, 4, 64 * 1024),
        ("Усиленный (m=256 МиБ, t=3, p=4)", 3, 4, 256 * 1024),
        ("RFC 9106 вариант 1 (m=2 ГиБ, t=1, p=4)", 1, 4, 2 * 1024 * 1024),
    ]
    for label, t, p, m in configs:
        salt = os.urandom(16)
        sec = timeit(lambda: Argon2id(salt=salt, length=32, iterations=t, lanes=p, memory_cost=m).derive(b"pw"),
                     repeat=3, warmup=0)
        out.append({"config": label, "t": t, "p": p, "m_KiB": m, "seconds": sec,
                    "guesses_per_core_per_s": 1 / sec})
    RESULTS["argon2"] = out


def bench_misc():
    model = os.urandom(2_620_000)
    key = Ed25519PrivateKey.generate()
    pub = key.public_key()
    msg = os.urandom(300)
    sig = key.sign(msg)
    hk = os.urandom(32)
    rec = os.urandom(400)
    small = os.urandom(64 * 1024)
    RESULTS["misc"] = {
        "sha256_model_ms": 1000 * timeit(lambda: hashlib.sha256(model).digest(), repeat=20),
        "streebog256_64KiB_ms (pure Python)": 1000 * timeit(lambda: g.streebog256(small), repeat=3),
        "sha256_64KiB_ms": 1000 * timeit(lambda: hashlib.sha256(small).digest(), repeat=50),
        "ed25519_sign_us": 1e6 * timeit(lambda: key.sign(msg), repeat=200),
        "ed25519_verify_us": 1e6 * timeit(lambda: pub.verify(sig, msg), repeat=200),
        "hmac_sha256_record_us": 1e6 * timeit(lambda: hmac.new(hk, rec, hashlib.sha256).digest(), repeat=500),
    }


def bench_keystore(tmp):
    p = tmp / "ks.json"
    KeyStore.create(p, "benchmark passphrase 2026")
    RESULTS["keystore_open_s"] = timeit(lambda: KeyStore.open(p, "benchmark passphrase 2026"), repeat=3)


def bench_tls_handshake():
    sys.path.insert(0, str(ROOT / "tests"))
    import pytest  # noqa: F401
    from test_tls import _cert, _write
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID
    import ipaddress
    from security.tls import client_context, server_context
    d = Path(tempfile.mkdtemp())
    cak = ec.generate_private_key(ec.SECP256R1())
    cac = _cert("ca", None, cak, cak, ca=True)
    ca_path = _write(d, "ca", cac, cak)[0]
    sk = ec.generate_private_key(ec.SECP256R1())
    srv = _write(d, "srv", _cert("cape", cac, cak, sk, san=[x509.DNSName("localhost"),
                 x509.IPAddress(ipaddress.ip_address("127.0.0.1"))], eku=[ExtendedKeyUsageOID.SERVER_AUTH]), sk)
    ck = ec.generate_private_key(ec.SECP256R1())
    cli = _write(d, "cli", _cert("svc_pipeline", cac, cak, ck, eku=[ExtendedKeyUsageOID.CLIENT_AUTH]), ck)
    sctx = server_context(*srv, client_ca=ca_path)
    cctx = client_context(ca_path, *cli)
    lsock = socket.create_server(("127.0.0.1", 0))
    port = lsock.getsockname()[1]
    n = 50

    def serve():
        for _ in range(n):
            conn, _ = lsock.accept()
            with sctx.wrap_socket(conn, server_side=True) as s:
                s.sendall(b"k")

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    times, info = [], None
    for _ in range(n):
        t0 = time.perf_counter()
        with socket.create_connection(("127.0.0.1", port)) as raw, cctx.wrap_socket(raw, server_hostname="localhost") as s:
            s.recv(1)
            times.append(time.perf_counter() - t0)
            info = (s.version(), s.cipher()[0])
    lsock.close()
    RESULTS["tls"] = {"handshake_ms_median": 1000 * statistics.median(times), "version": info[0], "cipher": info[1]}


def main():
    RESULTS["env"] = env_info()
    tmp = Path(tempfile.mkdtemp())
    ks = KeyStore.create(tmp / "keystore.json", "benchmark passphrase 2026",
                         kdf={"alg": "Argon2id", "iterations": 1, "lanes": 1, "memory_cost": 8 * 1024})
    steps = [bench_aead, lambda: bench_container(ks, tmp), lambda: bench_chunk_size(ks, tmp),
             lambda: bench_rotation(ks, tmp), bench_argon2, bench_misc, lambda: bench_keystore(tmp),
             bench_tls_handshake]
    for step in steps:
        step()
        print("done", getattr(step, "__name__", "step"), flush=True)
    out = ROOT / "bench" / "results"
    out.mkdir(parents=True, exist_ok=True)
    (out / "bench.json").write_text(json.dumps(RESULTS, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(RESULTS, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
