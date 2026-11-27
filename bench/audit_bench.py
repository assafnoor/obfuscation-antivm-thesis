"""
bench/audit_bench.py — cost of the ЛР 5 audit scheme compared with ЛР 2.

Write path: latency of one record() (each record is fsync'ed — that is the
fail-closed guarantee of ЛР 2 and stays in ЛР 5) for these configurations:

    ЛР 2                    bench/baseline/audit_lr2.py, HMAC key
    ЛР 5 HMAC               format v2, catalogue, free-space and clock checks
    ЛР 5 + якоря            + Ed25519 anchor every 100 records
    ЛР 5 + якоря + TCP      + forwarding to a local collector (RFC 5424 / RFC 6587, acknowledged)
    ЛР 5 + якоря + mTLS     + forwarding over TLS 1.3 with client certificates
    ЛР 5 ключи ЛР 4         HMAC key taken from the ЛР 4 key store (key id per record)

Verification: time to verify a log of 10 000 records (chain; + anchors; + replica).
Results: bench/results/audit_bench.json. Run: python bench/audit_bench.py [N]
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import ipaddress
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from security.audit import AuditLogger, KeystoreAuditKeys, verify_chain  # noqa: E402
from security.audit_anchor import AnchorSigner, keygen  # noqa: E402
from security.audit_forward import Collector, SyslogForwarder  # noqa: E402
from security.tls import client_context, server_context  # noqa: E402

KEY = b"lab5-bench-hmac-key-32-bytes-long"
DETAILS = {"sha256": "ab" * 32, "verdict": "ANTI_VM_DETECTED", "confidence": 0.9731, "degraded": False,
           "environments": ["env_A", "env_B", "env_C"]}


def _lr2():
    spec = importlib.util.spec_from_file_location("audit_lr2", ROOT / "bench" / "baseline" / "audit_lr2.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _pki(d: Path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def cert(cn, issuer, ikey, key, ca=False, san=None, eku=None):
        now = dt.datetime.now(dt.timezone.utc)
        b = (x509.CertificateBuilder().subject_name(name(cn))
             .issuer_name(issuer.subject if issuer else name(cn)).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
             .not_valid_after(now + dt.timedelta(days=1))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if san:
            b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
        if eku:
            b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
        return b.sign(ikey, hashes.SHA256())

    def write(nm, c, k):
        (d / f"{nm}.crt").write_bytes(c.public_bytes(serialization.Encoding.PEM))
        (d / f"{nm}.key").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption()))
        return d / f"{nm}.crt", d / f"{nm}.key"

    d.mkdir(parents=True, exist_ok=True)
    cak = ec.generate_private_key(ec.SECP256R1())
    ca = cert("bench CA", None, cak, cak, ca=True)
    ca_path = write("ca", ca, cak)[0]
    sk, ck = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    srv = write("collector", cert("collector", ca, cak, sk, san=[x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1"))], eku=[ExtendedKeyUsageOID.SERVER_AUTH]), sk)
    cli = write("svc_pipeline", cert("svc_pipeline", ca, cak, ck, eku=[ExtendedKeyUsageOID.CLIENT_AUTH]), ck)
    return ca_path, srv, cli


def _measure(record, n: int) -> dict:
    lat = []
    t0 = time.perf_counter()
    for i in range(n):
        s = time.perf_counter()
        record(i)
        lat.append((time.perf_counter() - s) * 1000)
    total = time.perf_counter() - t0
    lat.sort()
    return {"n": n, "mean_ms": round(statistics.mean(lat), 3), "p50_ms": round(lat[n // 2], 3),
            "p95_ms": round(lat[int(n * 0.95)], 3), "p99_ms": round(lat[int(n * 0.99)], 3),
            "records_per_s": round(n / total, 1)}


def main() -> int:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    out = {"environment": {"python": platform.python_version(), "platform": platform.platform(),
                           "cpu": platform.processor() or platform.machine(), "cpus": os.cpu_count(),
                           "note": "each record is fsync'ed; numbers depend mostly on the storage"},
           "write": {}, "verify": {}}
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        k, pub = keygen(base / "keys")
        ca, (scrt, skey), (ccrt, ckey) = _pki(base / "pki")
        lr2 = _lr2()

        configs = {}
        configs["ЛР 2"] = lambda p: (lambda log: lambda i: log.record("analysis_completed", actor="svc_pipeline",
                                                                       role="svc_pipeline", **DETAILS))(
            lr2.AuditLogger(p, key=KEY))

        def lr5(p, **kw):
            log = AuditLogger(p, **kw)
            return lambda i: log.record("analysis_completed", actor="svc_pipeline", role="svc_pipeline", **DETAILS)

        configs["ЛР 5 HMAC"] = lambda p: lr5(p, key=KEY, anchor_signer=None, forwarder=None)
        configs["ЛР 5 + якоря"] = lambda p: lr5(p, key=KEY, anchor_signer=AnchorSigner(k, p.parent / "anchors"),
                                                anchor_every=100, forwarder=None)
        tcp = Collector(("127.0.0.1", 0), base / "tcp" / "replica.jsonl")
        tcp.start_background()
        tls = Collector(("127.0.0.1", 0), base / "tls" / "replica.jsonl",
                        ssl_context=server_context(scrt, skey, client_ca=ca))
        tls.start_background()
        configs["ЛР 5 + якоря + TCP"] = lambda p: lr5(
            p, key=KEY, anchor_signer=AnchorSigner(k, p.parent / "anchors"), anchor_every=100,
            forwarder=SyslogForwarder("127.0.0.1", tcp.server_address[1], spool_path=p.parent / "spool"))
        configs["ЛР 5 + якоря + mTLS"] = lambda p: lr5(
            p, key=KEY, anchor_signer=AnchorSigner(k, p.parent / "anchors"), anchor_every=100,
            forwarder=SyslogForwarder("127.0.0.1", tls.server_address[1], client_context(ca, ccrt, ckey),
                                      spool_path=p.parent / "spool", server_hostname="localhost"))

        from security.keystore import KeyStore
        ks = KeyStore.create(base / "ks" / "keystore.json", "bench passphrase long enough")
        configs["ЛР 5 ключи ЛР 4"] = lambda p: lr5(p, keys=KeystoreAuditKeys(ks), anchor_signer=None, forwarder=None)

        for name, make in configs.items():
            d = base / name.replace(" ", "_")
            d.mkdir()
            rec = make(d / "audit.jsonl")
            rec(-1)                                                # warm-up, creates the file
            out["write"][name] = _measure(rec, n)
            print(f"{name:<24} {out['write'][name]}")

        # verification of a 10 000-record log with anchors every 100 and a replica
        big = base / "verify" / "audit.jsonl"
        big.parent.mkdir()
        log = AuditLogger(big, key=KEY, anchor_signer=AnchorSigner(k, big.parent / "anchors"), anchor_every=100,
                          forwarder=SyslogForwarder("127.0.0.1", tcp.server_address[1], spool_path=big.parent / "sp"),
                          max_bytes=0)
        replica = tcp.replica_path
        n_big = 10_000
        for i in range(n_big):
            log.record("analysis_completed", actor="svc_pipeline", role="svc_pipeline", **DETAILS)
        size = big.stat().st_size
        for name, fn in [("ЛР 2", lambda: lr2.verify_log(big, KEY)),
                         ("ЛР 5 цепочка", lambda: verify_chain(big, KEY)),
                         ("ЛР 5 + якоря", lambda: verify_chain(big, KEY, anchor_dir=big.parent / "anchors",
                                                               anchor_pub=pub)),
                         ("ЛР 5 + якоря + реплика", lambda: verify_chain(big, KEY, anchor_dir=big.parent / "anchors",
                                                                        anchor_pub=pub, replica=replica))]:
            times = []
            for _ in range(3):
                t0 = time.perf_counter()
                r = fn()
                times.append(time.perf_counter() - t0)
                ok = r[0] if isinstance(r, tuple) else r.ok
            out["verify"][name] = {"records": n_big, "log_mib": round(size / 2**20, 2), "ok": ok,
                                   "seconds_median": round(statistics.median(times), 3),
                                   "records_per_s": round(n_big / statistics.median(times))}
            print(f"verify {name:<22} {out['verify'][name]}")
        out["record_bytes_mean"] = round(size / n_big, 1)
        for srv in (tcp, tls):
            srv.shutdown()
            srv.server_close()

    path = ROOT / "bench" / "results" / "audit_bench.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"→ {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
