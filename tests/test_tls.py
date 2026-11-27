"""TLS 1.3 / mTLS on boundary Г2 (pipeline → CAPE): handshake scenarios on localhost."""

import datetime as dt
import ipaddress
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from security.tls import client_context, describe, server_context


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AntiVM Lab"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject_cn, issuer_cert, issuer_key, key, *, ca=False, san=None, eku=None):
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder()
         .subject_name(_name(subject_cn))
         .issuer_name(issuer_cert.subject if issuer_cert else _name(subject_cn))
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(minutes=1))
         .not_valid_after(now + dt.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def _write(dirpath, name, cert, key):
    c = dirpath / f"{name}.crt"
    k = dirpath / f"{name}.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return c, k


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    out = {}
    for ca_name in ("ca", "rogue_ca"):
        k = ec.generate_private_key(ec.SECP256R1())
        c = _cert(f"AntiVM internal {ca_name}", None, k, k, ca=True)
        out[ca_name] = (c, k, _write(d, ca_name, c, k)[0])
    ca_c, ca_k, _ = out["ca"]
    rogue_c, rogue_k, _ = out["rogue_ca"]
    sk = ec.generate_private_key(ec.SECP256R1())
    out["server"] = _write(d, "cape", _cert("cape.internal", ca_c, ca_k, sk, san=[
        x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))],
        eku=[ExtendedKeyUsageOID.SERVER_AUTH]), sk)
    ck = ec.generate_private_key(ec.SECP256R1())
    out["client"] = _write(d, "svc_pipeline", _cert("svc_pipeline", ca_c, ca_k, ck,
                                                    eku=[ExtendedKeyUsageOID.CLIENT_AUTH]), ck)
    rk = ec.generate_private_key(ec.SECP256R1())
    out["rogue_client"] = _write(d, "intruder", _cert("svc_pipeline", rogue_c, rogue_k, rk,
                                                      eku=[ExtendedKeyUsageOID.CLIENT_AUTH]), rk)
    return out


def _handshake(server_ctx, client_ctx, server_hostname="localhost"):
    """Run one TLS handshake on 127.0.0.1 → (server_result, client_result)."""
    lsock = socket.create_server(("127.0.0.1", 0))
    port = lsock.getsockname()[1]
    srv = {}

    def serve():
        conn, _ = lsock.accept()
        conn.settimeout(5)
        try:
            with server_ctx.wrap_socket(conn, server_side=True) as s:
                srv["ok"] = describe(s)
                peer = s.getpeercert()
                srv["peer_cn"] = dict(x[0] for x in peer["subject"])["commonName"] if peer else None
                s.sendall(b"ack")
        except (ssl.SSLError, OSError) as exc:
            srv["error"] = f"{type(exc).__name__}: {getattr(exc, 'reason', None) or exc}"

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    cli = {}
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with client_ctx.wrap_socket(raw, server_hostname=server_hostname) as s:
                cli["ok"] = describe(s)
                if s.recv(3) != b"ack":                     # TLS 1.3: client cert is checked after
                    raise ssl.SSLError("no application data")  # the client's handshake completes
    except (ssl.SSLError, OSError) as exc:
        cli["error"] = f"{type(exc).__name__}: {getattr(exc, 'reason', None) or exc}"
    t.join(5)
    lsock.close()
    return srv, cli


def _server(pki):
    return server_context(*pki["server"], client_ca=pki["ca"][2])


def test_mutual_tls_ok(pki):
    srv, cli = _handshake(_server(pki), client_context(pki["ca"][2], *pki["client"]))
    assert cli["ok"]["version"] == "TLSv1.3" and srv["ok"]["version"] == "TLSv1.3"
    assert cli["ok"]["cipher"] in ("TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
                                   "TLS_AES_128_GCM_SHA256")
    assert srv["peer_cn"] == "svc_pipeline"


def test_client_without_certificate_rejected(pki):
    srv, cli = _handshake(_server(pki), client_context(pki["ca"][2]))
    assert "error" in srv and "error" in cli


def test_client_certificate_from_foreign_ca_rejected(pki):
    srv, cli = _handshake(_server(pki), client_context(pki["ca"][2], *pki["rogue_client"]))
    assert "error" in srv and "CERTIFICATE" in srv["error"].upper()


def test_downgrade_to_tls12_rejected(pki):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(str(pki["ca"][2]))
    ctx.load_cert_chain(*map(str, pki["client"]))
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    srv, cli = _handshake(_server(pki), ctx)
    assert "error" in srv and "error" in cli
    assert "VERSION" in (srv["error"] + cli["error"]).upper()


def test_server_from_foreign_ca_rejected(pki):
    srv, cli = _handshake(_server(pki), client_context(pki["rogue_ca"][2], *pki["client"]))
    assert "CERTIFICATE_VERIFY_FAILED" in cli["error"]


def test_hostname_mismatch_rejected(pki):
    srv, cli = _handshake(_server(pki), client_context(pki["ca"][2], *pki["client"]),
                          server_hostname="evil.example")
    assert "CERTIFICATE_VERIFY_FAILED" in cli["error"] or "hostname" in cli["error"].lower()
