"""
security/tls.py — protected channels on trust boundaries Г1 and Г2 (ЛР 2, ЛР 4).

    Г1  analyst workstation → pipeline REST API     TLS 1.3, server authentication
    Г2  pipeline → CAPE host                        TLS 1.3 + mutual authentication (mTLS)

Policy (RFC 8446; CWE-319, CWE-295, CWE-757):
    * minimum and maximum version TLS 1.3 — no downgrade to TLS 1.2 and older;
      TLS 1.3 cipher suites are all AEAD with ephemeral (EC)DHE key exchange,
      so forward secrecy is guaranteed;
    * certificates are always verified against a pinned internal CA bundle,
      never the system store, and the host name is checked;
    * on Г2 the server requires a client certificate issued by the internal CA.

Usage in core/cape_client.py:
    session.mount("https://", TLS13Adapter(client_context(CA, CERT, KEY)))
"""

from __future__ import annotations

import ssl
from pathlib import Path
from typing import Optional

TLS_MIN = ssl.TLSVersion.TLSv1_3


def server_context(certfile: Path | str, keyfile: Path | str,
                   client_ca: Optional[Path | str] = None) -> ssl.SSLContext:
    """Server side. With `client_ca` the peer must present a certificate signed by it (mTLS)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = TLS_MIN
    ctx.load_cert_chain(str(certfile), str(keyfile))
    if client_ca is not None:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(client_ca))
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_RENEGOTIATION
    return ctx


def client_context(ca_bundle: Path | str, certfile: Optional[Path | str] = None,
                   keyfile: Optional[Path | str] = None) -> ssl.SSLContext:
    """Client side. Trusts only `ca_bundle`; presents a client certificate if given."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)      # check_hostname=True, CERT_REQUIRED
    ctx.minimum_version = TLS_MIN
    ctx.load_verify_locations(cafile=str(ca_bundle))
    if certfile is not None:
        ctx.load_cert_chain(str(certfile), str(keyfile) if keyfile else None)
    return ctx


def describe(sock: ssl.SSLSocket) -> dict:
    name, proto, bits = sock.cipher()
    return {"version": sock.version(), "cipher": name, "bits": bits}


try:                                   # optional: requests integration for CapeClient
    from requests.adapters import HTTPAdapter

    class TLS13Adapter(HTTPAdapter):
        """requests adapter that uses a prepared SSLContext (TLS 1.3 only, pinned CA, mTLS)."""

        def __init__(self, ssl_context: ssl.SSLContext, **kwargs):
            self._ctx = ssl_context
            super().__init__(**kwargs)

        def init_poolmanager(self, *args, **kwargs):
            kwargs["ssl_context"] = self._ctx
            return super().init_poolmanager(*args, **kwargs)

        def proxy_manager_for(self, *args, **kwargs):
            kwargs["ssl_context"] = self._ctx
            return super().proxy_manager_for(*args, **kwargs)
except ImportError:                    # pragma: no cover
    TLS13Adapter = None  # type: ignore[assignment]
