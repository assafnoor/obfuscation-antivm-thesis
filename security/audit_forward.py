"""
security/audit_forward.py — forwarding audit records to a central collector (ЛР 5, РСБ.3, РСБ.4, РСБ.7).

The local log can be deleted or truncated by whoever controls the host. A copy
on another host closes that gap: every record is sent, right after it is
durably written locally, to a collector as a syslog message

    RFC 5424 message  ─►  RFC 6587 octet-counting framing  ─►  TCP, optionally TLS 1.3 / mTLS (RFC 5425)

    <PRI>1 TIMESTAMP HOST antivm PID EVENT [antivm@32473 seq=".." hash=".." log_id=".."] BOM{canonical JSON record}

PRI = facility 13 ("log audit") * 8 + severity from the event catalogue.
32473 is the private enterprise number reserved for documentation (RFC 5612);
a deployment substitutes its own.

Delivery is at-least-once: if the collector is unreachable the framed
messages go to a local spool file and are re-sent, in order, before the next
record. The collector is idempotent — it stores a record once per
(log_id, seq) — so re-sending after a partial failure creates no duplicates.
Forwarding never blocks the analysed operation: the local write is the
fail-closed step; replication problems are visible through `status` and are
found by `security.audit verify --replica`.

Collector (for the lab and for tests; production uses rsyslog/syslog-ng/SIEM):
    python -m security.audit_forward serve --listen 0.0.0.0:6514 --replica /srv/audit/replica.jsonl \
        [--cert srv.pem --key srv.key [--client-ca ca.pem]]
    python -m security.audit_forward status
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import socketserver
import ssl
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

try:
    import fcntl
except ImportError:                    # pragma: no cover
    fcntl = None

FACILITY_LOG_AUDIT = 13
ENTERPRISE_ID = 32473
APP_NAME = "antivm"
BOM = b"\xef\xbb\xbf"
MAX_FRAME = 64 * 1024
EOB = b"\x00antivm-eob"          # end-of-batch control frame: the collector answers "OK <n>"

ENV_FORWARD = "ANTIVM_AUDIT_FORWARD"              # host:port of the collector
ENV_FORWARD_CA = "ANTIVM_AUDIT_FORWARD_CA"        # CA bundle → TLS 1.3
ENV_FORWARD_CERT = "ANTIVM_AUDIT_FORWARD_CERT"    # client certificate → mTLS
ENV_FORWARD_KEY = "ANTIVM_AUDIT_FORWARD_KEY"
ENV_SPOOL = "ANTIVM_AUDIT_SPOOL"
DEFAULT_SPOOL_MAX = 64 * 1024 * 1024


class ForwardError(RuntimeError):
    pass


def _sd_escape(value: str) -> str:
    # RFC 5424 §6.3.3: escape '"', '\' and ']' inside PARAM-VALUE
    return re.sub(r'(["\\\]])', r"\\\1", value)


def _token(value: str, limit: int) -> str:
    """PRINTUSASCII without spaces (HOSTNAME, APP-NAME, PROCID, MSGID); '-' if empty."""
    t = "".join(c for c in str(value) if 33 <= ord(c) <= 126)[:limit]
    return t or "-"


def to_rfc5424(record: dict, canonical_line: Optional[bytes] = None) -> bytes:
    sev = int(record.get("sev", 6))
    pri = FACILITY_LOG_AUDIT * 8 + max(0, min(7, sev))
    ts = record.get("ts") or datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    ts = ts.replace("+00:00", "Z")
    sd_params = []
    for key in ("seq", "hash", "log_id", "seg"):
        if key in record:
            sd_params.append(f'{key}="{_sd_escape(str(record[key]))}"')
    sd = f"[antivm@{ENTERPRISE_ID} {' '.join(sd_params)}]" if sd_params else "-"
    header = (f"<{pri}>1 {ts} {_token(record.get('host', ''), 255)} {APP_NAME} "
              f"{_token(record.get('pid', ''), 128)} {_token(record.get('event', ''), 32)} {sd} ")
    body = canonical_line if canonical_line is not None else json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return header.encode("utf-8") + BOM + body.rstrip(b"\n")


_HEADER = re.compile(
    rb"^<(?P<pri>\d{1,3})>1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<procid>\S+) (?P<msgid>\S+) "
    rb"(?P<sd>-|\[.*?(?<!\\)\])+ ?")


def parse_rfc5424(msg: bytes) -> dict:
    m = _HEADER.match(msg)
    if not m:
        raise ForwardError("not an RFC 5424 message")
    pri = int(m.group("pri"))
    if pri > 191:
        raise ForwardError("invalid PRI")
    body = msg[m.end():]
    if body.startswith(BOM):
        body = body[len(BOM):]
    return {"facility": pri // 8, "severity": pri % 8, "ts": m.group("ts").decode(),
            "host": m.group("host").decode(), "app": m.group("app").decode(),
            "msgid": m.group("msgid").decode(), "msg": body}


def frame(msg: bytes) -> bytes:
    """RFC 6587 §3.4.1 octet counting."""
    return str(len(msg)).encode("ascii") + b" " + msg


def read_frames(buf: bytearray) -> List[bytes]:
    """Extract complete frames from `buf` (consumed in place)."""
    out = []
    while True:
        sp = buf.find(b" ")
        if sp <= 0:
            if len(buf) > 10:
                raise ForwardError("framing error: no length prefix")
            return out
        try:
            n = int(buf[:sp])
        except ValueError as exc:
            raise ForwardError("framing error: bad length") from exc
        if n <= 0 or n > MAX_FRAME:
            raise ForwardError(f"framing error: frame of {n} bytes")
        if len(buf) < sp + 1 + n:
            return out
        out.append(bytes(buf[sp + 1: sp + 1 + n]))
        del buf[: sp + 1 + n]


# ─────────────────────────────────────────────
#  Sender
# ─────────────────────────────────────────────

class SyslogForwarder:
    def __init__(self, host: str, port: int, ssl_context: Optional[ssl.SSLContext] = None,
                 spool_path: Optional[Path | str] = None, timeout: float = 2.0,
                 spool_max_bytes: int = DEFAULT_SPOOL_MAX, server_hostname: Optional[str] = None,
                 ack: bool = True):
        self.host, self.port = host, int(port)
        self.ack = ack                      # False for third-party syslog servers (no confirmation)
        self.ssl_context = ssl_context
        self.server_hostname = server_hostname or host
        self.spool_path = Path(spool_path) if spool_path else None
        self.timeout = timeout
        self.spool_max_bytes = spool_max_bytes
        self.sent = 0
        self.spooled = 0
        self.last_error: Optional[str] = None
        self.overflow = False
        self._sock = None                   # persistent connection, re-opened after any error
        self._mutex = threading.Lock()

    @classmethod
    def from_env(cls, log_path: Path) -> Optional["SyslogForwarder"]:
        target = os.getenv(ENV_FORWARD, "").strip()
        if not target:
            return None
        host, _, port = target.rpartition(":")
        if not host or not port.isdigit():
            raise ForwardError(f"{ENV_FORWARD} must be host:port")
        ctx = None
        if os.getenv(ENV_FORWARD_CA):
            from security.tls import client_context
            ctx = client_context(os.environ[ENV_FORWARD_CA], os.getenv(ENV_FORWARD_CERT) or None,
                                 os.getenv(ENV_FORWARD_KEY) or None)
        spool = os.getenv(ENV_SPOOL, "") or (Path(log_path).parent / "forward.spool")
        return cls(host.strip("[]"), int(port), ctx, spool)

    def _connect(self) -> socket.socket:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)   # small records: no Nagle delay
        if self.ssl_context is not None:
            sock = self.ssl_context.wrap_socket(sock, server_hostname=self.server_hostname)
        return sock

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _send(self, payload: bytes) -> None:
        """One batch over the persistent connection; a stale connection is replaced once."""
        for attempt in (1, 2):
            fresh = self._sock is None
            try:
                if self._sock is None:
                    self._sock = self._connect()
                if self.ack:
                    self._sock.sendall(payload + frame(EOB))
                    ack = self._sock.recv(32)    # "OK <n>" after everything is stored and fsync'ed
                    if not ack.startswith(b"OK"):
                        raise ForwardError(f"collector did not confirm ({ack!r})")
                else:
                    self._sock.sendall(payload)
                return
            except (OSError, ssl.SSLError, ForwardError):
                self.close()
                if fresh or attempt == 2:
                    raise

    def _spool_frames(self) -> bytes:
        if self.spool_path is None or not self.spool_path.exists():
            return b""
        return self.spool_path.read_bytes()

    def _append_spool(self, data: bytes) -> None:
        if self.spool_path is None:
            self.overflow = True
            return
        size = self.spool_path.stat().st_size if self.spool_path.exists() else 0
        if size + len(data) > self.spool_max_bytes:
            # Never drop silently: the gap is reported by status() and by verify --replica
            self.overflow = True
            print(f"[audit] forward spool full ({size} bytes): records not queued for {self.host}",
                  file=sys.stderr)
            return
        self.spool_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.spool_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "ab") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        self.spooled += 1

    def _lock(self):
        if self.spool_path is None or fcntl is None:
            return None
        self.spool_path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(str(self.spool_path) + ".lock", "a+b")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        return fh

    def submit(self, items: Iterable[Tuple[dict, bytes]]) -> bool:
        """
        Send (record, canonical_line) pairs; spool them on failure. Never raises.
        Returns True if the collector acknowledged the TCP write of spool + new records.
        """
        new = b"".join(frame(to_rfc5424(rec, line)) for rec, line in items)
        self._mutex.acquire()
        lock = self._lock()
        try:
            backlog = self._spool_frames()
            payload = backlog + new
            if not payload:
                return True
            try:
                self._send(payload)
                if backlog and self.spool_path is not None:
                    self.spool_path.unlink(missing_ok=True)
                self.sent += 1
                self.last_error = None
                return True
            except (OSError, ssl.SSLError, ForwardError) as exc:
                self.last_error = f"{type(exc).__name__}: {exc}"
                if new:
                    self._append_spool(new)
                return False
        finally:
            if lock is not None:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
                lock.close()
            self._mutex.release()

    def notice(self, event: str, sev: int, details: dict) -> bool:
        """Out-of-band notice that is not a chained record (e.g. the local log is unwritable)."""
        rec = {"event": event, "sev": sev, "oob": True, "details": details,
               "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
               "host": socket.gethostname(), "pid": os.getpid()}
        line = json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        return self.submit([(rec, line)])

    def status(self) -> dict:
        size = self.spool_path.stat().st_size if (self.spool_path and self.spool_path.exists()) else 0
        return {"collector": f"{self.host}:{self.port}", "tls": self.ssl_context is not None,
                "spool": str(self.spool_path) if self.spool_path else None, "spool_bytes": size,
                "overflow": self.overflow, "last_error": self.last_error}


# ─────────────────────────────────────────────
#  Collector
# ─────────────────────────────────────────────

class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        server: "Collector" = self.server          # type: ignore[assignment]
        buf, stored = bytearray(), 0
        self.request.settimeout(server.read_timeout)
        try:
            if isinstance(self.request, ssl.SSLSocket):
                self.request.do_handshake()
            while True:
                chunk = self.request.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                for msg in read_frames(buf):
                    if msg == EOB:
                        self.request.sendall(f"OK {stored}".encode())
                        stored = 0
                        continue
                    stored += server.store(msg)
            if buf:
                raise ForwardError("connection closed inside a frame")
        except socket.timeout:
            pass                                   # idle persistent connection: normal close
        except (OSError, ForwardError) as exc:
            server.errors += 1
            server.last_error = str(exc)
            try:
                self.request.sendall(b"ERR")
            except OSError:
                pass


class Collector(socketserver.ThreadingTCPServer):
    """Minimal RFC 5424 / RFC 6587 receiver that keeps an idempotent replica of the audit log."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, listen: Tuple[str, int], replica_path: Path | str,
                 ssl_context: Optional[ssl.SSLContext] = None, read_timeout: float = 300.0):
        self.replica_path = Path(replica_path)
        self.notices_path = self.replica_path.with_name(self.replica_path.name + ".notices")
        self.ssl_context = ssl_context
        self.read_timeout = read_timeout
        self._lock = threading.Lock()
        self.errors = 0
        self.last_error: Optional[str] = None
        self.received = 0
        self._seen = set()
        self.replica_path.parent.mkdir(parents=True, exist_ok=True)
        if self.replica_path.exists():
            for line in self.replica_path.read_text(encoding="utf-8").splitlines():
                try:
                    d = json.loads(line)
                    self._seen.add((d.get("log_id"), d.get("seq")))
                except json.JSONDecodeError:
                    continue
        super().__init__(listen, _Handler)

    def get_request(self):
        sock, addr = super().get_request()
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self.ssl_context is not None:
            # the handshake runs in the handler thread, so one slow client cannot block accept()
            sock = self.ssl_context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr

    def store(self, msg: bytes) -> int:
        parsed = parse_rfc5424(msg)
        try:
            rec = json.loads(parsed["msg"])
        except json.JSONDecodeError as exc:
            raise ForwardError("message body is not JSON") from exc
        line = parsed["msg"].rstrip(b"\n") + b"\n"
        with self._lock:
            self.received += 1
            if rec.get("oob"):
                target = self.notices_path
            else:
                key = (rec.get("log_id"), rec.get("seq"))
                if key in self._seen:
                    return 1                       # duplicate after a re-send: already stored
                self._seen.add(key)
                target = self.replica_path
            with target.open("ab") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
        return 1

    def start_background(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever, name="audit-collector", daemon=True)
        t.start()
        return t


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="Audit forwarding: collector and status")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run a collector that keeps a replica of forwarded records")
    s.add_argument("--listen", default="127.0.0.1:6514")
    s.add_argument("--replica", required=True, type=Path)
    s.add_argument("--cert")
    s.add_argument("--key")
    s.add_argument("--client-ca", help="require client certificates signed by this CA (mTLS)")
    sub.add_parser("status", help="state of the forwarder configured by ANTIVM_AUDIT_FORWARD")
    args = ap.parse_args(argv)

    if args.cmd == "status":
        from security.audit import DEFAULT_AUDIT_PATH, ENV_AUDIT_LOG
        fw = SyslogForwarder.from_env(Path(os.getenv(ENV_AUDIT_LOG, "") or DEFAULT_AUDIT_PATH))
        if fw is None:
            print(f"forwarding is off ({ENV_FORWARD} not set)")
            return 1
        print(json.dumps(fw.status(), indent=2, ensure_ascii=False))
        return 0

    host, _, port = args.listen.rpartition(":")
    ctx = None
    if args.cert:
        from security.tls import server_context
        ctx = server_context(args.cert, args.key, args.client_ca)
    srv = Collector((host.strip("[]") or "127.0.0.1", int(port)), args.replica, ctx)
    print(f"collector on {args.listen}, replica {args.replica}, TLS={'on' if ctx else 'off'}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
