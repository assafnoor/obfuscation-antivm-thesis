"""
A programmable stand-in for the CAPE REST API (ЛР 6 tests and bench/chaos_demo.py).

Implements the four endpoints the client uses and injects faults on demand:

    fail_next(n, status, retry_after)   next n requests answer with an HTTP error
    reset_next(n, method)               next n requests are dropped without a response
                                        (the client sees "connection aborted")
    stop() / start()                    the port refuses connections (node down / back)
    env_failures[env] = n               the first n tasks of an environment end as failed_analysis
    polls_before_ready                  how many status polls a task stays "running"
    delay_s                             every response is delayed (slow node)

Counters (submissions per environment, requests per path) let tests assert what
the client actually did — e.g. that a resumed run submitted nothing.
"""

from __future__ import annotations

import json
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional

from config import SANDBOX_ENVIRONMENTS

_OPTIONS_RE = re.compile(rb'name="options"\r\n\r\n([^\r]*)\r\n')


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):          # keep test output clean
        pass

    @property
    def cape(self) -> "FakeCape":
        return self.server.cape            # type: ignore[attr-defined]

    def _send(self, status: int, body: dict, headers: Optional[dict] = None) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _fault(self) -> bool:
        c = self.cape
        if c.delay_s:
            time.sleep(c.delay_s)
        with c.lock:
            c.requests.append((self.command, self.path))
            if c._reset.get(self.command, 0) > 0 or c._reset.get("*", 0) > 0:
                key = self.command if c._reset.get(self.command, 0) > 0 else "*"
                c._reset[key] -= 1
                drop = True
            else:
                drop = False
            fail = None
            if not drop and c._fail:
                fail = c._fail.pop(0)
        if drop:
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return True
        if fail is not None:
            status, retry_after = fail
            self._send(status, {"error": True, "error_value": "injected fault"},
                       {"Retry-After": str(retry_after)} if retry_after is not None else None)
            return True
        return False

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        if self._fault():
            return
        if not self.path.endswith("/tasks/create/file"):
            return self._send(404, {"error": True})
        m = _OPTIONS_RE.search(body)
        options = m.group(1).decode() if m else ""
        env = next((e["name"] for e in SANDBOX_ENVIRONMENTS if e["options"] == options), "env_unknown")
        c = self.cape
        with c.lock:
            c.next_id += 1
            tid = c.next_id
            c.submissions[env] = c.submissions.get(env, 0) + 1
            failing = c.env_failures.get(env, 0) > 0
            if failing:
                c.env_failures[env] -= 1
            c.tasks[tid] = {"env": env, "polls": 0, "fail": failing}
        self._send(200, {"error": False, "data": {"task_ids": [tid]}, "task_id": tid})

    def do_GET(self):
        if self._fault():
            return
        c = self.cape
        if self.path.endswith("/cuckoo/status/"):
            return self._send(200, {"tasks": {"total": len(c.tasks)}, "hostname": c.name})
        m = re.search(r"/tasks/(view|report)/(\d+)$", self.path)
        if not m:
            return self._send(404, {"error": True})
        tid = int(m.group(2))
        with c.lock:
            task = c.tasks.get(tid)
        if task is None:
            return self._send(404, {"error": True, "error_value": "task not found"})
        if m.group(1) == "view":
            with c.lock:
                task["polls"] += 1
                if task["fail"]:
                    status = "failed_analysis"
                elif task["polls"] > c.polls_before_ready:
                    status = "reported"
                else:
                    status = "running"
            return self._send(200, {"task": {"id": tid, "status": status}})
        report = c.reports.get(task["env"])
        if report is None:
            return self._send(404, {"error": True})
        return self._send(200, report)


class FakeCape:
    def __init__(self, reports: Dict[str, dict], name: str = "cape", port: int = 0):
        self.reports = reports
        self.name = name
        self.lock = threading.Lock()
        self.tasks: Dict[int, dict] = {}
        self.next_id = 0
        self.submissions: Dict[str, int] = {}
        self.requests: list = []
        self.env_failures: Dict[str, int] = {}
        self.polls_before_ready = 1
        self.delay_s = 0.0
        self._fail: list = []
        self._reset: Dict[str, int] = {}
        self.port = port
        self._srv: Optional[ThreadingHTTPServer] = None
        self.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/apiv2"

    def start(self) -> None:
        srv = ThreadingHTTPServer(("127.0.0.1", self.port), _Handler)
        srv.daemon_threads = True
        srv.cape = self                      # type: ignore[attr-defined]
        self.port = srv.server_address[1]
        self._srv = srv
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None

    def fail_next(self, n: int, status: int = 503, retry_after: Optional[int] = None) -> None:
        with self.lock:
            self._fail.extend([(status, retry_after)] * n)

    def reset_next(self, n: int, method: str = "*") -> None:
        with self.lock:
            self._reset[method] = self._reset.get(method, 0) + n

    def count(self, kind: str) -> int:
        return sum(1 for _, p in self.requests if kind in p)
