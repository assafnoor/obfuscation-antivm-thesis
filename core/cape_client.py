"""
core/cape_client.py — CAPE Sandbox REST API wrapper.

Handles:
  - Submitting a binary to multiple environment profiles
  - Polling task status with exponential backoff
  - Retrieving and parsing the behavioral report JSON
  - Basic error handling and retry logic

ЛР 6: this class is the transport to ONE CAPE node. Every network error is
translated into CapeTransportError and every non-2xx answer into CapeHTTPError
(status + Retry-After), so the resilience layer can tell transient faults from
permanent ones. Several nodes, retries, circuit breakers, resubmission and
partial results live in resilience/cape_failover.py (CapeCluster), which the
pipeline uses. `CapeClient.analyze()` is kept for compatibility.

CAPE REST API reference: https://capev2.readthedocs.io/en/latest/usage/api.html
"""

import os
import re
import time
import logging
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import requests

from config import (
    CAPE_API_URL, CAPE_API_TOKEN, CAPE_TIMEOUT_S,
    SANDBOX_ENVIRONMENTS
)
from security.input_validation import (
    FILE_TYPE_ELF, FILE_TYPE_PE, validate_sample_file,
)
from security.report_sanitizer import ReportLimits, ReportSanitizer, ReportValidationError
from resilience.retry import HttpStatusError, _request_not_sent, parse_retry_after

logger = logging.getLogger(__name__)

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_ENV_NAME_RE = re.compile(r"^env_[a-z0-9_]{1,48}$")


class CapeError(Exception):
    """Raised when CAPE API returns an unexpected response."""


class CapeHTTPError(CapeError, HttpStatusError):
    """Non-success HTTP status from CAPE (ЛР 6: status and Retry-After drive the retry decision)."""

    def __init__(self, msg: str, status: int, retry_after: Optional[float] = None):
        CapeError.__init__(self, msg)
        self.status = int(status)
        self.retry_after = retry_after


class CapeTransportError(CapeError):
    """Network-level failure talking to CAPE (ЛР 6). `retry_class` tells resilience.retry
    whether the request can be repeated: "always" if it provably never reached the
    server, "idempotent" if it may have been processed."""

    def __init__(self, msg: str, not_sent: bool):
        super().__init__(msg)
        self.retry_class = "always" if not_sent else "idempotent"


def _env_flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in ("1", "true", "yes", "on")


class CapeClient:
    """
    Thin wrapper around CAPE's REST API.

    Usage:
        client = CapeClient()
        reports = client.analyze(Path("malware.exe"))
        # returns {env_name: report_dict, ...} for each environment

    Transport security (ЛР 2, boundary Г2 — pipeline ↔ CAPE):
        CAPE_CA_BUNDLE                CA bundle used to verify the CAPE server certificate
        CAPE_CLIENT_CERT / _KEY       client certificate for mutual TLS
        ANTIVM_ALLOW_INSECURE_CAPE=1  explicitly allow sending the API token over
                                      plain HTTP to a non-loopback host (lab setups only)
    Reports are downloaded with a size limit; their content is sanitized by the
    consumer (pipeline / training) at boundary Г4.
    """

    def __init__(self, api_url: str = CAPE_API_URL, token: str = CAPE_API_TOKEN):
        self.base   = api_url.rstrip("/")
        parsed = urlparse(self.base)
        if parsed.scheme not in ("http", "https"):
            raise CapeError(f"CAPE_API_URL must be http(s), got {parsed.scheme!r}")
        if (token and parsed.scheme == "http"
                and (parsed.hostname or "") not in _LOOPBACK_HOSTS
                and not _env_flag("ANTIVM_ALLOW_INSECURE_CAPE")):
            raise CapeError(
                "refusing to send the CAPE API token over plain HTTP to a remote host; "
                "use https:// (optionally with CAPE_CA_BUNDLE / CAPE_CLIENT_CERT) or set "
                "ANTIVM_ALLOW_INSECURE_CAPE=1 for an isolated lab network"
            )

        self.session = requests.Session()
        if token:
            self.session.headers["Authorization"] = f"Token {token}"
        self.session.headers["Accept"] = "application/json"

        ca_bundle = os.getenv("CAPE_CA_BUNDLE", "").strip()
        if ca_bundle:
            self.session.verify = ca_bundle
        client_cert = os.getenv("CAPE_CLIENT_CERT", "").strip()
        client_key = os.getenv("CAPE_CLIENT_KEY", "").strip()
        if client_cert:
            self.session.cert = (client_cert, client_key) if client_key else client_cert

        self.max_report_bytes = ReportLimits.from_env().max_file_bytes

    def __repr__(self) -> str:                       # never print the token
        return f"CapeClient({self.base!r})"

    # ──────────────────────────────────────────
    #  Transport (ЛР 6)
    # ──────────────────────────────────────────

    def _request(self, method: str, url: str, *, timeout: float, **kwargs) -> requests.Response:
        """One HTTP request; network errors become CapeTransportError (never a raw traceback)."""
        try:
            return self.session.request(method, url, timeout=timeout, **kwargs)
        except requests.RequestException as exc:
            raise CapeTransportError(
                f"CAPE {self.base}: {type(exc).__name__}: {str(exc)[:200]}",
                not_sent=_request_not_sent(exc),
            ) from exc

    def status(self) -> dict:
        """GET /cuckoo/status/ — node health for resilience.health."""
        resp = self._request("GET", f"{self.base}/cuckoo/status/", timeout=10)
        self._check_response(resp, "status")
        try:
            body = resp.json()
        except ValueError as exc:
            raise CapeError("unexpected status response from CAPE") from exc
        return body if isinstance(body, dict) else {}

    # ──────────────────────────────────────────
    #  Public interface
    # ──────────────────────────────────────────

    def analyze(self, binary_path: Path) -> dict:
        """
        Submit binary to all configured environments and wait for results.

        Returns:
            {
              "env_vanilla":        {...cape_report...},
              "env_hardened":       {...cape_report...},
              "env_baremetal_mimic":{...cape_report...},
            }
        """
        results = {}
        task_ids = {}

        # Submit to all environments simultaneously
        for env in SANDBOX_ENVIRONMENTS:
            task_id = self._submit(binary_path, env)
            task_ids[env["name"]] = task_id
            logger.info("Submitted %s to %s → task_id=%s",
                        binary_path.name, env["name"], task_id)

        # Poll all tasks
        for env_name, task_id in task_ids.items():
            logger.info("Waiting for task %s (%s)…", task_id, env_name)
            report = self._wait_and_fetch(task_id)
            results[env_name] = report
            logger.info("Task %s completed.", task_id)

        return results

    # ──────────────────────────────────────────
    #  Private helpers
    # ──────────────────────────────────────────

    def _submit(self, binary_path: Path, env: dict) -> int:
        """POST /tasks/create/file — returns task ID."""
        # Boundary Г1/Г2: only validated PE/ELF files of bounded size leave this host
        info = validate_sample_file(binary_path, allowed_types=(FILE_TYPE_PE, FILE_TYPE_ELF))
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", info.path.name)[:100] or info.sha256
        url  = f"{self.base}/tasks/create/file"
        data = {
            "options": env.get("options", ""),
            "tags":    env.get("tags",    ""),
            "timeout": 120,
            "enforce_timeout": True,
        }
        with info.path.open("rb") as fh:
            resp = self._request("POST", url, data=data,
                                 files={"file": (safe_name, fh)},
                                 timeout=30)
        self._check_response(resp, f"submit to {env['name']}")
        try:
            task_id = resp.json()["task_id"]
        except (ValueError, KeyError, TypeError) as exc:
            raise CapeError(f"unexpected submit response from CAPE ({env['name']})") from exc
        if isinstance(task_id, list):          # some CAPE versions return [id]
            task_id = task_id[0] if task_id else None
        if isinstance(task_id, bool) or not isinstance(task_id, int):
            raise CapeError(f"CAPE returned an invalid task id: {task_id!r}")
        return task_id

    def _wait_and_fetch(self, task_id: int, poll_interval: float = 10.0) -> dict:
        """
        Poll GET /tasks/view/<id> until status == 'reported'.
        Then fetch the full report from GET /tasks/report/<id>.

        Exponential backoff: interval doubles every 5 polls, capped at 60s.
        """
        deadline = time.time() + CAPE_TIMEOUT_S
        polls    = 0

        while time.time() < deadline:
            status = self._get_task_status(task_id)

            if status == "reported":
                return self._fetch_report(task_id)

            if status in ("failed_analysis", "failed_processing"):
                raise CapeError(f"Task {task_id} failed with status: {status}")

            polls += 1
            sleep  = min(poll_interval * (1.2 ** (polls // 5)), 60.0)
            logger.debug("Task %s status=%s, sleeping %.1fs", task_id, status, sleep)
            time.sleep(sleep)

        raise CapeError(f"Task {task_id} timed out after {CAPE_TIMEOUT_S}s")

    def _get_task_status(self, task_id: int) -> str:
        url  = f"{self.base}/tasks/view/{int(task_id)}"
        resp = self._request("GET", url, timeout=15)
        self._check_response(resp, f"view task {task_id}")
        try:
            status = resp.json()["task"]["status"]
        except (ValueError, KeyError, TypeError) as exc:
            raise CapeError(f"unexpected status response for task {task_id}") from exc
        return str(status)[:64]

    def _fetch_report_bytes(self, task_id: int) -> bytes:
        """Download a report with a size cap (CWE-400). Raw bytes, so the job journal can cache them."""
        url  = f"{self.base}/tasks/report/{int(task_id)}"
        resp = self._request("GET", url, timeout=60, stream=True)
        with resp:
            self._check_response(resp, f"fetch report {task_id}")
            declared = resp.headers.get("Content-Length", "")
            if declared.isdigit() and int(declared) > self.max_report_bytes:
                raise CapeError(f"report {task_id} is {declared} bytes, limit {self.max_report_bytes}")
            buf = bytearray()
            try:
                for chunk in resp.iter_content(chunk_size=1 << 16):
                    buf.extend(chunk)
                    if len(buf) > self.max_report_bytes:
                        raise CapeError(f"report {task_id} exceeds {self.max_report_bytes} bytes")
            except requests.RequestException as exc:       # connection dropped mid-body
                raise CapeTransportError(f"report {task_id}: transfer interrupted: {exc}"[:300],
                                         not_sent=False) from exc
        return bytes(buf)

    @staticmethod
    def parse_report(raw: bytes, task_id: object = "?") -> dict:
        try:
            report = ReportSanitizer.parse_json_bytes(raw)
        except ReportValidationError as exc:
            raise CapeError(f"report {task_id}: {exc}") from exc
        if not isinstance(report, dict):
            raise CapeError(f"report {task_id} is not a JSON object")
        return report

    def _fetch_report(self, task_id: int) -> dict:
        """Download and parse a report; content is sanitized by the consumer (boundary Г4)."""
        return self.parse_report(self._fetch_report_bytes(task_id), task_id)

    @staticmethod
    def _check_response(resp: requests.Response, action: str) -> None:
        if not resp.ok:
            raise CapeHTTPError(
                f"CAPE API error during '{action}': "
                f"HTTP {resp.status_code} — {resp.text[:300]}",
                status=resp.status_code,
                retry_after=parse_retry_after(resp.headers.get("Retry-After")),
            )


# ──────────────────────────────────────────────────────────────────
#  Offline helper: load saved CAPE reports from disk
#  Useful for development / training data preparation
# ──────────────────────────────────────────────────────────────────

def load_reports_from_disk(reports_dir: Path) -> dict:
    """
    Load pre-saved CAPE JSON reports from directory structure:

        reports_dir/
            sample_sha256/
                env_vanilla.json
                env_hardened.json
                env_baremetal_mimic.json

    Returns:
        { env_name: report_dict }

    Only files named env_<name>.json are read, each up to the report size
    limit (ANTIVM_MAX_REPORT_BYTES). Unreadable files are skipped with a
    warning; the caller sanitizes the content (boundary Г4).
    """
    limit = ReportLimits.from_env().max_file_bytes
    results = {}
    for json_file in sorted(reports_dir.glob("*.json")):
        env_name = json_file.stem  # e.g. "env_vanilla"
        if not _ENV_NAME_RE.match(env_name) or not json_file.is_file():
            logger.warning("Skipping %s: not an env_<name>.json report", json_file.name)
            continue
        size = json_file.stat().st_size
        if size > limit:
            logger.warning("Skipping %s: %d bytes exceeds limit %d", json_file.name, size, limit)
            continue
        try:
            report = ReportSanitizer.parse_json_bytes(json_file.read_bytes())
        except ReportValidationError as exc:
            logger.warning("Skipping %s: %s", json_file.name, exc)
            continue
        if not isinstance(report, dict):
            logger.warning("Skipping %s: not a JSON object", json_file.name)
            continue
        results[env_name] = report
        logger.debug("Loaded report: %s", json_file)
    return results
