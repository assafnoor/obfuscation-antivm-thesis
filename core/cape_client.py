"""
core/cape_client.py — CAPE Sandbox REST API wrapper.

Handles:
  - Submitting a binary to multiple environment profiles
  - Polling task status with exponential backoff
  - Retrieving and parsing the behavioral report JSON
  - Basic error handling and retry logic

CAPE REST API reference: https://capev2.readthedocs.io/en/latest/usage/api.html
"""

import time
import json
import logging
from pathlib import Path
from typing import Optional

import requests

from config import (
    CAPE_API_URL, CAPE_API_TOKEN, CAPE_TIMEOUT_S,
    SANDBOX_ENVIRONMENTS
)

logger = logging.getLogger(__name__)


class CapeError(Exception):
    """Raised when CAPE API returns an unexpected response."""


class CapeClient:
    """
    Thin wrapper around CAPE's REST API.

    Usage:
        client = CapeClient()
        reports = client.analyze(Path("malware.exe"))
        # returns {env_name: report_dict, ...} for each environment
    """

    def __init__(self, api_url: str = CAPE_API_URL, token: str = CAPE_API_TOKEN):
        self.base   = api_url.rstrip("/")
        self.session = requests.Session()
        if token:
            self.session.headers["Authorization"] = f"Token {token}"
        self.session.headers["Accept"] = "application/json"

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
        url  = f"{self.base}/tasks/create/file"
        data = {
            "options": env.get("options", ""),
            "tags":    env.get("tags",    ""),
            "timeout": 120,
            "enforce_timeout": True,
        }
        with binary_path.open("rb") as fh:
            resp = self.session.post(url, data=data,
                                     files={"file": (binary_path.name, fh)},
                                     timeout=30)
        self._check_response(resp, f"submit to {env['name']}")
        return resp.json()["task_id"]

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
        url  = f"{self.base}/tasks/view/{task_id}"
        resp = self.session.get(url, timeout=15)
        self._check_response(resp, f"view task {task_id}")
        return resp.json()["task"]["status"]

    def _fetch_report(self, task_id: int) -> dict:
        url  = f"{self.base}/tasks/report/{task_id}"
        resp = self.session.get(url, timeout=60)
        self._check_response(resp, f"fetch report {task_id}")
        return resp.json()

    @staticmethod
    def _check_response(resp: requests.Response, action: str) -> None:
        if not resp.ok:
            raise CapeError(
                f"CAPE API error during '{action}': "
                f"HTTP {resp.status_code} — {resp.text[:300]}"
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
    """
    results = {}
    for json_file in sorted(reports_dir.glob("*.json")):
        env_name = json_file.stem  # e.g. "env_vanilla"
        with json_file.open() as fh:
            results[env_name] = json.load(fh)
        logger.debug("Loaded report: %s", json_file)
    return results
