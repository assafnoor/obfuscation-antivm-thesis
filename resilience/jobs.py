"""
resilience/jobs.py — write-ahead journal of CAPE tasks (ЛР 6, ОДТ.3: recovery after a failure).

An analysis spends most of its time waiting for the sandbox (three environments,
~2 minutes each). In the ЛР 2 code the task ids lived only in memory: if the
pipeline process was killed, the next run submitted the sample again and the
finished sandbox runs were wasted. Worse, a sample was executed once more in the
sandbox — more load on the hosts that run live malware.

The journal records every step *before* the process continues:

    submitted(env, node, task_id) → reported(env, report bytes) → completed | failed

A restarted run for the same sample reuses cached reports and resumes polling the
tasks that are still running. One file per sample under state/jobs/, written
atomically; a per-sample lock stops two processes from analysing the same sample
at the same time.

Security of the journal itself (it is an input the next run trusts):
    * task ids must be integers, environment names must match env_<name>;
    * a recorded CAPE node is used only if it is one of the *configured* nodes —
      a tampered journal cannot redirect the client (and its API token) to
      another host;
    * cached reports go through the same size limit and the same sanitizer
      (boundary Г4) as reports fresh from CAPE;
    * cached reports are deleted when the job completes (data minimisation:
      reports describe live malware behaviour).
"""

from __future__ import annotations

import contextlib
import json
import re
import shutil
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, Iterator, Optional

from resilience.atomic import atomic_write_bytes, atomic_write_json, try_lock

SCHEMA = 1
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_ENV_RE = re.compile(r"^env_[a-z0-9_]{1,48}$")
SUBMITTED, REPORTED, FAILED = "submitted", "reported", "failed"
RUNNING, COMPLETED, JOB_FAILED = "running", "completed", "failed"


class JobBusy(RuntimeError):
    """Another process is analysing the same sample right now."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class EnvTask:
    state: str
    endpoint: str = ""
    task_id: Optional[int] = None
    attempts: int = 0
    error: str = ""

    def as_dict(self) -> dict:
        return {"state": self.state, "endpoint": self.endpoint, "task_id": self.task_id,
                "attempts": self.attempts, "error": self.error}


@dataclass
class Job:
    sha256: str
    status: str = RUNNING
    created: str = field(default_factory=_now)
    updated: str = field(default_factory=_now)
    runs: int = 0
    envs: Dict[str, EnvTask] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"schema": SCHEMA, "sha256": self.sha256, "status": self.status, "created": self.created,
                "updated": self.updated, "runs": self.runs,
                "envs": {k: v.as_dict() for k, v in sorted(self.envs.items())}}


class JobJournal:
    def __init__(self, root: Path | str, allowed_endpoints: Iterable[str] = (),
                 max_report_bytes: int = 64 * 1024 * 1024):
        self.root = Path(root)
        self.allowed = {e.rstrip("/") for e in allowed_endpoints}
        self.max_report_bytes = max_report_bytes

    # ── paths ─────────────────────────────────────────────────────────────
    @staticmethod
    def _check_sha(sha256: str) -> str:
        if not _SHA_RE.match(sha256 or ""):
            raise ValueError("job id must be a lowercase SHA-256 hex digest")
        return sha256

    def _file(self, sha256: str) -> Path:
        return self.root / f"{self._check_sha(sha256)}.json"

    def _cache_dir(self, sha256: str) -> Path:
        return self.root / self._check_sha(sha256)

    # ── locking ───────────────────────────────────────────────────────────
    @contextlib.contextmanager
    def exclusive(self, sha256: str) -> Iterator[None]:
        with try_lock(self.root / f"{self._check_sha(sha256)}.lock") as ok:
            if not ok:
                raise JobBusy(f"sample {sha256[:16]}… is being analysed by another process")
            yield

    # ── read / validate ───────────────────────────────────────────────────
    def load(self, sha256: str) -> Job:
        """Current job for the sample; anything invalid in the file is dropped, not trusted."""
        f = self._file(sha256)
        job = Job(sha256=sha256)
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return job
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or doc.get("sha256") != sha256:
            return job
        if doc.get("status") in (RUNNING, COMPLETED, JOB_FAILED):
            job.status = doc["status"]
        job.created = str(doc.get("created", job.created))[:40]
        job.runs = doc["runs"] if isinstance(doc.get("runs"), int) and doc["runs"] >= 0 else 0
        envs = doc.get("envs") if isinstance(doc.get("envs"), dict) else {}
        for env, t in envs.items():
            if not (isinstance(env, str) and _ENV_RE.match(env) and isinstance(t, dict)):
                continue
            state = t.get("state")
            if state not in (SUBMITTED, REPORTED, FAILED):
                continue
            endpoint = str(t.get("endpoint", "")).rstrip("/")
            task_id = t.get("task_id")
            if task_id is not None and (isinstance(task_id, bool) or not isinstance(task_id, int) or task_id < 0):
                continue
            if state == SUBMITTED and (endpoint not in self.allowed or task_id is None):
                continue                    # unknown node → never contact it; resubmit instead
            attempts = t.get("attempts") if isinstance(t.get("attempts"), int) else 0
            job.envs[env] = EnvTask(state, endpoint, task_id, max(0, attempts), str(t.get("error", ""))[:300])
        return job

    def cached_report(self, sha256: str, env: str) -> Optional[bytes]:
        if not _ENV_RE.match(env):
            return None
        p = self._cache_dir(sha256) / f"{env}.json"
        try:
            if not p.is_file() or p.stat().st_size > self.max_report_bytes:
                return None
            return p.read_bytes()
        except OSError:
            return None

    # ── write ─────────────────────────────────────────────────────────────
    def save(self, job: Job) -> None:
        job.updated = _now()
        atomic_write_json(self._file(job.sha256), job.as_dict())

    def start(self, sha256: str) -> Job:
        job = self.load(sha256)
        if job.status != RUNNING:            # a new analysis of a finished sample starts clean
            job = Job(sha256=sha256)
        job.runs += 1
        self.save(job)
        return job

    def submitted(self, job: Job, env: str, endpoint: str, task_id: int, attempts: int) -> None:
        job.envs[env] = EnvTask(SUBMITTED, endpoint.rstrip("/"), int(task_id), attempts)
        self.save(job)

    def reported(self, job: Job, env: str, raw: bytes) -> None:
        if len(raw) <= self.max_report_bytes:
            atomic_write_bytes(self._cache_dir(job.sha256) / f"{env}.json", raw)
        t = job.envs.get(env) or EnvTask(REPORTED)
        job.envs[env] = EnvTask(REPORTED, t.endpoint, t.task_id, t.attempts)
        self.save(job)

    def env_failed(self, job: Job, env: str, reason: str, attempts: int) -> None:
        t = job.envs.get(env) or EnvTask(FAILED)
        job.envs[env] = EnvTask(FAILED, t.endpoint, t.task_id, attempts, str(reason)[:300])
        self.save(job)

    def finish(self, job: Job, ok: bool) -> None:
        """Close the job and drop cached reports (they are only needed to resume)."""
        job.status = COMPLETED if ok else JOB_FAILED
        self.save(job)
        shutil.rmtree(self._cache_dir(job.sha256), ignore_errors=True)

    def close(self, sha256: str, ok: bool) -> None:
        job = self.load(sha256)
        if job.status == RUNNING:
            self.finish(job, ok)

    def prune(self, older_than_days: float = 30.0) -> int:
        """Remove closed jobs older than the given age (cron)."""
        cutoff = time.time() - older_than_days * 86400
        removed = 0
        for f in self.root.glob("*.json"):
            try:
                doc = json.loads(f.read_text(encoding="utf-8"))
                if doc.get("status") in (COMPLETED, JOB_FAILED) and f.stat().st_mtime < cutoff:
                    f.unlink()
                    removed += 1
            except (OSError, ValueError, AttributeError):
                continue
        return removed
