"""
resilience/cape_failover.py — fault-tolerant access to the CAPE sandbox (ЛР 6).

ЛР 2 plan, row "CAPE недоступен / задача не завершилась": the safe state was
"no verdict". That is correct as a last resort, but the ЛР 2 code reached it far
too early:

    * one CAPE node, no retries — a single connection reset ended the analysis;
    * environments were handled all-or-nothing — one failed sandbox run raised
      CapeError, although the pipeline already knew how to issue a *degraded*
      verdict when an environment is missing (ЛР 2 plan, row "Нет одной из сред");
    * tasks were polled one after another, each with its own 300 s timeout
      (worst case 900 s for three environments);
    * nothing survived a crash of the pipeline process.

CapeCluster implements the plan with redundancy (ОДТ.2) and fault localisation
(ОДТ.3):

    nodes      CAPE_API_URLS="https://cape-a…,https://cape-b…" (priority order;
               falls back to CAPE_API_URL). Every node is a CapeClient with the
               same transport checks as before (TLS, mTLS, no token over HTTP).
    retry      every request goes through resilience.retry; POST /tasks/create
               is retried only when it provably did not reach the node.
    breaker    one circuit breaker per node, shared between processes; an open
               node is skipped immediately and the next node is used (failover).
    polling    all environments are polled in one loop with one deadline.
    resubmit   a task that failed in the sandbox, or whose node went down, is
               submitted again (to the next healthy node) up to
               ANTIVM_CAPE_TASK_ATTEMPTS times (default 2).
    partial    environments that still fail are reported in `failures`; the
               pipeline issues a degraded verdict if at least
               ANTIVM_MIN_ENVIRONMENTS (default 1) reports were obtained and
               no verdict otherwise (fail closed, as in ЛР 2).
    journal    with a JobJournal, every task id and report is persisted, and a
               restarted run resumes instead of resubmitting.

Events (node switched, environment lost, breaker state) are passed to `on_event`;
the pipeline writes them to the audit log (category "availability").
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from config import CAPE_API_TOKEN, CAPE_API_URL, CAPE_TIMEOUT_S, SANDBOX_ENVIRONMENTS
from core.cape_client import CapeClient, CapeError, CapeHTTPError
from resilience.circuit_breaker import BreakerOpen, CircuitBreaker
from resilience.jobs import FAILED, REPORTED, SUBMITTED, Job, JobJournal
from resilience.retry import RetryExhausted, RetryPolicy, call_with_retry, classify
from security.input_validation import validate_sample_file

logger = logging.getLogger(__name__)

EventHook = Callable[[str, dict], None]
FAILED_STATES = ("failed_analysis", "failed_processing", "failed_reporting")


class CapeUnavailable(CapeError):
    """Not enough environment reports for any verdict (fail closed)."""

    def __init__(self, msg: str, failures: Dict[str, str]):
        super().__init__(msg)
        self.failures = failures


@dataclass
class CapeOutcome:
    reports: Dict[str, dict]
    failures: Dict[str, str] = field(default_factory=dict)
    nodes: Dict[str, str] = field(default_factory=dict)       # env → node that produced the report
    resumed: List[str] = field(default_factory=list)          # envs taken from the journal
    retries: int = 0
    failovers: int = 0
    resubmissions: int = 0

    @property
    def warnings(self) -> List[str]:
        out = [f"sandbox environment {env} unavailable: {why}" for env, why in sorted(self.failures.items())]
        if self.failovers:
            out.append(f"CAPE failover: {self.failovers} request(s) served by a standby node")
        if self.resumed:
            out.append(f"resumed after interruption: {', '.join(sorted(self.resumed))} taken from the job journal")
        return out


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    try:
        return max(minimum, int(os.getenv(name, "").strip()))
    except ValueError:
        return default


def configured_urls() -> List[str]:
    raw = os.getenv("CAPE_API_URLS", "").strip()
    urls = [u.strip().rstrip("/") for u in raw.split(",") if u.strip()] if raw else [CAPE_API_URL.rstrip("/")]
    seen, out = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


@dataclass
class _Slot:
    """Progress of one environment during this run."""
    env: dict
    state: str = "pending"            # pending | submitted | reported | failed
    node: Optional[int] = None
    task_id: Optional[int] = None
    attempts: int = 0
    polls: int = 0
    error: str = ""


class CapeCluster:
    def __init__(
        self,
        urls: Optional[List[str]] = None,
        token: str = CAPE_API_TOKEN,
        *,
        state_dir: Optional[Path | str] = None,
        retry: Optional[RetryPolicy] = None,
        task_attempts: Optional[int] = None,
        min_environments: Optional[int] = None,
        timeout_s: float = CAPE_TIMEOUT_S,
        poll_interval: float = 10.0,
        max_poll_interval: float = 60.0,
        environments: Optional[List[dict]] = None,
        on_event: Optional[EventHook] = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.urls = [u.rstrip("/") for u in (urls or configured_urls())]
        if not self.urls:
            raise CapeError("no CAPE node configured")
        self.nodes = [CapeClient(u, token=token) for u in self.urls]
        self.retry = retry or RetryPolicy.from_env()
        self.task_attempts = task_attempts or _env_int("ANTIVM_CAPE_TASK_ATTEMPTS", 2, minimum=1)
        self.min_environments = min_environments or _env_int("ANTIVM_MIN_ENVIRONMENTS", 1, minimum=1)
        self.timeout_s = timeout_s
        self.poll_interval = poll_interval
        self.max_poll_interval = max_poll_interval
        self.environments = environments or SANDBOX_ENVIRONMENTS
        self.on_event = on_event
        self.sleep = sleep
        self.clock = clock
        breaker_dir = Path(state_dir) / "breakers" if state_dir else None
        self.breakers = [CircuitBreaker.from_env(f"cape:{u}", breaker_dir, self._breaker_event)
                         for u in self.urls]
        self._stats = {"retries": 0, "failovers": 0, "resubmissions": 0}

    # ── events ────────────────────────────────────────────────────────────
    def _emit(self, event: str, **details) -> None:
        if self.on_event is not None:
            self.on_event(event, details)       # AuditError propagates: fail closed

    def _breaker_event(self, name: str, old: str, new: str, info: dict) -> None:
        if new == "open":
            self._emit("circuit_opened", circuit=name, previous=old, **info)
        elif new == "closed":
            self._emit("circuit_closed", circuit=name, previous=old, **info)

    # ── one request to one node, with retries and the breaker ────────────
    def _on_retry(self, attempt: int, exc: BaseException, delay: float) -> None:
        self._stats["retries"] += 1
        logger.warning("CAPE retry %d after %s (sleep %.2fs)", attempt, exc, delay)

    @staticmethod
    def _counts_as_node_failure(exc: BaseException) -> bool:
        """Only infrastructure faults trip the breaker; a 4xx answer means the node is alive."""
        inner = exc.last if isinstance(exc, RetryExhausted) else exc
        if isinstance(inner, CapeHTTPError):
            return inner.status >= 500 or inner.status == 429
        return classify(inner, idempotent=True)[0]

    def _call(self, i: int, fn, *, idempotent: bool, what: str):
        br = self.breakers[i]
        br.before_call()                                       # BreakerOpen → caller fails over
        try:
            result = call_with_retry(fn, policy=self.retry, idempotent=idempotent, sleep=self.sleep,
                                     on_retry=self._on_retry, what=f"{what} @ {self.urls[i]}")
        except Exception as exc:
            if self._counts_as_node_failure(exc):
                br.record_failure(f"{type(exc).__name__}: {exc}")
            else:
                br.record_success()
            raise
        br.record_success()
        return result

    def _healthy_order(self, prefer_not: Optional[int] = None) -> List[int]:
        order = list(range(len(self.nodes)))
        if prefer_not is not None and len(order) > 1:
            order.remove(prefer_not)
            order.append(prefer_not)
        return order

    # ── submission with failover ─────────────────────────────────────────
    def _submit(self, path: Path, slot: _Slot, prefer_not: Optional[int] = None) -> None:
        errors = []
        for i in self._healthy_order(prefer_not):
            try:
                task_id = self._call(i, lambda: self.nodes[i]._submit(path, slot.env),
                                     idempotent=False, what=f"submit {slot.env['name']}")
            except BreakerOpen as exc:
                errors.append(f"{self.urls[i]}: {exc}")
                continue
            except (CapeError, RetryExhausted) as exc:
                errors.append(f"{self.urls[i]}: {exc}"[:300])
                continue
            if errors or (prefer_not is not None and i != prefer_not):
                self._stats["failovers"] += 1
                self._emit("cape_failover", environment=slot.env["name"], node=self.urls[i],
                           operation="resubmit" if prefer_not is not None else "submit",
                           reasons=errors[-3:])
            slot.state, slot.node, slot.task_id, slot.polls = "submitted", i, task_id, 0
            slot.attempts += 1
            return
        slot.state, slot.error = "failed", "no CAPE node accepted the task: " + " | ".join(errors)[-400:]
        slot.attempts += 1

    # ── main entry point ──────────────────────────────────────────────────
    def analyze(self, binary_path: Path, sha256: Optional[str] = None,
                journal: Optional[JobJournal] = None) -> CapeOutcome:
        info = validate_sample_file(binary_path)
        sha256 = sha256 or info.sha256
        self._stats = {"retries": 0, "failovers": 0, "resubmissions": 0}
        slots = {e["name"]: _Slot(env=e) for e in self.environments}
        outcome = CapeOutcome(reports={})
        job: Optional[Job] = journal.start(sha256) if journal else None

        if job is not None:
            self._resume(job, journal, slots, outcome)

        for slot in slots.values():
            if slot.state == "pending":
                self._submit(info.path, slot)
                self._journal_submit(journal, job, slot)

        self._poll_all(info.path, slots, outcome, journal, job)

        for name, slot in slots.items():
            if slot.state != "reported":
                outcome.failures[name] = slot.error or "no report"
                if journal and job is not None:
                    journal.env_failed(job, name, outcome.failures[name], slot.attempts)
                self._emit("environment_failed", sha256=sha256, environment=name,
                           attempts=slot.attempts, reason=outcome.failures[name])
        outcome.retries = self._stats["retries"]
        outcome.failovers = self._stats["failovers"]
        outcome.resubmissions = self._stats["resubmissions"]

        if len(outcome.reports) < self.min_environments:
            if journal and job is not None:
                journal.finish(job, ok=False)
            raise CapeUnavailable(
                f"only {len(outcome.reports)} of {len(slots)} environment report(s) obtained "
                f"(minimum {self.min_environments}); no verdict is issued", outcome.failures)
        return outcome

    def _journal_submit(self, journal, job, slot: _Slot) -> None:
        if journal and job is not None and slot.state == "submitted":
            journal.submitted(job, slot.env["name"], self.urls[slot.node], slot.task_id, slot.attempts)

    def _resume(self, job: Job, journal: JobJournal, slots: Dict[str, _Slot], outcome: CapeOutcome) -> None:
        for name, slot in slots.items():
            t = job.envs.get(name)
            if t is None:
                continue
            if t.state == REPORTED:
                raw = journal.cached_report(job.sha256, name)
                if raw is not None:
                    try:
                        outcome.reports[name] = CapeClient.parse_report(raw, t.task_id)
                        outcome.nodes[name] = t.endpoint
                        outcome.resumed.append(name)
                        slot.state, slot.attempts = "reported", t.attempts
                        continue
                    except CapeError:
                        pass                     # damaged cache → treat as not reported
            if t.state in (SUBMITTED, REPORTED) and t.endpoint in self.urls and t.task_id is not None:
                slot.state, slot.node, slot.task_id = "submitted", self.urls.index(t.endpoint), t.task_id
                slot.attempts = t.attempts
                outcome.resumed.append(name)
            elif t.state == FAILED:
                slot.attempts = 0                # a new run gives the environment a fresh chance

    def _poll_all(self, path: Path, slots: Dict[str, _Slot], outcome: CapeOutcome,
                  journal: Optional[JobJournal], job: Optional[Job]) -> None:
        deadline = self.clock() + self.timeout_s
        rounds = 0
        while True:
            active = [s for s in slots.values() if s.state == "submitted"]
            if not active:
                return
            if self.clock() >= deadline:
                for s in active:
                    s.state, s.error = "failed", f"task {s.task_id} timed out after {self.timeout_s:.0f}s"
                return
            for s in active:
                self._poll_one(path, s, outcome, journal, job)
            rounds += 1
            if any(s.state == "submitted" for s in slots.values()):
                interval = min(self.poll_interval * (1.2 ** (rounds // 5)), self.max_poll_interval)
                self.sleep(max(0.0, min(interval, deadline - self.clock())))

    def _resubmit_or_fail(self, path: Path, s: _Slot, reason: str, journal, job) -> None:
        if s.attempts < self.task_attempts:
            self._stats["resubmissions"] += 1
            logger.warning("resubmitting %s: %s", s.env["name"], reason)
            prev = s.node
            s.state = "pending"
            self._submit(path, s, prefer_not=prev)
            self._journal_submit(journal, job, s)
            if s.state == "failed":
                s.error = f"{reason}; resubmission failed: {s.error}"[:400]
        else:
            s.state, s.error = "failed", f"{reason} (after {s.attempts} attempt(s))"

    def _other_node_available(self, i: int) -> bool:
        return any(j != i and br.state() != "open" for j, br in enumerate(self.breakers))

    def _node_trouble(self, path: Path, s: _Slot, i: int, exc: BaseException, journal, job) -> None:
        """The node holding the task is failing. Move the task if another node can take it;
        otherwise keep waiting — the task may still finish when the node comes back."""
        s.error = f"node {self.urls[i]}: {exc}"[:300]
        if isinstance(exc, BreakerOpen) and self._other_node_available(i):
            self._resubmit_or_fail(path, s, f"node {self.urls[i]} unavailable", journal, job)

    def _poll_one(self, path: Path, s: _Slot, outcome: CapeOutcome, journal, job) -> None:
        i = s.node
        try:
            status = self._call(i, lambda: self.nodes[i]._get_task_status(s.task_id),
                                idempotent=True, what=f"status {s.env['name']}")
        except BreakerOpen as exc:
            self._node_trouble(path, s, i, exc, journal, job)
            return
        except (CapeError, RetryExhausted) as exc:
            if isinstance(exc, CapeHTTPError) and exc.status == 404:
                self._resubmit_or_fail(path, s, f"task {s.task_id} unknown to {self.urls[i]}", journal, job)
            elif self._counts_as_node_failure(exc):
                self._node_trouble(path, s, i, exc, journal, job)       # the breaker decides when to give up
            else:
                self._resubmit_or_fail(path, s, f"status of task {s.task_id}: {exc}"[:300], journal, job)
            return
        s.polls += 1
        if status in FAILED_STATES:
            self._resubmit_or_fail(path, s, f"task {s.task_id} {status} on {self.urls[i]}", journal, job)
            return
        if status != "reported":
            return
        try:
            raw = self._call(i, lambda: self.nodes[i]._fetch_report_bytes(s.task_id),
                             idempotent=True, what=f"report {s.env['name']}")
            report = CapeClient.parse_report(raw, s.task_id)
        except BreakerOpen as exc:
            self._node_trouble(path, s, i, exc, journal, job)
            return
        except (CapeError, RetryExhausted) as exc:
            if self._counts_as_node_failure(exc):
                self._node_trouble(path, s, i, exc, journal, job)
            else:                                    # oversized / malformed report: ask the sandbox again
                self._resubmit_or_fail(path, s, f"report of task {s.task_id}: {exc}"[:300], journal, job)
            return
        outcome.reports[s.env["name"]] = report
        outcome.nodes[s.env["name"]] = self.urls[i]
        s.state = "reported"
        if journal and job is not None:
            journal.reported(job, s.env["name"], raw)

    # ── health ────────────────────────────────────────────────────────────
    def node_status(self) -> List[dict]:
        out = []
        for url, node, br in zip(self.urls, self.nodes, self.breakers):
            entry = {"node": url, "breaker": br.state()}
            try:
                call_with_retry(node.status, policy=RetryPolicy(max_attempts=2, base_delay=0.2, max_delay=0.5,
                                                                deadline_s=15), sleep=self.sleep)
                entry["reachable"] = True
            except Exception as exc:  # noqa: BLE001 — any failure means "not reachable"
                entry["reachable"], entry["error"] = False, f"{type(exc).__name__}: {exc}"[:200]
            out.append(entry)
        return out
