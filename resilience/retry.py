"""
resilience/retry.py — bounded retries for transient faults (ЛР 6, ОДТ.3).

What the ЛР 2 code did: one connection reset or one HTTP 503 from CAPE ended the
analysis. `requests` exceptions were not even translated into CapeError, so the
CLI died with a traceback and no audit record.

Rules implemented here:

* only *transient* faults are retried: connection errors, timeouts, HTTP 429 /
  500 / 502 / 503 / 504. A 4xx answer, a malformed response or a validation
  error is permanent — retrying it only hides a bug or an attack;
* non-idempotent requests (POST that creates a CAPE task) are retried only when
  the request provably did not reach the server (connection refused, connect
  timeout) or the server said so explicitly (429, 503). A read timeout after a
  POST may mean "the task was created" — retrying would start a second sandbox
  run, so it is not retried;
* exponential backoff with *full jitter* (AWS Architecture Blog, "Exponential
  Backoff and Jitter", 2015): delay = U(0, min(cap, base·2^(n−1))). Jitter keeps
  a crowd of clients from retrying in lock-step after an outage;
* `Retry-After` from the server is honoured, but capped, so a hostile or
  misconfigured server cannot park the client for hours (CWE-400);
* a total deadline bounds the time spent in one call, whatever the attempt count.

Configuration (environment): ANTIVM_RETRY_ATTEMPTS (4), ANTIVM_RETRY_BASE_S (0.5),
ANTIVM_RETRY_MAX_S (8), ANTIVM_RETRY_DEADLINE_S (60).
"""

from __future__ import annotations

import os
import random
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
from typing import Callable, Optional, Tuple, TypeVar

T = TypeVar("T")

RETRYABLE_STATUS_ALWAYS = frozenset({429, 503})          # server refused: request not processed
RETRYABLE_STATUS_IDEMPOTENT = frozenset({500, 502, 504})  # processing state unknown


class TransientError(Exception):
    """Raised by callers for a fault that is known to be temporary."""

    def __init__(self, msg: str, retry_after: Optional[float] = None):
        super().__init__(msg)
        self.retry_after = retry_after


class HttpStatusError(Exception):
    """An HTTP response with a non-success status (status code + optional Retry-After)."""

    def __init__(self, msg: str, status: int, retry_after: Optional[float] = None):
        super().__init__(msg)
        self.status = int(status)
        self.retry_after = retry_after


class RetryExhausted(Exception):
    """All attempts failed; `last` holds the last error, `attempts` how many were made."""

    def __init__(self, msg: str, last: BaseException, attempts: int):
        super().__init__(msg)
        self.last = last
        self.attempts = attempts


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    try:
        v = float(raw)
        return v if v >= 0 else default
    except ValueError:
        return default


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 4
    base_delay: float = 0.5
    max_delay: float = 8.0
    deadline_s: Optional[float] = 60.0
    retry_after_cap: float = 30.0

    @classmethod
    def from_env(cls) -> "RetryPolicy":
        return cls(
            max_attempts=max(1, int(_env_float("ANTIVM_RETRY_ATTEMPTS", 4))),
            base_delay=_env_float("ANTIVM_RETRY_BASE_S", 0.5),
            max_delay=_env_float("ANTIVM_RETRY_MAX_S", 8.0),
            deadline_s=_env_float("ANTIVM_RETRY_DEADLINE_S", 60.0) or None,
        )

    def backoff(self, attempt: int, rng: random.Random) -> float:
        """Full jitter for the pause after failed attempt number `attempt` (1-based)."""
        ceiling = min(self.max_delay, self.base_delay * (2 ** max(0, attempt - 1)))
        return rng.uniform(0.0, ceiling)


def parse_retry_after(value: Optional[str], now: Optional[datetime] = None) -> Optional[float]:
    """Retry-After is either delta-seconds or an HTTP-date (RFC 9110 §10.2.3)."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(int(value))
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - (now or datetime.now(timezone.utc))).total_seconds())


def _request_not_sent(exc: BaseException) -> bool:
    """True if a `requests` connection error happened before the request reached the server."""
    try:
        import requests
        from urllib3.exceptions import ConnectTimeoutError, NewConnectionError
    except ImportError:                                  # pragma: no cover
        return False
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return True
    if isinstance(exc, requests.exceptions.ConnectionError):
        inner = exc.args[0] if exc.args else None
        reason = getattr(inner, "reason", inner)
        return isinstance(reason, (NewConnectionError, ConnectTimeoutError, ConnectionRefusedError))
    return isinstance(exc, ConnectionRefusedError)


def classify(exc: BaseException, idempotent: bool) -> Tuple[bool, Optional[float]]:
    """(retryable?, server-suggested delay) for one failure."""
    if isinstance(exc, TransientError):
        return True, exc.retry_after
    retry_class = getattr(exc, "retry_class", None)     # set by transports, e.g. CapeTransportError
    if retry_class == "always":
        return True, None
    if retry_class == "idempotent":
        return idempotent, None
    if isinstance(exc, HttpStatusError):
        if exc.status in RETRYABLE_STATUS_ALWAYS:
            return True, exc.retry_after
        if exc.status in RETRYABLE_STATUS_IDEMPOTENT:
            return idempotent, exc.retry_after
        return False, None
    if _request_not_sent(exc):
        return True, None
    try:
        import requests
        transient = (requests.exceptions.ConnectionError, requests.exceptions.Timeout,
                     requests.exceptions.ChunkedEncodingError)
    except ImportError:                                  # pragma: no cover
        transient = ()
    if isinstance(exc, transient) or isinstance(exc, (ConnectionError, TimeoutError)):
        return idempotent, None
    return False, None


def call_with_retry(
    fn: Callable[[], T],
    *,
    policy: Optional[RetryPolicy] = None,
    idempotent: bool = True,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    rng: Optional[random.Random] = None,
    on_retry: Optional[Callable[[int, BaseException, float], None]] = None,
    what: str = "operation",
) -> T:
    """
    Call `fn` until it succeeds, a permanent error occurs, attempts run out or the
    deadline passes. Permanent errors propagate unchanged; exhausted retries raise
    RetryExhausted (with the last error attached).
    """
    policy = policy or RetryPolicy.from_env()
    rng = rng or random.Random()
    start = clock()
    attempt = 0
    while True:
        attempt += 1
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 — classified below; non-transient re-raised
            retryable, hinted = classify(exc, idempotent)
            if not retryable:
                raise
            if attempt >= policy.max_attempts:
                raise RetryExhausted(f"{what}: gave up after {attempt} attempt(s): {exc}", exc, attempt) from exc
            delay = policy.backoff(attempt, rng)
            if hinted is not None:
                delay = max(delay, min(hinted, policy.retry_after_cap))
            if policy.deadline_s is not None and clock() - start + delay > policy.deadline_s:
                raise RetryExhausted(f"{what}: retry deadline {policy.deadline_s:.0f}s exceeded "
                                     f"after {attempt} attempt(s): {exc}", exc, attempt) from exc
            if on_retry is not None:
                on_retry(attempt, exc, delay)
            sleep(delay)
