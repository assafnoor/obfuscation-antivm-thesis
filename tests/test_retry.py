"""ЛР 6 — bounded retries: which faults are retried, backoff with jitter, Retry-After, deadline."""

import random
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import pytest
import requests
from urllib3.exceptions import NewConnectionError

from core.cape_client import CapeError, CapeHTTPError, CapeTransportError
from resilience.retry import (
    HttpStatusError, RetryExhausted, RetryPolicy, TransientError, call_with_retry, classify,
    parse_retry_after,
)

FAST = RetryPolicy(max_attempts=4, base_delay=0.01, max_delay=0.02, deadline_s=5)


def _flaky(errors, result="ok"):
    calls = {"n": 0}

    def fn():
        calls["n"] += 1
        if errors:
            raise errors.pop(0)
        return result
    return fn, calls


@pytest.mark.parametrize("status,idem,expected", [
    (503, False, True), (429, False, True),          # server refused: safe even for POST
    (500, True, True), (502, True, True), (504, True, True),
    (500, False, False), (502, False, False),        # POST: processing state unknown → no retry
    (400, True, False), (401, True, False), (404, True, False), (413, True, False),
])
def test_http_status_classification(status, idem, expected):
    assert classify(HttpStatusError("x", status), idempotent=idem)[0] is expected


def test_transport_errors():
    not_sent = requests.exceptions.ConnectionError(
        type("MaxRetry", (), {"reason": NewConnectionError(None, "refused")})())
    assert classify(not_sent, idempotent=False)[0] is True          # never reached the server
    aborted = requests.exceptions.ConnectionError("Connection aborted.")
    assert classify(aborted, idempotent=True)[0] is True
    assert classify(aborted, idempotent=False)[0] is False          # POST may have created a task
    assert classify(requests.exceptions.ReadTimeout(), idempotent=False)[0] is False
    assert classify(requests.exceptions.ConnectTimeout(), idempotent=False)[0] is True
    assert classify(CapeTransportError("x", not_sent=True), idempotent=False)[0] is True
    assert classify(CapeTransportError("x", not_sent=False), idempotent=False)[0] is False
    assert classify(CapeTransportError("x", not_sent=False), idempotent=True)[0] is True


def test_permanent_errors_are_not_retried():
    for exc in (ValueError("bad"), CapeError("malformed answer"), CapeHTTPError("x", 403)):
        fn, calls = _flaky([exc])
        with pytest.raises(type(exc)):
            call_with_retry(fn, policy=FAST, sleep=lambda s: None)
        assert calls["n"] == 1


def test_transient_then_success():
    fn, calls = _flaky([TransientError("a"), CapeHTTPError("b", 503)])
    seen = []
    assert call_with_retry(fn, policy=FAST, sleep=seen.append, on_retry=lambda a, e, d: None) == "ok"
    assert calls["n"] == 3 and len(seen) == 2


def test_attempts_exhausted():
    fn, calls = _flaky([TransientError(str(i)) for i in range(10)])
    with pytest.raises(RetryExhausted) as ei:
        call_with_retry(fn, policy=FAST, sleep=lambda s: None)
    assert calls["n"] == 4 and ei.value.attempts == 4 and isinstance(ei.value.last, TransientError)


def test_full_jitter_bounds():
    p = RetryPolicy(base_delay=0.5, max_delay=8.0)
    rng = random.Random(1)
    for attempt in range(1, 10):
        ceiling = min(8.0, 0.5 * 2 ** (attempt - 1))
        samples = [p.backoff(attempt, rng) for _ in range(200)]
        assert all(0 <= s <= ceiling for s in samples)
        assert max(samples) > ceiling * 0.8                       # really spread over [0, ceiling]


def test_retry_after_is_honoured_but_capped():
    sleeps = []
    fn, _ = _flaky([CapeHTTPError("busy", 503, retry_after=2.0)])
    call_with_retry(fn, policy=RetryPolicy(max_attempts=2, base_delay=0.01, max_delay=0.01,
                                           deadline_s=None, retry_after_cap=30), sleep=sleeps.append)
    assert sleeps == [2.0]
    sleeps.clear()
    fn, _ = _flaky([CapeHTTPError("park me", 503, retry_after=86400.0)])   # hostile server
    call_with_retry(fn, policy=RetryPolicy(max_attempts=2, base_delay=0.01, max_delay=0.01,
                                           deadline_s=None, retry_after_cap=30), sleep=sleeps.append)
    assert sleeps == [30]


def test_deadline_bounds_total_time():
    clock = {"t": 0.0}

    def sleep(s):
        clock["t"] += s
    fn, calls = _flaky([TransientError("x", retry_after=4.0) for _ in range(10)])
    with pytest.raises(RetryExhausted, match="deadline"):
        call_with_retry(fn, policy=RetryPolicy(max_attempts=10, base_delay=0.01, max_delay=0.01,
                                               deadline_s=10.0), sleep=sleep, clock=lambda: clock["t"])
    assert clock["t"] <= 10.0 and calls["n"] == 3


def test_parse_retry_after():
    assert parse_retry_after("120") == 120.0
    assert parse_retry_after(None) is None and parse_retry_after("soon") is None
    now = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
    assert parse_retry_after(format_datetime(now + timedelta(seconds=90), usegmt=True), now=now) == 90.0
    assert parse_retry_after(format_datetime(now - timedelta(seconds=90), usegmt=True), now=now) == 0.0


def test_policy_from_env(monkeypatch):
    monkeypatch.setenv("ANTIVM_RETRY_ATTEMPTS", "7")
    monkeypatch.setenv("ANTIVM_RETRY_DEADLINE_S", "-3")      # invalid → default
    p = RetryPolicy.from_env()
    assert p.max_attempts == 7 and p.deadline_s == 60.0
