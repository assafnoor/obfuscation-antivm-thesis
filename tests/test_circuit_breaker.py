"""ЛР 6 — circuit breaker: transitions, shared state between processes, probes, clock jumps."""

import json

import pytest

from resilience.circuit_breaker import CLOSED, HALF_OPEN, OPEN, BreakerOpen, CircuitBreaker


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def _breaker(tmp_path, clock, events=None, name="cape:a"):
    return CircuitBreaker(name, tmp_path, failure_threshold=3, reset_timeout_s=30, clock=clock,
                          on_transition=(lambda n, o, s, i: events.append((o, s))) if events is not None else None)


def test_opens_after_threshold_and_fails_fast(tmp_path):
    clk, ev = Clock(), []
    br = _breaker(tmp_path, clk, ev)
    for _ in range(2):
        br.record_failure("boom")
    assert br.state() == CLOSED
    br.record_failure("boom")
    assert br.state() == OPEN and ev == [(CLOSED, OPEN)]
    with pytest.raises(BreakerOpen) as ei:
        br.before_call()
    assert 0 < ei.value.retry_in <= 30


def test_success_resets_the_failure_count(tmp_path):
    br = _breaker(tmp_path, Clock())
    br.record_failure()
    br.record_failure()
    br.record_success()
    br.record_failure()
    br.record_failure()
    assert br.state() == CLOSED


def test_half_open_probe_closes_or_reopens(tmp_path):
    clk, ev = Clock(), []
    br = _breaker(tmp_path, clk, ev)
    for _ in range(3):
        br.record_failure()
    clk.t += 31
    assert br.state() == HALF_OPEN
    br.before_call()                         # the probe is allowed …
    with pytest.raises(BreakerOpen):
        br.before_call()                     # … but only one at a time
    br.record_failure("still down")
    assert br.state() == OPEN
    clk.t += 31
    br.before_call()
    br.record_success()
    assert br.state() == CLOSED
    assert ev == [(CLOSED, OPEN), (OPEN, HALF_OPEN), (HALF_OPEN, OPEN), (OPEN, HALF_OPEN), (HALF_OPEN, CLOSED)]


def test_state_is_shared_between_instances(tmp_path):
    """The CLI starts a new process per analysis: the outage must be remembered."""
    clk = Clock()
    a = _breaker(tmp_path, clk)
    for _ in range(3):
        a.record_failure()
    b = _breaker(tmp_path, clk)              # "another process"
    with pytest.raises(BreakerOpen):
        b.before_call()
    other = _breaker(tmp_path, clk, name="cape:b")
    other.before_call()                      # another node is unaffected


def test_damaged_state_file_starts_closed(tmp_path):
    br = _breaker(tmp_path, Clock())
    br.record_failure()
    br._file.write_text("{not json")
    assert br.state() == CLOSED
    br._file.write_text(json.dumps({"state": "bogus", "failures": -5}))
    assert br.state() == CLOSED and br.snapshot()["failures"] == 0


def test_clock_going_backwards_does_not_keep_it_open(tmp_path):
    clk = Clock(5000.0)
    br = _breaker(tmp_path, clk)
    for _ in range(3):
        br.record_failure()
    clk.t = 100.0                            # NTP step back by more than an hour
    assert br.state() == HALF_OPEN


def test_call_wrapper_and_failure_filter(tmp_path):
    br = _breaker(tmp_path, Clock())
    with pytest.raises(ValueError):
        br.call(lambda: (_ for _ in ()).throw(ValueError("4xx")), is_failure=lambda e: False)
    assert br.snapshot()["failures"] == 0
    assert br.call(lambda: 42) == 42


def test_hook_errors_do_not_change_decisions(tmp_path):
    def bad_hook(*a):
        raise RuntimeError("audit down")
    br = CircuitBreaker("x", tmp_path, failure_threshold=1, reset_timeout_s=30, clock=Clock(), on_transition=bad_hook)
    br.record_failure()
    assert br.state() == OPEN
