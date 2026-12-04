"""
resilience/circuit_breaker.py — circuit breaker (ЛР 6, ОДТ.3: localisation of a fault).

Retries help with short faults. When a CAPE node is down for minutes, every new
request would still spend its whole retry budget on it, and a batch of samples
multiplies that. A breaker remembers the failure and stops calling the node:

    CLOSED ──(N consecutive failures)──► OPEN ──(reset timeout)──► HALF-OPEN
       ▲                                   ▲                          │
       └────────────(probe succeeded)──────┼──────────────────────────┘
                                           └──────(probe failed)──────┘

In OPEN state calls fail immediately (BreakerOpen) and the failover client moves
on to the standby node. After the reset timeout one probe request is let through
(HALF-OPEN); its result closes or re-opens the breaker.

The pipeline is a CLI: every analysis is a new process. An in-memory breaker
would forget the outage between runs, so the state lives in a small JSON file
(read-modify-write under an exclusive lock) shared by all processes on the host.
Wall-clock time is used because monotonic clocks are per-process; a clock that
jumps backwards cannot keep a breaker open forever (opened_at is clamped).

State transitions are reported through `on_transition` → audit events
circuit_opened / circuit_closed.

Configuration: ANTIVM_BREAKER_THRESHOLD (3), ANTIVM_BREAKER_RESET_S (30).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, TypeVar

from resilience.atomic import atomic_write_json, file_lock

T = TypeVar("T")

CLOSED, OPEN, HALF_OPEN = "closed", "open", "half_open"


class BreakerOpen(Exception):
    def __init__(self, name: str, retry_in: float):
        super().__init__(f"circuit '{name}' is open — calls suspended for another {retry_in:.0f}s")
        self.name = name
        self.retry_in = retry_in


@dataclass
class BreakerState:
    state: str = CLOSED
    failures: int = 0
    opened_at: float = 0.0
    probe_started: float = 0.0
    last_error: str = ""
    trips: int = 0

    @classmethod
    def from_dict(cls, d: dict) -> "BreakerState":
        s = cls()
        if isinstance(d, dict):
            if d.get("state") in (CLOSED, OPEN, HALF_OPEN):
                s.state = d["state"]
            for k in ("failures", "trips"):
                if isinstance(d.get(k), int) and d[k] >= 0:
                    setattr(s, k, d[k])
            for k in ("opened_at", "probe_started"):
                if isinstance(d.get(k), (int, float)):
                    setattr(s, k, float(d[k]))
            s.last_error = str(d.get("last_error", ""))[:300]
        return s

    def as_dict(self) -> dict:
        return {"state": self.state, "failures": self.failures, "opened_at": self.opened_at,
                "probe_started": self.probe_started, "last_error": self.last_error, "trips": self.trips}


def _env_num(name: str, default: float) -> float:
    try:
        v = float(os.getenv(name, "").strip())
        return v if v > 0 else default
    except ValueError:
        return default


TransitionHook = Callable[[str, str, str, dict], None]


@dataclass
class CircuitBreaker:
    name: str
    state_dir: Optional[Path] = None
    failure_threshold: int = 3
    reset_timeout_s: float = 30.0
    clock: Callable[[], float] = time.time
    on_transition: Optional[TransitionHook] = None
    _mem: BreakerState = field(default_factory=BreakerState, repr=False)

    @classmethod
    def from_env(cls, name: str, state_dir: Optional[Path | str] = None,
                 on_transition: Optional[TransitionHook] = None) -> "CircuitBreaker":
        return cls(name=name, state_dir=Path(state_dir) if state_dir else None,
                   failure_threshold=int(_env_num("ANTIVM_BREAKER_THRESHOLD", 3)),
                   reset_timeout_s=_env_num("ANTIVM_BREAKER_RESET_S", 30.0),
                   on_transition=on_transition)

    # ── persistence ───────────────────────────────────────────────────────
    @property
    def _file(self) -> Optional[Path]:
        if self.state_dir is None:
            return None
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", self.name)[:40]
        digest = hashlib.sha256(self.name.encode()).hexdigest()[:10]
        return Path(self.state_dir) / f"breaker_{safe}_{digest}.json"

    def _load(self) -> BreakerState:
        f = self._file
        if f is None:
            return self._mem
        try:
            return BreakerState.from_dict(json.loads(f.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return BreakerState()       # missing or damaged state → start closed (safe: calls are still checked)

    def _store(self, st: BreakerState) -> None:
        f = self._file
        if f is None:
            self._mem = st
        else:
            atomic_write_json(f, st.as_dict())

    def _locked(self):
        f = self._file
        if f is None:
            import contextlib
            return contextlib.nullcontext()
        return file_lock(f.with_suffix(".lock"))

    def _transition(self, st: BreakerState, new: str, info: dict) -> None:
        old, st.state = st.state, new
        if old != new and self.on_transition is not None:
            try:
                self.on_transition(self.name, old, new, info)
            except Exception:  # noqa: BLE001 — a reporting failure must not change the decision
                pass

    # ── protocol ──────────────────────────────────────────────────────────
    def state(self) -> str:
        st = self._load()
        if st.state == OPEN and self._elapsed(st) >= self.reset_timeout_s:
            return HALF_OPEN
        return st.state

    def snapshot(self) -> dict:
        st = self._load()
        return {**st.as_dict(), "effective_state": self.state(), "name": self.name}

    def _elapsed(self, st: BreakerState) -> float:
        now = self.clock()
        if now < st.opened_at:              # clock went backwards
            return self.reset_timeout_s
        return now - st.opened_at

    def before_call(self) -> None:
        """Raise BreakerOpen if the call must not be made now."""
        with self._locked():
            st = self._load()
            now = self.clock()
            if st.state == CLOSED:
                return
            if st.state == OPEN:
                elapsed = self._elapsed(st)
                if elapsed < self.reset_timeout_s:
                    raise BreakerOpen(self.name, self.reset_timeout_s - elapsed)
                st.probe_started = now
                self._transition(st, HALF_OPEN, {"after_s": round(elapsed, 1)})
                self._store(st)
                return
            # HALF_OPEN: one probe at a time; a probe that never reported back expires
            if now - st.probe_started < self.reset_timeout_s:
                raise BreakerOpen(self.name, self.reset_timeout_s - (now - st.probe_started))
            st.probe_started = now
            self._store(st)

    def record_success(self) -> None:
        with self._locked():
            st = self._load()
            if st.state == CLOSED and st.failures == 0:
                return
            was = st.state
            st.failures, st.last_error = 0, ""
            if was != CLOSED:
                self._transition(st, CLOSED, {"downtime_s": round(max(0.0, self.clock() - st.opened_at), 1)})
            self._store(st)

    def record_failure(self, error: str = "") -> None:
        with self._locked():
            st = self._load()
            st.last_error = str(error)[:300]
            if st.state == HALF_OPEN:
                st.opened_at = self.clock()
                st.trips += 1
                self._transition(st, OPEN, {"reason": "probe failed", "error": st.last_error})
            elif st.state == CLOSED:
                st.failures += 1
                if st.failures >= self.failure_threshold:
                    st.opened_at = self.clock()
                    st.trips += 1
                    self._transition(st, OPEN, {"failures": st.failures, "error": st.last_error})
            self._store(st)

    def call(self, fn: Callable[[], T], is_failure: Callable[[BaseException], bool] = lambda e: True) -> T:
        self.before_call()
        try:
            result = fn()
        except Exception as exc:
            if is_failure(exc):
                self.record_failure(f"{type(exc).__name__}: {exc}")
            raise
        self.record_success()
        return result
