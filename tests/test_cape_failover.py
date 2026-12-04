"""
ЛР 6 — fault-tolerant CAPE access against a fake CAPE server with injected faults:
retries, failover to a standby node, circuit breaker, resubmission, partial results,
resumable job journal and its protection against tampering.
"""

import json

import pytest

from config import SANDBOX_ENVIRONMENTS
from resilience.cape_failover import CapeCluster, CapeUnavailable
from resilience.jobs import JobBusy, JobJournal
from resilience.retry import RetryPolicy
from fake_cape import FakeCape  # tests/fake_cape.py

ENVS = [e["name"] for e in SANDBOX_ENVIRONMENTS]
FAST = RetryPolicy(max_attempts=3, base_delay=0.01, max_delay=0.02, deadline_s=5)


@pytest.fixture
def reports(synthetic_samples):
    return synthetic_samples[0]["reports"]


@pytest.fixture
def sample(tmp_path, pe_bytes):
    p = tmp_path / "sample.exe"
    p.write_bytes(pe_bytes)
    return p


@pytest.fixture
def nodes(reports):
    started = []

    def make(n=2):
        for i in range(n):
            started.append(FakeCape(reports, name=f"cape-{i}"))
        return started
    yield make
    for s in started:
        s.stop()


def _cluster(urls, tmp_path, events=None, **kw):
    kw.setdefault("timeout_s", 10)
    return CapeCluster(urls, token="", state_dir=tmp_path / "state", retry=FAST, poll_interval=0.01,
                       on_event=(lambda e, d: events.append((e, d))) if events is not None else None, **kw)


def test_all_environments_on_a_healthy_node(nodes, sample, tmp_path):
    a, = nodes(1)
    out = _cluster([a.url], tmp_path).analyze(sample)
    assert sorted(out.reports) == sorted(ENVS) and not out.failures and out.retries == 0
    assert sum(a.submissions.values()) == 3


def test_transient_errors_are_retried(nodes, sample, tmp_path):
    a, = nodes(1)
    a.fail_next(2, status=503)                 # e.g. CAPE web service restarting
    a.reset_next(1, method="GET")              # connection drop while polling
    out = _cluster([a.url], tmp_path).analyze(sample)
    assert sorted(out.reports) == sorted(ENVS) and out.retries == 3
    assert sum(a.submissions.values()) == 3    # no duplicate sandbox runs


def test_dropped_post_is_not_blindly_repeated(nodes, sample, tmp_path):
    """The request may have created a task: retrying it would start a second sandbox run."""
    a, b = nodes(2)
    a.reset_next(1, method="POST")
    ev = []
    out = _cluster([a.url, b.url], tmp_path, ev).analyze(sample)
    assert sorted(out.reports) == sorted(ENVS)
    assert a.count("/tasks/create/file") == 3 and b.count("/tasks/create/file") == 1   # one went to standby
    assert [e for e, _ in ev].count("cape_failover") == 1


def test_failover_to_standby_and_breaker(nodes, sample, tmp_path):
    a, b = nodes(2)
    a.stop()                                   # primary node down
    ev = []
    c = _cluster([a.url, b.url], tmp_path, ev)
    out = c.analyze(sample)
    assert sorted(out.reports) == sorted(ENVS) and set(out.nodes.values()) == {b.url}
    names = [e for e, _ in ev]
    assert names.count("circuit_opened") == 1 and names.count("cape_failover") == 3
    # the next analysis does not even try the primary (breaker open, shared state)
    ev.clear()
    _cluster([a.url, b.url], tmp_path, ev).analyze(sample)
    assert [e for e, _ in ev].count("circuit_opened") == 0


def test_failed_environment_is_resubmitted_then_reported_as_partial(nodes, sample, tmp_path):
    a, = nodes(1)
    a.env_failures = {"env_hardened": 1}       # first run crashes in the sandbox, retry succeeds
    out = _cluster([a.url], tmp_path).analyze(sample)
    assert "env_hardened" in out.reports and out.resubmissions == 1
    a.env_failures = {"env_hardened": 5}       # broken VM image: fails every time
    ev = []
    out = _cluster([a.url], tmp_path, ev).analyze(sample)
    assert sorted(out.reports) == ["env_baremetal_mimic", "env_vanilla"]
    assert "env_hardened" in out.failures and "failed_analysis" in out.failures["env_hardened"]
    assert ("environment_failed" in [e for e, _ in ev]) and any("env_hardened" in w for w in out.warnings)


def test_no_node_means_no_verdict(nodes, sample, tmp_path):
    a, b = nodes(2)
    a.stop()
    b.stop()
    with pytest.raises(CapeUnavailable) as ei:
        _cluster([a.url, b.url], tmp_path).analyze(sample)
    assert set(ei.value.failures) == set(ENVS)


def test_minimum_environments(nodes, sample, tmp_path):
    a, = nodes(1)
    a.env_failures = {"env_hardened": 9, "env_baremetal_mimic": 9}
    assert len(_cluster([a.url], tmp_path).analyze(sample).reports) == 1
    with pytest.raises(CapeUnavailable):
        _cluster([a.url], tmp_path, min_environments=2).analyze(sample)


def test_polling_is_parallel_with_one_deadline(nodes, sample, tmp_path):
    a, = nodes(1)
    a.polls_before_ready = 10**9               # tasks never finish
    with pytest.raises(CapeUnavailable, match="0 of 3"):
        _cluster([a.url], tmp_path, timeout_s=0.5).analyze(sample)
    # three environments polled in one loop: about three status requests per round, not 3× the timeout
    assert a.count("/tasks/view/") >= 3


# ── job journal: resume after a crash ─────────────────────────────────────

def _journal(tmp_path, *urls):
    return JobJournal(tmp_path / "state" / "jobs", allowed_endpoints=urls)


def test_crash_after_submission_resumes_without_resubmitting(nodes, sample, tmp_path, monkeypatch):
    a, = nodes(1)
    j = _journal(tmp_path, a.url)
    c = _cluster([a.url], tmp_path)
    monkeypatch.setattr(c, "_poll_all", lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):     # process killed while waiting for the sandbox
        c.analyze(sample, journal=j)
    assert sum(a.submissions.values()) == 3
    out = _cluster([a.url], tmp_path).analyze(sample, journal=j)
    assert sorted(out.reports) == sorted(ENVS) and sorted(out.resumed) == sorted(ENVS)
    assert sum(a.submissions.values()) == 3    # nothing was sent to the sandbox again


def test_cached_reports_are_reused_and_dropped_on_completion(nodes, sample, tmp_path):
    a, = nodes(1)
    j = _journal(tmp_path, a.url)
    c = _cluster([a.url], tmp_path)
    sha = __import__("hashlib").sha256(sample.read_bytes()).hexdigest()
    c.analyze(sample, journal=j)               # all reported, job still open (no verdict yet)
    assert all(j.cached_report(sha, e) for e in ENVS)
    a.stop()                                   # node gone — the cache is enough
    out = _cluster([a.url], tmp_path).analyze(sample, journal=j)
    assert sorted(out.resumed) == sorted(ENVS)
    j.close(sha, ok=True)
    assert not any(j.cached_report(sha, e) for e in ENVS) and j.load(sha).status == "completed"


def test_tampered_journal_cannot_redirect_the_client(nodes, sample, tmp_path, monkeypatch):
    """A journal entry pointing to a foreign host is ignored — the token never goes there."""
    a, evil = nodes(2)
    j = _journal(tmp_path, a.url)              # only node a is configured
    c = _cluster([a.url], tmp_path)
    monkeypatch.setattr(c, "_poll_all", lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        c.analyze(sample, journal=j)
    sha = __import__("hashlib").sha256(sample.read_bytes()).hexdigest()
    f = j._file(sha)
    doc = json.loads(f.read_text())
    for t in doc["envs"].values():
        t["endpoint"] = evil.url
    doc["envs"]["../../etc"] = {"state": "submitted", "endpoint": a.url, "task_id": 1}
    doc["envs"]["env_vanilla"]["task_id"] = "1; DROP"
    f.write_text(json.dumps(doc))
    evil.requests.clear()
    out = _cluster([a.url], tmp_path).analyze(sample, journal=j)
    assert sorted(out.reports) == sorted(ENVS) and evil.requests == []


def test_concurrent_analysis_of_the_same_sample_is_refused(tmp_path):
    j = _journal(tmp_path)
    sha = "a" * 64
    with j.exclusive(sha):
        with pytest.raises(JobBusy):
            with j.exclusive(sha):
                pass
    with pytest.raises(ValueError):
        j.load("../../etc/passwd")


def test_node_status_for_health(nodes, tmp_path):
    a, b = nodes(2)
    b.stop()
    st = _cluster([a.url, b.url], tmp_path).node_status()
    assert [s["reachable"] for s in st] == [True, False]
