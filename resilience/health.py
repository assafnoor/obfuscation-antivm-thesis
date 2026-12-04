"""
resilience/health.py — health checks of the analysis service (ЛР 6, ОДТ.3: контроль
безотказного функционирования, обнаружение и локализация отказов).

The ЛР 2 system learned about a failure only when an analysis failed. This module
checks every component the service depends on and reports one of three states,
with the reason, so monitoring (cron, systemd timer, Zabbix/Prometheus exec
check) sees a failure *before* an analyst does:

    ok        everything works as designed
    degraded  the service works, but with reduced redundancy or quality
              (a standby CAPE node is down, the active model failed verification
              and a fallback version would be used, the last backup is older
              than the RPO, interrupted jobs are waiting to be resumed)
    down      no verdict can be issued (audit log not writable / disk below the
              critical threshold, no verifiable model, no CAPE node reachable)

Exit codes follow the monitoring-plugin convention: 0 ok, 1 degraded, 2 down.

A change of the overall state is written to the audit log as
health_state_changed (severity: notice → ok, warning → degraded, critical → down),
so the ЛР 5 monitor and the collector see it. The last state is kept in
state/health.json to report only changes, not every probe.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from resilience.atomic import atomic_write_json

OK, DEGRADED, DOWN = "ok", "degraded", "down"
_RANK = {OK: 0, DEGRADED: 1, DOWN: 2}
EXIT = {OK: 0, DEGRADED: 1, DOWN: 2}
SEVERITY = {OK: "notice", DEGRADED: "warning", DOWN: "critical"}


@dataclass
class Component:
    name: str
    state: str
    detail: str
    critical: bool = True

    def as_dict(self) -> dict:
        return {"name": self.name, "state": self.state, "detail": self.detail, "critical": self.critical}


@dataclass
class HealthReport:
    components: List[Component] = field(default_factory=list)
    checked_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    duration_s: float = 0.0

    @property
    def state(self) -> str:
        worst = OK
        for c in self.components:
            s = c.state if c.critical or c.state != DOWN else DEGRADED    # non-critical can only degrade
            if _RANK[s] > _RANK[worst]:
                worst = s
        return worst

    def as_dict(self) -> dict:
        return {"state": self.state, "checked_utc": self.checked_utc, "duration_s": self.duration_s,
                "components": [c.as_dict() for c in self.components]}


# ─────────────────────────────────────────────
#  Individual checks
# ─────────────────────────────────────────────

def check_audit(audit_path: Optional[Path] = None) -> Component:
    from security.audit import AuditLogger
    log = AuditLogger(audit_path)
    d = log.path.parent
    try:
        d.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return Component("audit", DOWN, f"log directory unavailable: {exc}")
    if not os.access(d, os.W_OK) or (log.path.exists() and not os.access(log.path, os.W_OK)):
        return Component("audit", DOWN, f"{log.path} is not writable — every operation would be refused")
    free = shutil.disk_usage(d).free
    if free < log.min_free:
        return Component("audit", DOWN, f"free space {free // 2**20} MiB below critical {log.min_free // 2**20} MiB")
    if free < log.warn_free:
        return Component("audit", DEGRADED, f"free space {free // 2**20} MiB below warning {log.warn_free // 2**20} MiB")
    return Component("audit", OK, f"writable, {free // 2**20} MiB free")


def check_model(registry: Optional[Path] = None, legacy: Optional[Path] = None) -> Component:
    from resilience.model_registry import ModelRegistry
    from security.model_integrity import IntegrityError, verify_checkpoint
    reg = ModelRegistry(registry)
    if reg.exists():
        active, order = reg.candidates()
        failures = []
        for v in order:
            try:
                reg.verify(v)
            except (IntegrityError, OSError) as exc:
                failures.append(f"{v}: {str(exc)[:120]}")
                continue
            if v == active:
                return Component("model", OK, f"active {v} verified")
            if active is None:
                return Component("model", DEGRADED, f"active pointer missing/damaged; {v} would be loaded")
            return Component("model", DEGRADED, f"active {active} FAILED verification; fallback {v} would be "
                                                f"loaded ({'; '.join(failures)[:200]})")
        return Component("model", DOWN, "no verifiable model version: " + "; ".join(failures)[:300])
    legacy = Path(legacy or "checkpoints/best_model.pt")
    try:
        verify_checkpoint(legacy)
        return Component("model", OK, f"{legacy.name} verified (single file, no registry: no fallback)")
    except (IntegrityError, OSError) as exc:
        return Component("model", DOWN, f"{legacy.name}: {str(exc)[:200]}")


def check_cape(cluster=None) -> Component:
    from resilience.cape_failover import CapeCluster
    try:
        cluster = cluster or CapeCluster()
        nodes = cluster.node_status()
    except Exception as exc:  # noqa: BLE001 — misconfiguration is a finding, not a crash
        return Component("cape", DOWN, f"CAPE configuration error: {exc}")
    up = [n for n in nodes if n.get("reachable") and n.get("breaker") != "open"]
    detail = ", ".join(f"{n['node']}={'up' if n.get('reachable') else 'DOWN'}/breaker {n['breaker']}"
                       for n in nodes)
    if len(up) == len(nodes):
        return Component("cape", OK, detail)
    if up:
        return Component("cape", DEGRADED, "redundancy lost: " + detail)
    return Component("cape", DOWN, "no CAPE node reachable — binaries cannot be analysed: " + detail)


def check_backups(plan=None) -> Component:
    from resilience.backup import BackupPlan, status
    try:
        plan = plan or BackupPlan.from_env()
        st = status(plan)
    except Exception as exc:  # noqa: BLE001
        return Component("backups", DEGRADED, f"backup configuration error: {exc}", critical=False)
    if not st["backups"]:
        return Component("backups", DEGRADED, "no backups — data loss on a disk failure", critical=False)
    msg = f"latest {st['latest']} ({st['age_hours']} h old, RPO target {st['rpo_target_h']} h)"
    if not st["within_rpo"]:
        return Component("backups", DEGRADED, "RPO exceeded: " + msg, critical=False)
    if plan.mirror is not None and st.get("mirror_copies", 0) == 0:
        return Component("backups", DEGRADED, "no copy on the mirror medium: " + msg, critical=False)
    return Component("backups", OK, msg, critical=False)


def check_jobs(state_dir: Path, stale_after_s: float = 3600.0) -> Component:
    jobs = state_dir / "jobs"
    stale = []
    if jobs.is_dir():
        now = time.time()
        for f in jobs.glob("*.json"):
            try:
                doc = json.loads(f.read_text(encoding="utf-8"))
                if doc.get("status") == "running" and now - f.stat().st_mtime > stale_after_s:
                    stale.append(f.stem[:12])
            except (OSError, ValueError, AttributeError):
                continue
    if stale:
        return Component("jobs", DEGRADED, f"{len(stale)} interrupted analysis job(s) waiting to be resumed: "
                                           f"{', '.join(stale[:5])}", critical=False)
    return Component("jobs", OK, "no interrupted jobs", critical=False)


def check_storage(paths: List[Path], min_free_mb: int = 512) -> Component:
    low = []
    for p in paths:
        q = p if p.exists() else p.parent
        while not q.exists() and q != q.parent:
            q = q.parent
        free = shutil.disk_usage(q).free // 2**20
        if free < min_free_mb:
            low.append(f"{p}: {free} MiB")
    if low:
        return Component("storage", DEGRADED, "low free space: " + "; ".join(low), critical=False)
    return Component("storage", OK, f"≥ {min_free_mb} MiB free on all data paths", critical=False)


# ─────────────────────────────────────────────
#  Aggregate + state change reporting
# ─────────────────────────────────────────────

def run_health(*, state_dir: Optional[Path] = None, registry: Optional[Path] = None,
               legacy_model: Optional[Path] = None, cape: bool = True, cluster=None,
               backup_plan=None, audit_path: Optional[Path] = None) -> HealthReport:
    from config import STATE_DIR
    started = time.monotonic()
    state_dir = Path(state_dir or STATE_DIR)
    rep = HealthReport()
    rep.components.append(check_audit(audit_path))
    rep.components.append(check_model(registry, legacy_model))
    if cape:
        rep.components.append(check_cape(cluster))
    rep.components.append(check_backups(backup_plan))
    rep.components.append(check_jobs(state_dir))
    rep.components.append(check_storage([state_dir, Path(registry or "checkpoints")]))
    rep.duration_s = round(time.monotonic() - started, 3)
    return rep


def report_change(rep: HealthReport, state_dir: Path, audit=None, actor: str = "svc_pipeline",
                  role: str = "svc_pipeline") -> Optional[str]:
    """Write health_state_changed if the overall state differs from the last stored one."""
    f = Path(state_dir) / "health.json"
    try:
        prev = json.loads(f.read_text(encoding="utf-8")).get("state")
    except (OSError, ValueError, AttributeError):
        prev = None
    atomic_write_json(f, rep.as_dict())
    if prev == rep.state:
        return None
    if audit is not None:
        audit.write("health_state_changed", outcome="success" if rep.state == OK else "failure",
                    actor=actor, role=role, severity=SEVERITY[rep.state],
                    details={"from": prev, "to": rep.state,
                             "problems": [f"{c.name}: {c.detail}"[:200] for c in rep.components if c.state != OK]})
    return prev or "unknown"


def main(argv: Optional[list] = None) -> int:
    from config import STATE_DIR
    from security.access_control import AccessDenied, Principal, get_controller
    from security.audit import AuditError

    p = argparse.ArgumentParser(description="Health of the Anti-VM service (ЛР 6). Exit 0 ok / 1 degraded / 2 down")
    p.add_argument("--json", action="store_true")
    p.add_argument("--no-cape", action="store_true", help="skip CAPE probes (offline analysis host)")
    p.add_argument("--registry", default=None)
    p.add_argument("--state-dir", default=STATE_DIR)
    args = p.parse_args(argv)

    principal = Principal.from_env()
    ctl = get_controller()
    try:
        ctl.enforce(principal, "service_health", "read")
    except AccessDenied as exc:
        print(f"ACCESS DENIED: {exc}", file=sys.stderr)
        return 3
    except AuditError as exc:
        print(f"down: audit log unavailable: {exc}", file=sys.stderr)
        return EXIT[DOWN]
    rep = run_health(state_dir=Path(args.state_dir), registry=Path(args.registry) if args.registry else None,
                     cape=not args.no_cape)
    try:
        report_change(rep, Path(args.state_dir), ctl.audit, principal.user, principal.role_label)
    except AuditError as exc:
        print(f"warning: state change not recorded: {exc}", file=sys.stderr)
    if args.json:
        print(json.dumps(rep.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"{rep.state.upper()}  ({rep.duration_s}s)")
        for c in rep.components:
            print(f"  {c.state:<9} {c.name:<8} {c.detail}")
    return EXIT[rep.state]


if __name__ == "__main__":
    sys.exit(main())
