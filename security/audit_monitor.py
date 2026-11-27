"""
security/audit_monitor.py — monitoring and analysis of the audit log (ЛР 5, РСБ.5, РСБ.8).

scan   — incremental pass over all segments since the last processed record:
         1) the chain is verified first (hash/HMAC, anchors, replica when configured);
            a failed check is itself a critical alert;
         2) rules from security/policy/audit_rules.json are evaluated
            ("match" — every matching event, "threshold" — N events in a sliding
            window per group, optional "outside_hours");
         3) every alert is written to a separate chained journal (alerts.jsonl,
            event alert_raised, severity from the rule) and forwarded to the
            collector like any record; the state (last seq, open windows) is kept
            in a state file, so repeated scans do not repeat alerts.
report — what an auditor needs for РСБ.8: totals by event/category/severity/outcome,
         activity per user, the timeline of one user (with correlation ids that link
         access decisions to the analysis they belong to) and the alerts of the period.

CLI (auditor role, ЛР 3 matrix: audit_logs → read):
    ANTIVM_ROLE=auditor python -m security.audit_monitor scan   [LOG] [--anchors DIR --anchor-pub PEM] [--replica FILE]
    ANTIVM_ROLE=auditor python -m security.audit_monitor report [LOG] [--actor NAME] [--since ISO] [--until ISO] [--json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from security.audit import (DEFAULT_AUDIT_PATH, ENV_AUDIT_LOG, AuditError, AuditLogger, VerifyResult,
                            _parse_ts, iter_records, keys_from_env, verify_chain)
from security.audit_events import CATALOGUE, CATEGORIES, SEVERITY, SEVERITY_NAME

DEFAULT_RULES = Path(__file__).parent / "policy" / "audit_rules.json"
RULE_TYPES = ("match", "threshold")


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    type: str
    events: tuple
    severity: str
    response: str = ""
    group_by: Optional[str] = None
    count: int = 1
    window_s: int = 0
    where: tuple = ()
    outside_hours: Optional[tuple] = None
    tz_offset_h: int = 0

    def matches(self, rec: dict) -> bool:
        if rec.get("event") not in self.events:
            return False
        for path, expected in self.where:
            if _get(rec, path) != expected:
                return False
        if self.outside_hours is not None:
            dt = _parse_ts(rec.get("ts", ""))
            if dt is None:
                return True
            hour = (dt + timedelta(hours=self.tz_offset_h)).hour
            start, end = self.outside_hours
            if start <= hour < end:
                return False
        return True


def _get(rec: dict, dotted: str) -> Any:
    cur: Any = rec
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def load_rules(path: Path | str = DEFAULT_RULES) -> List[Rule]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if doc.get("version") != 1:
        raise RuleError("unsupported rules version")
    rules, seen = [], set()
    for raw in doc.get("rules", []):
        rid = str(raw.get("id", ""))
        if not rid or rid in seen:
            raise RuleError(f"rule id {rid!r} missing or duplicated")
        seen.add(rid)
        rtype = raw.get("type")
        if rtype not in RULE_TYPES:
            raise RuleError(f"{rid}: unknown type {rtype!r}")
        events = tuple(raw.get("events") or ([raw["event"]] if raw.get("event") else []))
        if not events:
            raise RuleError(f"{rid}: no events")
        unknown = [e for e in events if e not in CATALOGUE]
        if unknown:
            raise RuleError(f"{rid}: events not in the catalogue: {unknown}")
        sev = raw.get("severity")
        if sev not in SEVERITY:
            raise RuleError(f"{rid}: unknown severity {sev!r}")
        count, window = int(raw.get("count", 1)), int(raw.get("window_s", 0))
        if rtype == "threshold" and (count < 2 or window <= 0 or not raw.get("group_by")):
            raise RuleError(f"{rid}: threshold rules need group_by, count >= 2 and window_s > 0")
        oh = raw.get("outside_hours")
        if oh is not None and (len(oh) != 2 or not 0 <= oh[0] < oh[1] <= 24):
            raise RuleError(f"{rid}: outside_hours must be [start, end) within 0..24")
        rules.append(Rule(id=rid, title=str(raw.get("title", rid)), type=rtype, events=events, severity=sev,
                          response=str(raw.get("response", "")), group_by=raw.get("group_by"),
                          count=count, window_s=window, where=tuple(sorted((raw.get("where") or {}).items())),
                          outside_hours=tuple(oh) if oh else None, tz_offset_h=int(raw.get("tz_offset_h", 0))))
    return rules


@dataclass
class Alert:
    rule: str
    title: str
    severity: str
    group: Optional[str]
    count: int
    first_ts: str
    last_ts: str
    evidence: List[int]
    response: str = ""

    def as_details(self) -> dict:
        d = asdict(self)
        d["evidence"] = d["evidence"][:50]
        return d


@dataclass
class MonitorState:
    log_id: Optional[str] = None
    last_seq: int = 0
    windows: Dict[str, Dict[str, List[list]]] = field(default_factory=dict)       # rule → group → [[t, seq]]
    suppressed: Dict[str, Dict[str, float]] = field(default_factory=dict)         # rule → group → until

    @classmethod
    def load(cls, path: Optional[Path]) -> "MonitorState":
        if path is None or not path.exists():
            return cls()
        d = json.loads(path.read_text(encoding="utf-8"))
        return cls(d.get("log_id"), int(d.get("last_seq", 0)), d.get("windows", {}), d.get("suppressed", {}))

    def save(self, path: Optional[Path]) -> None:
        if path is None:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(asdict(self), ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)


class Monitor:
    def __init__(self, rules: List[Rule], state: Optional[MonitorState] = None):
        self.rules = rules
        self.state = state or MonitorState()

    def feed(self, records: Iterable[dict]) -> List[Alert]:
        alerts: List[Alert] = []
        for rec in records:
            seq = rec.get("seq")
            if not isinstance(seq, int) or seq <= self.state.last_seq:
                continue
            log_id = rec.get("log_id")
            if self.state.log_id is None:
                self.state.log_id = log_id
            self.state.last_seq = seq
            if rec.get("event") == "alert_raised":
                continue
            dt = _parse_ts(rec.get("ts", ""))
            t = dt.timestamp() if dt else 0.0
            for rule in self.rules:
                if not rule.matches(rec):
                    continue
                if rule.type == "match":
                    alerts.append(Alert(rule.id, rule.title, rule.severity, _group(rec, rule), 1,
                                        rec.get("ts", ""), rec.get("ts", ""), [seq], rule.response))
                    continue
                group = _group(rec, rule) or "-"
                win = self.state.windows.setdefault(rule.id, {}).setdefault(group, [])
                win.append([t, seq, rec.get("ts", "")])
                win[:] = [w for w in win if w[0] >= t - rule.window_s]
                until = self.state.suppressed.setdefault(rule.id, {}).get(group, 0.0)
                if len(win) >= rule.count and t >= until:
                    alerts.append(Alert(rule.id, rule.title, rule.severity, group, len(win),
                                        win[0][2], win[-1][2], [w[1] for w in win], rule.response))
                    # one alert per window; a new series after the window raises a new alert
                    self.state.suppressed[rule.id][group] = t + rule.window_s
                    win.clear()
        return alerts


def _group(rec: dict, rule: Rule) -> Optional[str]:
    if not rule.group_by:
        return rec.get("actor") or None
    v = _get(rec, rule.group_by)
    return None if v is None else str(v)


# ─────────────────────────────────────────────
#  scan
# ─────────────────────────────────────────────

def run_scan(log_path: Path | str, *, rules_path: Path | str = DEFAULT_RULES,
             state_path: Optional[Path | str] = None, alerts_path: Optional[Path | str] = None,
             keys=None, anchor_dir=None, anchor_pub=None, replica=None, verify: bool = True,
             alert_logger: Optional[AuditLogger] = None) -> tuple:
    log_path = Path(log_path)
    state_file = Path(state_path) if state_path else log_path.with_name("monitor.state.json")
    alerts_file = Path(alerts_path) if alerts_path else log_path.with_name("alerts.jsonl")
    rules = load_rules(rules_path)
    state = MonitorState.load(state_file)
    alerts: List[Alert] = []

    vres: Optional[VerifyResult] = None
    if verify:
        vres = verify_chain(log_path, keys=keys, anchor_dir=anchor_dir, anchor_pub=anchor_pub, replica=replica)
        if not vres.ok:
            now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
            alerts.append(Alert("R8", "Нарушение целостности журнала аудита", "critical", None, 1, now, now, [],
                                f"Проверка не пройдена: {vres.message}"))

    monitor = Monitor(rules, state)
    first_log_id = None
    records = []
    for _seg, _ln, rec in iter_records(log_path):
        first_log_id = first_log_id or rec.get("log_id")
        records.append(rec)
    if state.log_id and first_log_id and state.log_id != first_log_id:
        # a different log (replaced or a new deployment): start over and say so
        monitor.state = MonitorState()
        now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        alerts.append(Alert("R8", "Журнал заменён: другой log_id", "critical", None, 1, now, now, [],
                            f"Ожидался {state.log_id}, найден {first_log_id}"))
    elif state.last_seq and records and records[-1].get("seq", 0) < state.last_seq:
        now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        alerts.append(Alert("R8", "Журнал стал короче, чем при прошлой проверке", "critical", None, 1, now, now,
                            [], f"Ранее обработано до seq {state.last_seq}, сейчас последняя запись "
                                f"seq {records[-1].get('seq')}"))
        monitor.state.last_seq = records[-1].get("seq", 0)
    alerts.extend(monitor.feed(records))

    if alerts:
        log = alert_logger or AuditLogger(alerts_file, keys=keys, anchor_signer=None)
        for a in alerts:
            log.write("alert_raised", outcome="alert", actor="svc_audit_monitor", role="auditor",
                      details=a.as_details(), severity=a.severity)
    monitor.state.save(state_file)
    return alerts, vres


# ─────────────────────────────────────────────
#  report (РСБ.8)
# ─────────────────────────────────────────────

def _in_period(rec: dict, since: Optional[datetime], until: Optional[datetime]) -> bool:
    if since is None and until is None:
        return True
    dt = _parse_ts(rec.get("ts", ""))
    if dt is None:
        return False
    return (since is None or dt >= since) and (until is None or dt < until)


def build_report(log_path: Path | str, *, actor: Optional[str] = None, since: Optional[str] = None,
                 until: Optional[str] = None, alerts_path: Optional[Path | str] = None,
                 verify_result: Optional[VerifyResult] = None, timeline_limit: int = 500) -> dict:
    s = _parse_ts(since) if since else None
    u = _parse_ts(until) if until else None
    by_event, by_cat, by_sev, by_outcome = Counter(), Counter(), Counter(), Counter()
    users: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"records": 0, "denied": 0, "failures": 0,
                                                            "first": None, "last": None, "roles": set()})
    timeline, total = [], 0
    for _seg, _ln, rec in iter_records(log_path):
        if not _in_period(rec, s, u):
            continue
        total += 1
        ev = rec.get("event", "?")
        by_event[ev] += 1
        by_cat[rec.get("cat") or (CATALOGUE[ev].category if ev in CATALOGUE else "?")] += 1
        sev = rec.get("sev", CATALOGUE[ev].severity_code if ev in CATALOGUE else 6)
        by_sev[SEVERITY_NAME.get(sev, str(sev))] += 1
        by_outcome[rec.get("outcome", "?")] += 1
        who = rec.get("actor") or "-"
        u_ = users[who]
        u_["records"] += 1
        u_["denied"] += rec.get("outcome") == "denied"
        u_["failures"] += rec.get("outcome") == "failure"
        u_["first"] = u_["first"] or rec.get("ts")
        u_["last"] = rec.get("ts")
        if rec.get("role"):
            u_["roles"].add(rec["role"])
        if actor is not None and who == actor and len(timeline) < timeline_limit:
            d = rec.get("details") or {}
            timeline.append({"seq": rec.get("seq"), "ts": rec.get("ts"), "event": ev,
                             "outcome": rec.get("outcome"), "role": rec.get("role"), "cid": rec.get("cid"),
                             "object": d.get("resource") or d.get("checkpoint") or d.get("file")
                             or (d.get("sha256") or "")[:16] or d.get("log") or "",
                             "action": d.get("action", ""), "reason": d.get("reason", "")})
    # records of other subjects that share a correlation id with the selected user's actions
    related = []
    if actor is not None:
        cids = {t["cid"] for t in timeline if t.get("cid")}
        if cids:
            for _seg, _ln, rec in iter_records(log_path):
                if rec.get("cid") in cids and (rec.get("actor") or "-") != actor and _in_period(rec, s, u):
                    related.append({"seq": rec.get("seq"), "ts": rec.get("ts"), "event": rec.get("event"),
                                    "actor": rec.get("actor"), "cid": rec.get("cid")})
    alerts = []
    ap = Path(alerts_path) if alerts_path else Path(log_path).with_name("alerts.jsonl")
    if ap.exists():
        for _seg, _ln, rec in iter_records(ap):
            if rec.get("event") == "alert_raised" and _in_period(rec, s, u):
                d = rec.get("details") or {}
                if actor is None or d.get("group") == actor or not d.get("group"):
                    alerts.append({"ts": rec.get("ts"), "rule": d.get("rule"), "severity": d.get("severity"),
                                   "title": d.get("title"), "group": d.get("group"), "count": d.get("count"),
                                   "evidence": d.get("evidence", [])[:10]})
    return {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "log": str(log_path), "period": {"since": since, "until": until}, "actor": actor,
        "integrity": verify_result.as_dict() if verify_result else None,
        "total": total,
        "by_event": dict(by_event.most_common()), "by_category": dict(by_cat.most_common()),
        "by_severity": dict(sorted(by_sev.items(), key=lambda kv: SEVERITY.get(kv[0], 9))),
        "by_outcome": dict(by_outcome.most_common()),
        "users": {k: {**v, "roles": sorted(v["roles"])} for k, v in sorted(users.items())},
        "timeline": timeline, "related": related[:timeline_limit], "alerts": alerts,
    }


def render_markdown(r: dict) -> str:
    lines = ["# Отчёт по журналу аудита", "",
             f"Журнал: `{r['log']}`  ",
             f"Период: {r['period']['since'] or 'начало'} — {r['period']['until'] or 'сейчас'}  ",
             f"Сформирован: {r['generated']}", ""]
    if r["integrity"]:
        i = r["integrity"]
        lines += ["## Целостность", "", f"**{'Пройдена' if i['ok'] else 'НЕ ПРОЙДЕНА'}** — {i['message']}", ""]
        lines += [f"* {w}" for w in i["warnings"]] + ([""] if i["warnings"] else [])
    lines += ["## Сводка", "", f"Всего записей: {r['total']}", "", "| Категория | Записей |", "|---|---|"]
    lines += [f"| {CATEGORIES.get(k, (k,))[0]} | {v} |" for k, v in r["by_category"].items()]
    lines += ["", "| Важность (RFC 5424) | Записей |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in r["by_severity"].items()]
    lines += ["", "| Событие | Записей |", "|---|---|"] + [f"| `{k}` | {v} |" for k, v in r["by_event"].items()]
    lines += ["", "## Активность субъектов (РСБ.8)", "",
              "| Субъект | Роли | Записей | Отказов | Сбоев | Первая | Последняя |", "|---|---|---|---|---|---|---|"]
    for name, u in r["users"].items():
        lines.append(f"| {name} | {', '.join(u['roles'])} | {u['records']} | {u['denied']} | {u['failures']} "
                     f"| {u['first']} | {u['last']} |")
    if r["actor"] is not None:
        lines += ["", f"## Действия субъекта `{r['actor']}`", "",
                  "| seq | Время (UTC) | Событие | Результат | Объект | Действие | Корреляция |", "|---|---|---|---|---|---|---|"]
        lines += [f"| {t['seq']} | {t['ts']} | `{t['event']}` | {t['outcome']} | {t['object']} | {t['action']} "
                  f"| {t['cid'] or ''} |" for t in r["timeline"]]
        if r["related"]:
            lines += ["", "Связанные записи других субъектов (тот же идентификатор корреляции):", "",
                      "| seq | Время | Событие | Субъект | Корреляция |", "|---|---|---|---|---|"]
            lines += [f"| {x['seq']} | {x['ts']} | `{x['event']}` | {x['actor']} | {x['cid']} |" for x in r["related"]]
    lines += ["", "## Оповещения", ""]
    if r["alerts"]:
        lines += ["| Время | Правило | Важность | Описание | Группа | Событий |", "|---|---|---|---|---|---|"]
        lines += [f"| {a['ts']} | {a['rule']} | {a['severity']} | {a['title']} | {a['group'] or ''} | {a['count']} |"
                  for a in r["alerts"]]
    else:
        lines.append("Оповещений за период нет.")
    return "\n".join(lines) + "\n"


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

def main(argv: Optional[list] = None) -> int:
    from security.access_control import AccessDenied, Principal, get_controller

    default_log = os.getenv(ENV_AUDIT_LOG, "") or DEFAULT_AUDIT_PATH
    ap = argparse.ArgumentParser(description="Audit monitoring and reports (ЛР 5)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan")
    sc.add_argument("path", nargs="?", default=default_log)
    sc.add_argument("--rules", default=str(DEFAULT_RULES))
    sc.add_argument("--state")
    sc.add_argument("--alerts")
    sc.add_argument("--anchors", default=os.getenv("ANTIVM_AUDIT_ANCHOR_DIR") or None)
    sc.add_argument("--anchor-pub", default=os.getenv("ANTIVM_AUDIT_ANCHOR_PUB") or None)
    sc.add_argument("--replica")
    sc.add_argument("--no-verify", action="store_true")
    rp = sub.add_parser("report")
    rp.add_argument("path", nargs="?", default=default_log)
    rp.add_argument("--actor")
    rp.add_argument("--since")
    rp.add_argument("--until")
    rp.add_argument("--alerts")
    rp.add_argument("--json", action="store_true")
    rp.add_argument("--out")
    args = ap.parse_args(argv)

    principal = Principal.from_env()
    try:
        get_controller().enforce(principal, "audit_logs", "read")
    except AccessDenied as exc:
        print(f"ACCESS DENIED: {exc}", file=sys.stderr)
        return 3
    try:
        keys = keys_from_env()
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: audit key unavailable: {exc}", file=sys.stderr)
        return 4

    if args.cmd == "scan":
        try:
            alerts, vres = run_scan(args.path, rules_path=args.rules, state_path=args.state,
                                    alerts_path=args.alerts, keys=keys, anchor_dir=args.anchors,
                                    anchor_pub=args.anchor_pub, replica=args.replica, verify=not args.no_verify)
        except (AuditError, RuleError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 4
        if vres is not None:
            print(("integrity OK: " if vres.ok else "INTEGRITY FAILURE: ") + vres.message)
        for a in alerts:
            print(f"[{a.severity.upper()}] {a.rule} {a.title} — group={a.group} count={a.count} "
                  f"evidence={a.evidence[:10]}")
        print(f"{len(alerts)} alert(s)")
        return 2 if any(SEVERITY[a.severity] <= SEVERITY["critical"] for a in alerts) else (1 if alerts else 0)

    vres = verify_chain(args.path, keys=keys)
    rep = build_report(args.path, actor=args.actor, since=args.since, until=args.until,
                       alerts_path=args.alerts, verify_result=vres)
    out = json.dumps(rep, indent=2, ensure_ascii=False) if args.json else render_markdown(rep)
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
        print(f"report written to {args.out}")
    else:
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
