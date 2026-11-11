#!/usr/bin/env python3
"""
Quality gate 4 — SCA (ЛР 3, Таблица 11).

Runs pip-audit against the installed environment and fails on any known
vulnerability that is not covered by an active entry in
security/accepted_risks.txt (the exceptions register). Expired exceptions
are reported and NOT applied.

Usage:  python scripts/pip_audit_gate.py [--registry security/accepted_risks.txt] [-- extra pip-audit args]
"""

import argparse
import datetime as dt
import re
import subprocess  # nosec B404 — fixed argument list, no shell
import sys
from pathlib import Path

ID_RE = re.compile(r"^(GHSA-[\w-]+|PYSEC-\d{4}-\d+|CVE-\d{4}-\d+|OSV-[\w-]+)$")


def load_registry(path: Path, today: dt.date):
    active, problems = [], []
    if not path.exists():
        return active, problems
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) != 4 or not all(parts):
            problems.append(f"line {lineno}: expected 'ID | YYYY-MM-DD | owner | reason'")
            continue
        vuln_id, expires, owner, reason = parts
        if not ID_RE.match(vuln_id):
            problems.append(f"line {lineno}: unrecognised vulnerability id {vuln_id!r}")
            continue
        try:
            exp = dt.date.fromisoformat(expires)
        except ValueError:
            problems.append(f"line {lineno}: bad date {expires!r}")
            continue
        if exp < today:
            print(f"[gate] exception {vuln_id} expired on {exp} (owner {owner}) — NOT applied")
            continue
        print(f"[gate] accepted risk {vuln_id} until {exp} (owner {owner}): {reason}")
        active.append(vuln_id)
    return active, problems


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--registry", type=Path, default=Path("security/accepted_risks.txt"))
    p.add_argument("extra", nargs="*", help="additional pip-audit arguments")
    args = p.parse_args()

    active, problems = load_registry(args.registry, dt.date.today())
    if problems:
        print("[gate] malformed exceptions register:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 2

    cmd = [sys.executable, "-m", "pip_audit", "--progress-spinner", "off", "--desc", "on"]
    for vuln_id in active:
        cmd += ["--ignore-vuln", vuln_id]
    cmd += args.extra
    print("[gate] " + " ".join(cmd))
    return subprocess.call(cmd)  # nosec B603 — no shell, arguments built above


if __name__ == "__main__":
    sys.exit(main())
