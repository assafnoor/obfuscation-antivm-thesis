"""
security/access_control.py — matrix of access control from ЛР 3.

Hybrid model: RBAC rules (role → resource → action) loaded from
security/policy/runtime_policy.csv, with ABAC conditions П-1…П-8 attached to
individual rules. Decision procedure (PDP):

    1. the subject must have at least one role, all roles must be known;
    2. static separation of duties: incompatible roles on one account → deny;
    3. a rule without a condition for (role, resource, action) → allow;
    4. a rule with a condition → allow only if the condition holds for the
       given context;
    5. otherwise deny (deny by default).

Callers (PEP) use `enforce()`, which raises AccessDenied and writes every
decision to the audit log. Entry points that act on behalf of a person read
the subject from the environment:

    ANTIVM_ROLE   role, or comma-separated roles (e.g. "analyst")
    ANTIVM_USER   user name (default: OS user)
    ANTIVM_GROUP  working group, used by condition П-1 (own_group)

In a deployment with a web API these values come from the authenticated
session instead; the controller itself does not change.
"""

from __future__ import annotations

import getpass
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, FrozenSet, List, Mapping, Optional, Tuple

DEFAULT_POLICY = Path(__file__).parent / "policy" / "runtime_policy.csv"

ROLES: FrozenSet[str] = frozenset({
    "analyst", "ml_engineer", "administrator", "auditor",       # people
    "svc_pipeline", "svc_cape",                                  # service accounts
    "developer", "security_officer",                             # development roles (SoD only)
})
RESOURCES: FrozenSet[str] = frozenset({
    "samples", "analysis_tasks", "cape_reports", "verdicts", "retrain_queue",
    "datasets", "model_checkpoints", "configuration", "accounts_roles", "audit_logs",
    "backups", "service_health",                                 # ЛР 6
})
ACTIONS: FrozenSet[str] = frozenset({
    "read", "create", "update", "delete", "execute", "approve", "append", "read_hash",
})


@dataclass(frozen=True)
class Principal:
    user: str
    roles: Tuple[str, ...]
    group: Optional[str] = None

    @classmethod
    def from_env(cls) -> "Principal":
        raw = os.getenv("ANTIVM_ROLE", "")
        roles = tuple(r.strip() for r in raw.split(",") if r.strip())
        user = os.getenv("ANTIVM_USER", "").strip()
        if not user:
            try:
                user = getpass.getuser()
            except Exception:  # noqa: BLE001 — no login name in some containers
                user = "unknown"
        group = os.getenv("ANTIVM_GROUP", "").strip() or None
        return cls(user=user, roles=roles, group=group)

    @property
    def role_label(self) -> str:
        return ",".join(self.roles)


SERVICE_PIPELINE = Principal(user="svc_pipeline", roles=("svc_pipeline",))
SERVICE_CAPE = Principal(user="svc_cape", roles=("svc_cape",))


# ─────────────────────────────────────────────
#  ABAC conditions (ЛР 3, Таблица 4)
# ─────────────────────────────────────────────

Condition = Callable[[Principal, Mapping], bool]

CONDITIONS: Dict[str, Condition] = {
    # П-1: object owned by the subject, or by the subject's working group
    "own_group": lambda p, c: (
        (bool(c.get("owner")) and c.get("owner") == p.user)
        or (p.group is not None and c.get("owner_group") == p.group)
    ),
    # П-3: administrative action from the management network with MFA
    "mgmt_network_mfa": lambda p, c: c.get("from_mgmt_network") is True and c.get("mfa") is True,
    # П-4: checkpoint verified against its manifest (and signature when required)
    "integrity_verified": lambda p, c: c.get("integrity_verified") is True,
    # П-5: retention period over and no open incident linked to the sample
    "retention_expired_no_incident": lambda p, c: c.get("retention_expired") is True and c.get("open_incident") is False,
    # П-6: the approver is not the author of the labelling
    "author_differs": lambda p, c: bool(c.get("author")) and c.get("author") != p.user,
    # П-7: CAPE runs a sample only for a task signed by the pipeline service
    "signed_job": lambda p, c: c.get("job_signature_valid") is True,
}


class PolicyError(ValueError):
    """The policy file is malformed — refuse to start rather than guess."""


class AccessDenied(PermissionError):
    pass


@dataclass(frozen=True)
class Rule:
    role: str
    resource: str
    action: str
    condition: Optional[str] = None


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    rule: Optional[Rule] = None


@dataclass
class Policy:
    rules: List[Rule] = field(default_factory=list)
    sod: List[FrozenSet[str]] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path | str = DEFAULT_POLICY) -> "Policy":
        policy = cls()
        for lineno, raw in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = [x.strip() for x in line.split(",")]
            kind = parts[0]
            if kind == "p" and len(parts) in (4, 5):
                role, resource, action = parts[1:4]
                cond = parts[4] if len(parts) == 5 and parts[4] else None
                if role not in ROLES:
                    raise PolicyError(f"line {lineno}: unknown role {role!r}")
                if resource not in RESOURCES:
                    raise PolicyError(f"line {lineno}: unknown resource {resource!r}")
                if action not in ACTIONS:
                    raise PolicyError(f"line {lineno}: unknown action {action!r}")
                if cond is not None and cond not in CONDITIONS:
                    raise PolicyError(f"line {lineno}: unknown condition {cond!r}")
                policy.rules.append(Rule(role, resource, action, cond))
            elif kind == "sod" and len(parts) == 3:
                a, b = parts[1], parts[2]
                if a not in ROLES or b not in ROLES:
                    raise PolicyError(f"line {lineno}: unknown role in SoD rule")
                policy.sod.append(frozenset({a, b}))
            else:
                raise PolicyError(f"line {lineno}: cannot parse {raw.strip()!r}")
        return policy


class AccessController:
    def __init__(self, policy: Optional[Policy] = None, audit=None):
        self.policy = policy or Policy.load()
        self.audit = audit

    def decide(self, principal: Principal, resource: str, action: str,
               context: Optional[Mapping] = None) -> Decision:
        ctx = context or {}
        if not principal.roles:
            return Decision(False, "no role assigned (set ANTIVM_ROLE)")
        unknown = [r for r in principal.roles if r not in ROLES]
        if unknown:
            return Decision(False, f"unknown role(s): {', '.join(unknown)}")
        held = set(principal.roles)
        for pair in self.policy.sod:
            if pair <= held:
                return Decision(False, f"separation of duties: roles {' + '.join(sorted(pair))} must not be combined")

        candidates = [r for r in self.policy.rules
                      if r.role in held and r.resource == resource and r.action == action]
        for rule in candidates:
            if rule.condition is None:
                return Decision(True, "allowed by role", rule)
        for rule in candidates:
            if CONDITIONS[rule.condition](principal, ctx):
                return Decision(True, f"allowed by role, condition {rule.condition} satisfied", rule)
        if candidates:
            conds = ", ".join(sorted({r.condition for r in candidates if r.condition}))
            return Decision(False, f"condition not satisfied: {conds}")
        return Decision(False, "no rule grants this action (deny by default)")

    def is_allowed(self, principal: Principal, resource: str, action: str,
                   context: Optional[Mapping] = None) -> bool:
        return self.decide(principal, resource, action, context).allowed

    def enforce(self, principal: Principal, resource: str, action: str,
                context: Optional[Mapping] = None) -> Decision:
        decision = self.decide(principal, resource, action, context)
        if self.audit is not None:
            self.audit.record(
                "access_granted" if decision.allowed else "access_denied",
                outcome="success" if decision.allowed else "denied",
                actor=principal.user, role=principal.role_label,
                resource=resource, action=action, reason=decision.reason,
            )
        if not decision.allowed:
            raise AccessDenied(
                f"{principal.user} [{principal.role_label or 'no role'}] may not "
                f"{action} {resource}: {decision.reason}"
            )
        return decision


_controller: Optional[AccessController] = None


def get_controller() -> AccessController:
    """Process-wide controller that also writes decisions to the default audit log."""
    global _controller
    if _controller is None:
        from security.audit import AuditLogger
        _controller = AccessController(audit=AuditLogger())
    return _controller
