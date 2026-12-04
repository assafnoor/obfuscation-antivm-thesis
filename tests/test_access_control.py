"""
ЛР 3 — matrix of access control, one test per cell.

EXPECTED is copied from the lab report (Таблица 3) in its original notation,
independently of security/policy/runtime_policy.csv. If someone edits the
policy file without updating the documented matrix (or the other way
round), these tests fail — that is the point of "policy as code".
"""

import itertools

import pytest

from security.access_control import (
    ACTIONS, AccessController, AccessDenied, Policy, PolicyError, Principal,
)
from security.audit import AuditLogger, verify_log

ROLES = ["analyst", "ml_engineer", "administrator", "auditor", "svc_pipeline", "svc_cape"]

# Таблица 3 — Матрица контроля доступа (эксплуатация системы)
EXPECTED = {
    "samples":           ["С",      "—",       "У*",       "—",       "Ч",    "Ч, В*"],
    "analysis_tasks":    ["С, Ч*",  "—",       "Ч, У",     "Ч",       "Ч, И", "Ч, И"],
    "cape_reports":      ["Ч*",     "Ч",       "Ч",        "Ч",       "Ч",    "С"],
    "verdicts":          ["Ч*",     "Ч",       "Ч",        "Ч",       "С",    "—"],
    "retrain_queue":     ["С",      "Ч, П*",   "—",        "Ч",       "—",    "—"],
    "datasets":          ["—",      "Ч, С, И", "—",        "Ч (хэш)", "—",    "—"],
    "model_checkpoints": ["—",      "С, Ч",    "Ч (хэш), И*, В*", "Ч (хэш)", "Ч*", "—"],   # ЛР 6: list, revoke
    "configuration":     ["—",      "Ч",       "Ч, И*",    "Ч",       "Ч",    "Ч"],
    "accounts_roles":    ["—",      "—",       "С, И, У*", "Ч",       "—",    "—"],
    "audit_logs":        ["—",      "—",       "—",        "Ч",       "Д",    "Д"],
    # ЛР 6, Таблица 2 отчёта: резервные копии и состояние сервиса
    "backups":           ["—",      "—",       "С, Ч (хэш), В*, У*", "Ч (хэш)", "С, У*", "—"],
    "service_health":    ["—",      "Ч",       "Ч",        "Ч",       "Ч",    "—"],
}

# Таблица 4 — which attribute condition protects each «*» cell
CONDITION_OF = {
    ("samples", "administrator", "delete"): "retention_expired_no_incident",   # П-5
    ("samples", "svc_cape", "execute"): "signed_job",                          # П-7
    ("analysis_tasks", "analyst", "read"): "own_group",                        # П-1
    ("cape_reports", "analyst", "read"): "own_group",                          # П-1
    ("verdicts", "analyst", "read"): "own_group",                              # П-1
    ("retrain_queue", "ml_engineer", "approve"): "author_differs",             # П-6
    ("model_checkpoints", "administrator", "execute"): "integrity_verified",   # П-4
    ("model_checkpoints", "svc_pipeline", "read"): "integrity_verified",       # П-4
    ("configuration", "administrator", "update"): "mgmt_network_mfa",          # П-3
    ("accounts_roles", "administrator", "delete"): "mgmt_network_mfa",         # П-3
    # ЛР 6
    ("model_checkpoints", "administrator", "update"): "mgmt_network_mfa",      # П-3: revoke a version
    ("backups", "administrator", "execute"): "mgmt_network_mfa",               # П-3: restore
    ("backups", "administrator", "delete"): "retention_expired_no_incident",   # П-5: prune
    ("backups", "svc_pipeline", "delete"): "retention_expired_no_incident",    # П-5: scheduled GFS
}

USER = "alice"
SATISFY = {
    "own_group": {"owner": USER},
    "signed_job": {"job_signature_valid": True},
    "retention_expired_no_incident": {"retention_expired": True, "open_incident": False},
    "author_differs": {"author": "bob"},
    "integrity_verified": {"integrity_verified": True},
    "mgmt_network_mfa": {"from_mgmt_network": True, "mfa": True},
}
EVERYTHING = {k: v for ctx in SATISFY.values() for k, v in ctx.items()}

CODE = {"Ч": "read", "С": "create", "И": "update", "У": "delete",
        "В": "execute", "П": "approve", "Д": "append", "Ч (хэш)": "read_hash"}


def _parse(cell):
    """'С, Ч*' → {'create': False, 'read': True}  (True = conditional)."""
    if cell == "—":
        return {}
    out = {}
    for token in (t.strip() for t in cell.split(",")):
        conditional = token.endswith("*")
        out[CODE[token.rstrip("*")]] = conditional
    return out


CELLS = []
for resource, row in EXPECTED.items():
    for role, cell in zip(ROLES, row):
        rights = _parse(cell)
        for action in sorted(ACTIONS):
            CELLS.append((resource, role, action, rights.get(action, "deny")))


@pytest.fixture(scope="module")
def controller():
    return AccessController(Policy.load())


@pytest.mark.parametrize("resource,role,action,expected", CELLS,
                         ids=[f"{r}-{ro}-{a}" for r, ro, a, _ in CELLS])
def test_matrix_cell(controller, resource, role, action, expected):
    p = Principal(user=USER, roles=(role,))
    if expected == "deny":
        # deny by default — even when every attribute condition is satisfied
        assert not controller.is_allowed(p, resource, action, EVERYTHING)
    elif expected is False:
        assert controller.is_allowed(p, resource, action, {})
    else:
        cond = CONDITION_OF[(resource, role, action)]
        assert not controller.is_allowed(p, resource, action, {}), "conditional right granted without condition"
        assert controller.is_allowed(p, resource, action, SATISFY[cond])


def test_every_conditional_cell_has_a_documented_condition():
    starred = {(r, ro, a) for r, ro, a, e in CELLS if e is True}
    assert starred == set(CONDITION_OF)


@pytest.mark.parametrize("cond", sorted(SATISFY))
def test_conditions_fail_on_partial_context(controller, cond):
    """Each condition needs all of its attributes, not just one of them."""
    (resource, role, action) = next(k for k, v in CONDITION_OF.items() if v == cond)
    p = Principal(user=USER, roles=(role,))
    full = SATISFY[cond]
    for key in full:
        partial = {k: v for k, v in full.items() if k != key}
        assert not controller.is_allowed(p, resource, action, partial)


def test_own_group_via_group(controller):
    p = Principal(user="carol", roles=("analyst",), group="team-a")
    assert controller.is_allowed(p, "verdicts", "read", {"owner": "dave", "owner_group": "team-a"})
    assert not controller.is_allowed(p, "verdicts", "read", {"owner": "dave", "owner_group": "team-b"})


def test_author_cannot_approve_own_labels(controller):
    p = Principal(user="bob", roles=("ml_engineer",))
    assert not controller.is_allowed(p, "retrain_queue", "approve", {"author": "bob"})


@pytest.mark.parametrize("roles,why", [
    ((), "no role"),
    (("root",), "unknown role"),
    (("administrator", "auditor"), "separation of duties"),
    (("developer", "security_officer"), "separation of duties"),
])
def test_invalid_subjects_are_denied(controller, roles, why):
    d = controller.decide(Principal(user=USER, roles=roles), "verdicts", "read", EVERYTHING)
    assert not d.allowed and why in d.reason


def test_development_roles_have_no_runtime_rights(controller):
    for role, resource, action in itertools.product(("developer", "security_officer"), EXPECTED, ACTIONS):
        assert not controller.is_allowed(Principal(USER, (role,)), resource, action, EVERYTHING)


def test_enforce_raises_and_audits(tmp_path):
    log = tmp_path / "a.jsonl"
    ctl = AccessController(Policy.load(), audit=AuditLogger(log))
    ctl.enforce(Principal(USER, ("auditor",)), "audit_logs", "read")
    with pytest.raises(AccessDenied):
        ctl.enforce(Principal(USER, ("analyst",)), "audit_logs", "read")
    lines = log.read_text().splitlines()
    assert ['"access_granted"' in lines[0], '"access_denied"' in lines[1]] == [True, True]
    assert verify_log(log)[0]


@pytest.mark.parametrize("line,err", [
    ("p, superuser, samples, read", "unknown role"),
    ("p, analyst, secrets, read", "unknown resource"),
    ("p, analyst, samples, own", "unknown action"),
    ("p, analyst, samples, read, always_true", "unknown condition"),
    ("allow analyst everything", "cannot parse"),
])
def test_policy_file_is_validated(tmp_path, line, err):
    f = tmp_path / "policy.csv"
    f.write_text(line + "\n")
    with pytest.raises(PolicyError, match=err):
        Policy.load(f)


def test_principal_from_env(monkeypatch):
    monkeypatch.setenv("ANTIVM_ROLE", " analyst , ml_engineer ")
    monkeypatch.setenv("ANTIVM_USER", "noor")
    monkeypatch.setenv("ANTIVM_GROUP", "lab")
    p = Principal.from_env()
    assert p.roles == ("analyst", "ml_engineer") and p.user == "noor" and p.group == "lab"
