"""
security/audit_events.py — catalogue of security events (ЛР 5, measures РСБ.1, РСБ.2).

Every event the system may write to the audit log is declared here with its
category, severity and retention period. AuditLogger refuses to write an
event that is not in the catalogue, so the list of registered events in the
lab report and the code cannot drift apart (same idea as the access matrix
"policy as code" in ЛР 3). tests/test_audit_events.py also scans the source
tree and fails if a module records an event that is missing here.

Severity uses the RFC 5424 scale, so a record maps directly onto a syslog
priority when it is forwarded to a central collector (security/audit_forward.py).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Mapping

# RFC 5424 §6.2.1, Table 2
SEVERITY: Mapping[str, int] = {
    "emergency": 0, "alert": 1, "critical": 2, "error": 3,
    "warning": 4, "notice": 5, "info": 6, "debug": 7,
}
SEVERITY_NAME: Mapping[int, str] = {v: k for k, v in SEVERITY.items()}

# Category → (title for reports, retention in days). РСБ.1 requires the
# retention period to be defined per kind of event. The values follow the
# ЛР 2 audit scheme (Таблица 4): 12 months for routine events, 24 months for
# changes of models, keys and the audit subsystem itself.
CATEGORIES: Mapping[str, tuple] = {
    "access":   ("Управление доступом (решения PDP, ЛР 3)", 365),
    "input":    ("Приём и проверка входных данных (границы Г1, Г4)", 365),
    "analysis": ("Анализ образцов и выдача вердиктов", 365),
    "model":    ("Целостность и жизненный цикл моделей (граница Г5)", 730),
    "crypto":   ("Ключи и криптографические операции (ЛР 4)", 730),
    "audit":    ("Функционирование подсистемы регистрации событий", 730),
}


@dataclass(frozen=True)
class EventType:
    name: str
    category: str
    severity: str
    source: str
    description: str
    variable_severity: bool = False     # severity is set per record (alerts)

    @property
    def severity_code(self) -> int:
        return SEVERITY[self.severity]

    @property
    def retention_days(self) -> int:
        return CATEGORIES[self.category][1]


_EVENTS = [
    # ── access control (ЛР 3) ──────────────────────────────────────────────
    EventType("access_granted", "access", "info", "security/access_control.py: AccessController.enforce",
              "Доступ разрешён: субъект, роль, объект, действие, правило/условие"),
    EventType("access_denied", "access", "warning", "security/access_control.py: AccessController.enforce",
              "Доступ запрещён: субъект, роль, объект, действие, причина отказа"),
    # ── input data, trust boundaries Г1 / Г4 ──────────────────────────────
    EventType("sample_submitted", "input", "info", "pipeline.py: AntiVMPipeline.analyze",
              "Образец принят: SHA-256, размер, тип файла"),
    EventType("sample_rejected", "input", "warning", "pipeline.py: AntiVMPipeline.analyze",
              "Образец отклонён на границе Г1: имя файла, причина"),
    EventType("report_sanitized", "input", "notice", "pipeline.py: analyze_from_reports",
              "Отчёт CAPE исправлен санитайзером Г4: сколько вызовов отброшено/усечено"),
    # ── analysis ──────────────────────────────────────────────────────────
    EventType("analysis_completed", "analysis", "info", "pipeline.py: analyze_from_reports",
              "Вердикт выдан: SHA-256, вердикт, уверенность, degraded, среды"),
    EventType("analysis_failed", "analysis", "error", "pipeline.py: analyze_from_reports",
              "Анализ невозможен: SHA-256, причина"),
    # ── models, trust boundary Г5 ─────────────────────────────────────────
    EventType("model_loaded", "model", "notice", "pipeline.py: AntiVMPipeline.load",
              "Модель загружена: контрольная точка, SHA-256, проверена ли подпись"),
    EventType("model_integrity_failure", "model", "critical", "pipeline.py: AntiVMPipeline.load",
              "Модель не прошла проверку манифеста/подписи и не загружена"),
    EventType("model_trained", "model", "notice", "models/train.py (CLI)",
              "Обучена модель: кто, датасет, контрольная точка, AUC, порог"),
    # ── keys and cryptography (ЛР 4) ──────────────────────────────────────
    EventType("key_rotated", "crypto", "notice", "security/keystore.py: KeyStore.rotate",
              "Ротация ключа: назначение, новый ключ, выведенные ключи"),
    EventType("key_destroyed", "crypto", "warning", "security/keystore.py: KeyStore.destroy",
              "Ключ уничтожен (крипто-шреддинг)"),
    EventType("keystore_passphrase_changed", "crypto", "warning", "security/keystore.py: change_passphrase",
              "Смена пароля хранилища ключей"),
    EventType("keystore_unlock_failed", "crypto", "warning", "security/keystore.py: KeyStore.open",
              "Неуспешная разблокировка хранилища ключей (неверный пароль или изменённый файл)"),
    EventType("decryption_failed", "crypto", "error", "security/encrypted_storage.py",
              "Контейнер AVENC не прошёл проверку подлинности или ключ недоступен"),
    EventType("object_rewrapped", "crypto", "info", "security/encrypted_storage.py: rewrap",
              "Ключ данных перешифрован под новый KEK"),
    # ── the audit subsystem itself (РСБ.3, РСБ.4, РСБ.6, РСБ.7) ────────────
    EventType("log_rotated", "audit", "notice", "security/audit.py: rotation",
              "Сегмент журнала закрыт; указано имя следующего сегмента"),
    EventType("log_continued", "audit", "notice", "security/audit.py: rotation",
              "Начат новый сегмент; цепочка продолжается от последней записи прошлого"),
    EventType("audit_storage_low", "audit", "warning", "security/audit.py: free-space check",
              "Свободное место под журнал ниже порога предупреждения"),
    EventType("clock_anomaly", "audit", "warning", "security/audit.py: time check",
              "Системное время ушло назад относительно предыдущей записи"),
    EventType("audit_verified", "audit", "notice", "security/audit.py: verify (CLI)",
              "Проверка целостности журнала пройдена"),
    EventType("audit_integrity_failure", "audit", "critical", "security/audit.py: verify (CLI)",
              "Проверка целостности журнала не пройдена"),
    EventType("alert_raised", "audit", "warning", "security/audit_monitor.py",
              "Сработало правило мониторинга (журнал оповещений)", variable_severity=True),
]

CATALOGUE: Dict[str, EventType] = {e.name: e for e in _EVENTS}
assert len(CATALOGUE) == len(_EVENTS), "duplicate event name in the catalogue"
for _e in _EVENTS:
    assert _e.category in CATEGORIES and _e.severity in SEVERITY, _e


class UnknownEventError(ValueError):
    """An event that is not declared in the catalogue (РСБ.1)."""


def lookup(name: str) -> EventType:
    try:
        return CATALOGUE[name]
    except KeyError:
        raise UnknownEventError(f"event {name!r} is not in the audit catalogue (security/audit_events.py)") from None


def as_table() -> list:
    """Rows for the lab report / docs: name, category, severity, retention, source, description."""
    return [
        {"event": e.name, "category": e.category, "severity": e.severity,
         "retention_days": e.retention_days, "source": e.source, "description": e.description}
        for e in _EVENTS
    ]
