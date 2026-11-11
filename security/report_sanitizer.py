"""
security/report_sanitizer.py — Trust boundary Г4 (CAPE → pipeline).

A CAPE report describes what a malicious sample did, so its content is
controlled by the attacker: API names, argument strings, command lines and
even the JSON shape. Feature extractors (HATA, CEDBA) must never see a raw
report. This module rebuilds each report into the minimal structure the
extractors read and enforces limits on size, nesting and types.

Guarantees for any input:
    * output shape: {"behavior": {"processes": [...], "summary": {...}}};
    * every API name is a str, every argument is {"name": str, "value": scalar};
    * strings, argument lists, call lists and process lists are capped;
    * malformed entries are dropped and counted instead of raising KeyError /
      AttributeError deep inside the extractors (CWE-20, CWE-400, CWE-755).

For well-formed reports below the limits the extracted features are
identical to those computed from the raw report — the sanitizer only keeps
the fields the extractors already use, in the same order.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Mapping, Tuple

_ENV_NAME_RE = re.compile(r"^env_[a-z0-9_]{1,48}$")
_SCALARS = (str, int, float, bool, type(None))


class ReportValidationError(ValueError):
    """Raised when a report cannot be accepted at all (not a dict, too big, bad JSON)."""


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ReportValidationError(f"{name} must be an integer") from exc
    if value <= 0:
        raise ReportValidationError(f"{name} must be positive")
    return value


@dataclass(frozen=True)
class ReportLimits:
    max_file_bytes: int = 256 * 1024 * 1024
    max_processes: int = 1024
    max_calls_per_process: int = 500_000
    max_total_calls: int = 500_000
    max_args_per_call: int = 64
    max_str_len: int = 8192
    max_commands: int = 4096

    @classmethod
    def from_env(cls) -> "ReportLimits":
        d = cls()
        return cls(
            max_file_bytes=_env_int("ANTIVM_MAX_REPORT_BYTES", d.max_file_bytes),
            max_total_calls=_env_int("ANTIVM_MAX_REPORT_CALLS", d.max_total_calls),
        )


@dataclass
class SanitizeStats:
    calls_kept: int = 0
    calls_truncated: int = 0       # calls beyond the per-process / total limits
    entries_dropped: int = 0       # malformed processes / calls / arguments
    strings_truncated: int = 0
    envs_ignored: list = field(default_factory=list)

    def merge(self, other: "SanitizeStats") -> None:
        self.calls_kept += other.calls_kept
        self.calls_truncated += other.calls_truncated
        self.entries_dropped += other.entries_dropped
        self.strings_truncated += other.strings_truncated
        self.envs_ignored.extend(other.envs_ignored)

    @property
    def modified(self) -> bool:
        return bool(self.calls_truncated or self.entries_dropped
                    or self.strings_truncated or self.envs_ignored)

    def as_dict(self) -> dict:
        return {
            "calls_kept": self.calls_kept,
            "calls_truncated": self.calls_truncated,
            "entries_dropped": self.entries_dropped,
            "strings_truncated": self.strings_truncated,
            "envs_ignored": list(self.envs_ignored),
        }


class ReportSanitizer:
    def __init__(self, limits: ReportLimits | None = None):
        self.limits = limits or ReportLimits.from_env()

    # ── public ────────────────────────────────────────────────────────

    def sanitize(self, report: Any) -> Tuple[dict, SanitizeStats]:
        """Return (clean_report, stats). Raises only if `report` is not a dict."""
        if not isinstance(report, Mapping):
            raise ReportValidationError("report must be a JSON object")
        stats = SanitizeStats()
        behavior = report.get("behavior")
        if not isinstance(behavior, Mapping):
            if behavior is not None:
                stats.entries_dropped += 1
            behavior = {}

        processes = self._processes(behavior.get("processes"), stats)
        summary = self._summary(behavior.get("summary"), stats)
        return {"behavior": {"processes": processes, "summary": summary}}, stats

    def sanitize_reports(self, reports: Any) -> Tuple[Dict[str, dict], SanitizeStats]:
        """Sanitize {env_name: report}. Unknown / malformed env names are ignored."""
        if not isinstance(reports, Mapping):
            raise ReportValidationError("reports must be a mapping of env_name → report")
        total = SanitizeStats()
        clean: Dict[str, dict] = {}
        for env_name, report in reports.items():
            if not isinstance(env_name, str) or not _ENV_NAME_RE.match(env_name):
                total.envs_ignored.append(str(env_name)[:64])
                continue
            try:
                clean[env_name], stats = self.sanitize(report)
            except ReportValidationError:
                total.envs_ignored.append(env_name)
                continue
            total.merge(stats)
        return clean, total

    def load_file(self, path: Path | str) -> Tuple[dict, SanitizeStats]:
        """Read a report from disk with a size limit, then sanitize it."""
        p = Path(path)
        size = p.stat().st_size
        if size > self.limits.max_file_bytes:
            raise ReportValidationError(
                f"{p.name}: {size} bytes exceeds limit {self.limits.max_file_bytes}"
            )
        return self.sanitize(self.parse_json_bytes(p.read_bytes()))

    @staticmethod
    def parse_json_bytes(data: bytes) -> Any:
        try:
            return json.loads(data.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ReportValidationError(f"invalid report JSON: {type(exc).__name__}") from exc

    # ── structure ─────────────────────────────────────────────────────

    def _processes(self, raw: Any, stats: SanitizeStats) -> list:
        if not isinstance(raw, list):
            if raw is not None:
                stats.entries_dropped += 1
            return []
        out = []
        for proc in raw:
            if len(out) >= self.limits.max_processes:
                stats.entries_dropped += 1
                continue
            if not isinstance(proc, Mapping):
                stats.entries_dropped += 1
                continue
            clean_proc: dict = {}
            pid = self._int_or_none(proc.get("pid"))
            if pid is not None:
                clean_proc["pid"] = pid
            clean_proc["calls"] = self._calls(proc.get("calls"), stats)
            out.append(clean_proc)
        return out

    def _calls(self, raw: Any, stats: SanitizeStats) -> list:
        if not isinstance(raw, list):
            if raw is not None:
                stats.entries_dropped += 1
            return []
        out = []
        for call in raw:
            if (len(out) >= self.limits.max_calls_per_process
                    or stats.calls_kept >= self.limits.max_total_calls):
                stats.calls_truncated += 1
                continue
            if not isinstance(call, Mapping):
                stats.entries_dropped += 1
                continue
            clean: dict = {}
            api = call.get("api", "")
            clean["api"] = self._str(api, stats, limit=256) if isinstance(api, str) else ""
            if "arguments" in call:
                clean["arguments"] = self._arguments(call.get("arguments"), stats)
            if "return_value" in call:
                clean["return_value"] = self._scalar(call.get("return_value"), stats)
            if "timestamp" in call:
                ts = call.get("timestamp")
                clean["timestamp"] = ts if isinstance(ts, (int, float, str)) and not isinstance(ts, bool) else "0"
                if isinstance(clean["timestamp"], str):
                    clean["timestamp"] = self._str(clean["timestamp"], stats, limit=64)
            pid = self._int_or_none(call.get("pid"))
            if pid is not None:
                clean["pid"] = pid
            out.append(clean)
            stats.calls_kept += 1
        return out

    def _arguments(self, raw: Any, stats: SanitizeStats) -> list:
        if not isinstance(raw, list):
            # The extractors only understand the list-of-{name, value} form;
            # other shapes were ignored before sanitizing, so drop them here too.
            if raw is not None:
                stats.entries_dropped += 1
            return []
        out = []
        for arg in raw:
            if len(out) >= self.limits.max_args_per_call:
                stats.entries_dropped += 1
                continue
            if not isinstance(arg, Mapping) or not isinstance(arg.get("name"), str):
                stats.entries_dropped += 1
                continue
            out.append({
                "name": self._str(arg["name"], stats, limit=256),
                "value": self._scalar(arg.get("value"), stats),
            })
        return out

    def _summary(self, raw: Any, stats: SanitizeStats) -> dict:
        if not isinstance(raw, Mapping):
            return {}
        cmds = raw.get("executed_commands")
        if not isinstance(cmds, list):
            return {}
        out = []
        for c in cmds:
            if len(out) >= self.limits.max_commands:
                stats.entries_dropped += 1
                continue
            out.append(self._str(c if isinstance(c, str) else str(c), stats))
        return {"executed_commands": out}

    # ── values ────────────────────────────────────────────────────────

    def _str(self, value: str, stats: SanitizeStats, limit: int | None = None) -> str:
        cap = limit or self.limits.max_str_len
        if len(value) > cap:
            stats.strings_truncated += 1
            return value[:cap]
        return value

    def _scalar(self, value: Any, stats: SanitizeStats) -> Any:
        if isinstance(value, str):
            return self._str(value, stats)
        if isinstance(value, _SCALARS):
            return value
        # Nested structures are flattened to a bounded string, exactly what the
        # extractors would have done with str(value).
        try:
            text = str(value)
        except Exception:  # noqa: BLE001 — never trust __str__ of odd objects
            stats.entries_dropped += 1
            return ""
        return self._str(text, stats)

    @staticmethod
    def _int_or_none(value: Any) -> int | None:
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.strip().isdigit():
            return int(value.strip())
        return None


_default: ReportSanitizer | None = None


def default_sanitizer() -> ReportSanitizer:
    global _default
    if _default is None:
        _default = ReportSanitizer()
    return _default


def sanitize_report(report: Any) -> dict:
    return default_sanitizer().sanitize(report)[0]


def sanitize_reports(reports: Any) -> Tuple[Dict[str, dict], SanitizeStats]:
    return default_sanitizer().sanitize_reports(reports)
