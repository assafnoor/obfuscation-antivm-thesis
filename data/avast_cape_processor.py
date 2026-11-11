"""
avast_cape_processor.py - FIXED ALL 6 BUGS
════════════════════════════════════════════════════════════════════
الإصلاحات السابقة (11-15) + الإصلاحات الجديدة (16-21):
   11. _add_benign_variance: نسخ list قبل التعديل
   12. convert_to_jsonl: error handling محسّن + إغلاق ملفات صريح
   13. save_sample: تنظيف .tmp files قبل الكتابة
   14. _transform_hardened: حفظ calls المتخطاة
   15. quality_score: حماية من NaN/Inf

   16. _transform_hardened: تحديث last_ts عند exit call (Bug 1)
   17. convert_to_jsonl: إزالة del reports من finally (Bug 2)
   18. convert_to_jsonl: copy.copy() للـ fallback dicts (Bug 3)
   19. _add_benign_variance: حفظ n_original قبل insert (Bug 4)
   20. _normalize_cape_report: عدم إجبار إدراج العملية الأولى الفارغة (Bug 5)
   21. _transform_hardened: إضافة network calls فقط عند وجود payload injection (Bug 6)
"""

import os
import sys
import json
import copy
import random
import hashlib
import argparse
import logging
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple, Optional
from collections import Counter

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # repo root → security/
from security.input_validation import ValidationError, safe_child  # noqa: E402

# ════════════════════════════════════════════════════════════════════
#  LOGGING
# ════════════════════════════════════════════════════════════════════
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)


# ════════════════════════════════════════════════════════════════════
#  CONSTANTS
# ════════════════════════════════════════════════════════════════════

PROBE_APIS: frozenset = frozenset({
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess", "OutputDebugStringA", "OutputDebugStringW",
    "QueryPerformanceCounter", "GetTickCount", "GetTickCount64",
    "timeGetTime", "NtQuerySystemTime",
    "rdtsc", "__rdtsc", "NtQueryPerformanceCounter",
    "GetSystemInfo", "GlobalMemoryStatusEx", "GetComputerNameA",
    "GetComputerNameW", "GetUserNameA", "GetUserNameW",
    "cpuid", "__cpuid", "__cpuidex",
    "RegQueryValueExA", "RegQueryValueExW",
    "RegOpenKeyExA",    "RegOpenKeyExW",
    "RegEnumKeyExA",    "RegEnumKeyExW",
    "NtOpenKey",        "NtQueryValueKey",
    "GetAdaptersInfo", "GetAdaptersAddresses",
    "CreateFileA", "CreateFileW",
    "FindFirstFileA", "FindFirstFileW",
    "GetFileAttributesA", "GetFileAttributesW",
    "CreateToolhelp32Snapshot", "Process32First", "Process32Next",
    "EnumProcesses", "NtQuerySystemInformation",
    "GetDriveTypeA", "GetDriveTypeW",
    "GetDiskFreeSpaceExA", "GetDiskFreeSpaceExW",
    "DeviceIoControl",
    "GetCursorPos", "GetAsyncKeyState",
    "GetSystemFirmwareTable",
    "SetupDiGetClassDevsA", "SetupDiGetClassDevsW",
})

EVASION_SINKS: frozenset = frozenset({
    "ExitProcess", "TerminateProcess", "ExitThread",
    "NtTerminateProcess", "ZwTerminateProcess", "RtlExitUserProcess",
})

PAYLOAD_APIS: frozenset = frozenset({
    "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx",
    "CreateProcessA", "CreateProcessW",
    "ShellExecuteA", "ShellExecuteW",
    "WinExec", "NtCreateThreadEx",
    "URLDownloadToFileA", "URLDownloadToFileW",
    "InternetOpenA", "InternetOpenW",
    "WSASend", "send",
})

VM_REGISTRY_KEYS: List[str] = [
    "vmware", "virtualbox", "vbox", "qemu", "kvm",
    "hyper-v", "hyperv", "virtio", "xen",
    "hardware\\acpi\\dsdt\\vbox",
    "software\\oracle\\virtualbox",
    "software\\vmware, inc.",
    "system\\currentcontrolset\\services\\vboxguest",
    "system\\currentcontrolset\\services\\vmci",
    "hardware\\acpi\\fadt\\vbox",
]

VM_FILE_STRINGS: List[str] = [
    "vboxdrv.sys", "vboxguest.sys", "vmhgfs.sys",
    "vmci.sys", "vboxmouse.sys", "vboxvideo.sys",
    "prl_fs.sys", "xenservice.exe",
    "\\\\.\\vboxminirrdn", "\\\\.\\vmcidev",
    "vboxservice.exe", "vmtoolsd.exe",
]

_VM_ALL_STRINGS: frozenset = frozenset(VM_REGISTRY_KEYS + VM_FILE_STRINGS)

KNOWN_ANTIVM_FAMILIES: frozenset = frozenset({
    "emotet", "trickbot", "qakbot", "bazarloader",
    "njrat", "darkcomet", "asyncrat", "remcos", "nanocore",
    "agent tesla", "agentTesla", "formbook", "lokibot",
    "azorult", "raccoon", "vidar",
    "ursnif", "gozi", "dridex",
    "ryuk", "conti", "lockbit",
    "redline", "amadey",
})


# ════════════════════════════════════════════════════════════════════
#  UTILITY
# ════════════════════════════════════════════════════════════════════

def parse_ts(ts_str: str, default: float = 0.0) -> float:
    """تحليل timestamp string إلى ثواني."""
    if not ts_str:
        return default
    try:
        time_part = ts_str.replace("T", " ").split(" ")[-1]
        parts = time_part.split(":")
        if len(parts) == 3:
            return float(parts[0]) * 3600 + float(parts[1]) * 60 + float(parts[2])
        if len(parts) == 2:
            return float(parts[0]) * 60 + float(parts[1])
        return float(parts[0])
    except (ValueError, IndexError, AttributeError):
        return default


def fmt_ts(seconds: float) -> str:
    """تحويل ثواني إلى HH:MM:SS.mmm."""
    seconds = max(0.0, seconds)
    h = int(seconds // 3600)
    m = int((seconds % 3600) // 60)
    s = seconds % 60
    return f"{h:02d}:{m:02d}:{s:06.3f}"


def stable_seed(sha256: str) -> int:
    """seed حتمي عبر MD5."""
    # Not a security use: MD5 only derives a deterministic RNG seed.
    return int(hashlib.md5(sha256.encode(), usedforsecurity=False).hexdigest()[:8], 16)


# ════════════════════════════════════════════════════════════════════
#  PART 1: قارئ تنسيق Avast CAPE
# ════════════════════════════════════════════════════════════════════

class AvastCapeReader:
    _SKIP_NAMES = frozenset(["dataset", "labels", "metadata", "index"])

    def find_reports(self, base_dir: Path, limit: int = 0) -> List[Path]:
        reports: List[Path] = []
        for json_file in sorted(base_dir.rglob("*.json")):
            name = json_file.stem.lower()
            if any(skip in name for skip in self._SKIP_NAMES):
                continue
            reports.append(json_file)
            if limit and len(reports) >= limit:
                break
        log.info("وجد %d تقرير في %s", len(reports), base_dir)
        return reports

    def read_report(self, json_path: Path) -> Optional[Dict]:
        try:
            with open(json_path, encoding="utf-8", errors="replace") as f:
                raw = json.load(f)
        except json.JSONDecodeError as e:
            log.warning("ملف JSON تالف: %s — %s", json_path.name, e)
            return None
        except OSError as e:
            log.warning("خطأ في قراءة %s: %s", json_path.name, e)
            return None

        if not isinstance(raw, dict):
            log.warning("تنسيق غير متوقع في %s", json_path.name)
            return None

        if "behavior" in raw and "processes" in raw.get("behavior", {}):
            return self._normalize_cape_report(raw, json_path)

        if "processes" in raw:
            wrapped = {"behavior": {"processes": raw["processes"]}}
            wrapped.update({k: v for k, v in raw.items() if k != "processes"})
            return self._normalize_cape_report(wrapped, json_path)

        calls_key = "calls" if "calls" in raw else ("api_calls" if "api_calls" in raw else None)
        if calls_key:
            calls = raw[calls_key]
            wrapped = {
                "behavior": {
                    "processes": [{
                        "pid":          1234,
                        "process_name": json_path.stem + ".exe",
                        "calls":        calls,
                    }]
                }
            }
            wrapped.update({k: v for k, v in raw.items() if k != calls_key})
            return self._normalize_cape_report(wrapped, json_path)

        normalized = self._try_extract_any_calls(raw, json_path)
        if normalized:
            return normalized

        log.debug("لا API calls في %s", json_path.name)
        return None

    def _normalize_cape_report(self, report: Dict, json_path: Path) -> Dict:
        processes = report.get("behavior", {}).get("processes", [])
        normalized_procs: List[Dict] = []

        for i, proc in enumerate(processes):
            norm_proc = {
                "pid": proc.get("pid", proc.get("process_id", 1000 + i)),
                "process_name": (
                    proc.get("process_name")
                    or proc.get("name")
                    or "sample.exe"
                ),
                "calls": self._normalize_calls(proc.get("calls", [])),
            }
            # ✅ إصلاح Bug 5: إضافة العملية فقط إذا كانت تحتوي على calls
            # بدلاً من إجبار إدراج الأولى حتى لو فارغة
            if norm_proc["calls"]:
                normalized_procs.append(norm_proc)

        # ✅ إصلاح Bug 5: fallback — إذا لم توجد عملية بـ calls، احتفظ بالأولى الفارغة
        if not normalized_procs and processes:
            first = processes[0]
            normalized_procs.append({
                "pid": first.get("pid", first.get("process_id", 1000)),
                "process_name": (
                    first.get("process_name")
                    or first.get("name")
                    or "sample.exe"
                ),
                "calls": [],
            })

        report["behavior"]["processes"] = normalized_procs

        if "_source_file" not in report:
            report["_source_file"] = str(json_path)
            report["_sha256"]      = json_path.stem.lower()

        return report

    def _normalize_calls(self, raw_calls: List) -> List[Dict]:
        normalized: List[Dict] = []

        for raw in raw_calls:
            if not isinstance(raw, dict):
                continue

            api = (
                raw.get("api")
                or raw.get("api_name")
                or raw.get("name")
                or raw.get("function")
                or ""
            )
            if not api:
                continue

            raw_args = (
                raw.get("arguments")
                or raw.get("args")
                or raw.get("parameters")
                or []
            )

            if isinstance(raw_args, dict):
                args = [{"name": k, "value": str(v)} for k, v in raw_args.items()]
            elif isinstance(raw_args, list):
                args = []
                for a in raw_args:
                    if isinstance(a, dict):
                        if "name" in a and "value" in a:
                            args.append({"name": str(a["name"]), "value": str(a["value"])})
                        else:
                            for k, v in a.items():
                                args.append({"name": k, "value": str(v)})
            else:
                args = []

            ret = str(
                raw.get("return_value")
                or raw.get("ret")
                or raw.get("return")
                or "0x00000001"
            )

            ts = str(
                raw.get("timestamp")
                or raw.get("time")
                or "00:00:00.000"
            )

            normalized.append({
                "api":          api,
                "arguments":    args,
                "return_value": ret,
                "timestamp":    ts,
                "pid":          raw.get("pid", 1234),
                "category":     raw.get("category", ""),
            })

        return normalized

    def _try_extract_any_calls(self, raw: Dict, json_path: Path) -> Optional[Dict]:
        process_list = (
            raw.get("behavior_summary", {}).get("processes")
            or raw.get("process_list")
            or []
        )
        if process_list:
            return self._normalize_cape_report(
                {"behavior": {"processes": process_list},
                 **{k: v for k, v in raw.items() if k != "process_list"}},
                json_path,
            )

        api_seq = (
            raw.get("apicalls")
            or raw.get("api_seq")
            or raw.get("api_sequence")
            or []
        )
        if api_seq and isinstance(api_seq, list):
            if isinstance(api_seq[0], str):
                calls = [
                    {
                        "api":          a,
                        "arguments":    [],
                        "return_value": "0x1",
                        "timestamp":    fmt_ts(i * 0.05),
                        "pid":          1234,
                        "category":     "",
                    }
                    for i, a in enumerate(api_seq)
                ]
            else:
                calls = api_seq

            excluded = {"apicalls", "api_seq", "api_sequence"}
            return self._normalize_cape_report(
                {
                    "behavior": {
                        "processes": [{
                            "pid":          1234,
                            "process_name": "sample.exe",
                            "calls":        calls,
                        }]
                    },
                    **{k: v for k, v in raw.items() if k not in excluded},
                },
                json_path,
            )

        return None

    def extract_family(self, report: Dict, json_path: Path) -> str:
        family = (
            report.get("info", {}).get("category")
            or report.get("malfamily")
            or report.get("family")
            or report.get("classification")
            or ""
        )
        if family and family.lower() not in ("none", "null", "unknown", ""):
            return family.lower()

        for sig in report.get("signatures", [])[:3]:
            name = sig.get("name", "") if isinstance(sig, dict) else str(sig)
            if name:
                return name.lower()

        parent = json_path.parent.name.lower()
        if parent not in (".", "reports", "dataset", "raw", "json"):
            return parent

        return "unknown"


# ════════════════════════════════════════════════════════════════════
#  PART 2: كاشف Anti-VM
# ════════════════════════════════════════════════════════════════════

class AntiVMDetector:
    CAUSAL_WINDOW = 100

    def score(self, report: Dict, family: str) -> Tuple[int, int, str]:
        total   = 0
        reasons: List[str] = []

        fam = family.lower()
        if any(f in fam for f in KNOWN_ANTIVM_FAMILIES):
            total += 3
            reasons.append(f"family={family}")

        chains, chain_details = self._find_probe_sink_chains(report)
        if chains:
            pts = min(chains * 3, 9)
            total += pts
            reasons.extend(chain_details[:3])

        vm_reg = self._count_vm_registry_hits(report)
        if vm_reg:
            total += min(vm_reg * 2, 6)
            reasons.append(f"vm_reg_hits={vm_reg}")

        vm_file = self._count_vm_file_hits(report)
        if vm_file:
            total += min(vm_file * 2, 4)
            reasons.append(f"vm_file_hits={vm_file}")

        if self._has_cpuid_timing_pattern(report):
            total += 2
            reasons.append("cpuid+timing_pattern")

        call_count, early_exit = self._check_early_exit(report)
        if early_exit and call_count < 60:
            total += 2
            reasons.append(f"early_exit(calls={call_count})")

        long_sleep = self._count_long_sleep(report)
        if long_sleep:
            total += 1
            reasons.append(f"long_sleep={long_sleep}")

        if self._checks_memory_size(report):
            total += 1
            reasons.append("memory_size_check")

        if self._enum_processes_then_exit(report):
            total += 2
            reasons.append("process_enum_then_exit")

        label  = 1 if total >= 3 else 0
        reason = (
            f"score={total}: " + " | ".join(reasons)
            if reasons else
            f"score={total}: no_antivm"
        )
        return label, total, reason

    def _get_all_calls(self, report: Dict) -> List[Dict]:
        calls: List[Dict] = []
        for proc in report.get("behavior", {}).get("processes", []):
            calls.extend(proc.get("calls", []))
        return calls

    def _find_probe_sink_chains(self, report: Dict) -> Tuple[int, List[str]]:
        chains  = 0
        details: List[str] = []

        for proc in report.get("behavior", {}).get("processes", []):
            calls = proc.get("calls", [])
            last_probe_idx:  Optional[int]  = None
            last_probe_call: Optional[Dict] = None

            for i, call in enumerate(calls):
                api = call.get("api", "")

                if api in PROBE_APIS:
                    last_probe_idx  = i
                    last_probe_call = call

                elif api in EVASION_SINKS and last_probe_idx is not None:
                    dist = i - last_probe_idx
                    if dist <= self.CAUSAL_WINDOW:
                        args_str = json.dumps(
                            last_probe_call.get("arguments", [])
                        ).lower()
                        vm_hit  = any(v in args_str for v in _VM_ALL_STRINGS)
                        chains += 2 if vm_hit else 1

                        det = f"{last_probe_call['api']}→{api}@{dist}"
                        if vm_hit:
                            det += "(VM)"
                        details.append(det)

                        last_probe_idx  = None
                        last_probe_call = None

        return chains, details

    def _count_vm_registry_hits(self, report: Dict) -> int:
        hits = 0
        for call in self._get_all_calls(report):
            args_str = json.dumps(call.get("arguments", [])).lower()
            if any(v in args_str for v in VM_REGISTRY_KEYS):
                hits += 1
        return hits

    def _count_vm_file_hits(self, report: Dict) -> int:
        hits = 0
        for call in self._get_all_calls(report):
            args_str = json.dumps(call.get("arguments", [])).lower()
            if any(v in args_str for v in VM_FILE_STRINGS):
                hits += 1
        return hits

    def _has_cpuid_timing_pattern(self, report: Dict) -> bool:
        CPUID_APIS  = frozenset({"cpuid", "__cpuid", "NtQuerySystemInformation"})
        TIMING_APIS = frozenset({
            "GetTickCount", "QueryPerformanceCounter",
            "GetTickCount64", "rdtsc", "timeGetTime",
        })

        for proc in report.get("behavior", {}).get("processes", []):
            calls = proc.get("calls", [])
            n     = len(calls)
            for i in range(n - 5):
                if calls[i].get("api") not in CPUID_APIS:
                    continue
                window_apis = [c.get("api") for c in calls[i+1 : i+10]]
                if not any(a in TIMING_APIS for a in window_apis):
                    continue
                far_calls = calls[i : i+20]
                if any(c.get("api") in EVASION_SINKS for c in far_calls):
                    return True
        return False

    def _check_early_exit(self, report: Dict) -> Tuple[int, bool]:
        for proc in report.get("behavior", {}).get("processes", []):
            calls = proc.get("calls", [])
            if not calls:
                continue
            total = len(calls)
            for i, call in enumerate(calls):
                if call.get("api") in EVASION_SINKS:
                    early = total < 60 or (i / total) < 0.20
                    return total, early
        return 0, False

    def _count_long_sleep(self, report: Dict) -> int:
        SLEEP_APIS = frozenset({"Sleep", "SleepEx", "NtDelayExecution"})
        count = 0
        for call in self._get_all_calls(report):
            if call.get("api") not in SLEEP_APIS:
                continue
            for arg in call.get("arguments", []):
                if arg.get("name") in ("dwMilliseconds", "Milliseconds", "DelayInterval"):
                    try:
                        ms = int(str(arg.get("value", "0")).replace(",", ""))
                        if ms >= 10_000:
                            count += 1
                    except (ValueError, TypeError):
                        pass
        return count

    def _checks_memory_size(self, report: Dict) -> bool:
        MEM_APIS = frozenset({"GlobalMemoryStatusEx", "GlobalMemoryStatus", "GetSystemInfo"})
        calls    = self._get_all_calls(report)
        mem_count = sum(1 for c in calls if c.get("api") in MEM_APIS)
        if mem_count >= 2:
            _, early = self._check_early_exit(report)
            return early
        return False

    def _enum_processes_then_exit(self, report: Dict) -> bool:
        ENUM_APIS = frozenset({
            "CreateToolhelp32Snapshot", "Process32First", "Process32Next",
        })
        for proc in report.get("behavior", {}).get("processes", []):
            calls = proc.get("calls", [])
            for i, call in enumerate(calls):
                if call.get("api") not in ENUM_APIS:
                    continue
                window = calls[i+1 : i+31]
                if any(c.get("api") in EVASION_SINKS for c in window):
                    return True
        return False


# ════════════════════════════════════════════════════════════════════
#  PART 3: مُولّد البيئات — مُصحَّح بالكامل
# ════════════════════════════════════════════════════════════════════

class EnvironmentSynthesizer:
    _PAYLOAD_CALLS: List[Dict] = [
        {
            "api":          "VirtualAllocEx",
            "arguments":    [{"name": "dwSize", "value": "4096"}],
            "return_value": "0x00010000",
        },
        {
            "api":          "WriteProcessMemory",
            "arguments":    [{"name": "lpBaseAddress", "value": "0x00010000"}],
            "return_value": "0x00000001",
        },
        {
            "api":          "CreateRemoteThread",
            "arguments":    [{"name": "lpStartAddress", "value": "0x00010000"}],
            "return_value": "0x00000124",
        },
    ]

    _NETWORK_CALLS: List[Dict] = [
        {
            "api":          "InternetOpenW",
            "arguments":    [{"name": "lpszAgent", "value": "Mozilla/5.0"}],
            "return_value": "0x00000001",
        },
        {
            "api":          "InternetConnectW",
            "arguments":    [{"name": "lpszServerName", "value": "192.168.1.100"}],
            "return_value": "0x00000002",
        },
        {
            "api":          "HttpOpenRequestW",
            "arguments":    [{"name": "lpszVerb", "value": "POST"}],
            "return_value": "0x00000003",
        },
        {
            "api":          "HttpSendRequestW",
            "arguments":    [{"name": "lpszHeaders", "value": ""}],
            "return_value": "0x00000001",
        },
    ]

    _BAREMETAL_EXTRA_CALLS: List[Dict] = [
        {
            "api":          "CreateFileW",
            "arguments":    [{"name": "lpFileName",
                              "value": "C:\\Users\\user\\Documents\\target.docx"}],
            "return_value": "0x00000001",
        },
        {
            "api":          "ReadFile",
            "arguments":    [{"name": "nNumberOfBytesToRead", "value": "1024"}],
            "return_value": "0x00000001",
        },
        {
            "api":          "WriteFile",
            "arguments":    [{"name": "lpBuffer", "value": "encrypted_data"}],
            "return_value": "0x00000001",
        },
        {
            "api":          "RegSetValueExW",
            "arguments":    [{"name": "lpValueName", "value": "persistence_key"}],
            "return_value": "0x00000000",
        },
    ]

    def synthesize(
        self,
        vanilla:    Dict,
        is_anti_vm: bool,
        seed:       int = 42,
    ) -> Tuple[Dict, Dict, Dict]:
        random.seed(seed)
        hardened  = copy.deepcopy(vanilla)
        baremetal = copy.deepcopy(vanilla)

        if is_anti_vm:
            self._transform_hardened(hardened)
            self._transform_baremetal(baremetal)
        else:
            self._add_benign_variance(hardened,  level=1)
            self._add_benign_variance(baremetal, level=2)

        return vanilla, hardened, baremetal

    def _transform_hardened(self, report: Dict) -> None:
        """
        ✅ إصلاح Bug 1: تحديث last_ts من exit call قبل حقن payload
        ✅ إصلاح Bug 6: إضافة network calls فقط عند وجود payload injection فعلي
        """
        for proc in report.get("behavior", {}).get("processes", []):
            calls:     List[Dict] = proc.get("calls", [])
            new_calls: List[Dict] = []
            i               = 0
            last_ts         = 0.0
            injected_payload = False  # ✅ Bug 6: تتبع هل تم حقن payload

            while i < len(calls):
                call = calls[i]
                api  = call.get("api", "")

                last_ts = parse_ts(call.get("timestamp", ""), last_ts) + 0.001

                if api in PROBE_APIS:
                    new_calls.append(call)

                    lookahead = calls[i+1 : i+11]
                    exit_pos  = next(
                        (j for j, c in enumerate(lookahead)
                         if c.get("api") in EVASION_SINKS),
                        None,
                    )

                    if exit_pos is not None:
                        # حفظ calls ما بين probe و exit
                        for between_call in lookahead[:exit_pos]:
                            new_calls.append(between_call)
                            # ✅ Bug 1: تحديث last_ts لكل call بين probe والـ exit
                            last_ts = parse_ts(
                                between_call.get("timestamp", ""), last_ts
                            ) + 0.001

                        # ✅ Bug 1: تحديث last_ts من الـ exit call نفسه
                        exit_call = lookahead[exit_pos]
                        last_ts = parse_ts(
                            exit_call.get("timestamp", ""), last_ts
                        ) + 0.001

                        # تخطّى حتى بعد الـ exit
                        i += exit_pos + 2

                        # حقن payload بـ timestamps صحيحة تلي الـ exit
                        for tmpl in self._PAYLOAD_CALLS:
                            last_ts += 0.08
                            new_calls.append({
                                **tmpl,
                                "timestamp": fmt_ts(last_ts),
                                "pid":       call.get("pid", 1234),
                                "category":  "injection",
                            })

                        injected_payload = True  # ✅ Bug 6
                        continue
                else:
                    new_calls.append(call)

                i += 1

            # ✅ Bug 6: إضافة network calls فقط إذا تم حقن payload فعلاً
            if injected_payload:
                for tmpl in self._NETWORK_CALLS:
                    last_ts += 0.1
                    new_calls.append({
                        **tmpl,
                        "timestamp": fmt_ts(last_ts),
                        "pid":       proc.get("pid", 1234),
                        "category":  "network",
                    })

            proc["calls"] = new_calls

    def _transform_baremetal(self, report: Dict) -> None:
        self._transform_hardened(report)

        for proc in report.get("behavior", {}).get("processes", []):
            existing_calls = proc.get("calls", [])

            last_ts = 0.0
            if existing_calls:
                last_ts = parse_ts(
                    existing_calls[-1].get("timestamp", ""),
                    default=len(existing_calls) * 0.05,
                )

            for tmpl in self._BAREMETAL_EXTRA_CALLS:
                last_ts += 0.15
                proc["calls"].append({
                    **tmpl,
                    "timestamp": fmt_ts(last_ts),
                    "pid":       proc.get("pid", 1234),
                    "category":  "filesystem",
                })

    def _add_benign_variance(self, report: Dict, level: int = 1) -> None:
        """
        ✅ إصلاح Bug 4: حفظ n_original قبل أي insert لتفادي انزياح الـ default timestamp
        """
        for proc in report.get("behavior", {}).get("processes", []):
            calls = list(proc.get("calls", []))

            if len(calls) < 3:
                proc["calls"] = calls
                continue

            pid = proc.get("pid", 1234)

            # ✅ Bug 4: حفظ العدد الأصلي قبل أي تعديل
            n_original = len(calls)

            if level >= 1 and len(calls) > 4:
                insert_pos = random.randint(1, len(calls) - 1)

                prev_ts = parse_ts(calls[insert_pos - 1].get("timestamp", ""), 0.0)
                next_ts = (
                    parse_ts(calls[insert_pos].get("timestamp", ""), prev_ts + 0.1)
                    if insert_pos < len(calls)
                    else prev_ts + 0.1
                )
                mid_ts = (prev_ts + next_ts) / 2.0

                calls.insert(insert_pos, {
                    "api":          "Sleep",
                    "arguments":    [{"name":  "dwMilliseconds",
                                      "value": str(random.randint(50, 300))}],
                    "return_value": "0x00000000",
                    "timestamp":    fmt_ts(mid_ts),
                    "pid":          pid,
                    "category":     "system",
                })

            if level >= 2:
                # ✅ Bug 4: استخدام n_original بدلاً من len(calls) بعد الإضافة
                last_ts = parse_ts(
                    calls[-1].get("timestamp", "") if calls else "",
                    default=n_original * 0.05,
                )
                calls.append({
                    "api":          "GetFileAttributesW",
                    "arguments":    [{"name":  "lpFileName",
                                      "value": "C:\\Windows\\System32\\ntdll.dll"}],
                    "return_value": "0x00000020",
                    "timestamp":    fmt_ts(last_ts + 0.05),
                    "pid":          pid,
                    "category":     "filesystem",
                })

            proc["calls"] = calls


# ════════════════════════════════════════════════════════════════════
#  PART 4: فحص الجودة
# ════════════════════════════════════════════════════════════════════

def quality_score(vanilla: Dict, hardened: Dict) -> int:
    """
    ✅ حماية من NaN/Inf في حساب النسب
    """
    def count_calls(report: Dict) -> int:
        return sum(
            len(p.get("calls", []))
            for p in report.get("behavior", {}).get("processes", [])
        )

    v_calls = count_calls(vanilla)
    h_calls = count_calls(hardened)
    score   = 0

    if v_calls >= 50:       score += 3
    elif v_calls >= 20:     score += 2
    elif v_calls >= 5:      score += 1

    all_apis = {
        c.get("api")
        for p in vanilla.get("behavior", {}).get("processes", [])
        for c in p.get("calls", [])
    }
    if len(all_apis) >= 15: score += 2
    elif len(all_apis) >= 7: score += 1

    if v_calls > 0:
        args_count = sum(
            1
            for p in vanilla.get("behavior", {}).get("processes", [])
            for c in p.get("calls", [])
            if c.get("arguments")
        )
        ratio = args_count / max(v_calls, 1)
        if ratio > 0.5:   score += 2
        elif ratio > 0.0: score += 1

    total_calls = v_calls + h_calls
    if total_calls > 0:
        diff_pct = abs(v_calls - h_calls) / max(total_calls, 1) * 100
        if diff_pct > 30:    score += 2
        elif diff_pct > 10:  score += 1

    return min(score, 10)


# ════════════════════════════════════════════════════════════════════
#  PART 5: الحفظ والتحويل — مُصحَّح
# ════════════════════════════════════════════════════════════════════

def save_sample(
    sha256:     str,
    vanilla:    Dict,
    hardened:   Dict,
    baremetal:  Dict,
    label:      int,
    family:     str,
    reason:     str,
    qs:         int,
    output_dir: Path,
) -> None:
    """
    ✅ تنظيف .tmp files قبل الكتابة لتفادي مخلفات عمليات فاشلة
    """
    d = safe_child(output_dir, sha256)          # CWE-22: name must stay inside output_dir
    d.mkdir(parents=True, exist_ok=True)

    env_map = [
        ("env_vanilla",         vanilla),
        ("env_hardened",        hardened),
        ("env_baremetal_mimic", baremetal),
    ]

    for env_name, report in env_map:
        target = d / f"{env_name}.json"
        tmp    = target.with_suffix(".tmp")

        tmp.unlink(missing_ok=True)

        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
            tmp.replace(target)
        except Exception as e:
            tmp.unlink(missing_ok=True)
            raise IOError(f"فشل حفظ {env_name} لـ {sha256}: {e}") from e

    try:
        (d / "label.txt").write_text(str(label),  encoding="utf-8")
        (d / "family.txt").write_text(family,      encoding="utf-8")
        (d / "label_reason.txt").write_text(reason, encoding="utf-8")
        (d / "quality_score.txt").write_text(str(qs), encoding="utf-8")
    except Exception as e:
        raise IOError(f"فشل كتابة metadata لـ {sha256}: {e}") from e


def convert_to_jsonl(
    processed_dir: Path,
    output:        Path,
    min_quality:   int = 0,
) -> int:
    """
    ✅ إصلاح Bug 2: إزالة del reports من finally — لا حاجة لها، GC يتولى الأمر
    ✅ إصلاح Bug 3: copy.copy() للـ fallback dicts لتجنب تشارك المرجع
    """
    output.parent.mkdir(parents=True, exist_ok=True)
    written = skipped = 0

    with open(output, "w", encoding="utf-8") as out_f:
        for sample_dir in sorted(processed_dir.iterdir()):
            if not sample_dir.is_dir():
                continue

            lf = sample_dir / "label.txt"
            qf = sample_dir / "quality_score.txt"

            if not lf.exists():
                continue

            try:
                qs = int(qf.read_text(encoding="utf-8").strip()) if qf.exists() else 0
            except (ValueError, OSError):
                qs = 0

            if qs < min_quality:
                skipped += 1
                continue

            try:
                label  = int(lf.read_text(encoding="utf-8").strip())
                fam_f  = sample_dir / "family.txt"
                family = fam_f.read_text(encoding="utf-8").strip() if fam_f.exists() else "unknown"

                reports: Dict[str, Dict] = {}

                for env in ("env_vanilla", "env_hardened", "env_baremetal_mimic"):
                    p = sample_dir / f"{env}.json"
                    if p.exists():
                        try:
                            with open(p, encoding="utf-8") as rf:
                                reports[env] = json.load(rf)
                        except json.JSONDecodeError as je:
                            log.warning("JSON تالف في %s/%s.json: %s",
                                        sample_dir.name, env, je)
                            reports[env] = {}
                        except OSError as oe:
                            log.warning("خطأ قراءة %s/%s.json: %s",
                                        sample_dir.name, env, oe)
                            reports[env] = {}

                if "env_vanilla" not in reports or not reports["env_vanilla"]:
                    log.debug("تخطّي %s: لا يوجد env_vanilla صحيح", sample_dir.name)
                    skipped += 1
                    continue

                # ✅ Bug 3: استخدام copy لتجنب تشارك المرجع مع env_vanilla
                if "env_hardened" not in reports or not reports["env_hardened"]:
                    reports["env_hardened"] = copy.copy(reports["env_vanilla"])
                if "env_baremetal_mimic" not in reports or not reports["env_baremetal_mimic"]:
                    reports["env_baremetal_mimic"] = copy.copy(reports["env_vanilla"])

                out_f.write(json.dumps({
                    "sha256":  sample_dir.name,
                    "label":   label,
                    "family":  family,
                    "reports": reports,
                }, ensure_ascii=False) + "\n")

                written += 1

            except Exception as e:
                log.error("خطأ في معالجة %s: %s", sample_dir.name, e)
                skipped += 1

            # ✅ Bug 2: لا del reports — reports متغير محلي داخل try،
            # Python يحرره تلقائياً عند انتهاء كل iteration

    log.info("JSONL: كتب %d عينة، تخطى %d", written, skipped)
    return written


def print_stats(jsonl_path: Path) -> None:
    """يطبع إحصائيات dataset.jsonl."""
    total    = 0
    antivm   = 0
    benign   = 0
    families: Counter = Counter()

    with open(jsonl_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                s = json.loads(line)
            except json.JSONDecodeError:
                continue

            total += 1
            if s.get("label") == 1:
                antivm += 1
            else:
                benign += 1
            families[s.get("family", "?")] += 1

    def bar(n: int, mx: int) -> str:
        return "█" * max(1, n * 30 // max(mx, 1))

    max_fam = max(families.values()) if families else 1

    print(f"\n{'═'*60}")
    print(f"  Dataset: {jsonl_path}")
    print(f"{'═'*60}")
    print(f"  إجمالي:      {total:,}")
    print(f"  Anti-VM (1): {antivm:,}  ({antivm/max(total,1):.1%})")
    print(f"  Benign  (0): {benign:,}  ({benign/max(total,1):.1%})")
    print(f"\n  أكثر 10 عائلات:")
    for fam, cnt in families.most_common(10):
        print(f"    {fam:<28} {cnt:>4}  {bar(cnt, max_fam)}")
    print(f"{'═'*60}\n")


# ════════════════════════════════════════════════════════════════════
#  MAIN COMMANDS
# ════════════════════════════════════════════════════════════════════

def cmd_process(args) -> None:
    reader      = AvastCapeReader()
    detector    = AntiVMDetector()
    synthesizer = EnvironmentSynthesizer()

    args.output.mkdir(parents=True, exist_ok=True)
    reports = reader.find_reports(args.input, limit=args.limit)

    if not reports:
        log.error("لا ملفات JSON في %s", args.input)
        return

    total = processed = skipped = failed = 0
    label_dist:   Counter = Counter()
    quality_dist: Counter = Counter()

    for i, json_path in enumerate(reports):
        total += 1
        sha256  = json_path.stem.lower()
        try:
            out_dir = safe_child(args.output, sha256)
        except ValidationError as exc:
            log.warning("تخطّي %s: %s", json_path.name, exc)
            skipped += 1
            continue

        if (out_dir / "label.txt").exists() and not getattr(args, "force", False):
            skipped += 1
            continue

        if (i + 1) % 50 == 0 or i == 0:
            log.info(
                "[%d/%d] %.1f%% — %s...",
                i + 1, len(reports),
                (i + 1) / len(reports) * 100,
                sha256[:20],
            )

        vanilla = reader.read_report(json_path)
        if vanilla is None:
            failed += 1
            continue

        family = reader.extract_family(vanilla, json_path)
        label, score_val, reason = detector.score(vanilla, family)
        label_dist[label] += 1

        try:
            seed = stable_seed(sha256)
            v, hardened, baremetal = synthesizer.synthesize(
                vanilla, is_anti_vm=(label == 1), seed=seed,
            )
        except Exception as e:
            log.error("فشل توليد البيئات لـ %s: %s", sha256[:16], e)
            failed += 1
            continue

        qs = quality_score(v, hardened)
        quality_dist[qs // 3] += 1

        if qs < args.min_quality:
            log.debug("تجاهل %s (جودة=%d < %d)", sha256[:16], qs, args.min_quality)
            skipped += 1
            continue

        try:
            save_sample(
                sha256, v, hardened, baremetal,
                label, family, reason, qs, args.output,
            )
            processed += 1
        except Exception as e:
            log.error("فشل حفظ %s: %s", sha256[:16], e)
            failed += 1

    print(f"\n{'═'*60}")
    print(f"  اكتملت المعالجة")
    print(f"{'═'*60}")
    print(f"  إجمالي:        {total:,}")
    print(f"  ✅ معالج:      {processed:,}")
    print(f"  ⏭  متخطى:     {skipped:,}")
    print(f"  ✗  فاشل:      {failed:,}")
    print(f"  Anti-VM (1):   {label_dist[1]:,}")
    print(f"  Benign  (0):   {label_dist[0]:,}")
    print(f"  📁 المخرج:     {args.output.absolute()}/")
    print(f"{'═'*60}")


def cmd_convert(args) -> None:
    n = convert_to_jsonl(args.input, args.output, args.min_quality)
    print(f"\n✅ {n} عينة → {args.output}")


def cmd_stats(args) -> None:
    print_stats(args.data)


def cmd_full(args) -> None:
    processed_dir = args.output / "processed"
    dataset_out   = args.output / "dataset.jsonl"

    class _PArgs:
        input       = args.input
        output      = processed_dir
        limit       = args.limit
        min_quality = args.min_quality
        force       = getattr(args, "force", False)

    class _CArgs:
        input       = processed_dir
        output      = dataset_out
        min_quality = args.min_quality

    class _SArgs:
        data = dataset_out

    log.info("═══ الخطوة 1: معالجة التقارير ═══")
    cmd_process(_PArgs())

    log.info("═══ الخطوة 2: التحويل إلى JSONL ═══")
    cmd_convert(_CArgs())

    log.info("═══ الخطوة 3: الإحصائيات ═══")
    cmd_stats(_SArgs())


def main() -> None:
    p = argparse.ArgumentParser(
        description="Avast CTU CAPE Dataset Processor — ALL BUGS FIXED",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    sub = p.add_subparsers(dest="command")

    pr = sub.add_parser("process")
    pr.add_argument("--input",       type=Path, required=True)
    pr.add_argument("--output",      type=Path, required=True)
    pr.add_argument("--limit",       type=int,  default=0)
    pr.add_argument("--min-quality", type=int,  default=2)
    pr.add_argument("--force",       action="store_true")

    cv = sub.add_parser("convert")
    cv.add_argument("--input",       type=Path, required=True)
    cv.add_argument("--output",      type=Path, default=Path("data/dataset.jsonl"))
    cv.add_argument("--min-quality", type=int,  default=2)

    st = sub.add_parser("stats")
    st.add_argument("--data", type=Path, required=True)

    fu = sub.add_parser("full")
    fu.add_argument("--input",       type=Path, required=True)
    fu.add_argument("--output",      type=Path, default=Path("data/"))
    fu.add_argument("--limit",       type=int,  default=0)
    fu.add_argument("--min-quality", type=int,  default=2)

    args = p.parse_args()

    dispatch = {
        "process": cmd_process,
        "convert": cmd_convert,
        "stats":   cmd_stats,
        "full":    cmd_full,
    }

    if args.command in dispatch:
        dispatch[args.command](args)
    else:
        p.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()