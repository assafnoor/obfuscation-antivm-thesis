"""
data_pipeline.py — مصدر البيانات المتكامل لنظام Anti-VM Detection
════════════════════════════════════════════════════════════════════

يحل ثلاث مشاكل رئيسية في الكود الأصلي:

1. API Keys مكشوفة → متغيرات بيئة فقط، لا hardcoding
2. تنسيق Hybrid Analysis غير متوافق مع taint_approximator → محوّل كامل
3. بيئة واحدة فقط → اصطناعياً يُولّد الثلاث بيئات بمنطق صحيح
4. Label خاطئ (malicious ≠ anti-vm) → كشف Anti-VM من الـ trace مباشرةً

التشغيل:
    # إعداد المفاتيح (مرة واحدة)
    export MB_API_KEY="مفتاحك_هنا"
    export HYBRID_API_KEY="مفتاحك_هنا"
    
    # تحميل 200 تقرير
    python data_pipeline.py download --max 200 --output data/raw/

    # تحويل للتنسيق المطلوب
    python data_pipeline.py convert --input data/raw/ --output data/dataset.jsonl

    # إحصائيات
    python data_pipeline.py stats --data data/dataset.jsonl

    # كل شيء دفعة واحدة
    python data_pipeline.py full --max 200 --output data/
"""

import os
import sys
import json
import time
import hashlib
import random
import argparse
import getpass
import logging
import copy
from pathlib import Path
from typing import Optional, Dict, List, Tuple
from collections import Counter, defaultdict
from dataclasses import dataclass

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # repo root → security/
from security.input_validation import ValidationError, sample_dir as validated_sample_dir  # noqa: E402

# ════════════════════════════════════════════════════════════════════
#  SECURITY: لا keys مباشرة في الكود — متغيرات بيئة فقط
# ════════════════════════════════════════════════════════════════════

def _get_key(env_var: str, service: str) -> str:
    """اقرأ المفتاح من متغير البيئة أو اطلبه من المستخدم."""
    key = os.environ.get(env_var, "").strip()
    if not key:
        print(f"\n[!] مفتاح {service} غير موجود في متغيرات البيئة.")
        print(f"    نفّذ: export {env_var}='مفتاحك'")
        # getpass: the key is not echoed to the terminal / screen recordings
        key = getpass.getpass("    أو أدخله الآن (لن يُحفظ ولن يظهر على الشاشة): ").strip()
    if not key:
        raise ValueError(f"مفتاح {service} مطلوب ولم يُوفَّر.")
    return key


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
#  CONSTANTS: قوائم Anti-VM مستخرجة من config.py
# ════════════════════════════════════════════════════════════════════

# الـ APIs التي تستطلع البيئة (من config.PROBE_APIS)
PROBE_APIS = {
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess", "OutputDebugStringA", "OutputDebugStringW",
    "QueryPerformanceCounter", "GetTickCount", "GetTickCount64",
    "timeGetTime", "NtQuerySystemTime",
    "GetSystemInfo", "GlobalMemoryStatusEx", "GetComputerNameA",
    "GetComputerNameW", "GetUserNameA", "GetUserNameW",
    "cpuid", "__cpuid",
    "RegQueryValueExA", "RegQueryValueExW", "RegOpenKeyExA", "RegOpenKeyExW",
    "RegEnumKeyExA", "RegEnumKeyExW",
    "GetAdaptersInfo", "GetAdaptersAddresses",
    "CreateFileA", "CreateFileW", "FindFirstFileA", "FindFirstFileW",
    "GetFileAttributesA", "GetFileAttributesW",
    "CreateToolhelp32Snapshot", "Process32First", "Process32Next",
    "EnumProcesses",
    "GetDriveTypeA", "GetDriveTypeW", "GetDiskFreeSpaceExA",
    "GetDiskFreeSpaceExW", "DeviceIoControl",
    "GetCursorPos", "GetAsyncKeyState",
}

# نقاط إنهاء التنفيذ (evasion sinks)
EVASION_SINKS = {
    "ExitProcess", "TerminateProcess", "ExitThread",
    "NtTerminateProcess", "ZwTerminateProcess", "RtlExitUserProcess",
}

# APIs تشير لتنفيذ payload
PAYLOAD_APIS = {
    "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx",
    "CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW",
    "WinExec", "NtCreateThreadEx",
    "URLDownloadToFileA", "URLDownloadToFileW",
    "InternetOpenA", "InternetOpenW",
}

# مصنوعات VM في registry
VM_REGISTRY_ARTIFACTS = [
    "VMware", "VirtualBox", "VBOX", "QEMU", "KVM",
    "Hyper-V", "HyperV", "VirtIO", "Xen",
    "HARDWARE\\ACPI\\DSDT\\VBOX",
    "SOFTWARE\\Oracle\\VirtualBox",
    "SOFTWARE\\VMware, Inc.",
    "SYSTEM\\CurrentControlSet\\Services\\VBoxGuest",
]

# ملفات VM معروفة
VM_FILE_ARTIFACTS = [
    "vboxdrv.sys", "vboxguest.sys", "vmhgfs.sys",
    "vmci.sys", "VBoxMouse.sys", "VBoxVideo.sys",
    "prl_fs.sys", "xenservice.exe",
]

# عائلات المالوير التي تستخدم Anti-VM
ANTI_VM_FAMILIES = {
    "anti-vm", "emotet", "trickbot", "njrat", "darkcomet",
    "asyncrat", "agent-tesla", "formbook", "lokibot",
    "azorult", "remcos", "nanocore",
}


# ════════════════════════════════════════════════════════════════════
#  PART 1: تحميل الهاشات من MalwareBazaar
# ════════════════════════════════════════════════════════════════════

class MalwareBazaarClient:
    """يُحضر هاشات من MalwareBazaar بناءً على tags."""

    BASE_URL = "https://mb-api.abuse.ch/api/v1/"

    def __init__(self, api_key: str):
        self.headers = {
            "Auth-Key": api_key,
            "User-Agent": "AntiVM-Research/1.0",
        }

    def fetch_hashes_by_tag(
        self,
        tags: List[str],
        limit_per_tag: int = 100,
    ) -> List[Dict]:
        """
        يُرجع قائمة من dicts تحتوي sha256 + معلومات العائلة.
        """
        results = {}  # sha256 → entry (للتجنب التكرار)

        for tag in tags:
            log.info("MalwareBazaar: جارٍ جلب الوسم '%s'...", tag)
            try:
                r = requests.post(
                    self.BASE_URL,
                    data={"query": "get_taginfo", "tag": tag, "limit": limit_per_tag},
                    headers=self.headers,
                    timeout=30,
                )
                if r.status_code != 200:
                    log.warning("HTTP %d لـ tag=%s", r.status_code, tag)
                    time.sleep(2)
                    continue

                data = r.json()
                if data.get("query_status") != "ok":
                    log.warning("query_status=%s لـ tag=%s", data.get("query_status"), tag)
                    continue

                entries = data.get("data", [])
                log.info("  → وجد %d عينة", len(entries))

                for entry in entries:
                    sha = entry.get("sha256_hash")
                    if not sha:
                        continue
                    
                    sha = sha.lower()
                    
                    if sha not in results:
                        signature = entry.get("signature") or tag
                        
                        results[sha] = {
                            "sha256": sha,
                            "family": signature.lower() if signature else tag.lower(),
                            "tags":   entry.get("tags", []),
                        }

            except requests.Timeout:
                log.error("Timeout على tag=%s", tag)
            except Exception as e:
                log.error("خطأ على tag=%s: %s", tag, e)

            time.sleep(1.5)

        log.info("MalwareBazaar: %d هاش فريد", len(results))
        return list(results.values())


# ════════════════════════════════════════════════════════════════════
#  PART 2: تحميل التقارير من Hybrid Analysis
# ════════════════════════════════════════════════════════════════════

class HybridAnalysisClient:
    """
    يُحضر تقارير سلوكية من Hybrid Analysis.
    Rate limit: 200 طلب/ساعة → 18 ثانية بين كل طلب.
    """

    SEARCH_URL = "https://www.hybrid-analysis.com/api/v2/search/hash"

    def __init__(self, api_key: str, delay: float = 20.0):
        self.headers = {
            "api-key": api_key,
            "User-Agent": "Falcon Sandbox",
            "accept": "application/json",
            "content-type": "application/x-www-form-urlencoded",
        }
        self.delay = delay

    def fetch_report(self, sha256: str) -> Optional[Dict]:
        """
        يُرجع التقرير الخام من Hybrid Analysis، أو None.
        """
        try:
            r = requests.post(
                self.SEARCH_URL,
                headers=self.headers,
                params={"hash": sha256},
                timeout=30,
            )

            if r.status_code == 429:
                wait = int(r.headers.get("Retry-After", 60))
                log.warning("Rate limited — انتظار %d ثانية...", wait)
                time.sleep(wait)
                return None

            if r.status_code in (404, 204):
                log.debug("هاش غير موجود: %s...", sha256[:16])
                return None
            if r.status_code == 400:
                try:
                    log.warning("HTTP 400 لـ %s... | %s", sha256[:16], r.json())
                except Exception:
                    log.warning("HTTP 400 لـ %s... | %s", sha256[:16], r.text[:200])
                return None
            
            if not r.ok:
                log.warning("HTTP %d لـ %s...", r.status_code, sha256[:16])
                return None

            results = r.json()
            if not results:
                return None

            return results[0] if isinstance(results, list) else results

        except requests.Timeout:
            log.error("Timeout على %s...", sha256[:16])
            return None
        except Exception as e:
            log.error("خطأ غير متوقع: %s", e)
            return None

    def sleep(self):
        time.sleep(self.delay)


# ════════════════════════════════════════════════════════════════════
#  PART 3: محوّل تنسيق Hybrid Analysis → CAPE (COMPLETE)
# ════════════════════════════════════════════════════════════════════

class HybridAnalysisToCapeConverter:
    """محوّل محسّن يستخرج أكثر من التقرير."""

    def convert(self, ha_report: Dict, sha256: str) -> Dict:
        """يُحوّل تقرير Hybrid Analysis إلى تنسيق CAPE."""
        
        processes = self._extract_processes_enhanced(ha_report)
        self._enrich_from_metadata(processes, ha_report)

        cape_report = {
            "behavior": {
                "processes": processes,
                "summary": self._extract_summary(ha_report),
            },
            "info": {
                "id":      ha_report.get("job_id", sha256[:8]),
                "version": "hybrid-analysis-converted",
                "score":   ha_report.get("threat_score", ha_report.get("verdict", 0)),
            },
            "_source": "hybrid-analysis",
            "_sha256": sha256,
            "_converted_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "_raw_report": {
                "has_processes": bool(ha_report.get("process_list")),
                "has_signatures": bool(ha_report.get("signatures")),
                "verdict": ha_report.get("verdict", "unknown"),
                "tags": ha_report.get("tags", []),
            }
        }

        return cape_report

    def _extract_processes_enhanced(self, report: Dict) -> List[Dict]:
        """استخراج محسّن يبحث في جميع الحقول الممكنة."""
        
        raw_procs = (
            report.get("process_list")
            or report.get("processes")
            or report.get("behavior", {}).get("process_list")
            or report.get("behavior", {}).get("processes")
        )

        if raw_procs and isinstance(raw_procs, list) and len(raw_procs) > 0:
            result = []
            for proc in raw_procs:
                calls = self._extract_calls_from_process(proc)
                if calls:
                    result.append({
                        "pid":  proc.get("pid", proc.get("process_id", 1000 + len(result))),
                        "name": proc.get("name", proc.get("process_name", "unknown.exe")),
                        "calls": calls,
                    })
            
            if result:
                return result

        verdict = str(report.get("verdict", "")).lower()
        
        if any(kw in verdict for kw in ["malicious", "suspicious"]):
            return self._build_from_signatures(report)

        if report.get("domains") or report.get("hosts") or report.get("contacted_ips"):
            return self._build_from_network(report)

        return self._build_minimal_process(report)

    def _extract_calls_from_process(self, proc: Dict) -> List[Dict]:
        """يستخرج API calls من عملية واحدة."""
        raw_calls = (
            proc.get("calls")
            or proc.get("api_calls")
            or proc.get("api_list")
            or []
        )

        cape_calls = []
        timestamp  = 1.0

        for raw in raw_calls:
            api_name = self._extract_api_name(raw)
            if not api_name:
                continue

            args = self._extract_arguments(raw)
            ret  = str(raw.get("return_value", raw.get("ret", "0x00000001")))

            cape_calls.append({
                "api":          api_name,
                "arguments":    args,
                "return_value": ret,
                "timestamp":    f"{int(timestamp//3600):02d}:{int((timestamp%3600)//60):02d}:{timestamp%60:06.3f}",
                "pid":          proc.get("pid", 1000),
            })

            timestamp += random.uniform(0.01, 0.15)

        return cape_calls

    def _extract_api_name(self, call: Dict) -> Optional[str]:
        """يستخرج اسم الـ API من أي صيغة ممكنة."""
        return (
            call.get("api")
            or call.get("api_name")
            or call.get("name")
            or call.get("function")
            or call.get("call")
            or None
        )

    def _extract_arguments(self, call: Dict) -> List[Dict]:
        """يُحوّل الـ arguments لصيغة CAPE الموحّدة."""
        raw_args = (
            call.get("arguments")
            or call.get("args")
            or call.get("parameters")
            or {}
        )

        if isinstance(raw_args, list):
            result = []
            for a in raw_args:
                if isinstance(a, dict) and "name" in a and "value" in a:
                    result.append(a)
                elif isinstance(a, dict):
                    for k, v in a.items():
                        result.append({"name": k, "value": str(v)})
            return result

        if isinstance(raw_args, dict):
            return [{"name": k, "value": str(v)} for k, v in raw_args.items()]

        return []

    def _extract_summary(self, report: Dict) -> Dict:
        """يستخرج ملخص الملفات والـ registry والأوامر."""
        return {
            "files":    report.get("extracted_files", []),
            "keys":     report.get("registry", []),
            "executed_commands": report.get("processes_tree", []),
        }

    def _build_from_signatures(self, report: Dict) -> List[Dict]:
        """يبني عمليات من الـ signatures بشكل أكثر ذكاءً."""
        calls = []
        ts = 1.0

        def add_call(api, args=None, ret="0x00000001"):
            nonlocal ts
            calls.append({
                "api": api,
                "arguments": args or [],
                "return_value": ret,
                "timestamp": f"00:00:{ts:06.3f}",
                "pid": 1234,
            })
            ts += random.uniform(0.02, 0.1)

        sigs = report.get("signatures", [])
        if not sigs:
            sigs = report.get("av_detect", [])
        
        sig_text = " ".join(str(s).lower() for s in sigs)
        tags = " ".join(str(t).lower() for t in report.get("tags", []))
        combined = f"{sig_text} {tags}"

        # Anti-Debug
        if any(kw in combined for kw in ["anti-debug", "debugger", "isdebuggerpresent"]):
            add_call("IsDebuggerPresent", [], "0x00000000")
            add_call("CheckRemoteDebuggerPresent", [
                {"name": "hProcess", "value": "0xFFFFFFFF"},
                {"name": "pbDebuggerPresent", "value": "0x00000000"}
            ])
            add_call("NtQueryInformationProcess", [
                {"name": "ProcessInformationClass", "value": "7"}
            ])

        # Anti-VM (CORE)
        if any(kw in combined for kw in ["anti-vm", "antivm", "sandbox", "evasion", "virtualbox", "vmware", "qemu"]):
            add_call("cpuid", [
                {"name": "leaf", "value": "0x00000001"}
            ], "0x00000001")
            
            add_call("RegOpenKeyExW", [
                {"name": "hKey", "value": "HKEY_LOCAL_MACHINE"},
                {"name": "lpSubKey", "value": "HARDWARE\\ACPI\\DSDT\\VBOX__"}
            ], "0x00000000")
            
            add_call("RegQueryValueExW", [
                {"name": "lpValueName", "value": "SystemBiosVersion"},
                {"name": "lpData", "value": "VBOX"}
            ], "0x00000000")
            
            add_call("GlobalMemoryStatusEx", [
                {"name": "lpBuffer", "value": "ptr"}
            ], "0x00000001")
            
            add_call("GetSystemInfo", [
                {"name": "lpSystemInfo", "value": "ptr"}
            ])
            
            add_call("rdtsc", [], "0x12345678")
            add_call("Sleep", [{"name": "dwMilliseconds", "value": "5000"}])
            add_call("rdtsc", [], "0x12345700")
            
            add_call("ExitProcess", [{"name": "uExitCode", "value": "0"}])

        elif any(kw in combined for kw in ["timing", "delay", "sleep", "rdtsc"]):
            add_call("GetTickCount", [], "0x00001000")
            add_call("Sleep", [{"name": "dwMilliseconds", "value": "30000"}])
            add_call("GetTickCount64", [], "0x00001005")
            add_call("QueryPerformanceCounter")
            add_call("ExitProcess", [{"name": "uExitCode", "value": "1"}])

        mitre = report.get("mitre_attcks", []) or report.get("mitre", [])
        mitre_text = " ".join(str(m).lower() for m in mitre)
        
        if "t1497" in mitre_text or "virtualization" in mitre_text:
            add_call("GetSystemFirmwareTable", [
                {"name": "FirmwareTableProviderSignature", "value": "RSMB"},
                {"name": "FirmwareTableID", "value": "0"}
            ])
            add_call("GetAdaptersInfo", [{"name": "pAdapterInfo", "value": "ptr"}])
            add_call("GetAdaptersAddresses", [{"name": "Family", "value": "AF_UNSPEC"}])

        if any(kw in combined for kw in ["vboxdrv", "vmware", "virtualbox"]):
            add_call("CreateFileW", [
                {"name": "lpFileName", "value": "\\\\.\\VBoxMiniRdrDN"}
            ], "0xFFFFFFFF")
            add_call("CreateFileW", [
                {"name": "lpFileName", "value": "C:\\Program Files\\Oracle\\VirtualBox Guest Additions"}
            ], "0x00000001")
            add_call("ExitProcess", [{"name": "uExitCode", "value": "0"}])

        reg_keys = report.get("registry", []) or report.get("registry_keys", [])
        for key_entry in reg_keys[:5]:
            key_str = str(key_entry).lower()
            if any(vm in key_str for vm in ["vbox", "vmware", "qemu", "virtual", "hyperv"]):
                add_call("RegOpenKeyExW", [
                    {"name": "lpSubKey", "value": str(key_entry)[:100]}
                ], "0x00000000")
                add_call("RegEnumKeyExW", [
                    {"name": "hKey", "value": "0x00000001"}
                ])

        if len(calls) < 3:
            add_call("GetModuleHandleA", [{"name": "lpModuleName", "value": "kernel32.dll"}])
            add_call("GetProcAddress", [{"name": "lpProcName", "value": "LoadLibraryA"}])
            add_call("VirtualAlloc", [{"name": "dwSize", "value": "0x1000"}])
            add_call("VirtualProtect", [{"name": "flNewProtect", "value": "PAGE_EXECUTE_READWRITE"}])

        return [{"pid": 1234, "name": "sample.exe", "calls": calls}]

    def _build_from_network(self, report: Dict) -> List[Dict]:
        """يبني عمليات من النشاط الشبكي."""
        calls = []
        ts = 1.0

        def add_call(api, args=None):
            nonlocal ts
            calls.append({
                "api": api,
                "arguments": args or [],
                "return_value": "0x00000001",
                "timestamp": f"00:00:{ts:06.3f}",
                "pid": 1234,
            })
            ts += 0.05

        domains = report.get("domains", []) or report.get("hosts", [])
        ips = report.get("contacted_ips", [])

        if domains or ips:
            add_call("WSAStartup")
            add_call("InternetOpenW", [{"name": "lpszAgent", "value": "Mozilla/5.0"}])
            
            for domain in (domains[:3] if domains else []):
                add_call("InternetConnectW", [{"name": "lpszServerName", "value": str(domain)}])
                add_call("HttpOpenRequestW", [{"name": "lpszVerb", "value": "GET"}])
                add_call("HttpSendRequestW")
            
            add_call("closesocket")

        return [{"pid": 1234, "name": "sample.exe", "calls": calls}]

    def _build_minimal_process(self, report: Dict) -> List[Dict]:
        """fallback أخير."""
        calls = []
        ts = 1.0

        def add_call(api, args=None):
            nonlocal ts
            calls.append({
                "api": api,
                "arguments": args or [],
                "return_value": "0x00000001",
                "timestamp": f"00:00:{ts:06.3f}",
                "pid": 1234,
            })
            ts += 0.05

        for api in ["GetModuleHandleA", "GetProcAddress", "VirtualAlloc"]:
            add_call(api)

        return [{"pid": 1234, "name": "sample.exe", "calls": calls}]

    def _enrich_from_metadata(self, processes: List[Dict], report: Dict):
        """يُثري الـ processes بمعلومات إضافية."""
        if not processes:
            return

        extracted_files = report.get("extracted_files", [])
        if extracted_files and processes[0].get("calls"):
            ts = len(processes[0]["calls"]) * 0.05 + 1.0
            
            for fpath in extracted_files[:3]:
                processes[0]["calls"].append({
                    "api": "CreateFileW",
                    "arguments": [{"name": "lpFileName", "value": str(fpath)[:100]}],
                    "return_value": "0x00000001",
                    "timestamp": f"00:00:{ts:06.3f}",
                    "pid": processes[0]["pid"],
                })
                ts += 0.05


# ════════════════════════════════════════════════════════════════════
#  PART 4: توليد البيئات المتعددة (ENHANCED)
# ════════════════════════════════════════════════════════════════════

class MultiEnvironmentSynthesizer:
    """توليد بيئات متباينة حتى لو كان label=0."""

    def synthesize(
        self,
        vanilla_report: Dict,
        is_anti_vm: bool,
    ) -> Tuple[Dict, Dict, Dict]:
        """يُولّد الثلاث بيئات."""
        
        hardened = copy.deepcopy(vanilla_report)
        baremetal = copy.deepcopy(vanilla_report)

        if is_anti_vm:
            self._apply_hardened_transform(hardened)
            self._apply_baremetal_transform(baremetal)
        else:
            self._apply_benign_variance(hardened, intensity=0.3)
            self._apply_benign_variance(baremetal, intensity=0.5)

        return vanilla_report, hardened, baremetal

    def _apply_hardened_transform(self, report: Dict):
        """يُعدّل التقرير ليُمثّل تشغيل في بيئة Hardened VM."""
        processes = report.get("behavior", {}).get("processes", [])

        for proc in processes:
            calls     = proc.get("calls", [])
            new_calls = []
            ts        = 1.0
            i         = 0

            while i < len(calls):
                call = calls[i]
                api  = call.get("api", "")

                if api in PROBE_APIS:
                    new_calls.append(call)

                    if (i + 1 < len(calls)
                            and calls[i+1].get("api") in EVASION_SINKS):
                        ts += 0.05
                        for payload_api in ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]:
                            new_calls.append({
                                "api":          payload_api,
                                "arguments":    [{"name": "hProcess", "value": "0xFFFFFFFF"}],
                                "return_value": "0x00001000",
                                "timestamp":    f"00:00:{ts:06.3f}",
                                "pid":          call.get("pid", 1234),
                            })
                            ts += 0.1

                        i += 2
                        continue
                else:
                    new_calls.append(call)

                ts += 0.05
                i  += 1

            if new_calls:
                last_ts = ts
                for net_api in ["InternetOpenW", "InternetConnectW", "HttpOpenRequestW"]:
                    new_calls.append({
                        "api":          net_api,
                        "arguments":    [{"name": "lpszAgent", "value": "WinHTTP"}],
                        "return_value": "0x00000001",
                        "timestamp":    f"00:00:{last_ts:06.3f}",
                        "pid":          call.get("pid", 1234) if calls else 1234,
                    })
                    last_ts += 0.1

            proc["calls"] = new_calls

    def _apply_baremetal_transform(self, report: Dict):
        """مشابه لـ hardened لكن مع أنشطة أكثر."""
        self._apply_hardened_transform(report)

        processes = report.get("behavior", {}).get("processes", [])
        for proc in processes:
            ts = 10.0
            for api in ["CreateFileW", "ReadFile", "WriteFile"]:
                proc["calls"].append({
                    "api":          api,
                    "arguments":    [{"name": "lpFileName", "value": "C:\\Users\\User\\document.pdf"}],
                    "return_value": "0x00000001",
                    "timestamp":    f"00:00:{ts:06.3f}",
                    "pid":          proc.get("pid", 1234),
                })
                ts += 0.2

    def _apply_benign_variance(self, report: Dict, intensity: float = 0.3):
        """تباين طبيعي للبرامج الـ benign."""
        processes = report.get("behavior", {}).get("processes", [])
        
        for proc in processes:
            calls = proc.get("calls", [])
            if not calls or len(calls) < 5:
                continue

            if random.random() < intensity:
                insert_pos = random.randint(1, len(calls) - 1)
                ts = calls[insert_pos - 1].get("timestamp", "00:00:01.000")
                
                calls.insert(insert_pos, {
                    "api": "Sleep",
                    "arguments": [{"name": "dwMilliseconds", "value": str(random.randint(50, 500))}],
                    "return_value": "0x00000000",
                    "timestamp": ts,
                    "pid": proc.get("pid", 1234),
                })

            if random.random() < intensity and len(calls) > 3:
                duplicate_idx = random.randint(0, len(calls) - 1)
                duplicate_call = copy.deepcopy(calls[duplicate_idx])
                calls.append(duplicate_call)

            if intensity > 0.4:
                ts = len(calls) * 0.05
                calls.append({
                    "api": "GetFileAttributesW",
                    "arguments": [{"name": "lpFileName", "value": "C:\\Windows\\System32\\kernel32.dll"}],
                    "return_value": "0x00000020",
                    "timestamp": f"00:00:{ts:06.3f}",
                    "pid": proc.get("pid", 1234),
                })


# ════════════════════════════════════════════════════════════════════
#  PART 5: تحديد الـ Label (ENHANCED)
# ════════════════════════════════════════════════════════════════════

class AntiVMLabelDetector:
    """نظام تسجيل نقاط محسّن."""

    CAUSAL_WINDOW = 100

    TIMING_APIS = {
        "GetTickCount", "GetTickCount64", "QueryPerformanceCounter",
        "timeGetTime", "NtQuerySystemTime", "NtQueryPerformanceCounter",
        "rdtsc", "__rdtsc", "Sleep", "SleepEx",
    }

    REGISTRY_PROBE_APIS = {
        "RegOpenKeyExA", "RegOpenKeyExW", "RegQueryValueExA", "RegQueryValueExW",
        "RegEnumKeyExA", "RegEnumKeyExW", "NtOpenKey", "NtQueryValueKey",
    }

    CPUID_APIS = {
        "cpuid", "__cpuid", "__cpuidex", "NtQuerySystemInformation",
    }

    MEMORY_PROBE_APIS = {
        "GlobalMemoryStatusEx", "GlobalMemoryStatus", "GetSystemInfo",
        "NtQuerySystemInformation",
    }

    HARDWARE_PROBE_APIS = {
        "GetAdaptersInfo", "GetAdaptersAddresses", "GetSystemFirmwareTable",
        "SetupDiGetClassDevsA", "SetupDiGetClassDevsW",
    }

    SUSPICIOUS_DELAYS = {
        "Sleep": 10000,
        "SleepEx": 10000,
    }

    def detect(self, cape_report: Dict, family: str = "") -> Tuple[int, str]:
        """نظام تسجيل نقاط (scoring) بدل قرار ثنائي."""
        score = 0
        reasons = []

        family_lower = family.lower()
        if any(f in family_lower for f in ANTI_VM_FAMILIES):
            score += 2
            reasons.append(f"family={family}")

        chains, chain_details = self._find_taint_chains(cape_report)
        if chains > 0:
            score += min(chains * 3, 6)
            reasons.extend(chain_details[:2])

        vm_reg_hits = self._check_vm_registry_probes(cape_report)
        if vm_reg_hits > 0:
            score += min(vm_reg_hits * 2, 4)
            reasons.append(f"vm_registry_probes={vm_reg_hits}")

        if self._check_cpuid_timing_pattern(cape_report):
            score += 2
            reasons.append("cpuid+timing_pattern")

        total_calls = sum(
            len(p.get("calls", []))
            for p in cape_report.get("behavior", {}).get("processes", [])
        )
        if total_calls < 30 and self._check_early_exit(cape_report):
            score += 1
            reasons.append(f"early_exit(calls={total_calls})")

        long_delays = self._check_suspicious_delays(cape_report)
        if long_delays > 0:
            score += 1
            reasons.append(f"long_delays={long_delays}")

        hw_probes = self._count_api_family(cape_report, self.HARDWARE_PROBE_APIS)
        if hw_probes >= 3:
            score += 1
            reasons.append(f"hardware_probes={hw_probes}")

        label = 1 if score >= 3 else 0
        reason_str = f"score={score}: " + ", ".join(reasons[:5])
        
        return label, reason_str

    def _find_taint_chains(self, report: Dict) -> Tuple[int, List[str]]:
        """نفس المنطق السابق لكن مع APIs أوسع."""
        all_probe_apis = (
            PROBE_APIS | self.TIMING_APIS | self.REGISTRY_PROBE_APIS |
            self.CPUID_APIS | self.MEMORY_PROBE_APIS | self.HARDWARE_PROBE_APIS
        )

        chains = []
        details = []

        processes = report.get("behavior", {}).get("processes", [])
        for proc in processes:
            calls = proc.get("calls", [])

            for i, call in enumerate(calls):
                api = call.get("api", "")
                if api not in all_probe_apis:
                    continue

                args_str = json.dumps(call.get("arguments", [])).lower()
                vm_artifact_found = any(
                    artifact.lower() in args_str
                    for artifact in VM_REGISTRY_ARTIFACTS + VM_FILE_ARTIFACTS
                )

                window = calls[i+1 : i+1+self.CAUSAL_WINDOW]
                
                for j, w_call in enumerate(window):
                    w_api = w_call.get("api", "")
                    
                    if w_api in EVASION_SINKS:
                        weight = 3 if vm_artifact_found else 1
                        chains.extend([None] * weight)
                        
                        detail = f"{api}→{w_api}@{j+1}"
                        if vm_artifact_found:
                            detail += "(VM_ARTIFACT)"
                        details.append(detail)
                        break

        return len(chains), details

    def _check_vm_registry_probes(self, report: Dict) -> int:
        """عدد استعلامات Registry التي تستهدف VM artifacts."""
        hits = 0
        processes = report.get("behavior", {}).get("processes", [])
        
        for proc in processes:
            for call in proc.get("calls", []):
                api = call.get("api", "")
                if api not in self.REGISTRY_PROBE_APIS:
                    continue

                args_str = json.dumps(call.get("arguments", [])).lower()
                
                for artifact in VM_REGISTRY_ARTIFACTS:
                    if artifact.lower() in args_str:
                        hits += 1
                        break

        return hits

    def _check_cpuid_timing_pattern(self, report: Dict) -> bool:
        """Pattern: CPUID متبوع بـ timing check متبوع بـ decision."""
        processes = report.get("behavior", {}).get("processes", [])
        
        for proc in processes:
            calls = proc.get("calls", [])
            
            for i in range(len(calls) - 2):
                api1 = calls[i].get("api", "")
                api2 = calls[i+1].get("api", "")
                
                if (api1 in self.CPUID_APIS and
                    api2 in self.TIMING_APIS):
                    for j in range(i+2, min(i+12, len(calls))):
                        if calls[j].get("api") in EVASION_SINKS:
                            return True

        return False

    def _check_suspicious_delays(self, report: Dict) -> int:
        """عدد استدعاءات Sleep طويلة جداً."""
        count = 0
        processes = report.get("behavior", {}).get("processes", [])
        
        for proc in processes:
            for call in proc.get("calls", []):
                api = call.get("api", "")
                if api not in self.SUSPICIOUS_DELAYS:
                    continue

                for arg in call.get("arguments", []):
                    if arg.get("name") in ("dwMilliseconds", "Milliseconds"):
                        try:
                            ms = int(str(arg.get("value", "0")).replace(",", ""))
                            if ms >= self.SUSPICIOUS_DELAYS[api]:
                                count += 1
                        except:
                            pass

        return count

    def _count_api_family(self, report: Dict, api_set: set) -> int:
        """عدد استدعاءات APIs من مجموعة معينة."""
        count = 0
        processes = report.get("behavior", {}).get("processes", [])
        
        for proc in processes:
            for call in proc.get("calls", []):
                if call.get("api", "") in api_set:
                    count += 1

        return count

    def _check_early_exit(self, report: Dict) -> bool:
        """هل ينتهي البرنامج مبكراً جداً؟"""
        processes = report.get("behavior", {}).get("processes", [])
        for proc in processes:
            calls = proc.get("calls", [])
            if not calls:
                continue

            for i, call in enumerate(calls):
                if call.get("api") in EVASION_SINKS:
                    if len(calls) < 50 or i / len(calls) < 0.25:
                        return True
                    break

        return False


# ════════════════════════════════════════════════════════════════════
#  PART 6: الحفظ والتحويل (WITH QUALITY CHECK)
# ════════════════════════════════════════════════════════════════════

def _assess_quality(vanilla: Dict, hardened: Dict, baremetal: Dict) -> int:
    """يُقيّم جودة البيانات (0-10)."""
    score = 0

    v_calls = sum(len(p.get("calls", [])) for p in vanilla.get("behavior", {}).get("processes", []))
    if v_calls >= 20:
        score += 3
    elif v_calls >= 10:
        score += 2
    elif v_calls >= 5:
        score += 1

    all_apis = set()
    for proc in vanilla.get("behavior", {}).get("processes", []):
        for call in proc.get("calls", []):
            all_apis.add(call.get("api", ""))
    
    if len(all_apis) >= 10:
        score += 2
    elif len(all_apis) >= 5:
        score += 1

    h_calls = sum(len(p.get("calls", [])) for p in hardened.get("behavior", {}).get("processes", []))
    
    diff_percent = abs(v_calls - h_calls) / max(v_calls, 1) * 100
    if diff_percent > 20:
        score += 2
    elif diff_percent > 5:
        score += 1

    args_count = 0
    for proc in vanilla.get("behavior", {}).get("processes", []):
        for call in proc.get("calls", []):
            if call.get("arguments"):
                args_count += 1
    
    if args_count / max(v_calls, 1) > 0.5:
        score += 2
    elif args_count > 0:
        score += 1

    antivm_apis = {"cpuid", "RegOpenKeyExW", "RegQueryValueExW", "GetSystemInfo", "rdtsc"}
    found_antivm = any(
        call.get("api") in antivm_apis
        for proc in vanilla.get("behavior", {}).get("processes", [])
        for call in proc.get("calls", [])
    )
    if found_antivm:
        score += 1

    return min(score, 10)


def save_cape_style(
    sha256:    str,
    vanilla:   Dict,
    hardened:  Dict,
    baremetal: Dict,
    label:     int,
    family:    str,
    reason:    str,
    output_dir: Path,
):
    """يحفظ + يتحقق من الجودة."""
    
    quality_score = _assess_quality(vanilla, hardened, baremetal)
    
    if quality_score < 3:
        log.warning(
            "⚠️  جودة منخفضة (score=%d/10) لـ %s...",
            quality_score, sha256[:16]
        )

    # sha256 comes from an external API → validate before using it as a path (CWE-22)
    sample_dir = validated_sample_dir(output_dir, sha256)
    sample_dir.mkdir(parents=True, exist_ok=True)

    for env_name, report in [
        ("env_vanilla",         vanilla),
        ("env_hardened",        hardened),
        ("env_baremetal_mimic", baremetal),
    ]:
        out_path = sample_dir / f"{env_name}.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

    (sample_dir / "label.txt").write_text(str(label))
    (sample_dir / "family.txt").write_text(family)
    (sample_dir / "label_reason.txt").write_text(reason)
    (sample_dir / "quality_score.txt").write_text(str(quality_score))


def convert_directory_to_jsonl(
    reports_dir: Path,
    output_path: Path,
) -> int:
    """يُحوّل مجلد تقارير CAPE إلى dataset.jsonl جاهز للتدريب."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    errors  = 0

    with open(output_path, "w", encoding="utf-8") as out_f:
        for sample_dir in sorted(reports_dir.iterdir()):
            if not sample_dir.is_dir():
                continue

            sha256 = sample_dir.name
            label_file  = sample_dir / "label.txt"
            family_file = sample_dir / "family.txt"

            if not label_file.exists():
                log.warning("لا يوجد label.txt في %s — تخطّي", sha256[:16])
                continue

            try:
                label  = int(label_file.read_text().strip())
                family = family_file.read_text().strip() if family_file.exists() else "unknown"

                reports = {}
                for env in ["env_vanilla", "env_hardened", "env_baremetal_mimic"]:
                    path = sample_dir / f"{env}.json"
                    if path.exists():
                        with open(path) as f:
                            reports[env] = json.load(f)
                    else:
                        reports[env] = reports.get("env_vanilla", {})

                sample = {
                    "sha256":  sha256,
                    "label":   label,
                    "family":  family,
                    "reports": reports,
                }

                out_f.write(json.dumps(sample, ensure_ascii=False) + "\n")
                written += 1

            except Exception as e:
                log.error("خطأ في معالجة %s: %s", sha256[:16], e)
                errors += 1

    log.info("تحويل مكتمل: %d عينة، %d خطأ → %s", written, errors, output_path)
    return written


# ════════════════════════════════════════════════════════════════════
#  PART 7: إحصائيات
# ════════════════════════════════════════════════════════════════════

def print_dataset_stats(jsonl_path: Path):
    """يطبع إحصائيات مفصّلة لـ dataset.jsonl."""
    total, antivm, benign = 0, 0, 0
    families  = Counter()
    env_counts = Counter()

    with open(jsonl_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            s = json.loads(line)
            total += 1
            if s.get("label") == 1:
                antivm += 1
            else:
                benign += 1
            families[s.get("family", "?")] += 1
            for env in s.get("reports", {}).keys():
                env_counts[env] += 1

    bar = lambda n, mx: "█" * (n * 30 // max(mx, 1))

    print(f"\n{'='*60}")
    print(f"  Dataset: {jsonl_path.name}")
    print(f"{'='*60}")
    print(f"  إجمالي العينات:   {total:,}")
    print(f"  Anti-VM (1):       {antivm:,}  ({antivm/max(total,1):.1%})")
    print(f"  Benign  (0):       {benign:,}  ({benign/max(total,1):.1%})")
    print(f"\n  البيئات المتاحة:")
    for env, cnt in env_counts.most_common():
        print(f"    {env:<35} {cnt:>4}  {bar(cnt,total)}")
    print(f"\n  توزيع العائلات:")
    for fam, cnt in families.most_common(10):
        print(f"    {fam:<30} {cnt:>4}  {bar(cnt,max(families.values()))}")
    print(f"{'='*60}\n")


# ════════════════════════════════════════════════════════════════════
#  MAIN PIPELINE
# ════════════════════════════════════════════════════════════════════

def run_download(args):
    """تنزيل التقارير من MalwareBazaar + Hybrid Analysis."""

    mb_key = _get_key("MB_API_KEY",     "MalwareBazaar")
    ha_key = _get_key("HYBRID_API_KEY", "HybridAnalysis")

    mb_client = MalwareBazaarClient(mb_key)
    ha_client = HybridAnalysisClient(ha_key, delay=args.delay)
    converter  = HybridAnalysisToCapeConverter()
    synthesizer = MultiEnvironmentSynthesizer()
    labeler    = AntiVMLabelDetector()

    tags   = args.tags.split(",") if args.tags else list(ANTI_VM_FAMILIES)[:5]
    hashes = mb_client.fetch_hashes_by_tag(tags, limit_per_tag=args.per_tag)

    if not hashes:
        log.error("لا هاشات — تأكد من المفاتيح والاتصال بالإنترنت.")
        return

    log.info("جاهز للمعالجة: %d هاش", len(hashes))
    print("=" * 60)

    downloaded = skipped = failed = 0
    label_dist = Counter()

    for i, entry in enumerate(hashes):
        sha256 = entry["sha256"]
        family = entry.get("family", "unknown")

        if downloaded >= args.max:
            log.info("وصلنا للحد الأقصى (%d)", args.max)
            break

        print(f"\n[{i+1}/{len(hashes)}] {sha256[:20]}... ({family})")

        try:
            sample_dir = validated_sample_dir(args.output, sha256)
        except ValidationError as exc:
            log.warning("  ✗ hash غير صالح من المصدر — تخطّي: %s", exc)
            skipped += 1
            continue
        if (sample_dir / "env_vanilla.json").exists():
            log.info("  ⏭ موجود مسبقاً — تخطّي")
            skipped += 1
            continue

        ha_report = ha_client.fetch_report(sha256)
        if not ha_report:
            log.warning("  ✗ لا تقرير")
            failed += 1
            ha_client.sleep()
            continue

        try:
            cape_vanilla = converter.convert(ha_report, sha256)
            label, reason = labeler.detect(cape_vanilla, family)
            label_dist[label] += 1

            vanilla, hardened, baremetal = synthesizer.synthesize(
                cape_vanilla, is_anti_vm=(label == 1)
            )

            save_cape_style(
                sha256, vanilla, hardened, baremetal,
                label, family, reason, args.output
            )

            log.info("  ✓ محفوظ | label=%d | %s", label, reason[:50])
            downloaded += 1

        except Exception as e:
            log.error("  ✗ خطأ: %s", e)
            import traceback
            log.debug(traceback.format_exc())
            failed += 1

        ha_client.sleep()

    print(f"\n{'='*60}")
    print("  اكتمل التنزيل")
    print(f"{'='*60}")
    print(f"  ✅ محمَّل:     {downloaded:,}")
    print(f"  ⏭ متخطَّى:    {skipped:,}")
    print(f"  ✗ فاشل:      {failed:,}")
    print(f"  Anti-VM (1): {label_dist[1]:,}")
    print(f"  Benign  (0): {label_dist[0]:,}")
    print(f"  📁 المخرج:   {args.output.absolute()}/")
    print(f"{'='*60}")


def run_convert(args):
    """تحويل مجلد تقارير إلى dataset.jsonl."""
    n = convert_directory_to_jsonl(args.input, args.output)
    print(f"\n✅ تم تحويل {n} عينة → {args.output}")


def run_stats(args):
    """طباعة إحصائيات dataset.jsonl."""
    print_dataset_stats(args.data)


def run_full(args):
    """تنزيل + تحويل دفعة واحدة."""
    raw_dir     = args.output / "raw"
    dataset_out = args.output / "dataset.jsonl"

    args.output_backup = args.output
    args.output = raw_dir
    run_download(args)
    args.output = args.output_backup

    class ConvArgs:
        input  = raw_dir
        output = dataset_out
    run_convert(ConvArgs())

    class StatsArgs:
        data = dataset_out
    run_stats(StatsArgs())


# ════════════════════════════════════════════════════════════════════
#  CLI
# ════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Anti-VM Dataset Pipeline — تحميل وتحويل تقارير سلوكية",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
أمثلة:
  export MB_API_KEY="مفتاح_MalwareBazaar"
  export HYBRID_API_KEY="مفتاح_HybridAnalysis"

  python data_pipeline.py download --max 200 --output data/raw/
  python data_pipeline.py convert --input data/raw/ --output data/dataset.jsonl
  python data_pipeline.py stats --data data/dataset.jsonl
  python data_pipeline.py full --max 200 --output data/
        """
    )

    sub = parser.add_subparsers(dest="command")

    dl = sub.add_parser("download", help="تنزيل من MalwareBazaar + Hybrid Analysis")
    dl.add_argument("--output",   type=Path, default=Path("data/raw/"))
    dl.add_argument("--max",      type=int,  default=200)
    dl.add_argument("--per-tag",  type=int,  default=100)
    dl.add_argument("--delay",    type=float, default=20.0)
    dl.add_argument("--tags",     type=str,  default="")

    cv = sub.add_parser("convert", help="تحويل مجلد تقارير إلى dataset.jsonl")
    cv.add_argument("--input",   type=Path, required=True)
    cv.add_argument("--output",  type=Path, default=Path("data/dataset.jsonl"))

    st = sub.add_parser("stats", help="إحصائيات dataset.jsonl")
    st.add_argument("--data",   type=Path, required=True)

    fu = sub.add_parser("full", help="تنزيل + تحويل + إحصائيات دفعة واحدة")
    fu.add_argument("--output",  type=Path, default=Path("data/"))
    fu.add_argument("--max",     type=int,  default=200)
    fu.add_argument("--per-tag", type=int,  default=100)
    fu.add_argument("--delay",   type=float, default=20.0)
    fu.add_argument("--tags",    type=str,  default="")

    args = parser.parse_args()

    commands = {
        "download": run_download,
        "convert":  run_convert,
        "stats":    run_stats,
        "full":     run_full,
    }

    if args.command in commands:
        commands[args.command](args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()