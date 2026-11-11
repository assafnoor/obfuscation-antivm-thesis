"""
utils/data_generator.py — Synthetic Training Data Generator.

Purpose:
    Generate realistic CAPE-format behavioral reports for:
    (a) Anti-VM malware (positive class)
    (b) Benign software (negative class)

    This lets you:
    1. Test the full pipeline without real malware samples
    2. Understand what feature distributions look like
    3. Build a small balanced dataset to verify training works

Reality check:
    Synthetic data SUPPLEMENTS real data — it does NOT replace it.
    For a publishable thesis, you need real labeled samples.
    Use this to:
    - Validate the pipeline before you have real data
    - Balance an imbalanced dataset (oversample rare Anti-VM families)
    - Test edge cases (extremely obfuscated, timing-only, etc.)

Anti-VM families modeled (based on public threat intel):
    - CPUID hypervisor check  (Emotet, TrickBot style)
    - Registry artifact check (NjRAT, DarkComet style)
    - Timing-based check      (older malware, RDTSC pattern)
    - Process enumeration     (Agent Tesla style)
    - Multi-technique         (sophisticated APT style)
"""

import random
import hashlib
import json
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass
from pathlib import Path


# ─────────────────────────────────────────────
#  Behavioral pattern templates
# ─────────────────────────────────────────────

# Common benign API sequences (startup, config, work, cleanup)
BENIGN_STARTUP = [
    "GetModuleHandleA", "GetProcAddress", "LoadLibraryA",
    "GetCommandLineW", "GetStartupInfoW",
    "InitializeCriticalSection", "HeapCreate",
    "GetCurrentProcess", "GetCurrentThread",
    "GetSystemTimeAsFileTime", "QueryPerformanceFrequency",
]
BENIGN_WORK = [
    "CreateFileW", "ReadFile", "WriteFile", "CloseHandle",
    "RegOpenKeyExW", "RegQueryValueExW", "RegCloseKey",
    "GetEnvironmentVariableW", "SetEnvironmentVariableW",
    "CreateMutexW", "WaitForSingleObject", "ReleaseMutex",
    "GetSystemInfo", "GlobalMemoryStatusEx",
    "CreateThread", "Sleep",
]
BENIGN_NETWORK = [
    "WSAStartup", "socket", "connect", "send", "recv",
    "closesocket", "WSACleanup",
    "InternetOpenW", "InternetConnectW", "HttpOpenRequestW",
    "HttpSendRequestW", "InternetReadFile", "InternetCloseHandle",
]
BENIGN_CLEANUP = [
    "DeleteCriticalSection", "HeapDestroy",
    "CloseHandle", "ExitProcess",
]

# Anti-VM technique profiles
class AntiVMProfile:
    """Defines how a specific Anti-VM technique manifests in API traces."""

    CPUID_HYPERVISOR = {
        "name": "cpuid_hypervisor",
        "probe_sequence": [
            "cpuid",                 # Check hypervisor present bit (ECX[31])
            "GetSystemInfo",
        ],
        "condition_apis": [
            "GetTickCount",          # timing sanity check
        ],
        "vm_action": ["ExitProcess"],  # exits if VM detected
        "real_action": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
        "vm_artifact_args": {},
        "description": "CPUID ECX bit 31 (hypervisor present) → exit",
    }

    REGISTRY_VMWARE = {
        "name": "registry_vmware",
        "probe_sequence": [
            "RegOpenKeyExW",
            "RegQueryValueExW",
            "RegCloseKey",
        ],
        "condition_apis": [],
        "vm_action": ["TerminateProcess"],
        "real_action": ["CreateProcessW", "URLDownloadToFileW"],
        "vm_artifact_args": {
            "RegQueryValueExW": {
                "ValueName": "SOFTWARE\\VMware, Inc.\\VMware Tools",
                "lpValueName": "InstallPath",
            }
        },
        "description": "Registry check for VMware Tools installation",
    }

    REGISTRY_VBOX = {
        "name": "registry_vbox",
        "probe_sequence": [
            "RegOpenKeyExW",
            "RegQueryValueExW",
            "RegCloseKey",
        ],
        "condition_apis": [],
        "vm_action": ["ExitProcess"],
        "real_action": ["CreateRemoteThread", "WriteProcessMemory"],
        "vm_artifact_args": {
            "RegQueryValueExW": {
                "ValueName": "HARDWARE\\ACPI\\DSDT\\VBOX__",
                "lpValueName": "0",
            }
        },
        "description": "Registry check for VirtualBox ACPI tables",
    }

    TIMING_RDTSC = {
        "name": "timing_rdtsc",
        "probe_sequence": [
            "QueryPerformanceCounter",
            "Sleep",
            "QueryPerformanceCounter",
            "GetTickCount",
        ],
        "condition_apis": [],
        "vm_action": ["ExitProcess"],
        "real_action": ["CreateProcessW", "ShellExecuteW"],
        "vm_artifact_args": {},
        "description": "Timing check: sleep then verify elapsed time (sandbox skip detection)",
    }

    PROCESS_ENUM = {
        "name": "process_enum",
        "probe_sequence": [
            "CreateToolhelp32Snapshot",
            "Process32First",
            "Process32Next",
            "Process32Next",
            "Process32Next",
            "CloseHandle",
        ],
        "condition_apis": [],
        "vm_action": ["ExitProcess"],
        "real_action": ["WriteProcessMemory", "VirtualAllocEx", "CreateRemoteThread"],
        "vm_artifact_args": {
            "Process32First": {
                "pe32": "vboxservice.exe",
            }
        },
        "description": "Process enumeration looking for VM agent processes",
    }

    MULTI_TECHNIQUE = {
        "name": "multi_technique",
        "probe_sequence": [
            "cpuid",
            "GetSystemInfo",
            "GlobalMemoryStatusEx",        # check if RAM is < 2GB (VM typical)
            "GetDiskFreeSpaceExW",          # check disk size
            "GetAdaptersInfo",             # MAC address check
            "RegOpenKeyExW",
            "RegQueryValueExW",
            "RegCloseKey",
            "CreateToolhelp32Snapshot",
            "Process32First",
        ],
        "condition_apis": [
            "GetTickCount",
            "QueryPerformanceCounter",
        ],
        "vm_action": ["ExitProcess"],
        "real_action": [
            "VirtualAllocEx", "WriteProcessMemory",
            "CreateRemoteThread", "URLDownloadToFileW",
        ],
        "vm_artifact_args": {
            "RegQueryValueExW": {
                "ValueName": "SOFTWARE\\Oracle\\VirtualBox Guest Additions",
            }
        },
        "description": "APT-style: multiple concurrent VM detection techniques",
    }

    ALL = [CPUID_HYPERVISOR, REGISTRY_VMWARE, REGISTRY_VBOX,
           TIMING_RDTSC, PROCESS_ENUM, MULTI_TECHNIQUE]


# ─────────────────────────────────────────────
#  Report builder
# ─────────────────────────────────────────────

class SyntheticReportBuilder:
    """
    Builds a synthetic CAPE JSON report that matches the expected structure.
    """

    def __init__(self, rng: random.Random):
        self.rng = rng
        self._call_idx = 0
        self._time = 1.0  # seconds since process start

    def _ts(self, delta: float = 0.05) -> str:
        self._time += delta + self.rng.uniform(0, 0.02)
        h  = int(self._time // 3600)
        m  = int((self._time % 3600) // 60)
        s  = self._time % 60
        return f"{h:02d}:{m:02d}:{s:06.3f}"

    def _call(
        self, api: str,
        args: Optional[Dict] = None,
        ret: str = "0x00000001",
        pid: int = 1234,
    ) -> dict:
        self._call_idx += 1
        arguments = [
            {"name": k, "value": v}
            for k, v in (args or {}).items()
        ]
        return {
            "api":          api,
            "arguments":    arguments,
            "return_value": ret,
            "timestamp":    self._ts(),
            "pid":          pid,
        }

    def _make_calls(self, api_list: List[str], args_map: Dict = {}) -> List[dict]:
        return [
            self._call(api, args_map.get(api, {}))
            for api in api_list
        ]

    # ──────────────────────────────────────────
    #  Benign report (negative class)
    # ──────────────────────────────────────────

    def build_benign(self, complexity: int = 1) -> dict:
        """
        Benign software: may call some probe APIs for legitimate reasons
        (e.g., GetSystemInfo for resource planning, Sleep for UI responsiveness)
        but never chains them to evasion sinks.
        """
        calls = []

        # Startup
        startup = self.rng.sample(BENIGN_STARTUP, k=min(5, len(BENIGN_STARTUP)))
        calls += self._make_calls(startup)

        # Work phase (repeated cycles)
        for _ in range(complexity * 3):
            work = self.rng.sample(BENIGN_WORK, k=self.rng.randint(3, 7))
            calls += self._make_calls(work)

        # Occasional network
        if self.rng.random() > 0.4:
            net = self.rng.sample(BENIGN_NETWORK, k=self.rng.randint(3, 6))
            calls += self._make_calls(net)

        # More work
        for _ in range(complexity * 2):
            work = self.rng.sample(BENIGN_WORK, k=self.rng.randint(2, 5))
            calls += self._make_calls(work)

        # Cleanup + natural exit
        calls += self._make_calls(BENIGN_CLEANUP)

        return self._wrap(calls)

    # ──────────────────────────────────────────
    #  Anti-VM report (positive class)
    # ──────────────────────────────────────────

    def build_antivm_vanilla(self, profile: dict) -> dict:
        """
        Anti-VM in vanilla VM: probes → detects VM → takes evasion action.
        """
        calls = []

        # Brief startup
        startup = self.rng.sample(BENIGN_STARTUP, k=3)
        calls += self._make_calls(startup)

        # Probe phase
        calls += self._make_calls(
            profile["probe_sequence"],
            profile.get("vm_artifact_args", {})
        )

        # Condition evaluation
        if profile["condition_apis"]:
            calls += self._make_calls(profile["condition_apis"])

        # → VM detected: take evasion action (early exit or decoy)
        calls += self._make_calls(profile["vm_action"])

        return self._wrap(calls)

    def build_antivm_hardened(self, profile: dict) -> dict:
        """
        Anti-VM in hardened VM: probes → FAILS to detect VM (artifacts randomized)
        → executes real payload.
        """
        calls = []

        # Startup
        startup = self.rng.sample(BENIGN_STARTUP, k=4)
        calls += self._make_calls(startup)

        # Probe phase (same probes, but args return non-VM values)
        probe_calls = self._make_calls(
            profile["probe_sequence"],
            {}  # no VM artifact args — hardened env hides them
        )
        calls += probe_calls

        # Condition evaluation
        if profile["condition_apis"]:
            calls += self._make_calls(profile["condition_apis"])

        # → VM NOT detected: execute real payload
        for _ in range(self.rng.randint(1, 3)):
            work = self.rng.sample(BENIGN_WORK, k=3)
            calls += self._make_calls(work)

        calls += self._make_calls(profile["real_action"])

        # More payload activity
        net = self.rng.sample(BENIGN_NETWORK, k=4)
        calls += self._make_calls(net)

        return self._wrap(calls)

    def build_antivm_baremetal(self, profile: dict) -> dict:
        """
        Same as hardened: on bare-metal mimic, VM detection fails → payload runs.
        """
        return self.build_antivm_hardened(profile)

    @staticmethod
    def _wrap(calls: List[dict]) -> dict:
        """Wrap calls in CAPE report structure."""
        return {
            "behavior": {
                "processes": [{
                    "pid":   1234,
                    "name":  "sample.exe",
                    "calls": calls,
                }],
                "summary": {
                    "executed_commands": [],
                    "files":             [],
                    "keys":              [],
                }
            },
            "info": {
                "id":       1,
                "version":  "2.4",
                "score":    0,
            }
        }


# ─────────────────────────────────────────────
#  Dataset generator
# ─────────────────────────────────────────────

class DatasetGenerator:
    """
    Generates a balanced dataset of synthetic CAPE reports.

    Usage:
        gen = DatasetGenerator(seed=42)
        gen.generate(
            n_antivm=500,
            n_benign=500,
            output_path="data/synthetic_dataset.jsonl"
        )
    """

    def __init__(self, seed: int = 42):
        self.rng = random.Random(seed)
        self.builder = SyntheticReportBuilder(self.rng)

    def generate(
        self,
        n_antivm: int = 300,
        n_benign:  int = 300,
        output_path: str = "data/synthetic_dataset.jsonl",
    ) -> List[dict]:

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        samples = []

        # ── Anti-VM samples ──────────────────────
        profiles_cycle = AntiVMProfile.ALL
        for i in range(n_antivm):
            profile = profiles_cycle[i % len(profiles_cycle)]

            # Reset time counter for each sample
            self.builder._call_idx = 0
            self.builder._time     = 1.0

            sha = self._fake_sha(f"antivm_{i}_{profile['name']}")
            sample = {
                "sha256": sha,
                "label":  1,
                "family": profile["name"],
                "reports": {
                    "env_vanilla":         self.builder.build_antivm_vanilla(profile),
                    "env_hardened":        self.builder.build_antivm_hardened(profile),
                    "env_baremetal_mimic": self.builder.build_antivm_baremetal(profile),
                }
            }
            samples.append(sample)

        # ── Benign samples ───────────────────────
        for i in range(n_benign):
            self.builder._call_idx = 0
            self.builder._time     = 1.0
            complexity = self.rng.randint(1, 3)

            sha = self._fake_sha(f"benign_{i}")
            # Benign: same behavior in all environments
            report = self.builder.build_benign(complexity=complexity)
            sample = {
                "sha256": sha,
                "label":  0,
                "family": "benign",
                "reports": {
                    "env_vanilla":         report,
                    "env_hardened":        report,
                    "env_baremetal_mimic": report,
                }
            }
            samples.append(sample)

        # Shuffle
        self.rng.shuffle(samples)

        # Write JSON lines
        with open(output_path, "w") as fh:
            for s in samples:
                fh.write(json.dumps(s) + "\n")

        print(f"Generated {n_antivm} anti-VM + {n_benign} benign samples → {output_path}")
        return samples

    @staticmethod
    def _fake_sha(seed: str) -> str:
        return hashlib.sha256(seed.encode()).hexdigest()


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--n-antivm", type=int, default=400)
    p.add_argument("--n-benign", type=int, default=400)
    p.add_argument("--output",   default="data/synthetic_dataset.jsonl")
    p.add_argument("--seed",     type=int, default=42)
    args = p.parse_args()

    gen = DatasetGenerator(seed=args.seed)
    gen.generate(args.n_antivm, args.n_benign, args.output)