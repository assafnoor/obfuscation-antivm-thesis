"""
config.py — Central configuration for the Anti-VM detection system.
All thresholds, paths, and constants live here.
"""

from dataclasses import dataclass, field
from typing import List, Dict
import os


# ─────────────────────────────────────────────
#  CAPE Sandbox settings
# ─────────────────────────────────────────────
CAPE_API_URL    = os.getenv("CAPE_API_URL", "http://localhost:8000")
CAPE_API_TOKEN  = os.getenv("CAPE_API_TOKEN", "")
CAPE_TIMEOUT_S  = 300          # max seconds to wait for analysis

ACCUM_STEPS        = 8                          # effective batch = BATCH_SIZE × 4
HDF5_FEATURES_PATH = "data/features_cache.h5"

# ─────────────────────────────────────────────
#  Sandbox environment profiles
#  Each profile is submitted to CAPE as a separate task.
#  CAPE supports "options" strings for environment customization.
# ─────────────────────────────────────────────
SANDBOX_ENVIRONMENTS = [
    {
        "name":    "env_vanilla",
        "options": "free=yes,procmemdump=yes",
        "tags":    "windows7,office2013",
        "label":   "Vanilla VM — default artifacts",
    },
    {
        "name":    "env_hardened",
        "options": "free=yes,procmemdump=yes,fake_rdtsc=yes,randomize_mac=yes,"
                   "randomize_hostname=yes,fake_bios=yes",
        "tags":    "windows7,office2013",
        "label":   "Hardened VM — randomized artifacts",
    },
    {
        "name":    "env_baremetal_mimic",
        "options": "free=yes,procmemdump=yes,disable_vm_artifacts=yes,"
                   "real_hardware_values=yes",
        "tags":    "windows10,baremetal",
        "label":   "Bare-metal mimic — spoofed real HW",
    },
]


# ─────────────────────────────────────────────
#  Known Anti-VM probe APIs
#  Source: academic literature + public threat intel
# ─────────────────────────────────────────────
PROBE_APIS: Dict[str, str] = {
    # Debugger detection
    "IsDebuggerPresent":             "debugger",
    "CheckRemoteDebuggerPresent":    "debugger",
    "NtQueryInformationProcess":     "debugger",
    "OutputDebugStringA":            "debugger",
    "OutputDebugStringW":            "debugger",

    # Timing-based detection (RDTSC handled at instruction level)
    "QueryPerformanceCounter":       "timing",
    "GetTickCount":                  "timing",
    "GetTickCount64":                "timing",
    "timeGetTime":                   "timing",
    "NtQuerySystemTime":             "timing",

    # System info probes
    "GetSystemInfo":                 "system_info",
    "GlobalMemoryStatusEx":          "system_info",
    "GetComputerNameA":              "system_info",
    "GetComputerNameW":              "system_info",
    "GetUserNameA":                  "system_info",
    "GetUserNameW":                  "system_info",

    # Hypervisor / CPUID artifacts (appear as custom calls in traces)
    "cpuid":                         "hypervisor",
    "__cpuid":                       "hypervisor",

    # Registry — VM-specific keys
    "RegQueryValueExA":              "registry",
    "RegQueryValueExW":              "registry",
    "RegOpenKeyExA":                 "registry",
    "RegOpenKeyExW":                 "registry",
    "RegEnumKeyExA":                 "registry",
    "RegEnumKeyExW":                 "registry",

    # Network / MAC address
    "GetAdaptersInfo":               "network",
    "GetAdaptersAddresses":          "network",

    # File-based checks (look for VM driver files)
    "CreateFileA":                   "file_probe",
    "CreateFileW":                   "file_probe",
    "FindFirstFileA":                "file_probe",
    "FindFirstFileW":                "file_probe",
    "GetFileAttributesA":            "file_probe",
    "GetFileAttributesW":            "file_probe",

    # Process list inspection
    "CreateToolhelp32Snapshot":      "process_enum",
    "Process32First":                "process_enum",
    "Process32Next":                 "process_enum",
    "EnumProcesses":                 "process_enum",

    # Disk / volume detection
    "GetDriveTypeA":                 "disk",
    "GetDriveTypeW":                 "disk",
    "GetDiskFreeSpaceExA":           "disk",
    "GetDiskFreeSpaceExW":           "disk",
    "DeviceIoControl":               "disk",

    # Mouse / user interaction (check for sandbox: no movement)
    "GetCursorPos":                  "user_input",
    "GetAsyncKeyState":              "user_input",
}

# APIs that terminate / suppress payload — potential evasion sinks
EVASION_SINK_APIS = {
    "ExitProcess", "TerminateProcess", "ExitThread",
    "NtTerminateProcess", "ZwTerminateProcess",
    "RtlExitUserProcess",
}

# APIs that indicate payload is running
PAYLOAD_APIS = {
    "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx",
    "CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW",
    "WinExec", "NtCreateThreadEx", "NtUnmapViewOfSection",
    "URLDownloadToFileA", "URLDownloadToFileW",
    "InternetOpenA", "InternetOpenW",
}

# VM-specific registry keys (partial match)
VM_REGISTRY_KEYS = [
    "VMware", "VirtualBox", "VBOX", "QEMU", "KVM",
    "Hyper-V", "HyperV", "VirtIO", "Xen",
    "HARDWARE\\ACPI\\DSDT\\VBOX",
    "HARDWARE\\ACPI\\DSDT\\PTLTD",
    "SOFTWARE\\Oracle\\VirtualBox Guest Additions",
    "SOFTWARE\\VMware, Inc.",
    "SYSTEM\\CurrentControlSet\\Services\\VBoxGuest",
    "SYSTEM\\CurrentControlSet\\Services\\vmci",
]

# VM-specific filenames (partial match)
VM_FILES = [
    "vboxdrv.sys", "vboxguest.sys", "vmhgfs.sys",
    "vmci.sys", "vmkbd.sys", "vmusbmouse.sys",
    "prl_boot.sys", "prl_fs.sys",
    "VBoxMouse.sys", "VBoxVideo.sys",
]

# VM process names (partial match)
VM_PROCESSES = [
    "vboxservice.exe", "vboxtray.exe",
    "vmtoolsd.exe", "vmwaretray.exe", "vmwareuser.exe",
    "prl_cc.exe", "prl_tools.exe",
    "qemu-ga.exe", "xenservice.exe",
    "vmsrvc.exe", "vmusrvc.exe",
]


# ─────────────────────────────────────────────
#  Feature engineering settings
# ─────────────────────────────────────────────
CAUSAL_WINDOW_SIZE = 50       # API calls after probe to check for evasion
API_NGRAM_N        = 3        # n-gram size for sequence features
MAX_SEQUENCE_LEN   = 512      # max API calls fed to Transformer
PROBE_CATEGORY_DIM = 9        # number of probe categories (for embedding)


# ─────────────────────────────────────────────
#  ML model settings
# ─────────────────────────────────────────────
TRANSFORMER_D_MODEL   = 128
TRANSFORMER_NHEAD     = 4
TRANSFORMER_LAYERS    = 4
TRANSFORMER_FFN_DIM   = 256
TABULAR_HIDDEN_DIM    = 128
DROPOUT               = 0.2
LEARNING_RATE         = 3e-4
BATCH_SIZE            = 16
MAX_EPOCHS            = 50
EARLY_STOPPING_PATIENCE = 7


# ─────────────────────────────────────────────
#  Decision thresholds
# ─────────────────────────────────────────────
VERDICT_THRESHOLD           = 0.65   # above → ANTI_VM_DETECTED
DIFFERENTIAL_HIGH_THRESHOLD = 0.40   # divergence score → high confidence boost
DIFFERENTIAL_LOW_THRESHOLD  = 0.05   # near-zero → likely benign


# ─────────────────────────────────────────────
#  Paths
# ─────────────────────────────────────────────
MODEL_CHECKPOINT_DIR = "checkpoints/"
DATA_DIR             = "data/"
REPORTS_DIR          = "data/cape_reports/"

# ЛР 6 — fault tolerance: job journal, circuit-breaker state, health state
STATE_DIR            = os.getenv("ANTIVM_STATE_DIR", "") or "state/"
MODEL_REGISTRY_DIR   = os.getenv("ANTIVM_MODEL_REGISTRY", "") or "checkpoints/registry"
