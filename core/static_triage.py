"""
core/static_triage.py — Static Pre-Analysis (Triage Only).

Purpose: FAST initial screening to determine:
  1. Is this binary packed/obfuscated? (→ needs unpacking analysis)
  2. Are there obvious static indicators of Anti-VM intent?
  3. What priority should this sample get in the queue?

IMPORTANT: Static analysis alone is NOT sufficient for verdict.
           These features are SUPPLEMENTARY to behavioral analysis.

Dependencies:
    pip install pefile
"""

import math
import struct
import logging
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, field

from security.input_validation import ValidationError, max_sample_bytes

logger = logging.getLogger(__name__)

# Known packer signatures (first bytes of stub)
# Source: Detect-It-Easy (DIE) and peid signatures
PACKER_SIGNATURES = {
    b"UPX0":           "UPX",
    b"UPX1":           "UPX",
    b"\x60\xbe":       "UPX_variant",
    b"MPRESS":         "MPRESS",
    b"PECompact":      "PECompact",
    b"FSG ":           "FSG",
    b"ASPack":         "ASPack",
    b"\xe8\x00\x00\x00\x00\x59\x83\xc1": "custom_packer_common_stub",
}

# Section names associated with packers
SUSPICIOUS_SECTION_NAMES = {
    b"UPX0", b"UPX1", b"UPX2",
    b".MPRESS1", b".MPRESS2",
    b"pebundle", b".aspack", b".adata",
    b"!EP", b"PEPACK!!", b"Themida", b"WinLicense",
    b".nsp0", b".nsp1",
}


@dataclass
class StaticTriageResult:
    """Result of static pre-analysis."""

    # Entropy indicators
    overall_entropy:     float  = 0.0
    max_section_entropy: float  = 0.0
    likely_packed:       bool   = False

    # PE structure
    num_imports:         int    = 0
    num_sections:        int    = 0
    has_tls_callbacks:   bool   = False
    has_overlay:         bool   = False
    overlay_size:        int    = 0
    suspicious_section_names: list = field(default_factory=list)

    # Packer indicators
    known_packer:        Optional[str] = None
    import_anomaly:      bool   = False  # very few imports for file size

    # Anti-analysis indicators (static)
    static_antivm_strings: list  = field(default_factory=list)

    # Triage decision
    priority:            str    = "normal"   # "high" | "normal" | "low"
    needs_unpacking:     bool   = False

    def to_feature_dict(self) -> dict:
        return {
            "static_overall_entropy":      self.overall_entropy,
            "static_max_section_entropy":  self.max_section_entropy,
            "static_likely_packed":        int(self.likely_packed),
            "static_num_imports":          self.num_imports,
            "static_has_tls":              int(self.has_tls_callbacks),
            "static_has_overlay":          int(self.has_overlay),
            "static_import_anomaly":       int(self.import_anomaly),
            "static_known_packer":         1 if self.known_packer else 0,
        }


class StaticTriager:
    """
    Performs fast static triage on a PE binary.
    Takes < 5 seconds per sample.
    """

    HIGH_ENTROPY_THRESHOLD    = 7.0   # > 7.0 bits/byte → likely encrypted
    VERY_HIGH_ENTROPY         = 7.5   # almost certainly packed/encrypted
    MIN_IMPORTS_FOR_SIZE      = 3     # below this for a file > 10KB → anomaly

    # VM-related strings to look for in raw binary
    ANTI_VM_STRINGS = [
        b"vmware", b"VirtualBox", b"VBOX", b"QEMU",
        b"Hyper-V", b"vboxdrv", b"vmci.sys",
        b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent",
        b"NtQueryInformationProcess",
        b"HARDWARE\\ACPI\\DSDT\\VBOX",
        b"SOFTWARE\\VMware",
    ]

    def analyze(self, binary_path: Path) -> StaticTriageResult:
        """
        Triage one file. Input is attacker-controlled (ЛР 3, requirement ТБ-2):
        the size is checked before the file is read into memory, and malformed
        PE structures never propagate an exception out of _analyze_pe.
        """
        result = StaticTriageResult()

        size = Path(binary_path).stat().st_size
        limit = max_sample_bytes()
        if size > limit:
            raise ValidationError(f"file is {size} bytes, triage limit is {limit}")

        raw_bytes = Path(binary_path).read_bytes()
        return self.analyze_bytes(raw_bytes, result)

    def analyze_bytes(self, raw_bytes: bytes,
                      result: Optional[StaticTriageResult] = None) -> StaticTriageResult:
        """Triage an in-memory buffer (also the entry point for fuzzing)."""
        result = result or StaticTriageResult()
        result.overall_entropy = self._entropy(raw_bytes)

        # Check for known packer signatures
        result.known_packer = self._detect_packer(raw_bytes)

        # Anti-VM strings (crude, but fast)
        result.static_antivm_strings = self._find_antivm_strings(raw_bytes)

        # PE-specific analysis
        if raw_bytes[:2] == b"MZ":
            self._analyze_pe(raw_bytes, result)

        # Make triage decision
        result.likely_packed = (
            result.max_section_entropy > self.HIGH_ENTROPY_THRESHOLD
            or result.known_packer is not None
            or result.import_anomaly
            or bool(result.suspicious_section_names)
        )
        result.needs_unpacking = result.likely_packed

        # Priority: if both packed AND has Anti-VM strings → high priority
        if result.likely_packed and result.static_antivm_strings:
            result.priority = "high"
        elif result.likely_packed or result.static_antivm_strings:
            result.priority = "normal"
        else:
            result.priority = "low"

        return result

    # ──────────────────────────────────────────
    #  PE analysis
    # ──────────────────────────────────────────

    def _analyze_pe(self, raw: bytes, result: StaticTriageResult) -> None:
        try:
            import pefile
            pe = pefile.PE(data=raw, fast_load=False)

            # Section analysis
            result.num_sections = len(pe.sections)
            entropies = []

            for section in pe.sections:
                ent  = section.get_entropy()
                name = section.Name.rstrip(b"\x00")
                entropies.append(ent)

                if name in SUSPICIOUS_SECTION_NAMES:
                    result.suspicious_section_names.append(name.decode(errors="replace"))

            result.max_section_entropy = max(entropies) if entropies else 0.0

            # Import count
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                total_imports = sum(
                    len(entry.imports)
                    for entry in pe.DIRECTORY_ENTRY_IMPORT
                )
                result.num_imports = total_imports
                # Very few imports for large file = dynamic resolution
                if total_imports < self.MIN_IMPORTS_FOR_SIZE and len(raw) > 10_000:
                    result.import_anomaly = True
            else:
                result.num_imports = 0
                result.import_anomaly = len(raw) > 5_000

            # TLS callbacks (common Anti-analysis technique)
            result.has_tls_callbacks = hasattr(pe, "DIRECTORY_ENTRY_TLS")

            # Overlay (data after last section)
            last_section = max(pe.sections, key=lambda s: s.PointerToRawData + s.SizeOfRawData)
            overlay_offset = last_section.PointerToRawData + last_section.SizeOfRawData
            if overlay_offset < len(raw):
                result.has_overlay   = True
                result.overlay_size  = len(raw) - overlay_offset

            pe.close()

        except Exception as e:
            logger.debug("PE analysis failed: %s", e)
            # Fall back to raw entropy only
            result.max_section_entropy = result.overall_entropy

    # ──────────────────────────────────────────
    #  Entropy calculation
    # ──────────────────────────────────────────

    @staticmethod
    def _entropy(data: bytes) -> float:
        """Shannon entropy in bits per byte [0, 8]."""
        if not data:
            return 0.0
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        n = len(data)
        ent = 0.0
        for f in freq:
            if f > 0:
                p = f / n
                ent -= p * math.log2(p)
        return round(ent, 4)

    # ──────────────────────────────────────────
    #  Packer detection
    # ──────────────────────────────────────────

    @staticmethod
    def _detect_packer(raw: bytes) -> Optional[str]:
        """Check first 512 bytes and EP area for known packer stubs."""
        search_area = raw[:512]
        for sig, name in PACKER_SIGNATURES.items():
            if sig in search_area:
                return name
        return None

    # ──────────────────────────────────────────
    #  String scanning
    # ──────────────────────────────────────────

    def _find_antivm_strings(self, raw: bytes) -> list:
        """Case-insensitive byte string search."""
        found = []
        raw_lower = raw.lower()
        for s in self.ANTI_VM_STRINGS:
            if s.lower() in raw_lower:
                found.append(s.decode(errors="replace"))
        return found
