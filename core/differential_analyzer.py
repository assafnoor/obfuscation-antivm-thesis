"""
core/differential_analyzer.py — Cross-environment behavioral divergence analysis.

This is the STRONGEST signal in the system.

Core idea:
    If a sample executes differently in env_vanilla vs env_hardened
    (where the only difference is VM artifact randomization),
    then the sample IS environment-aware → strong Anti-VM evidence.

    A truly benign sample should produce near-identical traces
    regardless of whether the VM's MAC address, hostname, or BIOS
    strings are randomized.

    A malware sample with Anti-VM logic will:
    - Detect VM artifacts in env_vanilla → terminate early
    - Fail to detect them in env_hardened → execute further
    → API trace DIVERGES between the two environments

Mathematical model:
    divergence_score = normalized_edit_distance(trace_A, trace_B)
    where edit distance is computed on the API name sequences.

    Additionally we compute:
    - divergence_point: index at which traces first differ
    - divergence_cause: which probe API was called just before divergence
"""

import difflib
from dataclasses import dataclass
from typing import List, Optional, Tuple, Dict

from config import PROBE_APIS, EVASION_SINK_APIS


@dataclass
class DifferentialResult:
    """
    Result of comparing execution across two environments.
    """
    env_a_name:           str
    env_b_name:           str

    # Normalized edit distance [0.0, 1.0]
    # 0.0 = identical traces, 1.0 = completely different
    divergence_score:     float

    # Index in the API sequence where traces first differ
    first_divergence_idx: int

    # The API call active just before divergence (likely the trigger)
    trigger_api:          Optional[str]

    # Probe category that likely caused divergence
    trigger_category:     Optional[str]

    # Whether env_A terminates before env_B continues
    a_exits_early:        bool

    # Whether env_B reaches payload execution while env_A does not
    b_reaches_payload:    bool

    # Number of API calls: |A| and |B|
    trace_len_a:          int
    trace_len_b:          int

    @property
    def is_environment_aware(self) -> bool:
        """
        High-confidence environment awareness indicator.
        True if traces diverge significantly AND the divergence
        is consistent with Anti-VM logic (A exits, B continues).
        """
        return (
            self.divergence_score > 0.15
            and (self.a_exits_early or self.b_reaches_payload)
        )

    def to_feature_dict(self) -> dict:
        return {
            f"diff_{self.env_a_name}_vs_{self.env_b_name}_score":
                self.divergence_score,
            f"diff_{self.env_a_name}_vs_{self.env_b_name}_first_idx":
                self.first_divergence_idx,
            f"diff_{self.env_a_name}_vs_{self.env_b_name}_a_exits_early":
                int(self.a_exits_early),
            f"diff_{self.env_a_name}_vs_{self.env_b_name}_b_reaches_payload":
                int(self.b_reaches_payload),
            f"diff_{self.env_a_name}_vs_{self.env_b_name}_env_aware":
                int(self.is_environment_aware),
            f"diff_{self.env_a_name}_vs_{self.env_b_name}_len_ratio":
                self._len_ratio(),
        }

    def _len_ratio(self) -> float:
        denom = max(self.trace_len_a, self.trace_len_b, 1)
        return abs(self.trace_len_a - self.trace_len_b) / denom


class DifferentialAnalyzer:
    """
    Compare CAPE behavioral reports from multiple environments.

    Usage:
        analyzer = DifferentialAnalyzer()
        results = analyzer.analyze(reports_dict)
        features = analyzer.extract_features(results)
    """

    def analyze(self, reports: Dict[str, dict]) -> List[DifferentialResult]:
        """
        Compare all pairs of environment reports.

        Args:
            reports: {env_name: cape_report_dict}

        Returns:
            List of DifferentialResult for each environment pair.
        """
        env_names = list(reports.keys())
        results   = []

        # Compare: vanilla vs hardened (primary signal)
        # Compare: vanilla vs baremetal_mimic (secondary signal)
        comparison_pairs = [
            ("env_vanilla", "env_hardened"),
            ("env_vanilla", "env_baremetal_mimic"),
            ("env_hardened", "env_baremetal_mimic"),
        ]

        for name_a, name_b in comparison_pairs:
            if name_a in reports and name_b in reports:
                result = self._compare_pair(
                    name_a, reports[name_a],
                    name_b, reports[name_b]
                )
                results.append(result)

        return results

    def extract_features(self, results: List[DifferentialResult]) -> dict:
        """
        Flatten all DifferentialResults into a single feature dict.
        Also compute aggregate features across all pairs.
        """
        features: dict = {}

        for r in results:
            features.update(r.to_feature_dict())

        # Aggregate: max divergence across all pairs
        if results:
            features["max_divergence_score"] = max(
                r.divergence_score for r in results
            )
            features["any_environment_aware"] = int(
                any(r.is_environment_aware for r in results)
            )
            features["num_environment_aware_pairs"] = sum(
                1 for r in results if r.is_environment_aware
            )
        else:
            features["max_divergence_score"]         = 0.0
            features["any_environment_aware"]         = 0
            features["num_environment_aware_pairs"]   = 0

        return features

    # ──────────────────────────────────────────
    #  Core pair comparison
    # ──────────────────────────────────────────

    def _compare_pair(
        self,
        name_a: str, report_a: dict,
        name_b: str, report_b: dict
    ) -> DifferentialResult:

        seq_a = self._extract_api_sequence(report_a)
        seq_b = self._extract_api_sequence(report_b)

        divergence_score  = self._normalized_edit_distance(seq_a, seq_b)
        first_div_idx     = self._first_divergence_index(seq_a, seq_b)
        trigger_api       = self._find_trigger_api(seq_a, first_div_idx)
        trigger_category  = PROBE_APIS.get(trigger_api) if trigger_api else None

        a_exits_early     = self._exits_early(seq_a, seq_b)
        b_reaches_payload = self._reaches_payload(seq_b) and not self._reaches_payload(seq_a)

        return DifferentialResult(
            env_a_name           = name_a,
            env_b_name           = name_b,
            divergence_score     = divergence_score,
            first_divergence_idx = first_div_idx,
            trigger_api          = trigger_api,
            trigger_category     = trigger_category,
            a_exits_early        = a_exits_early,
            b_reaches_payload    = b_reaches_payload,
            trace_len_a          = len(seq_a),
            trace_len_b          = len(seq_b),
        )

    # ──────────────────────────────────────────
    #  Sequence extraction
    # ──────────────────────────────────────────

    @staticmethod
    def _extract_api_sequence(report: dict, max_calls: int = 1000) -> List[str]:
        """Extract flat API name list from CAPE report."""
        calls = []
        processes = (report.get("behavior", {})
                           .get("processes", []))

        for proc in processes:
            for call in proc.get("calls", []):
                name = call.get("api", "")
                if name:
                    calls.append(name)
                if len(calls) >= max_calls:
                    return calls

        return calls

    # ──────────────────────────────────────────
    #  Edit distance
    # ──────────────────────────────────────────

    @staticmethod
    def _normalized_edit_distance(seq_a: List[str], seq_b: List[str]) -> float:
        """
        Normalized sequence edit distance using SequenceMatcher.
        Returns value in [0, 1] where 1 = completely different.

        SequenceMatcher.ratio() returns similarity [0, 1],
        so distance = 1 - ratio.
        """
        if not seq_a and not seq_b:
            return 0.0
        if not seq_a or not seq_b:
            return 1.0

        # Truncate to keep computation fast
        limit = 500
        a = seq_a[:limit]
        b = seq_b[:limit]

        ratio = difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()
        return round(1.0 - ratio, 4)

    # ──────────────────────────────────────────
    #  Divergence point detection
    # ──────────────────────────────────────────

    @staticmethod
    def _first_divergence_index(
        seq_a: List[str],
        seq_b: List[str]
    ) -> int:
        """
        Index of the first position where seq_a and seq_b differ.
        Returns len(shorter_sequence) if one is a prefix of the other.
        """
        min_len = min(len(seq_a), len(seq_b))
        for i in range(min_len):
            if seq_a[i] != seq_b[i]:
                return i
        return min_len

    @staticmethod
    def _find_trigger_api(seq: List[str], divergence_idx: int) -> Optional[str]:
        """
        Scan backwards from divergence point to find the most recent probe API.
        This is the likely trigger for the behavioral divergence.
        """
        look_back = min(20, divergence_idx)
        for i in range(divergence_idx - 1,
                       divergence_idx - look_back - 1, -1):
            if i >= 0 and seq[i] in PROBE_APIS:
                return seq[i]
        return None

    # ──────────────────────────────────────────
    #  Evasion outcome detection
    # ──────────────────────────────────────────

    @staticmethod
    def _exits_early(seq_a: List[str], seq_b: List[str]) -> bool:
        """
        True if seq_a terminates while seq_b continues executing.
        Heuristic: seq_a ends with an evasion sink AND
                   len(seq_a) < len(seq_b) * 0.5
        """
        if not seq_a:
            return True
        if len(seq_a) >= len(seq_b) * 0.7:
            return False
        return seq_a[-1] in EVASION_SINK_APIS or len(seq_a) < 50

    @staticmethod
    def _reaches_payload(seq: List[str]) -> bool:
        """True if the trace contains payload-execution APIs."""
        payload_markers = {
            "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx",
            "CreateProcessA", "CreateProcessW", "NtCreateThreadEx",
            "URLDownloadToFileA", "URLDownloadToFileW",
        }
        return bool(set(seq) & payload_markers)
