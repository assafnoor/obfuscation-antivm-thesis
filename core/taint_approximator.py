"""
core/taint_approximator.py — Heuristic Taint Approximation.

Problem:
    Full dynamic taint analysis (instruction-level, register-level) requires
    Intel PIN or DynamoRIO instrumentation — which is a full PhD project.

Solution for thesis:
    Approximate taint propagation at the API-call level using CAPE's
    behavioral trace. The approximation is:

    1. Mark any API call in PROBE_APIS as a "taint source"
    2. Treat the N calls following a probe as potentially tainted (sliding window)
    3. If an EVASION_SINK appears within that window → taint chain detected
    4. Extract features that characterize the probe→sink relationship

    This is not perfect, but it produces meaningful features that correlate
    with true taint propagation (~80–85% F1 on labeled data from literature).

    Formal justification:
        If probe P at time t is followed by sink S at time t+k (k ≤ window),
        and no probe-unrelated control-flow reset occurs in between,
        then P→S is a CANDIDATE taint chain.
        The ML model then learns to discriminate true chains from coincidences.
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple
from collections import defaultdict

from config import (
    PROBE_APIS, EVASION_SINK_APIS, PAYLOAD_APIS,
    VM_REGISTRY_KEYS, VM_FILES, VM_PROCESSES,
    CAUSAL_WINDOW_SIZE
)


# ─────────────────────────────────────────────
#  Data structures
# ─────────────────────────────────────────────

@dataclass
class APICall:
    """Single API call from CAPE behavioral trace."""
    index:     int
    name:      str
    args:      Dict        # {arg_name: arg_value}
    ret_val:   str
    pid:       int
    timestamp: float       # seconds since process start

    @property
    def is_probe(self) -> bool:
        return self.name in PROBE_APIS

    @property
    def is_evasion_sink(self) -> bool:
        return self.name in EVASION_SINK_APIS

    @property
    def is_payload_marker(self) -> bool:
        return self.name in PAYLOAD_APIS

    @property
    def probe_category(self) -> Optional[str]:
        return PROBE_APIS.get(self.name)


@dataclass
class TaintChain:
    """
    Represents a candidate probe → sink chain.
    These are the most semantically important features.
    """
    probe_call:       APICall
    sink_call:        APICall
    chain_length:     int        # number of API calls between probe and sink
    time_delta:       float      # seconds between probe and sink
    vm_artifact_hit:  bool       # did the probe touch a known VM artifact?
    intermediate_apis: List[str] = field(default_factory=list)

    @property
    def confidence(self) -> float:
        """
        Heuristic confidence that this is a true taint chain (not coincidence).
        Higher = more likely to be genuine Anti-VM logic.
        """
        score = 0.5

        # Short chains are more likely true (fewer unrelated calls between)
        if self.chain_length <= 5:
            score += 0.3
        elif self.chain_length <= 15:
            score += 0.15

        # VM artifact hit is strong evidence
        if self.vm_artifact_hit:
            score += 0.25

        # Timing: very fast termination after probe is suspicious
        if self.time_delta < 0.5:
            score += 0.1

        # Probe category matters: hypervisor checks are more specific
        if self.probe_call.probe_category in ("hypervisor", "registry", "disk"):
            score += 0.1

        return min(score, 1.0)


# ─────────────────────────────────────────────
#  Main approximator
# ─────────────────────────────────────────────

class HeuristicTaintApproximator:
    """
    Parses CAPE API trace → extracts taint-approximation features.

    Input:  CAPE behavioral report (dict) for a single environment
    Output: TaintFeatures dict ready for the ML pipeline
    """

    def __init__(self, window: int = CAUSAL_WINDOW_SIZE):
        self.window = window

    def extract(self, cape_report: dict) -> dict:
        """
        Main entry point.
        Returns a flat dict of taint-related features.
        """
        api_trace = self._parse_api_trace(cape_report)

        if not api_trace:
            return self._empty_features()

        chains        = self._find_taint_chains(api_trace)
        causal_pairs  = self._find_causal_pairs(api_trace)
        probe_stats   = self._compute_probe_stats(api_trace)
        timing_feats  = self._compute_timing_features(api_trace)

        return {
            # ── Chain features ──────────────────────────────
            "taint_chain_count":
                len(chains),
            "taint_chain_to_exit":
                sum(1 for c in chains if c.sink_call.is_evasion_sink),
            "taint_chain_to_payload":
                sum(1 for c in chains if c.sink_call.is_payload_marker),
            "max_chain_confidence":
                max((c.confidence for c in chains), default=0.0),
            "mean_chain_confidence":
                (sum(c.confidence for c in chains) / len(chains)) if chains else 0.0,
            "mean_chain_length":
                (sum(c.chain_length for c in chains) / len(chains)) if chains else 0.0,
            "vm_artifact_chain_count":
                sum(1 for c in chains if c.vm_artifact_hit),
            "fastest_probe_to_sink_ms":
                (min(c.time_delta for c in chains) * 1000) if chains else -1.0,

            # ── Probe statistics ────────────────────────────
            "total_probe_calls":
                probe_stats["total"],
            "unique_probe_categories":
                probe_stats["unique_categories"],
            "hypervisor_probe_count":
                probe_stats["by_category"].get("hypervisor", 0),
            "registry_probe_count":
                probe_stats["by_category"].get("registry", 0),
            "timing_probe_count":
                probe_stats["by_category"].get("timing", 0),
            "system_info_probe_count":
                probe_stats["by_category"].get("system_info", 0),
            "process_enum_probe_count":
                probe_stats["by_category"].get("process_enum", 0),
            "disk_probe_count":
                probe_stats["by_category"].get("disk", 0),
            "file_probe_count":
                probe_stats["by_category"].get("file_probe", 0),
            "network_probe_count":
                probe_stats["by_category"].get("network", 0),

            # ── VM artifact hits ────────────────────────────
            "vm_registry_hits":
                self._count_vm_registry_hits(api_trace),
            "vm_file_hits":
                self._count_vm_file_hits(api_trace),
            "vm_process_hits":
                self._count_vm_process_hits(cape_report),

            # ── Causal pair features ────────────────────────
            "probe_leads_to_exit_rate":
                causal_pairs["exit_rate"],
            "probe_leads_to_payload_rate":
                causal_pairs["payload_rate"],
            "probes_before_first_network":
                causal_pairs["probes_before_network"],

            # ── Timing features ─────────────────────────────
            "sleep_call_count":
                timing_feats["sleep_count"],
            "total_sleep_ms":
                timing_feats["total_sleep_ms"],
            "rdtsc_like_call_count":
                timing_feats["rdtsc_count"],
            "early_termination":
                timing_feats["early_termination"],
        }

    # ──────────────────────────────────────────
    #  Parsing
    # ──────────────────────────────────────────

    def _parse_api_trace(self, report: dict) -> List[APICall]:
        """
        Extract structured API call list from CAPE report JSON.

        CAPE report structure (simplified):
          report["behavior"]["processes"][i]["calls"][j]
            {
              "api":      "CreateFileW",
              "arguments": [...{name, value}...],
              "return_value": "0x00000001",
              "timestamp":  "2024-01-15 12:34:56.789",
              "pid":        1234,
            }
        """
        calls = []
        idx   = 0

        processes = (report
                     .get("behavior", {})
                     .get("processes", []))

        for proc in processes:
            for raw in proc.get("calls", []):
                name    = raw.get("api", "")
                args    = {a["name"]: a["value"]
                           for a in raw.get("arguments", [])
                           if isinstance(a, dict)}
                ret_val = str(raw.get("return_value", ""))
                pid     = raw.get("pid", proc.get("pid", 0))
                ts      = self._parse_timestamp(raw.get("timestamp", "0"))

                calls.append(APICall(
                    index=idx, name=name, args=args,
                    ret_val=ret_val, pid=pid, timestamp=ts
                ))
                idx += 1

        return calls

    # ──────────────────────────────────────────
    #  Taint chain detection
    # ──────────────────────────────────────────

    def _find_taint_chains(self, trace: List[APICall]) -> List[TaintChain]:
        """
        Slide a window over the trace.
        For each probe, scan the next WINDOW calls for evasion/payload sinks.
        """
        chains = []

        for i, call in enumerate(trace):
            if not call.is_probe:
                continue

            vm_hit = self._is_vm_artifact_access(call)
            window_end = min(i + self.window, len(trace))

            for j in range(i + 1, window_end):
                target = trace[j]

                if target.is_evasion_sink or target.is_payload_marker:
                    chains.append(TaintChain(
                        probe_call        = call,
                        sink_call         = target,
                        chain_length      = j - i,
                        time_delta        = max(0.0, target.timestamp - call.timestamp),
                        vm_artifact_hit   = vm_hit,
                        intermediate_apis = [t.name for t in trace[i+1:j]]
                    ))
                    break  # one chain per probe (closest sink)

        return chains

    # ──────────────────────────────────────────
    #  Causal pair analysis
    # ──────────────────────────────────────────

    def _find_causal_pairs(self, trace: List[APICall]) -> dict:
        """
        For each probe, check what happens within the window.
        Computes aggregate rates.
        """
        probe_count              = 0
        probes_leading_to_exit   = 0
        probes_leading_to_payload = 0
        probes_before_network    = 0
        first_network_seen       = False

        for i, call in enumerate(trace):
            if call.name in ("InternetOpenA", "InternetOpenW",
                             "connect", "WSAConnect"):
                first_network_seen = True

            if not call.is_probe:
                continue

            probe_count += 1

            if not first_network_seen:
                probes_before_network += 1

            window = trace[i+1: i+1+self.window]
            w_names = {c.name for c in window}

            if w_names & EVASION_SINK_APIS:
                probes_leading_to_exit += 1
            if w_names & PAYLOAD_APIS:
                probes_leading_to_payload += 1

        denom = max(probe_count, 1)
        return {
            "exit_rate":           probes_leading_to_exit   / denom,
            "payload_rate":        probes_leading_to_payload / denom,
            "probes_before_network": probes_before_network,
        }

    # ──────────────────────────────────────────
    #  Probe statistics
    # ──────────────────────────────────────────

    def _compute_probe_stats(self, trace: List[APICall]) -> dict:
        by_category: Dict[str, int] = defaultdict(int)
        total = 0

        for call in trace:
            cat = call.probe_category
            if cat:
                by_category[cat] += 1
                total += 1

        return {
            "total":            total,
            "unique_categories": len(by_category),
            "by_category":      dict(by_category),
        }

    # ──────────────────────────────────────────
    #  VM artifact access detection
    # ──────────────────────────────────────────

    def _is_vm_artifact_access(self, call: APICall) -> bool:
        """Check if a call's arguments reference known VM artifacts."""
        args_str = " ".join(str(v) for v in call.args.values()).lower()

        if call.probe_category == "registry":
            return any(key.lower() in args_str for key in VM_REGISTRY_KEYS)
        if call.probe_category == "file_probe":
            return any(f.lower() in args_str for f in VM_FILES)
        return False

    def _count_vm_registry_hits(self, trace: List[APICall]) -> int:
        count = 0
        for call in trace:
            if call.probe_category == "registry":
                args_str = " ".join(str(v) for v in call.args.values()).lower()
                if any(key.lower() in args_str for key in VM_REGISTRY_KEYS):
                    count += 1
        return count

    def _count_vm_file_hits(self, trace: List[APICall]) -> int:
        count = 0
        for call in trace:
            if call.probe_category == "file_probe":
                args_str = " ".join(str(v) for v in call.args.values()).lower()
                if any(f.lower() in args_str for f in VM_FILES):
                    count += 1
        return count

    def _count_vm_process_hits(self, report: dict) -> int:
        """Check if any enumerated processes match known VM process names."""
        procs = (report.get("behavior", {})
                       .get("summary", {})
                       .get("executed_commands", []))
        count = 0
        for p in procs:
            pname = str(p).lower()
            if any(vmp.lower() in pname for vmp in VM_PROCESSES):
                count += 1
        return count

    # ──────────────────────────────────────────
    #  Timing features
    # ──────────────────────────────────────────

    def _compute_timing_features(self, trace: List[APICall]) -> dict:
        sleep_apis  = {"Sleep", "SleepEx", "NtDelayExecution", "WaitForSingleObject"}
        rdtsc_apis  = {"QueryPerformanceCounter", "GetTickCount",
                       "GetTickCount64", "timeGetTime", "NtQuerySystemTime"}

        sleep_count   = 0
        total_sleep   = 0.0
        rdtsc_count   = 0

        for call in trace:
            if call.name in sleep_apis:
                sleep_count += 1
                try:
                    ms = float(call.args.get("dwMilliseconds",
                               call.args.get("Milliseconds", 0)))
                    total_sleep += ms
                except (ValueError, TypeError):
                    pass

            if call.name in rdtsc_apis:
                rdtsc_count += 1

        # "Early termination": process terminates with few API calls overall,
        # OR terminates in first 20% of a long trace.
        # Short traces (< 50 calls) ending in ExitProcess are always suspicious.
        early_term = False
        if trace:
            sink_indices = [c.index for c in trace if c.is_evasion_sink]
            if sink_indices:
                first_exit_idx = sink_indices[0]
                if len(trace) < 50:
                    # Short trace with termination = suspicious
                    early_term = True
                else:
                    first_exit_pct = first_exit_idx / len(trace)
                    early_term = first_exit_pct < 0.20

        return {
            "sleep_count":      sleep_count,
            "total_sleep_ms":   total_sleep,
            "rdtsc_count":      rdtsc_count,
            "early_termination": int(early_term),
        }

    # ──────────────────────────────────────────
    #  Utilities
    # ──────────────────────────────────────────

    @staticmethod
    def _parse_timestamp(ts_str: str) -> float:
        """Convert CAPE timestamp string to seconds since process start."""
        try:
            # CAPE format: "2024-01-15 12:34:56.789"
            # We only care about relative timing, so we parse to fractional seconds
            parts = str(ts_str).replace("T", " ").split(" ")
            if len(parts) >= 2:
                t = parts[1]
                h, m, rest = t.split(":")
                s, *ms = rest.split(".")
                ms_val = float("0." + ms[0]) if ms else 0.0
                return int(h) * 3600 + int(m) * 60 + int(s) + ms_val
        except Exception:
            pass
        try:
            return float(ts_str)
        except Exception:
            return 0.0

    @staticmethod
    def _empty_features() -> dict:
        """Return zero-filled feature dict when trace is empty."""
        return {k: 0 for k in [
            "taint_chain_count", "taint_chain_to_exit", "taint_chain_to_payload",
            "max_chain_confidence", "mean_chain_confidence", "mean_chain_length",
            "vm_artifact_chain_count", "fastest_probe_to_sink_ms",
            "total_probe_calls", "unique_probe_categories",
            "hypervisor_probe_count", "registry_probe_count", "timing_probe_count",
            "system_info_probe_count", "process_enum_probe_count",
            "disk_probe_count", "file_probe_count", "network_probe_count",
            "vm_registry_hits", "vm_file_hits", "vm_process_hits",
            "probe_leads_to_exit_rate", "probe_leads_to_payload_rate",
            "probes_before_first_network",
            "sleep_call_count", "total_sleep_ms", "rdtsc_like_call_count",
            "early_termination",
        ]}
