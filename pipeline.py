"""
pipeline.py — End-to-end Anti-VM Detection Pipeline.

Entry point for production inference.

Usage:
    pipeline = AntiVMPipeline.load("checkpoints/best_model.pt")
    result = pipeline.analyze(Path("suspicious.exe"))
    print(result.verdict)
    print(result.explanation)
"""

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List, Dict

import torch
import numpy as np

from core.cape_client import CapeClient, load_reports_from_disk
from core.taint_approximator import HeuristicTaintApproximator
from core.differential_analyzer import DifferentialAnalyzer, DifferentialResult
from models.detector import HybridAntiVMDetector, APIVocabulary
from models.train import FeatureExtractor
from config import (
    VERDICT_THRESHOLD, DIFFERENTIAL_HIGH_THRESHOLD,
    MAX_SEQUENCE_LEN, TRANSFORMER_D_MODEL, TRANSFORMER_NHEAD,
    TRANSFORMER_LAYERS, TRANSFORMER_FFN_DIM, TABULAR_HIDDEN_DIM, DROPOUT
)

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
#  Verdict output structure
# ─────────────────────────────────────────────

@dataclass
class AntiVMVerdict:
    """
    Complete analysis result returned to the caller.
    """
    sha256:      str
    verdict:     str          # "ANTI_VM_DETECTED" | "BENIGN" | "UNCERTAIN"
    confidence:  float        # [0.0, 1.0] — probability of Anti-VM class

    # Detected techniques
    techniques:  List[str]    # e.g. ["CPUID_hypervisor", "registry_vm_artifact"]

    # Taint chains found (top 3 by confidence)
    taint_chains: List[dict]

    # Differential analysis results
    differential: List[dict]

    # Raw feature values (for analyst review)
    features:    dict

    # Human-readable explanation
    explanation: str = ""

    def to_json(self) -> str:
        return json.dumps({
            "sha256":       self.sha256,
            "verdict":      self.verdict,
            "confidence":   round(self.confidence, 4),
            "techniques":   self.techniques,
            "taint_chains": self.taint_chains,
            "differential": self.differential,
            "explanation":  self.explanation,
        }, indent=2)

    def __str__(self) -> str:
        return (
            f"[{self.verdict}] confidence={self.confidence:.2%} "
            f"| techniques={self.techniques}"
        )


# ─────────────────────────────────────────────
#  Main pipeline
# ─────────────────────────────────────────────

class AntiVMPipeline:
    """
    Orchestrates the complete analysis pipeline:
    1. Submit binary to CAPE sandbox (multi-environment)
    2. Extract taint-approximation features
    3. Compute differential analysis
    4. Run ML inference
    5. Generate verdict + explanation
    """

    def __init__(
        self,
        model:         HybridAntiVMDetector,
        vocab:         APIVocabulary,
        feature_names: List[str],
        device:        str = "cpu",
        use_cape:      bool = True,
    ):
        self.model         = model.eval().to(torch.device(device))
        self.vocab         = vocab
        self.feature_names = feature_names
        self.device        = torch.device(device)
        self.cape          = CapeClient() if use_cape else None
        self.taint_approx  = HeuristicTaintApproximator()
        self.diff_analyzer = DifferentialAnalyzer()

    # ──────────────────────────────────────────
    #  Public API
    # ──────────────────────────────────────────

    def analyze(self, binary_path: Path) -> AntiVMVerdict:
        """
        Full pipeline: binary → verdict.

        Args:
            binary_path: Path to the binary file to analyze.

        Returns:
            AntiVMVerdict with full explanation.
        """
        sha256 = self._hash_file(binary_path)
        logger.info("Analyzing %s (SHA256: %s)", binary_path.name, sha256[:16])

        # Step 1: Dynamic analysis (multi-environment)
        if self.cape:
            logger.info("Submitting to CAPE sandbox…")
            reports = self.cape.analyze(binary_path)
        else:
            raise RuntimeError(
                "CAPE client not initialized. "
                "Use analyze_from_reports() for offline analysis."
            )

        return self.analyze_from_reports(sha256, reports)

    def analyze_from_reports(
        self, sha256: str, reports: Dict[str, dict]
    ) -> AntiVMVerdict:
        """
        Run analysis on pre-collected CAPE reports.
        Useful for: offline analysis, batch processing, testing.
        """
        # Step 2: Taint approximation
        vanilla_report = reports.get("env_vanilla", next(iter(reports.values())))
        taint_feats    = self.taint_approx.extract(vanilla_report)
        taint_chains   = self.taint_approx.extract(vanilla_report)  # for explanation

        # Get actual chain objects for explanation
        extractor_instance = HeuristicTaintApproximator()
        trace     = extractor_instance._parse_api_trace(vanilla_report)
        raw_chains = extractor_instance._find_taint_chains(trace) if trace else []

        # Step 3: Differential analysis
        diff_results = self.diff_analyzer.analyze(reports)
        diff_feats   = self.diff_analyzer.extract_features(diff_results)

        # Step 4: Build feature vector
        all_feats = {**taint_feats, **diff_feats}
        tabular_vec = np.array(
            [float(all_feats.get(k, 0.0)) for k in self.feature_names],
            dtype=np.float32
        )

        # Encode API sequence
        api_seq = FeatureExtractor._get_api_sequence(vanilla_report, MAX_SEQUENCE_LEN)
        tokens  = self.vocab.encode(api_seq, MAX_SEQUENCE_LEN)
        pad_len = MAX_SEQUENCE_LEN - len(tokens)
        tokens  = tokens + [APIVocabulary.PAD_IDX] * pad_len
        padding_mask = [False] * (MAX_SEQUENCE_LEN - pad_len) + [True] * pad_len

        # Step 5: ML inference
        with torch.no_grad():
            tok_t  = torch.from_numpy(np.array([tokens], dtype=np.int64)).to(self.device)
            pad_t  = torch.from_numpy(np.array([padding_mask], dtype=np.bool_)).to(self.device)
            tab_t  = torch.from_numpy(np.array([tabular_vec], dtype=np.float32)).to(self.device)

            probs  = self.model.predict_proba(tok_t, tab_t, pad_t)
            anti_vm_prob = float(probs[0, 1])

        # Step 6: Verdict + boosting from differential signal
        anti_vm_prob = self._apply_differential_boost(
            anti_vm_prob, diff_results
        )

        verdict = self._classify(anti_vm_prob)

        # Step 7: Build explanation
        techniques   = self._identify_techniques(all_feats, diff_results)
        chain_dicts  = self._serialize_chains(raw_chains[:3])
        diff_dicts   = [r.to_feature_dict() for r in diff_results]
        explanation  = self._build_explanation(
            verdict, anti_vm_prob, techniques, raw_chains, diff_results
        )

        return AntiVMVerdict(
            sha256       = sha256,
            verdict      = verdict,
            confidence   = anti_vm_prob,
            techniques   = techniques,
            taint_chains = chain_dicts,
            differential = diff_dicts,
            features     = all_feats,
            explanation  = explanation,
        )

    # ──────────────────────────────────────────
    #  Classification
    # ──────────────────────────────────────────

    @staticmethod
    def _classify(prob: float) -> str:
        if prob >= VERDICT_THRESHOLD:
            return "ANTI_VM_DETECTED"
        elif prob >= 0.40:
            return "UNCERTAIN"
        else:
            return "BENIGN"

    @staticmethod
    def _apply_differential_boost(
        base_prob: float,
        diff_results: List[DifferentialResult]
    ) -> float:
        """
        If differential analysis shows strong environment awareness,
        boost the probability slightly (multiplicative, capped at 0.99).
        """
        for r in diff_results:
            if r.is_environment_aware:
                boost = min(0.15 * r.divergence_score, 0.15)
                base_prob = min(base_prob + boost, 0.99)
                break
        return base_prob

    # ──────────────────────────────────────────
    #  Technique identification
    # ──────────────────────────────────────────

    @staticmethod
    def _identify_techniques(feats: dict, diff_results: List[DifferentialResult]) -> List[str]:
        techniques = []

        if feats.get("hypervisor_probe_count", 0) > 0:
            techniques.append("CPUID_hypervisor_check")
        if feats.get("vm_registry_hits", 0) > 0:
            techniques.append("registry_vm_artifact_check")
        if feats.get("vm_file_hits", 0) > 0:
            techniques.append("filesystem_vm_artifact_check")
        if feats.get("vm_process_hits", 0) > 0:
            techniques.append("process_list_vm_check")
        if feats.get("timing_probe_count", 0) > 2:
            techniques.append("timing_based_check_rdtsc")
        if feats.get("network_probe_count", 0) > 0:
            techniques.append("mac_address_check")
        if feats.get("disk_probe_count", 0) > 0:
            techniques.append("disk_size_check")
        if feats.get("early_termination", 0):
            techniques.append("early_termination_on_vm_detection")

        for r in diff_results:
            if r.is_environment_aware:
                techniques.append(
                    f"environment_aware_divergence"
                    f"_{r.env_a_name}_vs_{r.env_b_name}"
                )

        return list(dict.fromkeys(techniques))  # deduplicate, preserve order

    # ──────────────────────────────────────────
    #  Explanation generation
    # ──────────────────────────────────────────

    @staticmethod
    def _build_explanation(
        verdict:     str,
        confidence:  float,
        techniques:  List[str],
        chains:      list,
        diff_results: List[DifferentialResult],
    ) -> str:
        lines = [f"Verdict: {verdict} (confidence: {confidence:.1%})"]

        if techniques:
            lines.append("\nDetected Anti-VM techniques:")
            for t in techniques:
                lines.append(f"  • {t.replace('_', ' ')}")

        if chains:
            lines.append("\nTop taint chains (probe → evasion action):")
            for c in chains[:3]:
                lines.append(
                    f"  • {c.probe_call.name} [{c.probe_call.probe_category}]"
                    f" → {c.sink_call.name}"
                    f" (distance: {c.chain_length} calls,"
                    f" confidence: {c.confidence:.0%})"
                )
                if c.vm_artifact_hit:
                    lines.append("    ↳ VM artifact accessed in probe arguments")

        env_aware = [r for r in diff_results if r.is_environment_aware]
        if env_aware:
            lines.append("\nDifferential analysis:")
            for r in env_aware:
                lines.append(
                    f"  • Behavior diverges between {r.env_a_name} and {r.env_b_name}"
                    f" (divergence score: {r.divergence_score:.2f},"
                    f" first divergence at API #{r.first_divergence_idx})"
                )
                if r.trigger_api:
                    lines.append(
                        f"    ↳ Likely trigger: {r.trigger_api}"
                        f" [{r.trigger_category or 'unknown'}]"
                    )
                if r.a_exits_early:
                    lines.append(
                        f"    ↳ Sample exits early in {r.env_a_name} (VM detected)"
                    )
                if r.b_reaches_payload:
                    lines.append(
                        f"    ↳ Payload executes in {r.env_b_name} (VM evaded)"
                    )

        return "\n".join(lines)

    @staticmethod
    def _serialize_chains(chains: list) -> List[dict]:
        return [
            {
                "probe":           c.probe_call.name,
                "probe_category":  c.probe_call.probe_category,
                "sink":            c.sink_call.name,
                "chain_length":    c.chain_length,
                "time_delta_ms":   round(c.time_delta * 1000, 1),
                "vm_artifact_hit": c.vm_artifact_hit,
                "confidence":      round(c.confidence, 3),
            }
            for c in chains
        ]

    # ──────────────────────────────────────────
    #  Model persistence
    # ──────────────────────────────────────────

    @classmethod
    def load(
        cls,
        checkpoint_path: str,
        feature_names_path: Optional[str] = None,
        device: str = "cpu",
        use_cape: bool = True,
    ) -> "AntiVMPipeline":
        """Load a trained pipeline from checkpoint."""
        checkpoint = torch.load(checkpoint_path, map_location=device)

        vocab = APIVocabulary(vocab=checkpoint["vocab"])

        # Load feature names
        if feature_names_path:
            with open(feature_names_path) as fh:
                feature_names = json.load(fh)
        else:
            # Try to infer from checkpoint
            feature_names = checkpoint.get("feature_names", [])

        num_tabular = len(feature_names)

        model = HybridAntiVMDetector(
            vocab_size      = vocab.size,
            num_tabular     = num_tabular,
            d_model         = TRANSFORMER_D_MODEL,
            nhead           = TRANSFORMER_NHEAD,
            num_layers      = TRANSFORMER_LAYERS,
            ffn_dim         = TRANSFORMER_FFN_DIM,
            tabular_hidden  = TABULAR_HIDDEN_DIM,
            dropout         = DROPOUT,
            max_seq_len     = MAX_SEQUENCE_LEN,
        )
        model.load_state_dict(checkpoint["model"])

        return cls(
            model         = model,
            vocab         = vocab,
            feature_names = feature_names,
            device        = device,
            use_cape      = use_cape,
        )

    # ──────────────────────────────────────────
    #  Utilities
    # ──────────────────────────────────────────

    @staticmethod
    def _hash_file(path: Path) -> str:
        import hashlib
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()


# ─────────────────────────────────────────────
#  CLI entrypoint
# ─────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    import argparse

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s"
    )

    parser = argparse.ArgumentParser(description="Anti-VM detector")
    parser.add_argument("--binary",     help="Path to binary to analyze")
    parser.add_argument("--reports",    help="Path to pre-saved CAPE reports dir")
    parser.add_argument("--model",      default="checkpoints/best_model.pt")
    parser.add_argument("--features",   default="checkpoints/feature_names.json")
    parser.add_argument("--no-cape",    action="store_true")
    args = parser.parse_args()

    pipeline = AntiVMPipeline.load(
        args.model, args.features,
        use_cape = not args.no_cape
    )

    if args.binary:
        result = pipeline.analyze(Path(args.binary))
    elif args.reports:
        reports = load_reports_from_disk(Path(args.reports))
        sha = Path(args.reports).name
        result = pipeline.analyze_from_reports(sha, reports)
    else:
        print("Provide --binary or --reports")
        sys.exit(1)

    print(result.to_json())
