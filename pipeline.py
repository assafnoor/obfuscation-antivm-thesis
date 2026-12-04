"""
pipeline.py — End-to-end Anti-VM Detection Pipeline.

Entry point for production inference.

Usage:
    pipeline = AntiVMPipeline.load("checkpoints/best_model.pt")
    result = pipeline.analyze(Path("suspicious.exe"))
    print(result.verdict)
    print(result.explanation)
"""

import contextlib
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List, Dict

import torch
import numpy as np

from core.cape_client import CapeError, load_reports_from_disk
from core.taint_approximator import HeuristicTaintApproximator
from core.differential_analyzer import DifferentialAnalyzer, DifferentialResult
from models.detector import HybridAntiVMDetector, APIVocabulary
from models.train import FeatureExtractor
from config import (
    VERDICT_THRESHOLD, DIFFERENTIAL_HIGH_THRESHOLD,
    MAX_SEQUENCE_LEN, TRANSFORMER_D_MODEL, TRANSFORMER_NHEAD,
    TRANSFORMER_LAYERS, TRANSFORMER_FFN_DIM, TABULAR_HIDDEN_DIM, DROPOUT,
    SANDBOX_ENVIRONMENTS, STATE_DIR, MODEL_REGISTRY_DIR,
)
from security.access_control import (
    AccessController, AccessDenied, Principal, SERVICE_PIPELINE, get_controller,
)
from security.audit import AuditError, AuditLogger, correlated
from security.input_validation import ValidationError, validate_sample_file
from security.model_integrity import IntegrityError, load_verified_checkpoint
from security.report_sanitizer import ReportSanitizer, ReportValidationError
from resilience.cape_failover import CapeCluster
from resilience.jobs import JobBusy, JobJournal
from resilience.model_registry import ModelRegistry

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

    # Fault-tolerance plan (ЛР 2): set when the verdict rests on incomplete
    # input, e.g. a missing environment makes CEDBA comparisons impossible.
    degraded:    bool = False
    warnings:    List[str] = field(default_factory=list)

    # ЛР 6: which model produced the verdict and whether it is a fallback version
    model_version:     Optional[str] = None
    model_rolled_back: bool = False

    def to_json(self) -> str:
        return json.dumps({
            "sha256":       self.sha256,
            "verdict":      self.verdict,
            "confidence":   round(self.confidence, 4),
            "degraded":     self.degraded,
            "warnings":     self.warnings,
            "model":        {"version": self.model_version, "rolled_back": self.model_rolled_back},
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
        audit:         Optional[AuditLogger] = None,
        cape:          Optional[CapeCluster] = None,
        journal:       Optional[JobJournal] = None,
        model_info:    Optional[dict] = None,
        state_dir:     Optional[str] = None,
    ):
        self.model         = model.eval().to(torch.device(device))
        self.vocab         = vocab
        self.feature_names = feature_names
        self.device        = torch.device(device)
        self.taint_approx  = HeuristicTaintApproximator()
        self.diff_analyzer = DifferentialAnalyzer()
        self.audit         = audit or AuditLogger()
        self.sanitizer     = ReportSanitizer()
        self.model_info    = model_info or {}
        # ЛР 6: CAPE through the fault-tolerant cluster (several nodes, retries,
        # breakers, partial results) and a write-ahead job journal for resuming.
        state = Path(state_dir or STATE_DIR)
        self.cape = None
        if use_cape:
            self.cape = cape or CapeCluster(state_dir=state, on_event=self._availability_event)
        if journal is None and use_cape:
            journal = JobJournal(state / "jobs", allowed_endpoints=self.cape.urls,
                                 max_report_bytes=self.sanitizer.limits.max_file_bytes)
        self.journal = journal

    def _availability_event(self, event: str, details: dict) -> None:
        """Events from the CAPE cluster → audit log (AuditError propagates: fail closed)."""
        self.audit.record(event, outcome="failure" if event in ("environment_failed", "circuit_opened")
                          else "success", actor=SERVICE_PIPELINE.user, role="svc_pipeline", **details)

    # ──────────────────────────────────────────
    #  Public API
    # ──────────────────────────────────────────

    @correlated
    def analyze(self, binary_path: Path) -> AntiVMVerdict:
        """
        Full pipeline: binary → verdict.

        Args:
            binary_path: Path to the binary file to analyze.

        Returns:
            AntiVMVerdict with full explanation.
        """
        if not self.cape:
            raise RuntimeError(
                "CAPE client not initialized. "
                "Use analyze_from_reports() for offline analysis."
            )

        # Trust boundary Г1: type / size checks before the file is used at all
        try:
            info = validate_sample_file(binary_path)
        except ValidationError as exc:
            self.audit.record("sample_rejected", outcome="denied",
                              actor=SERVICE_PIPELINE.user, role="svc_pipeline",
                              file=Path(binary_path).name, reason=str(exc))
            raise
        sha256 = info.sha256
        logger.info("Analyzing %s (SHA256: %s)", info.path.name, sha256[:16])
        self.audit.record("sample_submitted", actor=SERVICE_PIPELINE.user, role="svc_pipeline",
                          sha256=sha256, size=info.size, file_type=info.file_type)

        # Step 1: Dynamic analysis (multi-environment) — ЛР 6: failover, retries,
        # partial results and a journal that lets an interrupted run resume.
        logger.info("Submitting to CAPE sandbox…")
        journal = self.journal
        lock = journal.exclusive(sha256) if journal else contextlib.nullcontext()
        try:
            with lock:
                try:
                    outcome = self.cape.analyze(info.path, sha256, journal)
                except CapeError as exc:
                    self.audit.record("analysis_failed", outcome="failure", actor=SERVICE_PIPELINE.user,
                                      role="svc_pipeline", sha256=sha256, reason=str(exc)[:300],
                                      failures=getattr(exc, "failures", {}))
                    raise
                if outcome.resumed:
                    self.audit.record("job_resumed", actor=SERVICE_PIPELINE.user, role="svc_pipeline",
                                      sha256=sha256, environments=sorted(outcome.resumed))
                result = self.analyze_from_reports(sha256, outcome.reports, extra_warnings=outcome.warnings)
                if journal:
                    journal.close(sha256, ok=True)
                return result
        except JobBusy as exc:
            self.audit.record("analysis_failed", outcome="failure", actor=SERVICE_PIPELINE.user,
                              role="svc_pipeline", sha256=sha256, reason=str(exc))
            raise

    @correlated
    def analyze_from_reports(
        self, sha256: str, reports: Dict[str, dict],
        extra_warnings: Optional[List[str]] = None,
    ) -> AntiVMVerdict:
        """
        Run analysis on pre-collected CAPE reports.
        Useful for: offline analysis, batch processing, testing.
        """
        sha256 = str(sha256)[:128]
        warnings: List[str] = []
        if self.model_info.get("rolled_back"):
            warnings.append(
                f"model fallback: active version {self.model_info.get('active')} failed verification, "
                f"verdict produced by {self.model_info.get('version')}"
            )

        # Trust boundary Г4: reports describe malware behaviour → untrusted input
        reports, san_stats = self.sanitizer.sanitize_reports(reports)
        if not reports:
            self.audit.record("analysis_failed", outcome="failure", actor=SERVICE_PIPELINE.user,
                              role="svc_pipeline", sha256=sha256, reason="no usable environment reports")
            raise ReportValidationError("no usable environment reports")
        if san_stats.modified:
            warnings.append(f"report sanitized: {san_stats.as_dict()}")
            self.audit.record("report_sanitized", outcome="success", actor=SERVICE_PIPELINE.user,
                              role="svc_pipeline", sha256=sha256, **san_stats.as_dict())

        # Fault tolerance: CEDBA needs every environment; flag a reduced-confidence verdict
        expected = [e["name"] for e in SANDBOX_ENVIRONMENTS]
        missing = [e for e in expected if e not in reports]
        degraded = bool(missing)
        if missing:
            warnings.append(
                "differential analysis incomplete — missing environment(s): "
                + ", ".join(missing) + "; verdict has reduced confidence"
            )
        warnings.extend(w for w in (extra_warnings or []) if w not in warnings)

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
        if warnings:
            explanation += "\n\nWarnings:\n" + "\n".join(f"  ! {w}" for w in warnings)

        result = AntiVMVerdict(
            sha256       = sha256,
            verdict      = verdict,
            confidence   = anti_vm_prob,
            techniques   = techniques,
            taint_chains = chain_dicts,
            differential = diff_dicts,
            features     = all_feats,
            explanation  = explanation,
            degraded     = degraded,
            warnings     = warnings,
            model_version     = self.model_info.get("version"),
            model_rolled_back = bool(self.model_info.get("rolled_back")),
        )
        # Fail closed: if the audit record cannot be written, no verdict is returned
        self.audit.record("analysis_completed", actor=SERVICE_PIPELINE.user, role="svc_pipeline",
                          sha256=sha256, verdict=verdict, confidence=round(anti_vm_prob, 4),
                          degraded=degraded, environments=sorted(reports),
                          model_version=self.model_info.get("version"),
                          model_rolled_back=bool(self.model_info.get("rolled_back")))
        return result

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
    @correlated
    def load(
        cls,
        checkpoint_path: str,
        feature_names_path: Optional[str] = None,
        device: str = "cpu",
        use_cape: bool = True,
        audit: Optional[AuditLogger] = None,
        **kwargs,
    ) -> "AntiVMPipeline":
        """
        Load a trained pipeline from checkpoint.

        Trust boundary Г5 / condition П-4: the checkpoint is read once, checked
        against its SHA-256 manifest (and Ed25519 signature when configured),
        then deserialised with torch.load(weights_only=True). Any failure
        raises IntegrityError and nothing is loaded.
        """
        audit = audit or AuditLogger()
        try:
            checkpoint, verification = load_verified_checkpoint(checkpoint_path, map_location=device)
        except IntegrityError as exc:
            try:
                audit.record("model_integrity_failure", outcome="denied", actor=SERVICE_PIPELINE.user,
                             role="svc_pipeline", checkpoint=Path(checkpoint_path).name, reason=str(exc))
            except AuditError:
                logger.error("audit log unavailable while reporting an integrity failure")
            raise
        AccessController(audit=audit).enforce(
            SERVICE_PIPELINE, "model_checkpoints", "read",
            {"integrity_verified": True},
        )
        audit.record("model_loaded", actor=SERVICE_PIPELINE.user, role="svc_pipeline",
                     checkpoint=Path(checkpoint_path).name, sha256=verification.sha256,
                     signature_verified=verification.signature_verified)
        return cls._from_checkpoint(checkpoint, feature_names_path, device, use_cape, audit,
                                    model_info={"version": Path(checkpoint_path).name,
                                                "sha256": verification.sha256}, **kwargs)

    @classmethod
    @correlated
    def load_from_registry(
        cls,
        registry: Optional[str] = None,
        feature_names_path: Optional[str] = None,
        device: str = "cpu",
        use_cape: bool = True,
        audit: Optional[AuditLogger] = None,
        allow_fallback: Optional[bool] = None,
        **kwargs,
    ) -> "AntiVMPipeline":
        """
        ЛР 6: load the active version from the model registry; if it fails
        verification, fall back to the newest older version that passes the same
        checks (hash, signature, weights_only). Every rejected version is recorded
        as model_integrity_failure, the fallback as model_rollback (severity error,
        monitoring rule R12). Nothing unverified is ever loaded.
        """
        audit = audit or AuditLogger()
        reg = ModelRegistry(registry or MODEL_REGISTRY_DIR)
        try:
            loaded = reg.load(map_location=device, allow_fallback=allow_fallback)
            failures = loaded.failures
        except IntegrityError as exc:
            failures, loaded = [("*", str(exc))], None
        for version, reason in failures:
            if version == "*":
                continue
            try:
                audit.record("model_integrity_failure", outcome="denied", actor=SERVICE_PIPELINE.user,
                             role="svc_pipeline", checkpoint=version, reason=reason[:300])
            except AuditError:
                logger.error("audit log unavailable while reporting an integrity failure")
                if loaded is None:
                    raise
        if loaded is None:
            try:
                audit.record("model_integrity_failure", outcome="denied", actor=SERVICE_PIPELINE.user,
                             role="svc_pipeline", checkpoint=str(reg.root.name), reason=failures[0][1][:300])
            except AuditError:
                logger.error("audit log unavailable while reporting an integrity failure")
            raise IntegrityError(failures[0][1])

        AccessController(audit=audit).enforce(
            SERVICE_PIPELINE, "model_checkpoints", "read", {"integrity_verified": True},
        )
        if loaded.rolled_back:
            audit.record("model_rollback", outcome="success", actor=SERVICE_PIPELINE.user, role="svc_pipeline",
                         active=loaded.active, loaded=loaded.version,
                         rejected=[v for v, _ in failures])
        audit.record("model_loaded", actor=SERVICE_PIPELINE.user, role="svc_pipeline",
                     checkpoint=loaded.version, sha256=loaded.verification.sha256,
                     signature_verified=loaded.verification.signature_verified,
                     rolled_back=loaded.rolled_back)
        info = {"version": loaded.version, "sha256": loaded.verification.sha256,
                "rolled_back": loaded.rolled_back, "active": loaded.active}
        return cls._from_checkpoint(loaded.checkpoint, feature_names_path, device, use_cape, audit,
                                    model_info=info, **kwargs)

    @classmethod
    def _from_checkpoint(cls, checkpoint: dict, feature_names_path: Optional[str], device: str,
                         use_cape: bool, audit: AuditLogger, model_info: dict, **kwargs) -> "AntiVMPipeline":
        vocab = APIVocabulary(vocab=checkpoint["vocab"])

        # Feature names: the copy inside the checkpoint is covered by the
        # manifest hash; an external file must agree with it.
        ckpt_names = checkpoint.get("feature_names") or []
        if feature_names_path and Path(feature_names_path).exists():
            with open(feature_names_path) as fh:
                feature_names = json.load(fh)
            if ckpt_names and list(ckpt_names) != list(feature_names):
                raise IntegrityError(
                    f"{feature_names_path} does not match the feature names stored in the checkpoint"
                )
        elif ckpt_names:
            feature_names = list(ckpt_names)
        else:
            raise FileNotFoundError(
                f"feature names not found: {feature_names_path} is missing and the checkpoint "
                f"has no 'feature_names' entry (retrain with this version of models/train.py)"
            )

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
            audit         = audit,
            model_info    = model_info,
            **kwargs,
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

    parser = argparse.ArgumentParser(
        description="Anti-VM detector",
        epilog="Requires a role: ANTIVM_ROLE=analyst (see docs/security/03_access_control_ssdlc.md)",
    )
    parser.add_argument("--binary",     help="Path to binary to analyze")
    parser.add_argument("--reports",    help="Path to pre-saved CAPE reports dir")
    parser.add_argument("--model",      default=None,
                        help="single checkpoint (ЛР 2 mode); default: the model registry (ЛР 6)")
    parser.add_argument("--registry",   default=MODEL_REGISTRY_DIR,
                        help="model registry with versions and verified rollback (ЛР 6)")
    parser.add_argument("--features",   default="checkpoints/feature_names.json")
    parser.add_argument("--no-cape",    action="store_true")
    args = parser.parse_args()

    if not args.binary and not args.reports:
        print("Provide --binary or --reports")
        sys.exit(1)

    # ЛР 5: one correlation id for every record of this run (access decisions → analysis → verdict)
    import os
    import uuid
    os.environ.setdefault("ANTIVM_CORRELATION_ID", uuid.uuid4().hex[:16])

    # PEP: the person running the CLI must hold a role that allows the action
    principal  = Principal.from_env()
    controller = get_controller()
    own        = {"owner": principal.user}      # CLI: the caller owns what they submit
    try:
        if args.binary:
            controller.enforce(principal, "samples", "create")
        else:
            controller.enforce(principal, "cape_reports", "read", own)

        # ЛР 6: the registry is the default source; --model keeps the single-file mode.
        model_path = args.model
        if model_path is None and not ModelRegistry(args.registry).exists():
            model_path = "checkpoints/best_model.pt"
        if model_path:
            pipeline = AntiVMPipeline.load(
                model_path, args.features,
                use_cape = not args.no_cape,
                audit    = controller.audit,
            )
        else:
            pipeline = AntiVMPipeline.load_from_registry(
                args.registry, args.features,
                use_cape = not args.no_cape,
                audit    = controller.audit,
            )

        if args.binary:
            result = pipeline.analyze(Path(args.binary))
        else:
            reports = load_reports_from_disk(Path(args.reports))
            sha = Path(args.reports).name
            result = pipeline.analyze_from_reports(sha, reports)

        controller.enforce(principal, "verdicts", "read", own)
    except AccessDenied as exc:
        print(f"ACCESS DENIED: {exc}", file=sys.stderr)
        sys.exit(3)
    except (ValidationError, ReportValidationError, IntegrityError) as exc:
        print(f"REJECTED: {exc}", file=sys.stderr)
        sys.exit(2)
    except AuditError as exc:
        print(f"AUDIT FAILURE (fail closed, no verdict issued): {exc}", file=sys.stderr)
        sys.exit(4)
    except (CapeError, JobBusy) as exc:
        # ЛР 6: the sandbox could not produce enough reports even after retries,
        # failover and resubmission — no verdict (fail closed), job kept for resuming
        print(f"SERVICE UNAVAILABLE (no verdict issued, retry later): {exc}", file=sys.stderr)
        sys.exit(5)

    print(result.to_json())
