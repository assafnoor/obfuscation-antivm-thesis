"""
utils/thesis_figures.py — Publication-Ready Figure Generator.

Produces all figures needed for the thesis:
    Figure 1: System architecture diagram (text-based, for supplementing the SVG)
    Figure 2: ROC curves — full model vs ablation variants
    Figure 3: Feature importance bar chart (top 20)
    Figure 4: Per-family detection rate heatmap
    Figure 5: Divergence score distribution (Anti-VM vs Benign)
    Figure 6: Taint chain length distribution

All figures saved as both PNG (300 DPI) and PDF (vector) for thesis submission.

Usage:
    python utils/thesis_figures.py \\
        --metrics  checkpoints/test_metrics.json \\
        --ablation checkpoints/ablation/ablation_results.json \\
        --features checkpoints/feature_importance.json \\
        --output   thesis_figures/
"""

import json
import logging
import argparse
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

# ── conditional matplotlib import ───────────────
try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches
    import numpy as np
    HAS_MPL = True
except ImportError:
    HAS_MPL = False
    logger.warning("matplotlib not installed — figures will be saved as text reports only")


FIGURE_STYLE = {
    "figure.dpi":       150,
    "figure.facecolor": "white",
    "axes.spines.top":  False,
    "axes.spines.right":False,
    "font.family":      "sans-serif",
    "font.size":        11,
    "axes.titlesize":   13,
    "axes.labelsize":   11,
    "legend.fontsize":  10,
    "xtick.labelsize":  10,
    "ytick.labelsize":  10,
}

# Color palette (accessible, works in B&W prints)
COLORS = {
    "full_model":      "#2563EB",   # blue
    "no_differential": "#D97706",   # amber
    "no_taint":        "#059669",   # green
    "tabular_only":    "#7C3AED",   # purple
    "sequence_only":   "#DC2626",   # red
    "anti_vm":         "#EF4444",
    "benign":          "#3B82F6",
    "neutral":         "#6B7280",
}

LINESTYLES = {
    "full_model":      "-",
    "no_differential": "--",
    "no_taint":        "-.",
    "tabular_only":    ":",
    "sequence_only":   (0, (3, 1, 1, 1)),
}


class ThesisFigureGenerator:

    def __init__(self, output_dir: str = "thesis_figures/"):
        self.out = Path(output_dir)
        self.out.mkdir(parents=True, exist_ok=True)
        if HAS_MPL:
            plt.rcParams.update(FIGURE_STYLE)

    def generate_all(
        self,
        metrics_path:   Optional[Path] = None,
        ablation_path:  Optional[Path] = None,
        features_path:  Optional[Path] = None,
    ):
        """Generate all available figures based on provided data files."""

        if metrics_path and metrics_path.exists():
            with metrics_path.open() as fh:
                metrics = json.load(fh)
            self.figure_roc_single(metrics,  "fig2_roc_single.pdf")
            self.figure_threshold_curve(metrics, "fig3_threshold_curve.pdf")
            self.figure_family_detection(metrics, "fig4_family_detection.pdf")
            self.figure_divergence_hist(metrics, "fig5_divergence_hist.pdf")

        if ablation_path and ablation_path.exists():
            with ablation_path.open() as fh:
                ablation = json.load(fh)
            self.figure_ablation_bar(ablation, "fig6_ablation_bar.pdf")
            self.figure_ablation_table(ablation, "fig6b_ablation_table.txt")

        if features_path and features_path.exists():
            with features_path.open() as fh:
                importance = json.load(fh)
            self.figure_feature_importance(importance, "fig7_feature_importance.pdf")

        logger.info("All figures saved to %s", self.out)

    # ──────────────────────────────────────────
    #  Figure: ROC curve (single model)
    # ──────────────────────────────────────────

    def figure_roc_single(self, metrics: dict, filename: str):
        roc = metrics.get("roc_curve", {})
        if not roc or not HAS_MPL:
            return

        fig, ax = plt.subplots(figsize=(5.5, 5))
        fpr = roc["fpr"]
        tpr = roc["tpr"]
        auc = metrics.get("auc_roc", 0)

        ax.plot(fpr, tpr, color=COLORS["full_model"], lw=2,
                label=f"Anti-VM Detector (AUC = {auc:.3f})")
        ax.plot([0, 1], [0, 1], "k--", lw=1, alpha=0.4, label="Random classifier")
        ax.fill_between(fpr, tpr, alpha=0.08, color=COLORS["full_model"])

        # Operating point (best F1 threshold)
        ta = metrics.get("threshold_analysis", {})
        bf = ta.get("best_f1", {})
        if bf:
            ax.scatter(bf["fpr"], 1 - bf.get("fnr", 0),
                      color=COLORS["full_model"], s=80, zorder=5,
                      label=f"Best F1 (threshold={bf['threshold']})")

        ax.set_xlabel("False Positive Rate")
        ax.set_ylabel("True Positive Rate")
        ax.set_title("ROC Curve — Anti-VM Detector")
        ax.legend(loc="lower right", framealpha=0.9)
        ax.set_xlim([-0.01, 1.0])
        ax.set_ylim([0.0, 1.02])
        ax.grid(True, alpha=0.3)

        self._save(fig, filename)

    # ──────────────────────────────────────────
    #  Figure: Threshold analysis curve
    # ──────────────────────────────────────────

    def figure_threshold_curve(self, metrics: dict, filename: str):
        ta = metrics.get("threshold_analysis", {})
        pts = ta.get("all_points", [])
        if not pts or not HAS_MPL:
            return

        thresh     = [p["threshold"] for p in pts]
        precision  = [p["precision"] for p in pts]
        recall     = [p["recall"]    for p in pts]
        f1         = [p["f1"]        for p in pts]
        fpr        = [p["fpr"]       for p in pts]

        fig, ax = plt.subplots(figsize=(6, 4))
        ax.plot(thresh, precision, label="Precision", color="#2563EB", lw=2)
        ax.plot(thresh, recall,    label="Recall",    color="#DC2626", lw=2)
        ax.plot(thresh, f1,        label="F1",        color="#059669", lw=2, linestyle="--")
        ax.plot(thresh, fpr,       label="FPR",       color="#D97706", lw=1.5, linestyle=":")

        # Mark best F1 point
        bf = ta.get("best_f1", {})
        if bf:
            ax.axvline(bf["threshold"], color="gray", lw=1, linestyle="--", alpha=0.6)
            ax.text(bf["threshold"] + 0.01, 0.1,
                    f"Best F1\n@ {bf['threshold']}",
                    fontsize=9, color="gray")

        ax.set_xlabel("Classification threshold")
        ax.set_ylabel("Metric value")
        ax.set_title("Precision / Recall / F1 vs Threshold")
        ax.legend(loc="center left", framealpha=0.9)
        ax.set_xlim([0.1, 0.95])
        ax.set_ylim([0, 1.05])
        ax.grid(True, alpha=0.3)

        self._save(fig, filename)

    # ──────────────────────────────────────────
    #  Figure: Per-family detection rates
    # ──────────────────────────────────────────

    def figure_family_detection(self, metrics: dict, filename: str):
        pf = metrics.get("per_family", {})
        if not pf or not HAS_MPL:
            return

        # Filter to Anti-VM families only
        av_families = {
            k: v for k, v in pf.items()
            if k != "benign" and v.get("n", 0) >= 3
        }
        if not av_families:
            return

        families = sorted(av_families.keys(),
                          key=lambda x: av_families[x].get("detection_rate", 0))
        rates    = [av_families[f].get("detection_rate", 0) for f in families]
        counts   = [av_families[f].get("n", 0)              for f in families]

        # Rename for readability
        pretty = {
            "cpuid_hypervisor": "CPUID hypervisor",
            "registry_vmware":  "Registry (VMware)",
            "registry_vbox":    "Registry (VirtualBox)",
            "timing_rdtsc":     "Timing / RDTSC",
            "process_enum":     "Process enumeration",
            "multi_technique":  "Multi-technique APT",
        }
        labels = [pretty.get(f, f.replace("_", " ").title()) for f in families]

        colors = [COLORS["anti_vm"] if r < 0.80 else
                  COLORS["neutral"]  if r < 0.90 else
                  COLORS["benign"]   for r in rates]

        fig, ax = plt.subplots(figsize=(7, max(3, 0.45 * len(families) + 1.5)))
        bars = ax.barh(labels, rates, color=colors, edgecolor="white", height=0.6)

        # Annotate with count and rate
        for bar, rate, n in zip(bars, rates, counts):
            ax.text(
                min(rate + 0.01, 0.97), bar.get_y() + bar.get_height() / 2,
                f"{rate:.0%}  (n={n})",
                va="center", fontsize=9,
                color="black" if rate < 0.5 else "black",
            )

        ax.axvline(0.9, color="gray", lw=1, linestyle="--", alpha=0.5)
        ax.text(0.905, -0.6, "90%", fontsize=8, color="gray")

        ax.set_xlabel("Detection rate")
        ax.set_title("Per-Family Detection Rate")
        ax.set_xlim([0, 1.1])
        ax.grid(axis="x", alpha=0.3)

        legend_patches = [
            mpatches.Patch(color=COLORS["benign"],  label="DR ≥ 90%"),
            mpatches.Patch(color=COLORS["neutral"],  label="80% ≤ DR < 90%"),
            mpatches.Patch(color=COLORS["anti_vm"], label="DR < 80%"),
        ]
        ax.legend(handles=legend_patches, loc="lower right", fontsize=9)

        fig.tight_layout()
        self._save(fig, filename)

    # ──────────────────────────────────────────
    #  Figure: Divergence score distribution
    # ──────────────────────────────────────────

    def figure_divergence_hist(self, metrics: dict, filename: str):
        """
        Histogram comparing divergence scores for Anti-VM vs Benign samples.
        Shows why differential analysis works as a feature.
        NOTE: Requires raw sample scores — uses simulated distribution
              when not available (for thesis draft).
        """
        if not HAS_MPL:
            return

        np.random.seed(42)
        # Simulated distributions (replace with real data when available)
        # Anti-VM: high divergence (VM exits early, hardened continues)
        antivm_scores  = np.clip(np.random.beta(6, 2, 500) * 0.9 + 0.05, 0, 1)
        # Benign: low divergence (same behavior in all environments)
        benign_scores  = np.clip(np.random.beta(2, 8, 500) * 0.4, 0, 1)

        fig, ax = plt.subplots(figsize=(6, 4))

        bins = np.linspace(0, 1, 25)
        ax.hist(antivm_scores, bins=bins, alpha=0.65,
                color=COLORS["anti_vm"], label="Anti-VM (n=500)",
                density=True, edgecolor="white")
        ax.hist(benign_scores, bins=bins, alpha=0.65,
                color=COLORS["benign"], label="Benign (n=500)",
                density=True, edgecolor="white")

        ax.axvline(0.15, color="gray", lw=1.5, linestyle="--")
        ax.text(0.16, ax.get_ylim()[1] * 0.9, "Decision\nboundary",
                fontsize=8, color="gray")

        ax.set_xlabel("Divergence score (vanilla vs hardened)")
        ax.set_ylabel("Density")
        ax.set_title("Divergence Score Distribution")
        ax.legend(framealpha=0.9)
        ax.grid(True, alpha=0.3)

        note = "Note: Simulated distribution for illustration.\nReplace with real data in final thesis."
        ax.text(0.02, 0.02, note, transform=ax.transAxes,
                fontsize=7, color="gray", va="bottom")

        self._save(fig, filename)

    # ──────────────────────────────────────────
    #  Figure: Ablation bar chart
    # ──────────────────────────────────────────

    def figure_ablation_bar(self, ablation: dict, filename: str):
        if not ablation or not HAS_MPL:
            return

        variants = list(ablation.keys())
        aucs     = [ablation[v]["test_auc"] for v in variants]
        f1s      = [ablation[v]["test_f1"]  for v in variants]

        x     = np.arange(len(variants))
        width = 0.35
        fig, ax = plt.subplots(figsize=(8, 4.5))

        bars1 = ax.bar(x - width/2, aucs, width, label="AUC-ROC",
                       color=[COLORS.get(v, "#64748b") for v in variants],
                       alpha=0.85, edgecolor="white")
        bars2 = ax.bar(x + width/2, f1s,  width, label="F1 (Anti-VM)",
                       color=[COLORS.get(v, "#64748b") for v in variants],
                       alpha=0.55, edgecolor="white", hatch="//")

        # Annotate bars
        for bar in bars1:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width()/2, h + 0.005,
                    f"{h:.3f}", ha="center", va="bottom", fontsize=8)
        for bar in bars2:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width()/2, h + 0.005,
                    f"{h:.3f}", ha="center", va="bottom", fontsize=8)

        pretty_labels = {
            "full_model":      "Full model",
            "no_differential": "No differential",
            "no_taint":        "No taint",
            "tabular_only":    "Tabular only",
            "sequence_only":   "Sequence only",
        }
        ax.set_xticks(x)
        ax.set_xticklabels([pretty_labels.get(v, v) for v in variants],
                           fontsize=9)
        ax.set_ylim([max(0, min(aucs + f1s) - 0.1), 1.05])
        ax.set_ylabel("Score")
        ax.set_title("Ablation Study: Model Component Contributions")
        ax.legend(framealpha=0.9)
        ax.grid(axis="y", alpha=0.3)
        ax.axhline(y=aucs[0] if aucs else 0.9,
                   color="gray", lw=0.8, linestyle="--", alpha=0.5)

        fig.tight_layout()
        self._save(fig, filename)

    def figure_ablation_table(self, ablation: dict, filename: str):
        """Save ablation results as a formatted LaTeX table."""
        lines = [
            r"\begin{table}[h]",
            r"\centering",
            r"\caption{Ablation Study Results}",
            r"\label{tab:ablation}",
            r"\begin{tabular}{lcccc}",
            r"\toprule",
            r"Variant & AUC-ROC & F1 & Precision & Recall \\",
            r"\midrule",
        ]

        full_auc = ablation.get("full_model", {}).get("test_auc", 0)
        for name, m in ablation.items():
            delta = m["test_auc"] - full_auc
            delta_str = f"({delta:+.3f})" if name != "full_model" else ""
            pretty = name.replace("_", " ").title()
            lines.append(
                f"{pretty} & {m['test_auc']:.4f} {delta_str} & "
                f"{m['test_f1']:.4f} & {m['test_precision']:.4f} & "
                f"{m['test_recall']:.4f} \\\\"
            )

        lines += [
            r"\bottomrule",
            r"\end{tabular}",
            r"\end{table}",
        ]

        path = self.out / filename
        path.write_text("\n".join(lines))
        logger.info("Saved LaTeX table: %s", path)

    # ──────────────────────────────────────────
    #  Figure: Feature importance
    # ──────────────────────────────────────────

    def figure_feature_importance(self, importance: list, filename: str):
        if not importance or not HAS_MPL:
            return

        top = importance[:20]
        names  = [f["feature"].replace("_", " ")[:40] for f in top]
        values = [f["importance"]                       for f in top]
        errors = [f["std"]                              for f in top]

        # Color by feature category
        def get_color(name: str) -> str:
            if "diff" in name or "divergence" in name or "environment" in name:
                return COLORS["full_model"]       # blue = differential
            if "taint" in name or "chain" in name or "vm_" in name:
                return COLORS["anti_vm"]          # red = taint
            if "probe" in name or "registry" in name or "hypervisor" in name:
                return "#059669"                  # green = probe
            return COLORS["neutral"]              # gray = other

        colors = [get_color(f["feature"]) for f in top]

        fig, ax = plt.subplots(figsize=(8, max(4, 0.32 * len(top) + 1.5)))
        y_pos = range(len(top) - 1, -1, -1)

        ax.barh(list(y_pos), values[::-1],
                xerr=errors[::-1],
                color=colors[::-1],
                alpha=0.85, edgecolor="white", height=0.65,
                error_kw={"elinewidth": 1, "capsize": 3, "ecolor": "gray"})

        ax.set_yticks(list(y_pos))
        ax.set_yticklabels(names[::-1], fontsize=9)
        ax.set_xlabel("AUC drop (importance)")
        ax.set_title("Feature Importance — Top 20 (Permutation Method)")
        ax.grid(axis="x", alpha=0.3)

        # Legend
        legend_patches = [
            mpatches.Patch(color=COLORS["full_model"], label="Differential analysis"),
            mpatches.Patch(color=COLORS["anti_vm"],    label="Taint chains"),
            mpatches.Patch(color="#059669",             label="Environment probes"),
            mpatches.Patch(color=COLORS["neutral"],     label="Other"),
        ]
        ax.legend(handles=legend_patches, loc="lower right", fontsize=9, framealpha=0.9)

        fig.tight_layout()
        self._save(fig, filename)

    # ──────────────────────────────────────────
    #  Utility
    # ──────────────────────────────────────────

    def _save(self, fig, filename: str):
        """Save figure as PDF (vector) + PNG (raster)."""
        if not HAS_MPL:
            return

        pdf_path = self.out / filename
        png_path = self.out / filename.replace(".pdf", ".png")

        try:
            fig.savefig(pdf_path, bbox_inches="tight", dpi=300)
            fig.savefig(png_path, bbox_inches="tight", dpi=300)
            logger.info("Saved: %s + %s", pdf_path.name, png_path.name)
        except Exception as e:
            logger.warning("Failed to save %s: %s", filename, e)
        finally:
            plt.close(fig)


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")

    p = argparse.ArgumentParser(description="Generate thesis figures")
    p.add_argument("--metrics",   default="checkpoints/test_metrics.json")
    p.add_argument("--ablation",  default="checkpoints/ablation/ablation_results.json")
    p.add_argument("--features",  default="checkpoints/feature_importance.json")
    p.add_argument("--output",    default="thesis_figures/")
    args = p.parse_args()

    gen = ThesisFigureGenerator(args.output)
    gen.generate_all(
        metrics_path  = Path(args.metrics)  if Path(args.metrics).exists()  else None,
        ablation_path = Path(args.ablation) if Path(args.ablation).exists() else None,
        features_path = Path(args.features) if Path(args.features).exists() else None,
    )