"""
utils/cape_converter.py — Convert real CAPE reports to training format.

Use this when you have actual malware samples analyzed by CAPE.

Workflow:
    1. Collect malware from MalwareBazaar / VirusShare / your own collection
    2. Submit to CAPE sandbox (community instance or local)
    3. Download reports as JSON files
    4. Run this converter to produce dataset.jsonl

Input directory structure:
    cape_reports/
        <sha256>/
            env_vanilla.json          ← CAPE report JSON
            env_hardened.json
            env_baremetal_mimic.json
            label.txt                 ← "1" (anti-vm) or "0" (benign)
            family.txt                ← optional: "emotet", "njrat", etc.

    OR: flat structure with just vanilla reports + manual labels:
        cape_reports/
            <sha256>.json             ← vanilla report only
        labels.csv                    ← sha256,label,family

Output:
    data/dataset.jsonl                ← one sample per line, ready for training

Anti-VM families known to use VM detection (for labeling guidance):
    - Emotet, TrickBot, Qbot          → timing + CPUID
    - NjRAT, DarkComet, AsyncRAT      → registry checks
    - Agent Tesla, FormBook           → process enumeration
    - Ursnif, Gozi                    → multi-technique
    - Lokibot, AZORult               → file/disk checks
    - Many ransomware families        → often skip VM if detected
"""

import json
import csv
import logging
import argparse
from pathlib import Path
from typing import Optional, Dict, List, Tuple

logger = logging.getLogger(__name__)


class CapeConverter:
    """
    Converts CAPE JSON reports to our training format.
    Handles both single-environment and multi-environment setups.
    """

    def convert_directory(
        self,
        reports_dir: Path,
        output_path: Path,
        labels_csv: Optional[Path] = None,
        default_env_name: str = "env_vanilla",
    ) -> int:
        """
        Convert a directory of CAPE reports to dataset.jsonl.

        Supports two input structures:
        (A) Multi-environment: sha256/ subdirectory with env_*.json files
        (B) Flat: sha256.json files with optional labels.csv

        Returns: number of samples written
        """
        output_path.parent.mkdir(parents=True, exist_ok=True)

        # Load label map if provided
        label_map = self._load_labels_csv(labels_csv) if labels_csv else {}

        samples_written = 0
        errors          = 0

        with open(output_path, "w") as out_fh:

            # ── Mode A: subdirectory per sample ──────────
            subdirs = [d for d in reports_dir.iterdir() if d.is_dir()]
            if subdirs:
                logger.info("Mode A: found %d sample directories", len(subdirs))
                for sample_dir in sorted(subdirs):
                    try:
                        sample = self._convert_sample_dir(sample_dir)
                        if sample:
                            out_fh.write(json.dumps(sample) + "\n")
                            samples_written += 1
                    except Exception as e:
                        logger.warning("Failed %s: %s", sample_dir.name, e)
                        errors += 1

            # ── Mode B: flat JSON files ───────────────────
            json_files = list(reports_dir.glob("*.json"))
            if json_files:
                logger.info("Mode B: found %d JSON files", len(json_files))
                for jf in sorted(json_files):
                    sha256 = jf.stem
                    if sha256 not in label_map:
                        logger.debug("No label for %s, skipping", sha256)
                        continue
                    try:
                        with jf.open() as fh:
                            report = json.load(fh)
                        label, family = label_map[sha256]
                        sample = {
                            "sha256":  sha256,
                            "label":   int(label),
                            "family":  family,
                            "reports": {
                                default_env_name:    report,
                                # Duplicate for missing environments
                                # (differential analysis will give score=0,
                                #  which is correct — no behavioral difference)
                                "env_hardened":        report,
                                "env_baremetal_mimic": report,
                            }
                        }
                        out_fh.write(json.dumps(sample) + "\n")
                        samples_written += 1
                    except Exception as e:
                        logger.warning("Failed %s: %s", jf.name, e)
                        errors += 1

        logger.info("Written: %d samples, errors: %d → %s",
                    samples_written, errors, output_path)
        return samples_written

    def _convert_sample_dir(self, sample_dir: Path) -> Optional[dict]:
        """Convert a sample directory (Mode A)."""
        sha256 = sample_dir.name

        # Find environment reports
        reports = {}
        env_map = {
            "env_vanilla.json":         "env_vanilla",
            "env_hardened.json":        "env_hardened",
            "env_baremetal_mimic.json": "env_baremetal_mimic",
            # Also accept common CAPE naming
            "report.json":              "env_vanilla",
            "1.json":                   "env_vanilla",
        }
        for filename, env_name in env_map.items():
            path = sample_dir / filename
            if path.exists():
                with path.open() as fh:
                    reports[env_name] = json.load(fh)

        if not reports:
            logger.warning("No reports found in %s", sample_dir)
            return None

        # Fill missing environments with vanilla (differential score will be 0)
        vanilla = reports.get("env_vanilla", next(iter(reports.values())))
        reports.setdefault("env_vanilla",         vanilla)
        reports.setdefault("env_hardened",        vanilla)
        reports.setdefault("env_baremetal_mimic", vanilla)

        # Read label
        label_file  = sample_dir / "label.txt"
        family_file = sample_dir / "family.txt"

        if label_file.exists():
            label = int(label_file.read_text().strip())
        else:
            # Try to infer from CAPE score
            label = self._infer_label_from_report(vanilla)

        family = family_file.read_text().strip() if family_file.exists() else "unknown"

        return {
            "sha256":  sha256,
            "label":   label,
            "family":  family,
            "reports": reports,
        }

    def _infer_label_from_report(self, report: dict) -> int:
        """
        Heuristic: infer Anti-VM label from CAPE report when manual label is absent.

        Uses CAPE's own scoring + behavioral signatures.

        WARNING: This is imperfect. For a thesis, manual verification of at
        least a sample subset is strongly recommended.
        """
        # CAPE's built-in score (0–10)
        score = report.get("info", {}).get("score", 0)
        if score >= 7:
            return 1   # likely malicious

        # Check CAPE behavioral signatures
        signatures = report.get("signatures", [])
        anti_vm_sig_names = {
            "antivm_cpuid_hypervisorbit",
            "antivm_vbox_keys",
            "antivm_vmware_keys",
            "antivm_vpc_trick",
            "antivm_generic_disk",
            "antivm_generic_scsi",
            "antiav_detectfile",
            "antidebug_guardpages",
            "antidbg_windows",
            "antianalysis_detectreg",
        }
        for sig in signatures:
            name = sig.get("name", "").lower()
            if any(av in name for av in ["antivm", "antidebug", "antianalysis"]):
                return 1

        return 0

    @staticmethod
    def _load_labels_csv(csv_path: Path) -> Dict[str, Tuple[int, str]]:
        """
        Load labels from CSV file.
        Expected columns: sha256, label, family (family is optional)
        """
        label_map = {}
        with csv_path.open() as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                sha256 = row.get("sha256", row.get("SHA256", "")).strip().lower()
                label  = int(row.get("label", row.get("Label", 0)))
                family = row.get("family", row.get("Family", "unknown")).strip()
                if sha256:
                    label_map[sha256] = (label, family)
        logger.info("Loaded %d labels from %s", len(label_map), csv_path)
        return label_map


# ─────────────────────────────────────────────
#  CAPE community downloader helper
# ─────────────────────────────────────────────

class CapeDownloader:
    """
    Downloads reports from CAPE community instance (capesandbox.com)
    or a local CAPE instance.

    Usage:
        downloader = CapeDownloader(api_url="https://capesandbox.com")
        downloader.download_recent(
            output_dir=Path("cape_reports/raw/"),
            max_tasks=100,
            label_source="cape_score"   # or "manual"
        )
    """

    def __init__(self, api_url: str, token: str = ""):
        import requests
        self.session = requests.Session()
        if token:
            self.session.headers["Authorization"] = f"Token {token}"
        self.base = api_url.rstrip("/")

    def download_recent(
        self,
        output_dir: Path,
        max_tasks: int = 50,
        min_score: float = 0.0,    # 0 = download all (including benign)
    ) -> int:
        """
        Download recent completed reports from CAPE.
        Returns number of reports downloaded.
        """
        output_dir.mkdir(parents=True, exist_ok=True)
        downloaded = 0

        # Get task list
        resp = self.session.get(
            f"{self.base}/tasks/list/",
            params={"limit": max_tasks, "status": "reported"},
            timeout=30
        )
        if not resp.ok:
            logger.error("Failed to list tasks: %s", resp.text[:200])
            return 0

        tasks = resp.json().get("tasks", [])
        logger.info("Found %d completed tasks", len(tasks))

        for task in tasks:
            task_id = task.get("id")
            score   = task.get("score", 0)

            if score < min_score:
                continue

            try:
                report_resp = self.session.get(
                    f"{self.base}/tasks/report/{task_id}/",
                    timeout=60
                )
                if not report_resp.ok:
                    continue

                report = report_resp.json()
                sha256 = (report.get("target", {})
                               .get("file", {})
                               .get("sha256", f"task_{task_id}"))

                # Save report
                sample_dir = output_dir / sha256
                sample_dir.mkdir(exist_ok=True)

                with (sample_dir / "env_vanilla.json").open("w") as fh:
                    json.dump(report, fh)

                # Write CAPE score as label hint
                label = 1 if score >= 5 else 0
                (sample_dir / "label.txt").write_text(str(label))

                downloaded += 1
                logger.info("Downloaded task %s → %s (score=%.1f, label=%d)",
                            task_id, sha256[:12], score, label)

            except Exception as e:
                logger.warning("Failed task %s: %s", task_id, e)

        logger.info("Downloaded %d reports → %s", downloaded, output_dir)
        return downloaded


# ─────────────────────────────────────────────
#  Dataset statistics
# ─────────────────────────────────────────────

def print_dataset_stats(jsonl_path: Path):
    """Print summary statistics for a dataset.jsonl file."""
    from collections import Counter

    total, antivm, benign = 0, 0, 0
    families = Counter()
    env_counts = Counter()

    with jsonl_path.open() as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            s = json.loads(line)
            total += 1
            if s.get("label") == 1:
                antivm += 1
                families[s.get("family", "unknown")] += 1
            else:
                benign += 1
                families["benign"] += 1
            for env in s.get("reports", {}).keys():
                env_counts[env] += 1

    print(f"\n{'='*50}")
    print(f"  Dataset: {jsonl_path}")
    print(f"{'='*50}")
    print(f"  Total samples:  {total}")
    print(f"  Anti-VM (1):    {antivm}  ({antivm/max(total,1):.1%})")
    print(f"  Benign  (0):    {benign}  ({benign/max(total,1):.1%})")
    print(f"\n  Environments per sample:")
    for env, cnt in env_counts.most_common():
        print(f"    {env:<35} {cnt}")
    print(f"\n  Family breakdown:")
    for fam, cnt in families.most_common():
        bar = "█" * (cnt // max(1, total // 40))
        print(f"    {fam:<35} {cnt:>4}  {bar}")
    print(f"{'='*50}\n")


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s"
    )

    p = argparse.ArgumentParser(description="Convert CAPE reports to training data")
    sub = p.add_subparsers(dest="cmd")

    # convert command
    c = sub.add_parser("convert", help="Convert CAPE reports directory")
    c.add_argument("--reports", required=True, help="Directory with CAPE reports")
    c.add_argument("--output",  default="data/dataset.jsonl")
    c.add_argument("--labels",  help="CSV file with sha256,label,family columns")

    # stats command
    s = sub.add_parser("stats", help="Print dataset statistics")
    s.add_argument("--data", required=True, help="Path to dataset.jsonl")

    # download command
    d = sub.add_parser("download", help="Download from CAPE instance")
    d.add_argument("--url",    default="https://capesandbox.com",
                   help="CAPE API URL")
    d.add_argument("--token",  default="", help="API token (if required)")
    d.add_argument("--output", default="cape_reports/raw/")
    d.add_argument("--max",    type=int, default=100)
    d.add_argument("--min-score", type=float, default=0.0)

    args = p.parse_args()

    if args.cmd == "convert":
        converter = CapeConverter()
        n = converter.convert_directory(
            reports_dir  = Path(args.reports),
            output_path  = Path(args.output),
            labels_csv   = Path(args.labels) if args.labels else None,
        )
        print(f"Converted {n} samples → {args.output}")
        print_dataset_stats(Path(args.output))

    elif args.cmd == "stats":
        print_dataset_stats(Path(args.data))

    elif args.cmd == "download":
        dl = CapeDownloader(args.url, args.token)
        n  = dl.download_recent(Path(args.output), args.max, args.min_score)
        print(f"Downloaded {n} reports → {args.output}")

    else:
        p.print_help()