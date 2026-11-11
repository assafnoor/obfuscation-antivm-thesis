import requests
import json
import time
import os
import argparse
import sys
from pathlib import Path
from typing import Optional, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # repo root → security/
from security.input_validation import ValidationError, sample_dir as validated_sample_dir  # noqa: E402

# =========================
# Configuration
# =========================

# Keys are read from the environment only — never commit real keys.
#   export MB_API_KEY=...       (MalwareBazaar Auth-Key)
#   export HYBRID_API_KEY=...   (Hybrid Analysis API key)
MB_API_KEY = os.getenv("MB_API_KEY", "")
HYBRID_API_KEY = os.getenv("HYBRID_API_KEY", "")

MB_HEADERS = {
    "User-Agent": "Mozilla/5.0",
    "Auth-Key": MB_API_KEY
}

HA_HEADERS = {
    "api-key": HYBRID_API_KEY,
    "User-Agent": "Falcon Sandbox",
    "accept": "application/json"
}

MALWARE_TAGS = ["anti-vm", "emotet", "njrat", "agent-tesla", "trickbot"]

# =========================
# Statistics
# =========================

class Stats:
    def __init__(self):
        self.downloaded = 0
        self.failed = 0
        self.skipped = 0
        self.malicious = 0
        self.benign = 0

stats = Stats()


# =========================
# Helper Functions
# =========================

def log(level: str, message: str):
    """Simple logging with levels"""
    timestamp = time.strftime("%H:%M:%S")
    symbols = {
        "INFO": "ℹ️",
        "SUCCESS": "✅",
        "WARNING": "⚠️",
        "ERROR": "❌",
        "SKIP": "⏭️"
    }
    symbol = symbols.get(level, "•")
    print(f"[{timestamp}] {symbol} {message}")


def get_threat_score(report: Dict) -> int:
    """
    Extract threat score from Hybrid Analysis report
    Returns: 0-100 score
    """
    # Different possible fields
    score = (
        report.get("threat_score") or
        report.get("threat_level") or
        report.get("verdict_score") or
        0
    )
    
    # Some reports return string scores
    try:
        return int(score)
    except (ValueError, TypeError):
        # Check verdict field
        verdict = report.get("verdict", "").lower()
        if "malicious" in verdict:
            return 100
        elif "suspicious" in verdict:
            return 50
        else:
            return 0


def calculate_label(threat_score: int, min_score: int = 50) -> str:
    """
    Calculate binary label based on threat score
    Args:
        threat_score: 0-100 score from Hybrid Analysis
        min_score: minimum score to consider malicious (default 50)
    Returns:
        "1" for malicious, "0" for benign/suspicious
    """
    return "1" if threat_score >= min_score else "0"


# =========================
# 1. Fetch Hashes from MalwareBazaar
# =========================

def fetch_hashes_from_malwarebazaar(limit_per_tag: int = 50) -> List[str]:
    """
    Fetch SHA256 hashes from MalwareBazaar using tags
    """
    url = "https://mb-api.abuse.ch/api/v1/"
    all_hashes = []

    log("INFO", "Fetching hashes from MalwareBazaar...")

    for tag in MALWARE_TAGS:
        log("INFO", f"Processing tag: {tag}")

        payload = {
            "query": "get_taginfo",
            "tag": tag,
            "limit": limit_per_tag
        }

        try:
            r = requests.post(url, data=payload, headers=MB_HEADERS, timeout=30)

            if r.status_code != 200:
                log("ERROR", f"HTTP {r.status_code} for tag {tag}")
                continue

            response = r.json()

            if response.get("query_status") != "ok":
                log("WARNING", f"{tag}: {response.get('query_status')}")
                continue

            entries = response.get("data", [])
            log("SUCCESS", f"{tag}: found {len(entries)} samples")

            for entry in entries:
                sha256 = entry.get("sha256_hash")
                if sha256:
                    all_hashes.append(sha256)

        except Exception as e:
            log("ERROR", f"Exception for {tag}: {e}")

        time.sleep(1.5)

    unique_hashes = list(set(all_hashes))
    log("SUCCESS", f"Total unique hashes: {len(unique_hashes)}")

    return unique_hashes


# =========================
# 2. Fetch Report from Hybrid Analysis
# =========================

def fetch_hybrid_report(file_hash: str) -> Optional[Dict]:
    """
    Fetch analysis report from Hybrid Analysis
    """
    search_url = "https://www.hybrid-analysis.com/api/v2/search/hash"

    try:
        response = requests.post(
            search_url,
            headers=HA_HEADERS,
            params={"hash": file_hash},
            timeout=30
        )

        # Rate limit handling
        if response.status_code == 429:
            retry_after = int(response.headers.get("Retry-After", 60))
            log("WARNING", f"Rate limited! Waiting {retry_after}s...")
            time.sleep(retry_after)
            return None

        # Not found
        if response.status_code == 404:
            log("SKIP", "Not found in Hybrid Analysis")
            stats.failed += 1
            return None

        # Other errors
        if response.status_code != 200:
            log("ERROR", f"HTTP {response.status_code}")
            stats.failed += 1
            return None

        # Parse results
        results = response.json()

        if not results:
            log("SKIP", "No results")
            stats.failed += 1
            return None

        # Extract report
        if isinstance(results, list):
            if len(results) == 0:
                stats.failed += 1
                return None
            report = results[0]
        else:
            report = results

        stats.downloaded += 1
        return report

    except requests.exceptions.Timeout:
        log("ERROR", "Request timeout")
        stats.failed += 1
        return None
    except Exception as e:
        log("ERROR", f"Unexpected error: {e}")
        stats.failed += 1
        return None


# =========================
# 3. Save Report (CAPE-style structure)
# =========================

def save_report_cape_style(
    report: Dict,
    file_hash: str,
    output_dir: Path,
    min_score: int = 50
):
    """
    Save report in CAPE-like directory structure:
    
    output_dir/
        <sha256>/
            env_vanilla.json    ← Hybrid Analysis report
            label.txt           ← "1" or "0"
    """
    # Create hash directory
    # file_hash comes from MalwareBazaar → validate before using it as a path (CWE-22)
    hash_dir = validated_sample_dir(output_dir, file_hash)
    hash_dir.mkdir(parents=True, exist_ok=True)

    # Save report as env_vanilla.json
    report_file = hash_dir / "env_vanilla.json"
    
    # Add metadata
    report["_metadata"] = {
        "sha256": file_hash,
        "collected_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "source": "hybrid-analysis"
    }

    with open(report_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    # Calculate and save label
    threat_score = get_threat_score(report)
    label = calculate_label(threat_score, min_score)
    
    label_file = hash_dir / "label.txt"
    label_file.write_text(label)

    # Update statistics
    if label == "1":
        stats.malicious += 1
    else:
        stats.benign += 1

    log("SUCCESS", f"Saved: score={threat_score}, label={label}")


# =========================
# 4. Main Download Function
# =========================

def download_reports(
    output_dir: Path,
    max_samples: int = 200,
    min_score: int = 50,
    samples_per_tag: int = 50
):
    """
    Download reports from Hybrid Analysis
    
    Args:
        output_dir: Output directory path
        max_samples: Maximum number of samples to download
        min_score: Minimum score for label=1 (default 50)
        samples_per_tag: Samples to fetch per MalwareBazaar tag
    """
    
    output_dir.mkdir(parents=True, exist_ok=True)
    
    log("INFO", f"Output directory: {output_dir.absolute()}")
    log("INFO", f"Max samples: {max_samples}")
    log("INFO", f"Min score for malicious: {min_score}")
    
    # Fetch hashes
    hashes = fetch_hashes_from_malwarebazaar(limit_per_tag=samples_per_tag)
    
    if not hashes:
        log("ERROR", "No hashes obtained. Exiting.")
        return

    log("INFO", f"Processing {len(hashes)} hashes...")
    print("\n" + "="*60)

    # Download reports
    for i, file_hash in enumerate(hashes):
        
        if stats.downloaded >= max_samples:
            log("INFO", f"Reached maximum samples limit ({max_samples})")
            break

        print(f"\n[{i+1}/{len(hashes)}] {file_hash[:16]}...")

        # Skip if already exists
        try:
            hash_dir = validated_sample_dir(output_dir, file_hash)
        except ValidationError as exc:
            log("WARNING", f"Invalid hash from source, skipped: {exc}")
            stats.skipped += 1
            continue
        if (hash_dir / "env_vanilla.json").exists():
            log("SKIP", "Already exists")
            stats.skipped += 1
            continue

        # Fetch report
        report = fetch_hybrid_report(file_hash)

        if report:
            try:
                save_report_cape_style(
                    report,
                    file_hash,
                    output_dir,
                    min_score
                )
            except Exception as e:
                log("ERROR", f"Failed to save: {e}")
                stats.failed += 1

        # Rate limiting (200 req/hour = 18s minimum)
        time.sleep(20)

    # Final statistics
    print("\n" + "="*60)
    log("SUCCESS", "Download completed!")
    print(f"""
    📊 Statistics:
    ─────────────────────────────────────────
    ✅ Downloaded:        {stats.downloaded}
    ❌ Failed:            {stats.failed}
    ⏭️  Skipped:          {stats.skipped}
    🔴 Malicious (1):     {stats.malicious}
    🟢 Benign/Low (0):    {stats.benign}
    📁 Output:            {output_dir.absolute()}/
    ─────────────────────────────────────────
    """)


# =========================
# CLI Interface
# =========================

def main():
    parser = argparse.ArgumentParser(
        description="Download malware reports from Hybrid Analysis (CAPE-style structure)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Download 200 reports with score ≥ 50
  python hybrid_downloader.py download --max 200 --min-score 50 --output hybrid_reports/raw/

  # Download 100 reports with score ≥ 70 (more strict)
  python hybrid_downloader.py download --max 100 --min-score 70 --output hybrid_reports/strict/

Output Structure:
  hybrid_reports/raw/
      <sha256_hash_1>/
          env_vanilla.json    ← Hybrid Analysis report
          label.txt           ← "1" (malicious) or "0" (benign)
      <sha256_hash_2>/
          env_vanilla.json
          label.txt
      ...
        """
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Download command
    download_parser = subparsers.add_parser("download", help="Download reports")
    download_parser.add_argument(
        "--output",
        type=Path,
        default=Path("hybrid_reports/raw"),
        help="Output directory (default: hybrid_reports/raw/)"
    )
    download_parser.add_argument(
        "--max",
        type=int,
        default=200,
        help="Maximum number of samples to download (default: 200)"
    )
    download_parser.add_argument(
        "--min-score",
        type=int,
        default=50,
        help="Minimum threat score for label=1 (default: 50, range: 0-100)"
    )
    download_parser.add_argument(
        "--samples-per-tag",
        type=int,
        default=50,
        help="Samples to fetch per MalwareBazaar tag (default: 50)"
    )

    args = parser.parse_args()

    if args.command == "download":
        print("="*60)
        print("  🔬 Hybrid Analysis Dataset Builder")
        print("="*60)
        
        download_reports(
            output_dir=args.output,
            max_samples=args.max,
            min_score=args.min_score,
            samples_per_tag=args.samples_per_tag
        )
    else:
        parser.print_help()


if __name__ == "__main__":
    main()