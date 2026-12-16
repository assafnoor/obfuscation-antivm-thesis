"""CLI for Lab 8 deep learning and sequence anomaly detection."""
import argparse
import json
import sys
from pathlib import Path

import torch

from log_sequence_dl.data import (
    build_vocab, encode_sessions, load_sessions, read_jsonl, sessionize_records,
)
from log_sequence_dl.engine import run_benchmark
from log_sequence_dl.synthetic import generate

def _verify_real_log(path):
    from security.audit import verify_chain, keys_from_env
    result = verify_chain(path, keys=keys_from_env())
    if not result.ok:
        raise ValueError("audit log integrity check failed: " +
                         str(getattr(result, "message", "invalid chain")))

def _verify_benchmark_log(path):
    """Select the configured verifier for a synthetic or production audit stream."""
    records = read_jsonl(path)
    if records and records[0].get("kid") == "lab8-synthetic-only":
        _verify_synthetic_chain(path)
    else:
        _verify_real_log(path)

def _verify_synthetic_chain(path):
    import hashlib
    import hmac
    from log_sequence_dl.synthetic import TEST_KEY
    previous = "0" * 64
    records = read_jsonl(path)
    for index, record in enumerate(records, 1):
        digest = str(record.pop("hash", ""))
        if record.get("seq") != index or record.get("prev") != previous:
            raise ValueError("synthetic audit sequence/hash-chain order is invalid")
        canonical = json.dumps(
            record, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        expected = hmac.new(TEST_KEY, canonical, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(digest, expected):
            raise ValueError(f"synthetic audit HMAC validation failed at record {index}")
        previous = digest

def _write_sessions(path, sessions):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        for session in sessions:
            handle.write(json.dumps(session, ensure_ascii=False) + "\n")

def main():
    parser = argparse.ArgumentParser(
        description="Deep sequence learning for audit-log anomaly detection (Lab 8)."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    gen = commands.add_parser("generate", help="generate synthetic, labelled audit sequences")
    gen.add_argument("--output-dir", default="data/log_sequence_dl/generated")
    gen.add_argument("--normal-sessions", type=int, default=300)
    gen.add_argument("--anomaly-sessions", type=int, default=75)
    gen.add_argument("--seed", type=int, default=42)

    prep = commands.add_parser("prepare", help="extract ordered sessions from a real audit log")
    prep.add_argument("--log", required=True)
    prep.add_argument("--output", required=True)
    prep.add_argument("--gap-minutes", type=int, default=15)
    prep.add_argument("--min-events", type=int, default=2)
    prep.add_argument("--skip-integrity-check", action="store_true")

    bench = commands.add_parser("benchmark", help="train and compare all six deep sequence models")
    bench.add_argument("--log", required=True)
    bench.add_argument("--labels", required=True)
    bench.add_argument("--output-dir", default="data/log_sequence_dl/benchmark")
    bench.add_argument("--max-length", type=int, default=64)
    bench.add_argument("--gap-minutes", type=int, default=15)
    bench.add_argument("--min-events", type=int, default=2)
    bench.add_argument("--epochs", type=int, default=5)
    bench.add_argument("--batch-size", type=int, default=32)
    bench.add_argument("--test-size", type=float, default=0.25)
    bench.add_argument("--contamination", type=float, default=0.05)
    bench.add_argument("--seed", type=int, default=42)
    bench.add_argument("--device", choices=["cpu", "cuda"], default="cpu")

    args = parser.parse_args()
    if args.command == "generate":
        result = generate(
            args.output_dir, args.normal_sessions, args.anomaly_sessions, args.seed
        )
        print(json.dumps(result, indent=2))
    elif args.command == "prepare":
        if not args.skip_integrity_check:
            _verify_real_log(args.log)
        sessions = sessionize_records(
            read_jsonl(args.log), gap_minutes=args.gap_minutes,
            min_events=args.min_events,
        )
        _write_sessions(args.output, sessions)
        print(json.dumps({
            "sessions": len(sessions),
            "events": sum(len(item["events"]) for item in sessions),
            "output": args.output,
            "note": "Ordered sessions were exported; no anomaly labels were inferred.",
        }, indent=2))
    elif args.command == "benchmark":
        if args.device == "cuda" and not torch.cuda.is_available():
            raise ValueError("CUDA was requested but is not available")
        _verify_benchmark_log(args.log)
        sessions = load_sessions(
            args.log, args.labels, gap_minutes=args.gap_minutes,
            min_events=args.min_events,
        )
        vocab = build_vocab()
        encoded = encode_sessions(sessions, vocab, max_length=args.max_length)
        result = run_benchmark(
            encoded, vocab, args.output_dir, epochs=args.epochs,
            batch_size=args.batch_size, test_size=args.test_size,
            contamination=args.contamination, seed=args.seed,
            device_name=args.device, max_length=args.max_length,
        )
        print(json.dumps(result, indent=2))
    else:
        parser.error("unsupported command")

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        print("ERROR:", error, file=sys.stderr)
        raise SystemExit(2)
