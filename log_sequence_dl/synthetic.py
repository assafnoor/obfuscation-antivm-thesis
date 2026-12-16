"""Synthetic audit sequences with sequence-level anomalies and a test-only HMAC chain."""
import csv
import hashlib
import hmac
import json
import random
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from security.audit_events import CATALOGUE

TEST_KEY = b"lab8-synthetic-audit-key-only-never-use-in-production"
BASE = datetime(2026, 2, 1, 8, 0, tzinfo=timezone.utc)

NORMAL_FLOWS = {
    "sample_analysis": ["access_granted", "sample_submitted", "report_sanitized", "analysis_completed"],
    "model_release": ["access_granted", "model_trained", "model_published", "model_activated", "audit_verified"],
    "key_rotation": ["access_granted", "key_rotated", "object_rewrapped", "audit_verified"],
    "audit_rotation": ["log_rotated", "log_continued", "audit_verified"],
    "failover_recovery": ["circuit_opened", "cape_failover", "job_resumed", "analysis_completed"],
    "backup_cycle": ["backup_created", "backup_verified", "audit_verified"],
    "analysis_failure": ["access_granted", "sample_submitted", "analysis_failed", "alert_raised"],
}

ANOMALY_TYPES = (
    "order_swap", "repetition_burst", "missing_step",
    "foreign_transition", "reverse_subsequence", "context_mismatch",
)

def _mutate(sequence, scenario, rng):
    result = list(sequence)
    if scenario == "order_swap":
        if len(result) >= 3:
            i = rng.randrange(0, len(result) - 1)
            result[i], result[i + 1] = result[i + 1], result[i]
    elif scenario == "repetition_burst":
        i = rng.randrange(len(result))
        result[i:i+1] = [result[i]] * rng.randint(3, 5)
    elif scenario == "missing_step":
        if len(result) > 2:
            del result[rng.randrange(1, len(result) - 1)]
    elif scenario == "foreign_transition":
        foreign = rng.choice([
            "model_revoked", "decryption_failed", "backup_failed",
            "access_denied", "health_state_changed", "restore_failed",
        ])
        result.insert(rng.randrange(1, len(result)), foreign)
    elif scenario == "reverse_subsequence":
        if len(result) >= 4:
            left = rng.randrange(0, len(result) - 2)
            right = rng.randrange(left + 2, len(result) + 1)
            result[left:right] = reversed(result[left:right])
    elif scenario == "context_mismatch":
        # Insert a registered and individually legitimate event at an invalid
        # point in another operation's lifecycle.
        result.insert(
            rng.randrange(1, len(result) + 1),
            rng.choice(["backup_created", "model_activated", "key_rotated",
                        "circuit_closed", "restore_completed"]),
        )
    return result

def generate(output_dir, normal_sessions=300, anomaly_sessions=180, seed=42):
    if normal_sessions < 40 or anomaly_sessions < 20:
        raise ValueError("need at least 40 normal and 20 anomalous sessions")
    rng = random.Random(seed)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    records, labels = [], []
    scenarios = Counter()
    sessions = [(0, "normal") for _ in range(normal_sessions)]
    sessions += [(1, ANOMALY_TYPES[i % len(ANOMALY_TYPES)]) for i in range(anomaly_sessions)]
    rng.shuffle(sessions)

    actors = [("analyst", "analyst"), ("engineer", "ml_engineer"),
              ("admin", "administrator"), ("service", "svc_pipeline")]
    for index, (label, scenario) in enumerate(sessions):
        actor, role = rng.choice(actors)
        host = f"node-{rng.randint(1, 4):02d}"
        flow_name = rng.choice(list(NORMAL_FLOWS))
        flow = list(NORMAL_FLOWS[flow_name])
        if rng.random() < 0.22 and "audit_verified" not in flow:
            flow.append("audit_verified")
        if rng.random() < 0.12 and flow_name == "sample_analysis":
            flow.insert(2, "health_state_changed")
        if label:
            event_names = _mutate(flow, scenario, rng)
            scenarios[scenario] += 1
        else:
            event_names = flow
            scenarios["normal"] += 1
        cid = f"lab8-{index:06d}"
        start = BASE + timedelta(minutes=index * 4)
        step_seconds = rng.randint(3, 8)
        for position, event_name in enumerate(event_names):
            spec = CATALOGUE[event_name]
            ts = start + timedelta(seconds=position * step_seconds + rng.random())
            if "denied" in event_name or "failed" in event_name or "failure" in event_name:
                outcome = "denied" if "denied" in event_name else "failure"
            else:
                outcome = "success"
            record = {
                "v": 2,
                "ts": ts.isoformat(timespec="milliseconds"),
                "event": event_name,
                "cat": spec.category,
                "sev": spec.severity_code,
                "outcome": outcome,
                "actor": actor,
                "role": role,
                "host": host,
                "pid": 1000 + index,
                "cid": cid,
                "details": {"component": "audit", "operation": "synthetic-sequence"},
            }
            records.append(record)
        labels.append({"cid": cid, "label": label, "scenario": scenario if label else "normal"})

    records.sort(key=lambda item: item["ts"])
    log_id = hashlib.sha256(f"lab8:{seed}:{normal_sessions}:{anomaly_sessions}".encode()).hexdigest()[:32]
    previous = "0" * 64
    log_path = out / "synthetic_audit.jsonl"
    def canonical(obj):
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    with log_path.open("w", encoding="utf-8") as handle:
        for seq, record in enumerate(records, 1):
            record.update({
                "seq": seq, "log_id": log_id, "seg": 1, "prev": previous,
                "alg": "HMAC-SHA256", "kid": "lab8-synthetic-only",
            })
            digest = hmac.new(TEST_KEY, canonical(record), hashlib.sha256).hexdigest()
            record["hash"] = digest
            previous = digest
            handle.write(canonical(record).decode("utf-8") + "\n")

    labels_path = out / "labels.csv"
    with labels_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["cid", "label", "scenario"])
        writer.writeheader()
        writer.writerows(labels)

    manifest = {
        "dataset_type": "synthetic_audit_sequences_only",
        "seed": seed,
        "registered_event_types": len(CATALOGUE),
        "records": len(records),
        "sessions": len(labels),
        "labels": dict(Counter(str(row["label"]) for row in labels)),
        "scenarios": dict(scenarios),
        "note": "The public test-only HMAC key is not a production audit key.",
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {
        "records": len(records), "sessions": len(labels),
        "label_counts": manifest["labels"], "scenarios": manifest["scenarios"],
        "log": str(log_path), "labels": str(labels_path),
    }
