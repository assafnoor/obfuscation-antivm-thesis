"""N-gram event-sequence frequency matrix for audit-log windows."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import csv
from log_anomaly.features import parse_ts

META = ("window_start", "actor", "host")
UNKNOWN_FEATURE = "seq_unknown_count"

def extract_sequence_windows(records, window_minutes=5, min_n=2, max_n=3,
                             max_features=256, vocabulary=None):
    """Build per-window n-gram counts; vocabulary may be fixed for inference."""
    if not 1 <= window_minutes <= 1440:
        raise ValueError("invalid window_minutes")
    if min_n < 1 or max_n < min_n or max_n > 5:
        raise ValueError("invalid n-gram range")
    if not 2 <= max_features <= 10000:
        raise ValueError("max_features must be in [2, 10000]")
    groups = defaultdict(list)
    seconds = window_minutes * 60
    for record in records:
        dt = parse_ts(record.get("ts"))
        if dt is None:
            continue
        actor = str(record.get("actor") or "<unknown>")[:128]
        host = str(record.get("host") or "<unknown>")[:255]
        bucket = int(dt.timestamp()) // seconds * seconds
        event = str(record.get("event") or "unknown")[:96]
        try:
            seq = int(record.get("seq") or 0)
        except (TypeError, ValueError):
            seq = 0
        groups[(actor, host, bucket)].append((dt, seq, event))

    docs = []
    for (actor, host, bucket), items in sorted(
        groups.items(), key=lambda item: (item[0][2], item[0][0], item[0][1])
    ):
        items.sort(key=lambda item: (item[0], item[1]))
        events = [item[2] for item in items]
        counts = Counter()
        for n in range(min_n, max_n + 1):
            counts.update(
                "seq_" + str(n) + "::" + "=>".join(events[i:i+n])
                for i in range(max(0, len(events) - n + 1))
            )
        docs.append({
            "window_start": datetime.fromtimestamp(bucket, timezone.utc).isoformat(),
            "actor": actor,
            "host": host,
            "_counts": counts,
        })

    if vocabulary is None:
        totals = Counter()
        for doc in docs:
            totals.update(doc["_counts"])
        names = [
            name for name, _ in sorted(
                totals.items(), key=lambda item: (-item[1], item[0])
            )[:max_features]
        ]
        names.append(UNKNOWN_FEATURE)
    else:
        names = list(vocabulary)
        if (len(names) != len(set(names)) or
                any(not name.startswith("seq_") for name in names) or
                UNKNOWN_FEATURE not in names):
            raise ValueError("invalid sequence vocabulary")

    rows = []
    for doc in docs:
        row = {key: doc[key] for key in META}
        counts = doc["_counts"]
        known_names = set(names) - {UNKNOWN_FEATURE}
        row.update({name: int(counts.get(name, 0)) for name in known_names})
        row[UNKNOWN_FEATURE] = int(sum(value for name, value in counts.items() if name not in known_names))
        rows.append(row)
    return rows, names

def extract_sequence_file(path, **kwargs):
    from log_anomaly.features import read_jsonl
    return extract_sequence_windows(read_jsonl(path), **kwargs)

def write_sequence_csv(path, rows, feature_names, extra_columns=()):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    columns = [*META, *extra_columns, *feature_names]
    with target.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)
    return columns
