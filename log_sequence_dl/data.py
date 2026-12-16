"""Audit-log sessionization and event/semantic vocabularies for sequence models."""
import csv
import json
import re
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path

PAD_ID = 0
MASK_ID = 1
UNK_ID = 2
SPECIAL_EVENTS = ("<PAD>", "<MASK>", "<UNK>")

def _parse_time(value):
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None

def read_jsonl(path):
    records = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{path}:{line_no}: invalid JSON") from error
            if not isinstance(record, dict):
                raise ValueError(f"{path}:{line_no}: expected a JSON object")
            records.append(record)
    return records

def sessionize_records(records, gap_minutes=15, min_events=2):
    """Group audit events by correlation ID; fall back to actor/host time gaps."""
    if not 1 <= gap_minutes <= 1440:
        raise ValueError("gap_minutes must be in [1, 1440]")
    timed = []
    for index, record in enumerate(records):
        dt = _parse_time(record.get("ts"))
        event = str(record.get("event") or "").strip()
        if dt is None or not event:
            continue
        try:
            seq = int(record.get("seq") or index)
        except (TypeError, ValueError):
            seq = index
        timed.append((dt, seq, index, record, event))
    timed.sort(key=lambda item: (item[0], item[1], item[2]))

    grouped = defaultdict(list)
    fallback_last = {}
    fallback_counter = 0
    gap = timedelta(minutes=gap_minutes)
    for dt, seq, index, record, event in timed:
        actor = str(record.get("actor") or "<unknown>")[:128]
        host = str(record.get("host") or "<unknown>")[:255]
        cid = str(record.get("cid") or "").strip()
        if cid:
            # A correlation ID may cross actors or hosts in a distributed flow.
            # Scope it to the originating log stream, not to those metadata fields.
            log_id = str(record.get("log_id") or "<unknown-log>")[:128]
            key = ("cid", log_id, cid)
        else:
            base = (actor, host)
            previous = fallback_last.get(base)
            if previous is None or dt - previous[0] > gap:
                fallback_counter += 1
                session_key = f"fallback-{fallback_counter:08d}"
            else:
                session_key = previous[1]
            fallback_last[base] = (dt, session_key)
            key = ("fallback", actor, host, session_key)
        grouped[key].append((dt, seq, record, event))

    sessions = []
    for key, items in grouped.items():
        items.sort(key=lambda item: (item[0], item[1]))
        if len(items) < min_events:
            continue
        kind = key[0]
        if kind == "cid":
            _, log_id, session_id = key
            actual_cid = session_id
            actor = str(items[0][2].get("actor") or "<unknown>")[:128]
            host = str(items[0][2].get("host") or "<unknown>")[:255]
        else:
            _, actor, host, session_id = key
            log_id = ""
            actual_cid = ""
        sessions.append({
            "session_id": str(session_id),
            "cid": actual_cid,
            "log_id": log_id,
            "actor": actor,
            "host": host,
            "actors": sorted({str(item[2].get("actor") or "<unknown>")[:128] for item in items}),
            "hosts": sorted({str(item[2].get("host") or "<unknown>")[:255] for item in items}),
            "start": items[0][0].isoformat(),
            "events": [item[3] for item in items],
            "timestamps": [item[0].isoformat() for item in items],
        })
    sessions.sort(key=lambda item: (item["start"], item["session_id"]))
    return sessions

def read_label_map(path):
    if not path:
        return {}
    labels = {}
    with Path(path).open("r", newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            key = str(row.get("cid") or row.get("session_id") or "")
            if key:
                labels[key] = {
                    "label": int(row["label"]),
                    "scenario": str(row.get("scenario") or ""),
                }
    return labels

def attach_labels(sessions, label_map):
    output = []
    for session in sessions:
        label = label_map.get(session["session_id"], {})
        item = dict(session)
        item["label"] = int(label.get("label", -1))
        item["scenario"] = str(label.get("scenario", "unlabelled"))
        output.append(item)
    return output

def _words(text):
    return re.findall(r"[a-zа-яё0-9]+", str(text).casefold(), flags=re.IGNORECASE)

def build_vocab():
    """Build event IDs and semantic word-piece lists from the audit event catalogue."""
    from security.audit_events import CATALOGUE
    event_names = list(SPECIAL_EVENTS) + sorted(CATALOGUE)
    event_to_id = {name: index for index, name in enumerate(event_names)}
    descriptions = {
        "<PAD>": ["pad"],
        "<MASK>": ["mask"],
        "<UNK>": ["unknown", "event"],
    }
    for name, spec in CATALOGUE.items():
        descriptions[name] = (
            ["event"] + _words(name) +
            ["category"] + _words(spec.category) +
            ["severity"] + _words(spec.severity) +
            _words(spec.description)
        )
    all_words = sorted({word for words in descriptions.values() for word in words})
    word_to_id = {"<PAD>": 0, "<UNK>": 1}
    for word in all_words:
        if word not in word_to_id:
            word_to_id[word] = len(word_to_id)
    desc_tokens = []
    max_desc = 32
    for name in event_names:
        ids = [word_to_id.get(word, 1) for word in descriptions[name]][:max_desc]
        desc_tokens.append(ids + [0] * (max_desc - len(ids)))
    return {
        "event_names": event_names,
        "event_to_id": event_to_id,
        "word_to_id": word_to_id,
        "description_ids": desc_tokens,
        "vocab_size": len(event_names),
        "word_vocab_size": len(word_to_id),
        "description_width": max_desc,
    }

def encode_sessions(sessions, vocab, max_length=64):
    if not 4 <= max_length <= 512:
        raise ValueError("max_length must be in [4, 512]")
    event_to_id = vocab["event_to_id"]
    encoded = []
    for session in sessions:
        names = list(session.get("events") or [])
        ids = [event_to_id.get(name, UNK_ID) for name in names]
        if len(ids) > max_length:
            ids = ids[-max_length:]
        if len(ids) < 2:
            continue
        encoded.append({
            "session_id": session["session_id"],
            "actor": session.get("actor", ""),
            "host": session.get("host", ""),
            "events": names[-max_length:],
            "input_ids": ids,
            "label": int(session.get("label", -1)),
            "scenario": session.get("scenario", "unlabelled"),
        })
    return encoded

def load_sessions(log_path, labels_path=None, gap_minutes=15, min_events=2):
    records = read_jsonl(log_path)
    sessions = sessionize_records(records, gap_minutes=gap_minutes, min_events=min_events)
    return attach_labels(sessions, read_label_map(labels_path))
