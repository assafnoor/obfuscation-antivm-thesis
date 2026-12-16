"""Training, anomaly scoring and evaluation for the Lab 8 sequence models."""
import csv
import json
import random
from pathlib import Path

import numpy as np
import torch
from torch.nn import functional as F
from sklearn.metrics import (
    average_precision_score, confusion_matrix, f1_score,
    precision_score, recall_score, roc_auc_score,
)

from log_sequence_dl.data import PAD_ID, MASK_ID
from log_sequence_dl.models import (
    DeepLogLSTM, LogAnomalyLSTM, LogBERT,
    PLELogGRUAttention, LogRobustBiLSTMAttention, CNNSequenceClassifier,
)

def seed_everything(seed):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)

def _batches(rows, batch_size, device, shuffle=False, rng=None):
    indices = list(range(len(rows)))
    if shuffle:
        (rng or random).shuffle(indices)
    for start in range(0, len(indices), batch_size):
        batch = [rows[index] for index in indices[start:start + batch_size]]
        width = max(len(item["input_ids"]) for item in batch)
        x = torch.zeros((len(batch), width), dtype=torch.long, device=device)
        lengths = torch.zeros(len(batch), dtype=torch.long, device=device)
        labels = []
        for pos, item in enumerate(batch):
            values = item["input_ids"]
            x[pos, :len(values)] = torch.as_tensor(values, dtype=torch.long, device=device)
            lengths[pos] = len(values)
            labels.append(int(item.get("label", -1)))
        y = torch.as_tensor(labels, dtype=torch.long, device=device)
        yield batch, x, y, lengths

def _next_event_loss(model, x):
    if x.size(1) < 2:
        return None
    source, target = x[:, :-1], x[:, 1:]
    valid = target.ne(PAD_ID)
    if not valid.any():
        return None
    logits = model(source)
    losses = F.cross_entropy(
        logits.reshape(-1, logits.size(-1)), target.reshape(-1), reduction="none"
    ).reshape_as(target)
    return (losses * valid).sum() / valid.sum().clamp_min(1)

def _train_next_event(model, normal_rows, device, epochs, batch_size, lr, seed):
    if len(normal_rows) < 20:
        raise ValueError("next-event models require at least 20 normal training sessions")
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)
    rng = random.Random(seed)
    for _ in range(epochs):
        model.train()
        for _, x, _, _ in _batches(normal_rows, batch_size, device, True, rng):
            optimizer.zero_grad(set_to_none=True)
            loss = _next_event_loss(model, x)
            if loss is None:
                continue
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 3.0)
            optimizer.step()
    return model

@torch.no_grad()
def _score_next_event(model, rows, device, batch_size):
    model.eval()
    scores = []
    for _, x, _, _ in _batches(rows, batch_size, device):
        if x.size(1) < 2:
            scores.extend([0.0] * x.size(0))
            continue
        target = x[:, 1:]
        valid = target.ne(PAD_ID)
        logits = model(x[:, :-1])
        losses = F.cross_entropy(
            logits.reshape(-1, logits.size(-1)), target.reshape(-1), reduction="none"
        ).reshape_as(target)
        values = (losses * valid).sum(dim=1) / valid.sum(dim=1).clamp_min(1)
        scores.extend(values.detach().cpu().numpy().astype(float).tolist())
    return np.asarray(scores, dtype=float)

def _mask_tokens(x, probability=0.15):
    valid = x.ne(PAD_ID)
    selected = (torch.rand(x.shape, device=x.device) < probability) & valid
    for row in range(x.size(0)):
        if not selected[row].any():
            positions = torch.nonzero(valid[row], as_tuple=False).flatten()
            if positions.numel():
                selected[row, positions[torch.randint(positions.numel(), (1,), device=x.device)]] = True
    masked = x.clone()
    masked[selected] = MASK_ID
    return masked, selected

def _train_logbert(model, normal_rows, device, epochs, batch_size, seed):
    if len(normal_rows) < 20:
        raise ValueError("LogBERT requires at least 20 normal training sessions")
    optimizer = torch.optim.AdamW(model.parameters(), lr=2e-4, weight_decay=1e-4)
    rng = random.Random(seed)
    for _ in range(epochs):
        model.train()
        for _, x, _, _ in _batches(normal_rows, batch_size, device, True, rng):
            masked, selected = _mask_tokens(x)
            if not selected.any():
                continue
            optimizer.zero_grad(set_to_none=True)
            logits, _ = model(masked)
            loss = F.cross_entropy(logits[selected], x[selected])
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            optimizer.step()

    # LogBERT-inspired hypersphere stage: centre normal sequence representations,
    # then fine-tune the masked-event objective with a compactness penalty.
    model.eval()
    pooled = []
    with torch.no_grad():
        for _, x, _, _ in _batches(normal_rows, batch_size, device):
            _, vectors = model.encode(x)
            pooled.append(vectors)
    center = torch.cat(pooled, dim=0).mean(dim=0).detach()
    for _ in range(max(1, epochs // 2)):
        model.train()
        for _, x, _, _ in _batches(normal_rows, batch_size, device, True, rng):
            masked, selected = _mask_tokens(x)
            if not selected.any():
                continue
            optimizer.zero_grad(set_to_none=True)
            logits, vectors = model(masked)
            mlm_loss = F.cross_entropy(logits[selected], x[selected])
            compactness = (vectors - center.unsqueeze(0)).pow(2).sum(dim=1).mean()
            loss = mlm_loss + 0.002 * compactness
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            optimizer.step()
    model.eval()
    final_pooled = []
    with torch.no_grad():
        for _, x, _, _ in _batches(normal_rows, batch_size, device):
            _, vectors = model.encode(x)
            final_pooled.append(vectors)
    return torch.cat(final_pooled, dim=0).mean(dim=0).detach()

@torch.no_grad()
def _score_logbert(model, rows, center, device, batch_size):
    """Pseudo-likelihood: mask each real event in turn and score its recovery."""
    model.eval()
    scores = []
    for _, x, _, lengths in _batches(rows, batch_size, device):
        valid = x.ne(PAD_ID)
        total = torch.zeros(x.size(0), dtype=torch.float32, device=device)
        counts = torch.zeros_like(total)
        for position in range(x.size(1)):
            active = valid[:, position]
            if not active.any():
                continue
            masked = x.clone()
            masked[active, position] = MASK_ID
            logits, _ = model(masked)
            losses = F.cross_entropy(
                logits[:, position, :], x[:, position], reduction="none"
            )
            total += losses * active
            counts += active
        _, pooled = model.encode(x)
        nll = total / counts.clamp_min(1)
        distance = torch.linalg.vector_norm(pooled - center.unsqueeze(0), dim=1)
        combined = nll + 0.05 * distance
        scores.extend(combined.cpu().numpy().astype(float).tolist())
    return np.asarray(scores, dtype=float)

def _train_classifier(model, rows, targets, weights, device, epochs, batch_size, lr, seed):
    if len(rows) < 10:
        raise ValueError("sequence classifier requires at least 10 training sessions")
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    rng = random.Random(seed)
    prepared = []
    for item, target, weight in zip(rows, targets, weights):
        row = dict(item)
        row["_train_target"] = int(target)
        row["_train_weight"] = float(weight)
        prepared.append(row)
    for _ in range(epochs):
        model.train()
        for batch, x, _, _ in _batches(prepared, batch_size, device, True, rng):
            target = torch.as_tensor(
                [item["_train_target"] for item in batch], dtype=torch.long, device=device
            )
            weight = torch.as_tensor(
                [item["_train_weight"] for item in batch], dtype=torch.float32, device=device
            )
            optimizer.zero_grad(set_to_none=True)
            output = model(x)
            logits = output[0] if isinstance(output, tuple) else output
            losses = F.cross_entropy(logits, target, reduction="none")
            loss = (losses * weight).sum() / weight.sum().clamp_min(1e-6)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 3.0)
            optimizer.step()
    return model

@torch.no_grad()
def _score_classifier(model, rows, device, batch_size):
    model.eval()
    probabilities = []
    for _, x, _, _ in _batches(rows, batch_size, device):
        output = model(x)
        logits = output[0] if isinstance(output, tuple) else output
        probabilities.extend(torch.softmax(logits, dim=1)[:, 1].cpu().numpy().astype(float).tolist())
    return np.asarray(probabilities, dtype=float)

def evaluate_scores(labels, scores, threshold):
    y = np.asarray(labels, dtype=np.int64)
    s = np.asarray(scores, dtype=float)
    prediction = (s >= threshold).astype(np.int64)
    cm = confusion_matrix(y, prediction, labels=[0, 1])
    result = {
        "threshold": float(threshold),
        "precision": float(precision_score(y, prediction, zero_division=0)),
        "recall": float(recall_score(y, prediction, zero_division=0)),
        "f1": float(f1_score(y, prediction, zero_division=0)),
        "confusion_matrix": {
            "tn": int(cm[0, 0]), "fp": int(cm[0, 1]),
            "fn": int(cm[1, 0]), "tp": int(cm[1, 1]),
        },
    }
    if len(np.unique(y)) == 2:
        result["roc_auc"] = float(roc_auc_score(y, s))
        result["average_precision"] = float(average_precision_score(y, s))
    return result, prediction

def _threshold_from_normal(scores, contamination):
    return float(np.quantile(np.asarray(scores, dtype=float), 1.0 - contamination))

def _classifier_model(name, vocab, device):
    description_ids = vocab["description_ids"]
    common = {
        "description_ids": description_ids,
        "word_vocab_size": vocab["word_vocab_size"],
    }
    if name == "plelog_gru_attention":
        return PLELogGRUAttention(**common).to(device)
    if name == "logrobust_bilstm_attention":
        return LogRobustBiLSTMAttention(**common).to(device)
    if name == "cnn_sequence":
        return CNNSequenceClassifier(vocab["vocab_size"]).to(device)
    raise ValueError(f"unknown sequence classifier: {name}")

def run_benchmark(encoded, vocab, output_dir, epochs=5, batch_size=32,
                  test_size=0.25, contamination=0.05, seed=42, device_name="cpu"):
    from sklearn.model_selection import train_test_split
    if not 0.05 <= test_size <= 0.5:
        raise ValueError("test_size must be in [0.05, 0.5]")
    if not 0.001 <= contamination <= 0.25:
        raise ValueError("contamination must be in [0.001, 0.25]")
    if epochs < 1 or batch_size < 4:
        raise ValueError("epochs must be >=1 and batch_size >=4")
    seed_everything(seed)
    torch.set_num_threads(1)
    if any(item["label"] not in (0, 1) for item in encoded):
        raise ValueError("benchmark requires labels for every session")
    labels = np.asarray([item["label"] for item in encoded], dtype=np.int64)
    if min(np.bincount(labels, minlength=2)) < 4:
        raise ValueError("benchmark needs at least four sessions per class")
    train_idx, test_idx = train_test_split(
        np.arange(len(encoded)), test_size=test_size, random_state=seed, stratify=labels
    )
    train_rows = [encoded[index] for index in train_idx]
    test_rows = [encoded[index] for index in test_idx]
    y_test = labels[test_idx]
    normal_rows = [row for row in train_rows if row["label"] == 0]
    if len(normal_rows) < 20:
        raise ValueError("need at least 20 normal training sessions")
    device = torch.device(device_name)
    results, score_vectors, predictions = {}, {}, {}
    checkpoints = Path(output_dir) / "models"
    checkpoints.mkdir(parents=True, exist_ok=True)

    # 1. DeepLog: next-event prediction, fitted only on normal sequences.
    deeplog = DeepLogLSTM(vocab["vocab_size"]).to(device)
    _train_next_event(deeplog, normal_rows, device, epochs, batch_size, 0.002, seed)
    normal_score = _score_next_event(deeplog, normal_rows, device, batch_size)
    test_score = _score_next_event(deeplog, test_rows, device, batch_size)
    threshold = _threshold_from_normal(normal_score, contamination)
    results["deeplog"], predictions["deeplog"] = evaluate_scores(
        y_test, test_score, threshold
    )
    score_vectors["deeplog"] = test_score
    torch.save(deeplog.state_dict(), checkpoints / "deeplog.pt")

    # 2. LogAnomaly: semantic sequence prediction fused with prefix event counts.
    loganomaly = LogAnomalyLSTM(
        vocab["vocab_size"], vocab["description_ids"], vocab["word_vocab_size"]
    ).to(device)
    _train_next_event(loganomaly, normal_rows, device, epochs, batch_size, 0.002, seed + 1)
    normal_score = _score_next_event(loganomaly, normal_rows, device, batch_size)
    test_score = _score_next_event(loganomaly, test_rows, device, batch_size)
    threshold = _threshold_from_normal(normal_score, contamination)
    results["loganomaly"], predictions["loganomaly"] = evaluate_scores(
        y_test, test_score, threshold
    )
    score_vectors["loganomaly"] = test_score
    torch.save(loganomaly.state_dict(), checkpoints / "loganomaly.pt")

    # 3. LogBERT: masked event modelling plus normal-representation compactness.
    bert = LogBERT(vocab["vocab_size"], max_length=max(len(row["input_ids"]) for row in encoded)).to(device)
    center = _train_logbert(bert, normal_rows, device, epochs, batch_size, seed + 2)
    normal_score = _score_logbert(bert, normal_rows, center, device, batch_size)
    test_score = _score_logbert(bert, test_rows, center, device, batch_size)
    threshold = _threshold_from_normal(normal_score, contamination)
    results["logbert"], predictions["logbert"] = evaluate_scores(
        y_test, test_score, threshold
    )
    score_vectors["logbert"] = test_score
    torch.save({"state_dict": bert.state_dict(), "center": center.detach().cpu()}, checkpoints / "logbert.pt")

    # 4. PLELog-inspired GRU + attention: estimate labels probabilistically from
    #    the normal-only DeepLog teacher, retain only a small labelled seed set.
    all_train_teacher_scores = _score_next_event(deeplog, train_rows, device, batch_size)
    normal_train_teacher = np.asarray([
        score for row, score in zip(train_rows, all_train_teacher_scores) if row["label"] == 0
    ])
    teacher_threshold = _threshold_from_normal(normal_train_teacher, contamination)
    scale = max(float(np.std(normal_train_teacher)), 1e-4)
    teacher_probability = 1.0 / (1.0 + np.exp(-np.clip(
        (all_train_teacher_scores - teacher_threshold) / scale, -30, 30
    )))
    rng = np.random.default_rng(seed + 3)
    known = rng.random(len(train_rows)) < 0.20
    pseudo_targets = (teacher_probability >= 0.5).astype(np.int64)
    pseudo_weights = np.maximum(0.25, np.abs(teacher_probability - 0.5) * 2.0)
    ple_targets = np.asarray([
        row["label"] if known[pos] else pseudo_targets[pos]
        for pos, row in enumerate(train_rows)
    ], dtype=np.int64)
    ple_weights = np.where(known, 1.0, pseudo_weights)
    plelog = _classifier_model("plelog_gru_attention", vocab, device)
    _train_classifier(
        plelog, train_rows, ple_targets, ple_weights, device,
        epochs, batch_size, 0.001, seed + 4,
    )
    test_score = _score_classifier(plelog, test_rows, device, batch_size)
    results["plelog_gru_attention"], predictions["plelog_gru_attention"] = evaluate_scores(
        y_test, test_score, 0.5
    )
    score_vectors["plelog_gru_attention"] = test_score
    torch.save(plelog.state_dict(), checkpoints / "plelog_gru_attention.pt")

    # 5. LogRobust: semantic bidirectional sequence classifier with attention.
    logrobust = _classifier_model("logrobust_bilstm_attention", vocab, device)
    supervised_targets = np.asarray([row["label"] for row in train_rows], dtype=np.int64)
    supervised_weights = np.ones(len(train_rows), dtype=np.float32)
    _train_classifier(
        logrobust, train_rows, supervised_targets, supervised_weights, device,
        epochs, batch_size, 0.001, seed + 5,
    )
    test_score = _score_classifier(logrobust, test_rows, device, batch_size)
    results["logrobust_bilstm_attention"], predictions["logrobust_bilstm_attention"] = evaluate_scores(
        y_test, test_score, 0.5
    )
    score_vectors["logrobust_bilstm_attention"] = test_score
    torch.save(logrobust.state_dict(), checkpoints / "logrobust_bilstm_attention.pt")

    # 6. CNN: convolutional classifier for local event n-gram patterns.
    cnn = _classifier_model("cnn_sequence", vocab, device)
    _train_classifier(
        cnn, train_rows, supervised_targets, supervised_weights, device,
        epochs, batch_size, 0.001, seed + 6,
    )
    test_score = _score_classifier(cnn, test_rows, device, batch_size)
    results["cnn_sequence"], predictions["cnn_sequence"] = evaluate_scores(
        y_test, test_score, 0.5
    )
    score_vectors["cnn_sequence"] = test_score
    torch.save(cnn.state_dict(), checkpoints / "cnn_sequence.pt")

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    prediction_path = output / "predictions.csv"
    model_names = list(results)
    with prediction_path.open("w", newline="", encoding="utf-8") as handle:
        columns = ["session_id", "label", "scenario", *[
            f"{name}_score" for name in model_names
        ], *[f"{name}_prediction" for name in model_names]]
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for position, row in enumerate(test_rows):
            item = {
                "session_id": row["session_id"],
                "label": int(y_test[position]),
                "scenario": row.get("scenario", ""),
            }
            for name in model_names:
                item[f"{name}_score"] = float(score_vectors[name][position])
                item[f"{name}_prediction"] = int(predictions[name][position])
            writer.writerow(item)

    report = {
        "task": "Laboratory Work 8 — deep learning and sequence analysis",
        "dataset_sessions": len(encoded),
        "training_sessions": len(train_rows),
        "training_normal_sessions": len(normal_rows),
        "test_sessions": len(test_rows),
        "test_anomalies": int(y_test.sum()),
        "event_vocabulary_size": vocab["vocab_size"],
        "semantic_word_vocabulary_size": vocab["word_vocab_size"],
        "epochs": epochs,
        "batch_size": batch_size,
        "max_sequence_length": max(len(row["input_ids"]) for row in encoded),
        "split": "stratified random holdout; synthetic session-level evaluation",
        "thresholding": "unsupervised models use the configured upper quantile of normal-train scores; classifiers use probability 0.5",
        "plelog_label_estimation": {
            "known_label_fraction": 0.20,
            "pseudo_labelled_training_sessions": int((~known).sum()),
            "teacher": "normal-only DeepLog next-event score",
        },
        "results": results,
        "predictions_csv": str(prediction_path),
        "checkpoints_dir": str(checkpoints),
        "warning": "Synthetic benchmark results are not estimates of real-world performance.",
    }
    (output / "benchmark.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report
