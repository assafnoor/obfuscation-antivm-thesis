"""Portable PCA reconstruction-error detector for sequence-frequency matrices."""
import json
import math
import os
from pathlib import Path
import numpy as np
from sklearn.preprocessing import RobustScaler
from sklearn.decomposition import PCA

class PortablePCADetector:
    def __init__(self, payload):
        self.feature_names = tuple(payload["feature_names"])
        self.center = np.asarray(payload["center"], dtype=float)
        self.scale = np.asarray(payload["scale"], dtype=float)
        self.mean = np.asarray(payload["pca_mean"], dtype=float)
        self.components = np.asarray(payload["components"], dtype=float)
        self.threshold = float(payload["threshold"])
        self.metadata = payload.get("metadata", {})
        width = len(self.feature_names)
        if width < 2 or len(set(self.feature_names)) != width:
            raise ValueError("invalid PCA feature schema")
        if self.center.shape != (width,) or self.scale.shape != (width,):
            raise ValueError("invalid PCA scaler dimensions")
        if self.mean.shape != (width,) or self.components.ndim != 2:
            raise ValueError("invalid PCA dimensions")
        if self.components.shape[1] != width or not 1 <= self.components.shape[0] < width:
            raise ValueError("PCA must reduce the sequence matrix dimensions")
        arrays = (self.center, self.scale, self.mean, self.components)
        if any(not np.all(np.isfinite(value)) for value in arrays):
            raise ValueError("non-finite PCA parameters")
        if np.any(self.scale <= 0) or not math.isfinite(self.threshold):
            raise ValueError("invalid PCA threshold or scaler")

    def _matrix(self, rows):
        x = np.asarray([[float(row.get(name, 0)) for name in self.feature_names] for row in rows], dtype=float)
        if x.ndim != 2 or x.shape[1] != len(self.feature_names) or not np.all(np.isfinite(x)):
            raise ValueError("invalid sequence feature matrix")
        if np.any(x < 0):
            raise ValueError("sequence frequencies cannot be negative")
        return x

    def score(self, rows):
        x = self._matrix(rows)
        z = (x - self.center) / self.scale
        centered = z - self.mean
        reduced = centered @ self.components.T
        reconstructed = reduced @ self.components + self.mean
        return np.mean((centered - reconstructed) ** 2, axis=1)

    def predict(self, rows):
        return (self.score(rows) > self.threshold).astype(np.int8)

    def save(self, path):
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "feature_names": list(self.feature_names),
            "center": self.center.tolist(),
            "scale": self.scale.tolist(),
            "pca_mean": self.mean.tolist(),
            "components": self.components.tolist(),
            "threshold": self.threshold,
            "metadata": self.metadata,
        }
        temporary = target.with_name(target.name + ".tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"), allow_nan=False)
        os.replace(temporary, target)

    @classmethod
    def load(cls, path):
        target = Path(path)
        if target.stat().st_size > 32 * 1024 * 1024:
            raise ValueError("PCA model exceeds size limit")
        payload = json.loads(target.read_text(encoding="utf-8"))
        if payload.get("version") != 1:
            raise ValueError("unsupported PCA model format")
        return cls(payload)

def fit_pca(rows, feature_names, contamination=0.02, variance_retained=0.95):
    if len(rows) < 20:
        raise ValueError("PCA needs at least 20 normal training windows")
    if not 0.0001 <= contamination <= 0.25:
        raise ValueError("contamination must be in [0.0001, 0.25]")
    if not 0.50 <= variance_retained < 1.0:
        raise ValueError("variance_retained must be in [0.50, 1.0)")
    names = tuple(feature_names)
    if len(names) < 2:
        raise ValueError("PCA needs at least two sequence features")
    x = np.asarray([[float(row.get(name, 0)) for name in names] for row in rows], dtype=float)
    if x.ndim != 2 or x.shape[1] != len(names) or not np.all(np.isfinite(x)) or np.any(x < 0):
        raise ValueError("invalid sequence feature matrix")
    scaler = RobustScaler(quantile_range=(10, 90))
    z = scaler.fit_transform(x)
    full_components = min(z.shape[0] - 1, z.shape[1])
    if full_components < 1:
        raise ValueError("insufficient PCA training dimensions")
    pca = PCA(n_components=full_components, svd_solver="full").fit(z)
    cumulative = np.cumsum(pca.explained_variance_ratio_)
    if not np.any(np.isfinite(cumulative)) or cumulative[-1] <= 0:
        component_count = 1
    else:
        component_count = int(np.searchsorted(cumulative, variance_retained) + 1)
    component_count = min(max(1, component_count), pca.components_.shape[0], len(names) - 1)
    components = pca.components_[:component_count]
    center = scaler.center_
    scale = scaler.scale_
    mean = pca.mean_
    centered = z - mean
    reconstruction = (centered @ components.T) @ components + mean
    errors = np.mean((centered - reconstruction) ** 2, axis=1)
    threshold = float(np.quantile(errors, 1.0 - contamination))
    return PortablePCADetector({
        "version": 1,
        "feature_names": list(names),
        "center": center.tolist(),
        "scale": scale.tolist(),
        "pca_mean": mean.tolist(),
        "components": components.tolist(),
        "threshold": threshold,
        "metadata": {
            "training_windows": len(rows),
            "input_features": len(names),
            "components": component_count,
            "variance_retained_target": variance_retained,
            "contamination_quantile": contamination,
        },
    })
