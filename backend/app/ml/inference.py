"""Safe hot-reload inference for active ML models."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Protocol, cast

import joblib
import pandas as pd

from .registry import FileModelRegistry, RegistryRecord
from .feature_schema import FEATURE_NAMES, feature_frame, schema_hash


class PredictiveModel(Protocol):
    """Subset of estimator methods used for inference."""

    def predict(self, frame: pd.DataFrame) -> Any: ...


@dataclass(frozen=True)
class InferenceResult:
    """ML inference result suitable for risk scoring."""

    model_name: Optional[str]
    version: Optional[str]
    score: Optional[float]
    predicted_class: Optional[int]
    used_fallback: bool
    reason: Optional[str] = None
    details: dict[str, object] = field(default_factory=dict)
    predicted_label: Optional[str] = None
    attack_probability: Optional[float] = None
    anomaly_score: Optional[float] = None
    inference_duration_ms: float = 0.0


class ModelInferenceService:
    """Load active models safely and produce optional risk scores."""

    def __init__(self, registry: FileModelRegistry):
        self.registry = registry
        self._cache: dict[str, tuple[RegistryRecord, PredictiveModel, dict[str, Any]]] = {}

    def predict(self, model_name: str, features: dict[str, object]) -> InferenceResult:
        """Predict with active model; return fallback result on any safe failure."""
        started = time.perf_counter()
        record = self.registry.active(model_name)
        if record is None:
            return InferenceResult(
                None,
                None,
                None,
                None,
                True,
                "no active model",
                inference_duration_ms=(time.perf_counter() - started) * 1000,
            )

        try:
            loaded_record, model, metadata = self._load(record)
            if metadata.get("feature_schema_hash") != schema_hash():
                raise ValueError("incompatible feature schema")
            feature_list = [str(name) for name in metadata.get("feature_list", [])]
            if feature_list != list(FEATURE_NAMES):
                raise ValueError("incompatible feature order")
            frame = feature_frame([features])
            prediction = model.predict(frame)[0]
            score = self._score(model, frame, prediction)
            mapping = {
                int(value): str(key) for key, value in metadata.get("class_mapping", {}).items()
            }
            predicted_class = int(prediction)
            predicted_label = mapping.get(predicted_class, "unknown")
            anomaly_score = (
                score / 100.0
                if loaded_record.model_type == "isolation_forest" and score is not None
                else None
            )
            attack_probability = (
                score / 100.0
                if loaded_record.model_type != "isolation_forest" and score is not None
                else None
            )
            return InferenceResult(
                loaded_record.model_name,
                loaded_record.version,
                score,
                predicted_class,
                False,
                details={"dataset_name": loaded_record.dataset_name},
                predicted_label=predicted_label,
                attack_probability=attack_probability,
                anomaly_score=anomaly_score,
                inference_duration_ms=(time.perf_counter() - started) * 1000,
            )
        except Exception as exc:
            return InferenceResult(
                record.model_name,
                record.version,
                None,
                None,
                True,
                f"inference fallback: {exc}",
                inference_duration_ms=(time.perf_counter() - started) * 1000,
            )

    def predict_active(
        self, features: dict[str, object], preferred_name: Optional[str] = None
    ) -> InferenceResult:
        """Predict with the active compatible HTTP classifier."""
        record = self.registry.active_supervised(preferred_name)
        if record is None:
            return InferenceResult(None, None, None, None, True, "no active model")
        return self.predict(record.model_name, features)

    def reload(self, model_name: str) -> None:
        """Drop cached model so next prediction reloads active artifact."""
        self._cache.pop(model_name, None)

    def _load(
        self, record: RegistryRecord
    ) -> tuple[RegistryRecord, PredictiveModel, dict[str, Any]]:
        cached = self._cache.get(record.model_name)
        if cached and cached[0].version == record.version:
            return cached
        model = cast(PredictiveModel, joblib.load(record.artifact_path))
        metadata = cast(
            dict[str, Any], json.loads(Path(record.metadata_path).read_text(encoding="utf-8"))
        )
        loaded = (record, model, metadata)
        self._cache[record.model_name] = loaded
        return loaded

    def _score(
        self, model: PredictiveModel, frame: pd.DataFrame, prediction: object
    ) -> Optional[float]:
        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(frame)[0]
            if len(probabilities) > 1:
                return float(max(probabilities[1:]) * 100.0)
            return float(probabilities[0] * 100.0)
        if hasattr(model, "decision_function"):
            value = float(model.decision_function(frame)[0])
            return max(0.0, min(100.0, 50.0 - value * 10.0))
        return float(prediction) * 100.0 if isinstance(prediction, (int, float)) else None
