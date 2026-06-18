"""Safe hot-reload inference for active ML models."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Protocol, cast

import joblib
import pandas as pd

from .registry import FileModelRegistry, RegistryRecord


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


class ModelInferenceService:
    """Load active models safely and produce optional risk scores."""

    def __init__(self, registry: FileModelRegistry):
        self.registry = registry
        self._cache: dict[str, tuple[RegistryRecord, PredictiveModel, dict[str, Any]]] = {}

    def predict(self, model_name: str, features: dict[str, object]) -> InferenceResult:
        """Predict with active model; return fallback result on any safe failure."""
        record = self.registry.active(model_name)
        if record is None:
            return InferenceResult(None, None, None, None, True, "no active model")
        try:
            loaded_record, model, metadata = self._load(record)
            feature_list = [str(name) for name in metadata.get("feature_list", [])]
            frame = pd.DataFrame([{name: features.get(name, 0) for name in feature_list}])
            prediction = model.predict(frame)[0]
            score = self._score(model, frame, prediction)
            return InferenceResult(
                loaded_record.model_name,
                loaded_record.version,
                score,
                int(prediction),
                False,
                details={"dataset_name": loaded_record.dataset_name},
            )
        except Exception as exc:
            return InferenceResult(
                record.model_name,
                record.version,
                None,
                None,
                True,
                f"inference fallback: {exc}",
            )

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
