"""Training pipelines for CSIC2010, CICIDS2017, and anomaly models."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Optional, cast

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.compose import ColumnTransformer
from sklearn.calibration import CalibratedClassifierCV
from sklearn.impute import SimpleImputer
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from xgboost import XGBClassifier

from .datasets import ParsedDataset, RANDOM_STATE
from .evaluation import EvaluationResult, evaluate_predictions
from .feature_schema import (
    CATEGORICAL_FEATURES,
    FEATURE_NAMES,
    NUMERIC_FEATURES,
    schema_document,
    schema_hash,
)


@dataclass(frozen=True)
class TrainedArtifact:
    """Saved ML artifact metadata."""

    model_name: str
    version: str
    model_type: str
    dataset_name: str
    artifact_path: str
    metadata_path: str
    feature_list: list[str]
    class_mapping: dict[str, int]
    dataset_fingerprint: str
    metrics: dict[str, float]
    confusion_matrix: list[list[int]]
    notes: list[str]
    threshold: float = 0.5
    probability_calibrated: bool = False


def train_classifiers(
    dataset: ParsedDataset,
    output_dir: Path,
    model_family: str,
) -> list[TrainedArtifact]:
    """Train Random Forest and XGBoost classifiers for one compatible dataset."""
    _validate_dataset(dataset)
    artifacts = []
    x_train, x_val, x_test, y_train, y_val, y_test = _split(
        dataset.features, dataset.labels, dataset.group_ids
    )
    models = {
        "random_forest": RandomForestClassifier(
            n_estimators=120,
            random_state=RANDOM_STATE,
            class_weight="balanced",
            n_jobs=-1,
        ),
        "xgboost": XGBClassifier(
            random_state=RANDOM_STATE,
            eval_metric="logloss",
            tree_method="hist",
            n_estimators=120,
            max_depth=6,
            learning_rate=0.1,
        ),
    }
    sample_weight = _balanced_sample_weight(y_train)
    for model_type, estimator in models.items():
        pipeline = Pipeline(
            [
                ("preprocessor", _preprocessor()),
                ("model", estimator),
            ]
        )
        fit_kwargs = {}
        if model_type == "xgboost":
            fit_kwargs["model__sample_weight"] = sample_weight
        pipeline.fit(x_train, y_train, **fit_kwargs)
        fitted: Any = pipeline
        calibrated = False
        if set(y_val.unique()) == set(y_train.unique()) and len(y_val) >= len(set(y_train)) * 2:
            fitted = CalibratedClassifierCV(pipeline, cv="prefit", method="sigmoid")
            fitted.fit(x_val, y_val)
            calibrated = True
        probabilities = _predict_proba(fitted, x_test)
        predictions = fitted.predict(x_test)
        evaluation = evaluate_predictions(y_test.to_numpy(), predictions, probabilities)
        artifacts.append(
            _save_artifact(
                pipeline=fitted,
                evaluation=evaluation,
                dataset=dataset,
                output_dir=output_dir,
                model_family=model_family,
                model_type=model_type,
                split_sizes={
                    "train": len(x_train),
                    "validation": len(x_val),
                    "test": len(x_test),
                },
                probability_calibrated=calibrated,
            )
        )
    return artifacts


def train_isolation_forest(
    dataset: ParsedDataset,
    output_dir: Path,
    model_family: str,
) -> Optional[TrainedArtifact]:
    """Train Isolation Forest using normal rows when binary labels are available."""
    _validate_dataset(dataset)
    if len(dataset.class_mapping) != 2:
        return None
    normal_label = dataset.class_mapping.get("normal")
    if normal_label is None:
        normal_label = dataset.class_mapping.get("BENIGN")
    if normal_label is None:
        return None

    x_train, x_val, x_test, y_train, y_val, y_test = _split(
        dataset.features, dataset.labels, dataset.group_ids
    )
    normal_train = x_train[y_train == normal_label]
    if normal_train.empty:
        return None
    pipeline = Pipeline(
        [
            ("preprocessor", _preprocessor()),
            (
                "model",
                IsolationForest(
                    n_estimators=150,
                    contamination="auto",
                    random_state=RANDOM_STATE,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipeline.fit(normal_train)
    raw_predictions = pipeline.predict(x_test)
    attack_label = next(
        label for label in sorted(dataset.class_mapping.values()) if label != normal_label
    )
    predictions = np.where(raw_predictions == -1, attack_label, normal_label)
    evaluation = evaluate_predictions(y_test.to_numpy(), predictions, None)
    return _save_artifact(
        pipeline=pipeline,
        evaluation=evaluation,
        dataset=dataset,
        output_dir=output_dir,
        model_family=model_family,
        model_type="isolation_forest",
        split_sizes={"train": len(x_train), "validation": len(x_val), "test": len(x_test)},
    )


def _split(
    features: pd.DataFrame,
    labels: pd.Series,
    groups: Optional[pd.Series] = None,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, pd.Series]:
    """Reproducible train/validation/test split with stratification when possible."""
    if groups is not None and groups.nunique() >= 3:
        first = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=RANDOM_STATE)
        train_val_idx, test_idx = next(first.split(features, labels, groups))
        train_val_x, test_x = features.iloc[train_val_idx], features.iloc[test_idx]
        train_val_y, test_y = labels.iloc[train_val_idx], labels.iloc[test_idx]
        train_val_groups = groups.iloc[train_val_idx]
        second = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=RANDOM_STATE)
        train_idx, val_idx = next(second.split(train_val_x, train_val_y, train_val_groups))
        return (
            train_val_x.iloc[train_idx],
            train_val_x.iloc[val_idx],
            test_x,
            train_val_y.iloc[train_idx],
            train_val_y.iloc[val_idx],
            test_y,
        )
    stratify = labels if labels.value_counts().min() >= 2 else None
    x_train_val, x_test, y_train_val, y_test = train_test_split(
        features,
        labels,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=stratify,
    )
    stratify_train = y_train_val if y_train_val.value_counts().min() >= 2 else None
    x_train, x_val, y_train, y_val = train_test_split(
        x_train_val,
        y_train_val,
        test_size=0.25,
        random_state=RANDOM_STATE,
        stratify=stratify_train,
    )
    return x_train, x_val, x_test, y_train, y_val, y_test


def _save_artifact(
    *,
    pipeline: Any,
    evaluation: EvaluationResult,
    dataset: ParsedDataset,
    output_dir: Path,
    model_family: str,
    model_type: str,
    split_sizes: dict[str, int],
    probability_calibrated: bool = False,
) -> TrainedArtifact:
    version = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    model_name = f"{model_family}_{model_type}"
    model_dir = output_dir / "candidates" / model_name / version
    model_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = model_dir / "model.joblib"
    metadata_path = model_dir / "metadata.json"
    joblib.dump(pipeline, artifact_path)
    artifact = TrainedArtifact(
        model_name=model_name,
        version=version,
        model_type=model_type,
        dataset_name=dataset.dataset_name,
        artifact_path=str(artifact_path),
        metadata_path=str(metadata_path),
        feature_list=list(dataset.features.columns),
        class_mapping=dataset.class_mapping,
        dataset_fingerprint=dataset.dataset_fingerprint,
        metrics=evaluation.metrics,
        confusion_matrix=evaluation.confusion_matrix,
        notes=evaluation.notes,
        probability_calibrated=probability_calibrated,
    )
    metadata = {
        **asdict(artifact),
        "split_sizes": split_sizes,
        "source_files": [{**asdict(item), "path": str(item.path)} for item in dataset.source_files],
        "trained_at": datetime.utcnow().isoformat(),
        "feature_schema": schema_document(),
        "feature_schema_hash": schema_hash(),
        "label_mapping": dataset.class_mapping,
        "metrics": evaluation.metrics,
        "per_class_metrics": evaluation.per_class,
        "threshold": artifact.threshold,
        "library_versions": _library_versions(),
    }
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return artifact


def _predict_proba(pipeline: Any, x_test: pd.DataFrame) -> Optional[np.ndarray]:
    if hasattr(pipeline, "predict_proba"):
        return cast(np.ndarray, pipeline.predict_proba(x_test))
    return None


def _balanced_sample_weight(labels: pd.Series) -> np.ndarray:
    counts = labels.value_counts()
    total = len(labels)
    classes = len(counts)
    return cast(np.ndarray, labels.map(lambda label: total / (classes * counts[label])).to_numpy())


def _validate_dataset(dataset: ParsedDataset) -> None:
    if dataset.features.empty:
        raise ValueError(f"{dataset.dataset_name} has no usable features")
    if dataset.labels.nunique() < 2:
        raise ValueError(f"{dataset.dataset_name} has fewer than two classes")
    if list(dataset.features.columns) != list(FEATURE_NAMES):
        raise ValueError(f"{dataset.dataset_name} feature schema is incompatible")


def _preprocessor() -> ColumnTransformer:
    return ColumnTransformer(
        [
            (
                "numeric",
                Pipeline(
                    [("imputer", SimpleImputer(strategy="median")), ("scaler", StandardScaler())]
                ),
                list(NUMERIC_FEATURES),
            ),
            (
                "categorical",
                Pipeline(
                    [
                        ("imputer", SimpleImputer(strategy="most_frequent")),
                        ("onehot", OneHotEncoder(handle_unknown="ignore")),
                    ]
                ),
                list(CATEGORICAL_FEATURES),
            ),
        ]
    )


def _library_versions() -> dict[str, str]:
    import sklearn
    import xgboost

    return {
        "scikit-learn": sklearn.__version__,
        "xgboost": xgboost.__version__,
        "pandas": pd.__version__,
        "numpy": np.__version__,
    }
