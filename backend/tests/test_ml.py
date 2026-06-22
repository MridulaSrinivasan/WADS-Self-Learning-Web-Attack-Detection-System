"""Tests for ML dataset parsing, training, registry, inference, and feedback."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import numpy as np
import pandas as pd
import pytest

from app.ml.datasets import discover_dataset_files, parse_cicids2017, parse_csic2010
from app.ml.evaluation import evaluate_predictions
from app.ml.feedback import FeedbackStore
from app.ml.inference import ModelInferenceService
from app.ml.feature_schema import FEATURE_NAMES, from_live_request
from app.ml.registry import FileModelRegistry
from app.ml.train import run_training
from app.ml.training import _split, train_classifiers, train_isolation_forest
from app.detection.features import build_normalized_features


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    """Write a small CSV fixture."""
    pd.DataFrame(rows).to_csv(path, index=False)


def csic_rows() -> list[dict[str, object]]:
    """HTTP-like CSIC fixture rows."""
    rows = []
    for index in range(12):
        rows.append(
            {
                "Method": "GET",
                "User-Agent": "Mozilla",
                "content-type": "",
                "lenght": 0,
                "content": "",
                "classification": 0,
                "URL": f"http://localhost/tienda1/index.jsp?id={index}",
            }
        )
        rows.append(
            {
                "Method": "POST",
                "User-Agent": "sqlmap",
                "content-type": "application/x-www-form-urlencoded",
                "lenght": 20,
                "content": "q=' union select password",
                "classification": 1,
                "URL": f"http://localhost/tienda1/search.jsp?q=%27+union+select+{index}",
            }
        )
    return rows


def cic_rows() -> list[dict[str, object]]:
    """Network-flow CICIDS fixture rows."""
    rows = []
    for index in range(12):
        rows.append(
            {
                " Destination Port": 80,
                " Flow Duration": 10 + index,
                " Total Fwd Packets": 2,
                "Flow Bytes/s": 100.0,
                " Label": "BENIGN",
            }
        )
        rows.append(
            {
                " Destination Port": 4444,
                " Flow Duration": 1000 + index,
                " Total Fwd Packets": 50,
                "Flow Bytes/s": float("inf") if index == 0 else 9999.0,
                " Label": "DoS Hulk",
            }
        )
    return rows


def test_dataset_discovery_flat_and_nested(tmp_path: Path) -> None:
    """Discovery handles flat and nested dataset layouts."""
    raw = tmp_path / "raw"
    nested = raw / "cicids2017"
    nested.mkdir(parents=True)
    (raw / "csic2010.csv").write_text(
        "classification,URL\n0,http://x\n", encoding="utf-8"
    )
    (nested / "Monday-WorkingHours.pcap_ISCX.csv").write_text(
        " Label, Flow Duration\nBENIGN,1\n",
        encoding="utf-8",
    )

    assert len(discover_dataset_files(raw, "csic2010")) == 1
    assert len(discover_dataset_files(raw, "cicids2017")) == 1


def test_parsers_clean_labels_nan_inf_and_duplicates(tmp_path: Path) -> None:
    """Parsers normalize labels and clean invalid/duplicate rows."""
    csic = tmp_path / "csic2010.csv"
    cic = tmp_path / "cicids2017.csv"
    rows = csic_rows()
    rows.append(rows[0].copy())
    write_csv(csic, rows)
    write_csv(cic, cic_rows())

    csic_dataset = parse_csic2010(discover_dataset_files(tmp_path, "csic2010"))
    cic_dataset = parse_cicids2017(discover_dataset_files(tmp_path, "cicids2017"))

    assert csic_dataset.class_mapping == {"normal": 0, "sql_injection": 1}
    assert csic_dataset.labels.nunique() == 2
    assert cic_dataset.labels.nunique() == 2
    assert np.isfinite(
        cic_dataset.features.select_dtypes(include=["number"]).to_numpy()
    ).all()
    assert len(csic_dataset.features) < len(rows)


def test_training_artifacts_registry_and_inference(tmp_path: Path) -> None:
    """Training saves artifacts that can be registered, promoted, and used for inference."""
    raw = tmp_path / "raw"
    models = tmp_path / "models"
    raw.mkdir()
    write_csv(raw / "csic2010.csv", csic_rows())
    dataset = parse_csic2010(discover_dataset_files(raw, "csic2010"))

    artifacts = train_classifiers(dataset, models, "http_request")
    anomaly = train_isolation_forest(dataset, models, "http_request")
    registry = FileModelRegistry(models)
    for artifact in artifacts:
        registry.register(artifact)
    active = registry.promote(artifacts[0].model_name, artifacts[0].version)
    inference = ModelInferenceService(registry).predict(
        artifacts[0].model_name,
        dataset.features.iloc[0].to_dict(),
    )

    assert active is not None
    assert anomaly is not None
    assert Path(artifacts[0].artifact_path).exists()
    assert Path(artifacts[0].metadata_path).exists()
    assert "accuracy" in artifacts[0].metrics
    assert inference.used_fallback is False


def test_registry_rollback(tmp_path: Path) -> None:
    """Registry can rollback to the most recent archived model."""
    raw = tmp_path / "raw"
    models = tmp_path / "models"
    raw.mkdir()
    write_csv(raw / "csic2010.csv", csic_rows())
    dataset = parse_csic2010(discover_dataset_files(raw, "csic2010"))
    first = train_classifiers(dataset, models, "http_request")[0]
    second = replace(first, version=f"{first.version}_next")
    registry = FileModelRegistry(models)
    for artifact in (first, second):
        registry.register(artifact)
    registry.promote(first.model_name, first.version)
    registry.promote(second.model_name, second.version)

    rolled_back = registry.rollback(first.model_name)

    assert rolled_back is not None
    assert rolled_back.version == first.version


def test_inference_fallback_without_active_model(tmp_path: Path) -> None:
    """Inference safely falls back when no model is active."""
    result = ModelInferenceService(FileModelRegistry(tmp_path)).predict("missing", {})

    assert result.used_fallback is True
    assert result.score is None


def test_evaluation_metrics_include_error_rates() -> None:
    """Evaluation computes requested metrics when valid."""
    result = evaluate_predictions(
        np.array([0, 0, 1, 1]),
        np.array([0, 1, 1, 1]),
        np.array([[0.9, 0.1], [0.4, 0.6], [0.2, 0.8], [0.1, 0.9]]),
    )

    assert result.metrics["accuracy"] == 0.75
    assert "fpr" in result.metrics
    assert "fnr" in result.metrics
    assert "roc_auc" in result.metrics
    assert "pr_auc" in result.metrics


def test_retraining_reports_missing_files(tmp_path: Path) -> None:
    """Training command reports missing datasets without claiming training."""
    report = run_training(tmp_path / "missing", tmp_path / "models")

    assert report["trained"] == []
    assert len(report["missing_or_invalid"]) == 2


def test_malformed_dataset_reports_file_and_missing_columns(tmp_path: Path) -> None:
    """Validation failures identify the malformed source and required fields."""
    malformed = tmp_path / "csic2010.csv"
    malformed.write_text("classification,unexpected\n0,value\n", encoding="utf-8")

    with pytest.raises(ValueError) as error:
        parse_csic2010(discover_dataset_files(tmp_path, "csic2010"))

    message = str(error.value)
    assert "csic2010.csv" in message
    assert "missing required columns" in message


def test_feedback_store(tmp_path: Path) -> None:
    """Analyst feedback is persisted without raw payloads."""
    store = FeedbackStore(tmp_path / "feedback.jsonl")
    store.add(
        sample_id="request-1",
        dataset_family="csic2010",
        label="false_positive",
        analyst_id="analyst",
    )

    records = store.read_all()
    assert records[0].sample_id == "request-1"
    assert records[0].label == "false_positive"


def test_feedback_snapshot_is_schema_bounded_and_redacted(tmp_path: Path) -> None:
    """Feedback retains model-ready safe features and drops arbitrary sensitive keys."""
    store = FeedbackStore(tmp_path / "feedback.jsonl")
    store.add(
        sample_id="request-2",
        dataset_family="csic2010",
        label="benign",
        analyst_id="analyst",
        comments="password=hunter2 token=secret",
        model_version="v1",
        feature_snapshot={"method": "GET", "password": "hunter2", "cookie": "session"},
    )

    record = store.read_all()[0]
    assert record.model_version == "v1"
    assert list(record.feature_snapshot or {}) == list(FEATURE_NAMES)
    assert "hunter2" not in str(record)
    assert "secret" not in str(record)


def test_training_and_live_inference_share_exact_safe_schema(tmp_path: Path) -> None:
    """Live extraction exactly matches artifact order and excludes secrets/raw bodies."""
    raw = tmp_path / "raw"
    raw.mkdir()
    write_csv(raw / "csic2010.csv", csic_rows())
    dataset = parse_csic2010(discover_dataset_files(raw, "csic2010"))
    live = build_normalized_features(
        request_id=uuid4(),
        session_fingerprint="session",
        source_fingerprint="source",
        user_agent_fingerprint="ua",
        method="POST",
        path="/login",
        query_params={"password": "[REDACTED]", "q": "coffee"},
        headers={"authorization": "[REDACTED]", "cookie": "[REDACTED]"},
        body_size=42,
        content_type="application/json",
        response_status=200,
        duration_ms=5,
        safe_body='{"password":"[REDACTED]"}',
    )
    snapshot = from_live_request(live)

    assert list(dataset.features.columns) == list(FEATURE_NAMES) == list(snapshot)
    serialized = str(snapshot).lower()
    assert "password" not in serialized
    assert "authorization" not in serialized
    assert "cookie" not in serialized


def test_incompatible_artifact_fails_open(tmp_path: Path) -> None:
    """Schema mismatch never reaches the estimator or interrupts traffic."""
    raw = tmp_path / "raw"
    models = tmp_path / "models"
    raw.mkdir()
    write_csv(raw / "csic2010.csv", csic_rows())
    artifact = train_classifiers(
        parse_csic2010(discover_dataset_files(raw, "csic2010")), models, "http_request"
    )[0]
    registry = FileModelRegistry(models)
    registry.register(artifact)
    assert registry.promote(artifact.model_name, artifact.version) is not None
    metadata_path = Path(artifact.metadata_path)
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["feature_schema_hash"] = "incompatible"
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

    result = ModelInferenceService(registry).predict(artifact.model_name, {})

    assert result.used_fallback is True
    assert "incompatible feature schema" in (result.reason or "")


def test_source_file_groups_never_cross_dataset_splits() -> None:
    """A source file is assigned wholly to train, validation, or test."""
    features = pd.DataFrame(
        [
            {
                name: (
                    "GET"
                    if name == "method"
                    else "text/plain" if name == "content_type" else i
                )
                for name in FEATURE_NAMES
            }
            for i in range(12)
        ]
    )
    labels = pd.Series([0, 1] * 6)
    groups = pd.Series(["first.csv"] * 4 + ["second.csv"] * 4 + ["third.csv"] * 4)

    x_train, x_val, x_test, _, _, _ = _split(features, labels, groups)
    split_groups = [set(groups.loc[frame.index]) for frame in (x_train, x_val, x_test)]

    assert split_groups[0].isdisjoint(split_groups[1])
    assert split_groups[0].isdisjoint(split_groups[2])
    assert split_groups[1].isdisjoint(split_groups[2])


def test_corrupt_active_artifact_fails_open(tmp_path: Path) -> None:
    """A load failure returns a safe fallback instead of interrupting traffic."""
    raw = tmp_path / "raw"
    models = tmp_path / "models"
    raw.mkdir()
    write_csv(raw / "csic2010.csv", csic_rows())
    artifact = train_classifiers(
        parse_csic2010(discover_dataset_files(raw, "csic2010")), models, "http_request"
    )[0]
    registry = FileModelRegistry(models)
    registry.register(artifact)
    assert registry.promote(artifact.model_name, artifact.version) is not None
    Path(artifact.artifact_path).write_bytes(b"not-a-joblib-artifact")

    result = ModelInferenceService(registry).predict(artifact.model_name, {})

    assert result.used_fallback is True
    assert result.score is None
    assert result.reason and result.reason.startswith("inference fallback:")
