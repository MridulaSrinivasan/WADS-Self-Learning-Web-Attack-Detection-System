"""Tests for ML dataset parsing, training, registry, inference, and feedback."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd

from app.ml.datasets import discover_dataset_files, parse_cicids2017, parse_csic2010
from app.ml.evaluation import evaluate_predictions
from app.ml.feedback import FeedbackStore
from app.ml.inference import ModelInferenceService
from app.ml.registry import FileModelRegistry
from app.ml.train import run_training
from app.ml.training import train_classifiers, train_isolation_forest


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
    (raw / "csic2010.csv").write_text("classification,URL\n0,http://x\n", encoding="utf-8")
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

    assert csic_dataset.class_mapping == {"normal": 0, "attack": 1}
    assert csic_dataset.labels.nunique() == 2
    assert cic_dataset.labels.nunique() == 2
    assert np.isfinite(cic_dataset.features.to_numpy()).all()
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
