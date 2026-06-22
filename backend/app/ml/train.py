"""Retraining command for real dataset-backed ML pipelines."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, Optional

from .datasets import discover_dataset_files, parse_cicids2017, parse_csic2010
from .registry import FileModelRegistry
from .training import train_classifiers, train_isolation_forest


def run_training(
    raw_dir: Path,
    models_dir: Path,
    max_rows: Optional[int] = None,
    promote_best: bool = False,
) -> dict[str, list[dict[str, Any]]]:
    """Discover real datasets and train compatible model families."""
    registry = FileModelRegistry(models_dir)
    report: dict[str, list[dict[str, Any]]] = {"trained": [], "missing_or_invalid": []}
    jobs = [
        ("csic2010", parse_csic2010, "http_request"),
        ("cicids2017", parse_cicids2017, "network_behavior"),
    ]
    for dataset_name, parser, family in jobs:
        files = discover_dataset_files(raw_dir, dataset_name)
        if not files:
            report["missing_or_invalid"].append(
                {
                    "dataset": dataset_name,
                    "reason": f"No files found under {raw_dir}",
                    "expected": _expected_files(dataset_name),
                }
            )
            continue
        try:
            dataset = parser(files, max_rows=max_rows)
            artifacts = train_classifiers(dataset, models_dir, family)
            anomaly = train_isolation_forest(dataset, models_dir, family)
            if anomaly is not None:
                artifacts.append(anomaly)
            for artifact in artifacts:
                registry.register(artifact)
            if promote_best and artifacts:
                supervised = [item for item in artifacts if item.model_type != "isolation_forest"]
                best = max(
                    supervised,
                    key=lambda item: (
                        item.metrics.get("macro_f1", item.metrics.get("f1", 0.0))
                        + item.metrics.get("attack_recall", 0.0)
                        - item.metrics.get("fpr", 1.0)
                    ),
                )
                registry.promote(best.model_name, best.version)
            report["trained"].extend(asdict(artifact) for artifact in artifacts)
        except Exception as exc:
            report["missing_or_invalid"].append(
                {
                    "dataset": dataset_name,
                    "files": [str(item.path) for item in files],
                    "reason": str(exc),
                }
            )
    return report


def main() -> None:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description="Train ML models on real project datasets")
    parser.add_argument("--raw-dir", default="../../datasets/raw", type=Path)
    parser.add_argument("--models-dir", default="../../models", type=Path)
    parser.add_argument("--max-rows", type=int, default=None)
    parser.add_argument("--promote-best", action="store_true")
    args = parser.parse_args()
    report = run_training(
        raw_dir=args.raw_dir.resolve(),
        models_dir=args.models_dir.resolve(),
        max_rows=args.max_rows,
        promote_best=args.promote_best,
    )
    print(json.dumps(report, indent=2))


def _expected_files(dataset_name: str) -> list[str]:
    if dataset_name == "csic2010":
        return ["datasets/raw/csic2010.csv", "datasets/raw/csic2010/*.csv"]
    return ["datasets/raw/cicids2017.csv", "datasets/raw/cicids2017/*.csv"]


if __name__ == "__main__":
    main()
