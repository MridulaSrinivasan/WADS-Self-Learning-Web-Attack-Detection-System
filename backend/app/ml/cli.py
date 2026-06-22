"""Operational commands for dataset and model lifecycle management."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .datasets import (
    discover_dataset_files,
    parse_cicids2017,
    parse_csic2010,
    validate_dataset_files,
)
from .feature_schema import FEATURE_DEFAULTS, schema_document
from .inference import ModelInferenceService
from .registry import FileModelRegistry
from .train import run_training
from .training import TrainedArtifact


def main() -> None:
    parser = argparse.ArgumentParser(description="WADS ML lifecycle commands")
    parser.add_argument("--raw-dir", type=Path, default=Path("../datasets/raw"))
    parser.add_argument("--models-dir", type=Path, default=Path("../models"))
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("validate")
    preprocess = commands.add_parser("preprocess")
    preprocess.add_argument("--max-rows", type=int, default=5000)
    train = commands.add_parser("train")
    train.add_argument("--max-rows", type=int, default=None)
    train.add_argument("--promote-best", action="store_true")
    register = commands.add_parser("register")
    register.add_argument("metadata", type=Path)
    activate = commands.add_parser("activate")
    activate.add_argument("model_name")
    activate.add_argument("version")
    rollback = commands.add_parser("rollback")
    rollback.add_argument("model_name")
    smoke = commands.add_parser("smoke-inference")
    smoke.add_argument("model_name")
    evaluate = commands.add_parser("evaluate")
    evaluate.add_argument("metadata", type=Path)
    args = parser.parse_args()

    raw_dir = args.raw_dir.resolve()
    models_dir = args.models_dir.resolve()
    registry = FileModelRegistry(models_dir)
    result: object
    if args.command == "validate":
        result = {
            name: validate_dataset_files(discover_dataset_files(raw_dir, name), name)
            for name in ("csic2010", "cicids2017")
        }
    elif args.command == "preprocess":
        csic = parse_csic2010(discover_dataset_files(raw_dir, "csic2010"), args.max_rows)
        cicids = parse_cicids2017(discover_dataset_files(raw_dir, "cicids2017"), args.max_rows)
        result = {
            "feature_schema": schema_document(),
            "datasets": {
                csic.dataset_name: {"rows": len(csic.features), "labels": csic.class_mapping},
                cicids.dataset_name: {
                    "rows": len(cicids.features),
                    "labels": cicids.class_mapping,
                },
            },
        }
    elif args.command == "train":
        result = run_training(raw_dir, models_dir, args.max_rows, args.promote_best)
    elif args.command == "register":
        metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
        fields = TrainedArtifact.__dataclass_fields__
        artifact = TrainedArtifact(**{key: metadata[key] for key in fields if key in metadata})
        result = registry.register(artifact).__dict__
    elif args.command == "activate":
        record = registry.promote(args.model_name, args.version)
        result = (
            record.__dict__ if record else {"activated": False, "reason": "quality gate failed"}
        )
    elif args.command == "rollback":
        record = registry.rollback(args.model_name)
        result = record.__dict__ if record else {"rolled_back": False}
    elif args.command == "smoke-inference":
        result = (
            ModelInferenceService(registry)
            .predict(args.model_name, dict(FEATURE_DEFAULTS))
            .__dict__
        )
    else:
        metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
        result = {
            "model_name": metadata.get("model_name"),
            "version": metadata.get("version"),
            "metrics": metadata.get("metrics"),
            "per_class_metrics": metadata.get("per_class_metrics"),
            "confusion_matrix": metadata.get("confusion_matrix"),
        }
    print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    main()
