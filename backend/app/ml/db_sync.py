"""Synchronize real filesystem artifacts into the dashboard registry tables."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog, ModelArtifact, ModelMetric, ModelStatus, TrainingRun

from .registry import FileModelRegistry


async def sync_model_registry(session: AsyncSession, models_root: Path) -> None:
    """Upsert registered artifacts and honest metrics without fabricating values."""
    registry = FileModelRegistry(models_root)
    records = registry._load()
    for raw in records:
        record = registry._record_from_dict(raw)
        metadata_path = Path(record.metadata_path)
        if not metadata_path.exists():
            continue
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        model = await session.scalar(
            select(ModelArtifact).where(
                ModelArtifact.model_name == record.model_name,
                ModelArtifact.version == record.version,
            )
        )
        status = {
            "active": ModelStatus.ACTIVE,
            "archived": ModelStatus.ARCHIVED,
            "training": ModelStatus.TRAINING,
        }.get(record.status.lower(), ModelStatus.CANDIDATE)
        if model is None:
            model = ModelArtifact(
                model_name=record.model_name,
                version=record.version,
                model_type=record.model_type,
                description="Real trained filesystem artifact",
                s3_path=record.artifact_path,
                metadata_path=record.metadata_path,
                status=status,
                is_active=record.is_active,
                extra_metadata={
                    "dataset_name": record.dataset_name,
                    "dataset_fingerprint": metadata.get("dataset_fingerprint"),
                    "trained_at": metadata.get("trained_at"),
                    "feature_schema_hash": metadata.get("feature_schema_hash"),
                },
            )
            session.add(model)
            await session.flush()
        else:
            model.status = status
            model.is_active = record.is_active
            model.s3_path = record.artifact_path
            model.metadata_path = record.metadata_path
            model.updated_at = datetime.utcnow()

        existing_metrics = await session.scalar(
            select(ModelMetric.id).where(ModelMetric.model_id == model.id).limit(1)
        )
        if existing_metrics is None:
            dataset_size = int(sum(metadata.get("split_sizes", {}).values()))
            for name, value in metadata.get("metrics", {}).items():
                session.add(
                    ModelMetric(
                        model_id=model.id,
                        metric_name=str(name),
                        metric_value=float(value),
                        metric_type="performance",
                        dataset_size=dataset_size,
                        extra_metadata={},
                    )
                )
            session.add(
                TrainingRun(
                    run_name=f"filesystem-{record.model_name}-{record.version}",
                    model_id=model.id,
                    dataset_size=dataset_size,
                    training_duration_seconds=0.0,
                    metrics=dict(metadata.get("metrics", {})),
                    status="completed",
                    extra_metadata={"source": "filesystem_registry"},
                )
            )
            session.add(
                AuditLog(
                    action_type="MODEL_REGISTER",
                    resource_type="model",
                    resource_id=str(model.id),
                    actor="system",
                    status="success",
                    details={"version": record.version},
                )
            )
    await session.commit()
