"""Filesystem model registry with active selection and rollback."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional, cast

from .training import TrainedArtifact


@dataclass(frozen=True)
class RegistryRecord:
    """Registry entry for one saved artifact."""

    model_name: str
    version: str
    model_type: str
    dataset_name: str
    artifact_path: str
    metadata_path: str
    status: str
    is_active: bool
    registered_at: str


class FileModelRegistry:
    """Small JSON registry for local model artifacts."""

    def __init__(self, models_root: Path):
        self.models_root = models_root
        self.registry_path = models_root / "registry.json"
        self.models_root.mkdir(parents=True, exist_ok=True)

    def register(self, artifact: TrainedArtifact, status: str = "candidate") -> RegistryRecord:
        """Register a trained artifact."""
        records = self._load()
        record = RegistryRecord(
            model_name=artifact.model_name,
            version=artifact.version,
            model_type=artifact.model_type,
            dataset_name=artifact.dataset_name,
            artifact_path=artifact.artifact_path,
            metadata_path=artifact.metadata_path,
            status=status,
            is_active=status == "active",
            registered_at=datetime.utcnow().isoformat(),
        )
        records.append(asdict(record))
        self._save(records)
        return record

    def promote(self, model_name: str, version: str) -> Optional[RegistryRecord]:
        """Mark one model version active and archive prior active versions in the same family."""
        records = self._load()
        promoted = None
        for record in records:
            if record["model_name"] == model_name:
                if record["version"] == version:
                    record["status"] = "active"
                    record["is_active"] = True
                    promoted = self._record_from_dict(record)
                elif record.get("is_active"):
                    record["status"] = "archived"
                    record["is_active"] = False
        self._save(records)
        return promoted

    def rollback(self, model_name: str) -> Optional[RegistryRecord]:
        """Rollback to the most recent archived model for a family."""
        records = self._load()
        archived = [
            record
            for record in records
            if record["model_name"] == model_name and record["status"] == "archived"
        ]
        if not archived:
            return None
        archived.sort(key=lambda item: str(item["registered_at"]), reverse=True)
        return self.promote(model_name, str(archived[0]["version"]))

    def active(self, model_name: str) -> Optional[RegistryRecord]:
        """Return the active model for a family."""
        for record in self._load():
            if record["model_name"] == model_name and record.get("is_active"):
                return self._record_from_dict(record)
        return None

    def active_for_dataset(self, dataset_name: str) -> list[RegistryRecord]:
        """Return active models for a dataset family."""
        return [
            self._record_from_dict(record)
            for record in self._load()
            if record["dataset_name"] == dataset_name and record.get("is_active")
        ]

    def _load(self) -> list[dict[str, object]]:
        if not self.registry_path.exists():
            return []
        return cast(
            list[dict[str, object]], json.loads(self.registry_path.read_text(encoding="utf-8"))
        )

    def _save(self, records: list[dict[str, object]]) -> None:
        self.registry_path.write_text(json.dumps(records, indent=2), encoding="utf-8")

    def _record_from_dict(self, record: dict[str, object]) -> RegistryRecord:
        return RegistryRecord(
            model_name=str(record["model_name"]),
            version=str(record["version"]),
            model_type=str(record["model_type"]),
            dataset_name=str(record["dataset_name"]),
            artifact_path=str(record["artifact_path"]),
            metadata_path=str(record["metadata_path"]),
            status=str(record["status"]),
            is_active=bool(record["is_active"]),
            registered_at=str(record["registered_at"]),
        )
