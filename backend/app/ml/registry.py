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
        self._audit("register", record)
        return record

    def promote(
        self,
        model_name: str,
        version: str,
        *,
        minimum_macro_f1: float = 0.70,
        maximum_false_positive_rate: float = 0.10,
        require_improvement: bool = False,
    ) -> Optional[RegistryRecord]:
        """Mark one model version active and archive prior active versions in the same family."""
        records = self._load()
        candidate = next(
            (
                item
                for item in records
                if item["model_name"] == model_name and item["version"] == version
            ),
            None,
        )
        if candidate is None or not self._passes_quality(
            candidate, minimum_macro_f1, maximum_false_positive_rate, require_improvement
        ):
            return None
        promoted = None
        for record in records:
            same_activation_scope = record["model_name"] == model_name or (
                candidate.get("dataset_name") == "csic2010"
                and candidate.get("model_type") != "isolation_forest"
                and record.get("dataset_name") == "csic2010"
                and record.get("model_type") != "isolation_forest"
            )
            if same_activation_scope:
                if record["model_name"] == model_name and record["version"] == version:
                    record["status"] = "active"
                    record["is_active"] = True
                    promoted = self._record_from_dict(record)
                elif record.get("is_active"):
                    record["status"] = "archived"
                    record["is_active"] = False
        self._save(records)
        if promoted is not None:
            self._audit("promote", promoted)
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
        restored = self.promote(
            model_name,
            str(archived[0]["version"]),
            minimum_macro_f1=0.0,
            maximum_false_positive_rate=1.0,
        )
        if restored is not None:
            self._audit("rollback", restored)
        return restored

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

    def active_supervised(self, preferred_name: Optional[str] = None) -> Optional[RegistryRecord]:
        """Return the preferred or newest active non-anomaly HTTP model."""
        if preferred_name:
            preferred = self.active(preferred_name)
            if preferred is not None and preferred.model_type != "isolation_forest":
                return preferred
        records = [
            self._record_from_dict(record)
            for record in self._load()
            if record.get("is_active")
            and record.get("model_type") != "isolation_forest"
            and record.get("dataset_name") == "csic2010"
        ]
        return max(records, key=lambda item: item.registered_at) if records else None

    def _load(self) -> list[dict[str, object]]:
        if not self.registry_path.exists():
            return []
        return cast(
            list[dict[str, object]], json.loads(self.registry_path.read_text(encoding="utf-8"))
        )

    def _save(self, records: list[dict[str, object]]) -> None:
        self.registry_path.write_text(json.dumps(records, indent=2), encoding="utf-8")

    def _record_from_dict(self, record: dict[str, object]) -> RegistryRecord:
        artifact_path = Path(str(record["artifact_path"]))
        metadata_path = Path(str(record["metadata_path"]))
        portable_dir = (
            self.models_root / "candidates" / str(record["model_name"]) / str(record["version"])
        )
        if not artifact_path.exists():
            artifact_path = portable_dir / "model.joblib"
        if not metadata_path.exists():
            metadata_path = portable_dir / "metadata.json"
        return RegistryRecord(
            model_name=str(record["model_name"]),
            version=str(record["version"]),
            model_type=str(record["model_type"]),
            dataset_name=str(record["dataset_name"]),
            artifact_path=str(artifact_path),
            metadata_path=str(metadata_path),
            status=str(record["status"]),
            is_active=bool(record["is_active"]),
            registered_at=str(record["registered_at"]),
        )

    def _passes_quality(
        self,
        candidate: dict[str, object],
        minimum_macro_f1: float,
        maximum_false_positive_rate: float,
        require_improvement: bool,
    ) -> bool:
        try:
            metadata = json.loads(Path(str(candidate["metadata_path"])).read_text(encoding="utf-8"))
            metrics = metadata["metrics"]
            macro_f1 = float(metrics.get("macro_f1", metrics.get("f1", -1.0)))
            fpr = float(metrics.get("fpr", 1.0))
        except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
            return False
        if macro_f1 < minimum_macro_f1 or fpr > maximum_false_positive_rate:
            return False
        if require_improvement:
            active = self.active(str(candidate["model_name"]))
            if active is not None:
                active_meta = json.loads(Path(active.metadata_path).read_text(encoding="utf-8"))
                active_metrics = active_meta.get("metrics", {})
                if macro_f1 <= float(active_metrics.get("macro_f1", active_metrics.get("f1", 0.0))):
                    return False
        return True

    def _audit(self, action: str, record: RegistryRecord) -> None:
        audit_path = self.models_root / "audit.jsonl"
        payload = {
            "timestamp": datetime.utcnow().isoformat(),
            "action": action,
            "model_name": record.model_name,
            "version": record.version,
        }
        with audit_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, sort_keys=True) + "\n")
