"""Service layer for ML model management."""

from typing import Optional, List
from uuid import UUID
from datetime import datetime
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import ModelArtifact, ModelMetric, ModelStatus
from ..repositories.attack_chain import ModelArtifactRepository


class ModelRegistryService:
    """Service for ML model lifecycle management."""

    def __init__(self, session: AsyncSession):
        self.session = session
        self.repository = ModelArtifactRepository(session)

    async def register_model(
        self,
        model_name: str,
        version: str,
        model_type: str,
        s3_path: str,
        metadata_path: str,
        status: ModelStatus = ModelStatus.CANDIDATE,
    ) -> ModelArtifact:
        """Register a new model."""
        try:
            model = ModelArtifact(
                model_name=model_name,
                version=version,
                model_type=model_type,
                s3_path=s3_path,
                metadata_path=metadata_path,
                status=status,
                is_active=status == ModelStatus.ACTIVE,
                description="",
                extra_metadata={},
            )
            self.session.add(model)
            await self.session.flush()
            await self.session.commit()
            return model
        except Exception:
            await self.session.rollback()
            raise

    async def get_active_model(self) -> Optional[ModelArtifact]:
        """Get the currently active model."""
        return await self.repository.get_active()

    async def promote_model(self, model_id: UUID) -> Optional[ModelArtifact]:
        """Promote a model to active status."""
        try:
            # Deactivate current active model
            active = await self.repository.get_active()
            if active:
                active.is_active = False
                active.status = ModelStatus.ARCHIVED
                await self.session.flush()

            # Promote new model
            model = await self.repository.update(
                model_id, {"is_active": True, "status": ModelStatus.ACTIVE}
            )
            if model:
                await self.session.commit()
            return model
        except Exception:
            await self.session.rollback()
            raise

    async def rollback_model(self) -> Optional[ModelArtifact]:
        """Rollback to previous active model."""
        try:
            archived = await self.repository.get_by_status(ModelStatus.ARCHIVED, skip=0, limit=1)
            if not archived:
                return None

            model_to_restore = archived[0]
            model_to_restore.is_active = True
            model_to_restore.status = ModelStatus.ACTIVE
            await self.session.flush()
            await self.session.commit()
            return model_to_restore
        except Exception:
            await self.session.rollback()
            raise

    async def get_candidate_models(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> List[ModelArtifact]:
        """Get candidate models."""
        return await self.repository.get_candidates(skip, limit)

    async def record_metric(
        self,
        model_id: UUID,
        metric_name: str,
        metric_value: float,
        dataset_size: int,
        metric_type: str = "performance",
    ) -> ModelMetric:
        """Record a model metric."""
        try:
            from ..models import ModelMetric

            metric = ModelMetric(
                model_id=model_id,
                metric_name=metric_name,
                metric_value=metric_value,
                metric_type=metric_type,
                dataset_size=dataset_size,
                recorded_at=datetime.utcnow(),
                extra_metadata={},
            )
            self.session.add(metric)
            await self.session.flush()
            await self.session.commit()
            return metric
        except Exception:
            await self.session.rollback()
            raise
