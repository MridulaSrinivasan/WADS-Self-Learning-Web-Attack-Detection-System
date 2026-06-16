"""Repositories for attack chains, blocks, and models."""

from typing import Optional
from uuid import UUID
from datetime import datetime

from sqlalchemy import select, and_, desc, func, or_
from sqlalchemy.ext.asyncio import AsyncSession
from pydantic import BaseModel

from ..models import (
    AttackChain,
    AttackChainStage,
    BlockedEntity,
    ModelArtifact,
    AnalystFeedback,
    FeedbackLabel,
    ModelStatus,
)
from .base import BaseRepository


class EmptySchema(BaseModel):
    """Empty schema for read-only repositories."""

    pass


class AttackChainRepository(BaseRepository[AttackChain, EmptySchema]):
    """Repository for attack chains."""

    def __init__(self, session: AsyncSession):
        super().__init__(session, AttackChain)

    async def get_active(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> list[AttackChain]:
        """Get active attack chains."""
        stmt = (
            select(self.model)
            .where(self.model.status == "active")
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.risk_score))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_by_source(self, source_fp: str) -> list[AttackChain]:
        """Get chains from a source."""
        stmt = (
            select(self.model)
            .where(self.model.source_entity_fingerprint == source_fp)
            .order_by(desc(self.model.first_seen))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_high_severity(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> list[AttackChain]:
        """Get high and critical severity chains."""
        stmt = (
            select(self.model)
            .where(or_(self.model.severity == "high", self.model.severity == "critical"))
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.risk_score))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())


class AttackChainStageRepository(BaseRepository[AttackChainStage, EmptySchema]):
    """Repository for attack chain stages."""

    def __init__(self, session: AsyncSession):
        super().__init__(session, AttackChainStage)

    async def get_by_chain(self, chain_id: UUID) -> list[AttackChainStage]:
        """Get stages for a chain."""
        stmt = (
            select(self.model)
            .where(self.model.attack_chain_id == chain_id)
            .order_by(self.model.stage_number)
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())


class BlockedEntityRepository(BaseRepository[BlockedEntity, EmptySchema]):
    """Repository for blocked entities."""

    def __init__(self, session: AsyncSession):
        super().__init__(session, BlockedEntity)

    async def get_active(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> list[BlockedEntity]:
        """Get active blocked entities."""
        now = datetime.utcnow()
        stmt = (
            select(self.model)
            .where(
                and_(
                    self.model.is_active.is_(True),
                    or_(
                        self.model.expires_at.is_(None),
                        self.model.expires_at > now,
                    ),
                )
            )
            .offset(skip)
            .limit(limit)
            .order_by(self.model.blocked_at)
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_expired(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> list[BlockedEntity]:
        """Get expired blocks that should be auto-unblocked."""
        now = datetime.utcnow()
        stmt = (
            select(self.model)
            .where(
                and_(
                    self.model.is_active.is_(True),
                    self.model.expires_at.isnot(None),
                    self.model.expires_at <= now,
                )
            )
            .offset(skip)
            .limit(limit)
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def is_blocked(self, entity_fp: str) -> bool:
        """Check if entity is currently blocked."""
        now = datetime.utcnow()
        stmt = select(func.count(self.model.id)).where(
            and_(
                self.model.entity_fingerprint == entity_fp,
                self.model.is_active.is_(True),
                or_(
                    self.model.expires_at.is_(None),
                    self.model.expires_at > now,
                ),
            )
        )
        result = await self.session.execute(stmt)
        count = result.scalar()
        return (count if count is not None else 0) > 0


class ModelArtifactRepository(BaseRepository[ModelArtifact, EmptySchema]):
    """Repository for ML model artifacts."""

    def __init__(self, session: AsyncSession):
        super().__init__(session, ModelArtifact)

    async def get_active(self) -> Optional[ModelArtifact]:
        """Get the active model."""
        stmt = select(self.model).where(
            and_(self.model.is_active.is_(True), self.model.status == ModelStatus.ACTIVE)
        )
        result = await self.session.execute(stmt)
        return result.scalars().first()

    async def get_by_status(
        self,
        status: ModelStatus,
        skip: int = 0,
        limit: int = 100,
    ) -> list[ModelArtifact]:
        """Get models by status."""
        stmt = (
            select(self.model)
            .where(self.model.status == status)
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.created_at))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_candidates(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> list[ModelArtifact]:
        """Get candidate models."""
        return await self.get_by_status(ModelStatus.CANDIDATE, skip, limit)


class AnalystFeedbackRepository(BaseRepository[AnalystFeedback, EmptySchema]):
    """Repository for analyst feedback."""

    def __init__(self, session: AsyncSession):
        super().__init__(session, AnalystFeedback)

    async def get_unused(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> list[AnalystFeedback]:
        """Get feedback not yet used for training."""
        stmt = (
            select(self.model)
            .where(self.model.used_in_training.is_(False))
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.created_at))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_by_label(
        self,
        label: FeedbackLabel,
        skip: int = 0,
        limit: int = 100,
    ) -> list[AnalystFeedback]:
        """Get feedback by label."""
        stmt = (
            select(self.model)
            .where(self.model.label == label)
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.created_at))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def count_unused(self) -> int:
        """Count unused feedback."""
        stmt = select(func.count(self.model.id)).where(self.model.used_in_training.is_(False))
        result = await self.session.execute(stmt)
        count = result.scalar()
        return count if count is not None else 0
