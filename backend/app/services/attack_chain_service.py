"""Service layer for attack chains and blocks."""

from typing import Optional, List
from uuid import UUID
from datetime import datetime, timedelta
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AttackChain, AttackChainStage, BlockedEntity, FeedbackLabel, AnalystFeedback
from ..repositories.attack_chain import (
    AttackChainRepository,
    AttackChainStageRepository,
    BlockedEntityRepository,
    AnalystFeedbackRepository,
)


class AttackChainService:
    """Service for attack chain management."""

    def __init__(self, session: AsyncSession):
        self.session = session
        self.repository = AttackChainRepository(session)
        self.stage_repository = AttackChainStageRepository(session)

    async def create_chain(
        self,
        title: str,
        source_entity_fp: str,
        severity: str = "medium",
        description: Optional[str] = None,
    ) -> AttackChain:
        """Create a new attack chain."""
        try:
            chain = AttackChain(
                title=title,
                description=description,
                source_entity_fingerprint=source_entity_fp,
                status="active",
                risk_score=50.0,
                confidence=0.5,
                severity=severity,
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow(),
                metadata={},
            )
            self.session.add(chain)
            await self.session.flush()
            await self.session.commit()
            return chain
        except Exception:
            await self.session.rollback()
            raise

    async def add_stage(
        self,
        chain_id: UUID,
        stage: str,
        stage_number: int,
    ) -> AttackChainStage:
        """Add a stage to an attack chain."""
        try:
            chain_stage = AttackChainStage(
                attack_chain_id=chain_id,
                stage=stage,
                stage_number=stage_number,
                first_detected=datetime.utcnow(),
                last_detected=datetime.utcnow(),
                evidence_count=0,
                confidence=0.0,
                metadata={},
            )
            self.session.add(chain_stage)
            await self.session.flush()
            await self.session.commit()
            return chain_stage
        except Exception:
            await self.session.rollback()
            raise

    async def get_active_chains(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> List[AttackChain]:
        """Get active attack chains."""
        return await self.repository.get_active(skip, limit)

    async def close_chain(self, chain_id: UUID) -> Optional[AttackChain]:
        """Close an attack chain."""
        try:
            chain = await self.repository.update(chain_id, {"status": "closed"})
            if chain:
                await self.session.commit()
            return chain
        except Exception:
            await self.session.rollback()
            raise


class BlockService:
    """Service for managing blocked entities."""

    def __init__(self, session: AsyncSession):
        self.session = session
        self.repository = BlockedEntityRepository(session)

    async def block_entity(
        self,
        entity_fp: str,
        entity_type: str,
        reason: str,
        expires_in_hours: Optional[int] = None,
    ) -> BlockedEntity:
        """Block an entity."""
        try:
            expires_at = None
            if expires_in_hours:
                expires_at = datetime.utcnow() + timedelta(hours=expires_in_hours)

            block = BlockedEntity(
                entity_fingerprint=entity_fp,
                entity_type=entity_type,
                reason=reason,
                blocked_at=datetime.utcnow(),
                expires_at=expires_at,
                is_active=True,
                metadata={},
            )
            self.session.add(block)
            await self.session.flush()
            await self.session.commit()
            return block
        except Exception:
            await self.session.rollback()
            raise

    async def unblock_entity(self, block_id: UUID) -> Optional[BlockedEntity]:
        """Unblock an entity."""
        try:
            block = await self.repository.update(block_id, {"is_active": False})
            if block:
                await self.session.commit()
            return block
        except Exception:
            await self.session.rollback()
            raise

    async def get_active_blocks(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> List[BlockedEntity]:
        """Get active blocks."""
        return await self.repository.get_active(skip, limit)

    async def is_entity_blocked(self, entity_fp: str) -> bool:
        """Check if entity is currently blocked."""
        return await self.repository.is_blocked(entity_fp)

    async def cleanup_expired_blocks(self) -> int:
        """Auto-unblock expired entities."""
        try:
            expired = await self.repository.get_expired(skip=0, limit=1000)
            count = 0
            for block in expired:
                block.is_active = False
                count += 1
            if count > 0:
                await self.session.commit()
            return count
        except Exception:
            await self.session.rollback()
            raise


class FeedbackService:
    """Service for analyst feedback."""

    def __init__(self, session: AsyncSession):
        self.session = session
        self.repository = AnalystFeedbackRepository(session)

    async def create_feedback(
        self,
        alert_id: UUID,
        label: FeedbackLabel,
        analyst_id: str,
        comments: Optional[str] = None,
    ) -> AnalystFeedback:
        """Create analyst feedback."""
        try:
            feedback = AnalystFeedback(
                alert_id=alert_id,
                label=label,
                analyst_id=analyst_id,
                comments=comments,
                used_in_training=False,
                metadata={},
            )
            self.session.add(feedback)
            await self.session.flush()
            await self.session.commit()
            return feedback
        except Exception:
            await self.session.rollback()
            raise

    async def get_training_feedback(
        self,
        skip: int = 0,
        limit: int = 1000,
    ) -> List[AnalystFeedback]:
        """Get feedback for training."""
        return await self.repository.get_unused(skip, limit)

    async def mark_used(self, feedback_ids: List[UUID]) -> int:
        """Mark feedback as used in training."""
        try:
            count = 0
            for fid in feedback_ids:
                feedback = await self.repository.update(fid, {"used_in_training": True})
                if feedback:
                    count += 1
            await self.session.commit()
            return count
        except Exception:
            await self.session.rollback()
            raise
