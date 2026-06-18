"""Service layer for sessions and entity risk."""

from typing import Optional, List
from uuid import UUID
from datetime import datetime
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import SessionProfile, EntityRisk
from ..repositories.alert import SessionProfileRepository, EntityRiskRepository


class SessionService:
    """Service for session profile management."""

    def __init__(self, session: AsyncSession):
        self.session = session
        self.repository = SessionProfileRepository(session)

    async def create_or_update_session(
        self,
        session_id_fp: str,
        session_id: str,
        request_count: int = 1,
        risk_score: float = 0.0,
    ) -> SessionProfile:
        """Create or update a session profile."""
        try:
            existing = await self.repository.get_by_fingerprint(session_id_fp)
            if existing:
                existing.request_count = request_count
                existing.risk_score = risk_score
                existing.last_seen = datetime.utcnow()
                await self.session.flush()
                await self.session.commit()
                return existing

            profile = SessionProfile(
                session_id_fingerprint=session_id_fp,
                session_id=session_id,
                request_count=request_count,
                risk_score=risk_score,
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow(),
                metadata={},
            )
            self.session.add(profile)
            await self.session.flush()
            await self.session.commit()
            return profile
        except Exception:
            await self.session.rollback()
            raise

    async def get_session(self, profile_id: UUID) -> Optional[SessionProfile]:
        """Get a session profile."""
        return await self.repository.get(profile_id)

    async def get_high_risk_sessions(
        self,
        threshold: float = 70.0,
        skip: int = 0,
        limit: int = 100,
    ) -> List[SessionProfile]:
        """Get high-risk sessions."""
        return await self.repository.get_high_risk_sessions(threshold, skip, limit)

    async def update_session(
        self, session_id_fp: str, had_error: bool = False
    ) -> Optional[SessionProfile]:
        """Update session profile after a request.

        Creates a new session profile if one doesn't exist,
        otherwise updates the existing one with incremented request count
        and updated last-seen timestamp.
        """
        try:
            existing = await self.repository.get_by_fingerprint(session_id_fp)
            if existing:
                existing.request_count += 1
                existing.last_seen = datetime.utcnow()
                await self.session.flush()
                await self.session.commit()
                return existing

            # Create new session profile if it doesn't exist
            new_profile = SessionProfile(
                session_id_fingerprint=session_id_fp,
                session_id=session_id_fp,  # Use fingerprint as fallback
                request_count=1,
                risk_score=0.0,
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow(),
                metadata={},
            )
            self.session.add(new_profile)
            await self.session.flush()
            await self.session.commit()
            return new_profile
        except Exception:
            await self.session.rollback()
            return None


class EntityRiskService:
    """Service for entity risk management."""

    def __init__(self, session: AsyncSession):
        self.session = session
        self.repository = EntityRiskRepository(session)

    async def create_or_update_entity(
        self,
        entity_fp: str,
        entity_type: str,
        risk_score: float = 0.0,
        is_whitelisted: bool = False,
        is_blacklisted: bool = False,
    ) -> EntityRisk:
        """Create or update an entity risk profile."""
        try:
            existing = await self.repository.get_by_fingerprint(entity_fp)
            if existing:
                existing.risk_score = risk_score
                existing.is_whitelisted = is_whitelisted
                existing.is_blacklisted = is_blacklisted
                existing.last_seen = datetime.utcnow()
                await self.session.flush()
                await self.session.commit()
                return existing

            profile = EntityRisk(
                entity_fingerprint=entity_fp,
                entity_type=entity_type,
                risk_score=risk_score,
                is_whitelisted=is_whitelisted,
                is_blacklisted=is_blacklisted,
                first_seen=datetime.utcnow(),
                last_seen=datetime.utcnow(),
                metadata={},
            )
            self.session.add(profile)
            await self.session.flush()
            await self.session.commit()
            return profile
        except Exception:
            await self.session.rollback()
            raise

    async def whitelist_entity(self, entity_fp: str) -> Optional[EntityRisk]:
        """Whitelist an entity."""
        try:
            entity = await self.repository.get_by_fingerprint(entity_fp)
            if entity:
                entity.is_whitelisted = True
                await self.session.flush()
                await self.session.commit()
            return entity
        except Exception:
            await self.session.rollback()
            raise

    async def blacklist_entity(self, entity_fp: str) -> Optional[EntityRisk]:
        """Blacklist an entity."""
        try:
            entity = await self.repository.get_by_fingerprint(entity_fp)
            if entity:
                entity.is_blacklisted = True
                await self.session.flush()
                await self.session.commit()
            return entity
        except Exception:
            await self.session.rollback()
            raise
