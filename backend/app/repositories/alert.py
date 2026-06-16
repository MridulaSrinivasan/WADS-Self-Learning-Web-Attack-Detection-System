"""Repositories for alerts and sessions."""

from typing import Optional
from uuid import UUID

from sqlalchemy import select, desc, func, or_
from sqlalchemy.ext.asyncio import AsyncSession
from pydantic import BaseModel

from ..models import Alert, AlertStatus, AlertSeverity, SessionProfile, EntityRisk, SecurityEvent
from .base import BaseRepository


class EmptySchema(BaseModel):
    """Empty schema for read-only repositories."""

    pass


class AlertRepository(BaseRepository[Alert, EmptySchema]):
    """Repository for alerts."""

    def __init__(self, session: AsyncSession):
        super().__init__(session, Alert)

    async def get_by_status(
        self,
        status: AlertStatus,
        skip: int = 0,
        limit: int = 100,
    ) -> list[Alert]:
        """Get alerts by status."""
        stmt = (
            select(self.model)
            .where(self.model.status == status)
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.timestamp))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_by_severity(
        self,
        severity: AlertSeverity,
        skip: int = 0,
        limit: int = 100,
    ) -> list[Alert]:
        """Get alerts by severity."""
        stmt = (
            select(self.model)
            .where(self.model.severity == severity)
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.risk_score))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_by_request(self, request_id: UUID) -> list[Alert]:
        """Get alerts for a request."""
        stmt = (
            select(self.model)
            .where(self.model.request_id == request_id)
            .order_by(desc(self.model.timestamp))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def count_by_status(self, status: AlertStatus) -> int:
        """Count alerts by status."""
        stmt = select(func.count(self.model.id)).where(self.model.status == status)
        result = await self.session.execute(stmt)
        count = result.scalar()
        return count if count is not None else 0

    async def get_critical_and_high(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> list[Alert]:
        """Get critical and high severity alerts."""
        stmt = (
            select(self.model)
            .where(
                or_(
                    self.model.severity == AlertSeverity.CRITICAL,
                    self.model.severity == AlertSeverity.HIGH,
                )
            )
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.risk_score))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())


class SessionProfileRepository(BaseRepository[SessionProfile, EmptySchema]):
    """Repository for session profiles."""

    def __init__(self, session: AsyncSession):
        super().__init__(session, SessionProfile)

    async def get_by_fingerprint(self, session_id_fp: str) -> Optional[SessionProfile]:
        """Get session by fingerprint."""
        stmt = select(self.model).where(self.model.session_id_fingerprint == session_id_fp)
        result = await self.session.execute(stmt)
        return result.scalars().first()

    async def get_high_risk_sessions(
        self,
        threshold: float = 70.0,
        skip: int = 0,
        limit: int = 100,
    ) -> list[SessionProfile]:
        """Get high-risk sessions."""
        stmt = (
            select(self.model)
            .where(self.model.risk_score >= threshold)
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.risk_score))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())


class EntityRiskRepository(BaseRepository[EntityRisk, EmptySchema]):
    """Repository for entity risk profiles."""

    def __init__(self, session: AsyncSession):
        super().__init__(session, EntityRisk)

    async def get_by_fingerprint(self, entity_fp: str) -> Optional[EntityRisk]:
        """Get entity risk by fingerprint."""
        stmt = select(self.model).where(self.model.entity_fingerprint == entity_fp)
        result = await self.session.execute(stmt)
        return result.scalars().first()

    async def get_whitelisted(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> list[EntityRisk]:
        """Get whitelisted entities."""
        stmt = (
            select(self.model).where(self.model.is_whitelisted.is_(True)).offset(skip).limit(limit)
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_blacklisted(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> list[EntityRisk]:
        """Get blacklisted entities."""
        stmt = (
            select(self.model).where(self.model.is_blacklisted.is_(True)).offset(skip).limit(limit)
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())


class SecurityEventRepository(BaseRepository[SecurityEvent, EmptySchema]):
    """Repository for security events."""

    def __init__(self, session: AsyncSession):
        super().__init__(session, SecurityEvent)

    async def get_by_request(self, request_id: UUID) -> list[SecurityEvent]:
        """Get events for a request."""
        stmt = (
            select(self.model)
            .where(self.model.request_id == request_id)
            .order_by(desc(self.model.timestamp))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_by_session(self, session_id: str) -> list[SecurityEvent]:
        """Get events for a session."""
        stmt = (
            select(self.model)
            .where(self.model.session_id == session_id)
            .order_by(desc(self.model.timestamp))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_by_type(
        self,
        event_type: str,
        skip: int = 0,
        limit: int = 100,
    ) -> list[SecurityEvent]:
        """Get events by type."""
        stmt = (
            select(self.model)
            .where(self.model.event_type == event_type)
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.timestamp))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())
