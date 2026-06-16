"""Repositories for HTTP requests and responses."""

from typing import Optional
from uuid import UUID
from datetime import datetime

from sqlalchemy import select, and_, desc, func
from sqlalchemy.ext.asyncio import AsyncSession
from pydantic import BaseModel

from ..models import HttpRequest, HttpResponse
from .base import BaseRepository


class EmptySchema(BaseModel):
    """Empty schema for read-only repositories."""

    pass


class HttpRequestRepository(BaseRepository[HttpRequest, EmptySchema]):
    """Repository for HTTP requests."""

    def __init__(self, session: AsyncSession):
        super().__init__(session, HttpRequest)

    async def get_by_session(
        self,
        session_id: str,
        skip: int = 0,
        limit: int = 100,
    ) -> list[HttpRequest]:
        """Get requests by session ID."""
        stmt = (
            select(self.model)
            .where(self.model.session_id == session_id)
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.timestamp))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_by_source_ip(
        self,
        source_ip_fp: str,
        skip: int = 0,
        limit: int = 100,
    ) -> list[HttpRequest]:
        """Get requests by source IP fingerprint."""
        stmt = (
            select(self.model)
            .where(self.model.source_ip_fingerprint == source_ip_fp)
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.timestamp))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_blocked(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> list[HttpRequest]:
        """Get blocked requests."""
        stmt = (
            select(self.model)
            .where(self.model.is_blocked.is_(True))
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.timestamp))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_by_date_range(
        self,
        start: datetime,
        end: datetime,
        skip: int = 0,
        limit: int = 100,
    ) -> list[HttpRequest]:
        """Get requests in a date range."""
        stmt = (
            select(self.model)
            .where(and_(self.model.timestamp >= start, self.model.timestamp <= end))
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.timestamp))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_high_risk(
        self,
        threshold: float = 70.0,
        skip: int = 0,
        limit: int = 100,
    ) -> list[HttpRequest]:
        """Get high-risk requests."""
        stmt = (
            select(self.model)
            .where(self.model.risk_score >= threshold)
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.risk_score))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def get_requests_for_session(self, session_id: str) -> int:
        """Count requests for a session."""
        stmt = select(func.count(self.model.id)).where(self.model.session_id == session_id)
        result = await self.session.execute(stmt)
        count = result.scalar()
        return count if count is not None else 0


class HttpResponseRepository(BaseRepository[HttpResponse, EmptySchema]):
    """Repository for HTTP responses."""

    def __init__(self, session: AsyncSession):
        super().__init__(session, HttpResponse)

    async def get_by_request(self, request_id: UUID) -> Optional[HttpResponse]:
        """Get response for a request."""
        stmt = select(self.model).where(self.model.request_id == request_id)
        result = await self.session.execute(stmt)
        return result.scalars().first()

    async def get_by_status_code(
        self,
        status_code: int,
        skip: int = 0,
        limit: int = 100,
    ) -> list[HttpResponse]:
        """Get responses by status code."""
        stmt = (
            select(self.model)
            .where(self.model.status_code == status_code)
            .offset(skip)
            .limit(limit)
            .order_by(desc(self.model.timestamp))
        )
        result = await self.session.execute(stmt)
        return list(result.scalars().all())
