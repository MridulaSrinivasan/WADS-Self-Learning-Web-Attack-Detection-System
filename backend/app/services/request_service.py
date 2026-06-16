"""Service layer for HTTP requests."""

from typing import Optional, List
from uuid import UUID
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import HttpRequest, HttpResponse
from ..schemas.http_request import HttpRequestCreate
from ..repositories.http import HttpRequestRepository


class RequestService:
    """Service for HTTP request handling."""

    def __init__(self, session: AsyncSession):
        self.session = session
        self.repository = HttpRequestRepository(session)

    async def create_request(self, request_data: HttpRequestCreate) -> HttpRequest:
        """Create and persist a new request."""
        try:
            request = HttpRequest(
                session_id=request_data.session_id,
                method=request_data.method,
                path=request_data.path,
                source_ip_fingerprint=request_data.source_ip_fingerprint,
                user_agent_fingerprint=request_data.user_agent_fingerprint,
                risk_score=request_data.risk_score,
                is_blocked=request_data.is_blocked,
                timestamp=request_data.timestamp,
                query_string=request_data.query_string,
                body_length=request_data.body_length,
                content_type=request_data.content_type,
                extra_metadata=request_data.detected_threats or {},
            )
            self.session.add(request)
            await self.session.flush()
            return request
        except Exception:
            await self.session.rollback()
            raise

    async def get_request(self, request_id: UUID) -> Optional[HttpRequest]:
        """Get a request by ID."""
        return await self.repository.get(request_id)

    async def get_session_requests(
        self,
        session_id: str,
        skip: int = 0,
        limit: int = 100,
    ) -> List[HttpRequest]:
        """Get all requests for a session."""
        return await self.repository.get_by_session(session_id, skip, limit)

    async def get_blocked_requests(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> List[HttpRequest]:
        """Get blocked requests."""
        return await self.repository.get_blocked(skip, limit)

    async def mark_blocked(self, request_id: UUID) -> Optional[HttpRequest]:
        """Mark a request as blocked."""
        try:
            request = await self.repository.update(request_id, {"is_blocked": True})
            if request:
                await self.session.commit()
            return request
        except Exception:
            await self.session.rollback()
            raise

    async def mark_unblocked(self, request_id: UUID) -> Optional[HttpRequest]:
        """Mark a request as unblocked."""
        try:
            request = await self.repository.update(request_id, {"is_blocked": False})
            if request:
                await self.session.commit()
            return request
        except Exception:
            await self.session.rollback()
            raise


class ResponseService:
    """Service for HTTP responses."""

    def __init__(self, session: AsyncSession):
        self.session = session
        from ..repositories.http import HttpResponseRepository

        self.repository = HttpResponseRepository(session)

    async def create_response(
        self,
        request_id: UUID,
        status_code: int,
        response_body_hash: str,
        headers_hash: str,
        metadata: Optional[dict] = None,
    ) -> HttpResponse:
        """Create and persist a response."""
        try:
            response = HttpResponse(
                request_id=request_id,
                status_code=status_code,
                response_body_hash=response_body_hash,
                headers_hash=headers_hash,
                extra_metadata=metadata or {},
            )
            self.session.add(response)
            await self.session.flush()
            await self.session.commit()
            return response
        except Exception:
            await self.session.rollback()
            raise

    async def get_response(self, request_id: UUID) -> Optional[HttpResponse]:
        """Get response for a request."""
        return await self.repository.get_by_request(request_id)
