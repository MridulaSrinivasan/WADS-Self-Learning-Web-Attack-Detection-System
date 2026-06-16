"""Schemas for HTTP request."""

from datetime import datetime
from typing import Optional, Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class HttpRequestBase(BaseModel):
    """Base HTTP request schema."""

    method: str
    path: str
    source_ip_fingerprint: str
    body_length: Optional[int] = None
    content_type: Optional[str] = None


class HttpRequestCreate(HttpRequestBase):
    """Schema for creating HTTP request."""

    timestamp: datetime
    query_string: Optional[str] = None
    headers: Optional[dict[str, Any]] = None
    body: Optional[str] = None
    user_agent_fingerprint: Optional[str] = None
    session_id: Optional[str] = None
    risk_score: float = 0.0
    detected_threats: Optional[dict[str, Any]] = None
    is_blocked: bool = False


class HttpRequestUpdate(BaseModel):
    """Schema for updating HTTP request."""

    risk_score: Optional[float] = None
    detected_threats: Optional[dict[str, Any]] = None
    is_blocked: Optional[bool] = None


class HttpRequestListResponse(BaseModel):
    """Schema for listing HTTP requests."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    timestamp: datetime
    method: str
    path: str
    source_ip_fingerprint: str
    response_status: Optional[int] = None
    risk_score: float
    is_blocked: bool


class HttpRequestDetailResponse(BaseModel):
    """Detailed HTTP request response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    timestamp: datetime
    created_at: datetime
    method: str
    path: str
    query_string: Optional[str] = None
    source_ip_fingerprint: str
    user_agent_fingerprint: Optional[str] = None
    session_id: Optional[str] = None
    body_length: Optional[int] = None
    content_type: Optional[str] = None
    response_status: Optional[int] = None
    response_size: Optional[int] = None
    request_latency_ms: Optional[float] = None
    risk_score: float
    detected_threats: Optional[dict[str, Any]] = None
    is_blocked: bool
