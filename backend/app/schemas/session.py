"""Schemas for sessions and behavioral tracking."""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class SessionProfileCreate(BaseModel):
    """Schema for creating session profile."""

    session_id_fingerprint: str
    source_ip_fingerprint: Optional[str] = None
    user_agent_fingerprint: Optional[str] = None


class SessionProfileUpdate(BaseModel):
    """Schema for updating session profile."""

    request_count: Optional[int] = None
    suspicious_event_count: Optional[int] = None
    risk_score: Optional[float] = None


class SessionProfileResponse(BaseModel):
    """Session profile response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    session_id_fingerprint: str
    created_at: datetime
    updated_at: datetime
    request_count: int
    suspicious_event_count: int
    risk_score: float


class EntityRiskCreate(BaseModel):
    """Schema for creating entity risk."""

    entity_fingerprint: str
    entity_type: str
    risk_score: float = 0.0
    risk_level: str = "low"


class EntityRiskUpdate(BaseModel):
    """Schema for updating entity risk."""

    risk_score: Optional[float] = None
    risk_level: Optional[str] = None
    is_whitelisted: Optional[bool] = None
    is_blacklisted: Optional[bool] = None


class EntityRiskResponse(BaseModel):
    """Entity risk response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    entity_fingerprint: str
    entity_type: str
    risk_score: float
    risk_level: str
    is_whitelisted: bool
    is_blacklisted: bool
    total_requests: int
    total_alerts: int
