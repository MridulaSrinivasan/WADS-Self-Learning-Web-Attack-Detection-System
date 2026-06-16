"""Schemas for response actions."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class ResponseActionLogCreate(BaseModel):
    """Schema for creating response action log."""

    entity_fingerprint: str
    entity_type: str
    action_type: str
    reason: str
    status: str = "pending"


class ResponseActionLogResponse(BaseModel):
    """Response action log response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    entity_fingerprint: str
    entity_type: str
    action_type: str
    status: str
    reason: str
    timestamp: datetime
