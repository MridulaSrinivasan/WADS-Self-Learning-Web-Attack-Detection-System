"""Schemas for blocked entities."""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class BlockedEntityCreate(BaseModel):
    """Schema for creating a blocked entity."""

    entity_fingerprint: str
    entity_type: str
    reason: str
    expires_at: Optional[datetime] = None


class BlockedEntityUpdate(BaseModel):
    """Schema for updating blocked entity."""

    is_active: Optional[bool] = None


class BlockedEntityResponse(BaseModel):
    """Blocked entity response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    entity_fingerprint: str
    entity_type: str
    reason: str
    blocked_at: datetime
    expires_at: Optional[datetime] = None
    is_active: bool
