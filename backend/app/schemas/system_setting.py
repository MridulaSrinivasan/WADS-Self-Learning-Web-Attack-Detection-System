"""Schemas for system settings."""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class SystemSettingCreate(BaseModel):
    """Schema for creating system setting."""

    key: str
    value: str
    description: Optional[str] = None


class SystemSettingUpdate(BaseModel):
    """Schema for updating system setting."""

    value: str


class SystemSettingResponse(BaseModel):
    """System setting response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    key: str
    value: str
    description: Optional[str] = None
    created_at: datetime
