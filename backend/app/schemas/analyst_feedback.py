"""Schemas for analyst feedback."""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class AnalystFeedbackCreate(BaseModel):
    """Schema for creating analyst feedback."""

    alert_id: UUID
    label: str
    analyst_id: str
    comments: Optional[str] = None


class AnalystFeedbackResponse(BaseModel):
    """Analyst feedback response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    alert_id: UUID
    label: str
    analyst_id: str
    comments: Optional[str] = None
    used_in_training: bool
    created_at: datetime
