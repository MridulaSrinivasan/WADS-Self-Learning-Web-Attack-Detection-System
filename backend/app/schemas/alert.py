"""Schemas for alerts."""

from datetime import datetime
from typing import Optional, Any
from uuid import UUID
from enum import Enum

from pydantic import BaseModel, ConfigDict


class AlertSeverityEnum(str, Enum):
    """Alert severity."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatusEnum(str, Enum):
    """Alert status."""

    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class AlertBase(BaseModel):
    """Base alert schema."""

    alert_type: str
    severity: AlertSeverityEnum
    message: str
    risk_score: float = 0.0


class AlertCreate(AlertBase):
    """Schema for creating alert."""

    request_id: UUID
    details: Optional[dict[str, Any]] = None


class AlertUpdate(BaseModel):
    """Schema for updating alert."""

    status: Optional[AlertStatusEnum] = None
    analyst_notes: Optional[str] = None
    risk_score: Optional[float] = None


class AlertListResponse(BaseModel):
    """Schema for listing alerts."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    timestamp: datetime
    alert_type: str
    severity: AlertSeverityEnum
    status: AlertStatusEnum
    risk_score: float


class AlertDetailResponse(BaseModel):
    """Detailed alert response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    timestamp: datetime
    created_at: datetime
    updated_at: datetime
    request_id: UUID
    alert_type: str
    severity: AlertSeverityEnum
    status: AlertStatusEnum
    risk_score: float
    message: str
    details: Optional[dict[str, Any]] = None
    analyst_notes: Optional[str] = None
