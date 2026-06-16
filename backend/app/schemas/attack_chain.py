"""Schemas for attack chains."""

from datetime import datetime
from typing import Optional, List
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class AttackChainStageResponse(BaseModel):
    """Attack chain stage response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    stage: str
    stage_number: int
    first_detected: datetime
    last_detected: datetime
    evidence_count: int
    confidence: float


class AttackChainCreate(BaseModel):
    """Schema for creating attack chain."""

    title: str
    description: Optional[str] = None
    source_entity_fingerprint: str
    severity: str = "medium"


class AttackChainUpdate(BaseModel):
    """Schema for updating attack chain."""

    status: Optional[str] = None
    risk_score: Optional[float] = None
    analyst_comments: Optional[str] = None


class AttackChainListResponse(BaseModel):
    """Attack chain list response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    title: str
    first_seen: datetime
    last_seen: datetime
    severity: str
    risk_score: float
    status: str


class AttackChainDetailResponse(BaseModel):
    """Detailed attack chain response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    title: str
    description: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    source_entity_fingerprint: str
    status: str
    risk_score: float
    confidence: float
    severity: str
    analyst_comments: Optional[str] = None
    stages: List[AttackChainStageResponse] = []
