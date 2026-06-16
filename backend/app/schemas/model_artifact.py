"""Schemas for ML model artifacts."""

from datetime import datetime
from typing import Optional, List
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class ModelMetricResponse(BaseModel):
    """Model metric response."""

    model_config = ConfigDict(from_attributes=True, protected_namespaces=())

    id: UUID
    metric_name: str
    metric_value: float
    metric_type: str
    dataset_size: int
    recorded_at: datetime


class ModelArtifactCreate(BaseModel):
    """Schema for creating model artifact."""

    model_config = ConfigDict(protected_namespaces=())

    model_name: str
    version: str
    model_type: str
    s3_path: str
    metadata_path: str
    description: Optional[str] = None


class ModelArtifactUpdate(BaseModel):
    """Schema for updating model artifact."""

    status: Optional[str] = None
    is_active: Optional[bool] = None


class ModelArtifactResponse(BaseModel):
    """Model artifact response."""

    model_config = ConfigDict(from_attributes=True, protected_namespaces=())

    id: UUID
    model_name: str
    version: str
    model_type: str
    description: Optional[str] = None
    s3_path: str
    metadata_path: str
    status: str
    is_active: bool
    created_at: datetime


class ModelArtifactDetailResponse(BaseModel):
    """Detailed model artifact response."""

    model_config = ConfigDict(from_attributes=True, protected_namespaces=())

    id: UUID
    model_name: str
    version: str
    model_type: str
    description: Optional[str] = None
    s3_path: str
    metadata_path: str
    status: str
    is_active: bool
    created_at: datetime
    updated_at: datetime
    metrics: List[ModelMetricResponse] = []
