"""Schemas for training runs."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class TrainingRunCreate(BaseModel):
    """Schema for creating training run."""

    model_config = ConfigDict(protected_namespaces=())

    run_name: str
    model_id: UUID
    dataset_size: int
    training_duration_seconds: float


class TrainingRunResponse(BaseModel):
    """Training run response."""

    model_config = ConfigDict(from_attributes=True, protected_namespaces=())

    id: UUID
    run_name: str
    model_id: UUID
    dataset_size: int
    training_duration_seconds: float
    status: str
    created_at: datetime
