"""Schemas for audit logs."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class AuditLogResponse(BaseModel):
    """Audit log response."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    action_type: str
    resource_type: str
    resource_id: str
    actor: str
    status: str
    timestamp: datetime
