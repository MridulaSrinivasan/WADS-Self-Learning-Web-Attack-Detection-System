"""Service layer for audit logging."""

from datetime import datetime
from typing import Optional, Any, Dict

from sqlalchemy.ext.asyncio import AsyncSession

from ..models import AuditLog


class AuditService:
    """Service for audit trail logging."""

    def __init__(self, session: AsyncSession):
        self.session = session

    async def log_action(
        self,
        action_type: str,
        resource_type: str,
        resource_id: str,
        actor: str,
        details: Optional[Dict[str, Any]] = None,
        status: str = "success",
    ) -> AuditLog:
        """Log an audit action."""
        try:
            audit_entry = AuditLog(
                action_type=action_type,
                resource_type=resource_type,
                resource_id=resource_id,
                actor=actor,
                status=status,
                details=details or {},
                timestamp=datetime.utcnow(),
            )
            self.session.add(audit_entry)
            await self.session.flush()
            await self.session.commit()
            return audit_entry
        except Exception:
            await self.session.rollback()
            raise

    async def log_block(
        self,
        entity_fp: str,
        entity_type: str,
        reason: str,
        actor: str,
    ) -> AuditLog:
        """Log entity block action."""
        return await self.log_action(
            action_type="BLOCK",
            resource_type=entity_type,
            resource_id=entity_fp,
            actor=actor,
            details={"reason": reason},
        )

    async def log_unblock(
        self,
        entity_fp: str,
        entity_type: str,
        actor: str,
    ) -> AuditLog:
        """Log entity unblock action."""
        return await self.log_action(
            action_type="UNBLOCK",
            resource_type=entity_type,
            resource_id=entity_fp,
            actor=actor,
        )

    async def log_model_promotion(
        self,
        model_id: str,
        model_name: str,
        actor: str,
    ) -> AuditLog:
        """Log model promotion action."""
        return await self.log_action(
            action_type="MODEL_PROMOTE",
            resource_type="model",
            resource_id=model_id,
            actor=actor,
            details={"model_name": model_name},
        )

    async def log_alert_close(
        self,
        alert_id: str,
        reason: str,
        actor: str,
    ) -> AuditLog:
        """Log alert closure."""
        return await self.log_action(
            action_type="ALERT_CLOSE",
            resource_type="alert",
            resource_id=alert_id,
            actor=actor,
            details={"reason": reason},
        )
