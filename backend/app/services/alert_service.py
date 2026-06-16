"""Service layer for alerts."""

from typing import Optional, List
from uuid import UUID
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, AlertStatus, AlertSeverity
from ..repositories.alert import AlertRepository


class AlertService:
    """Service for alert management."""

    def __init__(self, session: AsyncSession):
        self.session = session
        self.repository = AlertRepository(session)

    async def create_alert(
        self,
        request_id: UUID,
        alert_type: str,
        severity: AlertSeverity,
        risk_score: float,
        summary: str,
        details: Optional[dict] = None,
    ) -> Alert:
        """Create and persist an alert."""
        try:
            alert = Alert(
                request_id=request_id,
                alert_type=alert_type,
                severity=severity,
                status=AlertStatus.OPEN,
                risk_score=risk_score,
                summary=summary,
                details=details or {},
            )
            self.session.add(alert)
            await self.session.flush()
            await self.session.commit()
            return alert
        except Exception:
            await self.session.rollback()
            raise

    async def get_alert(self, alert_id: UUID) -> Optional[Alert]:
        """Get an alert by ID."""
        return await self.repository.get(alert_id)

    async def update_status(
        self,
        alert_id: UUID,
        status: AlertStatus,
        analyst_notes: Optional[str] = None,
    ) -> Optional[Alert]:
        """Update alert status with transaction handling."""
        try:
            updates: dict = {"status": status}
            if analyst_notes:
                updates["analyst_notes"] = analyst_notes

            alert = await self.repository.update(alert_id, updates)
            if alert:
                await self.session.commit()
            return alert
        except Exception:
            await self.session.rollback()
            raise

    async def get_open_alerts(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> List[Alert]:
        """Get open alerts."""
        return await self.repository.get_by_status(AlertStatus.OPEN, skip, limit)

    async def get_critical_alerts(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> List[Alert]:
        """Get critical and high severity alerts."""
        return await self.repository.get_critical_and_high(skip, limit)

    async def count_open_alerts(self) -> int:
        """Count open alerts."""
        return await self.repository.count_by_status(AlertStatus.OPEN)

    async def close_alert(self, alert_id: UUID, reason: str = "Resolved") -> Optional[Alert]:
        """Close an alert."""
        return await self.update_status(alert_id, AlertStatus.CLOSED, reason)

    async def acknowledge_alert(self, alert_id: UUID) -> Optional[Alert]:
        """Acknowledge an alert."""
        return await self.update_status(alert_id, AlertStatus.ACKNOWLEDGED)
