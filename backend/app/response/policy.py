"""Defensive response policy and audit handling."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Optional

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog, BlockedEntity, EntityRisk, ResponseActionLog, ResponseActionType


PROTECTED_PATH_PREFIXES = ("/api/v1/health", "/health", "/ready", "/readiness", "/live", "/metrics")


class ResponseMode(str, Enum):
    """Configurable response mode."""

    MONITOR_ONLY = "monitor_only"
    ALERT_ONLY = "alert_only"
    TEMPORARY_BLOCK = "temporary_block"
    STRICT = "strict"
    MONITOR = "monitor"
    CREATE_ALERT = "create_alert"
    RATE_LIMIT = "rate_limit"
    TEMP_SESSION_BLOCK = "temporary_session_block"
    TEMP_SOURCE_BLOCK = "temporary_source_fingerprint_block"
    ANALYST_REVIEW = "analyst_review"
    UNBLOCK = "unblock"
    EXPIRE = "automatic_expiration"


MODE_TO_ACTION = {
    ResponseMode.MONITOR_ONLY: ResponseActionType.MONITOR,
    ResponseMode.ALERT_ONLY: ResponseActionType.CREATE_ALERT,
    ResponseMode.TEMPORARY_BLOCK: ResponseActionType.TEMP_BLOCK_SOURCE,
    ResponseMode.STRICT: ResponseActionType.TEMP_BLOCK_SOURCE,
    ResponseMode.MONITOR: ResponseActionType.MONITOR,
    ResponseMode.CREATE_ALERT: ResponseActionType.CREATE_ALERT,
    ResponseMode.RATE_LIMIT: ResponseActionType.RATE_LIMIT,
    ResponseMode.TEMP_SESSION_BLOCK: ResponseActionType.TEMP_BLOCK_SESSION,
    ResponseMode.TEMP_SOURCE_BLOCK: ResponseActionType.TEMP_BLOCK_SOURCE,
    ResponseMode.ANALYST_REVIEW: ResponseActionType.ANALYST_REVIEW,
    ResponseMode.UNBLOCK: ResponseActionType.UNBLOCK,
    ResponseMode.EXPIRE: ResponseActionType.EXPIRE,
}


@dataclass(frozen=True)
class ResponseContext:
    """Safe response decision context."""

    session_fingerprint: str
    source_fingerprint: str
    path: str
    risk_score: float
    request_risk_score: float = 0.0
    session_risk_score: float = 0.0
    entity_risk_score: float = 0.0
    categories: tuple[str, ...] = ()
    source_hint: Optional[str] = None
    severity: str = "low"
    reason: str = "policy evaluation"


@dataclass(frozen=True)
class ResponseDecision:
    """Result of applying a response policy."""

    mode: ResponseMode
    action_taken: bool
    entity_fingerprint: str
    entity_type: str
    reason: str
    expires_at: Optional[datetime] = None
    details: dict[str, object] = field(default_factory=dict)


class DefensiveResponseService:
    """Apply defensive response modes and persist audit trails."""

    def __init__(
        self,
        session: AsyncSession,
        default_mode: ResponseMode = ResponseMode.MONITOR,
        block_minutes: int = 30,
        allow_list: Optional[set[str]] = None,
        block_threshold: float = 80.0,
        critical_override: bool = True,
        block_enabled: bool = False,
    ):
        self.session = session
        self.default_mode = default_mode
        self.block_minutes = block_minutes
        self.allow_list = allow_list or set()
        self.block_threshold = block_threshold
        self.critical_override = critical_override
        self.block_enabled = block_enabled

    async def apply(
        self,
        context: ResponseContext,
        mode: Optional[ResponseMode] = None,
        actor: str = "system",
    ) -> ResponseDecision:
        """Apply a response mode and persist action/audit logs."""
        selected_mode = self._resolve_mode(context, mode or self.default_mode)
        entity_fp, entity_type = self._entity_for_mode(selected_mode, context)

        if (
            self._must_not_block(context, entity_fp)
            or await self.is_allow_listed(entity_fp)
            or await self.is_allow_listed(context.session_fingerprint)
        ) and selected_mode in {
            ResponseMode.RATE_LIMIT,
            ResponseMode.TEMP_SESSION_BLOCK,
            ResponseMode.TEMP_SOURCE_BLOCK,
        }:
            selected_mode = ResponseMode.MONITOR

        expires_at = None
        action_taken = selected_mode not in (ResponseMode.MONITOR, ResponseMode.CREATE_ALERT)
        if selected_mode in (
            ResponseMode.TEMP_SESSION_BLOCK,
            ResponseMode.TEMP_SOURCE_BLOCK,
            ResponseMode.TEMPORARY_BLOCK,
            ResponseMode.STRICT,
        ):
            expires_at = datetime.utcnow() + timedelta(minutes=self.block_minutes)
            self.session.add(
                BlockedEntity(
                    entity_fingerprint=entity_fp,
                    entity_type=entity_type,
                    reason=context.reason,
                    blocked_at=datetime.utcnow(),
                    expires_at=expires_at,
                    is_active=True,
                    extra_metadata={
                        "path": context.path,
                        "risk_score": context.risk_score,
                        "response_mode": selected_mode.value,
                        "default_mode": self.default_mode.value,
                    },
                )
            )
        elif selected_mode == ResponseMode.UNBLOCK:
            await self._unblock(entity_fp)
        elif selected_mode == ResponseMode.EXPIRE:
            expired = await self.expire_blocks(actor=actor)
            return ResponseDecision(
                mode=selected_mode,
                action_taken=expired > 0,
                entity_fingerprint=entity_fp,
                entity_type=entity_type,
                reason=f"expired {expired} blocks",
                details={"expired_count": expired},
            )

        decision = ResponseDecision(
            mode=selected_mode,
            action_taken=action_taken,
            entity_fingerprint=entity_fp,
            entity_type=entity_type,
            reason=context.reason,
            expires_at=expires_at,
            details={
                "path": context.path,
                "risk_score": context.risk_score,
                "request_risk_score": context.request_risk_score or context.risk_score,
                "session_risk_score": context.session_risk_score,
                "entity_risk_score": context.entity_risk_score,
                "categories": list(context.categories),
                "default_mode": self.default_mode.value,
            },
        )
        self._log_response(decision)
        self._log_audit(decision, actor)
        await self.session.commit()
        return decision

    async def expire_blocks(self, actor: str = "system") -> int:
        """Deactivate expired blocks and audit the expiration action."""
        now = datetime.utcnow()
        stmt = select(BlockedEntity).where(
            and_(
                BlockedEntity.is_active.is_(True),
                BlockedEntity.expires_at.isnot(None),
                BlockedEntity.expires_at <= now,
            )
        )
        expired = list((await self.session.execute(stmt)).scalars().all())
        for block in expired:
            block.is_active = False
            decision = ResponseDecision(
                mode=ResponseMode.EXPIRE,
                action_taken=True,
                entity_fingerprint=block.entity_fingerprint,
                entity_type=block.entity_type,
                reason="automatic block expiration",
                details={"block_id": str(block.id)},
            )
            self._log_response(decision)
            self._log_audit(decision, actor)
        await self.session.commit()
        return len(expired)

    async def _unblock(self, entity_fp: str) -> None:
        stmt = select(BlockedEntity).where(
            BlockedEntity.entity_fingerprint == entity_fp,
            BlockedEntity.is_active.is_(True),
        )
        blocks = list((await self.session.execute(stmt)).scalars().all())
        for block in blocks:
            block.is_active = False

    def _entity_for_mode(self, mode: ResponseMode, context: ResponseContext) -> tuple[str, str]:
        if mode == ResponseMode.TEMP_SESSION_BLOCK:
            return context.session_fingerprint, "SESSION"
        return context.source_fingerprint, "SOURCE"

    def _resolve_mode(self, context: ResponseContext, mode: ResponseMode) -> ResponseMode:
        if mode in {ResponseMode.MONITOR, ResponseMode.MONITOR_ONLY}:
            return ResponseMode.MONITOR
        if mode in {ResponseMode.CREATE_ALERT, ResponseMode.ALERT_ONLY}:
            return ResponseMode.CREATE_ALERT
        if mode == ResponseMode.RATE_LIMIT:
            return (
                ResponseMode.RATE_LIMIT
                if self._threshold_reached(context)
                else ResponseMode.CREATE_ALERT
            )
        if mode == ResponseMode.TEMPORARY_BLOCK:
            critical = self.critical_override and context.severity.lower() == "critical"
            if self.block_enabled and (critical or self._threshold_reached(context)):
                return ResponseMode.TEMP_SOURCE_BLOCK
            return ResponseMode.CREATE_ALERT if context.risk_score > 0 else ResponseMode.MONITOR
        if mode == ResponseMode.STRICT:
            critical = self.critical_override and context.severity.lower() == "critical"
            strict_category = any(
                category in {"xss", "sql_injection", "command_injection", "path_traversal"}
                for category in context.categories
            )
            if self.block_enabled and (
                critical or strict_category or self._threshold_reached(context)
            ):
                return ResponseMode.TEMP_SOURCE_BLOCK
            return ResponseMode.CREATE_ALERT if context.risk_score > 0 else ResponseMode.MONITOR
        return mode

    def _threshold_reached(self, context: ResponseContext) -> bool:
        qualified_session_risk = (
            context.session_risk_score
            if context.categories
            or context.severity.lower() in {"medium", "high", "critical"}
            or context.path.startswith(("/login", "/api/login", "/admin"))
            else 0.0
        )
        return (
            max(context.request_risk_score or context.risk_score, qualified_session_risk)
            >= self.block_threshold
        )

    def _must_not_block(self, context: ResponseContext, entity_fp: str) -> bool:
        """Protect system endpoints and explicitly allow-listed entities."""

        path = context.path.lower()

        return (
            any(path.startswith(prefix) for prefix in PROTECTED_PATH_PREFIXES)
            or entity_fp in self.allow_list
            or context.session_fingerprint in self.allow_list
        )

    def _log_response(self, decision: ResponseDecision) -> None:
        self.session.add(
            ResponseActionLog(
                entity_fingerprint=decision.entity_fingerprint,
                entity_type=decision.entity_type,
                action_type=MODE_TO_ACTION[decision.mode],
                status="completed",
                reason=decision.reason,
                details={
                    **decision.details,
                    "mode": decision.mode.value,
                    "action_taken": decision.action_taken,
                    "expires_at": decision.expires_at.isoformat() if decision.expires_at else None,
                },
                timestamp=datetime.utcnow(),
            )
        )

    def _log_audit(self, decision: ResponseDecision, actor: str) -> None:
        self.session.add(
            AuditLog(
                action_type=f"RESPONSE_{decision.mode.value.upper()}",
                resource_type=decision.entity_type,
                resource_id=decision.entity_fingerprint,
                actor=actor,
                status="success",
                details={
                    "reason": decision.reason,
                    "action_taken": decision.action_taken,
                    **decision.details,
                },
                timestamp=datetime.utcnow(),
            )
        )

    async def is_allow_listed(self, entity_fp: str) -> bool:
        """Check configured or persisted allow-list state."""
        if entity_fp in self.allow_list:
            return True
        entity = await self.session.scalar(
            select(EntityRisk).where(
                EntityRisk.entity_fingerprint == entity_fp,
                EntityRisk.is_whitelisted.is_(True),
            )
        )
        return isinstance(entity, EntityRisk)

    async def is_blocked(self, entity_fp: str) -> bool:
        """Check active block state."""
        now = datetime.utcnow()
        count = await self.session.scalar(
            select(BlockedEntity.id).where(
                BlockedEntity.entity_fingerprint == entity_fp,
                BlockedEntity.is_active.is_(True),
                or_(BlockedEntity.expires_at.is_(None), BlockedEntity.expires_at > now),
            )
        )
        return count is not None
