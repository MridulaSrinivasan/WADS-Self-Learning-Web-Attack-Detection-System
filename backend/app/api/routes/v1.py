"""Versioned backend APIs for dashboard, analysis, and administration."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket
from pydantic import BaseModel, Field
from sqlalchemy import asc, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_db, require_admin, require_analyst
from app.core.config import get_settings
from app.core.security import create_access_token, verify_password
from app.detection.rules import default_rules
from app.models import (
    Alert,
    AlertSeverity,
    AlertStatus,
    AnalystFeedback,
    AttackChain,
    AttackChainStage,
    AuditLog,
    BlockedEntity,
    EntityRisk,
    FeedbackLabel,
    HttpRequest,
    HttpResponse,
    ModelArtifact,
    ModelMetric,
    ResponseActionLog,
    SessionProfile,
    SystemSetting,
    TrainingRun,
)
from app.response import DefensiveResponseService, ResponseContext, ResponseMode
from app.websocket.manager import websocket_manager


router = APIRouter(tags=["v1"])


class Page(BaseModel):
    """Paginated response."""

    items: list[dict[str, Any]]
    total: int
    limit: int
    offset: int


class LoginRequest(BaseModel):
    """Login request."""

    username: str = Field(min_length=1)
    password: str = Field(min_length=1)


class TokenResponse(BaseModel):
    """Token response."""

    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int


class AlertAction(BaseModel):
    """Alert mutation payload."""

    analyst: Optional[str] = None
    assignee: Optional[str] = None
    notes: Optional[str] = None


class BlockRequest(BaseModel):
    """Block request payload."""

    entity_fingerprint: str
    entity_type: str = "SOURCE"
    reason: str
    minutes: int = Field(default=30, ge=1, le=43200)


class FeedbackRequest(BaseModel):
    """Analyst feedback payload."""

    alert_id: UUID
    label: str
    analyst_id: str
    comments: Optional[str] = None


class SettingUpdate(BaseModel):
    """System setting update."""

    value: str
    description: Optional[str] = None


class RuleToggle(BaseModel):
    """Detection rule toggle."""

    enabled: bool


RULE_STATE: dict[str, bool] = {rule.rule_id: rule.enabled for rule in default_rules()}


@router.post("/auth/login", response_model=TokenResponse)
async def login(payload: LoginRequest) -> TokenResponse:
    """Authenticate configured analyst/admin user."""
    settings = get_settings()
    admin_username = settings.admin_username
    admin_password_hash = settings.admin_password_hash
    expires_minutes = settings.access_token_expire_minutes
    if not admin_username or not admin_password_hash:
        raise HTTPException(status_code=503, detail={"error": "auth_not_configured"})
    if payload.username != admin_username or not verify_password(
        payload.password,
        admin_password_hash,
    ):
        raise HTTPException(status_code=401, detail={"error": "invalid_credentials"})
    token = create_access_token(
        payload.username,
        "admin",
        settings.secret_key,
        expires_minutes,
    )
    return TokenResponse(access_token=token, expires_in_minutes=expires_minutes)


@router.get("/dashboard/summary")
async def dashboard_summary(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Dashboard summary."""
    return {
        "requests": await _count(db, HttpRequest),
        "alerts_open": await _count_where(db, Alert, Alert.status == AlertStatus.OPEN),
        "attack_chains_active": await _count_where(db, AttackChain, AttackChain.status == "active"),
        "blocked_entities": await _count_where(
            db, BlockedEntity, BlockedEntity.is_active.is_(True)
        ),
        "high_risk_sessions": await _count_where(
            db, SessionProfile, SessionProfile.risk_score >= 70
        ),
    }


@router.get("/traffic/requests", response_model=Page)
async def list_requests(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    method: Optional[str] = None,
    session: Optional[str] = None,
    sort: str = "-timestamp",
    db: AsyncSession = Depends(get_db),
) -> Page:
    """List live traffic requests."""
    filters = []
    if method:
        filters.append(HttpRequest.method == method.upper())
    if session:
        filters.append(HttpRequest.session_id == session)
    return await _page(db, HttpRequest, _safe_request, filters, sort, limit, offset)


@router.get("/traffic/responses", response_model=Page)
async def list_responses(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    status_code: Optional[int] = None,
    sort: str = "-timestamp",
    db: AsyncSession = Depends(get_db),
) -> Page:
    """List traffic responses."""
    filters = [HttpResponse.status_code == status_code] if status_code else []
    return await _page(db, HttpResponse, _safe_response, filters, sort, limit, offset)


@router.get("/alerts", response_model=Page)
async def list_alerts(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    status_filter: Optional[str] = Query(None, alias="status"),
    severity: Optional[str] = None,
    sort: str = "-timestamp",
    db: AsyncSession = Depends(get_db),
) -> Page:
    """List alerts."""
    filters = []
    if status_filter:
        filters.append(Alert.status == _alert_status(status_filter))
    if severity:
        filters.append(Alert.severity == _alert_severity(severity))
    return await _page(db, Alert, _safe_alert, filters, sort, limit, offset)


@router.post("/alerts/{alert_id}/{action}")
async def mutate_alert(
    alert_id: UUID,
    action: str,
    payload: AlertAction,
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_analyst),
) -> dict[str, Any]:
    """Acknowledge, assign, investigate, resolve, or mark false positive."""
    alert = await db.get(Alert, alert_id)
    if not isinstance(alert, Alert):
        raise HTTPException(status_code=404, detail={"error": "alert_not_found"})
    status_map = {
        "acknowledge": AlertStatus.ACKNOWLEDGED,
        "assign": AlertStatus.ACKNOWLEDGED,
        "investigate": AlertStatus.ACKNOWLEDGED,
        "resolve": AlertStatus.CLOSED,
        "false-positive": AlertStatus.CLOSED,
        "false_positive": AlertStatus.CLOSED,
    }
    if action not in status_map:
        raise HTTPException(status_code=400, detail={"error": "invalid_alert_action"})
    alert.status = status_map[action]
    details = dict(alert.details or {})
    details.update({"action": action, "assignee": payload.assignee})
    if action in {"false-positive", "false_positive"}:
        details["false_positive"] = True
    alert.details = details
    alert.analyst_notes = payload.notes or alert.analyst_notes
    _audit(db, f"ALERT_{action.upper().replace('-', '_')}", "alert", str(alert_id), user, details)
    await db.commit()
    await websocket_manager.broadcast("alert_status_changes", _safe_alert(alert))
    return _safe_alert(alert)


@router.get("/sessions", response_model=Page)
async def list_sessions(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    min_risk: Optional[float] = None,
    sort: str = "-last_seen",
    db: AsyncSession = Depends(get_db),
) -> Page:
    filters = [SessionProfile.risk_score >= min_risk] if min_risk is not None else []
    return await _page(db, SessionProfile, _safe_session, filters, sort, limit, offset)


@router.get("/entity-risks", response_model=Page)
async def list_entity_risks(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    entity_type: Optional[str] = None,
    sort: str = "-risk_score",
    db: AsyncSession = Depends(get_db),
) -> Page:
    filters = [EntityRisk.entity_type == entity_type] if entity_type else []
    return await _page(db, EntityRisk, _safe_entity, filters, sort, limit, offset)


@router.get("/attack-chains", response_model=Page)
async def list_attack_chains(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    status_filter: Optional[str] = Query(None, alias="status"),
    sort: str = "-last_seen",
    db: AsyncSession = Depends(get_db),
) -> Page:
    filters = [AttackChain.status == status_filter] if status_filter else []
    return await _page(db, AttackChain, _safe_chain, filters, sort, limit, offset)


@router.get("/attack-chains/{chain_id}")
async def chain_detail(chain_id: UUID, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    chain = await db.get(AttackChain, chain_id)
    if not isinstance(chain, AttackChain):
        raise HTTPException(status_code=404, detail={"error": "chain_not_found"})
    stages = (
        (
            await db.execute(
                select(AttackChainStage)
                .where(AttackChainStage.attack_chain_id == chain_id)
                .order_by(AttackChainStage.stage_number)
            )
        )
        .scalars()
        .all()
    )
    data = _safe_chain(chain)
    data["stages"] = [_safe_stage(stage) for stage in stages]
    return data


@router.get("/blocked-entities", response_model=Page)
async def list_blocks(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    active: Optional[bool] = None,
    sort: str = "-blocked_at",
    db: AsyncSession = Depends(get_db),
) -> Page:
    filters = [BlockedEntity.is_active.is_(active)] if active is not None else []
    return await _page(db, BlockedEntity, _safe_block, filters, sort, limit, offset)


@router.post("/blocked-entities/block")
async def block_entity(
    payload: BlockRequest,
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_analyst),
) -> dict[str, Any]:
    mode = (
        ResponseMode.TEMP_SESSION_BLOCK
        if payload.entity_type.upper() == "SESSION"
        else ResponseMode.TEMP_SOURCE_BLOCK
    )
    service = DefensiveResponseService(db, default_mode=mode, block_minutes=payload.minutes)
    decision = await service.apply(
        ResponseContext(
            session_fingerprint=payload.entity_fingerprint,
            source_fingerprint=payload.entity_fingerprint,
            path="/manual",
            risk_score=100.0,
            reason=payload.reason,
        ),
        actor=str(user.get("sub", "analyst")),
    )
    await websocket_manager.broadcast("blocks", decision.details)
    return {
        "decision": decision.model_dump() if hasattr(decision, "model_dump") else decision.__dict__
    }


@router.post("/blocked-entities/{entity_fingerprint}/unblock")
async def unblock_entity(
    entity_fingerprint: str,
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_analyst),
) -> dict[str, Any]:
    service = DefensiveResponseService(db)
    decision = await service.apply(
        ResponseContext(
            session_fingerprint=entity_fingerprint,
            source_fingerprint=entity_fingerprint,
            path="/manual",
            risk_score=0.0,
            reason="manual unblock",
        ),
        mode=ResponseMode.UNBLOCK,
        actor=str(user.get("sub", "analyst")),
    )
    await websocket_manager.broadcast(
        "blocks", {"entity_fingerprint": entity_fingerprint, "active": False}
    )
    return {"decision": decision.__dict__}


@router.get("/detection-rules")
async def list_rules() -> list[dict[str, Any]]:
    return [
        {
            "rule_id": rule.rule_id,
            "category": rule.category,
            "severity": rule.severity,
            "confidence": rule.confidence,
            "enabled": RULE_STATE.get(rule.rule_id, rule.enabled),
            "owasp": rule.owasp,
            "mitre": rule.mitre,
        }
        for rule in default_rules()
    ]


@router.post("/detection-rules/{rule_id}/enabled")
async def set_rule_enabled(
    rule_id: str,
    payload: RuleToggle,
    user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    if rule_id not in RULE_STATE:
        raise HTTPException(status_code=404, detail={"error": "rule_not_found"})
    RULE_STATE[rule_id] = payload.enabled
    return {"rule_id": rule_id, "enabled": payload.enabled, "updated_by": user.get("sub")}


@router.get("/models", response_model=Page)
async def list_models(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    active: Optional[bool] = None,
    db: AsyncSession = Depends(get_db),
) -> Page:
    filters = [ModelArtifact.is_active.is_(active)] if active is not None else []
    return await _page(db, ModelArtifact, _safe_model, filters, "-created_at", limit, offset)


@router.get("/models/{model_id}/metrics", response_model=Page)
async def model_metrics(
    model_id: UUID,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> Page:
    return await _page(
        db,
        ModelMetric,
        _safe_metric,
        [ModelMetric.model_id == model_id],
        "-recorded_at",
        limit,
        offset,
    )


@router.get("/training-runs", response_model=Page)
async def training_runs(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> Page:
    return await _page(db, TrainingRun, _safe_training_run, [], "-created_at", limit, offset)


@router.post("/analyst-feedback")
async def create_feedback(
    payload: FeedbackRequest,
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_analyst),
) -> dict[str, Any]:
    feedback = AnalystFeedback(
        alert_id=payload.alert_id,
        label=_feedback_label(payload.label),
        analyst_id=payload.analyst_id,
        comments=payload.comments,
        used_in_training=False,
        extra_metadata={},
    )
    db.add(feedback)
    _audit(db, "ANALYST_FEEDBACK", "alert", str(payload.alert_id), user, {"label": payload.label})
    await db.commit()
    await db.refresh(feedback)
    return {"id": str(feedback.id), "label": payload.label}


@router.get("/response-actions", response_model=Page)
async def response_actions(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> Page:
    return await _page(
        db, ResponseActionLog, _safe_response_action, [], "-timestamp", limit, offset
    )


@router.get("/audit-logs", response_model=Page)
async def audit_logs(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    action_type: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
) -> Page:
    filters = [AuditLog.action_type == action_type] if action_type else []
    return await _page(db, AuditLog, _safe_audit, filters, "-timestamp", limit, offset)


@router.get("/settings", response_model=Page)
async def list_settings(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> Page:
    return await _page(db, SystemSetting, _safe_setting, [], "key", limit, offset)


@router.put("/settings/{key}")
async def update_setting(
    key: str,
    payload: SettingUpdate,
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    setting = await db.scalar(select(SystemSetting).where(SystemSetting.key == key))
    if not isinstance(setting, SystemSetting):
        setting = SystemSetting(
            key=key, value=payload.value, description=payload.description, extra_metadata={}
        )
        db.add(setting)
    else:
        setting.value = payload.value
        setting.description = payload.description or setting.description
    _audit(db, "SETTING_UPDATE", "setting", key, user, {"key": key})
    await db.commit()
    await db.refresh(setting)
    return _safe_setting(setting)


@router.get("/health")
async def health_v1() -> dict[str, Any]:
    settings = get_settings()
    return {
        "status": "healthy",
        "version": settings.app_version,
        "timestamp": datetime.utcnow().isoformat(),
    }


@router.get("/ready")
async def ready_v1(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    await db.execute(select(1))
    return {"ready": True, "database_ready": True, "timestamp": datetime.utcnow().isoformat()}


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    await websocket_manager.handle_client(websocket)


async def _page(
    db: AsyncSession,
    model: type[Any],
    serializer: Any,
    filters: list[Any],
    sort: str,
    limit: int,
    offset: int,
) -> Page:
    column_name = sort[1:] if sort.startswith("-") else sort
    column = getattr(model, column_name, getattr(model, "created_at", None))
    if column is None:
        raise HTTPException(status_code=400, detail={"error": "invalid_sort"})
    order: Any = desc(column) if sort.startswith("-") else asc(column)
    stmt = select(model)
    count_stmt = select(func.count(model.id))
    for condition in filters:
        stmt = stmt.where(condition)
        count_stmt = count_stmt.where(condition)
    rows = (await db.execute(stmt.order_by(order).offset(offset).limit(limit))).scalars().all()
    total = await db.scalar(count_stmt)
    return Page(
        items=[serializer(row) for row in rows], total=int(total or 0), limit=limit, offset=offset
    )


async def _count(db: AsyncSession, model: type[Any]) -> int:
    return int(await db.scalar(select(func.count(model.id))) or 0)


async def _count_where(db: AsyncSession, model: type[Any], condition: Any) -> int:
    return int(await db.scalar(select(func.count(model.id)).where(condition)) or 0)


def _audit(
    db: AsyncSession,
    action_type: str,
    resource_type: str,
    resource_id: str,
    user: dict[str, Any],
    details: dict[str, Any],
) -> None:
    db.add(
        AuditLog(
            action_type=action_type,
            resource_type=resource_type,
            resource_id=resource_id,
            actor=str(user.get("sub", "unknown")),
            status="success",
            details=details,
            timestamp=datetime.utcnow(),
        )
    )


def _safe_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    safe = dict(metadata or {})
    for key in ("request_body", "response_body", "authorization", "cookie", "token", "password"):
        safe.pop(key, None)
    return safe


def _safe_request(row: HttpRequest) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "session_id": row.session_id,
        "method": row.method,
        "path": row.path,
        "url": row.url.split("?", 1)[0],
        "source_ip_fingerprint": row.source_ip_fingerprint,
        "user_agent_fingerprint": row.user_agent_fingerprint,
        "risk_score": row.risk_score,
        "is_blocked": row.is_blocked,
        "timestamp": row.timestamp.isoformat(),
        "metadata": _safe_metadata(row.extra_metadata),
    }


def _safe_response(row: HttpResponse) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "request_id": str(row.request_id),
        "status_code": row.status_code,
        "timestamp": row.timestamp.isoformat(),
        "metadata": _safe_metadata(row.extra_metadata),
    }


def _safe_alert(row: Alert) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "request_id": str(row.request_id),
        "alert_type": row.alert_type,
        "severity": row.severity.value,
        "status": row.status.value,
        "risk_score": row.risk_score,
        "summary": row.summary,
        "details": _safe_metadata(row.details),
        "analyst_notes": row.analyst_notes,
        "timestamp": row.timestamp.isoformat(),
    }


def _safe_session(row: SessionProfile) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "session_id_fingerprint": row.session_id_fingerprint,
        "request_count": row.request_count,
        "error_count": row.error_count,
        "anomaly_score": row.anomaly_score,
        "risk_score": row.risk_score,
        "is_blocked": row.is_blocked,
        "first_seen": row.first_seen.isoformat(),
        "last_seen": row.last_seen.isoformat(),
    }


def _safe_entity(row: EntityRisk) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "entity_fingerprint": row.entity_fingerprint,
        "entity_type": row.entity_type,
        "risk_score": row.risk_score,
        "is_whitelisted": row.is_whitelisted,
        "is_blacklisted": row.is_blacklisted,
        "first_seen": row.first_seen.isoformat(),
        "last_seen": row.last_seen.isoformat(),
    }


def _safe_chain(row: AttackChain) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "title": row.title,
        "source_entity_fingerprint": row.source_entity_fingerprint,
        "status": row.status,
        "risk_score": row.risk_score,
        "confidence": row.confidence,
        "severity": row.severity,
        "first_seen": row.first_seen.isoformat(),
        "last_seen": row.last_seen.isoformat(),
        "metadata": _safe_metadata(row.extra_metadata),
    }


def _safe_stage(row: AttackChainStage) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "stage": row.stage,
        "stage_number": row.stage_number,
        "first_detected": row.first_detected.isoformat(),
        "last_detected": row.last_detected.isoformat(),
        "evidence_count": row.evidence_count,
        "confidence": row.confidence,
        "metadata": _safe_metadata(row.extra_metadata),
    }


def _safe_block(row: BlockedEntity) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "entity_fingerprint": row.entity_fingerprint,
        "entity_type": row.entity_type,
        "reason": row.reason,
        "blocked_at": row.blocked_at.isoformat(),
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "is_active": row.is_active,
    }


def _safe_model(row: ModelArtifact) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "model_name": row.model_name,
        "version": row.version,
        "model_type": row.model_type,
        "status": row.status.value,
        "is_active": row.is_active,
        "metadata_path": row.metadata_path,
        "created_at": row.created_at.isoformat(),
    }


def _safe_metric(row: ModelMetric) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "model_id": str(row.model_id),
        "metric_name": row.metric_name,
        "metric_value": row.metric_value,
        "metric_type": row.metric_type,
        "dataset_size": row.dataset_size,
        "recorded_at": row.recorded_at.isoformat(),
    }


def _safe_training_run(row: TrainingRun) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "run_name": row.run_name,
        "model_id": str(row.model_id),
        "dataset_size": row.dataset_size,
        "training_duration_seconds": row.training_duration_seconds,
        "status": row.status,
        "metrics": row.metrics,
        "created_at": row.created_at.isoformat(),
    }


def _safe_response_action(row: ResponseActionLog) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "entity_fingerprint": row.entity_fingerprint,
        "entity_type": row.entity_type,
        "action_type": row.action_type.value,
        "status": row.status,
        "reason": row.reason,
        "details": _safe_metadata(row.details),
        "timestamp": row.timestamp.isoformat(),
    }


def _safe_audit(row: AuditLog) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "action_type": row.action_type,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "actor": row.actor,
        "status": row.status,
        "details": _safe_metadata(row.details),
        "timestamp": row.timestamp.isoformat(),
    }


def _safe_setting(row: SystemSetting) -> dict[str, Any]:
    return {"id": str(row.id), "key": row.key, "value": row.value, "description": row.description}


def _alert_status(value: str) -> AlertStatus:
    mapping = {
        "open": AlertStatus.OPEN,
        "new": AlertStatus.OPEN,
        "acknowledged": AlertStatus.ACKNOWLEDGED,
        "closed": AlertStatus.CLOSED,
        "resolved": AlertStatus.CLOSED,
        "false_positive": AlertStatus.CLOSED,
    }
    if value.lower() not in mapping:
        raise HTTPException(status_code=400, detail={"error": "invalid_alert_status"})
    return mapping[value.lower()]


def _alert_severity(value: str) -> AlertSeverity:
    try:
        return AlertSeverity[value.upper()]
    except KeyError as exc:
        raise HTTPException(status_code=400, detail={"error": "invalid_alert_severity"}) from exc


def _feedback_label(value: str) -> FeedbackLabel:
    mapping = {
        "true_positive": FeedbackLabel.TRUE_POSITIVE,
        "false_positive": FeedbackLabel.FALSE_POSITIVE,
        "uncertain": FeedbackLabel.UNCERTAIN,
    }
    normalized = value.lower().replace("-", "_")
    if normalized not in mapping:
        raise HTTPException(status_code=400, detail={"error": "invalid_feedback_label"})
    return mapping[normalized]
