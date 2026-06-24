"""Versioned backend APIs for dashboard, analysis, and administration."""

from __future__ import annotations

from datetime import datetime, time, timedelta, timezone
from typing import Any, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket
from pydantic import BaseModel, Field
from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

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
    ModelStatus,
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


class ChainAction(BaseModel):
    """Attack-chain mutation payload."""

    status: Optional[str] = None
    notes: Optional[str] = None


RULE_STATE: dict[str, bool] = {rule.rule_id: rule.enabled for rule in default_rules()}
DEFAULT_SETTINGS: dict[str, tuple[str, str, str]] = {
    "response_mode": ("monitor_only", "enum", "Response mode"),
    "block_enabled": ("false", "bool", "Enable automatic blocking"),
    "ml_enabled": ("true", "bool", "Enable ML-assisted classification"),
    "rule_weight": ("40", "float", "Rule detection weight"),
    "behavior_weight": ("30", "float", "Behavior detection weight"),
    "ml_weight": ("30", "float", "ML prediction weight"),
    "normal_request_risk_cap": ("25", "float", "Maximum request risk for normal traffic"),
    "ml_attack_probability_threshold": ("0.65", "probability", "ML attack probability threshold"),
    "auto_block_threshold": ("80", "float", "Risk score required before automatic blocking"),
    "block_threshold": ("80", "float", "Risk score required before blocking"),
    "critical_override": ("true", "bool", "Allow critical detections to override threshold"),
    "temporary_block_minutes": ("30", "int", "Temporary block duration"),
    "dashboard_refresh_seconds": ("10", "int", "Dashboard auto refresh interval"),
    "dashboard_page_size": ("100", "int", "Default live table page size"),
    "dashboard_show_low_risk": ("true", "bool", "Show low-risk normal traffic"),
    "dashboard_theme": ("dark", "theme", "Dashboard theme"),
    "risk_low_threshold": ("29", "int", "Low risk threshold"),
    "risk_medium_threshold": ("59", "int", "Medium risk threshold"),
    "risk_high_threshold": ("79", "int", "High risk threshold"),
    "rate_limit_per_minute": ("120", "int", "Rate limit threshold"),
    "correlation_window_minutes": ("30", "int", "Attack-chain correlation window"),
    "brute_force_threshold": ("5", "int", "Failed-auth brute-force threshold"),
    "enumeration_threshold": ("20", "int", "Endpoint enumeration threshold"),
    "retention_days": ("30", "int", "Telemetry retention period"),
    "websocket_enabled": ("true", "bool", "Publish dashboard WebSocket events"),
    "demo_data_visible": ("true", "bool", "Show demo seed records"),
}
RESPONSE_MODES = {"monitor_only", "alert_only", "rate_limit", "temporary_block", "strict"}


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
    source: Optional[str] = None,
    path_search: Optional[str] = None,
    status_code: Optional[int] = None,
    decision: Optional[str] = None,
    category: Optional[str] = None,
    min_risk: Optional[float] = None,
    max_risk: Optional[float] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    origin: Optional[str] = None,
    sort: str = "-timestamp",
    db: AsyncSession = Depends(get_db),
) -> Page:
    """List live traffic requests."""
    filters = []
    if method:
        filters.append(HttpRequest.method == method.upper())
    if session:
        filters.append(HttpRequest.session_id.ilike(f"%{session}%"))
    if source:
        filters.append(HttpRequest.source_ip_fingerprint.ilike(f"%{source}%"))
    if path_search:
        filters.append(HttpRequest.path.ilike(f"%{path_search}%"))
    if status_code is not None:
        filters.append(
            or_(
                HttpRequest.extra_metadata["response_status"].as_integer() == status_code,
                HttpRequest.responses.any(HttpResponse.status_code == status_code),
            )
        )
    if decision:
        normalized = decision.lower()
        if normalized == "blocked":
            filters.append(HttpRequest.is_blocked.is_(True))
        elif normalized == "allowed":
            filters.append(HttpRequest.is_blocked.is_(False))
    if category:
        filters.append(HttpRequest.extra_metadata["category"].as_string().ilike(f"%{category}%"))
    if min_risk is not None:
        filters.append(HttpRequest.risk_score >= min_risk)
    if max_risk is not None:
        filters.append(HttpRequest.risk_score <= max_risk)
    start = _parse_date_start(date_from)
    end = _parse_date_end(date_to)
    if start:
        filters.append(HttpRequest.timestamp >= start)
    if end:
        filters.append(HttpRequest.timestamp <= end)
    if origin:
        if origin == "demo_seed":
            filters.append(HttpRequest.extra_metadata["demo"].as_boolean().is_(True))
        else:
            filters.append(HttpRequest.extra_metadata["record_origin"].as_string() == origin)
    return await _page(
        db,
        HttpRequest,
        _safe_request,
        filters,
        sort,
        limit,
        offset,
        options=[selectinload(HttpRequest.responses)],
    )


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
    category: Optional[str] = None,
    search: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    sort: str = "-timestamp",
    db: AsyncSession = Depends(get_db),
) -> Page:
    """List alerts."""
    filters = []
    if status_filter:
        filters.append(Alert.status == _alert_status(status_filter))
    if severity:
        filters.append(Alert.severity == _alert_severity(severity))
    if category:
        filters.append(Alert.alert_type.ilike(f"%{category}%"))
    if search:
        filters.append(Alert.summary.ilike(f"%{search}%"))
    start = _parse_date_start(date_from)
    end = _parse_date_end(date_to)
    if start:
        filters.append(Alert.timestamp >= start)
    if end:
        filters.append(Alert.timestamp <= end)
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


@router.post("/entity-risks/{entity_fingerprint}/allow-list")
async def allow_list_entity(
    entity_fingerprint: str,
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_analyst),
) -> dict[str, Any]:
    entity = await db.scalar(
        select(EntityRisk).where(EntityRisk.entity_fingerprint == entity_fingerprint)
    )
    now = datetime.utcnow()
    if not isinstance(entity, EntityRisk):
        entity = EntityRisk(
            entity_fingerprint=entity_fingerprint,
            entity_type="SOURCE",
            risk_score=0.0,
            is_whitelisted=True,
            is_blacklisted=False,
            first_seen=now,
            last_seen=now,
            extra_metadata={},
        )
        db.add(entity)
    else:
        entity.is_whitelisted = True
        entity.is_blacklisted = False
        entity.last_seen = now
    _audit(db, "ENTITY_ALLOW_LIST", "entity", entity_fingerprint, user, {})
    await db.commit()
    await db.refresh(entity)
    await websocket_manager.broadcast("block_updated", _safe_entity(entity))
    return _safe_entity(entity)


@router.post("/entity-risks/{entity_fingerprint}/remove-allow-list")
async def remove_allow_list_entity(
    entity_fingerprint: str,
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_analyst),
) -> dict[str, Any]:
    entity = await db.scalar(
        select(EntityRisk).where(EntityRisk.entity_fingerprint == entity_fingerprint)
    )
    if not isinstance(entity, EntityRisk):
        raise HTTPException(status_code=404, detail={"error": "entity_not_found"})
    entity.is_whitelisted = False
    entity.last_seen = datetime.utcnow()
    _audit(db, "ENTITY_REMOVE_ALLOW_LIST", "entity", entity_fingerprint, user, {})
    await db.commit()
    await db.refresh(entity)
    await websocket_manager.broadcast("block_updated", _safe_entity(entity))
    return _safe_entity(entity)


@router.get("/attack-chains", response_model=Page)
async def list_attack_chains(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    status_filter: Optional[str] = Query(None, alias="status"),
    severity: Optional[str] = None,
    source: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    sort: str = "-last_seen",
    db: AsyncSession = Depends(get_db),
) -> Page:
    filters = [AttackChain.status == status_filter] if status_filter else []
    if severity:
        filters.append(AttackChain.severity == severity)
    if source:
        filters.append(AttackChain.source_entity_fingerprint.ilike(f"%{source}%"))
    start = _parse_date_start(date_from)
    end = _parse_date_end(date_to)
    if start:
        filters.append(AttackChain.last_seen >= start)
    if end:
        filters.append(AttackChain.last_seen <= end)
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


@router.post("/attack-chains/{chain_id}")
async def mutate_chain(
    chain_id: UUID,
    payload: ChainAction,
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_analyst),
) -> dict[str, Any]:
    chain = await db.get(AttackChain, chain_id)
    if not isinstance(chain, AttackChain):
        raise HTTPException(status_code=404, detail={"error": "chain_not_found"})
    if payload.status:
        if payload.status not in {"active", "investigating", "closed"}:
            raise HTTPException(status_code=400, detail={"error": "invalid_chain_status"})
        chain.status = payload.status
    metadata = dict(chain.extra_metadata or {})
    if payload.notes:
        metadata["analyst_notes"] = payload.notes
    chain.extra_metadata = metadata
    chain.last_seen = datetime.utcnow()
    _audit(db, "ATTACK_CHAIN_UPDATE", "attack_chain", str(chain_id), user, metadata)
    await db.commit()
    await db.refresh(chain)
    data = _safe_chain(chain)
    await websocket_manager.broadcast("attack_chain_updated", data)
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


@router.post("/models/{model_id}/activate")
async def activate_model(
    model_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    model = await db.get(ModelArtifact, model_id)
    if not isinstance(model, ModelArtifact):
        raise HTTPException(status_code=404, detail={"error": "model_not_found"})
    metric_count = await db.scalar(
        select(func.count(ModelMetric.id)).where(ModelMetric.model_id == model_id)
    )
    training_count = await db.scalar(
        select(func.count(TrainingRun.id)).where(TrainingRun.model_id == model_id)
    )
    if not metric_count or not training_count or (model.extra_metadata or {}).get("demo_seed"):
        raise HTTPException(status_code=409, detail={"error": "real_trained_model_required"})
    metric_rows = (
        (await db.execute(select(ModelMetric).where(ModelMetric.model_id == model_id)))
        .scalars()
        .all()
    )
    metric_values = {item.metric_name: item.metric_value for item in metric_rows}
    settings = get_settings()
    macro_f1 = metric_values.get("macro_f1", metric_values.get("f1"))
    false_positive_rate = metric_values.get("fpr")
    if (
        macro_f1 is None
        or false_positive_rate is None
        or macro_f1 < settings.minimum_model_macro_f1
        or false_positive_rate > settings.maximum_model_false_positive_rate
    ):
        raise HTTPException(status_code=409, detail={"error": "model_quality_threshold_failed"})
    active_models = (
        (
            await db.execute(
                select(ModelArtifact).where(
                    ModelArtifact.is_active.is_(True),
                    ModelArtifact.model_name == model.model_name,
                    ModelArtifact.id != model_id,
                )
            )
        )
        .scalars()
        .all()
    )
    for active in active_models:
        active.is_active = False
        active.status = ModelStatus.ARCHIVED
    model.is_active = True
    model.status = ModelStatus.ACTIVE
    model.updated_at = datetime.utcnow()
    _audit(db, "MODEL_ACTIVATE", "model", str(model_id), user, {})
    await db.commit()
    await db.refresh(model)
    await websocket_manager.broadcast("model_status", _safe_model(model))
    return _safe_model(model)


@router.post("/models/{model_id}/rollback")
async def rollback_model(
    model_id: UUID,
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    model = await db.get(ModelArtifact, model_id)
    if not isinstance(model, ModelArtifact):
        raise HTTPException(status_code=404, detail={"error": "model_not_found"})
    archived = (
        (
            await db.execute(
                select(ModelArtifact)
                .where(
                    ModelArtifact.status == ModelStatus.ARCHIVED,
                    ModelArtifact.id != model_id,
                    ModelArtifact.model_name == model.model_name,
                )
                .order_by(ModelArtifact.updated_at.desc())
                .limit(1)
            )
        )
        .scalars()
        .first()
    )
    if archived is None:
        raise HTTPException(status_code=409, detail={"error": "rollback_target_unavailable"})
    model.is_active = False
    model.status = ModelStatus.ARCHIVED
    model.updated_at = datetime.utcnow()
    archived.is_active = True
    archived.status = ModelStatus.ACTIVE
    archived.updated_at = datetime.utcnow()
    _audit(db, "MODEL_ROLLBACK", "model", str(archived.id), user, {"from": str(model_id)})
    await db.commit()
    await db.refresh(model)
    await websocket_manager.broadcast("model_status", _safe_model(archived))
    return _safe_model(archived)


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
    alert = await db.get(Alert, payload.alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail={"error": "alert_not_found"})
    request = await db.get(HttpRequest, alert.request_id)
    request_metadata = dict(request.extra_metadata or {}) if request is not None else {}
    prediction = request_metadata.get("ml_prediction")
    prediction = prediction if isinstance(prediction, dict) else {}
    feedback = AnalystFeedback(
        alert_id=payload.alert_id,
        label=_feedback_label(payload.label),
        analyst_id=payload.analyst_id,
        comments=_safe_feedback_comment(payload.comments),
        used_in_training=False,
        extra_metadata={
            "analyst_label": payload.label.lower().replace("-", "_"),
            "model_version": prediction.get("model_version"),
            "feature_snapshot": request_metadata.get("ml_feature_snapshot"),
        },
    )
    db.add(feedback)
    _audit(db, "ANALYST_FEEDBACK", "alert", str(payload.alert_id), user, {"label": payload.label})
    await db.commit()
    await db.refresh(feedback)
    return {"id": str(feedback.id), "label": payload.label}


def _safe_feedback_comment(value: Optional[str]) -> Optional[str]:
    """Bound and redact free-form feedback before persistence."""
    if value is None:
        return None
    import re

    return re.sub(
        r"(?i)(password|passwd|pwd|token|authorization|cookie)\s*[:=]\s*[^\s,;]+",
        r"\1=[REDACTED]",
        value,
    )[:500]


@router.get("/response-actions", response_model=Page)
async def response_actions(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    action_type: Optional[str] = None,
    status: Optional[str] = None,
    entity: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
) -> Page:
    filters = []
    if action_type:
        filters.append(ResponseActionLog.action_type == action_type)
    if status:
        filters.append(ResponseActionLog.status.ilike(f"%{status}%"))
    if entity:
        filters.append(ResponseActionLog.entity_fingerprint.ilike(f"%{entity}%"))
    start = _parse_date_start(date_from)
    end = _parse_date_end(date_to)
    if start:
        filters.append(ResponseActionLog.timestamp >= start)
    if end:
        filters.append(ResponseActionLog.timestamp <= end)
    return await _page(
        db, ResponseActionLog, _safe_response_action, filters, "-timestamp", limit, offset
    )


@router.get("/audit-logs", response_model=Page)
async def audit_logs(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    action_type: Optional[str] = None,
    status: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
) -> Page:
    filters = [AuditLog.action_type == action_type] if action_type else []
    if status:
        filters.append(AuditLog.status.ilike(f"%{status}%"))
    start = _parse_date_start(date_from)
    end = _parse_date_end(date_to)
    if start:
        filters.append(AuditLog.timestamp >= start)
    if end:
        filters.append(AuditLog.timestamp <= end)
    return await _page(db, AuditLog, _safe_audit, filters, "-timestamp", limit, offset)


@router.get("/settings", response_model=Page)
async def list_settings(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> Page:
    await _ensure_default_settings(db)
    return await _page(db, SystemSetting, _safe_setting, [], "key", limit, offset)


@router.put("/settings/{key}")
async def update_setting(
    key: str,
    payload: SettingUpdate,
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    if key not in DEFAULT_SETTINGS:
        raise HTTPException(status_code=400, detail={"error": "unsupported_setting"})
    _validate_setting_value(key, payload.value)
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
    await websocket_manager.broadcast("settings_updated", _safe_setting(setting))
    return _safe_setting(setting)


@router.post("/settings/reset-defaults")
async def reset_settings(
    db: AsyncSession = Depends(get_db),
    user: dict[str, Any] = Depends(require_admin),
) -> dict[str, Any]:
    for key, (value, _, description) in DEFAULT_SETTINGS.items():
        setting = await db.scalar(select(SystemSetting).where(SystemSetting.key == key))
        if isinstance(setting, SystemSetting):
            setting.value = value
            setting.description = description
            setting.updated_at = datetime.utcnow()
        else:
            db.add(
                SystemSetting(
                    key=key,
                    value=value,
                    description=description,
                    extra_metadata={"managed": True},
                )
            )
    _audit(db, "SETTING_RESET_DEFAULTS", "setting", "defaults", user, {})
    await db.commit()
    await websocket_manager.broadcast("settings_updated", {"reset": True})
    return {"status": "reset", "count": len(DEFAULT_SETTINGS)}


@router.get("/health")
async def health_v1() -> dict[str, Any]:
    settings = get_settings()
    return {
        "status": "healthy",
        "version": settings.app_version,
        "timestamp": _iso_utc(datetime.utcnow()),
    }


@router.get("/ready")
async def ready_v1(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    await db.execute(select(1))
    return {"ready": True, "database_ready": True, "timestamp": _iso_utc(datetime.utcnow())}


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
    options: Optional[list[Any]] = None,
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
    if options:
        stmt = stmt.options(*options)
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
    metadata = _safe_metadata(row.extra_metadata)
    response_status = metadata.get("response_status")
    if response_status is None:
        try:
            if row.responses:
                response_status = row.responses[-1].status_code
        except Exception:
            response_status = None
    return {
        "id": str(row.id),
        "session_id": row.session_id,
        "method": row.method,
        "path": row.path,
        "url": row.url.split("?", 1)[0],
        "response_status": response_status,
        "status_label": response_status if response_status is not None else "connection error",
        "record_origin": metadata.get(
            "record_origin", "demo_seed" if metadata.get("demo") is True else "live"
        ),
        "decision": metadata.get("decision", "blocked" if row.is_blocked else "allowed"),
        "source_ip_fingerprint": row.source_ip_fingerprint,
        "user_agent_fingerprint": row.user_agent_fingerprint,
        "risk_score": row.risk_score,
        "legacy_risk_score": row.risk_score,
        "request_risk_score": metadata.get("request_risk_score"),
        "session_risk_score": metadata.get("session_risk_score", 0.0),
        "entity_risk_score": metadata.get("entity_risk_score", 0.0),
        "is_blocked": row.is_blocked,
        "timestamp": _iso_utc(row.timestamp),
        "metadata": metadata,
    }


def _safe_response(row: HttpResponse) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "request_id": str(row.request_id),
        "status_code": row.status_code,
        "timestamp": _iso_utc(row.timestamp),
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
        "timestamp": _iso_utc(row.timestamp),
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
        "first_seen": _iso_utc(row.first_seen),
        "last_seen": _iso_utc(row.last_seen),
    }


def _safe_entity(row: EntityRisk) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "entity_fingerprint": row.entity_fingerprint,
        "entity_type": row.entity_type,
        "risk_score": row.risk_score,
        "is_whitelisted": row.is_whitelisted,
        "is_blacklisted": row.is_blacklisted,
        "first_seen": _iso_utc(row.first_seen),
        "last_seen": _iso_utc(row.last_seen),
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
        "first_seen": _iso_utc(row.first_seen),
        "last_seen": _iso_utc(row.last_seen),
        "metadata": _safe_metadata(row.extra_metadata),
    }


def _safe_stage(row: AttackChainStage) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "stage": row.stage,
        "stage_number": row.stage_number,
        "first_detected": _iso_utc(row.first_detected),
        "last_detected": _iso_utc(row.last_detected),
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
        "blocked_at": _iso_utc(row.blocked_at),
        "expires_at": _iso_utc(row.expires_at) if row.expires_at else None,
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
        "created_at": _iso_utc(row.created_at),
        "training_date": _iso_utc(row.created_at),
        "dataset": (row.extra_metadata or {}).get("dataset_name"),
        "metadata": _safe_metadata(row.extra_metadata),
    }


def _safe_metric(row: ModelMetric) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "model_id": str(row.model_id),
        "metric_name": row.metric_name,
        "metric_value": row.metric_value,
        "metric_type": row.metric_type,
        "dataset_size": row.dataset_size,
        "recorded_at": _iso_utc(row.recorded_at),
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
        "created_at": _iso_utc(row.created_at),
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
        "timestamp": _iso_utc(row.timestamp),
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
        "timestamp": _iso_utc(row.timestamp),
    }


def _safe_setting(row: SystemSetting) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "key": row.key,
        "value": row.value,
        "description": row.description,
        "metadata": _safe_metadata(row.extra_metadata),
    }


async def _ensure_default_settings(db: AsyncSession) -> None:
    changed = False
    for key, (value, value_type, description) in DEFAULT_SETTINGS.items():
        setting = await db.scalar(select(SystemSetting).where(SystemSetting.key == key))
        if not isinstance(setting, SystemSetting):
            db.add(
                SystemSetting(
                    key=key,
                    value=value,
                    description=description,
                    extra_metadata={"managed": True, "type": value_type},
                )
            )
            changed = True
    if changed:
        await db.commit()


def _validate_setting_value(key: str, value: str) -> None:
    _, value_type, _ = DEFAULT_SETTINGS[key]
    if value_type == "bool" and value.lower() not in {"true", "false"}:
        raise HTTPException(status_code=400, detail={"error": "expected_boolean"})
    if value_type == "enum" and key == "response_mode" and value not in RESPONSE_MODES:
        raise HTTPException(status_code=400, detail={"error": "invalid_response_mode"})
    if value_type == "theme" and value not in {"dark", "system"}:
        raise HTTPException(status_code=400, detail={"error": "invalid_theme"})
    if value_type == "probability":
        try:
            parsed_probability = float(value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail={"error": "expected_number"}) from exc
        if parsed_probability < 0 or parsed_probability > 1:
            raise HTTPException(status_code=400, detail={"error": "expected_0_to_1"})
    if value_type == "int":
        try:
            parsed = int(value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail={"error": "expected_integer"}) from exc
        if parsed < 0:
            raise HTTPException(status_code=400, detail={"error": "expected_non_negative"})
    if value_type == "float":
        try:
            parsed_float = float(value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail={"error": "expected_number"}) from exc
        if parsed_float < 0 or parsed_float > 100:
            raise HTTPException(status_code=400, detail={"error": "expected_0_to_100"})


def _parse_date_start(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        if "T" in value:
            return _parse_datetime_utc(value)
        return datetime.combine(datetime.fromisoformat(value).date(), time.min)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error": "invalid_date_from"}) from exc


def _parse_date_end(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        if "T" in value:
            return _parse_datetime_utc(value)
        return datetime.combine(datetime.fromisoformat(value).date(), time.min) + timedelta(days=1)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error": "invalid_date_to"}) from exc


def _parse_datetime_utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        return parsed
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)
    return value.isoformat().replace("+00:00", "Z")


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
        "benign": FeedbackLabel.FALSE_POSITIVE,
        "uncertain": FeedbackLabel.UNCERTAIN,
        "needs_review": FeedbackLabel.UNCERTAIN,
    }
    normalized = value.lower().replace("-", "_")
    if normalized not in mapping:
        raise HTTPException(status_code=400, detail={"error": "invalid_feedback_label"})
    return mapping[normalized]
