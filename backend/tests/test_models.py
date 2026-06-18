"""Tests for database models - Phase 2."""

import pytest
from datetime import datetime, timedelta

from app.models import (
    HttpRequest,
    HttpResponse,
    Alert,
    AlertStatus,
    AlertSeverity,
    SessionProfile,
    EntityRisk,
    AttackChain,
    AttackChainStage,
    BlockedEntity,
    ModelArtifact,
    ModelMetric,
    AnalystFeedback,
    FeedbackLabel,
    TrainingRun,
    SystemSetting,
    AuditLog,
    ModelStatus,
)


@pytest.mark.asyncio
async def test_create_http_request(db_session):
    """Test creating an HTTP request."""
    request = HttpRequest(
        session_id="test_session",
        method="GET",
        path="/api/test",
        url="http://localhost/api/test",
        source_ip_fingerprint="ip_fingerprint",
        user_agent_fingerprint="ua_fingerprint",
        risk_score=50.0,
        is_blocked=False,
    )
    db_session.add(request)
    await db_session.flush()

    assert request.id is not None
    assert request.session_id == "test_session"
    assert request.risk_score == 50.0
    assert request.is_blocked is False


@pytest.mark.asyncio
async def test_http_request_response_relationship(db_session):
    """Test HTTP request and response relationship."""
    request = HttpRequest(
        session_id="test_session",
        method="POST",
        path="/api/submit",
        url="http://localhost/api/submit",
        source_ip_fingerprint="ip_fp",
        user_agent_fingerprint="ua_fp",
        risk_score=30.0,
    )
    db_session.add(request)
    await db_session.flush()

    response = HttpResponse(
        request_id=request.id,
        status_code=200,
        response_body_hash="body_hash",
        headers_hash="headers_hash",
    )
    db_session.add(response)
    await db_session.flush()

    assert response.request_id == request.id


@pytest.mark.asyncio
async def test_create_alert(db_session):
    """Test creating an alert."""
    request = HttpRequest(
        session_id="test",
        method="GET",
        path="/",
        url="http://localhost/",
        source_ip_fingerprint="ip",
        user_agent_fingerprint="ua",
    )
    db_session.add(request)
    await db_session.flush()

    alert = Alert(
        request_id=request.id,
        alert_type="INJECTION",
        severity=AlertSeverity.HIGH,
        status=AlertStatus.OPEN,
        risk_score=85.0,
        summary="Test alert",
    )
    db_session.add(alert)
    await db_session.flush()

    assert alert.status == AlertStatus.OPEN
    assert alert.severity == AlertSeverity.HIGH


@pytest.mark.asyncio
async def test_create_session_profile(db_session):
    """Test creating a session profile."""
    profile = SessionProfile(
        session_id_fingerprint="session_fp_123",
        session_id="session_123",
        request_count=10,
        error_count=2,
        anomaly_score=15.5,
        risk_score=45.0,
        is_blocked=True,
        first_seen=datetime.utcnow(),
        last_seen=datetime.utcnow(),
    )
    db_session.add(profile)
    await db_session.flush()

    assert profile.session_id_fingerprint == "session_fp_123"
    assert profile.request_count == 10
    assert profile.error_count == 2
    assert profile.anomaly_score == 15.5
    assert profile.is_blocked is True


@pytest.mark.asyncio
async def test_create_entity_risk(db_session):
    """Test creating an entity risk profile."""
    entity = EntityRisk(
        entity_fingerprint="entity_fp_123",
        entity_type="IP",
        risk_score=60.0,
        is_whitelisted=False,
        is_blacklisted=False,
        first_seen=datetime.utcnow(),
        last_seen=datetime.utcnow(),
    )
    db_session.add(entity)
    await db_session.flush()

    assert entity.entity_fingerprint == "entity_fp_123"
    assert entity.entity_type == "IP"


@pytest.mark.asyncio
async def test_create_attack_chain(db_session):
    """Test creating an attack chain with stages."""
    chain = AttackChain(
        title="Test Chain",
        source_entity_fingerprint="source_fp",
        severity="high",
        first_seen=datetime.utcnow(),
        last_seen=datetime.utcnow(),
    )
    db_session.add(chain)
    await db_session.flush()

    stage1 = AttackChainStage(
        attack_chain_id=chain.id,
        stage="RECONNAISSANCE",
        stage_number=1,
        first_detected=datetime.utcnow(),
        last_detected=datetime.utcnow(),
    )
    db_session.add(stage1)
    await db_session.flush()

    assert stage1.attack_chain_id == chain.id
    assert stage1.stage_number == 1


@pytest.mark.asyncio
async def test_create_blocked_entity(db_session):
    """Test creating a blocked entity."""
    block = BlockedEntity(
        entity_fingerprint="block_fp",
        entity_type="IP",
        reason="Test block",
        blocked_at=datetime.utcnow(),
        expires_at=datetime.utcnow() + timedelta(hours=24),
        is_active=True,
    )
    db_session.add(block)
    await db_session.flush()

    assert block.is_active is True
    assert block.entity_type == "IP"


@pytest.mark.asyncio
async def test_create_model_artifact(db_session):
    """Test creating a model artifact."""
    model = ModelArtifact(
        model_name="test_model",
        version="1.0.0",
        model_type="xgboost",
        s3_path="s3://models/test",
        metadata_path="s3://metadata/test",
        status=ModelStatus.ACTIVE,
        is_active=True,
    )
    db_session.add(model)
    await db_session.flush()

    assert model.model_name == "test_model"
    assert model.is_active is True


@pytest.mark.asyncio
async def test_create_model_metric(db_session):
    """Test creating model metrics."""
    model = ModelArtifact(
        model_name="test",
        version="1.0",
        model_type="xgboost",
        s3_path="s3://test",
        metadata_path="s3://test/meta",
        status=ModelStatus.ACTIVE,
    )
    db_session.add(model)
    await db_session.flush()

    metric = ModelMetric(
        model_id=model.id,
        metric_name="accuracy",
        metric_value=0.95,
        metric_type="performance",
        dataset_size=1000,
        recorded_at=datetime.utcnow(),
    )
    db_session.add(metric)
    await db_session.flush()

    assert metric.metric_value == 0.95


@pytest.mark.asyncio
async def test_create_analyst_feedback(db_session):
    """Test creating analyst feedback."""
    request = HttpRequest(
        session_id="s",
        method="GET",
        path="/",
        url="http://localhost/",
        source_ip_fingerprint="ip",
        user_agent_fingerprint="ua",
    )
    db_session.add(request)
    await db_session.flush()

    alert = Alert(
        request_id=request.id,
        alert_type="TEST",
        severity=AlertSeverity.LOW,
        status=AlertStatus.OPEN,
        risk_score=10.0,
        summary="Test",
    )
    db_session.add(alert)
    await db_session.flush()

    feedback = AnalystFeedback(
        alert_id=alert.id,
        label=FeedbackLabel.TRUE_POSITIVE,
        analyst_id="analyst_1",
        used_in_training=False,
    )
    db_session.add(feedback)
    await db_session.flush()

    assert feedback.label == FeedbackLabel.TRUE_POSITIVE


@pytest.mark.asyncio
async def test_audit_log_creation(db_session):
    """Test creating audit logs."""
    audit = AuditLog(
        action_type="BLOCK",
        resource_type="IP",
        resource_id="192.168.1.1",
        actor="system",
        status="success",
    )
    db_session.add(audit)
    await db_session.flush()

    assert audit.action_type == "BLOCK"
    assert audit.actor == "system"


@pytest.mark.asyncio
async def test_system_setting_creation(db_session):
    """Test creating system settings."""
    setting = SystemSetting(
        key="alert_threshold",
        value="50",
        description="Alert threshold setting",
    )
    db_session.add(setting)
    await db_session.flush()

    assert setting.key == "alert_threshold"
    assert setting.value == "50"


@pytest.mark.asyncio
async def test_training_run_creation(db_session):
    """Test creating training runs."""
    model = ModelArtifact(
        model_name="m",
        version="1",
        model_type="xgb",
        s3_path="s3://m",
        metadata_path="s3://m/meta",
        status=ModelStatus.ACTIVE,
    )
    db_session.add(model)
    await db_session.flush()

    run = TrainingRun(
        run_name="run_1",
        model_id=model.id,
        dataset_size=5000,
        training_duration_seconds=60.0,
        status="completed",
    )
    db_session.add(run)
    await db_session.flush()

    assert run.dataset_size == 5000
