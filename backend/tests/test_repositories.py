"""Tests for repositories and services - Phase 2."""

import pytest
from datetime import datetime, timedelta

from app.models import (
    HttpRequest,
    Alert,
    AlertStatus,
    AlertSeverity,
    SessionProfile,
    EntityRisk,
    BlockedEntity,
)
from app.repositories import (
    HttpRequestRepository,
    AlertRepository,
    SessionProfileRepository,
    EntityRiskRepository,
    BlockedEntityRepository,
)


@pytest.mark.asyncio
async def test_http_request_repository_create(db_session):
    """Test HTTP request repository create."""
    repo = HttpRequestRepository(db_session)

    request = HttpRequest(
        session_id="session_1",
        method="GET",
        path="/api/test",
        url="http://localhost/api/test",
        source_ip_fingerprint="ip_1",
        user_agent_fingerprint="ua_1",
        risk_score=25.0,
    )
    db_session.add(request)
    await db_session.flush()

    retrieved = await repo.get(request.id)
    assert retrieved is not None
    assert retrieved.session_id == "session_1"


@pytest.mark.asyncio
async def test_http_request_repository_get_by_session(db_session):
    """Test getting requests by session."""
    repo = HttpRequestRepository(db_session)

    for i in range(3):
        req = HttpRequest(
            session_id="session_1",
            method="GET",
            path=f"/api/test{i}",
            url=f"http://localhost/api/test{i}",
            source_ip_fingerprint=f"ip_{i}",
            user_agent_fingerprint="ua",
            risk_score=float(i * 10),
        )
        db_session.add(req)
    await db_session.flush()

    results = await repo.get_by_session("session_1", skip=0, limit=100)
    assert len(results) == 3


@pytest.mark.asyncio
async def test_http_request_repository_get_blocked(db_session):
    """Test getting blocked requests."""
    repo = HttpRequestRepository(db_session)

    for i in range(5):
        req = HttpRequest(
            session_id="session_1",
            method="GET",
            path=f"/api/{i}",
            url=f"http://localhost/api/{i}",
            source_ip_fingerprint="ip",
            user_agent_fingerprint="ua",
            is_blocked=(i >= 3),
        )
        db_session.add(req)
    await db_session.flush()

    blocked = await repo.get_blocked(skip=0, limit=100)
    assert len(blocked) == 2


@pytest.mark.asyncio
async def test_http_request_repository_get_high_risk(db_session):
    """Test getting high-risk requests."""
    repo = HttpRequestRepository(db_session)

    for i in range(5):
        req = HttpRequest(
            session_id="session_1",
            method="GET",
            path=f"/api/{i}",
            url=f"http://localhost/api/{i}",
            source_ip_fingerprint="ip",
            user_agent_fingerprint="ua",
            risk_score=float(i * 20),
        )
        db_session.add(req)
    await db_session.flush()

    high_risk = await repo.get_high_risk(threshold=50.0, skip=0, limit=100)
    assert len(high_risk) == 2  # 60.0 and 80.0


@pytest.mark.asyncio
async def test_alert_repository_get_by_status(db_session):
    """Test alert repository get by status."""
    repo = AlertRepository(db_session)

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

    for i in range(3):
        alert = Alert(
            request_id=request.id,
            alert_type="TEST",
            severity=AlertSeverity.MEDIUM,
            status=AlertStatus.OPEN if i < 2 else AlertStatus.CLOSED,
            risk_score=50.0,
            summary="Test",
        )
        db_session.add(alert)
    await db_session.flush()

    open_alerts = await repo.get_by_status(AlertStatus.OPEN, skip=0, limit=100)
    assert len(open_alerts) == 2


@pytest.mark.asyncio
async def test_alert_repository_get_by_severity(db_session):
    """Test alert repository get by severity."""
    repo = AlertRepository(db_session)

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

    for severity in [AlertSeverity.LOW, AlertSeverity.HIGH, AlertSeverity.CRITICAL]:
        alert = Alert(
            request_id=request.id,
            alert_type="TEST",
            severity=severity,
            status=AlertStatus.OPEN,
            risk_score=50.0,
            summary="Test",
        )
        db_session.add(alert)
    await db_session.flush()

    high = await repo.get_by_severity(AlertSeverity.HIGH, skip=0, limit=100)
    assert len(high) == 1


@pytest.mark.asyncio
async def test_session_profile_repository(db_session):
    """Test session profile repository."""
    repo = SessionProfileRepository(db_session)

    profile = SessionProfile(
        session_id_fingerprint="fp_123",
        session_id="session_123",
        request_count=5,
        risk_score=60.0,
        first_seen=datetime.utcnow(),
        last_seen=datetime.utcnow(),
    )
    db_session.add(profile)
    await db_session.flush()

    retrieved = await repo.get_by_fingerprint("fp_123")
    assert retrieved is not None
    assert retrieved.request_count == 5


@pytest.mark.asyncio
async def test_entity_risk_repository(db_session):
    """Test entity risk repository."""
    repo = EntityRiskRepository(db_session)

    for i in range(3):
        entity = EntityRisk(
            entity_fingerprint=f"entity_{i}",
            entity_type="IP",
            risk_score=float(i * 30),
            is_whitelisted=(i == 0),
            is_blacklisted=(i == 2),
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow(),
        )
        db_session.add(entity)
    await db_session.flush()

    whitelisted = await repo.get_whitelisted(skip=0, limit=100)
    assert len(whitelisted) == 1

    blacklisted = await repo.get_blacklisted(skip=0, limit=100)
    assert len(blacklisted) == 1


@pytest.mark.asyncio
async def test_blocked_entity_repository_is_blocked(db_session):
    """Test blocked entity active check."""
    repo = BlockedEntityRepository(db_session)

    block = BlockedEntity(
        entity_fingerprint="entity_fp",
        entity_type="IP",
        reason="Test",
        blocked_at=datetime.utcnow(),
        is_active=True,
    )
    db_session.add(block)
    await db_session.flush()

    is_blocked = await repo.is_blocked("entity_fp")
    assert is_blocked is True

    is_not_blocked = await repo.is_blocked("nonexistent")
    assert is_not_blocked is False


@pytest.mark.asyncio
async def test_blocked_entity_repository_get_expired(db_session):
    """Test getting expired blocks."""
    repo = BlockedEntityRepository(db_session)

    # Active block
    block1 = BlockedEntity(
        entity_fingerprint="entity_1",
        entity_type="IP",
        reason="Active",
        blocked_at=datetime.utcnow(),
        expires_at=datetime.utcnow() + timedelta(hours=1),
        is_active=True,
    )
    db_session.add(block1)

    # Expired block
    block2 = BlockedEntity(
        entity_fingerprint="entity_2",
        entity_type="IP",
        reason="Expired",
        blocked_at=datetime.utcnow() - timedelta(days=1),
        expires_at=datetime.utcnow() - timedelta(hours=1),
        is_active=True,
    )
    db_session.add(block2)
    await db_session.flush()

    expired = await repo.get_expired(skip=0, limit=100)
    assert len(expired) == 1
    assert expired[0].entity_fingerprint == "entity_2"


@pytest.mark.asyncio
async def test_repository_pagination(db_session):
    """Test pagination functionality."""
    repo = HttpRequestRepository(db_session)

    for i in range(10):
        req = HttpRequest(
            session_id="session_1",
            method="GET",
            path=f"/api/{i}",
            url=f"http://localhost/api/{i}",
            source_ip_fingerprint="ip",
            user_agent_fingerprint="ua",
        )
        db_session.add(req)
    await db_session.flush()

    page1 = await repo.get_by_session("session_1", skip=0, limit=5)
    page2 = await repo.get_by_session("session_1", skip=5, limit=5)

    assert len(page1) == 5
    assert len(page2) == 5
    assert page1[0].id != page2[0].id
