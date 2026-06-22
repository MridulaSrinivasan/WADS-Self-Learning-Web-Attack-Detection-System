"""Tests for attack-chain correlation and defensive response handling."""

from __future__ import annotations

from datetime import datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.correlation import AttackChainCorrelator, CorrelationInput
from app.models import (
    Alert,
    AlertSeverity,
    AlertStatus,
    AttackChain,
    AttackChainStage,
    AttackChainStageAlerts,
    AuditLog,
    BlockedEntity,
    EntityRisk,
    HttpRequest,
    ResponseActionLog,
)
from app.response import DefensiveResponseService, ResponseContext, ResponseMode


async def add_request_and_alert(db_session, request_id):
    """Create request and alert rows for chain link tests."""
    request = HttpRequest(
        id=request_id,
        session_id="session-a",
        method="GET",
        path="/admin",
        url="http://target/admin",
        source_ip_fingerprint="source-a",
        user_agent_fingerprint="ua-a",
    )
    db_session.add(request)
    await db_session.flush()
    alert = Alert(
        request_id=request_id,
        alert_type="scanner_recon",
        severity=AlertSeverity.MEDIUM,
        status=AlertStatus.OPEN,
        risk_score=50.0,
        summary="test alert",
    )
    db_session.add(alert)
    await db_session.flush()
    return alert


def event(
    category: str,
    *,
    session: str = "session-a",
    source: str = "source-a",
    ua: str = "ua-a",
    path: str = "/admin",
    timestamp: datetime | None = None,
    severity: str = "medium",
    risk: float = 50.0,
    alert_ids=(),
) -> CorrelationInput:
    """Build a correlation event."""
    return CorrelationInput(
        request_id=uuid4(),
        session_fingerprint=session,
        source_fingerprint=source,
        user_agent_fingerprint=ua,
        category=category,
        path=path,
        timestamp=timestamp or datetime.utcnow(),
        risk_score=risk,
        severity=severity,
        alert_ids=tuple(alert_ids),
        mitre="T1595",
        evidence={"path": path},
    )


@pytest.mark.asyncio
async def test_chain_creation_stage_and_alert_link(db_session):
    """Correlator creates chain, stage, and linked alert rows."""
    request_id = uuid4()
    alert = await add_request_and_alert(db_session, request_id)
    item = event("scanner_recon", alert_ids=(alert.id,))
    item = CorrelationInput(**{**item.__dict__, "request_id": request_id})

    chain = await AttackChainCorrelator(db_session).correlate(item)

    stages = (await db_session.execute(select(AttackChainStage))).scalars().all()
    link = (await db_session.execute(select(AttackChainStageAlerts))).scalars().one()
    assert chain.id is not None
    assert stages[0].stage == "reconnaissance"
    assert link.attack_chain_stage_id == stages[0].id
    assert link.alert_id == alert.id
    assert chain.extra_metadata["mitre_mappings"] == ["T1595"]


@pytest.mark.asyncio
async def test_stage_progression_and_pattern_detection(db_session):
    """Recon/probing/exploitation events progress one chain."""
    correlator = AttackChainCorrelator(db_session)
    now = datetime.utcnow()

    await correlator.correlate(event("scanner_recon", timestamp=now, path="/robots.txt"))
    await correlator.correlate(
        event("sensitive_endpoint_probing", timestamp=now + timedelta(minutes=1), path="/admin")
    )
    chain = await correlator.correlate(
        event("sql_injection", timestamp=now + timedelta(minutes=2), path="/search")
    )

    stages = (
        (
            await db_session.execute(
                select(AttackChainStage)
                .where(AttackChainStage.attack_chain_id == chain.id)
                .order_by(AttackChainStage.stage_number)
            )
        )
        .scalars()
        .all()
    )
    assert [stage.stage for stage in stages] == ["reconnaissance", "probing", "exploitation"]
    assert "reconnaissance -> probing -> exploitation" in chain.extra_metadata["matched_patterns"]


@pytest.mark.asyncio
async def test_correlation_window_creates_new_chain(db_session):
    """Events outside the correlation window start a new chain."""
    correlator = AttackChainCorrelator(db_session, window_minutes=5)
    now = datetime.utcnow()

    await correlator.correlate(event("scanner_recon", timestamp=now))
    await correlator.correlate(event("sql_injection", timestamp=now + timedelta(minutes=10)))

    chains = (await db_session.execute(select(AttackChain))).scalars().all()
    assert len(chains) == 2


@pytest.mark.asyncio
async def test_false_merge_avoids_weak_signal_only(db_session):
    """Same source alone is not enough to merge unrelated sessions."""
    correlator = AttackChainCorrelator(db_session)

    await correlator.correlate(event("scanner_recon", source="shared", session="a", ua="ua-a"))
    await correlator.correlate(event("sql_injection", source="shared", session="b", ua="ua-b"))

    chains = (await db_session.execute(select(AttackChain))).scalars().all()
    assert len(chains) == 2


@pytest.mark.asyncio
async def test_repeated_low_severity_campaign(db_session):
    """Repeated low-severity events are marked as a campaign."""
    correlator = AttackChainCorrelator(db_session)
    chain = None
    for index in range(5):
        chain = await correlator.correlate(
            event("abnormal_http_method", path=f"/test/{index}", severity="low", risk=20.0)
        )

    assert chain is not None
    assert "repeated low-severity campaign" in chain.extra_metadata["matched_patterns"]


@pytest.mark.asyncio
async def test_monitor_only_mode_logs_without_blocking(db_session):
    """Default monitor-only mode logs action and audit without a block."""
    service = DefensiveResponseService(db_session)
    context = ResponseContext(
        session_fingerprint="session-a",
        source_fingerprint="source-a",
        path="/admin",
        risk_score=85.0,
    )

    decision = await service.apply(context)

    blocks = (await db_session.execute(select(BlockedEntity))).scalars().all()
    actions = (await db_session.execute(select(ResponseActionLog))).scalars().all()
    audits = (await db_session.execute(select(AuditLog))).scalars().all()
    assert decision.mode == ResponseMode.MONITOR
    assert decision.action_taken is False
    assert blocks == []
    assert len(actions) == 1
    assert len(audits) == 1


@pytest.mark.asyncio
async def test_response_modes_thresholds_and_critical_override(db_session):
    """Configurable response modes change decisions without blocking protected traffic."""
    context = ResponseContext(
        session_fingerprint="session-a",
        source_fingerprint="source-a",
        path="/search",
        risk_score=85.0,
        severity="high",
    )
    monitor = await DefensiveResponseService(
        db_session,
        default_mode=ResponseMode.MONITOR_ONLY,
        block_enabled=True,
    ).apply(context)
    blocker = await DefensiveResponseService(
        db_session,
        default_mode=ResponseMode.TEMPORARY_BLOCK,
        block_enabled=True,
        block_threshold=80.0,
    ).apply(context)
    protected = await DefensiveResponseService(
        db_session,
        default_mode=ResponseMode.STRICT,
        block_enabled=True,
        block_threshold=10.0,
    ).apply(
        ResponseContext(
            session_fingerprint="session-b",
            source_fingerprint="source-b",
            path="/api/v1/health",
            risk_score=100.0,
            severity="critical",
        )
    )

    assert monitor.mode == ResponseMode.MONITOR
    assert blocker.mode == ResponseMode.TEMP_SOURCE_BLOCK
    assert protected.mode == ResponseMode.MONITOR


@pytest.mark.asyncio
async def test_temp_block_and_expiration(db_session):
    """Temporary blocks expire automatically and are audited."""
    service = DefensiveResponseService(
        db_session,
        default_mode=ResponseMode.TEMP_SOURCE_BLOCK,
        block_minutes=1,
    )
    context = ResponseContext(
        session_fingerprint="session-a",
        source_fingerprint="source-a",
        path="/admin",
        risk_score=95.0,
    )

    await service.apply(context)
    block = (await db_session.execute(select(BlockedEntity))).scalars().one()
    block.expires_at = datetime.utcnow() - timedelta(seconds=1)
    await db_session.commit()

    expired = await service.expire_blocks()

    assert expired == 1
    assert block.is_active is False
    audits = (await db_session.execute(select(AuditLog))).scalars().all()
    assert any(audit.action_type == "RESPONSE_AUTOMATIC_EXPIRATION" for audit in audits)


@pytest.mark.asyncio
async def test_allow_list_prevents_block(db_session):
    """Allow-listed entities downgrade block modes to monitor."""
    service = DefensiveResponseService(
        db_session,
        default_mode=ResponseMode.TEMP_SOURCE_BLOCK,
        allow_list={"source-a"},
    )
    context = ResponseContext(
        session_fingerprint="session-a",
        source_fingerprint="source-a",
        path="/admin",
        risk_score=99.0,
    )

    decision = await service.apply(context)

    assert decision.mode == ResponseMode.MONITOR
    assert (await db_session.execute(select(BlockedEntity))).scalars().all() == []


@pytest.mark.asyncio
async def test_health_is_protected_but_private_browser_source_can_be_blocked(db_session):
    """Private source hints do not bypass policy, while health remains protected."""
    service = DefensiveResponseService(db_session, default_mode=ResponseMode.TEMP_SOURCE_BLOCK)

    health = await service.apply(
        ResponseContext(
            session_fingerprint="s1",
            source_fingerprint="src1",
            path="/api/v1/health",
            risk_score=100.0,
        )
    )
    internal = await service.apply(
        ResponseContext(
            session_fingerprint="s2",
            source_fingerprint="src2",
            path="/admin",
            risk_score=100.0,
            source_hint="172.17.0.3",
        )
    )

    assert health.mode == ResponseMode.MONITOR
    assert internal.mode == ResponseMode.TEMP_SOURCE_BLOCK
    blocks = (await db_session.execute(select(BlockedEntity))).scalars().all()
    assert len(blocks) == 1
    assert blocks[0].entity_fingerprint == "src2"


@pytest.mark.asyncio
async def test_unblock_and_analyst_audit_logging(db_session):
    """Unblock and analyst review actions are persisted in audit logs."""
    service = DefensiveResponseService(db_session)
    context = ResponseContext(
        session_fingerprint="session-a",
        source_fingerprint="source-a",
        path="/admin",
        risk_score=80.0,
    )
    await service.apply(context, mode=ResponseMode.TEMP_SOURCE_BLOCK)

    review = await service.apply(context, mode=ResponseMode.ANALYST_REVIEW, actor="analyst-1")
    unblock = await service.apply(context, mode=ResponseMode.UNBLOCK, actor="analyst-1")

    active = await service.is_blocked("source-a")
    audits = (await db_session.execute(select(AuditLog))).scalars().all()
    assert review.mode == ResponseMode.ANALYST_REVIEW
    assert unblock.mode == ResponseMode.UNBLOCK
    assert active is False
    assert any(audit.actor == "analyst-1" for audit in audits)


@pytest.mark.asyncio
async def test_persisted_allow_list_check(db_session):
    """Persisted entity allow-list state is recognized."""
    db_session.add(
        EntityRisk(
            entity_fingerprint="source-a",
            entity_type="SOURCE",
            risk_score=0.0,
            is_whitelisted=True,
            is_blacklisted=False,
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow(),
        )
    )
    await db_session.commit()
    service = DefensiveResponseService(db_session)

    assert await service.is_allow_listed("source-a") is True
