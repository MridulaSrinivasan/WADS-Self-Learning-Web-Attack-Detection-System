"""Tests for versioned APIs, auth, filtering, mutations, and WebSockets."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from app.api.dependencies import get_db
from app.core.config import get_settings
from app.core.security import create_access_token, hash_password
from app.db import Base
from app.main import app
from app.models import (
    Alert,
    AlertSeverity,
    AlertStatus,
    AttackChain,
    AuditLog,
    BlockedEntity,
    HttpRequest,
    HttpResponse,
)


@pytest.fixture
async def api_session():
    """Create API test database session."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
async def api_client(api_session):
    """Create TestClient with DB dependency override."""

    async def override_db():
        yield api_session

    app.dependency_overrides[get_db] = override_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def token(role: str = "admin") -> str:
    """Create test auth token."""
    return create_access_token("tester", role, get_settings().secret_key)


def auth_headers(role: str = "admin") -> dict[str, str]:
    """Create auth headers."""
    return {"Authorization": f"Bearer {token(role)}"}


@pytest.mark.asyncio
async def test_dashboard_and_traffic_filtering(api_client, api_session):
    """Dashboard and traffic APIs expose safe paginated data."""
    now = datetime.utcnow()
    request = HttpRequest(
        session_id="session",
        method="POST",
        path="/login",
        url="http://target/login?password=secret",
        source_ip_fingerprint="src",
        user_agent_fingerprint="ua",
        risk_score=72,
        is_blocked=True,
        extra_metadata={"request_body": "secret", "safe": "ok", "record_origin": "live"},
        timestamp=now,
    )
    older_request = HttpRequest(
        session_id="older-session",
        method="GET",
        path="/public",
        url="http://target/public",
        source_ip_fingerprint="older-src",
        user_agent_fingerprint="older-ua",
        risk_score=5,
        is_blocked=False,
        extra_metadata={"record_origin": "live"},
        timestamp=now - timedelta(days=2),
    )
    api_session.add_all([request, older_request])
    await api_session.flush()
    api_session.add(
        HttpResponse(
            request_id=request.id,
            status_code=401,
            response_body_hash="hash",
            headers_hash="headers",
            extra_metadata={"response_body": "secret", "content_type": "application/json"},
        )
    )
    await api_session.commit()

    summary = api_client.get("/api/v1/dashboard/summary")
    traffic = api_client.get("/api/v1/traffic/requests?method=POST")
    live_traffic = api_client.get("/api/v1/traffic/requests?origin=live")
    status_filtered = api_client.get("/api/v1/traffic/requests?status_code=401")
    filtered = api_client.get(
        "/api/v1/traffic/requests",
        params={
            "date_from": now.date().isoformat(),
            "date_to": now.date().isoformat(),
            "source": "src",
            "path_search": "login",
            "decision": "blocked",
            "min_risk": 60,
        },
    )
    history = api_client.get(
        "/api/v1/traffic/requests",
        params={"date_to": (now - timedelta(days=1)).date().isoformat()},
    )
    responses = api_client.get("/api/v1/traffic/responses?status_code=401")

    assert summary.status_code == 200
    assert traffic.json()["total"] == 1
    assert live_traffic.json()["total"] == 2
    assert status_filtered.json()["total"] == 1
    assert filtered.json()["total"] == 1
    assert filtered.json()["items"][0]["path"] == "/login"
    assert history.json()["total"] == 1
    assert history.json()["items"][0]["path"] == "/public"
    assert traffic.json()["items"][0]["response_status"] == 401
    assert traffic.json()["items"][0]["record_origin"] == "live"
    assert traffic.json()["items"][0]["timestamp"].endswith("Z")
    assert "request_body" not in traffic.json()["items"][0]["metadata"]
    assert "password=secret" not in traffic.json()["items"][0]["url"]
    assert responses.json()["items"][0]["status_code"] == 401
    assert "response_body" not in responses.json()["items"][0]["metadata"]


@pytest.mark.asyncio
async def test_traffic_request_risk_does_not_fall_back_to_legacy_score(
    api_client,
    api_session,
):
    """Traffic API keeps request risk distinct from legacy/session risk."""
    current = HttpRequest(
        session_id="session-current",
        method="GET",
        path="/api/products/search?q=coffee",
        url="http://target/api/products/search?q=coffee",
        source_ip_fingerprint="source-current",
        user_agent_fingerprint="ua-current",
        risk_score=64.0,
        is_blocked=False,
        extra_metadata={
            "record_origin": "live",
            "request_risk_score": 3.0,
            "session_risk_score": 64.0,
            "entity_risk_score": 22.0,
        },
    )
    legacy = HttpRequest(
        session_id="session-legacy",
        method="GET",
        path="/assets/product-reader.svg",
        url="http://target/assets/product-reader.svg",
        source_ip_fingerprint="source-legacy",
        user_agent_fingerprint="ua-legacy",
        risk_score=64.0,
        is_blocked=False,
        extra_metadata={"record_origin": "live"},
    )
    api_session.add_all([current, legacy])
    await api_session.commit()

    response = api_client.get("/api/v1/traffic/requests?limit=10&origin=live&sort=path")

    assert response.status_code == 200
    rows = {row["path"]: row for row in response.json()["items"]}
    assert rows["/api/products/search?q=coffee"]["request_risk_score"] == 3.0
    assert rows["/api/products/search?q=coffee"]["session_risk_score"] == 64.0
    assert rows["/api/products/search?q=coffee"]["legacy_risk_score"] == 64.0
    assert rows["/assets/product-reader.svg"]["request_risk_score"] is None
    assert rows["/assets/product-reader.svg"]["legacy_risk_score"] == 64.0


@pytest.mark.asyncio
async def test_alert_mutation_requires_auth_and_audits(api_client, api_session):
    """Alert writes are protected and audited."""
    request = HttpRequest(
        session_id="session",
        method="GET",
        path="/",
        url="http://target/",
        source_ip_fingerprint="src",
        user_agent_fingerprint="ua",
    )
    api_session.add(request)
    await api_session.flush()
    alert = Alert(
        request_id=request.id,
        alert_type="sql_injection",
        severity=AlertSeverity.HIGH,
        status=AlertStatus.OPEN,
        risk_score=80,
        summary="SQLi",
    )
    api_session.add(alert)
    await api_session.commit()

    unauth = api_client.post(f"/api/v1/alerts/{alert.id}/acknowledge", json={})
    authed = api_client.post(
        f"/api/v1/alerts/{alert.id}/acknowledge",
        json={"notes": "reviewing"},
        headers=auth_headers("analyst"),
    )

    assert unauth.status_code == 401
    assert authed.status_code == 200
    assert authed.json()["status"] == "ACKNOWLEDGED"
    assert len((await api_session.execute(AuditLog.__table__.select())).all()) == 1


def test_login_uses_configured_hash(monkeypatch, api_client):
    """Login uses configured password hash and does not hardcode credentials."""
    settings = get_settings()
    monkeypatch.setattr(settings, "admin_username", "admin")
    monkeypatch.setattr(settings, "admin_password_hash", hash_password("pass"))

    response = api_client.post("/api/v1/auth/login", json={"username": "admin", "password": "pass"})

    assert response.status_code == 200
    assert response.json()["access_token"]


@pytest.mark.asyncio
async def test_block_unblock_and_allow_rules(api_client, api_session):
    """Block and unblock mutations are protected and persisted."""
    block_response = api_client.post(
        "/api/v1/blocked-entities/block",
        json={"entity_fingerprint": "source", "reason": "test", "minutes": 5},
        headers=auth_headers("analyst"),
    )
    unblock_response = api_client.post(
        "/api/v1/blocked-entities/source/unblock",
        headers=auth_headers("analyst"),
    )
    blocks = api_client.get("/api/v1/blocked-entities")

    assert block_response.status_code == 200
    assert unblock_response.status_code == 200
    assert blocks.json()["total"] == 1
    block = await api_session.scalar(BlockedEntity.__table__.select())
    assert block is not None


@pytest.mark.asyncio
async def test_chain_detail_rules_models_and_settings(api_client, api_session):
    """Read APIs and protected rule/settings mutations work."""
    chain = AttackChain(
        title="Chain",
        source_entity_fingerprint="source",
        status="active",
        risk_score=70,
        confidence=0.8,
        severity="high",
        first_seen=datetime.utcnow(),
        last_seen=datetime.utcnow(),
        extra_metadata={"safe_explanation": "test"},
    )
    api_session.add(chain)
    await api_session.commit()

    chain_response = api_client.get(f"/api/v1/attack-chains/{chain.id}")
    rules = api_client.get("/api/v1/detection-rules")
    toggle = api_client.post(
        f"/api/v1/detection-rules/{rules.json()[0]['rule_id']}/enabled",
        json={"enabled": False},
        headers=auth_headers("admin"),
    )
    setting = api_client.put(
        "/api/v1/settings/response_mode",
        json={"value": "alert_only"},
        headers=auth_headers("admin"),
    )
    invalid = api_client.put(
        "/api/v1/settings/response_mode",
        json={"value": "invalid"},
        headers=auth_headers("admin"),
    )
    reset = api_client.post("/api/v1/settings/reset-defaults", headers=auth_headers("admin"))
    settings = api_client.get("/api/v1/settings")
    ml_setting = api_client.put(
        "/api/v1/settings/ml_attack_probability_threshold",
        json={"value": "0.7"},
        headers=auth_headers("admin"),
    )

    assert chain_response.status_code == 200
    assert rules.status_code == 200
    assert toggle.json()["enabled"] is False
    assert setting.json()["key"] == "response_mode"
    assert invalid.status_code == 400
    assert reset.json()["status"] == "reset"
    setting_keys = {row["key"] for row in settings.json()["items"]}
    assert {"ml_enabled", "rule_weight", "dashboard_refresh_seconds"} <= setting_keys
    assert ml_setting.json()["value"] == "0.7"


def test_websocket_heartbeat_and_malformed(api_client):
    """WebSocket handles connect, heartbeat, and malformed messages."""
    with api_client.websocket_connect("/api/v1/ws") as websocket:
        connected = websocket.receive_json()
        websocket.send_json({"type": "ping"})
        pong = websocket.receive_json()
        websocket.send_text("not-json")
        malformed = websocket.receive_json()

    assert connected["type"] == "system_health"
    assert pong["data"]["status"] == "pong"
    assert malformed["data"]["error"] == "malformed_message"
