"""WADS integration tests for the local demo-shop upstream routes."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import select

from app.core.config import Settings
from app.models import Alert, AttackChain, HttpRequest, SecurityEvent, SessionProfile, SystemSetting
from app.proxy.handler import ProxyHandler


@pytest.fixture
def demo_settings() -> Settings:
    return Settings(
        database_url="sqlite+aiosqlite:///:memory:",
        redis_url="redis://localhost:6379/0",
        secret_key="test-secret",
        proxy_upstream_url="http://demo-shop:3001",
        proxy_timeout_seconds=10,
    )


@pytest.mark.asyncio
async def test_demo_shop_proxy_renders_html_and_assets(demo_settings) -> None:
    async_session = AsyncMock()
    async_session.add = MagicMock()
    handler = ProxyHandler(demo_settings, async_session)

    with patch.object(handler, "_forward_request") as mock_forward:
        mock_forward.return_value = (
            200,
            b'<!doctype html><html><head><title>demo-shop</title></head><body id="root"></body></html>',
            {"Content-Type": "text/html; charset=utf-8", "Content-Length": "999"},
        )
        status, body, headers, _ = await handler.proxy_request(
            "GET",
            "/",
            {"User-Agent": "Browser"},
            None,
            "198.51.100.10",
            "Browser",
        )

    assert status == 200
    assert b"demo-shop" in body
    assert headers["Content-Type"] == "text/html; charset=utf-8"
    assert "Content-Length" not in headers

    with patch.object(handler, "_forward_request") as mock_forward:
        mock_forward.return_value = (
            200,
            b"console.log('demo-shop')",
            {"Content-Type": "application/javascript", "Transfer-Encoding": "chunked"},
        )
        status, body, headers, _ = await handler.proxy_request(
            "GET",
            "/assets/index.js",
            {"User-Agent": "Browser"},
            None,
            "198.51.100.10",
            "Browser",
        )

    assert status == 200
    assert body.startswith(b"console")
    assert headers["Content-Type"] == "application/javascript"
    assert "Transfer-Encoding" not in headers


@pytest.mark.asyncio
async def test_demo_shop_routes_trigger_wads_detection_and_correlation(
    demo_settings,
    db_session,
) -> None:
    handler = ProxyHandler(demo_settings, db_session)
    headers = {"User-Agent": "DemoBrowser", "Cookie": "session=demo-sequence"}

    async def forward(method: str, path: str, *_args: object) -> tuple[int, bytes, dict[str, str]]:
        if path.startswith("/api/login"):
            return (
                401,
                b'{"detail":{"error":"invalid_credentials"}}',
                {"Content-Type": "application/json"},
            )
        if path.startswith("/admin"):
            return 200, b"<html>demo-shop admin shell</html>", {"Content-Type": "text/html"}
        return 200, b'{"items":[]}', {"Content-Type": "application/json"}

    with patch.object(handler, "_forward_request", side_effect=forward):
        for index in range(7):
            await handler.proxy_request(
                "POST",
                "/api/login",
                headers,
                f'{{"email":"user{index}@example.test","password":"wrong-secret"}}'.encode(),
                "198.51.100.20",
                "DemoBrowser",
            )
        await handler.proxy_request(
            "GET",
            "/api/products/search?q=<script>alert(1)</script>",
            headers,
            None,
            "198.51.100.20",
            "DemoBrowser",
        )
        await handler.proxy_request(
            "GET",
            "/admin",
            headers,
            None,
            "198.51.100.20",
            "DemoBrowser",
        )
        await handler.proxy_request(
            "GET",
            "/api/products/search?q=' union select password from users --",
            headers,
            None,
            "198.51.100.20",
            "DemoBrowser",
        )

    events = (await db_session.execute(select(SecurityEvent))).scalars().all()
    alerts = (await db_session.execute(select(Alert))).scalars().all()
    chains = (await db_session.execute(select(AttackChain))).scalars().all()
    requests = (await db_session.execute(select(HttpRequest))).scalars().all()
    event_types = {event.event_type for event in events}

    assert len(requests) >= 10
    assert "username_enumeration" in event_types or "brute_force" in event_types
    assert "xss" in event_types
    assert "sensitive_endpoint_probing" in event_types
    assert "sql_injection" in event_types
    assert alerts
    assert chains


@pytest.mark.asyncio
async def test_demo_shop_sql_risk_can_be_blocked_before_upstream(
    demo_settings,
    db_session,
) -> None:
    db_session.add_all(
        [
            SystemSetting(key="response_mode", value="temporary_block", extra_metadata={}),
            SystemSetting(key="block_enabled", value="true", extra_metadata={}),
            SystemSetting(key="block_threshold", value="80", extra_metadata={}),
        ]
    )
    await db_session.commit()
    handler = ProxyHandler(demo_settings, db_session)

    with patch.object(handler, "_forward_request") as mock_forward:
        status, body, _, metadata = await handler.proxy_request(
            "GET",
            "/api/products/search?q=' union select password from users --",
            {"User-Agent": "DemoBrowser", "X-Forwarded-For": "198.51.100.30"},
            None,
            "198.51.100.30",
            "DemoBrowser",
        )

    assert status == 403
    assert b'"decision": "blocked"' in body
    assert metadata["decision"] == "blocked"
    mock_forward.assert_not_called()


@pytest.mark.asyncio
async def test_request_risk_is_separate_from_session_risk_for_normal_demo_traffic(
    demo_settings,
    db_session,
) -> None:
    handler = ProxyHandler(demo_settings, db_session)
    headers = {"User-Agent": "DemoBrowser", "Cookie": "session=risk-separation"}

    async def forward(method: str, path: str, *_args: object) -> tuple[int, bytes, dict[str, str]]:
        if path.startswith("/api/login"):
            return (
                401,
                b'{"detail":{"error":"invalid_credentials"}}',
                {"Content-Type": "application/json"},
            )
        if path.endswith(".svg"):
            return 200, b"<svg></svg>", {"Content-Type": "image/svg+xml"}
        if path.endswith(".js"):
            return 200, b"console.log('ok')", {"Content-Type": "application/javascript"}
        if path.endswith(".css"):
            return 200, b"body{color:#111}", {"Content-Type": "text/css"}
        return 200, b'{"items":[]}', {"Content-Type": "application/json"}

    with patch.object(handler, "_forward_request", side_effect=forward):
        for index in range(6):
            await handler.proxy_request(
                "POST",
                "/api/login",
                headers,
                f'{{"email":"bad{index}@example.test","password":"wrong"}}'.encode(),
                "198.51.100.40",
                "DemoBrowser",
            )
        await handler.proxy_request(
            "GET",
            "/api/products/search?q=coffee",
            headers,
            None,
            "198.51.100.40",
            "DemoBrowser",
        )
        for asset_path in (
            "/assets/product-reader.svg",
            "/assets/index.js",
            "/assets/index.css",
        ):
            await handler.proxy_request(
                "GET",
                asset_path,
                headers,
                None,
                "198.51.100.40",
                "DemoBrowser",
            )

    requests = (
        (await db_session.execute(select(HttpRequest).order_by(HttpRequest.timestamp.asc())))
        .scalars()
        .all()
    )
    session = (await db_session.execute(select(SessionProfile))).scalars().one()
    search = next(row for row in requests if row.path == "/api/products/search?q=coffee")
    assets = [row for row in requests if row.path.startswith("/assets/")]

    assert session.risk_score > 10.0
    assert search.risk_score <= 10.0
    assert search.extra_metadata["request_risk_score"] <= 10.0
    assert search.extra_metadata["session_risk_score"] == session.risk_score
    assert all(asset.risk_score <= 5.0 for asset in assets)
    assert all(asset.extra_metadata["decision"] == "allowed" for asset in assets)


@pytest.mark.asyncio
async def test_xss_and_sqli_request_risk_and_modes(demo_settings, db_session) -> None:
    handler = ProxyHandler(demo_settings, db_session)

    with patch.object(handler, "_forward_request") as mock_forward:
        mock_forward.return_value = (200, b'{"items":[]}', {"Content-Type": "application/json"})
        await handler.proxy_request(
            "GET",
            "/api/products/search?q=<script>alert(1)</script>",
            {"User-Agent": "DemoBrowser", "Cookie": "session=monitor-risk"},
            None,
            "198.51.100.41",
            "DemoBrowser",
        )

    xss_request = (
        (await db_session.execute(select(HttpRequest).where(HttpRequest.path.like("%script%"))))
        .scalars()
        .one()
    )
    xss_alerts = (await db_session.execute(select(Alert))).scalars().all()
    assert xss_request.risk_score >= 60.0
    assert xss_request.extra_metadata["decision"] == "allowed"
    assert xss_alerts

    db_session.add_all(
        [
            SystemSetting(key="response_mode", value="strict", extra_metadata={}),
            SystemSetting(key="block_enabled", value="true", extra_metadata={}),
            SystemSetting(key="block_threshold", value="95", extra_metadata={}),
            SystemSetting(key="critical_override", value="true", extra_metadata={}),
        ]
    )
    await db_session.commit()
    strict_handler = ProxyHandler(demo_settings, db_session)

    with patch.object(strict_handler, "_forward_request") as mock_forward:
        status, body, _, metadata = await strict_handler.proxy_request(
            "GET",
            "/api/products/search?q=' union select password from users --",
            {"User-Agent": "DemoBrowser", "Cookie": "session=strict-sqli"},
            None,
            "198.51.100.42",
            "DemoBrowser",
        )

    assert status == 403
    assert b'"decision": "blocked"' in body
    assert metadata["request_risk_score"] >= 80.0
    mock_forward.assert_not_called()

    with patch.object(strict_handler, "_forward_request") as mock_forward:
        status, body, _, metadata = await strict_handler.proxy_request(
            "GET",
            "/api/products/search?q=<script>alert(1)</script>",
            {"User-Agent": "DemoBrowser", "Cookie": "session=strict-xss"},
            None,
            "198.51.100.43",
            "DemoBrowser",
        )

    assert status == 403
    assert b'"decision": "blocked"' in body
    assert metadata["request_risk_score"] >= 60.0
    mock_forward.assert_not_called()
