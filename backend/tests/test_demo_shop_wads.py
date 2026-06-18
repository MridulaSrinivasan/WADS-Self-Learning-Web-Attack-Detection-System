"""WADS integration tests for the local demo-shop upstream routes."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import select

from app.core.config import Settings
from app.models import Alert, AttackChain, HttpRequest, SecurityEvent, SystemSetting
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
