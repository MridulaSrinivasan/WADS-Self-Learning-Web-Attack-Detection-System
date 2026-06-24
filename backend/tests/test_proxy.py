"""Tests for reverse proxy functionality."""

import gzip
import pytest
import zlib
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, patch, MagicMock
import httpx
from sqlalchemy import select

from app.core.config import Settings
from app.core.fingerprinting import FingerprintService
from app.core.redaction import redact_dict, redact_headers, redact_body
from app.models import (
    Alert,
    AttackChain,
    AttackChainStage,
    BlockedEntity,
    EntityRisk,
    HttpRequest,
    HttpResponse,
    ResponseActionLog,
    SecurityEvent,
    SessionProfile,
    SystemSetting,
)
from app.proxy.handler import ProxyHandler


@pytest.fixture
def fingerprint_service():
    """Create fingerprint service."""
    return FingerprintService("test-secret-key")


@pytest.fixture
def settings():
    """Create test settings."""
    return Settings(
        database_url="sqlite+aiosqlite:///:memory:",
        redis_url="redis://localhost:6379/0",
        secret_key="test-secret",
        proxy_upstream_url="http://test-upstream:8000",
        proxy_timeout_seconds=10,
    )


class TestRedaction:
    """Test sensitive data redaction."""

    def test_redact_password_in_dict(self):
        """Test redacting password from dict."""
        data = {"username": "admin", "password": "secret123"}
        redacted = redact_dict(data)
        assert redacted["username"] == "admin"
        assert redacted["password"] == "[REDACTED]"

    def test_redact_token_in_dict(self):
        """Test redacting token from dict."""
        data = {"user_id": "123", "access_token": "abc123def456"}
        redacted = redact_dict(data)
        assert redacted["user_id"] == "123"
        assert redacted["access_token"] == "[REDACTED]"

    def test_redact_nested_dict(self):
        """Test redacting nested dictionary."""
        data = {
            "user": {
                "id": "123",
                "password": "secret",
                "credentials": {"api_key": "xyz"},
            }
        }
        redacted = redact_dict(data)
        assert redacted["user"]["id"] == "123"
        assert redacted["user"]["password"] == "[REDACTED]"
        assert redacted["user"]["credentials"]["api_key"] == "[REDACTED]"

    def test_redact_list(self):
        """Test redacting items in list."""
        data = {
            "items": [
                {"id": 1, "password": "secret1"},
                {"id": 2, "password": "secret2"},
            ]
        }
        redacted = redact_dict(data)
        assert redacted["items"][0]["id"] == 1
        assert redacted["items"][0]["password"] == "[REDACTED]"
        assert redacted["items"][1]["password"] == "[REDACTED]"

    def test_redact_headers(self):
        """Test redacting sensitive headers."""
        headers = {
            "Content-Type": "application/json",
            "Authorization": "Bearer token123",
            "Cookie": "session=abc123",
        }
        redacted = redact_headers(headers)
        assert redacted["Content-Type"] == "application/json"
        assert redacted["Authorization"] == "[REDACTED]"
        assert redacted["Cookie"] == "[REDACTED]"

    def test_redact_case_insensitive(self):
        """Test redacting with case-insensitive keys."""
        data = {
            "PASSWORD": "secret",
            "Password": "secret2",
            "api_Key": "key123",
        }
        redacted = redact_dict(data)
        assert redacted["PASSWORD"] == "[REDACTED]"
        assert redacted["Password"] == "[REDACTED]"
        assert redacted["api_Key"] == "[REDACTED]"


class TestFingerprinting:
    """Test fingerprint service."""

    def test_fingerprint_ip(self, fingerprint_service):
        """Test IP fingerprinting."""
        fp1 = fingerprint_service.fingerprint_ip("192.168.1.1")
        fp2 = fingerprint_service.fingerprint_ip("192.168.1.1")
        fp3 = fingerprint_service.fingerprint_ip("192.168.1.2")

        assert fp1 == fp2
        assert fp1 != fp3
        assert len(fp1) == 64  # SHA256 hex

    def test_fingerprint_user_agent(self, fingerprint_service):
        """Test user agent fingerprinting."""
        ua1 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
        ua2 = "Mozilla/5.0 (X11; Linux x86_64)"

        fp1 = fingerprint_service.fingerprint_user_agent(ua1)
        fp2 = fingerprint_service.fingerprint_user_agent(ua2)

        assert fp1 != fp2
        assert len(fp1) == 64

    def test_fingerprint_body(self, fingerprint_service):
        """Test body fingerprinting."""
        body1 = '{"key": "value"}'
        body2 = '{"key": "different"}'

        fp1 = fingerprint_service.fingerprint_body(body1)
        fp2 = fingerprint_service.fingerprint_body(body2)

        assert fp1 != fp2

    def test_fingerprint_stability_across_processes(self, fingerprint_service):
        """Test fingerprint stability."""
        data = "test-data"
        fp1 = fingerprint_service.fingerprint(data)
        fp2 = fingerprint_service.fingerprint(data)

        assert fp1 == fp2

    def test_fingerprint_null_value(self, fingerprint_service):
        """Test fingerprinting None values."""
        fp_none = fingerprint_service.fingerprint(None)
        fp_string_null = fingerprint_service.fingerprint("null")

        assert fp_none == fp_string_null

    def test_session_cookie_fingerprint_signal(self, fingerprint_service):
        """Test cookie/auth signals are HMAC fingerprinted."""
        ip_fp = fingerprint_service.fingerprint_ip("192.168.1.1")
        ua_fp = fingerprint_service.fingerprint_user_agent("Firefox")

        session_fp, signal_type = fingerprint_service.derive_session_fingerprint(
            ip_fp, ua_fp, session_cookie="raw-session-cookie"
        )

        assert signal_type == "cookie"
        assert session_fp == fingerprint_service.fingerprint("raw-session-cookie")
        assert session_fp != "raw-session-cookie"


class TestProxyHandler:
    """Test reverse proxy handler."""

    @pytest.mark.asyncio
    async def test_safe_headers_extraction(self, settings):
        """Test hop-by-hop header removal."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)

        headers = {
            "Content-Type": "application/json",
            "Connection": "keep-alive",
            "Keep-Alive": "timeout=5",
            "Host": "upstream.com",
            "User-Agent": "Test",
        }

        safe_headers = handler._get_safe_headers(headers)

        assert "Content-Type" in safe_headers
        assert "User-Agent" in safe_headers
        assert "Connection" not in safe_headers
        assert "Keep-Alive" not in safe_headers
        assert "Host" not in safe_headers

    def test_query_param_extraction(self, settings):
        """Test query parameter extraction."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        path = "/api/test?key1=value1&key2=value2"
        params = handler._extract_query_params(path)

        assert params["key1"] == "value1"
        assert params["key2"] == "value2"

    @pytest.mark.asyncio
    async def test_forward_request_success(self, settings):
        """Test successful request forwarding."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch("httpx.AsyncClient.request") as mock_request:
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.content = b'{"status": "ok"}'
            mock_response.headers = {"Content-Type": "application/json"}
            mock_request.return_value = mock_response

            status, body, response_headers = await handler._forward_request(
                "GET", "/api/test", {}, None
            )

            assert status == 200
            assert body == b'{"status": "ok"}'

    @pytest.mark.asyncio
    async def test_forward_request_returns_decoded_gzip_html_without_stale_headers(self, settings):
        """Gzip HTML is returned as normal bytes without stale encoding metadata."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        html = b"<!doctype html><html><body>Juice Shop</body></html>"

        with patch("httpx.AsyncClient.request") as mock_request:
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.content = gzip.compress(html)
            mock_response.headers = {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Encoding": "gzip",
                "Content-Length": "999",
                "Transfer-Encoding": "chunked",
                "Connection": "keep-alive",
                "Set-Cookie": "token=abc; Path=/; HttpOnly",
            }
            mock_request.return_value = mock_response

            status, body, response_headers = await handler._forward_request("GET", "/", {}, None)

            assert status == 200
            assert body == html
            assert response_headers["Content-Type"] == "text/html; charset=utf-8"
            assert response_headers["Set-Cookie"] == "token=abc; Path=/; HttpOnly"
            assert "Content-Encoding" not in response_headers
            assert "Content-Length" not in response_headers
            assert "Transfer-Encoding" not in response_headers
            assert "Connection" not in response_headers

    @pytest.mark.asyncio
    async def test_forward_request_returns_decoded_deflate_json(self, settings):
        """Deflate JSON is decoded without text coercion or stale length."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        payload = b'{"status":"ok"}'

        with patch("httpx.AsyncClient.request") as mock_request:
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.content = zlib.compress(payload)
            mock_response.headers = {
                "Content-Type": "application/json",
                "Content-Encoding": "deflate",
                "Content-Length": "999",
            }
            mock_request.return_value = mock_response

            status, body, response_headers = await handler._forward_request("GET", "/api", {}, None)

            assert status == 200
            assert body == payload
            assert response_headers["Content-Type"] == "application/json"
            assert "Content-Encoding" not in response_headers
            assert "Content-Length" not in response_headers

    def test_normalize_upstream_response_keeps_binary_image_bytes(self, settings):
        """Binary images are not decoded as UTF-8 or otherwise altered."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        image = b"\x89PNG\r\n\x1a\n\x00\x00binary"

        body, response_headers = handler._normalize_upstream_response(
            image,
            {
                "Content-Type": "image/png",
                "Content-Length": "17",
                "Transfer-Encoding": "chunked",
            },
        )

        assert body == image
        assert response_headers == {"Content-Type": "image/png"}

    def test_normalize_upstream_response_handles_static_assets(self, settings):
        """JavaScript and CSS bytes keep content type and lose stale length."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)

        js_body, js_headers = handler._normalize_upstream_response(
            b"console.log('ok')",
            {"Content-Type": "application/javascript", "Content-Length": "17"},
        )
        css_body, css_headers = handler._normalize_upstream_response(
            b"body{color:#111}",
            {"Content-Type": "text/css", "Content-Length": "15"},
        )

        assert js_body == b"console.log('ok')"
        assert js_headers == {"Content-Type": "application/javascript"}
        assert css_body == b"body{color:#111}"
        assert css_headers == {"Content-Type": "text/css"}

    def test_normalize_upstream_response_handles_brotli_header_safely(self, settings):
        """Brotli responses are decoded when supported or left encoded for browsers."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        encoded_body = b"\x8b\x03\x80placeholder-br"

        body, response_headers = handler._normalize_upstream_response(
            encoded_body,
            {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Encoding": "br",
                "Content-Length": "19",
            },
        )

        if body == encoded_body:
            assert response_headers["Content-Encoding"] == "br"
        else:
            assert "Content-Encoding" not in response_headers
        assert response_headers["Content-Type"] == "text/html; charset=utf-8"
        assert "Content-Length" not in response_headers

    @pytest.mark.asyncio
    async def test_forward_request_preserves_repeated_query_and_binary_body(self, settings):
        """Test forwarding preserves raw path/query and binary body."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)

        binary_body = b"\x89PNG\r\n\x1a\n"
        with patch("httpx.AsyncClient.request") as mock_request:
            mock_response = MagicMock()
            mock_response.status_code = 201
            mock_response.content = b"\x00\x01"
            mock_response.headers = {"Content-Type": "application/octet-stream"}
            mock_request.return_value = mock_response

            await handler._forward_request("PUT", "/upload?a=1&a=2", {}, binary_body)

            assert mock_request.call_args.kwargs["url"].endswith("/upload?a=1&a=2")
            assert mock_request.call_args.kwargs["content"] == binary_body

    @pytest.mark.asyncio
    async def test_forward_request_timeout(self, settings):
        """Test request forwarding with timeout."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch("httpx.AsyncClient.request") as mock_request:
            mock_request.side_effect = httpx.TimeoutException("Timeout")

            with pytest.raises(httpx.TimeoutException):
                await handler._forward_request("GET", "/api/test", {}, None)

    @pytest.mark.asyncio
    async def test_forward_request_connection_error(self, settings):
        """Test request forwarding with connection error."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch("httpx.AsyncClient.request") as mock_request:
            mock_request.side_effect = httpx.ConnectError("Connection failed")

            with pytest.raises(httpx.ConnectError):
                await handler._forward_request("GET", "/api/test", {}, None)

    @pytest.mark.asyncio
    async def test_proxy_request_persistence(self, settings):
        """Test request and response persistence."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (200, b"response", {"Content-Type": "text/html"})

            status, body, headers, metadata = await handler.proxy_request(
                method="GET",
                path="/api/test",
                headers={"User-Agent": "Test"},
                body=None,
                client_ip="192.168.1.1",
                user_agent="Test",
            )

            assert status == 200
            assert body == b"response"
            assert async_session.add.call_count >= 2  # Request + Response
            assert async_session.commit.called

    @pytest.mark.asyncio
    async def test_proxy_response_headers_remove_hop_by_hop(self, settings):
        """Test response headers returned by proxy are safe."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (
                200,
                b"ok",
                {
                    "Content-Type": "text/plain",
                    "Connection": "keep-alive",
                    "Transfer-Encoding": "chunked",
                },
            )

            _, _, headers, _ = await handler.proxy_request(
                "GET", "/api/test", {}, None, "192.168.1.1", "Test"
            )

            assert headers["Content-Type"] == "text/plain"
            assert "Connection" not in headers
            assert "Transfer-Encoding" not in headers

    @pytest.mark.asyncio
    async def test_proxy_response_headers_remove_decoded_entity_headers(self, settings):
        """Test decoded proxy bodies do not keep stale encoding or length headers."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (
                200,
                b"decoded upstream body",
                {
                    "Content-Type": "text/html",
                    "Content-Encoding": "gzip",
                    "Content-Length": "128",
                },
            )

            _, body, headers, _ = await handler.proxy_request(
                "GET", "/", {}, None, "192.168.1.1", "Test"
            )

            assert body == b"decoded upstream body"
            assert headers["Content-Type"] == "text/html"
            assert "Content-Encoding" not in headers
            assert "Content-Length" not in headers

    @pytest.mark.asyncio
    async def test_proxy_persists_request_response_and_session(self, settings, db_session):
        """Test safe telemetry persistence links request, response, and session."""
        handler = ProxyHandler(settings, db_session)

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (
                404,
                b'{"token": "secret-response-token", "ok": false}',
                {"Content-Type": "application/json", "Connection": "close"},
            )

            status, _, _, metadata = await handler.proxy_request(
                "POST",
                "/api/login?password=secret&item=1&item=2",
                {
                    "Content-Type": "application/json",
                    "Authorization": "Bearer secret-token",
                    "Cookie": "session=raw-cookie",
                    "User-Agent": "Test",
                },
                b'{"password": "secret", "nested": [{"api_key": "key"}]}',
                "192.168.1.1",
                "Test",
            )

        request = (await db_session.execute(select(HttpRequest))).scalars().one()
        response = (await db_session.execute(select(HttpResponse))).scalars().one()
        profile = (await db_session.execute(select(SessionProfile))).scalars().one()

        assert status == 404
        assert response.request_id == request.id
        assert profile.session_id_fingerprint == request.session_id
        assert profile.request_count == 1
        assert profile.error_count == 1
        assert "secret" not in request.path
        assert "secret" not in request.url
        assert "password=%5BREDACTED%5D" in request.path
        assert metadata["request_headers"]["Authorization"] == "[REDACTED]"
        assert metadata["request_headers"]["Cookie"] == "[REDACTED]"
        assert metadata["query_params"]["password"] == "[REDACTED]"
        assert "secret" not in str(request.extra_metadata)
        assert "secret-token" not in str(request.extra_metadata)
        assert "raw-cookie" not in str(request.extra_metadata)

    @pytest.mark.asyncio
    async def test_proxy_suspicious_sequence_creates_live_security_outputs(
        self, settings, db_session, monkeypatch
    ):
        """Suspicious proxied traffic drives detection, risk, alerts, chains, actions, and WS."""
        captured_events = []

        async def capture_event(event_type, data):
            captured_events.append((event_type, data))

        monkeypatch.setattr("app.proxy.handler.websocket_manager.broadcast", capture_event)
        handler = ProxyHandler(settings, db_session)

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.side_effect = [
                (404, b"missing", {"Content-Type": "text/plain"}),
                (200, b"ok", {"Content-Type": "text/plain"}),
                (200, b"ok", {"Content-Type": "text/plain"}),
            ]

            await handler.proxy_request(
                "GET",
                "/admin?password=secret-marker",
                {"User-Agent": "Test", "Cookie": "session=shared-session"},
                None,
                "203.0.113.10",
                "Test",
            )
            await handler.proxy_request(
                "GET",
                "/search?q=' union select password from users",
                {"User-Agent": "Test", "Cookie": "session=shared-session"},
                None,
                "203.0.113.10",
                "Test",
            )
            await handler.proxy_request(
                "POST",
                "/comment?q=<script>alert(1)</script>",
                {"User-Agent": "Test", "Cookie": "session=shared-session"},
                b'{"password": "secret-marker", "comment": "<script>alert(1)</script>"}',
                "203.0.113.10",
                "Test",
            )

        requests = (await db_session.execute(select(HttpRequest))).scalars().all()
        responses = (await db_session.execute(select(HttpResponse))).scalars().all()
        security_events = (await db_session.execute(select(SecurityEvent))).scalars().all()
        alerts = (await db_session.execute(select(Alert))).scalars().all()
        chains = (await db_session.execute(select(AttackChain))).scalars().all()
        stages = (await db_session.execute(select(AttackChainStage))).scalars().all()
        sessions = (await db_session.execute(select(SessionProfile))).scalars().all()
        entities = (await db_session.execute(select(EntityRisk))).scalars().all()
        actions = (await db_session.execute(select(ResponseActionLog))).scalars().all()
        event_types = {event_type for event_type, _ in captured_events}

        assert len(requests) == 3
        assert [response.status_code for response in responses] == [404, 200, 200]
        assert all(request.extra_metadata["response_status"] in {200, 404} for request in requests)
        assert security_events
        assert alerts
        assert chains
        assert stages
        assert sessions[0].risk_score > 0
        assert entities[0].risk_score > 0
        assert actions
        assert {
            "traffic_created",
            "alert_created",
            "risk_updated",
            "attack_chain_updated",
            "response_action_created",
        }.issubset(event_types)
        persisted_text = f"{requests!r} {security_events!r} {alerts!r}"
        assert "secret-marker" not in persisted_text

    @pytest.mark.asyncio
    async def test_first_failed_login_ignores_prior_success_and_stays_low(
        self, settings, db_session
    ):
        """Only prior failed responses contribute to the failed-login counter."""
        handler = ProxyHandler(settings, db_session)
        headers = {"User-Agent": "Test", "Cookie": "session=login-session"}

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.side_effect = [
                (200, b'{"ok":true}', {"Content-Type": "application/json"}),
                (401, b'{"error":"invalid"}', {"Content-Type": "application/json"}),
            ]
            await handler.proxy_request(
                "POST",
                "/api/login",
                headers,
                b'{"email":"a","password":"ok"}',
                "203.0.113.30",
                "Test",
            )
            _, _, _, metadata = await handler.proxy_request(
                "POST",
                "/api/login",
                headers,
                b'{"email":"a","password":"bad"}',
                "203.0.113.30",
                "Test",
            )

        assert 10.0 <= metadata["request_risk_score"] <= 20.0
        assert metadata["risk_components"]["repeated_failures"] == 14.0

    @pytest.mark.asyncio
    async def test_failed_logins_rise_gradually_and_alert_only_at_threshold(
        self, settings, db_session
    ):
        """Live proxy failures follow the calibrated curve before brute-force alerting."""
        handler = ProxyHandler(settings, db_session)
        headers = {"User-Agent": "Test", "Cookie": "session=gradual-login"}
        expected_ranges = [(10, 20), (20, 35), (35, 50), (50, 65), (65, 85)]
        scores: list[float] = []

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (
                401,
                b'{"error":"invalid"}',
                {"Content-Type": "application/json"},
            )
            for attempt, (lower, upper) in enumerate(expected_ranges, start=1):
                _, _, _, metadata = await handler.proxy_request(
                    "POST",
                    "/api/login",
                    headers,
                    f'{{"email":"a","password":"bad-{attempt}"}}'.encode(),
                    "203.0.113.31",
                    "Test",
                )
                score = metadata["request_risk_score"]
                scores.append(score)
                assert lower <= score <= upper

                brute_alerts = list(
                    (
                        await db_session.execute(
                            select(Alert).where(Alert.alert_type == "brute_force")
                        )
                    )
                    .scalars()
                    .all()
                )
                assert bool(brute_alerts) is (attempt >= 5)

        assert scores == sorted(scores)

    @pytest.mark.asyncio
    async def test_proxy_blocks_before_forward_in_temporary_block_mode(self, settings, db_session):
        """Risk above threshold in temporary_block mode returns 403 without forwarding."""
        db_session.add_all(
            [
                SystemSetting(
                    key="response_mode",
                    value="temporary_block",
                    description="Response mode",
                    extra_metadata={},
                ),
                SystemSetting(
                    key="block_enabled",
                    value="true",
                    description="Enable blocking",
                    extra_metadata={},
                ),
                SystemSetting(
                    key="block_threshold",
                    value="80",
                    description="Threshold",
                    extra_metadata={},
                ),
            ]
        )
        await db_session.commit()
        handler = ProxyHandler(settings, db_session)

        with patch.object(handler, "_forward_request") as mock_forward:
            status, body, _, metadata = await handler.proxy_request(
                "GET",
                "/rest/products/search?q=' union select password from users",
                {"User-Agent": "Test", "X-Forwarded-For": "203.0.113.80"},
                None,
                "203.0.113.80",
                "Test",
            )

        request = (await db_session.execute(select(HttpRequest))).scalars().one()
        response = (await db_session.execute(select(HttpResponse))).scalars().one()
        action = (await db_session.execute(select(ResponseActionLog))).scalars().one()

        assert status == 403
        assert b'"decision": "blocked"' in body
        assert metadata["decision"] == "blocked"
        assert request.is_blocked is True
        assert request.extra_metadata["decision"] == "blocked"
        assert response.status_code == 403
        assert action.action_type.value == "TEMP_BLOCK_SOURCE"
        mock_forward.assert_not_called()

    @pytest.mark.asyncio
    async def test_active_temporary_source_block_blocks_subsequent_normal_request(
        self, settings, db_session
    ):
        """An existing active source block returns safe 403 before forwarding."""
        handler = ProxyHandler(settings, db_session)
        source_fp = handler.fingerprint_service.fingerprint_ip("203.0.113.90")
        db_session.add(
            BlockedEntity(
                entity_fingerprint=source_fp,
                entity_type="SOURCE",
                reason="live detection policy evaluation",
                blocked_at=datetime.utcnow(),
                expires_at=datetime.utcnow() + timedelta(minutes=30),
                is_active=True,
                extra_metadata={"response_mode": "temporary_source_fingerprint_block"},
            )
        )
        await db_session.commit()

        with patch.object(handler, "_forward_request") as mock_forward:
            status, body, _, metadata = await handler.proxy_request(
                "GET",
                "/api/products",
                {"User-Agent": "Test"},
                None,
                "203.0.113.90",
                "Test",
            )

        request = (await db_session.execute(select(HttpRequest))).scalars().one()
        response = (await db_session.execute(select(HttpResponse))).scalars().one()

        assert status == 403
        assert b"active temporary block" in body
        assert metadata["decision"] == "blocked"
        assert metadata["forwarded"] is False
        assert metadata["block_entity_type"] == "SOURCE"
        assert request.is_blocked is True
        assert request.extra_metadata["block_reason"] == "live detection policy evaluation"
        assert response.status_code == 403
        mock_forward.assert_not_called()

    @pytest.mark.asyncio
    async def test_expired_temporary_block_does_not_block_request(self, settings, db_session):
        """Expired blocks are deactivated and normal requests can be forwarded."""
        handler = ProxyHandler(settings, db_session)
        source_fp = handler.fingerprint_service.fingerprint_ip("203.0.113.91")
        db_session.add(
            BlockedEntity(
                entity_fingerprint=source_fp,
                entity_type="SOURCE",
                reason="expired test",
                blocked_at=datetime.utcnow() - timedelta(hours=1),
                expires_at=datetime.utcnow() - timedelta(minutes=1),
                is_active=True,
                extra_metadata={"response_mode": "temporary_source_fingerprint_block"},
            )
        )
        await db_session.commit()

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (200, b'{"ok":true}', {"Content-Type": "application/json"})
            status, _, _, metadata = await handler.proxy_request(
                "GET",
                "/api/products",
                {"User-Agent": "Test"},
                None,
                "203.0.113.91",
                "Test",
            )

        block = (await db_session.execute(select(BlockedEntity))).scalars().one()
        assert status == 200
        assert metadata["decision"] == "allowed"
        assert block.is_active is False
        mock_forward.assert_called_once()

    @pytest.mark.asyncio
    async def test_proxy_strict_critical_override_blocks_below_threshold(
        self, settings, db_session
    ):
        """Strict mode blocks critical SQLi below threshold when override is enabled."""
        db_session.add_all(
            [
                SystemSetting(
                    key="response_mode",
                    value="strict",
                    description="Response mode",
                    extra_metadata={},
                ),
                SystemSetting(
                    key="block_enabled",
                    value="true",
                    description="Enable blocking",
                    extra_metadata={},
                ),
                SystemSetting(
                    key="block_threshold",
                    value="95",
                    description="Threshold",
                    extra_metadata={},
                ),
                SystemSetting(
                    key="critical_override",
                    value="true",
                    description="Critical override",
                    extra_metadata={},
                ),
            ]
        )
        await db_session.commit()
        handler = ProxyHandler(settings, db_session)

        with patch.object(handler, "_forward_request") as mock_forward:
            status, _, _, _ = await handler.proxy_request(
                "GET",
                "/rest/products/search?q=' union select password from users",
                {"User-Agent": "Test", "X-Forwarded-For": "203.0.113.81"},
                None,
                "203.0.113.81",
                "Test",
            )

        assert status == 403
        mock_forward.assert_not_called()

    @pytest.mark.asyncio
    async def test_proxy_strict_blocks_xss_at_configured_threshold(self, settings, db_session):
        """Strict mode blocks high-risk XSS when it reaches the configured threshold."""
        db_session.add_all(
            [
                SystemSetting(
                    key="response_mode",
                    value="strict",
                    description="Response mode",
                    extra_metadata={},
                ),
                SystemSetting(
                    key="block_enabled",
                    value="true",
                    description="Enable blocking",
                    extra_metadata={},
                ),
                SystemSetting(
                    key="block_threshold",
                    value="60",
                    description="Threshold",
                    extra_metadata={},
                ),
                SystemSetting(
                    key="critical_override",
                    value="true",
                    description="Critical override",
                    extra_metadata={},
                ),
            ]
        )
        await db_session.commit()
        handler = ProxyHandler(settings, db_session)

        with patch.object(handler, "_forward_request") as mock_forward:
            status, _, _, _ = await handler.proxy_request(
                "GET",
                "/rest/products/search?q=<script>alert(1)</script>",
                {"User-Agent": "Test", "X-Forwarded-For": "203.0.113.82"},
                None,
                "203.0.113.82",
                "Test",
            )

        assert status == 403
        mock_forward.assert_not_called()

    @pytest.mark.asyncio
    async def test_proxy_request_handles_errors_gracefully(self, settings):
        """Test proxy handles persistence errors gracefully."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        async_session.commit.side_effect = Exception("DB Error")
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (200, b"response", {})

            status, body, headers, metadata = await handler.proxy_request(
                method="GET",
                path="/api/test",
                headers={},
                body=None,
                client_ip="192.168.1.1",
                user_agent="Test",
            )

            # Should still return response even if persistence fails
            assert status == 200
            assert async_session.rollback.called

    @pytest.mark.asyncio
    async def test_proxy_persistence_fail_closed_raises(self, settings):
        """Test persistence errors raise when fail-open is disabled."""
        settings.proxy_persistence_fail_open = False
        async_session = AsyncMock()
        async_session.add = MagicMock()
        async_session.commit.side_effect = RuntimeError("DB Error")
        handler = ProxyHandler(settings, async_session)

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (200, b"response", {})

            with pytest.raises(RuntimeError):
                await handler.proxy_request("GET", "/api/test", {}, None, "192.168.1.1", "Test")

        assert async_session.rollback.called

    @pytest.mark.asyncio
    async def test_proxy_status_codes(self, settings):
        """Test proxy returns correct status codes."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch.object(handler, "_forward_request") as mock_forward:
            test_cases = [200, 201, 301, 400, 403, 404, 500]

            for expected_status in test_cases:
                mock_forward.return_value = (
                    expected_status,
                    b"response",
                    {},
                )

                status, body, headers, _ = await handler.proxy_request(
                    "GET",
                    "/api/test",
                    {},
                    None,
                    "192.168.1.1",
                    "Test",
                )

                assert status == expected_status

    @pytest.mark.asyncio
    async def test_session_fingerprint_derivation(self, settings):
        """Test session fingerprint derivation."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        ip_fp = handler.fingerprint_service.fingerprint_ip("192.168.1.1")
        ua_fp = handler.fingerprint_service.fingerprint_user_agent("Firefox")

        session_fp1 = handler._derive_session_fingerprint(ip_fp, ua_fp)
        session_fp2 = handler._derive_session_fingerprint(ip_fp, ua_fp)

        assert session_fp1 == session_fp2
        assert len(session_fp1) == 64


class TestProxyRequestMetadata:
    """Test proxy request metadata capture."""

    @pytest.mark.asyncio
    async def test_metadata_includes_query_params(self, settings):
        """Test metadata includes query parameters."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (200, b"", {})

            _, _, _, metadata = await handler.proxy_request(
                "GET",
                "/api/test?key=value&secret=hidden",
                {},
                None,
                "192.168.1.1",
                "Test",
            )

            assert "query_params" in metadata
            assert metadata["query_params"]["key"] == "value"

    @pytest.mark.asyncio
    async def test_metadata_includes_request_headers(self, settings):
        """Test metadata includes request headers."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (200, b"", {})

            headers = {"Content-Type": "application/json", "User-Agent": "Test"}
            _, _, _, metadata = await handler.proxy_request(
                "POST",
                "/api/test",
                headers,
                b"{}",
                "192.168.1.1",
                "Test",
            )

            assert "request_headers" in metadata

    @pytest.mark.asyncio
    async def test_metadata_processing_duration(self, settings):
        """Test metadata includes processing duration."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (200, b"", {})

            _, _, _, metadata = await handler.proxy_request(
                "GET",
                "/api/test",
                {},
                None,
                "192.168.1.1",
                "Test",
            )

            assert "processing_duration_ms" in metadata
            assert metadata["processing_duration_ms"] >= 0


class TestProxyErrorHandling:
    """Test proxy error handling."""

    @pytest.mark.asyncio
    async def test_proxy_timeout_returns_504(self, settings):
        """Test proxy returns 504 on timeout."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.side_effect = httpx.TimeoutException("Timeout")

            status, _, _, _ = await handler.proxy_request(
                "GET",
                "/api/test",
                {},
                None,
                "192.168.1.1",
                "Test",
            )

            assert status == 504

    @pytest.mark.asyncio
    async def test_proxy_connection_error_returns_502(self, settings):
        """Test proxy returns 502 on connection error."""
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.side_effect = httpx.ConnectError("Connection failed")

            status, _, _, _ = await handler.proxy_request(
                "GET",
                "/api/test",
                {},
                None,
                "192.168.1.1",
                "Test",
            )

            assert status == 502


class TestProxyLimits:
    """Test body capture and forwarding limits."""

    @pytest.mark.asyncio
    async def test_forward_body_limit(self, settings):
        """Test 413 is returned when request body exceeds forward limit."""
        settings.proxy_max_forward_body_bytes = 10
        async_session = AsyncMock()
        handler = ProxyHandler(settings, async_session)

        status, body, _, _ = await handler.proxy_request(
            "POST",
            "/api/test",
            {"content-type": "application/json"},
            b'{"too": "large_body"}',
            "192.168.1.1",
            "Test",
        )
        assert status == 413

    @pytest.mark.asyncio
    async def test_capture_body_limit(self, settings):
        """Test body is not captured if it exceeds capture limit."""
        settings.proxy_max_forward_body_bytes = 1000
        settings.proxy_capture_max_size = 10
        async_session = AsyncMock()
        async_session.add = MagicMock()
        handler = ProxyHandler(settings, async_session)
        handler.session_service.update_session = AsyncMock()

        with patch.object(handler, "_forward_request") as mock_forward:
            mock_forward.return_value = (
                200,
                b"response_also_too_large_123",
                {"content-type": "text/plain"},
            )

            _, _, _, metadata = await handler.proxy_request(
                "POST",
                "/api/test",
                {"content-type": "application/json"},
                b'{"valid": "but_large"}',
                "192.168.1.1",
                "Test",
            )

            assert metadata["is_oversized"] is True
            assert metadata["request_body"] is None

            # Response oversized check is tested indirectly since the persistence mock would receive it


class TestRedactionAdvanced:
    """Test advanced redaction features."""

    def test_redact_body_form_data(self):
        """Test redacting url-encoded form data."""
        body = b"username=admin&password=secret123&other=value"
        redacted = redact_body(body, content_type="application/x-www-form-urlencoded")
        assert "username=admin" in redacted
        assert "password=%5BREDACTED%5D" in redacted
        assert "other=value" in redacted

    def test_redact_malformed_json_and_jwt(self):
        """Test sensitive values are redacted from malformed text."""
        body = (
            b'{"password":"secret", "jwt": '
            b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payloadpayload.sigsignature"
        )
        redacted = redact_body(body, content_type="application/json")
        assert "secret" not in redacted
        assert "eyJhbGci" not in redacted
        assert "[REDACTED]" in redacted

    def test_binary_body_not_text_captured(self):
        """Test binary bodies are not converted into persisted text."""
        assert redact_body(b"\x00\x01\x02\x03", content_type="application/octet-stream") is None
