"""Reverse proxy handler for forwarding traffic and capturing metadata."""

import json
import logging
import time
from typing import Optional, Any
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from ..core.config import Settings
from ..core.fingerprinting import FingerprintService
from ..core.redaction import redact_headers, redact_query_params, redact_body
from ..models import HttpRequest, HttpResponse
from ..services.session_service import SessionService

logger = logging.getLogger(__name__)

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}


class ProxyHandler:
    """Handle proxying requests to upstream target."""

    def __init__(self, settings: Settings, session: AsyncSession):
        self.settings = settings
        self.session = session
        self.fingerprint_service = FingerprintService(settings.fingerprint_secret)
        self.session_service = SessionService(session)
        self.upstream_url = settings.protected_target_url.rstrip("/")
        self.timeout = settings.proxy_timeout
        self.max_body_capture = settings.proxy_capture_max_size

    def _get_safe_headers(self, headers: dict[str, str]) -> dict[str, str]:
        """Extract safe headers, excluding hop-by-hop headers."""
        safe = {}
        for key, value in headers.items():
            key_lower = key.lower()
            if key_lower not in HOP_BY_HOP_HEADERS:
                safe[key] = value
        return safe

    def _extract_query_params(self, path: str) -> dict[str, Any]:
        """Extract query parameters from path."""
        parsed = urlparse(path)
        if not parsed.query:
            return {}
        params = parse_qs(parsed.query, keep_blank_values=True)
        return {k: v[0] if len(v) == 1 else v for k, v in params.items()}

    def _get_session_cookie_value(self, headers: dict[str, str]) -> Optional[str]:
        """Extract session cookie value from headers."""
        cookie_header = headers.get("cookie")
        if not cookie_header:
            return None
        for cookie in cookie_header.split(";"):
            cookie = cookie.strip()
            if "=" in cookie:
                key, value = cookie.split("=", 1)
                if key.strip().lower() in ("session", "sessionid", "sid"):
                    return value.strip()
        return None

    def _get_auth_token_value(self, headers: dict[str, str]) -> Optional[str]:
        """Extract authorization token from headers."""
        auth_header = headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            return auth_header[7:].strip()
        return None

    async def _forward_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: Optional[bytes],
    ) -> tuple[int, bytes, dict[str, str]]:
        """Forward request to upstream target."""
        url = f"{self.upstream_url}{path}"

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.request(
                    method=method,
                    url=url,
                    headers=headers,
                    content=body,
                    follow_redirects=True,
                )
                return response.status_code, response.content, dict(response.headers)
        except httpx.TimeoutException:
            logger.error(f"Proxy timeout for {method} {urlparse(url).path}")
            raise
        except httpx.ConnectError as e:
            logger.error(f"Proxy connection error for {method} {urlparse(url).path}: {e}")
            raise
        except Exception as e:
            logger.error(f"Proxy error for {method} {urlparse(url).path}: {e}")
            raise

    async def proxy_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: Optional[bytes],
        client_ip: str,
        user_agent: Optional[str],
    ) -> tuple[int, bytes, dict[str, str], dict[str, Any]]:
        """Proxy a request and capture telemetry.

        Performs redaction and fingerprinting to generate safe metadata
        without logging or persisting raw sensitive values.
        """
        request_id = uuid4()
        start_time = time.time()

        # Extract and fingerprint identifiers (raw values not persisted)
        ip_fp = self.fingerprint_service.fingerprint_ip(client_ip)
        ua_fp = self.fingerprint_service.fingerprint_user_agent(user_agent or "unknown")

        # Extract session signals (raw values not persisted)
        session_cookie = self._get_session_cookie_value(headers)
        auth_token = self._get_auth_token_value(headers)

        # Derive session fingerprint using strongest signal
        session_fp, session_signal_type = self.fingerprint_service.derive_session_fingerprint(
            ip_fp, ua_fp, session_cookie, auth_token
        )

        # Extract and redact query parameters and headers for telemetry
        query_params_raw = self._extract_query_params(path)
        query_params_safe = redact_query_params(query_params_raw)

        # Get safe headers for forwarding (preserve originals for upstream)
        headers_for_upstream = self._get_safe_headers(headers)
        headers_for_telemetry = redact_headers(headers_for_upstream)

        content_type = headers.get("content-type")

        # Body size tracking and forward limit check
        body_size = len(body) if body else 0
        if body_size > self.settings.proxy_max_forward_body_bytes:
            return 413, b'{"error": "Payload Too Large"}', {"content-type": "application/json"}, {}

        is_oversized_capture = body_size > self.max_body_capture
        redacted_body = None
        if body and not is_oversized_capture:
            redacted_body = redact_body(body, content_type)

        body_fp = self.fingerprint_service.fingerprint_body(body)

        # Fingerprint request headers for telemetry
        headers_fp = self.fingerprint_service.fingerprint_body(
            json.dumps(headers_for_telemetry, sort_keys=True)
        )

        # Perform forward
        status_code: int = 502
        response_body: bytes = b""
        response_headers_dict: dict[str, str] = {}
        duration: float = 0.0

        try:
            status_code, response_body, response_headers_dict = await self._forward_request(
                method, path, headers_for_upstream, body
            )
        except httpx.TimeoutException:
            status_code = 504
        except (httpx.ConnectError, Exception):
            status_code = 502
        finally:
            duration = time.time() - start_time

        # Capture response telemetry
        response_headers_safe = redact_headers(dict(response_headers_dict))
        response_body_size = len(response_body) if response_body else 0
        is_response_oversized = response_body_size > self.max_body_capture
        response_content_type = response_headers_dict.get("content-type")

        redacted_response_body = None
        if response_body and not is_response_oversized:
            redacted_response_body = redact_body(response_body, response_content_type)

        response_body_fp = self.fingerprint_service.fingerprint_body(response_body)

        response_headers_fp = self.fingerprint_service.fingerprint_body(
            json.dumps(response_headers_safe, sort_keys=True)
        )

        # Prepare safe request metadata (no raw secrets or bodies)
        request_metadata: dict[str, Any] = {
            "request_id": str(request_id),
            "source_fingerprint": ip_fp,
            "user_agent_fingerprint": ua_fp,
            "session_fingerprint": session_fp,
            "session_signal_type": session_signal_type,
            "request_body_fingerprint": body_fp,
            "query_params": query_params_safe,
            "request_headers": headers_for_telemetry,
            "body_size": body_size,
            "content_type": content_type,
            "processing_duration_ms": duration * 1000,
            "forwarded": status_code not in (502, 504, 413),
            "is_oversized": is_oversized_capture,
            "request_body": redacted_body,
        }

        # Prepare safe response metadata
        response_metadata: dict[str, Any] = {
            "response_body_fingerprint": response_body_fp,
            "response_headers": response_headers_safe,
            "body_size": response_body_size,
            "content_type": response_content_type,
            "is_error": status_code >= 400,
            "is_oversized": is_response_oversized,
            "response_body": redacted_response_body,
        }

        # Persist request
        try:
            http_request = HttpRequest(
                id=request_id,
                session_id=session_fp,
                method=method,
                path=path,
                url=f"{self.upstream_url}{path}",
                source_ip_fingerprint=ip_fp,
                user_agent_fingerprint=ua_fp,
                request_body_hash=body_fp,
                headers_hash=headers_fp,
                extra_metadata=request_metadata,
            )
            self.session.add(http_request)
            await self.session.flush()

            # Persist response
            http_response = HttpResponse(
                request_id=request_id,
                status_code=status_code,
                response_body_hash=response_body_fp,
                headers_hash=response_headers_fp,
                extra_metadata=response_metadata,
            )
            self.session.add(http_response)
            await self.session.commit()
        except Exception as e:
            await self.session.rollback()
            logger.error(f"Failed to persist telemetry for request {request_id}: {e}")
            if not self.settings.proxy_persistence_fail_open:
                raise

        # Update session profile
        try:
            await self.session_service.update_session(session_fp, status_code >= 400)
        except Exception as e:
            logger.error(f"Failed to update session profile: {e}")

        return status_code, response_body, response_headers_dict, request_metadata

    def _derive_session_fingerprint(self, ip_fp: str, ua_fp: str) -> str:
        """Legacy method for backward compatibility."""
        session_data = f"{ip_fp}:{ua_fp}"
        return self.fingerprint_service.fingerprint_session(session_data)
