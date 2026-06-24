"""Reverse proxy handler for forwarding traffic and capturing metadata."""

import gzip
import json
import logging
import time
import zlib
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Any, Callable, cast
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
from uuid import uuid4

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from app.correlation import AttackChainCorrelator, CorrelationInput
from app.detection.behavior import BehaviorSnapshot, BehaviorTracker
from app.detection.features import STATIC_ASSET_EXTENSIONS, build_normalized_features
from app.detection.service import DetectionService
from app.models import (
    Alert,
    BlockedEntity,
    EntityRisk,
    ResponseActionLog,
    SecurityEvent,
    SystemSetting,
)
from app.ml.feature_schema import from_live_request
from app.ml.inference import ModelInferenceService
from app.ml.registry import FileModelRegistry
from app.response import DefensiveResponseService, ResponseContext, ResponseDecision, ResponseMode
from app.risk.scoring import RiskScorer
from app.websocket.manager import websocket_manager

from ..core.config import Settings
from ..core.fingerprinting import FingerprintService
from ..core.redaction import redact_headers, redact_query_params, redact_body
from ..models import HttpRequest, HttpResponse, SessionProfile
from ..services.session_service import SessionService

logger = logging.getLogger(__name__)
BODY_PREVIEW_LIMIT = 4096

try:
    import brotli
except ImportError:
    brotli = None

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

DECODED_RESPONSE_HEADERS = {
    "content-encoding",
    "content-length",
}
CONTENT_LENGTH_HEADERS = {"content-length"}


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
        self.max_response_body_capture = settings.proxy_response_capture_max_size
        self.ml_inference = ModelInferenceService(
            FileModelRegistry(Path(settings.models_dir).resolve())
        )

    def _safe_body_preview(self, redacted_body: Any, is_oversized: bool) -> Any:
        """Return a redacted body preview, never a complete captured body."""
        if redacted_body is None:
            return None
        if isinstance(redacted_body, (dict, list)):
            text = json.dumps(redacted_body, sort_keys=True)
        else:
            text = str(redacted_body)
        preview = text[:BODY_PREVIEW_LIMIT]
        if is_oversized or len(text) > BODY_PREVIEW_LIMIT:
            return f"{preview}[TRUNCATED]"
        return f"{preview}[BODY_PREVIEW]"

    def _get_safe_headers(self, headers: dict[str, str]) -> dict[str, str]:
        """Extract safe headers, excluding hop-by-hop headers."""
        safe = {}
        for key, value in headers.items():
            key_lower = key.lower()
            if key_lower not in HOP_BY_HOP_HEADERS:
                safe[key] = value
        return safe

    def _get_safe_response_headers(self, headers: dict[str, str]) -> dict[str, str]:
        """Return response headers that match the decoded body sent to clients."""
        safe = self._get_safe_headers(headers)
        return {
            key: value for key, value in safe.items() if key.lower() not in DECODED_RESPONSE_HEADERS
        }

    def _get_binary_safe_response_headers(
        self, headers: dict[str, str], *, remove_encoding: bool
    ) -> dict[str, str]:
        """Return browser-safe response headers for the exact bytes sent downstream."""
        safe = self._get_safe_headers(headers)
        excluded = set(CONTENT_LENGTH_HEADERS)
        if remove_encoding:
            excluded.add("content-encoding")
        return {key: value for key, value in safe.items() if key.lower() not in excluded}

    def _normalize_upstream_response(
        self, body: bytes, headers: dict[str, str]
    ) -> tuple[bytes, dict[str, str]]:
        """Align upstream response headers with the bytes returned to FastAPI.

        HTTPX decodes gzip/deflate, and Brotli when optional Brotli support exists, but
        it preserves the original Content-Encoding header. If we send decoded bytes with
        that stale header, browsers attempt to decompress plain HTML/JS/CSS and display
        unreadable binary text. When a coding is still present and supported here, decode
        it. If Brotli support is unavailable and the body is still Brotli-compressed,
        preserve Content-Encoding so the browser can decode it.
        """
        content_encoding = self._header_value(headers, "content-encoding")
        if not content_encoding:
            return body, self._get_binary_safe_response_headers(headers, remove_encoding=False)

        encodings = [
            item.strip().lower()
            for item in content_encoding.split(",")
            if item.strip() and item.strip().lower() != "identity"
        ]
        if not encodings:
            return body, self._get_binary_safe_response_headers(headers, remove_encoding=True)

        decoded = body
        try:
            for encoding in reversed(encodings):
                decoded = self._decode_content_encoding(decoded, encoding)
        except RuntimeError:
            return body, self._get_binary_safe_response_headers(headers, remove_encoding=False)
        except (OSError, zlib.error, ValueError):
            return body, self._get_binary_safe_response_headers(headers, remove_encoding=True)

        return decoded, self._get_binary_safe_response_headers(headers, remove_encoding=True)

    def _decode_content_encoding(self, body: bytes, encoding: str) -> bytes:
        """Decode one HTTP content coding without interpreting the payload as text."""
        decoders: dict[str, Callable[[bytes], bytes]] = {
            "gzip": gzip.decompress,
            "x-gzip": gzip.decompress,
            "deflate": self._decompress_deflate,
        }
        if encoding == "br":
            if brotli is None:
                raise RuntimeError("Brotli response received but Brotli support is unavailable")
            return cast(bytes, brotli.decompress(body))
        decoder = decoders.get(encoding)
        if decoder is None:
            raise ValueError(f"Unsupported content encoding: {encoding}")
        return decoder(body)

    def _decompress_deflate(self, body: bytes) -> bytes:
        """Decode zlib-wrapped or raw deflate response bytes."""
        try:
            return zlib.decompress(body)
        except zlib.error:
            return zlib.decompress(body, -zlib.MAX_WBITS)

    def _header_value(self, headers: dict[str, str], name: str) -> Optional[str]:
        """Read a header from a plain dict using case-insensitive matching."""
        name_lower = name.lower()
        for key, value in headers.items():
            if key.lower() == name_lower:
                return value
        return None

    def _extract_query_params(self, path: str) -> dict[str, Any]:
        """Extract query parameters from path."""
        parsed = urlparse(path)
        if not parsed.query:
            return {}
        params = parse_qs(parsed.query, keep_blank_values=True)
        return {k: v[0] if len(v) == 1 else v for k, v in params.items()}

    def _redact_path(self, path: str) -> str:
        """Redact sensitive query values before storing request paths."""
        parsed = urlparse(path)
        if not parsed.query:
            return path
        params = parse_qs(parsed.query, keep_blank_values=True)
        redacted = redact_query_params(params)
        redacted_query = urlencode(redacted, doseq=True)
        return urlunparse(
            ("", "", parsed.path or "/", parsed.params, redacted_query, parsed.fragment)
        )

    def _get_session_cookie_value(self, headers: dict[str, str]) -> Optional[str]:
        """Extract session cookie value from headers."""
        cookie_header = next(
            (value for key, value in headers.items() if key.lower() == "cookie"), None
        )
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
        auth_header = next(
            (value for key, value in headers.items() if key.lower() == "authorization"), ""
        )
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
                response_body, response_headers = self._normalize_upstream_response(
                    response.content,
                    dict(response.headers),
                )
                return response.status_code, response_body, response_headers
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
        safe_path = self._redact_path(path)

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

        # Prepare values populated by either policy blocking or upstream forwarding.
        status_code: int = 0
        response_body: bytes = b""
        response_headers_dict: dict[str, str] = {}
        duration: float = time.time() - start_time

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
            "response_status": None,
            "status_label": "pending",
            "request_risk_score": 0.0,
            "session_risk_score": 0.0,
            "entity_risk_score": 0.0,
            "decision_reason": "pending",
            "forwarded": False,
            "decision": "pending",
            "is_oversized": is_oversized_capture,
            "request_body": self._safe_body_preview(redacted_body, is_oversized_capture),
            "record_origin": "live",
        }

        http_request: HttpRequest | None = None
        try:
            http_request = HttpRequest(
                id=request_id,
                session_id=session_fp,
                method=method,
                path=safe_path,
                url=f"{self.upstream_url}{safe_path}",
                source_ip_fingerprint=ip_fp,
                user_agent_fingerprint=ua_fp,
                request_body_hash=body_fp,
                headers_hash=headers_fp,
                extra_metadata=request_metadata,
            )
            self.session.add(http_request)
            await self.session.flush()

            session_profile = await self.session.scalar(
                select(SessionProfile).where(SessionProfile.session_id_fingerprint == session_fp)
            )
            now = datetime.utcnow()
            if isinstance(session_profile, SessionProfile):
                session_profile.request_count += 1
                session_profile.last_seen = now
                session_profile.risk_score = max(session_profile.risk_score, 0.0)
                session_profile.anomaly_score = max(session_profile.anomaly_score, 0.0)
            else:
                self.session.add(
                    SessionProfile(
                        session_id_fingerprint=session_fp,
                        session_id=session_fp,
                        request_count=1,
                        error_count=0,
                        anomaly_score=0.0,
                        risk_score=0.0,
                        is_blocked=False,
                        first_seen=now,
                        last_seen=now,
                        extra_metadata={},
                    )
                )

            await self.session.commit()
            decision: ResponseDecision | None = None
            active_block = None
            if isinstance(self.session, AsyncSession):
                active_block = await self._active_block_for_request(
                    path=safe_path,
                    source_fingerprint=ip_fp,
                    session_fingerprint=session_fp,
                )
            if isinstance(active_block, BlockedEntity):
                status_code = 403
                response_body = json.dumps(
                    {
                        "error": "blocked",
                        "request_id": str(request_id),
                        "decision": "blocked",
                        "reason": "active temporary block",
                        "block_expires_at": (
                            active_block.expires_at.isoformat() if active_block.expires_at else None
                        ),
                    }
                ).encode("utf-8")
                response_headers_dict = {"content-type": "application/json"}
                request_metadata.update(
                    {
                        "decision_reason": "active temporary block",
                        "block_reason": active_block.reason,
                        "block_entity_type": active_block.entity_type,
                        "block_expires_at": (
                            active_block.expires_at.isoformat() if active_block.expires_at else None
                        ),
                        "response_mode": (
                            (active_block.extra_metadata or {}).get("response_mode")
                            or (active_block.extra_metadata or {}).get("mode")
                            or "temporary_block"
                        ),
                    }
                )
                duration = time.time() - start_time
                await self._persist_final_response(
                    request_id=request_id,
                    status_code=status_code,
                    response_body=response_body,
                    response_headers_dict=response_headers_dict,
                    request_metadata=request_metadata,
                    decision="blocked",
                    duration_ms=duration * 1000,
                    http_request=http_request,
                )
                await websocket_manager.broadcast(
                    "traffic_created",
                    {
                        "request_id": str(request_id),
                        "session_id": session_fp,
                        "path": safe_path,
                        "method": method,
                        "status_code": status_code,
                        "decision": "blocked",
                    },
                )
                return (
                    status_code,
                    response_body,
                    self._get_binary_safe_response_headers(
                        response_headers_dict, remove_encoding=False
                    ),
                    request_metadata,
                )

            if isinstance(self.session, AsyncSession):
                decision = await self._run_live_security_pipeline(
                    request_id=request_id,
                    method=method,
                    path=safe_path,
                    client_ip=client_ip,
                    request_metadata=request_metadata,
                    status_code=200,
                    session_fp=session_fp,
                    ip_fp=ip_fp,
                    ua_fp=ua_fp,
                )

            if decision is not None and decision.action_taken:
                status_code = 403
                request_metadata.update(
                    {
                        "block_reason": decision.reason,
                        "block_entity_type": decision.entity_type,
                        "block_expires_at": (
                            decision.expires_at.isoformat() if decision.expires_at else None
                        ),
                        "response_mode": decision.mode.value,
                    }
                )
                response_body = json.dumps(
                    {
                        "error": "blocked",
                        "request_id": str(request_id),
                        "decision": "blocked",
                        "mode": decision.mode.value,
                    }
                ).encode("utf-8")
                response_headers_dict = {"content-type": "application/json"}
                duration = time.time() - start_time
                await self._persist_final_response(
                    request_id=request_id,
                    status_code=status_code,
                    response_body=response_body,
                    response_headers_dict=response_headers_dict,
                    request_metadata=request_metadata,
                    decision="blocked",
                    duration_ms=duration * 1000,
                    http_request=http_request,
                )
                await websocket_manager.broadcast(
                    "traffic_created",
                    {
                        "request_id": str(request_id),
                        "session_id": session_fp,
                        "path": safe_path,
                        "method": method,
                        "status_code": status_code,
                        "decision": "blocked",
                    },
                )
                return (
                    status_code,
                    response_body,
                    self._get_binary_safe_response_headers(
                        response_headers_dict, remove_encoding=False
                    ),
                    request_metadata,
                )

            try:
                status_code, response_body, response_headers_dict = await self._forward_request(
                    method, path, headers_for_upstream, body
                )
                response_body, response_headers_dict = self._normalize_upstream_response(
                    response_body, response_headers_dict
                )
            except httpx.TimeoutException:
                status_code = 504
                response_body = b'{"error": "upstream timeout"}'
                response_headers_dict = {"content-type": "application/json"}
            except (httpx.ConnectError, Exception):
                status_code = 502
                response_body = b'{"error": "connection error"}'
                response_headers_dict = {"content-type": "application/json"}
            finally:
                duration = time.time() - start_time

            if isinstance(self.session, AsyncSession) and decision is None and status_code >= 400:
                await self._run_live_security_pipeline(
                    request_id=request_id,
                    method=method,
                    path=safe_path,
                    client_ip=client_ip,
                    request_metadata=request_metadata,
                    status_code=status_code,
                    session_fp=session_fp,
                    ip_fp=ip_fp,
                    ua_fp=ua_fp,
                )

            await self._persist_final_response(
                request_id=request_id,
                status_code=status_code,
                response_body=response_body,
                response_headers_dict=response_headers_dict,
                request_metadata=request_metadata,
                decision="allowed",
                duration_ms=duration * 1000,
                http_request=http_request,
            )
            if isinstance(self.session, AsyncSession):
                await websocket_manager.broadcast(
                    "traffic_created",
                    {
                        "request_id": str(request_id),
                        "session_id": session_fp,
                        "path": safe_path,
                        "method": method,
                        "status_code": status_code,
                        "risk_score": http_request.risk_score,
                        "decision": "allowed",
                    },
                )
        except Exception as e:
            await self.session.rollback()
            logger.error(f"Failed to persist telemetry for request {request_id}: {e}")
            if not self.settings.proxy_persistence_fail_open:
                raise
            if status_code == 0:
                try:
                    status_code, response_body, response_headers_dict = await self._forward_request(
                        method, path, headers_for_upstream, body
                    )
                    response_body, response_headers_dict = self._normalize_upstream_response(
                        response_body, response_headers_dict
                    )
                except httpx.TimeoutException:
                    status_code = 504
                    response_body = b'{"error": "upstream timeout"}'
                    response_headers_dict = {"content-type": "application/json"}
                except (httpx.ConnectError, Exception):
                    status_code = 502
                    response_body = b'{"error": "connection error"}'
                    response_headers_dict = {"content-type": "application/json"}

        return (
            status_code,
            response_body,
            self._get_binary_safe_response_headers(response_headers_dict, remove_encoding=False),
            request_metadata,
        )

    async def _active_block_for_request(
        self,
        *,
        path: str,
        source_fingerprint: str,
        session_fingerprint: str,
    ) -> BlockedEntity | None:
        """Return an active block for this request and expire stale blocks first."""
        policy = DefensiveResponseService(self.session)
        await policy.expire_blocks()
        context = ResponseContext(
            session_fingerprint=session_fingerprint,
            source_fingerprint=source_fingerprint,
            path=path,
            risk_score=0.0,
            reason="active temporary block lookup",
        )
        if policy._must_not_block(context, source_fingerprint):
            return None
        if await policy.is_allow_listed(source_fingerprint) or await policy.is_allow_listed(
            session_fingerprint
        ):
            return None
        now = datetime.utcnow()
        stmt = (
            select(BlockedEntity)
            .where(
                BlockedEntity.entity_fingerprint.in_([source_fingerprint, session_fingerprint]),
                BlockedEntity.is_active.is_(True),
                ((BlockedEntity.expires_at.is_(None)) | (BlockedEntity.expires_at > now)),
            )
            .order_by(BlockedEntity.blocked_at.desc())
            .limit(1)
        )
        block = (await self.session.execute(stmt)).scalars().first()
        return block if isinstance(block, BlockedEntity) else None

    def _derive_session_fingerprint(self, ip_fp: str, ua_fp: str) -> str:
        """Legacy method for backward compatibility."""
        session_data = f"{ip_fp}:{ua_fp}"
        return self.fingerprint_service.fingerprint_session(session_data)

    async def _run_live_security_pipeline(
        self,
        *,
        request_id: Any,
        method: str,
        path: str,
        client_ip: str,
        request_metadata: dict[str, Any],
        status_code: int,
        session_fp: str,
        ip_fp: str,
        ua_fp: str,
    ) -> ResponseDecision | None:
        """Run detection, risk, correlation, response logging, and WebSocket updates."""
        profile = await self.session.scalar(
            select(SessionProfile).where(SessionProfile.session_id_fingerprint == session_fp)
        )
        previous_risk = profile.risk_score if isinstance(profile, SessionProfile) else 0.0
        session_age_seconds = 0.0
        if isinstance(profile, SessionProfile):
            session_age_seconds = max((profile.last_seen - profile.first_seen).total_seconds(), 0.0)

        behavior_cutoff = datetime.utcnow() - timedelta(
            seconds=self.settings.behavior_window_seconds
        )
        session_requests = list(
            (
                await self.session.execute(
                    select(HttpRequest).where(
                        HttpRequest.session_id == session_fp,
                        HttpRequest.timestamp >= behavior_cutoff,
                    )
                )
            ).scalars()
        )
        session_paths = [item.path for item in session_requests]
        dynamic_paths = [item for item in session_paths if not self._is_static_asset_path(item)]
        request_count = len(dynamic_paths)
        request_rate = request_count * (60.0 / self.settings.behavior_window_seconds)
        endpoint_count = len(set(dynamic_paths))
        error_count = sum(
            1
            for item in session_requests
            if not self._is_static_asset_path(item.path)
            and 400 <= int((item.extra_metadata or {}).get("response_status") or 0) < 500
        )
        is_current_auth_failure = status_code in (401, 403) and any(
            marker in urlparse(path).path.lower() for marker in ("/login", "/signin", "/auth")
        )
        prior_auth_failures = sum(
            1
            for item in session_requests
            if item.id != request_id
            and int((item.extra_metadata or {}).get("response_status") or 0) in (401, 403)
            and any(
                marker in urlparse(item.path).path.lower()
                for marker in ("/login", "/signin", "/auth")
            )
        )
        auth_failure_count = 1 + prior_auth_failures if is_current_auth_failure else 0

        base_features = build_normalized_features(
            request_id=request_id,
            session_fingerprint=session_fp,
            source_fingerprint=ip_fp,
            user_agent_fingerprint=ua_fp,
            method=method,
            path=path,
            query_params=dict(request_metadata.get("query_params") or {}),
            headers=dict(request_metadata.get("request_headers") or {}),
            body_size=int(request_metadata.get("body_size") or 0),
            content_type=request_metadata.get("content_type"),
            response_status=status_code,
            duration_ms=float(request_metadata.get("processing_duration_ms") or 0.0),
            safe_body=(
                str(request_metadata["request_body"])
                if request_metadata.get("request_body") is not None
                else None
            ),
            request_rate=request_rate,
            endpoint_diversity=endpoint_count,
            session_age_seconds=session_age_seconds,
            previous_risk=previous_risk,
            auth_failure_count=auth_failure_count,
            status_4xx_count=error_count,
        )
        behavior = await BehaviorTracker(None, self.settings.behavior_window_seconds).update(
            base_features, time.time()
        )
        if not behavior.redis_available:
            behavior = BehaviorSnapshot(
                request_rate=request_rate,
                auth_failure_count=auth_failure_count,
                endpoint_diversity=endpoint_count,
                status_4xx_count=error_count,
                sensitive_sequence_count=(
                    1
                    if any(
                        marker in base_features.normalized_path
                        for marker in ("/admin", "/.env", "/config", "/backup")
                    )
                    else 0
                ),
                redis_available=False,
            )
        features = build_normalized_features(
            request_id=request_id,
            session_fingerprint=session_fp,
            source_fingerprint=ip_fp,
            user_agent_fingerprint=ua_fp,
            method=method,
            path=path,
            query_params=dict(request_metadata.get("query_params") or {}),
            headers=dict(request_metadata.get("request_headers") or {}),
            body_size=int(request_metadata.get("body_size") or 0),
            content_type=request_metadata.get("content_type"),
            response_status=status_code,
            duration_ms=float(request_metadata.get("processing_duration_ms") or 0.0),
            safe_body=(
                str(request_metadata["request_body"])
                if request_metadata.get("request_body") is not None
                else None
            ),
            request_rate=behavior.request_rate,
            endpoint_diversity=behavior.endpoint_diversity,
            session_age_seconds=session_age_seconds,
            previous_risk=previous_risk,
            auth_failure_count=behavior.auth_failure_count,
            status_4xx_count=behavior.status_4xx_count,
            sensitive_sequence_count=behavior.sensitive_sequence_count,
        )

        ml_result = None
        ml_features = from_live_request(features)
        if self.settings.ml_enabled:
            ml_result = self.ml_inference.predict_active(ml_features, self.settings.ml_model_name)
            if not ml_result.used_fallback and ml_result.attack_probability is not None:
                features = replace(features, ml_score=ml_result.attack_probability * 100.0)
            elif ml_result.reason:
                logger.warning("ML inference unavailable: %s", ml_result.reason)

        request_metadata["ml_prediction"] = (
            {
                "available": not ml_result.used_fallback,
                "model_version": ml_result.version,
                "predicted_class": ml_result.predicted_label,
                "attack_probability": ml_result.attack_probability,
                "anomaly_score": ml_result.anomaly_score,
                "inference_duration_ms": round(ml_result.inference_duration_ms, 3),
                "error": ml_result.reason if ml_result.used_fallback else None,
            }
            if ml_result is not None
            else {"available": False, "error": "ML disabled"}
        )
        request_metadata["ml_feature_snapshot"] = ml_features

        scorer = RiskScorer(
            rule_weight=self.settings.rule_weight,
            behavior_weight=self.settings.behavior_weight,
            ml_weight=self.settings.ml_weight,
            normal_request_risk_cap=self.settings.normal_request_risk_cap,
            ml_attack_threshold=self.settings.ml_attack_probability_threshold * 100.0,
        )
        findings, risk = await DetectionService(
            self.session, risk_scorer=scorer
        ).analyze_and_persist(
            features,
            behavior,
        )
        profile_after = await self.session.scalar(
            select(SessionProfile).where(SessionProfile.session_id_fingerprint == session_fp)
        )
        entity_after = await self.session.scalar(
            select(EntityRisk).where(EntityRisk.entity_fingerprint == ip_fp)
        )
        session_risk = (
            float(profile_after.risk_score) if isinstance(profile_after, SessionProfile) else 0.0
        )
        entity_risk = (
            float(entity_after.risk_score) if isinstance(entity_after, EntityRisk) else 0.0
        )
        request_metadata.update(
            {
                "request_risk_score": risk.score,
                "session_risk_score": session_risk,
                "entity_risk_score": entity_risk,
                "risk_components": risk.components,
                "detection_categories": [finding.category for finding in findings],
                "category": findings[0].category if findings else "normal",
            }
        )

        # A pre-forward benign score must not suppress the post-forward pass that sees
        # the real status code. ML-only signals are observable but never block alone.
        if not findings:
            return None

        alerts = list(
            (await self.session.execute(select(Alert).where(Alert.request_id == request_id)))
            .scalars()
            .all()
        )
        events = list(
            (
                await self.session.execute(
                    select(SecurityEvent).where(SecurityEvent.request_id == request_id)
                )
            )
            .scalars()
            .all()
        )
        await websocket_manager.broadcast(
            "risk_updated",
            {
                "request_id": str(request_id),
                "session_id": session_fp,
                "source_fingerprint": ip_fp,
                "risk_score": risk.score,
                "event_count": len(events),
            },
        )
        for alert in alerts:
            await websocket_manager.broadcast(
                "alert_created",
                {
                    "id": str(alert.id),
                    "request_id": str(alert.request_id),
                    "alert_type": alert.alert_type,
                    "severity": alert.severity.value,
                    "risk_score": alert.risk_score,
                },
            )

        correlator = AttackChainCorrelator(self.session)
        alert_ids = tuple(alert.id for alert in alerts)
        chain_ids = set()
        for finding in findings:
            chain = await correlator.correlate(
                CorrelationInput.from_finding(
                    finding,
                    source_fingerprint=ip_fp,
                    user_agent_fingerprint=ua_fp,
                    path=features.normalized_path,
                    risk_score=risk.score,
                    alert_ids=alert_ids,
                )
            )
            chain_ids.add(str(chain.id))
            await websocket_manager.broadcast(
                "attack_chain_updated",
                {
                    "id": str(chain.id),
                    "request_id": str(request_id),
                    "risk_score": chain.risk_score,
                    "severity": chain.severity,
                    "status": chain.status,
                },
            )

        policy = await self._response_policy_settings()
        severity = self._max_finding_severity([finding.severity for finding in findings])
        effective_policy_risk = max(
            risk.score,
            session_risk if findings or severity.lower() in {"medium", "high", "critical"} else 0.0,
        )
        decision = await DefensiveResponseService(
            self.session,
            default_mode=ResponseMode(str(policy["response_mode"])),
            block_minutes=int(str(policy["temporary_block_minutes"])),
            block_threshold=float(str(policy["block_threshold"])),
            critical_override=policy["critical_override"] is True,
            block_enabled=policy["block_enabled"] is True,
        ).apply(
            ResponseContext(
                session_fingerprint=session_fp,
                source_fingerprint=ip_fp,
                source_hint=client_ip,
                path=features.normalized_path,
                risk_score=effective_policy_risk,
                request_risk_score=risk.score,
                session_risk_score=session_risk,
                entity_risk_score=entity_risk,
                categories=tuple(finding.category for finding in findings),
                severity=severity,
                reason="live detection policy evaluation",
            )
        )
        request_metadata["decision_reason"] = decision.reason
        action = (
            (
                await self.session.execute(
                    select(ResponseActionLog)
                    .where(ResponseActionLog.entity_fingerprint == decision.entity_fingerprint)
                    .order_by(ResponseActionLog.timestamp.desc())
                    .limit(1)
                )
            )
            .scalars()
            .first()
        )
        await websocket_manager.broadcast(
            "response_action_created",
            {
                "id": str(action.id) if isinstance(action, ResponseActionLog) else None,
                "entity_fingerprint": decision.entity_fingerprint,
                "entity_type": decision.entity_type,
                "mode": decision.mode.value,
                "action_taken": decision.action_taken,
                "risk_score": risk.score,
                "chain_ids": sorted(chain_ids),
            },
        )
        return decision

    async def _persist_final_response(
        self,
        *,
        request_id: Any,
        status_code: int,
        response_body: bytes,
        response_headers_dict: dict[str, str],
        request_metadata: dict[str, Any],
        decision: str,
        duration_ms: float,
        http_request: HttpRequest,
    ) -> None:
        """Persist final proxy decision and response telemetry."""
        response_headers_safe = redact_headers(
            self._get_binary_safe_response_headers(
                dict(response_headers_dict), remove_encoding=False
            )
        )
        response_body_size = len(response_body) if response_body else 0
        is_response_oversized = response_body_size > self.max_response_body_capture
        response_content_type = response_headers_dict.get("content-type")
        redacted_response_body = None
        if response_body and not is_response_oversized:
            redacted_response_body = redact_body(response_body, response_content_type)
        response_body_fp = self.fingerprint_service.fingerprint_body(response_body)
        response_headers_fp = self.fingerprint_service.fingerprint_body(
            json.dumps(response_headers_safe, sort_keys=True)
        )
        request_metadata.update(
            {
                "processing_duration_ms": duration_ms,
                "response_status": status_code,
                "status_label": status_code,
                "request_risk_score": float(http_request.risk_score),
                "forwarded": decision == "allowed" and status_code not in (502, 504, 413),
                "decision": decision,
            }
        )
        session_profile = await self.session.scalar(
            select(SessionProfile).where(
                SessionProfile.session_id_fingerprint == http_request.session_id
            )
        )
        entity_risk = await self.session.scalar(
            select(EntityRisk).where(
                EntityRisk.entity_fingerprint == http_request.source_ip_fingerprint
            )
        )
        if isinstance(session_profile, SessionProfile):
            if status_code >= 400:
                session_profile.error_count += 1
            session_profile.is_blocked = session_profile.is_blocked or decision == "blocked"
            session_profile.last_seen = datetime.utcnow()
            request_metadata["session_risk_score"] = float(session_profile.risk_score)
        if isinstance(entity_risk, EntityRisk):
            request_metadata["entity_risk_score"] = float(entity_risk.risk_score)
        http_request.extra_metadata = dict(request_metadata)
        flag_modified(http_request, "extra_metadata")
        http_request.is_blocked = decision == "blocked"
        self.session.add(
            HttpResponse(
                request_id=request_id,
                status_code=status_code,
                response_body_hash=response_body_fp,
                headers_hash=response_headers_fp,
                extra_metadata={
                    "response_body_fingerprint": response_body_fp,
                    "response_headers": response_headers_safe,
                    "body_size": response_body_size,
                    "content_type": response_content_type,
                    "is_error": status_code >= 400,
                    "is_oversized": is_response_oversized,
                    "response_body": self._safe_body_preview(
                        redacted_response_body, is_response_oversized
                    ),
                    "decision": decision,
                },
            )
        )
        await self.session.commit()

    async def _response_policy_settings(self) -> dict[str, object]:
        defaults: dict[str, object] = {
            "response_mode": "monitor_only",
            "block_enabled": False,
            "auto_block_threshold": 80.0,
            "block_threshold": 80.0,
            "critical_override": True,
            "temporary_block_minutes": 30,
        }
        if not isinstance(self.session, AsyncSession):
            return defaults
        rows = (
            (
                await self.session.execute(
                    select(SystemSetting).where(SystemSetting.key.in_(defaults.keys()))
                )
            )
            .scalars()
            .all()
        )
        for row in rows:
            defaults[row.key] = self._coerce_setting(row.value, defaults[row.key])
            if row.key == "auto_block_threshold":
                defaults["block_threshold"] = defaults[row.key]
        return defaults

    def _coerce_setting(self, value: str, default: object) -> object:
        if isinstance(default, bool):
            return value.lower() in {"1", "true", "yes", "on", "enabled"}
        if isinstance(default, int):
            try:
                return int(value)
            except ValueError:
                return default
        if isinstance(default, float):
            try:
                return float(value)
            except ValueError:
                return default
        return value

    def _is_static_asset_path(self, path: str) -> bool:
        parsed_path = urlparse(path).path.lower()
        if "." not in parsed_path:
            return False
        extension = parsed_path.rsplit(".", 1)[-1]
        return extension in STATIC_ASSET_EXTENSIONS

    def _max_finding_severity(self, severities: list[str]) -> str:
        order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        return max(severities or ["low"], key=lambda value: order.get(value.lower(), 0))
