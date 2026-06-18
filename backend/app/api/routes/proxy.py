"""Reverse proxy routes."""

import logging
from typing import Optional

from fastapi import APIRouter, Request, Response

from ...core.config import get_settings
from ...db import get_session
from ...proxy.handler import ProxyHandler

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/proxy", tags=["proxy"])


def _get_client_ip(request: Request) -> str:
    """Extract client IP address."""
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


@router.api_route(
    "/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
)
async def proxy(request: Request, path: str) -> Response:
    """Proxy a request to the protected target."""
    settings = get_settings()

    try:
        async for db_session in get_session():
            proxy_handler = ProxyHandler(settings, db_session)

            # Get request details
            method = request.method
            client_ip = _get_client_ip(request)
            user_agent = request.headers.get("user-agent")

            # Build path with query string
            full_path = f"/{path}"
            if request.url.query:
                full_path = f"/{path}?{request.url.query}"

            # Read body for any supported method; some clients send bodies with DELETE/OPTIONS.
            body_bytes = await request.body()
            body: Optional[bytes] = body_bytes or None

            # Get request headers
            headers = dict(request.headers)

            # Proxy the request
            status_code, response_body, response_headers, _ = await proxy_handler.proxy_request(
                method=method,
                path=full_path,
                headers=headers,
                body=body,
                client_ip=client_ip,
                user_agent=user_agent,
            )

            # Return response
            return Response(
                content=response_body,
                status_code=status_code,
                headers=response_headers,
            )

        # Fallback: should not reach here, but if we do, return error
        return Response(
            content=b'{"error": "Internal Server Error"}',
            status_code=500,
            media_type="application/json",
        )

    except Exception as e:
        logger.error(f"Proxy error: {e}")
        return Response(
            content=b'{"error": "Bad Gateway"}',
            status_code=502,
            media_type="application/json",
        )
