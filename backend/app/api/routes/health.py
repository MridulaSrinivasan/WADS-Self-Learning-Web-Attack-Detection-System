"""Health check routes."""

from datetime import datetime

from fastapi import APIRouter

from ...core.config import get_settings

router = APIRouter(prefix="/health", tags=["health"])


@router.get("")
async def health():
    """Liveness probe - is the application running?"""
    settings = get_settings()

    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "version": settings.app_version,
        "database": "unknown",
        "redis": "unknown",
    }


@router.get("/ready")
async def readiness():
    """Readiness probe - is the application ready to serve traffic?"""
    settings = get_settings()

    return {
        "ready": True,
        "timestamp": datetime.utcnow().isoformat(),
        "version": settings.app_version,
        "database_ready": False,  # Will be checked in Phase 2
        "redis_ready": False,  # Will be checked in Phase 2
    }
