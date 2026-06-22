"""Main FastAPI application."""

from contextlib import asynccontextmanager
import logging
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api.routes import health, proxy, v1
from .core.config import get_settings
from .db import init_db, close_db
from .db.database import get_session
from .ml.db_sync import sync_model_registry

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifecycle management."""
    # Startup
    print("🚀 Starting Web Attack Detection System...")
    await init_db()
    settings = get_settings()
    try:
        async for session in get_session():
            await sync_model_registry(session, Path(settings.models_dir))
            break
    except Exception as exc:
        logger.warning("Model dashboard registry sync unavailable: %s", exc)
    print("✅ Database connected")
    yield
    # Shutdown
    print("🛑 Shutting down...")
    await close_db()
    print("✅ Database closed")


def create_app() -> FastAPI:
    """Create and configure FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        debug=settings.app_debug,
        lifespan=lifespan,
    )

    # CORS middleware
    cors_origins_list = (
        settings.cors_origins.split(",")
        if isinstance(settings.cors_origins, str)
        else settings.cors_origins
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Include routers
    app.include_router(
        health.router,
        prefix=f"/api/{settings.api_version}",
    )
    app.include_router(
        proxy.router,
        prefix="/api",
    )
    app.include_router(
        v1.router,
        prefix=f"/api/{settings.api_version}",
    )

    # Root endpoint
    @app.get("/")
    async def root():
        return {
            "application": settings.app_name,
            "version": settings.app_version,
            "docs": "/docs",
            "status": "running",
        }

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.app_debug,
        access_log=False,
    )
