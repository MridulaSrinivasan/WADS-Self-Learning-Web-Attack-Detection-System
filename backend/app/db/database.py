"""Database configuration and session management."""

from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import declarative_base

from ..core.config import get_settings

# Base class for all SQLAlchemy models
Base = declarative_base()

# Database engine and session factory will be initialized at startup
_engine = None
_async_session_maker = None


async def init_db() -> None:
    """Initialize database engine and session factory."""
    global _engine, _async_session_maker

    settings = get_settings()

    _engine = create_async_engine(
        settings.database_async_url,
        echo=settings.database_echo,
        pool_size=10,
        max_overflow=20,
        pool_pre_ping=True,
    )

    _async_session_maker = async_sessionmaker(
        _engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """Get a database session."""
    if _async_session_maker is None:
        raise RuntimeError("Database not initialized. Call init_db() at startup.")

    async with _async_session_maker() as session:
        try:
            yield session
        finally:
            await session.close()


async def close_db() -> None:
    """Close database connections."""
    global _engine

    if _engine is not None:
        await _engine.dispose()
