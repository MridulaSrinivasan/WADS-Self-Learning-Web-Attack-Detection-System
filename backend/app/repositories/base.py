"""Base repository with common CRUD operations."""

from typing import Generic, TypeVar, Optional, Any
from uuid import UUID

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from pydantic import BaseModel

ModelT = TypeVar("ModelT")
SchemaT = TypeVar("SchemaT", bound=BaseModel)


class BaseRepository(Generic[ModelT, SchemaT]):
    """Base async repository."""

    def __init__(self, session: AsyncSession, model: type[ModelT]):
        self.session = session
        self.model = model

    async def create(self, obj_in: SchemaT) -> ModelT:
        """Create and persist an object."""
        db_obj = self.model(**obj_in.model_dump())  # type: ignore
        self.session.add(db_obj)
        await self.session.flush()
        return db_obj

    async def get(self, id: UUID) -> Optional[ModelT]:
        """Get object by ID."""
        stmt = select(self.model).where(self.model.id == id)  # type: ignore
        result = await self.session.execute(stmt)
        return result.scalars().first()

    async def get_all(
        self,
        skip: int = 0,
        limit: int = 100,
    ) -> list[ModelT]:
        """Get all objects with pagination."""
        stmt = select(self.model).offset(skip).limit(limit)
        result = await self.session.execute(stmt)
        return list(result.scalars().all())

    async def update(self, id: UUID, obj_in: dict[str, Any]) -> Optional[ModelT]:
        """Update an object."""
        db_obj = await self.get(id)
        if not db_obj:
            return None

        for key, value in obj_in.items():
            if hasattr(db_obj, key):
                setattr(db_obj, key, value)

        await self.session.flush()
        return db_obj

    async def delete(self, id: UUID) -> bool:
        """Delete an object."""
        db_obj = await self.get(id)
        if not db_obj:
            return False

        await self.session.delete(db_obj)
        await self.session.flush()
        return True

    async def count(self) -> int:
        """Count all objects."""
        stmt = select(func.count(self.model.id))  # type: ignore
        result = await self.session.execute(stmt)
        count = result.scalar()
        return count if count is not None else 0
