"""Socle SQLAlchemy : Base declarative, conventions de nommage, session async.

Le moteur cible est TimescaleDB (PostgreSQL 16 + extension). L'URL vient des
reglages (asynchrone, driver asyncpg), donc jamais codee en dur (BNF03/BNF08).
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from sqlalchemy import MetaData
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from soc_platform.config.settings import get_settings

# Conventions stables : les noms de contraintes/index sont deterministes, ce qui
# rend les migrations Alembic previsibles et diffables.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Base declarative commune a tous les modeles SOC."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def create_engine() -> AsyncEngine:
    """Cree un moteur asyncpg a partir des reglages courants."""
    return create_async_engine(get_settings().database_url, pool_pre_ping=True)


def create_session_factory(engine: AsyncEngine | None = None) -> async_sessionmaker[AsyncSession]:
    """Retourne une fabrique de sessions asynchrones."""
    engine = engine or create_engine()
    return async_sessionmaker(engine, expire_on_commit=False)


async def session_scope(
    factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Fournit une session transactionnelle (commit/rollback automatiques)."""
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
