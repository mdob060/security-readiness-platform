"""Alembic environment for AEGIS.

The runtime application creates tables from metadata for local/dev use; Alembic
provides the versioned, production-grade path. The database URL is read from
AEGIS_DB_URL (the same variable the app uses) and the async driver is swapped for
a synchronous one that Alembic can drive, so one URL works for both.
"""
from __future__ import annotations

import os
from logging.config import fileConfig

from sqlalchemy import create_engine, pool

from alembic import context

# Import the application's metadata (registers every model on Base.metadata).
from aegis.db.models import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _sync_url() -> str:
    url = os.environ.get("AEGIS_DB_URL", "sqlite+aiosqlite:///data/aegis.db")
    # Alembic uses a synchronous DBAPI; map the async drivers to sync equivalents.
    return url.replace("+aiosqlite", "").replace("+asyncpg", "+psycopg2")


def run_migrations_offline() -> None:
    context.configure(
        url=_sync_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=True,  # SQLite-safe ALTERs
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(_sync_url(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=True,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
