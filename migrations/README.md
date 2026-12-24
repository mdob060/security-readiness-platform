# Database migrations (Alembic)

For local development and the test suite, AEGIS creates its tables from the
SQLAlchemy metadata on startup (`Base.metadata.create_all`). For production and
any environment where the schema must evolve without data loss, use Alembic.

The migration environment reads **`AEGIS_DB_URL`** (the same variable the app uses)
and swaps the async driver for a synchronous one automatically, so one URL works
for both the app and Alembic.

```bash
# apply all migrations to the configured database
AEGIS_DB_URL=postgresql+asyncpg://aegis:***@localhost/aegis  alembic upgrade head

# inspect state / history
alembic current
alembic history

# after changing a model in aegis/db/models.py, generate a migration and review it
alembic revision --autogenerate -m "add X to Y"

# roll back the most recent migration
alembic downgrade -1
```

`render_as_batch` is enabled so column changes also work on SQLite. Always read a
generated migration before committing it — autogenerate is a starting point, not a
guarantee.
