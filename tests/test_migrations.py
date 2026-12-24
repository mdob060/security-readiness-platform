"""Alembic migrations apply cleanly and match the models' metadata."""
from __future__ import annotations

import os
import sqlite3

from alembic import command
from alembic.config import Config

from aegis.db.models import Base

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _tables(db_path: str) -> set[str]:
    con = sqlite3.connect(db_path)
    try:
        return {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    finally:
        con.close()


def test_migrations_upgrade_and_downgrade(tmp_path, monkeypatch):
    db = tmp_path / "mig.db"
    monkeypatch.setenv("AEGIS_DB_URL", f"sqlite+aiosqlite:///{db}")
    cfg = Config(os.path.join(ROOT, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(ROOT, "migrations"))

    command.upgrade(cfg, "head")
    tables = _tables(str(db))
    # every model table is created by the baseline migration
    model_tables = set(Base.metadata.tables.keys())
    missing = model_tables - tables
    assert not missing, f"migration missing tables: {missing}"
    assert "alembic_version" in tables

    command.downgrade(cfg, "base")
    after = _tables(str(db))
    assert after <= {"alembic_version"}, f"downgrade left tables behind: {after}"
