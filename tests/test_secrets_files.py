"""File-mounted secrets: *_FILE env vars feed config from disk (CSI / Docker secrets)."""
from __future__ import annotations

from aegis.platform.app import config_from_env


def test_admin_token_from_file(tmp_path, monkeypatch):
    f = tmp_path / "token"
    f.write_text("super-secret-token\n")
    monkeypatch.delenv("AEGIS_ADMIN_TOKEN", raising=False)
    monkeypatch.setenv("AEGIS_ADMIN_TOKEN_FILE", str(f))
    cfg = config_from_env()
    assert cfg.admin_token == "super-secret-token"


def test_db_url_from_file_takes_precedence(tmp_path, monkeypatch):
    f = tmp_path / "db"
    f.write_text("postgresql+asyncpg://aegis:pw@db:5432/aegis\n")
    monkeypatch.setenv("AEGIS_DB_URL_FILE", str(f))
    monkeypatch.setenv("AEGIS_DB_URL", "sqlite+aiosqlite:///ignored.db")
    cfg = config_from_env()
    assert cfg.db_url == "postgresql+asyncpg://aegis:pw@db:5432/aegis"


def test_env_token_wins_when_present(tmp_path, monkeypatch):
    f = tmp_path / "token"
    f.write_text("from-file")
    monkeypatch.setenv("AEGIS_ADMIN_TOKEN", "from-env")
    monkeypatch.setenv("AEGIS_ADMIN_TOKEN_FILE", str(f))
    cfg = config_from_env()
    assert cfg.admin_token == "from-env"
