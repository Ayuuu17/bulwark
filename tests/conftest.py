"""Shared test setup.

Every test that touches the database gets a fresh one. By default that's a SQLite file in a temp
folder. Set TEST_DATABASE_URL to a Postgres URL and the same tests run against Postgres instead,
with the schema wiped before each test:

    TEST_DATABASE_URL=postgresql://postgres:pw@127.0.0.1:5432/bulwark pytest -q

Never point it at a database you care about: every test drops and recreates the schema.
"""

import os

import pytest

from app import config, db

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL", "")


def _wipe_postgres(url: str) -> None:
    import psycopg
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute("DROP SCHEMA public CASCADE")
        conn.execute("CREATE SCHEMA public")


@pytest.fixture
def fresh_db(tmp_path, monkeypatch):
    """Point the app at an empty database for this test."""
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setattr(config, "DATABASE_URL", TEST_DATABASE_URL)
    db._close()
    if TEST_DATABASE_URL:
        _wipe_postgres(TEST_DATABASE_URL)
    yield
    db._close()
