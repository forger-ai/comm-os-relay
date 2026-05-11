"""SQLite engine and session helpers for the relay."""

from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

from sqlalchemy.event import listens_for
from sqlmodel import Session, SQLModel, create_engine

_DEFAULT_DB_PATH = Path(__file__).resolve().parents[2] / "data" / "relay.sqlite"


def _resolve_database_url() -> str:
    raw = os.getenv("RELAY_DATABASE_URL", "").strip()
    return raw if raw else f"sqlite:///{_DEFAULT_DB_PATH}"


DATABASE_URL = _resolve_database_url()

engine = create_engine(
    DATABASE_URL,
    echo=False,
    connect_args=(
        {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
    ),
)

if DATABASE_URL.startswith("sqlite"):

    @listens_for(engine, "connect")
    def _enable_foreign_keys(dbapi_connection, _connection_record) -> None:  # type: ignore[no-untyped-def]
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys = ON")
            cursor.execute("PRAGMA journal_mode = WAL")
        finally:
            cursor.close()


def init_db() -> None:
    """Create all relay tables if they do not exist."""
    if DATABASE_URL.startswith("sqlite"):
        _DEFAULT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    from relay import db_models as _db_models  # noqa: F401  (registers models)

    SQLModel.metadata.create_all(engine)
    _migrate_device_id()


def _migrate_device_id() -> None:
    """Idempotent backfill of `device_id` columns on pre-multi-device DBs.

    Older relay snapshots predate per-device addressing. SQLModel's
    `create_all` does not alter existing tables, so add the new columns
    in place with default 1 (the legacy single-device assumption).
    """
    if not DATABASE_URL.startswith("sqlite"):
        return

    from sqlalchemy import text

    additions = [
        ("storedbundle", "device_id", "INTEGER NOT NULL DEFAULT 1"),
        ("storedonetimeprekey", "device_id", "INTEGER NOT NULL DEFAULT 1"),
        ("storedpendingmessage", "to_device_id", "INTEGER NOT NULL DEFAULT 1"),
        ("storedpendingmessage", "from_device_id", "INTEGER NOT NULL DEFAULT 1"),
    ]
    with engine.begin() as connection:
        for table, column, ddl in additions:
            try:
                rows = connection.execute(
                    text(f"PRAGMA table_info({table})")
                ).fetchall()
            except Exception:
                continue
            names = {row[1] for row in rows}
            if column in names:
                continue
            connection.execute(
                text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
            )


def get_session() -> Generator[Session, None, None]:
    with Session(engine) as session:
        yield session
