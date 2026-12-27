"""SQLAlchemy engine and session management (SQLite local & PostgreSQL ready)."""

from __future__ import annotations

from pathlib import Path
from typing import Generator

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings
from app.database.models import Base


def _ensure_sqlite_dir(url: str) -> None:
    if url.startswith("sqlite:///"):
        raw_path = url.replace("sqlite:///", "", 1)
        Path(raw_path).parent.mkdir(parents=True, exist_ok=True)


_ensure_sqlite_dir(settings.database_url)

connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)

if settings.database_url.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _apply_additive_migrations() -> None:
    """Safely add new columns to existing SQLite/Postgres tables without losing data."""
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    migrations: list[tuple[str, str, str]] = [
        ("agents", "is_revoked", "BOOLEAN DEFAULT 0 NOT NULL"),
        ("agents", "revocation_reason", "TEXT"),
        ("agents", "trust_tier", "VARCHAR(32) DEFAULT 'LIMITED' NOT NULL"),
        ("agents", "incident_state", "VARCHAR(32) DEFAULT 'UNAFFECTED' NOT NULL"),
        ("agents", "last_evidence_at", "DATETIME"),
        ("trust_receipts", "review_status", "VARCHAR(32) DEFAULT 'valid' NOT NULL"),
        ("trust_receipts", "flagged_incident_id", "VARCHAR(64)"),
        ("trust_receipts", "source_network", "VARCHAR(120) DEFAULT 'trustmesh-primary' NOT NULL"),
    ]
    with engine.begin() as conn:
        for table, column, ddl in migrations:
            if table not in existing_tables:
                continue
            cols = {c["name"] for c in inspector.get_columns(table)}
            if column not in cols:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"))


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    _apply_additive_migrations()


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

