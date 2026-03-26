"""SQLAlchemy engine, session factory, table creation, and MySQL bootstrap."""

from __future__ import annotations

import logging
from collections.abc import Generator
from urllib.parse import quote_plus

import pymysql
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from app.utils import config

logger = logging.getLogger(__name__)


def ensure_mysql_database_exists() -> None:
    """
    Create MYSQL_DB if it does not exist.

    Uses a connection with no default schema. Requires CREATE privilege on the server.
    Set MYSQL_AUTO_CREATE_DB=false if the database is pre-provisioned by a DBA.
    """
    if not config.MYSQL_AUTO_CREATE_DB:
        logger.info("MYSQL_AUTO_CREATE_DB is false; skipping CREATE DATABASE.")
        return

    db_name = config.validate_mysql_db_name(config.MYSQL_DB)

    try:
        conn = pymysql.connect(
            host=config.MYSQL_HOST,
            port=config.MYSQL_PORT,
            user=config.MYSQL_USER,
            password=config.MYSQL_PASSWORD or None,
            charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor,
        )
    except (pymysql.Error, OSError) as exc:
        logger.error(
            "MySQL connection failed (%s:%s user=%s): %s",
            config.MYSQL_HOST,
            config.MYSQL_PORT,
            config.MYSQL_USER,
            exc,
        )
        raise RuntimeError(
            "Cannot connect to MySQL. Check MYSQL_HOST, MYSQL_PORT, MYSQL_USER, "
            "MYSQL_PASSWORD in backend/.env and that the server is running."
        ) from exc

    try:
        with conn.cursor() as cur:
            cur.execute(
                f"CREATE DATABASE IF NOT EXISTS `{db_name}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            )
        conn.commit()
        logger.info("MySQL database ready: %s", db_name)
    finally:
        conn.close()


# Ensure schema exists before building the engine URL
ensure_mysql_database_exists()

_u = quote_plus(config.MYSQL_USER)
_p = quote_plus(config.MYSQL_PASSWORD)
_db = config.validate_mysql_db_name(config.MYSQL_DB)
_database_url = (
    f"mysql+pymysql://{_u}:{_p}"
    f"@{config.MYSQL_HOST}:{config.MYSQL_PORT}/{_db}"
    "?charset=utf8mb4"
)

engine = create_engine(
    _database_url,
    pool_pre_ping=True,
    pool_recycle=3600,
    echo=False,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency: yield a database session and close after request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create all tables defined on Base metadata."""
    from app import models  # noqa: F401 — register models

    Base.metadata.create_all(bind=engine)
    # Smoke test: server responds
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))
    logger.info("Database tables initialized (alerts).")


def check_mysql_connection() -> dict[str, str | bool]:
    """Return status for diagnostics (e.g. CLI or /health extension)."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {"mysql": "connected", "database": config.MYSQL_DB}
    except Exception as exc:
        return {"mysql": "error", "detail": str(exc)}
