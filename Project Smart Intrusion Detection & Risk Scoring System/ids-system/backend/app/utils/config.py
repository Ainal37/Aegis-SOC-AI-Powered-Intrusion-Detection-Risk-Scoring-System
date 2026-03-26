"""Application configuration loaded from environment variables."""

import os
import re
from pathlib import Path

from dotenv import load_dotenv

# Load .env from backend directory (parent of app/)
_backend_dir = Path(__file__).resolve().parent.parent.parent
_env_path = _backend_dir / ".env"
load_dotenv(_env_path)


def _get_str(key: str, default: str = "") -> str:
    return os.getenv(key, default).strip()


def _get_int(key: str, default: int) -> int:
    raw = os.getenv(key)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _get_bool(key: str, default: bool = True) -> bool:
    raw = os.getenv(key)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


MYSQL_HOST = _get_str("MYSQL_HOST", "127.0.0.1")
MYSQL_PORT = _get_int("MYSQL_PORT", 3306)
MYSQL_USER = _get_str("MYSQL_USER", "root")
MYSQL_PASSWORD = _get_str("MYSQL_PASSWORD", "")
MYSQL_DB = _get_str("MYSQL_DB", "ids_monitoring")

# If true, connect without a schema and CREATE DATABASE IF NOT EXISTS (needs CREATE privilege)
MYSQL_AUTO_CREATE_DB = _get_bool("MYSQL_AUTO_CREATE_DB", True)

_default_eve = (_backend_dir / "sample_eve.json").resolve()
_raw_eve = os.getenv("SURICATA_EVE_PATH")
if _raw_eve is None or not str(_raw_eve).strip():
    SURICATA_EVE_PATH = _default_eve.as_posix()
else:
    SURICATA_EVE_PATH = str(_raw_eve).strip()

TELEGRAM_BOT_TOKEN = _get_str("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = _get_str("TELEGRAM_CHAT_ID", "")

ACTIVITY_WINDOW_SECONDS = _get_int("ACTIVITY_WINDOW_SECONDS", 300)

API_TITLE = "Smart Intrusion Detection & Risk Scoring API"
API_VERSION = "1.0.0"


def validate_mysql_db_name(name: str) -> str:
    """Allow only safe identifier characters for database names."""
    if not name or not re.match(r"^[a-zA-Z0-9_]+$", name):
        raise ValueError(
            "MYSQL_DB must contain only letters, digits, and underscores (got invalid value)."
        )
    return name
