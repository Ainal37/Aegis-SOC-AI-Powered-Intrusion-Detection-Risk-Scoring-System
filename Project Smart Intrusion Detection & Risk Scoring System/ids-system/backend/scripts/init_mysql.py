"""
Ensure MySQL database exists and create application tables.

Run from the backend folder:
  py -3 scripts/init_mysql.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND))
os.chdir(BACKEND)

# Import triggers ensure_mysql_database_exists() and engine creation
from app.database import init_db  # noqa: E402


def main() -> None:
    init_db()
    print("MySQL OK: database ensured and tables created (alerts).")


if __name__ == "__main__":
    main()
