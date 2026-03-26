"""
Read Suricata eve.json: full reload and optional incremental tailing.

Tracks byte offset in a sidecar file next to the eve log for stability across restarts.
"""

from __future__ import annotations

import logging
import threading
from pathlib import Path

from sqlalchemy.orm import Session

from app.parser import parse_eve_line
from app.services import alert_service
from app.utils import config

logger = logging.getLogger(__name__)

_offset_lock = threading.Lock()
_watch_thread: threading.Thread | None = None
_watch_stop = threading.Event()


def _offset_path(eve_path: Path) -> Path:
    return eve_path.parent / f".{eve_path.name}.ids_offset"


def read_offset(eve_path: Path) -> int:
    p = _offset_path(eve_path)
    if not p.is_file():
        return 0
    try:
        return int(p.read_text(encoding="utf-8").strip() or "0")
    except (ValueError, OSError):
        return 0


def write_offset(eve_path: Path, offset: int) -> None:
    p = _offset_path(eve_path)
    try:
        p.write_text(str(offset), encoding="utf-8")
    except OSError as exc:
        logger.warning("Could not write offset file %s: %s", p, exc)


def process_eve_file(
    db: Session,
    path: str | Path,
    *,
    from_offset: int = 0,
    update_offset: bool = False,
) -> tuple[int, int, int, int]:
    """
    Process eve.json from from_offset to EOF.

    Returns (processed_lines, inserted, skipped_duplicates, errors).
    """
    eve_path = Path(path)
    if not eve_path.is_file():
        logger.warning("Eve file not found: %s", eve_path)
        return 0, 0, 0, 0

    processed = inserted = dups = errors = 0
    new_off = from_offset
    try:
        with eve_path.open("r", encoding="utf-8", errors="replace") as f:
            f.seek(from_offset)
            while True:
                line = f.readline()
                if not line:
                    break
                processed += 1
                parsed = parse_eve_line(line)
                if parsed is None:
                    continue
                status, _ = alert_service.ingest_parsed_event(db, parsed)
                if status == "inserted":
                    inserted += 1
                elif status == "duplicate":
                    dups += 1
                else:
                    errors += 1
            new_off = f.tell()
    except OSError as exc:
        logger.error("Failed reading eve file: %s", exc)
        return processed, inserted, dups, errors + 1

    if update_offset:
        write_offset(eve_path, new_off)

    return processed, inserted, dups, errors


def reload_full_eve(db: Session, path: str | None = None) -> tuple[int, int, int, int]:
    """Scan entire file from start; does not advance tail offset (full re-parse)."""
    p = path or config.SURICATA_EVE_PATH
    return process_eve_file(db, p, from_offset=0, update_offset=False)


def tail_new_lines(db: Session, path: str | None = None) -> tuple[int, int, int, int]:
    """Process only bytes after last saved offset."""
    p = Path(path or config.SURICATA_EVE_PATH)
    start = read_offset(p)
    return process_eve_file(db, p, from_offset=start, update_offset=True)


def start_background_watcher(interval_sec: float = 5.0) -> None:
    """
    Poll the eve file for growth and ingest new lines.

    Idempotent: only one watcher thread is started.
    """
    global _watch_thread

    def _loop() -> None:
        from app.database import SessionLocal

        while not _watch_stop.wait(timeout=interval_sec):
            db = SessionLocal()
            try:
                tail_new_lines(db)
            finally:
                db.close()

    with _offset_lock:
        if _watch_thread is not None and _watch_thread.is_alive():
            return
        _watch_stop.clear()
        _watch_thread = threading.Thread(target=_loop, name="eve-watcher", daemon=True)
        _watch_thread.start()
        logger.info("Background eve.json watcher started (interval=%ss)", interval_sec)


def stop_background_watcher() -> None:
    """Signal watcher thread to stop (used on shutdown)."""
    global _watch_thread
    _watch_stop.set()
    if _watch_thread is not None:
        _watch_thread.join(timeout=10.0)
        _watch_thread = None
