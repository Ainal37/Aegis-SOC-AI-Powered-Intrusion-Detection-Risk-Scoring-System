"""Persist parsed events with deduplication, scoring, and optional Telegram."""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.classifier import build_explanation, classify_risk_level
from app.feature_extractor import extract_features_for_event
from app.models import Alert
from app.scoring_engine import compute_risk_score
from app.services import telegram_service

logger = logging.getLogger(__name__)


def parse_suricata_timestamp(raw: str) -> datetime:
    """Parse Suricata eve timestamp; fallback to UTC now."""
    s = (raw or "").strip()
    if not s:
        return datetime.utcnow()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.replace(tzinfo=None)
        return dt
    except ValueError:
        return datetime.utcnow()


def compute_event_id(
    timestamp: datetime,
    src_ip: str,
    dest_ip: str,
    src_port: int | None,
    dest_port: int | None,
    event_type: str,
    signature: str,
) -> str:
    """Stable unique id for deduplication."""
    parts = (
        timestamp.isoformat(),
        src_ip,
        dest_ip,
        str(src_port),
        str(dest_port),
        event_type,
        signature[:512],
    )
    payload = "|".join(parts).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


def ingest_parsed_event(db: Session, parsed: dict) -> tuple[str, bool]:
    """
    Insert one normalized event if not duplicate.

    Returns (status, inserted) where status is 'inserted' | 'duplicate' | 'error'.
    """
    try:
        ts = parse_suricata_timestamp(parsed.get("timestamp", ""))
        src_ip = parsed.get("src_ip") or "0.0.0.0"
        dest_ip = parsed.get("dest_ip") or "0.0.0.0"
        src_port = parsed.get("src_port")
        dest_port = parsed.get("dest_port")
        proto = parsed.get("proto") or ""
        event_type = parsed.get("event_type") or ""
        signature = parsed.get("signature") or ""
        raw_sev = parsed.get("severity")
        severity: int | None
        if raw_sev is None:
            severity = None
        else:
            try:
                severity = int(raw_sev)
            except (TypeError, ValueError):
                severity = None
        category = parsed.get("category") or ""

        event_id = compute_event_id(ts, src_ip, dest_ip, src_port, dest_port, event_type, signature)

        existing = db.scalar(select(Alert.id).where(Alert.event_id == event_id).limit(1))
        if existing is not None:
            return "duplicate", False

        sig_lower = signature.lower()
        feats = extract_features_for_event(
            db,
            src_ip=src_ip,
            event_timestamp=ts,
            dest_port=dest_port,
            signature=signature,
            category=category,
            event_type=event_type,
            flow_bytes_toserver=int(parsed.get("flow_bytes_toserver") or 0),
            flow_bytes_toclient=int(parsed.get("flow_bytes_toclient") or 0),
            flow_pkts_toserver=int(parsed.get("flow_pkts_toserver") or 0),
            flow_pkts_toclient=int(parsed.get("flow_pkts_toclient") or 0),
        )

        score = compute_risk_score(feats, severity, sig_lower)
        level = classify_risk_level(score)
        explanation = build_explanation(feats, severity, signature, level)

        flow_cnt = feats.total_events_same_src

        row = Alert(
            event_id=event_id,
            timestamp=ts,
            src_ip=src_ip,
            dest_ip=dest_ip,
            src_port=src_port,
            dest_port=dest_port,
            protocol=proto,
            event_type=event_type,
            signature=signature,
            severity=severity if isinstance(severity, int) else None,
            category=category,
            flow_count=flow_cnt,
            unique_ports=feats.unique_dest_ports,
            burst_indicator=feats.burst_traffic,
            risk_score=score,
            risk_level=level,
            explanation=explanation,
        )
        db.add(row)
        db.commit()
        db.refresh(row)

        if level in ("HIGH", "CRITICAL"):
            telegram_service.send_high_risk_alert(
                src_ip=src_ip,
                dest_ip=dest_ip,
                signature=signature[:500],
                risk_score=score,
                risk_level=level,
            )

        return "inserted", True
    except Exception as exc:
        logger.exception("Ingest failed: %s", exc)
        db.rollback()
        return "error", False
