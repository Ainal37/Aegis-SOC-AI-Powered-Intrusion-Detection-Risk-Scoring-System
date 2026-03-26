"""
Compute detection-oriented features for a source IP relative to recent activity.

Used together with the scoring engine and classifier for SOC-style risk analysis.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert
from app.utils import config

if TYPE_CHECKING:
    pass


SUSPICIOUS_SIGNATURE_KEYWORDS = (
    "scan",
    "brute",
    "malware",
    "dns",
    "exploit",
    "c2",
    "command and control",
    "trojan",
    "ransomware",
    "sql injection",
    "suspicious",
)


@dataclass
class SourceFeatures:
    """Aggregated features for one source IP at ingest time."""

    total_events_same_src: int
    unique_dest_ports: int
    repeated_activity_count: int
    suspicious_keyword_hits: int
    burst_traffic: bool
    detection_count_same_src: int


def _count_keyword_hits(signature: str, category: str) -> int:
    text = f"{signature} {category}".lower()
    hits = 0
    for kw in SUSPICIOUS_SIGNATURE_KEYWORDS:
        if kw in text:
            hits += 1
    return hits


def extract_features_for_event(
    db: Session,
    src_ip: str,
    event_timestamp: datetime,
    dest_port: int | None,
    signature: str,
    category: str,
    event_type: str,
    flow_bytes_toserver: int,
    flow_bytes_toclient: int,
    flow_pkts_toserver: int,
    flow_pkts_toclient: int,
) -> SourceFeatures:
    """
    Query existing alerts for the same src_ip and compute rolling features.

    The current event is not yet in the DB; counts include historical rows only.
    Windowed queries use ACTIVITY_WINDOW_SECONDS from config.
    """
    window_start = event_timestamp - timedelta(seconds=config.ACTIVITY_WINDOW_SECONDS)

    # Historical alerts for this source (before this ingest), in time window
    q = (
        select(Alert)
        .where(Alert.src_ip == src_ip)
        .where(Alert.timestamp >= window_start)
        .where(Alert.timestamp < event_timestamp)
    )
    prior = list(db.scalars(q).all())

    total_events = len(prior) + 1  # include current logical event

    ports: set[int] = set()
    for row in prior:
        if row.dest_port is not None:
            ports.add(row.dest_port)
    if dest_port is not None:
        ports.add(dest_port)
    unique_ports = len(ports)

    # Repeated activity: multiple rows in short window from same src
    repeated_activity_count = len(prior) + 1

    sig_hits = _count_keyword_hits(signature, category)

    # Burst: high packet/byte volume in one flow observation or many events in window
    burst = False
    total_pkts = (flow_pkts_toserver or 0) + (flow_pkts_toclient or 0)
    total_bytes = (flow_bytes_toserver or 0) + (flow_bytes_toclient or 0)
    if event_type == "flow" and (total_pkts > 500 or total_bytes > 500_000):
        burst = True
    if len(prior) >= 8:
        burst = True

    # Detections: alert-type events from same source in window
    detection_count = sum(1 for row in prior if row.event_type == "alert")
    if event_type == "alert":
        detection_count += 1

    return SourceFeatures(
        total_events_same_src=max(1, total_events),
        unique_dest_ports=unique_ports,
        repeated_activity_count=repeated_activity_count,
        suspicious_keyword_hits=sig_hits,
        burst_traffic=burst,
        detection_count_same_src=max(1, detection_count),
    )


