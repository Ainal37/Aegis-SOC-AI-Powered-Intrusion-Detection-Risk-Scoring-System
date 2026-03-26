"""
Parse Suricata eve.json lines into normalized event dictionaries.

Handles missing fields safely and supports alert and flow event types.
"""

from __future__ import annotations

import json
from typing import Any


def _get_nested(data: dict[str, Any], *keys: str, default: Any = None) -> Any:
    cur: Any = data
    for k in keys:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(k)
        if cur is None:
            return default
    return cur


def _as_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def parse_eve_line(line: str) -> dict[str, Any] | None:
    """
    Parse a single line of eve.json.

    Returns a normalized dict for alert or flow events, or None if the line
    should be skipped (empty, malformed, or unsupported event type).
    """
    raw = line.strip()
    if not raw:
        return None

    try:
        obj: dict[str, Any] = json.loads(raw)
    except json.JSONDecodeError:
        return None

    if not isinstance(obj, dict):
        return None

    event_type = _as_str(obj.get("event_type"))
    if event_type not in ("alert", "flow"):
        return None

    # Timestamp: prefer string from Suricata, fallback to @timestamp
    ts_raw = obj.get("timestamp") or obj.get("@timestamp") or ""
    timestamp = _as_str(ts_raw)

    src_ip = _as_str(
        _get_nested(obj, "src_ip")
        or _get_nested(obj, "src", "ip")
        or obj.get("src_ip")
    )
    dest_ip = _as_str(
        _get_nested(obj, "dest_ip")
        or _get_nested(obj, "dest", "ip")
        or obj.get("dest_ip")
    )

    src_port = _as_int(obj.get("src_port") or _get_nested(obj, "src", "port"))
    dest_port = _as_int(obj.get("dest_port") or _get_nested(obj, "dest", "port"))

    proto = _as_str(obj.get("proto") or obj.get("app_proto") or "")

    signature = ""
    severity: int | None = None
    category = ""

    if event_type == "alert":
        alert_block = obj.get("alert")
        if isinstance(alert_block, dict):
            signature = _as_str(alert_block.get("signature"))
            severity = _as_int(alert_block.get("severity"))
            category = _as_str(alert_block.get("category"))
        if not signature:
            signature = "Suricata Alert"

    elif event_type == "flow":
        # Flow events: use flow_id and byte counts for feature / burst hints
        flow = obj.get("flow")
        flow_id = ""
        if isinstance(flow, dict):
            flow_id = _as_str(flow.get("id"))
        signature = f"Flow observation{f' ({flow_id})' if flow_id else ''}"
        category = "Network Flow"

    # Flow-specific metrics for downstream feature extraction
    flow_bytes_toserver = _as_int(_get_nested(obj, "flow", "bytes_toserver"))
    flow_bytes_toclient = _as_int(_get_nested(obj, "flow", "bytes_toclient"))
    pkts_toserver = _as_int(_get_nested(obj, "flow", "pkts_toserver"))
    pkts_toclient = _as_int(_get_nested(obj, "flow", "pkts_toclient"))

    return {
        "timestamp": timestamp,
        "src_ip": src_ip or "0.0.0.0",
        "dest_ip": dest_ip or "0.0.0.0",
        "src_port": src_port,
        "dest_port": dest_port,
        "proto": proto,
        "event_type": event_type,
        "signature": signature,
        "severity": severity,
        "category": category,
        "raw_event_type": event_type,
        "flow_bytes_toserver": flow_bytes_toserver or 0,
        "flow_bytes_toclient": flow_bytes_toclient or 0,
        "flow_pkts_toserver": pkts_toserver or 0,
        "flow_pkts_toclient": pkts_toclient or 0,
    }
