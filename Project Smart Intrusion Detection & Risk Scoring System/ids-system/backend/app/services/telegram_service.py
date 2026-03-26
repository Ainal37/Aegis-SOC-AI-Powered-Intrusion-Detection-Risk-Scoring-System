"""Optional Telegram notifications for HIGH/CRITICAL alerts."""

from __future__ import annotations

import logging

import httpx

from app.utils import config

logger = logging.getLogger(__name__)

_TELEGRAM_API = "https://api.telegram.org"


def telegram_configured() -> bool:
    return bool(config.TELEGRAM_BOT_TOKEN and config.TELEGRAM_CHAT_ID)


def send_high_risk_alert(
    src_ip: str,
    dest_ip: str,
    signature: str,
    risk_score: float,
    risk_level: str,
) -> bool:
    """
    Send a formatted message if Telegram credentials are set.

    Only intended for HIGH or CRITICAL levels; callers should enforce.
    """
    if not telegram_configured():
        return False

    text = (
        "🚨 Threat Alert\n"
        f"Source IP: {src_ip}\n"
        f"Destination IP: {dest_ip}\n"
        f"Type: {signature}\n"
        f"Risk Score: {risk_score:.1f}\n"
        f"Risk Level: {risk_level}\n"
    )

    url = f"{_TELEGRAM_API}/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": config.TELEGRAM_CHAT_ID,
        "text": text,
        "disable_web_page_preview": True,
    }

    try:
        with httpx.Client(timeout=15.0) as client:
            r = client.post(url, json=payload)
            r.raise_for_status()
        return True
    except Exception as exc:
        logger.warning("Telegram send failed: %s", exc)
        return False
