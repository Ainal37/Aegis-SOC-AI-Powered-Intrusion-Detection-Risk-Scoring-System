"""
Threat level classification and human-readable explanations.
"""

from __future__ import annotations

from app.feature_extractor import SourceFeatures


def classify_risk_level(score: float) -> str:
    """Map numeric score to LOW / MEDIUM / HIGH / CRITICAL."""
    if score <= 24:
        return "LOW"
    if score <= 49:
        return "MEDIUM"
    if score <= 74:
        return "HIGH"
    return "CRITICAL"


def build_explanation(
    features: SourceFeatures,
    severity: int | None,
    signature: str,
    risk_level: str,
) -> str:
    """Produce a short SOC-style explanation string."""
    parts: list[str] = []

    if features.unique_dest_ports > 10:
        parts.append("port scanning behavior")
    if features.burst_traffic:
        parts.append("burst traffic pattern")
    if features.repeated_activity_count >= 5:
        parts.append("repeated activity from the same source")
    if severity is not None and severity <= 2:
        parts.append("high-severity Suricata signature")
    sig_l = signature.lower()
    if "dns" in sig_l:
        parts.append("suspicious DNS activity")
    if "malware" in sig_l or "trojan" in sig_l:
        parts.append("malware-related signature")
    if "brute" in sig_l:
        parts.append("potential brute-force activity")
    if "scan" in sig_l:
        parts.append("scanning-related signature")

    if not parts:
        parts.append("rule-based risk factors from Suricata telemetry")

    joined = ", ".join(parts[:4])
    return f"Flagged due to {joined}. Overall assessment: {risk_level}."
