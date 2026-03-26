"""
Rule-based risk scoring engine. Scores are capped at 100.
"""

from __future__ import annotations

from app.feature_extractor import SourceFeatures


def compute_risk_score(
    features: SourceFeatures,
    severity: int | None,
    signature_lower: str,
) -> float:
    """
    Combine Suricata severity, signature keywords, and behavioral features.

    Points are additive; result is capped at 100.
    """
    score = 0.0

    sig = signature_lower

    if "scan" in sig:
        score += 20
    if "brute" in sig:
        score += 30
    if "malware" in sig:
        score += 40
    if "dns" in sig and ("suspicious" in sig or "malware" in sig or "tunnel" in sig):
        score += 15
    if "suspicious dns" in sig:
        score += 15

    if severity is not None:
        if severity == 1:
            score += 40
        elif severity == 2:
            score += 30
        elif severity == 3:
            score += 20

    if features.unique_dest_ports > 10:
        score += 20

    if features.burst_traffic:
        score += 15

    if features.repeated_activity_count >= 5:
        score += 10

    if features.suspicious_keyword_hits >= 2:
        score += 10

    if features.detection_count_same_src >= 5:
        score += 10

    return min(100.0, float(score))
