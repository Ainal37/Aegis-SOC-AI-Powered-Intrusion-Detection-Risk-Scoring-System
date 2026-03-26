"""Pydantic schemas for API responses."""

from datetime import datetime

from pydantic import BaseModel, Field


class AlertOut(BaseModel):
    """Single alert record returned by the API."""

    id: int
    event_id: str
    timestamp: datetime
    src_ip: str
    dest_ip: str
    src_port: int | None = None
    dest_port: int | None = None
    protocol: str
    event_type: str
    signature: str
    severity: int | None = None
    category: str
    flow_count: int
    unique_ports: int
    burst_indicator: bool
    risk_score: float
    risk_level: str
    explanation: str
    created_at: datetime

    model_config = {"from_attributes": True}


class HealthOut(BaseModel):
    """Health check response."""

    status: str = "ok"
    service: str
    version: str
    mysql: str = "unknown"
    mysql_database: str = ""
    mysql_detail: str | None = None


class RiskDistributionItem(BaseModel):
    """Count for one risk bucket."""

    risk_level: str
    count: int


class CategoryDistributionItem(BaseModel):
    """Count for one Suricata category."""

    category: str
    count: int


class DashboardSummary(BaseModel):
    """Aggregated dashboard metrics."""

    total_alerts: int
    low_count: int
    medium_count: int
    high_count: int
    critical_count: int
    last_updated: datetime | None = None


class TopAttacker(BaseModel):
    """Source IP with aggregated risk."""

    src_ip: str
    alert_count: int
    max_risk_score: float
    dominant_risk_level: str


class ReloadResult(BaseModel):
    """Result of log reload operation."""

    processed_lines: int
    inserted: int
    skipped_duplicates: int
    errors: int
    message: str = Field(default="Reload completed")


class RiskDistributionResponse(BaseModel):
    """Risk level distribution for charts."""

    distribution: list[RiskDistributionItem]
    by_category: list[CategoryDistributionItem]
