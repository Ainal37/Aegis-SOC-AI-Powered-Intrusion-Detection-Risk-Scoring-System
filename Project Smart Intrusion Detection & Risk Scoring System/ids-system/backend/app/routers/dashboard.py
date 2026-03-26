"""Dashboard aggregation endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert
from app.schemas import (
    CategoryDistributionItem,
    DashboardSummary,
    RiskDistributionItem,
    RiskDistributionResponse,
    TopAttacker,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummary)
def dashboard_summary(db: Session = Depends(get_db)) -> DashboardSummary:
    total = db.scalar(select(func.count()).select_from(Alert)) or 0

    def count_level(level: str) -> int:
        return int(
            db.scalar(select(func.count()).select_from(Alert).where(Alert.risk_level == level)) or 0
        )

    last_ts = db.scalar(select(func.max(Alert.created_at)).select_from(Alert))

    return DashboardSummary(
        total_alerts=int(total),
        low_count=count_level("LOW"),
        medium_count=count_level("MEDIUM"),
        high_count=count_level("HIGH"),
        critical_count=count_level("CRITICAL"),
        last_updated=last_ts,
    )


@router.get("/top-attackers", response_model=list[TopAttacker])
def top_attackers(
    db: Session = Depends(get_db),
    limit: int = Query(5, ge=1, le=20),
) -> list[TopAttacker]:
    sub = (
        select(
            Alert.src_ip,
            func.count(Alert.id).label("cnt"),
            func.max(Alert.risk_score).label("max_risk"),
        )
        .group_by(Alert.src_ip)
        .order_by(desc(func.max(Alert.risk_score)), desc(func.count(Alert.id)))
        .limit(limit)
    )

    rows = db.execute(sub).all()
    out: list[TopAttacker] = []
    for src_ip, cnt, max_risk in rows:
        dom = db.scalar(
            select(Alert.risk_level)
            .where(Alert.src_ip == src_ip)
            .order_by(desc(Alert.risk_score))
            .limit(1)
        )
        out.append(
            TopAttacker(
                src_ip=src_ip,
                alert_count=int(cnt),
                max_risk_score=float(max_risk or 0),
                dominant_risk_level=str(dom or "LOW"),
            )
        )
    return out


@router.get("/risk-distribution", response_model=RiskDistributionResponse)
def risk_distribution(db: Session = Depends(get_db)) -> RiskDistributionResponse:
    levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    dist: list[RiskDistributionItem] = []
    for lvl in levels:
        c = db.scalar(select(func.count()).select_from(Alert).where(Alert.risk_level == lvl)) or 0
        dist.append(RiskDistributionItem(risk_level=lvl, count=int(c)))

    cat_rows = db.execute(
        select(Alert.category, func.count(Alert.id))
        .group_by(Alert.category)
        .order_by(desc(func.count(Alert.id)))
        .limit(12)
    ).all()

    by_cat = [
        CategoryDistributionItem(category=str(cat or "") or "(empty)", count=int(cnt))
        for cat, cnt in cat_rows
    ]

    return RiskDistributionResponse(distribution=dist, by_category=by_cat)
