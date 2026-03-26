"""Alert listing and filtering endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Alert
from app.schemas import AlertOut

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=list[AlertOut])
def list_alerts(
    db: Session = Depends(get_db),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    risk_level: str | None = Query(None, description="Filter by LOW|MEDIUM|HIGH|CRITICAL"),
    category: str | None = Query(None),
) -> list[Alert]:
    stmt = select(Alert)
    if risk_level:
        stmt = stmt.where(Alert.risk_level == risk_level.upper())
    if category:
        stmt = stmt.where(Alert.category.contains(category))
    stmt = stmt.order_by(desc(Alert.timestamp)).offset(offset).limit(limit)
    return list(db.scalars(stmt).all())


@router.get("/recent", response_model=list[AlertOut])
def recent_alerts(
    db: Session = Depends(get_db),
    limit: int = Query(25, ge=1, le=200),
) -> list[Alert]:
    stmt = select(Alert).order_by(desc(Alert.timestamp)).limit(limit)
    return list(db.scalars(stmt).all())


@router.get("/high-risk", response_model=list[AlertOut])
def high_risk_alerts(
    db: Session = Depends(get_db),
    limit: int = Query(50, ge=1, le=200),
) -> list[Alert]:
    stmt = (
        select(Alert)
        .where(Alert.risk_level.in_(("HIGH", "CRITICAL")))
        .order_by(desc(Alert.risk_score))
        .limit(limit)
    )
    return list(db.scalars(stmt).all())
