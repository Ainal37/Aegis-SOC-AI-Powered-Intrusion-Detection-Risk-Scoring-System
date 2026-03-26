"""SQLAlchemy ORM models."""

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class Alert(Base):
    """Stored Suricata-derived alert or flow-derived security event with risk analysis."""

    __tablename__ = "alerts"
    __table_args__ = (UniqueConstraint("event_id", name="uq_alerts_event_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=False), nullable=False, index=True)

    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, default="", index=True)
    dest_ip: Mapped[str] = mapped_column(String(45), nullable=False, default="")
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dest_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(32), nullable=False, default="")

    event_type: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    signature: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[int | None] = mapped_column(Integer, nullable=True)
    category: Mapped[str] = mapped_column(String(256), nullable=False, default="")

    flow_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_ports: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    burst_indicator: Mapped[bool] = mapped_column(Boolean(), default=False)

    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="LOW", index=True)
    explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=False),
        nullable=False,
        default=datetime.utcnow,
    )
