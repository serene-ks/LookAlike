from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


class InvestigationRecord(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    journey_type: Mapped[str] = mapped_column(String(64))
    threat_score: Mapped[int] = mapped_column(Integer, index=True)
    severity: Mapped[str] = mapped_column(String(32), index=True)
    primary_classification: Mapped[str] = mapped_column(String(128))
    subject_or_target: Mapped[str] = mapped_column(String(512))
    verdict: Mapped[str] = mapped_column(String(32), default="PENDING_TRIAGE", index=True)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    total_latency_ms: Mapped[float] = mapped_column(Float)
    screenshot_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    annotated_screenshot_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    report_json: Mapped[str] = mapped_column(Text)


class AnalystFeedbackLog(Base):
    __tablename__ = "analyst_feedback_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(String(64), index=True)
    previous_verdict: Mapped[str] = mapped_column(String(32))
    new_verdict: Mapped[str] = mapped_column(String(32))
    analyst_id: Mapped[str] = mapped_column(String(128), default="soc-analyst")
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class DomainPolicyRecord(Base):
    __tablename__ = "domain_policies"

    domain: Mapped[str] = mapped_column(String(255), primary_key=True)
    policy_type: Mapped[str] = mapped_column(String(32), index=True)  # QUARANTINED | WHITELISTED | FALSE_POSITIVE
    investigation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(128), default="soc-analyst")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class SystemConfigRecord(Base):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
