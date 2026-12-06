"""SQLAlchemy ORM models for call audits and policy findings."""

from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Declarative base for ORM models."""


class CallAuditRecord(Base):
    """Persisted audit record for one voice call (unique on call_id)."""

    __tablename__ = "call_audits"
    __table_args__ = (
        UniqueConstraint("call_id", name="uq_call_audits_call_id"),
        Index("ix_call_audits_status_audited_at", "status", "audited_at"),
        Index("ix_call_audits_highest_severity", "highest_severity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    call_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    channel: Mapped[str] = mapped_column(String(64), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    audited_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    status: Mapped[str] = mapped_column(String(16), nullable=False)
    highest_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    violation_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    categories_flagged: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    redacted_transcript: Mapped[list[dict]] = mapped_column(JSON, default=list, nullable=False)
    sanitized_metadata: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    processing_duration_ms: Mapped[float] = mapped_column(Float, nullable=False)

    findings: Mapped[list["PolicyFindingRecord"]] = relationship(
        back_populates="call_audit",
        cascade="all, delete-orphan",
        lazy="selectin",
    )


class PolicyFindingRecord(Base):
    """Individual policy violation finding linked to a CallAuditRecord."""

    __tablename__ = "policy_findings"
    __table_args__ = (
        Index("ix_policy_findings_category_severity", "category", "severity"),
        Index("ix_policy_findings_policy_id", "policy_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    call_audit_id: Mapped[int] = mapped_column(
        ForeignKey("call_audits.id", ondelete="CASCADE"), nullable=False, index=True
    )
    policy_id: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    redacted_evidence: Mapped[str] = mapped_column(Text, nullable=False)
    message_index: Mapped[int] = mapped_column(Integer, nullable=False)
    speaker: Mapped[str] = mapped_column(String(32), nullable=False)
    detection_method: Mapped[str] = mapped_column(String(64), nullable=False)
    heuristic_match_strength: Mapped[str] = mapped_column(String(16), nullable=False)

    call_audit: Mapped[CallAuditRecord] = relationship(back_populates="findings")
