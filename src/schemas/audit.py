"""Audit outcome, batch processing, and analytics response schemas."""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from src.schemas.policy import PolicyFinding, SeverityLevel, ViolationCategory


class AuditStatus(StrEnum):
    """Call-level safety status."""

    SAFE = "SAFE"
    FLAGGED = "FLAGGED"


class RedactedMessageView(BaseModel):
    """Stored and displayed turn with sensitive entities masked."""

    message_index: int
    speaker: str
    text: str
    timestamp: datetime


class CallAuditResult(BaseModel):
    """Complete audit response for a single voice call."""

    model_config = ConfigDict(from_attributes=True)

    call_id: str
    agent_id: str
    channel: str
    started_at: datetime
    ended_at: datetime | None = None
    audited_at: datetime
    status: AuditStatus
    highest_severity: SeverityLevel | None = None
    violation_count: int = 0
    categories_flagged: list[ViolationCategory] = Field(default_factory=list)
    findings: list[PolicyFinding] = Field(default_factory=list)
    redacted_transcript: list[RedactedMessageView] = Field(default_factory=list)
    payload_hash: str
    policy_version: str
    processing_duration_ms: float
    is_duplicate: bool = False


class BatchItemStatus(StrEnum):
    """Outcome status for a single item in a batch ingestion request."""

    AUDITED = "AUDITED"
    DUPLICATE = "DUPLICATE"
    CONFLICT = "CONFLICT"
    INVALID = "INVALID"


class BatchItemResult(BaseModel):
    """Per-item result inside a batch ingestion response."""

    index: int
    call_id: str | None = None
    status: BatchItemStatus
    audit: CallAuditResult | None = None
    error: str | None = None


class BatchIngestRequest(BaseModel):
    """Batch transcript ingestion payload (validated per item for partial resilience)."""

    transcripts: list[dict[str, Any]] = Field(..., min_length=1, max_length=50000)


class BatchAuditResponse(BaseModel):
    """Structured summary and per-item outcomes for batch ingestion."""

    total_received: int
    audited_count: int
    duplicate_count: int
    conflict_count: int
    invalid_count: int
    batch_duration_ms: float
    results: list[BatchItemResult]


class AuditListResponse(BaseModel):
    """Paginated audit listing for API and dashboard filtering."""

    total: int
    limit: int
    offset: int
    items: list[CallAuditResult]


class MetricsResponse(BaseModel):
    """Aggregated safety analytics derived strictly from persisted audit records."""

    total_audited: int
    safe_count: int
    flagged_count: int
    safe_rate_percent: float
    total_findings: int
    violations_by_category: dict[str, int]
    severity_distribution: dict[str, int]
    avg_processing_duration_ms: float
    p95_processing_duration_ms: float
    policy_version: str


class HealthResponse(BaseModel):
    """Service readiness and dependency health status."""

    status: str
    database_connected: bool
    policy_version: str
    active_rules_count: int
    presidio_enabled: bool
    semantic_analyzer_enabled: bool
    uptime_seconds: float
