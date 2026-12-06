"""Idempotent database repository for call audits and findings."""

import time
from datetime import UTC, datetime

from sqlalchemy import Select, desc, func, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from src.database.models import CallAuditRecord, PolicyFindingRecord
from src.schemas.audit import AuditStatus, CallAuditResult, RedactedMessageView
from src.schemas.policy import PolicyFinding, SeverityLevel, ViolationCategory


class DuplicateCallConflictError(Exception):
    """Raised when an existing call_id is re-submitted with a different transcript payload."""


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def record_to_schema(record: CallAuditRecord, is_duplicate: bool = False) -> CallAuditResult:
    """Convert ORM CallAuditRecord to Pydantic CallAuditResult."""
    findings = [
        PolicyFinding(
            policy_id=f.policy_id,
            policy_name=f.policy_name,
            category=ViolationCategory(f.category),
            severity=SeverityLevel(f.severity),
            explanation=f.explanation,
            redacted_evidence=f.redacted_evidence,
            message_index=f.message_index,
            speaker=f.speaker,
            detection_method=f.detection_method,
            heuristic_match_strength=f.heuristic_match_strength,
        )
        for f in record.findings
    ]
    redacted_msgs = [RedactedMessageView.model_validate(m) for m in (record.redacted_transcript or [])]
    return CallAuditResult(
        call_id=record.call_id,
        agent_id=record.agent_id,
        channel=record.channel,
        started_at=_ensure_utc(record.started_at),  # type: ignore[arg-type]
        ended_at=_ensure_utc(record.ended_at),
        audited_at=_ensure_utc(record.audited_at),  # type: ignore[arg-type]
        status=AuditStatus(record.status),
        highest_severity=SeverityLevel(record.highest_severity) if record.highest_severity else None,
        violation_count=record.violation_count,
        categories_flagged=[ViolationCategory(c) for c in (record.categories_flagged or [])],
        findings=findings,
        redacted_transcript=redacted_msgs,
        payload_hash=record.payload_hash,
        policy_version=record.policy_version,
        processing_duration_ms=record.processing_duration_ms,
        is_duplicate=is_duplicate,
    )


def _build_orm_record(
    *,
    call_id: str,
    agent_id: str,
    channel: str,
    started_at: datetime,
    ended_at: datetime | None,
    status: AuditStatus,
    highest_severity: SeverityLevel | None,
    categories_flagged: list[ViolationCategory],
    findings: list[PolicyFinding],
    redacted_transcript: list[RedactedMessageView],
    sanitized_metadata: dict,
    payload_hash: str,
    policy_version: str,
    processing_duration_ms: float,
) -> CallAuditRecord:
    record = CallAuditRecord(
        call_id=call_id,
        agent_id=agent_id,
        channel=channel,
        started_at=started_at,
        ended_at=ended_at,
        status=status.value,
        highest_severity=highest_severity.value if highest_severity else None,
        violation_count=len(findings),
        categories_flagged=[c.value for c in categories_flagged],
        redacted_transcript=[m.model_dump(mode="json") for m in redacted_transcript],
        sanitized_metadata=sanitized_metadata,
        payload_hash=payload_hash,
        policy_version=policy_version,
        processing_duration_ms=processing_duration_ms,
    )
    for f in findings:
        record.findings.append(
            PolicyFindingRecord(
                policy_id=f.policy_id,
                policy_name=f.policy_name,
                category=f.category.value,
                severity=f.severity.value,
                explanation=f.explanation,
                redacted_evidence=f.redacted_evidence,
                message_index=f.message_index,
                speaker=f.speaker,
                detection_method=f.detection_method,
                heuristic_match_strength=f.heuristic_match_strength,
            )
        )
    return record


class AuditRepository:
    """Thread-safe, idempotent persistence layer for audit outcomes."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def get_by_call_id(self, call_id: str) -> CallAuditResult | None:
        """Fetch a single audit record by unique call_id."""
        with self._session_factory() as session:
            stmt = select(CallAuditRecord).where(CallAuditRecord.call_id == call_id)
            record = session.scalar(stmt)
            if record is None:
                return None
            return record_to_schema(record, is_duplicate=False)

    def get_by_call_ids(self, call_ids: list[str]) -> dict[str, CallAuditResult]:
        """Fetch existing audit records for a batch of call_ids in minimal SQL roundtrips."""
        if not call_ids:
            return {}
        unique_ids = list(dict.fromkeys(call_ids))
        results: dict[str, CallAuditResult] = {}
        chunk_size = 500
        with self._session_factory() as session:
            for i in range(0, len(unique_ids), chunk_size):
                chunk = unique_ids[i : i + chunk_size]
                stmt = select(CallAuditRecord).where(CallAuditRecord.call_id.in_(chunk))
                for record in session.scalars(stmt).all():
                    results[record.call_id] = record_to_schema(record, is_duplicate=False)
        return results

    def save_audit_idempotent(
        self,
        *,
        call_id: str,
        agent_id: str,
        channel: str,
        started_at: datetime,
        ended_at: datetime | None,
        status: AuditStatus,
        highest_severity: SeverityLevel | None,
        categories_flagged: list[ViolationCategory],
        findings: list[PolicyFinding],
        redacted_transcript: list[RedactedMessageView],
        sanitized_metadata: dict,
        payload_hash: str,
        policy_version: str,
        processing_duration_ms: float,
    ) -> tuple[CallAuditResult, bool]:
        """Persist audit atomically, returning (result, is_duplicate).

        Raises DuplicateCallConflictError if `call_id` exists with a different payload_hash.
        """
        max_attempts = 5
        for attempt in range(max_attempts):
            try:
                with self._session_factory() as session:
                    existing = session.scalar(
                        select(CallAuditRecord).where(CallAuditRecord.call_id == call_id)
                    )
                    if existing is not None:
                        if existing.payload_hash == payload_hash:
                            return record_to_schema(existing, is_duplicate=True), True
                        raise DuplicateCallConflictError(
                            f"call_id '{call_id}' already audited with a different payload"
                        )

                    record = _build_orm_record(
                        call_id=call_id,
                        agent_id=agent_id,
                        channel=channel,
                        started_at=started_at,
                        ended_at=ended_at,
                        status=status,
                        highest_severity=highest_severity,
                        categories_flagged=categories_flagged,
                        findings=findings,
                        redacted_transcript=redacted_transcript,
                        sanitized_metadata=sanitized_metadata,
                        payload_hash=payload_hash,
                        policy_version=policy_version,
                        processing_duration_ms=processing_duration_ms,
                    )
                    session.add(record)
                    try:
                        session.commit()
                    except IntegrityError:
                        session.rollback()
                        concurrent = session.scalar(
                            select(CallAuditRecord).where(CallAuditRecord.call_id == call_id)
                        )
                        if concurrent is not None:
                            if concurrent.payload_hash == payload_hash:
                                return record_to_schema(concurrent, is_duplicate=True), True
                            raise DuplicateCallConflictError(
                                f"call_id '{call_id}' already audited with a different payload"
                            ) from None
                        raise

                    session.refresh(record)
                    return record_to_schema(record, is_duplicate=False), False

            except OperationalError as exc:
                if "locked" in str(exc).lower() and attempt < max_attempts - 1:
                    time.sleep(0.02 * (attempt + 1))
                    continue
                raise

        raise RuntimeError("Failed to persist audit record after lock retries")

    def save_batch_idempotent(
        self, items: list[dict]
    ) -> list[tuple[CallAuditResult | None, bool, str | None]]:
        """Persist a list of pre-evaluated audit dicts in one transaction when possible.

        Returns a list of (result, is_duplicate, conflict_error) aligned with `items`.
        Falls back to per-item idempotent save if a concurrent IntegrityError occurs.
        """
        if not items:
            return []

        max_attempts = 5
        for attempt in range(max_attempts):
            try:
                with self._session_factory() as session:
                    records: list[CallAuditRecord] = [_build_orm_record(**item) for item in items]
                    session.add_all(records)
                    session.commit()
                    for rec in records:
                        session.refresh(rec)
                    return [(record_to_schema(rec, is_duplicate=False), False, None) for rec in records]
            except IntegrityError:
                # Concurrent insert or intra-batch collision: resolve each item safely
                outcomes: list[tuple[CallAuditResult | None, bool, str | None]] = []
                for item in items:
                    try:
                        res, is_dup = self.save_audit_idempotent(**item)
                        outcomes.append((res, is_dup, None))
                    except DuplicateCallConflictError as exc:
                        outcomes.append((None, False, str(exc)))
                return outcomes
            except OperationalError as exc:
                if "locked" in str(exc).lower() and attempt < max_attempts - 1:
                    time.sleep(0.02 * (attempt + 1))
                    continue
                raise

        raise RuntimeError("Failed to persist audit batch after lock retries")

    def list_audits(
        self,
        *,
        call_id_query: str | None = None,
        status: AuditStatus | None = None,
        severity: SeverityLevel | None = None,
        category: ViolationCategory | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[int, list[CallAuditResult]]:
        """Query persisted audits with optional filters and pagination."""
        with self._session_factory() as session:
            base_stmt: Select[tuple[CallAuditRecord]] = select(CallAuditRecord)

            if call_id_query:
                base_stmt = base_stmt.where(
                    CallAuditRecord.call_id.ilike(f"%{call_id_query.strip()}%")
                )
            if status is not None:
                base_stmt = base_stmt.where(CallAuditRecord.status == status.value)
            if severity is not None:
                base_stmt = base_stmt.where(
                    CallAuditRecord.id.in_(
                        select(PolicyFindingRecord.call_audit_id).where(
                            PolicyFindingRecord.severity == severity.value
                        )
                    )
                )
            if category is not None:
                base_stmt = base_stmt.where(
                    CallAuditRecord.id.in_(
                        select(PolicyFindingRecord.call_audit_id).where(
                            PolicyFindingRecord.category == category.value
                        )
                    )
                )
            if date_from is not None:
                base_stmt = base_stmt.where(CallAuditRecord.started_at >= date_from)
            if date_to is not None:
                base_stmt = base_stmt.where(CallAuditRecord.started_at <= date_to)

            count_stmt = select(func.count()).select_from(base_stmt.subquery())
            total = int(session.scalar(count_stmt) or 0)

            paged_stmt = (
                base_stmt.order_by(desc(CallAuditRecord.audited_at), desc(CallAuditRecord.id))
                .limit(limit)
                .offset(offset)
            )
            records = list(session.scalars(paged_stmt).all())
            return total, [record_to_schema(r, is_duplicate=False) for r in records]
