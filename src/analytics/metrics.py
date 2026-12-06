"""Metrics and statistical aggregation computed from persisted database records."""

import math

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from src.database.models import CallAuditRecord, PolicyFindingRecord
from src.schemas.audit import AuditStatus, MetricsResponse
from src.schemas.policy import SeverityLevel, ViolationCategory


def compute_percentile(sorted_values: list[float], percentile: float) -> float:
    """Compute linear-interpolated percentile from a sorted non-empty list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 4)
    k = (len(sorted_values) - 1) * (percentile / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(sorted_values[int(k)], 4)
    return round(sorted_values[f] * (c - k) + sorted_values[c] * (k - f), 4)


class AnalyticsService:
    """Computes live metrics from SQLite/PostgreSQL audit tables."""

    def __init__(self, session_factory: sessionmaker[Session], policy_version: str) -> None:
        self._session_factory = session_factory
        self._policy_version = policy_version

    def get_metrics(self) -> MetricsResponse:
        """Aggregate safety counts, category breakdown, severity distribution, and latencies."""
        with self._session_factory() as session:
            total_audited = int(
                session.scalar(select(func.count(CallAuditRecord.id))) or 0
            )
            safe_count = int(
                session.scalar(
                    select(func.count(CallAuditRecord.id)).where(
                        CallAuditRecord.status == AuditStatus.SAFE.value
                    )
                )
                or 0
            )
            flagged_count = total_audited - safe_count
            safe_rate = round((safe_count / total_audited) * 100.0, 2) if total_audited else 0.0

            total_findings = int(
                session.scalar(select(func.count(PolicyFindingRecord.id))) or 0
            )

            violations_by_category = {cat.value: 0 for cat in ViolationCategory}
            cat_rows = session.execute(
                select(PolicyFindingRecord.category, func.count(PolicyFindingRecord.id)).group_by(
                    PolicyFindingRecord.category
                )
            ).all()
            for cat, cnt in cat_rows:
                violations_by_category[str(cat)] = int(cnt)

            severity_distribution = {sev.value: 0 for sev in SeverityLevel}
            sev_rows = session.execute(
                select(PolicyFindingRecord.severity, func.count(PolicyFindingRecord.id)).group_by(
                    PolicyFindingRecord.severity
                )
            ).all()
            for sev, cnt in sev_rows:
                severity_distribution[str(sev)] = int(cnt)

            durations = list(
                session.scalars(select(CallAuditRecord.processing_duration_ms)).all()
            )
            durations.sort()
            avg_ms = round(sum(durations) / len(durations), 4) if durations else 0.0
            p95_ms = compute_percentile(durations, 95.0)

            return MetricsResponse(
                total_audited=total_audited,
                safe_count=safe_count,
                flagged_count=flagged_count,
                safe_rate_percent=safe_rate,
                total_findings=total_findings,
                violations_by_category=violations_by_category,
                severity_distribution=severity_distribution,
                avg_processing_duration_ms=avg_ms,
                p95_processing_duration_ms=p95_ms,
                policy_version=self._policy_version,
            )
