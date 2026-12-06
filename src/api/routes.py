"""REST API routes for transcript auditing, retrieval, and analytics."""

import time
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, File, HTTPException, Query, Request, Response, UploadFile, status

from src.api.dependencies import AppContainer
from src.database.repository import DuplicateCallConflictError
from src.schemas.audit import (
    AuditListResponse,
    AuditStatus,
    BatchAuditResponse,
    BatchIngestRequest,
    CallAuditResult,
    HealthResponse,
    MetricsResponse,
)
from src.schemas.policy import SeverityLevel, ViolationCategory
from src.schemas.transcript import TranscriptIngestRequest

router = APIRouter()


def _get_container(request: Request) -> AppContainer:
    return request.app.state.container


@router.get("/health", response_model=HealthResponse, tags=["System"])
def health_check(request: Request) -> HealthResponse:
    """Return service readiness, database status, and loaded policy metadata."""
    container = _get_container(request)
    db_ok = container.check_db_health()
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        database_connected=db_ok,
        policy_version=container.policy_engine.policy_version,
        active_rules_count=len(container.policy_engine.compiled_rules),
        presidio_enabled=container.pii_detector.use_presidio,
        semantic_analyzer_enabled=container.settings.enable_semantic_analyzer,
        uptime_seconds=round(time.monotonic() - container.started_at_monotonic, 2),
    )


@router.post(
    "/api/v1/audits",
    response_model=CallAuditResult,
    status_code=status.HTTP_201_CREATED,
    tags=["Audits"],
)
def audit_single_call(
    payload: TranscriptIngestRequest,
    request: Request,
    response: Response,
) -> CallAuditResult:
    """Audit a single voice call transcript idempotently."""
    container = _get_container(request)
    try:
        result, is_duplicate = container.audit_service.audit_transcript(payload)
    except DuplicateCallConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    if is_duplicate:
        response.status_code = status.HTTP_200_OK
    return result


@router.post(
    "/api/v1/audits/batch",
    response_model=BatchAuditResponse,
    status_code=status.HTTP_200_OK,
    tags=["Audits"],
)
def audit_batch_calls(
    payload: BatchIngestRequest,
    request: Request,
) -> BatchAuditResponse:
    """Audit a batch of voice call transcripts with per-item validation and bounded concurrency."""
    container = _get_container(request)
    if len(payload.transcripts) > container.settings.max_batch_size:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Batch exceeds max_batch_size ({container.settings.max_batch_size})",
        )
    return container.audit_service.audit_batch(payload.transcripts)


@router.post(
    "/api/v1/audits/upload",
    response_model=BatchAuditResponse,
    status_code=status.HTTP_200_OK,
    tags=["Audits"],
)
async def audit_uploaded_dataset(
    request: Request,
    file: Annotated[UploadFile, File(...)],
) -> BatchAuditResponse:
    """Ingest and audit a JSON or JSONL transcript dataset file."""
    container = _get_container(request)
    content = await file.read()
    items = container.audit_service.parse_json_or_jsonl_bytes(
        content, filename=file.filename or ""
    )
    if not items:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded dataset is empty",
        )
    if len(items) > container.settings.max_batch_size:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Dataset exceeds max_batch_size ({container.settings.max_batch_size})",
        )
    return container.audit_service.audit_batch(items)


@router.get(
    "/api/v1/audits/{call_id}",
    response_model=CallAuditResult,
    tags=["Audits"],
)
def get_call_audit(call_id: str, request: Request) -> CallAuditResult:
    """Retrieve stored audit outcome and redacted evidence for a single call_id."""
    container = _get_container(request)
    result = container.repository.get_by_call_id(call_id)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Audit record not found for call_id '{call_id}'",
        )
    return result


@router.get(
    "/api/v1/audits",
    response_model=AuditListResponse,
    tags=["Audits"],
)
def list_call_audits(
    request: Request,
    call_id: Annotated[str | None, Query(description="Substring match on call_id")] = None,
    audit_status: Annotated[AuditStatus | None, Query(alias="status")] = None,
    severity: Annotated[SeverityLevel | None, Query()] = None,
    category: Annotated[ViolationCategory | None, Query()] = None,
    date_from: Annotated[datetime | None, Query()] = None,
    date_to: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AuditListResponse:
    """List and filter stored call audit records."""
    container = _get_container(request)
    total, items = container.repository.list_audits(
        call_id_query=call_id,
        status=audit_status,
        severity=severity,
        category=category,
        date_from=date_from,
        date_to=date_to,
        limit=limit,
        offset=offset,
    )
    return AuditListResponse(total=total, limit=limit, offset=offset, items=items)


@router.get(
    "/api/v1/metrics",
    response_model=MetricsResponse,
    tags=["Analytics"],
)
def get_audit_metrics(request: Request) -> MetricsResponse:
    """Return aggregated safety and latency metrics across all persisted audits."""
    container = _get_container(request)
    return container.analytics_service.get_metrics()
