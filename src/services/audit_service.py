"""Core audit orchestration pipeline with bounded concurrency, invariants, and idempotency."""

import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from src.database.repository import AuditRepository, DuplicateCallConflictError
from src.policies.engine import PolicyEngine
from src.schemas.audit import (
    AuditStatus,
    BatchAuditResponse,
    BatchItemResult,
    BatchItemStatus,
    CallAuditResult,
)
from src.schemas.policy import SeverityLevel
from src.schemas.transcript import TranscriptIngestRequest
from src.services.invariant_verifier import RuntimeInvariantVerifier

logger = logging.getLogger("yubi_auditor.service")

_SEVERITY_ORDER: dict[SeverityLevel, int] = {
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
}


class AuditService:
    """Coordinates policy evaluation, redaction, invariant checks, persistence, and batching."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        repository: AuditRepository,
        store_raw_transcripts: bool = False,
        store_redacted_transcripts: bool = True,
        max_concurrency: int = 8,
    ) -> None:
        self.policy_engine = policy_engine
        self.repository = repository
        self.store_raw_transcripts = store_raw_transcripts
        self.store_redacted_transcripts = store_redacted_transcripts
        self.max_concurrency = max_concurrency
        self.invariant_verifier = RuntimeInvariantVerifier(policy_engine.pii_detector)
        self._allowed_speakers: set[str] = set().union(
            *(r.config.applies_to_speakers for r in policy_engine.compiled_rules)
        ) or {"agent"}

    def _evaluate_and_verify(
        self, transcript: TranscriptIngestRequest, payload_hash: str
    ) -> dict[str, Any]:
        """Run policy evaluation, redaction, and runtime invariant checks without DB I/O."""
        t0 = time.perf_counter()
        findings, tracked_secrets = self.policy_engine.evaluate(transcript)
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 4)

        status = AuditStatus.FLAGGED if findings else AuditStatus.SAFE
        highest_severity: SeverityLevel | None = None
        if findings:
            highest_severity = max(
                (f.severity for f in findings),
                key=lambda s: _SEVERITY_ORDER[s],
            )
        categories_flagged = sorted({f.category for f in findings}, key=lambda c: c.value)

        # Privacy guarantee: never persist unredacted transcripts by default.
        redacted_transcript = (
            self.policy_engine.redaction_service.redact_transcript(
                transcript, extra_secrets=tracked_secrets
            )
            if self.store_redacted_transcripts
            else []
        )
        sanitized_metadata = self.policy_engine.redaction_service.redact_metadata(
            transcript.metadata
        )

        # Enforce formal runtime invariants prior to persistence
        self.invariant_verifier.verify_pre_persistence(
            status=status,
            highest_severity=highest_severity,
            categories_flagged=categories_flagged,
            findings=findings,
            redacted_transcript=redacted_transcript,
            sanitized_metadata=sanitized_metadata,
            tracked_secrets=tracked_secrets,
            payload_hash=payload_hash,
            processing_duration_ms=duration_ms,
            allowed_speakers=self._allowed_speakers,
        )

        return {
            "call_id": transcript.call_id,
            "agent_id": transcript.agent_id,
            "channel": transcript.channel,
            "started_at": transcript.started_at,
            "ended_at": transcript.ended_at,
            "status": status,
            "highest_severity": highest_severity,
            "categories_flagged": categories_flagged,
            "findings": findings,
            "redacted_transcript": redacted_transcript,
            "sanitized_metadata": sanitized_metadata,
            "payload_hash": payload_hash,
            "policy_version": self.policy_engine.policy_version,
            "processing_duration_ms": duration_ms,
        }

    def audit_transcript(
        self, transcript: TranscriptIngestRequest
    ) -> tuple[CallAuditResult, bool]:
        """Audit a single validated transcript and persist idempotently."""
        payload_hash = transcript.canonical_payload_hash()

        # Fast-path idempotency check before evaluation
        existing = self.repository.get_by_call_id(transcript.call_id)
        if existing is not None:
            if existing.payload_hash == payload_hash:
                return existing.model_copy(update={"is_duplicate": True}), True
            raise DuplicateCallConflictError(
                f"call_id '{transcript.call_id}' already audited with a different payload"
            )

        evaluated = self._evaluate_and_verify(transcript, payload_hash)
        return self.repository.save_audit_idempotent(**evaluated)

    def audit_batch(self, raw_transcripts: list[Any]) -> BatchAuditResponse:
        """Process a batch of transcripts with bounded concurrency and transactional persistence."""
        t0 = time.perf_counter()
        results: list[BatchItemResult | None] = [None] * len(raw_transcripts)
        valid_items: list[tuple[int, TranscriptIngestRequest, str]] = []

        # 1. Per-item schema validation
        for idx, raw_item in enumerate(raw_transcripts):
            raw_call_id = raw_item.get("call_id") if isinstance(raw_item, dict) else None
            call_id_str = str(raw_call_id) if raw_call_id is not None else None
            try:
                transcript = TranscriptIngestRequest.model_validate(raw_item)
                valid_items.append((idx, transcript, transcript.canonical_payload_hash()))
            except ValidationError as exc:
                err_info = exc.errors()[0]
                results[idx] = BatchItemResult(
                    index=idx,
                    call_id=call_id_str,
                    status=BatchItemStatus.INVALID,
                    error=(
                        f"Schema validation error: {err_info.get('msg', 'invalid input')} "
                        f"({err_info.get('loc', ())})"
                    ),
                )

        # 2. Single-pass DB idempotency lookup + intra-batch deduplication
        existing_map = self.repository.get_by_call_ids([t.call_id for _, t, _ in valid_items])
        seen_in_batch: dict[str, tuple[int, str]] = {}
        to_evaluate: list[tuple[int, TranscriptIngestRequest, str]] = []
        intra_dup_links: list[tuple[int, int]] = []  # (dup_idx, leader_idx)

        for idx, transcript, payload_hash in valid_items:
            existing = existing_map.get(transcript.call_id)
            if existing is not None:
                if existing.payload_hash == payload_hash:
                    results[idx] = BatchItemResult(
                        index=idx,
                        call_id=transcript.call_id,
                        status=BatchItemStatus.DUPLICATE,
                        audit=existing.model_copy(update={"is_duplicate": True}),
                    )
                else:
                    results[idx] = BatchItemResult(
                        index=idx,
                        call_id=transcript.call_id,
                        status=BatchItemStatus.CONFLICT,
                        error=f"call_id '{transcript.call_id}' already audited with a different payload",
                    )
                continue

            if transcript.call_id in seen_in_batch:
                leader_idx, leader_hash = seen_in_batch[transcript.call_id]
                if leader_hash == payload_hash:
                    intra_dup_links.append((idx, leader_idx))
                else:
                    results[idx] = BatchItemResult(
                        index=idx,
                        call_id=transcript.call_id,
                        status=BatchItemStatus.CONFLICT,
                        error=f"call_id '{transcript.call_id}' conflicted within batch payload",
                    )
                continue

            seen_in_batch[transcript.call_id] = (idx, payload_hash)
            to_evaluate.append((idx, transcript, payload_hash))

        # 3. Parallel CPU evaluation + invariant verification (zero DB lock contention)
        evaluated_records: list[tuple[int, str, dict[str, Any]]] = []
        if to_evaluate:
            def _eval_pair(item: tuple[int, TranscriptIngestRequest, str]):
                i, tr, ph = item
                return i, tr.call_id, self._evaluate_and_verify(tr, ph)

            if len(to_evaluate) <= 1 or self.max_concurrency <= 1:
                raw_evals = [_eval_pair(item) for item in to_evaluate]
            else:
                workers = min(self.max_concurrency, len(to_evaluate))
                with ThreadPoolExecutor(max_workers=workers) as executor:
                    raw_evals = list(executor.map(_eval_pair, to_evaluate))

            evaluated_records.extend(raw_evals)

        # 4. Chunked transactional persistence
        chunk_size = 500
        for start in range(0, len(evaluated_records), chunk_size):
            chunk = evaluated_records[start : start + chunk_size]
            outcomes = self.repository.save_batch_idempotent([rec for _, _, rec in chunk])
            for (orig_idx, call_id, _), (audit_res, is_dup, conflict_err) in zip(
                chunk, outcomes, strict=True
            ):
                if conflict_err is not None:
                    results[orig_idx] = BatchItemResult(
                        index=orig_idx,
                        call_id=call_id,
                        status=BatchItemStatus.CONFLICT,
                        error=conflict_err,
                    )
                else:
                    results[orig_idx] = BatchItemResult(
                        index=orig_idx,
                        call_id=call_id,
                        status=BatchItemStatus.DUPLICATE if is_dup else BatchItemStatus.AUDITED,
                        audit=audit_res,
                    )

        # 5. Resolve intra-batch duplicates from their leader result
        for dup_idx, leader_idx in intra_dup_links:
            leader_res = results[leader_idx]
            if leader_res is not None and leader_res.audit is not None:
                results[dup_idx] = BatchItemResult(
                    index=dup_idx,
                    call_id=leader_res.call_id,
                    status=BatchItemStatus.DUPLICATE,
                    audit=leader_res.audit.model_copy(update={"is_duplicate": True}),
                )
            else:
                results[dup_idx] = BatchItemResult(
                    index=dup_idx,
                    call_id=leader_res.call_id if leader_res else None,
                    status=BatchItemStatus.CONFLICT,
                    error="Leader record failed persistence",
                )

        final_results = [r for r in results if r is not None]
        batch_duration_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return BatchAuditResponse(
            total_received=len(raw_transcripts),
            audited_count=sum(1 for r in final_results if r.status == BatchItemStatus.AUDITED),
            duplicate_count=sum(1 for r in final_results if r.status == BatchItemStatus.DUPLICATE),
            conflict_count=sum(1 for r in final_results if r.status == BatchItemStatus.CONFLICT),
            invalid_count=sum(1 for r in final_results if r.status == BatchItemStatus.INVALID),
            batch_duration_ms=batch_duration_ms,
            results=final_results,
        )

    @staticmethod
    def parse_json_or_jsonl_bytes(content: bytes, filename: str = "") -> list[Any]:
        """Parse JSON array, single JSON object, or JSONL stream into a list of records."""
        text = content.decode("utf-8").strip()
        if not text:
            return []

        def _parse_jsonl(raw_text: str) -> list[Any]:
            items: list[Any] = []
            for line_num, line in enumerate(raw_text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    items.append(json.loads(stripped))
                except json.JSONDecodeError as line_exc:
                    items.append({"__malformed_line__": line_num, "__error__": str(line_exc)})
            return items

        if filename.lower().endswith(".jsonl"):
            return _parse_jsonl(text)
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return parsed
            if (
                isinstance(parsed, dict)
                and "transcripts" in parsed
                and isinstance(parsed["transcripts"], list)
            ):
                return parsed["transcripts"]
            return [parsed]
        except json.JSONDecodeError:
            return _parse_jsonl(text)

    def ingest_file(self, path: str | Path) -> BatchAuditResponse:
        """Load and audit a local .json or .jsonl dataset file."""
        file_path = Path(path)
        items = self.parse_json_or_jsonl_bytes(file_path.read_bytes(), filename=file_path.name)
        return self.audit_batch(items)
