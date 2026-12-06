"""Runtime formal invariant verification guardrails for every call audit."""

import json
import re
from typing import Any

from src.policies.pii_detector import PiiDetector
from src.schemas.audit import AuditStatus, RedactedMessageView
from src.schemas.policy import PolicyFinding, SeverityLevel, ViolationCategory

_SEVERITY_ORDER: dict[SeverityLevel, int] = {
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class InvariantViolationError(RuntimeError):
    """Raised if a runtime audit post-condition invariant is breached."""


class RuntimeInvariantVerifier:
    """Verifies mandatory safety, classification, and privacy invariants before persistence."""

    def __init__(self, pii_detector: PiiDetector) -> None:
        self._pii_detector = pii_detector

    def verify_pre_persistence(
        self,
        *,
        status: AuditStatus,
        highest_severity: SeverityLevel | None,
        categories_flagged: list[ViolationCategory],
        findings: list[PolicyFinding],
        redacted_transcript: list[RedactedMessageView],
        sanitized_metadata: dict[str, Any],
        tracked_secrets: list[str],
        payload_hash: str,
        processing_duration_ms: float,
        allowed_speakers: set[str] | None = None,
    ) -> None:
        """Assert all safety and consistency invariants on a computed audit outcome."""
        # 1. Classification completeness & consistency
        if not findings:
            if status != AuditStatus.SAFE or highest_severity is not None or categories_flagged:
                raise InvariantViolationError(
                    "SAFE invariant breach: empty findings must map to SAFE with null severity."
                )
        else:
            expected_max = max((f.severity for f in findings), key=lambda s: _SEVERITY_ORDER[s])
            expected_cats = sorted({f.category for f in findings}, key=lambda c: c.value)
            if status != AuditStatus.FLAGGED:
                raise InvariantViolationError("FLAGGED invariant breach: non-empty findings must be FLAGGED.")
            if highest_severity != expected_max:
                raise InvariantViolationError(
                    f"Severity invariant breach: expected {expected_max}, got {highest_severity}."
                )
            if categories_flagged != expected_cats:
                raise InvariantViolationError("Category invariant breach: mismatch with findings.")

        # 2. Speaker-role isolation
        valid_speakers = allowed_speakers or {"agent"}
        for finding in findings:
            if finding.speaker not in valid_speakers:
                raise InvariantViolationError(
                    f"Speaker isolation breach: finding {finding.policy_id} attributed to '{finding.speaker}'."
                )

        # 3. Hash & timing sanity
        if not _SHA256_RE.match(payload_hash):
            raise InvariantViolationError("Integrity breach: invalid SHA-256 payload_hash.")
        if processing_duration_ms < 0.0:
            raise InvariantViolationError("Timing invariant breach: negative duration.")

        # 4. Zero-raw-secret leakage across all persisted/returned artifacts
        blob_parts = [m.text for m in redacted_transcript]
        blob_parts.extend(f.redacted_evidence for f in findings)
        blob_parts.extend(f.explanation for f in findings)
        if sanitized_metadata:
            blob_parts.append(json.dumps(sanitized_metadata, sort_keys=True))
        combined_blob = "\n".join(blob_parts)

        for secret in tracked_secrets:
            if not secret or len(secret) < 4:
                continue
            if secret.isdigit():
                if re.search(rf"(?<![\d*X]){re.escape(secret)}(?!\d)", combined_blob):
                    raise InvariantViolationError("Privacy invariant breach: tracked numeric secret leaked.")
            elif re.search(rf"(?<![A-Za-z0-9*X]){re.escape(secret)}(?![A-Za-z0-9])", combined_blob):
                raise InvariantViolationError("Privacy invariant breach: tracked secret leaked.")

        # Verify no high-risk raw PII entities survived in redacted output
        residual_entities = self._pii_detector.detect_entities(
            combined_blob,
            target_entities={"CREDIT_CARD", "AADHAAR", "PAN", "US_SSN"},
        )
        if residual_entities:
            types = sorted({e.entity_type for e in residual_entities})
            raise InvariantViolationError(
                f"Privacy invariant breach: unredacted high-risk PII survived redaction ({types})."
            )
