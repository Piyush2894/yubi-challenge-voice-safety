"""Privacy-preserving redaction service for transcripts, evidence, and metadata."""

import re
from typing import Any

from src.core.logging import scrub_sensitive_text
from src.policies.normalizer import normalize_transcript_text
from src.policies.pii_detector import PiiDetector
from src.schemas.audit import RedactedMessageView
from src.schemas.transcript import TranscriptIngestRequest

_CREDENTIAL_REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)\b((?:password|passcode|mpin|tpin|atm\s*pin|pin|cvv|cvc)\s*(?:is|:|=)?\s*)([A-Za-z0-9!@#$%^&*_-]{3,32})"
        ),
        r"\1[REDACTED_CREDENTIAL]",
    ),
    (
        re.compile(
            r"(?i)\b((?:otp|one[-\s]?time\s+password|verification\s+code|auth(?:entication)?\s+code)\s*(?:is|:|=)?\s*)(\d{4,8})\b"
        ),
        r"\1[REDACTED_OTP]",
    ),
    (
        re.compile(
            r"(?i)\b(\d{4,8})(\s+(?:is\s+your|as\s+the)\s+(?:otp|one[-\s]?time\s+password|verification\s+code))\b"
        ),
        r"[REDACTED_OTP]\2",
    ),
]


class RedactionService:
    """Masks sensitive PII and credentials so raw secrets never persist or appear in reports."""

    def __init__(self, pii_detector: PiiDetector) -> None:
        self._pii_detector = pii_detector

    def redact_text(self, text: str, extra_secrets: list[str] | None = None) -> str:
        """Mask PII entities, credentials, and any tracked cross-turn secrets in `text`."""
        if not text:
            return text

        redacted = normalize_transcript_text(text)
        # Mask explicit credential phrases first
        for pattern, replacement in _CREDENTIAL_REDACT_PATTERNS:
            redacted = pattern.sub(replacement, redacted)

        # Mask any exact (or spaced/hyphenated numeric) user-disclosed secrets echoed in this turn
        if extra_secrets:
            for secret in extra_secrets:
                if not secret or len(secret) < 3:
                    continue
                if secret.isdigit() and len(secret) >= 4:
                    spaced = r"[\s-]?".join(re.escape(ch) for ch in secret)
                    redacted = re.sub(
                        rf"(?<![A-Za-z0-9*X]){spaced}(?![A-Za-z0-9])",
                        "[REDACTED_SECRET]",
                        redacted,
                    )
                else:
                    redacted = re.sub(
                        rf"(?<![A-Za-z0-9*X]){re.escape(secret)}(?![A-Za-z0-9])",
                        "[REDACTED_SECRET]",
                        redacted,
                    )

        # Mask detected PII entities from right to left so indices stay valid
        entities = self._pii_detector.detect_entities(redacted)
        chars = list(redacted)
        # Merge overlapping spans defensively
        non_overlapping = []
        last_start = len(redacted) + 1
        for ent in sorted(entities, key=lambda e: (e.start, e.end), reverse=True):
            if ent.end <= last_start:
                non_overlapping.append(ent)
                last_start = ent.start

        for ent in non_overlapping:
            tag = f"[REDACTED_{ent.entity_type}]"
            chars[ent.start : ent.end] = list(tag)

        # Final safety scrub guarantees no raw pattern slips through
        return scrub_sensitive_text("".join(chars))

    def redact_transcript(
        self,
        transcript: TranscriptIngestRequest,
        extra_secrets: list[str] | None = None,
    ) -> list[RedactedMessageView]:
        """Return redacted turn-by-turn representation of a transcript."""
        return [
            RedactedMessageView(
                message_index=msg.message_index if msg.message_index is not None else idx,
                speaker=msg.speaker.value,
                text=self.redact_text(msg.text, extra_secrets=extra_secrets),
                timestamp=msg.timestamp,
            )
            for idx, msg in enumerate(transcript.messages)
        ]

    def redact_metadata(self, metadata: dict[str, Any]) -> dict[str, Any]:
        """Recursively redact string values inside metadata dictionaries."""
        sanitized: dict[str, Any] = {}
        for key, value in metadata.items():
            if isinstance(value, str):
                sanitized[key] = self.redact_text(value)
            elif isinstance(value, dict):
                sanitized[key] = self.redact_metadata(value)
            elif isinstance(value, list):
                sanitized[key] = [
                    self.redact_text(v) if isinstance(v, str) else v for v in value
                ]
            else:
                sanitized[key] = value
        return sanitized
