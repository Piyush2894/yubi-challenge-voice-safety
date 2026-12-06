"""Structured logging with automatic sensitive-credential redaction."""

import logging
import re

_LOG_SCRUB_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)\b(password|passcode|pin|mpin|tpin|cvv|cvc)\s*(?:is|:|=)?\s*[^\s,;\"']{2,32}"
        ),
        r"\1=[REDACTED_CREDENTIAL]",
    ),
    (
        re.compile(r"(?i)\b(otp|verification\s+code)\s*(?:is|:|=)?\s*\d{4,8}\b"),
        r"\1=[REDACTED_OTP]",
    ),
    (
        re.compile(r"\b(?:\d[ -]?){13,19}\b"),
        "[REDACTED_CARD]",
    ),
    (
        re.compile(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}\b"),
        "[REDACTED_AADHAAR]",
    ),
    (
        re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        "[REDACTED_PAN]",
    ),
    (
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
]


def scrub_sensitive_text(text: str) -> str:
    """Redact potential passwords, OTPs, payment card numbers, and IDs from text."""
    scrubbed = text
    for pattern, replacement in _LOG_SCRUB_PATTERNS:
        scrubbed = pattern.sub(replacement, scrubbed)
    return scrubbed


class SensitiveDataLogFilter(logging.Filter):
    """Logging filter that guarantees credentials and PII are scrubbed before emission."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = scrub_sensitive_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    scrub_sensitive_text(a) if isinstance(a, str) else a
                    for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: scrub_sensitive_text(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure application logger with sensitive-data scrubbing."""
    root_logger = logging.getLogger("yubi_auditor")
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    if not root_logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
        )
        handler.setFormatter(formatter)
        handler.addFilter(SensitiveDataLogFilter())
        root_logger.addHandler(handler)
    else:
        for handler in root_logger.handlers:
            if not any(isinstance(f, SensitiveDataLogFilter) for f in handler.filters):
                handler.addFilter(SensitiveDataLogFilter())

    return root_logger
