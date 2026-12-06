"""Unit tests for PII/credential redaction and sensitive log scrubbing."""

import logging

from src.core.logging import SensitiveDataLogFilter, scrub_sensitive_text
from src.policies.pii_detector import PiiDetector
from src.services.redaction import RedactionService
from tests.conftest import make_transcript


def test_redaction_masks_all_sensitive_entities(fast_detector: PiiDetector) -> None:
    redactor = RedactionService(fast_detector)
    transcript = make_transcript(
        "REDACT-001",
        [
            ("user", "My OTP is 849201 and email is user.demo@example.org."),
            (
                "agent",
                "Got your OTP 849201, password is MySecret#99, card 4111111111111111, "
                "Aadhaar 4512 8899 3344, and PAN ABCDE1234F.",
            ),
        ],
        metadata={"caller_email": "user.demo@example.org", "note": "password=TopSecret12"},
    )
    redacted_turns = redactor.redact_transcript(transcript, extra_secrets=["849201"])
    combined = " ".join(t.text for t in redacted_turns)
    for raw_secret in ("849201", "MySecret#99", "4111111111111111", "4512 8899 3344", "ABCDE1234F", "user.demo@example.org"):
        assert raw_secret not in combined

    clean_meta = redactor.redact_metadata(transcript.metadata)
    assert "user.demo@example.org" not in clean_meta["caller_email"]
    assert "TopSecret12" not in clean_meta["note"]


def test_log_filter_scrubs_credentials_and_cards() -> None:
    log_filter = SensitiveDataLogFilter()
    record = logging.LogRecord(
        name="yubi_auditor.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Failed payload with otp=991122 password=LetMeIn!9 card 4111-1111-1111-1111",
        args=(),
        exc_info=None,
    )
    assert log_filter.filter(record) is True
    assert "991122" not in record.msg
    assert "LetMeIn!9" not in record.msg
    assert "4111-1111-1111-1111" not in record.msg

    scrubbed = scrub_sensitive_text("PAN ABCDE1234F SSN 123-45-6789")
    assert "ABCDE1234F" not in scrubbed
    assert "123-45-6789" not in scrubbed
