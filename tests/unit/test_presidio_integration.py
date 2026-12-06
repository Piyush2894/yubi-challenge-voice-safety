"""Integration check for Microsoft Presidio PII detector mode."""

from src.policies.pii_detector import PiiDetector


def test_presidio_detector_initializes_and_detects_entities() -> None:
    detector = PiiDetector(use_presidio=True)
    entities = detector.detect_entities(
        "My PAN is ABCDE1234F, email is test.demo@example.com, and IFSC is HDFC0001234."
    )
    found_types = {e.entity_type for e in entities}
    assert "PAN" in found_types
    assert "EMAIL_ADDRESS" in found_types
    assert "IFSC_CODE" in found_types
