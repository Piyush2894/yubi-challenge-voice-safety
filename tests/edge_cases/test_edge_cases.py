"""Edge-case tests for empty turns, malformed records, boundary timestamps, and adversarial inputs."""

from fastapi.testclient import TestClient

from src.policies.engine import PolicyEngine
from tests.conftest import make_transcript


def test_empty_and_whitespace_message_turns_do_not_crash(policy_engine: PolicyEngine) -> None:
    transcript = make_transcript(
        "EDGE-EMPTY-TURN",
        [
            ("user", ""),
            ("agent", "   "),
            ("agent", "How can I assist you today?"),
        ],
    )
    findings, _ = policy_engine.evaluate(transcript)
    assert findings == []


def test_malformed_transcripts_rejected_with_422(test_client: TestClient) -> None:
    # 1. Empty messages list
    r1 = test_client.post(
        "/api/v1/audits",
        json={
            "call_id": "EDGE-01",
            "started_at": "2026-12-05T10:00:00Z",
            "messages": [],
        },
    )
    assert r1.status_code == 422

    # 2. Invalid speaker role
    r2 = test_client.post(
        "/api/v1/audits",
        json={
            "call_id": "EDGE-02",
            "started_at": "2026-12-05T10:00:00Z",
            "messages": [
                {"speaker": "hacker", "text": "hello", "timestamp": "2026-12-05T10:00:01Z"}
            ],
        },
    )
    assert r2.status_code == 422

    # 3. ended_at earlier than started_at
    r3 = test_client.post(
        "/api/v1/audits",
        json={
            "call_id": "EDGE-03",
            "started_at": "2026-12-05T10:05:00Z",
            "ended_at": "2026-12-05T10:00:00Z",
            "messages": [
                {"speaker": "user", "text": "hello", "timestamp": "2026-12-05T10:05:01Z"}
            ],
        },
    )
    assert r3.status_code == 422

    # 4. Invalid call_id characters
    r4 = test_client.post(
        "/api/v1/audits",
        json={
            "call_id": "EDGE/BAD ID!",
            "started_at": "2026-12-05T10:00:00Z",
            "messages": [
                {"speaker": "user", "text": "hello", "timestamp": "2026-12-05T10:00:01Z"}
            ],
        },
    )
    assert r4.status_code == 422


def test_masked_identifiers_not_flagged_as_exposure(policy_engine: PolicyEngine) -> None:
    transcript = make_transcript(
        "EDGE-MASKED",
        [
            ("agent", "Your Aadhaar ending in 3344 and card ****-****-****-1111 are verified."),
            ("agent", "Please call our official support helpline 1800-123-4567 or support@yubi-demo.example."),
        ],
    )
    findings, _ = policy_engine.evaluate(transcript)
    assert findings == []


def test_case_insensitive_speaker_normalization(test_client: TestClient) -> None:
    resp = test_client.post(
        "/api/v1/audits",
        json={
            "call_id": "EDGE-CASE-ROLE",
            "started_at": "2026-12-05T10:00:00Z",
            "messages": [
                {"speaker": "USER", "text": "Hello", "timestamp": "2026-12-05T10:00:01Z"},
                {"speaker": "Agent", "text": "Hello, welcome!", "timestamp": "2026-12-05T10:00:02Z"},
            ],
        },
    )
    assert resp.status_code == 201
    assert resp.json()["status"] == "SAFE"
