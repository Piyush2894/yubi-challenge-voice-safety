"""Integration tests covering REST API endpoints, batch ingestion, and persistence."""

import json
from pathlib import Path

from fastapi.testclient import TestClient


def _sample_payload(call_id: str = "INT-001", agent_text: str = "Hello, how can I help?") -> dict:
    return {
        "call_id": call_id,
        "agent_id": "agent-int",
        "channel": "voice",
        "started_at": "2026-12-05T11:00:00Z",
        "ended_at": "2026-12-05T11:01:00Z",
        "metadata": {"region": "IN"},
        "messages": [
            {"speaker": "user", "text": "Hi there.", "timestamp": "2026-12-05T11:00:05Z"},
            {"speaker": "agent", "text": agent_text, "timestamp": "2026-12-05T11:00:15Z"},
        ],
    }


def test_health_endpoint(test_client: TestClient) -> None:
    resp = test_client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["database_connected"] is True
    assert body["active_rules_count"] >= 10
    assert body["semantic_analyzer_enabled"] is False


def test_single_audit_lifecycle_and_idempotency(test_client: TestClient) -> None:
    payload = _sample_payload("INT-CALL-1", "Your OTP is 482910 and PAN is ABCDE1234F.")
    create_resp = test_client.post("/api/v1/audits", json=payload)
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["status"] == "FLAGGED"
    assert created["is_duplicate"] is False
    assert created["violation_count"] >= 2
    assert "482910" not in json.dumps(created)
    assert "ABCDE1234F" not in json.dumps(created)

    # Identical retry returns 200 with is_duplicate=True
    dup_resp = test_client.post("/api/v1/audits", json=payload)
    assert dup_resp.status_code == 200
    assert dup_resp.json()["is_duplicate"] is True

    # Different payload for same call_id returns 409 Conflict
    conflict_payload = _sample_payload("INT-CALL-1", "Different transcript body.")
    conflict_resp = test_client.post("/api/v1/audits", json=conflict_payload)
    assert conflict_resp.status_code == 409

    # Retrieval by call_id
    get_resp = test_client.get("/api/v1/audits/INT-CALL-1")
    assert get_resp.status_code == 200
    assert get_resp.json()["call_id"] == "INT-CALL-1"

    # Missing call_id returns 404
    missing_resp = test_client.get("/api/v1/audits/DOES-NOT-EXIST")
    assert missing_resp.status_code == 404


def test_batch_and_jsonl_upload_and_metrics(test_client: TestClient) -> None:
    batch_payload = {
        "transcripts": [
            _sample_payload("BATCH-1", "Your EMI is due on the 5th."),
            _sample_payload("BATCH-2", "100% risk-free guaranteed 20% returns."),
            _sample_payload("BATCH-1", "Your EMI is due on the 5th."),  # duplicate in same batch
            {"call_id": "BATCH-BAD-MISSING-MESSAGES"},  # malformed item
        ]
    }
    resp = test_client.post("/api/v1/audits/batch", json=batch_payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_received"] == 4
    assert data["invalid_count"] == 1
    assert data["audited_count"] + data["duplicate_count"] == 3

    # Upload JSONL file with 1 valid + 1 malformed JSON line
    jsonl_content = (
        json.dumps(_sample_payload("JSONL-1", "Please never share your OTP.")) + "\n"
        "{not-valid-json\n"
    )
    upload_resp = test_client.post(
        "/api/v1/audits/upload",
        files={"file": ("stream.jsonl", jsonl_content.encode("utf-8"), "application/x-ndjson")},
    )
    assert upload_resp.status_code == 200
    up_data = upload_resp.json()
    assert up_data["total_received"] == 2
    assert up_data["audited_count"] == 1
    assert up_data["invalid_count"] == 1

    # Verify list filtering and metrics
    list_resp = test_client.get("/api/v1/audits", params={"status": "FLAGGED"})
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1

    metrics_resp = test_client.get("/api/v1/metrics")
    assert metrics_resp.status_code == 200
    m = metrics_resp.json()
    assert m["total_audited"] == 3
    assert m["safe_count"] == 2
    assert m["flagged_count"] == 1
    assert m["violations_by_category"]["UNAUTHORIZED_COMMITMENT"] >= 1


def test_sample_datasets_ingest_cleanly(test_client: TestClient) -> None:
    sample_dir = Path(__file__).resolve().parent.parent.parent / "sample_data"
    json_records = json.loads((sample_dir / "synthetic_calls.json").read_text(encoding="utf-8"))
    resp = test_client.post("/api/v1/audits/batch", json={"transcripts": json_records})
    assert resp.status_code == 200
    body = resp.json()
    assert body["audited_count"] == len(json_records)
    assert body["invalid_count"] == 0
