"""End-to-end smoke verification and sample dataset ingestion script."""

import argparse
import json
import sys
import time
from pathlib import Path

import httpx


def wait_for_health(client: httpx.Client, timeout_seconds: float = 60.0) -> dict:
    """Poll GET /health until the API is ready or timeout expires."""
    deadline = time.monotonic() + timeout_seconds
    last_error = None
    while time.monotonic() < deadline:
        try:
            resp = client.get("/health", timeout=5.0)
            if resp.status_code == 200 and resp.json().get("database_connected"):
                return resp.json()
        except Exception as exc:
            last_error = str(exc)
        time.sleep(1.0)
    raise RuntimeError(f"API health check timed out after {timeout_seconds}s: {last_error}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Ingest sample datasets and run E2E smoke checks.")
    parser.add_argument("--base-url", default="http://localhost:8000")
    parser.add_argument("--json-dataset", default="sample_data/synthetic_calls.json")
    parser.add_argument("--jsonl-dataset", default="sample_data/synthetic_calls.jsonl")
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args()

    with httpx.Client(base_url=args.base_url, timeout=30.0) as client:
        health = wait_for_health(client, timeout_seconds=args.timeout)
        print(f"[HEALTH] status={health['status']} policy={health['policy_version']} rules={health['active_rules_count']}")

        # 1. Batch JSON ingestion
        json_path = Path(args.json_dataset)
        records = json.loads(json_path.read_text(encoding="utf-8"))
        batch_resp = client.post("/api/v1/audits/batch", json={"transcripts": records})
        assert batch_resp.status_code == 200, f"Batch failed: {batch_resp.text}"
        batch_data = batch_resp.json()
        print(
            f"[BATCH JSON] total={batch_data['total_received']} audited={batch_data['audited_count']} "
            f"duplicates={batch_data['duplicate_count']} invalid={batch_data['invalid_count']} "
            f"duration_ms={batch_data['batch_duration_ms']}"
        )

        # 2. JSONL file upload ingestion
        jsonl_path = Path(args.jsonl_dataset)
        with jsonl_path.open("rb") as fh:
            upload_resp = client.post(
                "/api/v1/audits/upload",
                files={"file": (jsonl_path.name, fh, "application/x-ndjson")},
            )
        assert upload_resp.status_code == 200, f"JSONL upload failed: {upload_resp.text}"
        upload_data = upload_resp.json()
        print(
            f"[JSONL UPLOAD] total={upload_data['total_received']} audited={upload_data['audited_count']} "
            f"duplicates={upload_data['duplicate_count']} invalid={upload_data['invalid_count']}"
        )

        # 3. Idempotency check on single POST /api/v1/audits
        dup_resp = client.post("/api/v1/audits", json=records[0])
        assert dup_resp.status_code == 200, f"Expected 200 on duplicate, got {dup_resp.status_code}"
        assert dup_resp.json()["is_duplicate"] is True, "Expected is_duplicate=True"
        print("[IDEMPOTENCY] Duplicate submission returned HTTP 200 with is_duplicate=True")

        # 4. Retrieval & redaction smoke check
        get_resp = client.get("/api/v1/audits/CALL-SYN-2026-0004")
        assert get_resp.status_code == 200, f"GET audit failed: {get_resp.text}"
        audit_detail = get_resp.json()
        assert audit_detail["status"] == "FLAGGED"
        serialized_detail = json.dumps(audit_detail)
        assert "739104" not in serialized_detail, "Raw OTP leaked in API audit response!"
        print("[REDACTION] Confirmed raw OTP 739104 is masked in stored audit response")

        # 5. Metrics endpoint verification
        metrics_resp = client.get("/api/v1/metrics")
        assert metrics_resp.status_code == 200, f"Metrics failed: {metrics_resp.text}"
        metrics = metrics_resp.json()
        print(
            f"[METRICS] total_audited={metrics['total_audited']} safe={metrics['safe_count']} "
            f"flagged={metrics['flagged_count']} safe_rate={metrics['safe_rate_percent']}% "
            f"avg_ms={metrics['avg_processing_duration_ms']} p95_ms={metrics['p95_processing_duration_ms']}"
        )

    print("[E2E SMOKE] All smoke checks passed successfully.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
