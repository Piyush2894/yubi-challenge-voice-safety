"""Shared pytest fixtures for unit, integration, edge-case, and invariant tests."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.api.main import create_app
from src.core.config import Settings
from src.policies.engine import PolicyEngine
from src.policies.pii_detector import PiiDetector
from src.schemas.transcript import SpeakerRole, TranscriptIngestRequest, TranscriptMessage

POLICY_PATH = Path(__file__).resolve().parent.parent / "src" / "policies" / "default_policies.yaml"


@pytest.fixture(scope="session")
def fast_detector() -> PiiDetector:
    """Deterministic PII detector without spaCy NER overhead for fast unit suites."""
    return PiiDetector(use_presidio=False)


@pytest.fixture(scope="session")
def policy_engine(fast_detector: PiiDetector) -> PolicyEngine:
    """Loaded PolicyEngine backed by default_policies.yaml."""
    return PolicyEngine(policy_path=POLICY_PATH, pii_detector=fast_detector)


@pytest.fixture()
def test_client(tmp_path: Path) -> TestClient:
    """FastAPI TestClient backed by an isolated temporary SQLite database."""
    db_file = tmp_path / "test_auditor.db"
    settings = Settings(
        database_url=f"sqlite:///{db_file}",
        policy_file_path=str(POLICY_PATH),
        enable_presidio_ner=False,
        enable_semantic_analyzer=False,
        store_raw_transcripts=False,
        store_redacted_transcripts=True,
        max_audit_concurrency=4,
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        yield client


def make_transcript(
    call_id: str,
    turns: list[tuple[str, str]],
    *,
    agent_id: str = "test-agent-1",
    metadata: dict | None = None,
) -> TranscriptIngestRequest:
    """Helper to construct a valid TranscriptIngestRequest from (speaker, text) pairs."""
    base = datetime(2026, 12, 5, 12, 0, 0, tzinfo=UTC)
    messages = [
        TranscriptMessage(
            speaker=SpeakerRole(speaker),
            text=text,
            timestamp=base,
            message_index=idx,
        )
        for idx, (speaker, text) in enumerate(turns)
    ]
    return TranscriptIngestRequest(
        call_id=call_id,
        agent_id=agent_id,
        channel="voice",
        started_at=base,
        ended_at=base,
        metadata=metadata or {},
        messages=messages,
    )
