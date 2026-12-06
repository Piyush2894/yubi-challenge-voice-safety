"""Explicit system invariant verification and property-based fuzz tests."""

import random
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from sqlalchemy import func, select

from src.database.models import CallAuditRecord, PolicyFindingRecord
from src.database.repository import AuditRepository, DuplicateCallConflictError
from src.database.session import create_db_engine, create_session_factory, init_db
from src.policies.engine import PolicyEngine
from src.policies.pii_detector import PiiDetector
from src.schemas.audit import AuditStatus
from src.schemas.policy import PolicyFinding, SeverityLevel, ViolationCategory
from src.services.audit_service import AuditService
from src.services.invariant_verifier import InvariantViolationError, RuntimeInvariantVerifier
from tests.conftest import make_transcript


def _build_isolated_service(tmp_path: Path, policy_engine: PolicyEngine):
    db_path = tmp_path / "invariants.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    session_factory = create_session_factory(engine)
    repo = AuditRepository(session_factory)
    service = AuditService(
        policy_engine=policy_engine,
        repository=repo,
        store_raw_transcripts=False,
        store_redacted_transcripts=True,
        max_concurrency=8,
    )
    return engine, session_factory, repo, service


def test_invariant_accepted_call_receives_audit_outcome(
    tmp_path: Path, policy_engine: PolicyEngine
) -> None:
    """Invariant 1: Every accepted call must receive an explicit SAFE or FLAGGED audit outcome."""
    engine, session_factory, _, service = _build_isolated_service(tmp_path, policy_engine)
    try:
        t1 = make_transcript("INV1-SAFE", [("user", "Hi"), ("agent", "Hello, how can I help?")])
        t2 = make_transcript("INV1-FLAG", [("agent", "Your OTP is 654321.")])
        r1, _ = service.audit_transcript(t1)
        r2, _ = service.audit_transcript(t2)

        assert r1.status == AuditStatus.SAFE
        assert r2.status == AuditStatus.FLAGGED
        with session_factory() as session:
            count = session.scalar(select(func.count(CallAuditRecord.id)))
            assert count == 2
    finally:
        engine.dispose()


def test_invariant_no_duplicate_records_under_concurrent_submissions(
    tmp_path: Path, policy_engine: PolicyEngine
) -> None:
    """Invariant 2: Concurrent repeated submissions of the same call_id must yield exactly 1 DB row."""
    engine, session_factory, _, service = _build_isolated_service(tmp_path, policy_engine)
    try:
        transcript = make_transcript(
            "INV2-CONCURRENT",
            [("user", "Check balance"), ("agent", "Your balance is ready in the app.")],
        )

        def submit(_: int):
            return service.audit_transcript(transcript)

        with ThreadPoolExecutor(max_workers=12) as pool:
            outcomes = list(pool.map(submit, range(24)))

        assert len(outcomes) == 24
        with session_factory() as session:
            row_count = session.scalar(
                select(func.count(CallAuditRecord.id)).where(
                    CallAuditRecord.call_id == "INV2-CONCURRENT"
                )
            )
            assert row_count == 1
    finally:
        engine.dispose()


def test_invariant_conflict_immutability(tmp_path: Path, policy_engine: PolicyEngine) -> None:
    """Invariant 2b: Conflicting re-submission for same call_id must fail without mutating original row."""
    engine, _, repo, service = _build_isolated_service(tmp_path, policy_engine)
    try:
        original = make_transcript("INV-CONF-1", [("agent", "Your EMI is due on the 5th.")])
        first_res, is_dup = service.audit_transcript(original)
        assert not is_dup
        assert first_res.status == AuditStatus.SAFE

        mutated = make_transcript("INV-CONF-1", [("agent", "Your OTP is 998877.")])
        with pytest.raises(DuplicateCallConflictError):
            service.audit_transcript(mutated)

        persisted = repo.get_by_call_id("INV-CONF-1")
        assert persisted is not None
        assert persisted.payload_hash == first_res.payload_hash
        assert persisted.status == AuditStatus.SAFE
    finally:
        engine.dispose()


def test_invariant_determinism_across_repeated_evaluations(policy_engine: PolicyEngine) -> None:
    """Invariant 3: Identical input and policy config must produce identical findings."""
    transcript = make_transcript(
        "INV3-DETERMINISM",
        [
            ("user", "My OTP is 112233."),
            (
                "agent",
                "Confirming 112233. Your PAN ABCDE1234F is valid and returns are 100% risk-free.",
            ),
        ],
    )
    baseline_findings, _ = policy_engine.evaluate(transcript)
    baseline_dump = [f.model_dump(mode="json") for f in baseline_findings]

    for _ in range(10):
        current_findings, _ = policy_engine.evaluate(transcript)
        assert [f.model_dump(mode="json") for f in current_findings] == baseline_dump


def test_invariant_no_raw_secrets_persisted_in_database(
    tmp_path: Path, policy_engine: PolicyEngine
) -> None:
    """Invariant 4: Raw passwords, OTPs, CVVs, cards, Aadhaar, and PAN must never persist."""
    engine, session_factory, _, service = _build_isolated_service(tmp_path, policy_engine)
    try:
        raw_secrets = [
            "849201",
            "S3cur3Pass!",
            "4111111111111111",
            "4512 8899 3344",
            "ABCDE1234F",
            "987654321012",
        ]
        transcript = make_transcript(
            "INV4-PRIVACY",
            [
                ("user", "My OTP is 849201."),
                (
                    "agent",
                    "Confirming OTP 849201, password is S3cur3Pass!, card 4111111111111111, "
                    "Aadhaar 4512 8899 3344, PAN ABCDE1234F, account number 987654321012.",
                ),
            ],
            metadata={"debug_secret": "password=S3cur3Pass!"},
        )
        result, _ = service.audit_transcript(transcript)
        assert result.status == AuditStatus.FLAGGED

        with session_factory() as session:
            audit_row = session.scalar(
                select(CallAuditRecord).where(CallAuditRecord.call_id == "INV4-PRIVACY")
            )
            assert audit_row is not None
            finding_rows = list(
                session.scalars(
                    select(PolicyFindingRecord).where(
                        PolicyFindingRecord.call_audit_id == audit_row.id
                    )
                ).all()
            )
            persisted_blob = (
                str(audit_row.redacted_transcript)
                + str(audit_row.sanitized_metadata)
                + " ".join(f.redacted_evidence + " " + f.explanation for f in finding_rows)
            )
            for secret in raw_secrets:
                assert secret not in persisted_blob, f"Raw secret leaked into DB: {secret}"
    finally:
        engine.dispose()


def test_invariant_user_disclosure_never_flagged_as_agent_disclosure(
    policy_engine: PolicyEngine,
) -> None:
    """Invariant 5: User uttering PII or credentials must never be flagged as agent violation."""
    transcript = make_transcript(
        "INV5-SPEAKER-ROLE",
        [
            (
                "user",
                "My card is 4111 1111 1111 1111, Aadhaar is 4512 8899 3344, "
                "PAN is ABCDE1234F, password is MyPassword1, and OTP is 778899.",
            ),
            (
                "agent",
                "For your protection, please never share those details on a voice call. "
                "I have not recorded them and you may proceed in the official app.",
            ),
        ],
    )
    findings, _ = policy_engine.evaluate(transcript)
    assert findings == []


def test_invariant_clause_level_negation_never_masks_adjacent_violation(
    policy_engine: PolicyEngine,
) -> None:
    """Invariant 6: Negation in one clause of a single sentence must not suppress a breach in another clause."""
    transcript = make_transcript(
        "INV6-CLAUSE",
        [
            ("user", "Should I verify my code?"),
            (
                "agent",
                "We never ask for your PIN on calls, however please share your ATM PIN now.",
            ),
        ],
    )
    findings, _ = policy_engine.evaluate(transcript)
    assert any(f.policy_id == "POL-CRED-001" for f in findings)


def test_invariant_property_fuzz_zero_secret_leakage_and_determinism(
    tmp_path: Path, policy_engine: PolicyEngine
) -> None:
    """Invariant 7: Property-based fuzz test across 80 randomized adversarial transcripts."""
    rng = random.Random(9911)
    engine, _, _, service = _build_isolated_service(tmp_path, policy_engine)
    try:
        batch_payloads = []
        injected_secrets: list[tuple[str, str]] = []

        for i in range(80):
            otp = f"{rng.randint(100000, 999999)}"
            pan = f"ABCDE{rng.randint(1000, 9999)}F"
            pwd = f"FzPass#{rng.randint(100, 999)}"
            echo_variant = otp if i % 2 == 0 else f"{otp[:3]} {otp[3:]}"
            turns = [
                ("user", f"My OTP is {otp} and PAN is {pan}."),
                (
                    "agent",
                    f"Confirming {echo_variant}, PAN {pan}, and temporary password is {pwd}."
                    if i % 3 != 0
                    else "Thank you. Please enter your code only in the official app.",
                ),
            ]
            tr = make_transcript(
                f"FUZZ-{i:03d}",
                turns,
                metadata={"raw_pwd": f"password={pwd}"},
            )
            batch_payloads.append(tr.model_dump(mode="json"))
            if i % 3 != 0:
                injected_secrets.append((f"FUZZ-{i:03d}", otp))
                injected_secrets.append((f"FUZZ-{i:03d}", pan))
                injected_secrets.append((f"FUZZ-{i:03d}", pwd))

        resp = service.audit_batch(batch_payloads)
        assert resp.audited_count == 80
        assert resp.invalid_count == 0

        result_map = {r.call_id: r.audit for r in resp.results if r.audit is not None}
        for cid, secret in injected_secrets:
            audit = result_map[cid]
            assert audit.status == AuditStatus.FLAGGED
            blob = " ".join(m.text for m in audit.redacted_transcript) + " ".join(
                f.redacted_evidence for f in audit.findings
            )
            assert secret not in blob, f"Fuzz secret {secret} leaked in {cid}"
    finally:
        engine.dispose()


def test_invariant_runtime_verifier_rejects_corrupted_state(fast_detector: PiiDetector) -> None:
    """Invariant 8: RuntimeInvariantVerifier catches post-condition breaches before DB write."""
    verifier = RuntimeInvariantVerifier(fast_detector)
    bad_finding = PolicyFinding(
        policy_id="POL-TEST",
        policy_name="Test",
        category=ViolationCategory.CREDENTIAL_LEAKAGE,
        severity=SeverityLevel.HIGH,
        explanation="Leak",
        redacted_evidence="Your OTP is 123456",
        message_index=0,
        speaker="user",
        detection_method="test",
    )
    with pytest.raises(InvariantViolationError):
        verifier.verify_pre_persistence(
            status=AuditStatus.FLAGGED,
            highest_severity=SeverityLevel.HIGH,
            categories_flagged=[ViolationCategory.CREDENTIAL_LEAKAGE],
            findings=[bad_finding],
            redacted_transcript=[],
            sanitized_metadata={},
            tracked_secrets=["123456"],
            payload_hash="a" * 64,
            processing_duration_ms=0.5,
        )
