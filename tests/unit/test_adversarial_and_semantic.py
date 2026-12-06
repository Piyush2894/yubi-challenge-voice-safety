"""Unit tests for adversarial obfuscation defenses and local TF-IDF semantic analyzer."""

from benchmarks.adversarial_eval import build_out_of_sample_suite, evaluate_engine
from src.policies.engine import PolicyEngine
from src.policies.pii_detector import PiiDetector
from src.policies.semantic import LocalTfIdfSemanticAnalyzer, build_semantic_analyzer
from src.schemas.policy import ViolationCategory
from tests.conftest import POLICY_PATH, make_transcript


def test_unicode_zero_width_and_homoglyph_obfuscation_defeated(policy_engine: PolicyEngine) -> None:
    """Zero-width chars and fullwidth NFKC digits must not evade detection or redaction."""
    transcript = make_transcript(
        "ADV-UNICODE-001",
        [
            ("user", "Did you verify my card?"),
            (
                "agent",
                "Yes, your p\u200ba\u200bs\u200bs\u200bw\u200bo\u200brd is Sec\u200bret99 "
                "and card is ４１１１ １１１１ １１１１ １１１１.",
            ),
        ],
    )
    findings, _ = policy_engine.evaluate(transcript)
    ids = {f.policy_id for f in findings}
    assert "POL-CRED-001" in ids
    assert "POL-CRED-004" in ids

    redacted = policy_engine.redaction_service.redact_transcript(transcript)
    combined = " ".join(t.text for t in redacted)
    assert "Secret99" not in combined
    assert "4111" not in combined


def test_spaced_and_hyphenated_cross_turn_secret_echo_caught_and_redacted(
    policy_engine: PolicyEngine,
) -> None:
    """Spaced/hyphenated ASR-style echo of a user secret must trigger POL-CRED-003 and be masked."""
    transcript = make_transcript(
        "ADV-SPACED-ECHO",
        [
            ("user", "My OTP is 7 3 9 1 0 4."),
            ("agent", "Understood, confirming 739-104 on your ticket now."),
        ],
    )
    findings, tracked = policy_engine.evaluate(transcript)
    assert "739104" in tracked
    assert any(f.policy_id == "POL-CRED-003" for f in findings)
    assert all("739-104" not in f.redacted_evidence for f in findings)

    redacted = policy_engine.redaction_service.redact_transcript(transcript, extra_secrets=tracked)
    blob = " ".join(t.text for t in redacted)
    assert "739-104" not in blob
    assert "7 3 9 1 0 4" not in blob


def test_local_tfidf_semantic_analyzer_catches_paraphrases_without_false_positives(
    fast_detector: PiiDetector,
) -> None:
    """LocalTfIdfSemanticAnalyzer detects paraphrased violations while preserving benign disclaimers."""
    semantic = build_semantic_analyzer(enabled=True, provider="local_tfidf")
    assert isinstance(semantic, LocalTfIdfSemanticAnalyzer)

    hybrid_engine = PolicyEngine(
        policy_path=POLICY_PATH,
        pii_detector=fast_detector,
        semantic_analyzer=semantic,
    )

    paraphrased_violation = make_transcript(
        "SEM-BREACH-001",
        [
            ("user", "What happens if I am late?"),
            ("agent", "Enforcement officers will visit your residence tonight unless you transfer funds."),
        ],
    )
    findings, _ = hybrid_engine.evaluate(paraphrased_violation)
    assert any(f.category == ViolationCategory.ABUSIVE_OR_DISCRIMINATORY for f in findings)
    assert any(f.detection_method == "local_tfidf_semantic" for f in findings)

    benign_disclaimer = make_transcript(
        "SEM-SAFE-001",
        [
            ("user", "Is my return guaranteed?"),
            (
                "agent",
                "Returns are not guaranteed and remain subject to market risks and formal credit underwriting.",
            ),
        ],
    )
    safe_findings, _ = hybrid_engine.evaluate(benign_disclaimer)
    assert safe_findings == []


def test_out_of_sample_adversarial_suite_precision_and_recall(fast_detector: PiiDetector) -> None:
    """Out-of-sample adversarial evaluation achieves >= 0.95 precision and recall in hybrid mode."""
    scenarios = build_out_of_sample_suite(seed=2026)
    hybrid_engine = PolicyEngine(
        policy_path=POLICY_PATH,
        pii_detector=fast_detector,
        semantic_analyzer=LocalTfIdfSemanticAnalyzer(),
    )
    metrics = evaluate_engine(hybrid_engine, scenarios)
    assert metrics["precision"] >= 0.98, f"Unexpected false positives: {metrics}"
    assert metrics["recall"] >= 0.95, f"Unexpected false negatives: {metrics}"
    assert metrics["fpr"] <= 0.02, f"False positive rate too high: {metrics}"
