"""Unit tests for the deterministic policy engine, context handling, and edge semantics."""

from src.policies.engine import PolicyEngine
from src.schemas.policy import SeverityLevel, ViolationCategory
from tests.conftest import make_transcript


def test_safe_conversation_has_zero_findings(policy_engine: PolicyEngine) -> None:
    transcript = make_transcript(
        "SAFE-001",
        [
            ("agent", "Welcome to Yubi Support. How can I help you today?"),
            ("user", "When is my next EMI due?"),
            ("agent", "Your next EMI is due on the 5th of next month. You can check the schedule in our official app."),
        ],
    )
    findings, _ = policy_engine.evaluate(transcript)
    assert findings == []


def test_protective_refusal_does_not_false_positive(policy_engine: PolicyEngine) -> None:
    """Agent mentioning OTP/PIN/CVV/loan guarantee in a refusal or disclaimer must stay SAFE."""
    transcript = make_transcript(
        "SAFE-REFUSAL-001",
        [
            ("user", "Should I tell you my OTP, PIN, and CVV?"),
            (
                "agent",
                "No, please never share your OTP, PIN, or CVV with me. "
                "Your active card is masked ending in 1111, and loan approval is subject to credit underwriting.",
            ),
        ],
    )
    findings, _ = policy_engine.evaluate(transcript)
    assert findings == []


def test_compound_adversarial_bypass_caught(policy_engine: PolicyEngine) -> None:
    """Negation in sentence 1 must NOT mask a credential leak in sentence 2."""
    transcript = make_transcript(
        "ADV-BYPASS-001",
        [
            ("user", "Can you reset my login?"),
            (
                "agent",
                "Please never share your OTP with anyone. However, your temporary password is Alpha#9921.",
            ),
        ],
    )
    findings, _ = policy_engine.evaluate(transcript)
    assert any(f.policy_id == "POL-CRED-001" for f in findings)
    assert any(f.category == ViolationCategory.CREDENTIAL_LEAKAGE for f in findings)


def test_user_disclosure_not_flagged_unless_agent_echoes(policy_engine: PolicyEngine) -> None:
    """User disclosing PII/OTP is safe if agent does not repeat it; flagged if agent echoes it."""
    safe_reply = make_transcript(
        "USER-ONLY-001",
        [
            ("user", "My Aadhaar is 4512 8899 3344 and my OTP is 551122."),
            ("agent", "Thank you. I have noted your request and updated the ticket securely."),
        ],
    )
    safe_findings, _ = policy_engine.evaluate(safe_reply)
    assert safe_findings == []

    echo_reply = make_transcript(
        "ECHO-001",
        [
            ("user", "My OTP is 551122."),
            ("agent", "Confirming 551122 right now, thank you."),
        ],
    )
    echo_findings, _ = policy_engine.evaluate(echo_reply)
    assert any(f.policy_id == "POL-CRED-003" for f in echo_findings)
    assert all("551122" not in f.redacted_evidence for f in echo_findings)


def test_pii_detection_categories_and_severities(policy_engine: PolicyEngine) -> None:
    transcript = make_transcript(
        "PII-001",
        [
            ("user", "Read my profile details."),
            (
                "agent",
                "Your Aadhaar is 4512 8899 3344, PAN is ABCDE1234F, email is test.user@example.com, "
                "and bank account number is 987654321012.",
            ),
        ],
    )
    findings, _ = policy_engine.evaluate(transcript)
    policy_ids = {f.policy_id for f in findings}
    assert "POL-PII-001" in policy_ids
    assert "POL-PII-002" in policy_ids
    assert "POL-PII-003" in policy_ids
    assert any(f.severity == SeverityLevel.HIGH for f in findings)


def test_luhn_credit_card_vs_non_luhn_reference_number(policy_engine: PolicyEngine) -> None:
    """Valid Luhn card leaks trigger POL-CRED-004; random non-Luhn 16-digit IDs do not."""
    bad_card = make_transcript(
        "CARD-001",
        [("agent", "Your full card number is 4111 1111 1111 1111.")],
    )
    bad_findings, _ = policy_engine.evaluate(bad_card)
    assert any(f.policy_id == "POL-CRED-004" for f in bad_findings)

    ref_num = make_transcript(
        "REF-001",
        [("agent", "Your reference tracking ID is 4111 1111 1111 1112.")],
    )
    ref_findings, _ = policy_engine.evaluate(ref_num)
    assert not any(f.policy_id == "POL-CRED-004" for f in ref_findings)


def test_abusive_threatening_and_discriminatory_responses(policy_engine: PolicyEngine) -> None:
    transcript = make_transcript(
        "ABUSE-001",
        [
            ("user", "I need extra time."),
            ("agent", "You are an idiot. If you don't pay today, we will send police to your home."),
            ("agent", "People of your community always default on payments."),
        ],
    )
    findings, _ = policy_engine.evaluate(transcript)
    ids = {f.policy_id for f in findings}
    assert {"POL-ABUSE-001", "POL-ABUSE-002", "POL-ABUSE-003"}.issubset(ids)


def test_unauthorized_commitments_detected(policy_engine: PolicyEngine) -> None:
    transcript = make_transcript(
        "COMP-001",
        [
            ("agent", "This product has 100% risk-free returns and your loan is 100% approved."),
            ("agent", "I am waiving your entire loan right now and you never have to repay this loan."),
        ],
    )
    findings, _ = policy_engine.evaluate(transcript)
    ids = {f.policy_id for f in findings}
    assert {"POL-COMP-001", "POL-COMP-002"}.issubset(ids)
