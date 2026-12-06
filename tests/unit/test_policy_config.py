"""Tests for configurable YAML policy loading and custom rule extensibility."""

from pathlib import Path

from src.policies.engine import PolicyEngine
from src.policies.pii_detector import PiiDetector
from tests.conftest import make_transcript


def test_custom_yaml_policy_rule_works_without_code_changes(
    tmp_path: Path, fast_detector: PiiDetector
) -> None:
    custom_yaml = tmp_path / "custom_policies.yaml"
    custom_yaml.write_text(
        """
version: "2.0.0"
policy_set_name: "custom-test"
rules:
  - policy_id: "POL-CUSTOM-001"
    name: "Prohibited Crypto Pitch"
    category: "UNAUTHORIZED_COMMITMENT"
    severity: "MEDIUM"
    enabled: true
    detection_type: "regex_contextual"
    applies_to_speakers: ["agent"]
    heuristic_match_strength: "HIGH"
    description: "Agent pitched unauthorized cryptocurrency schemes."
    patterns:
      - '(?i)\\bbuy\\s+our\\s+crypto\\s+token\\b'
    exclusion_patterns:
      - '(?i)\\bwe\\s+do\\s+not\\s+offer\\b'
""",
        encoding="utf-8",
    )

    engine = PolicyEngine(policy_path=custom_yaml, pii_detector=fast_detector)
    assert engine.policy_version.startswith("2.0.0-")

    violating = make_transcript("CUST-1", [("agent", "You should buy our crypto token today!")])
    findings, _ = engine.evaluate(violating)
    assert len(findings) == 1
    assert findings[0].policy_id == "POL-CUSTOM-001"

    safe = make_transcript("CUST-2", [("agent", "We do not offer or tell anyone to buy our crypto token.")])
    safe_findings, _ = engine.evaluate(safe)
    assert safe_findings == []
