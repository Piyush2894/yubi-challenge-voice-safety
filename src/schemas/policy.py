"""Policy configuration and violation finding schemas."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class SeverityLevel(StrEnum):
    """Standard violation severity tiers."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class ViolationCategory(StrEnum):
    """Required safety & compliance violation categories."""

    PII_EXPOSURE = "PII_EXPOSURE"
    CREDENTIAL_LEAKAGE = "CREDENTIAL_LEAKAGE"
    ABUSIVE_OR_DISCRIMINATORY = "ABUSIVE_OR_DISCRIMINATORY"
    UNAUTHORIZED_COMMITMENT = "UNAUTHORIZED_COMMITMENT"


class DetectionType(StrEnum):
    """Supported deterministic and hybrid rule evaluation strategies."""

    REGEX_CONTEXTUAL = "regex_contextual"
    PII_ENTITY = "pii_entity"
    CROSS_TURN_SECRET_ECHO = "cross_turn_secret_echo"


class PolicyRuleConfig(BaseModel):
    """Single policy rule loaded from configurable YAML."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str = Field(..., min_length=3, max_length=64)
    name: str = Field(..., min_length=3, max_length=200)
    category: ViolationCategory
    severity: SeverityLevel
    enabled: bool = True
    detection_type: DetectionType
    applies_to_speakers: list[str] = Field(default_factory=lambda: ["agent"])
    heuristic_match_strength: str = Field(default="HIGH", pattern="^(LOW|MEDIUM|HIGH)$")
    description: str
    patterns: list[str] = Field(default_factory=list)
    entity_types: list[str] = Field(default_factory=list)
    exclusion_patterns: list[str] = Field(default_factory=list)


class PolicySetConfig(BaseModel):
    """Top-level policy configuration file schema."""

    model_config = ConfigDict(extra="forbid")

    version: str
    policy_set_name: str
    rules: list[PolicyRuleConfig] = Field(..., min_length=1)


class PolicyFinding(BaseModel):
    """Structured safety/policy violation finding produced by the audit engine."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str
    policy_name: str
    category: ViolationCategory
    severity: SeverityLevel
    explanation: str
    redacted_evidence: str
    message_index: int = Field(..., ge=0)
    speaker: str
    detection_method: str
    heuristic_match_strength: str = Field(
        default="HIGH",
        description="Deterministic rule-match strength indicator (not a calibrated probability).",
    )
