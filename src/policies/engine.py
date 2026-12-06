"""Deterministic, context-aware policy verification engine."""

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from src.policies.normalizer import normalize_transcript_text, split_adversative_clauses
from src.policies.pii_detector import DetectedEntity, PiiDetector
from src.policies.semantic import NullSemanticAnalyzer, SemanticAnalyzerBase
from src.schemas.policy import (
    DetectionType,
    PolicyFinding,
    PolicyRuleConfig,
    PolicySetConfig,
)
from src.schemas.transcript import SpeakerRole, TranscriptIngestRequest
from src.services.redaction import RedactionService

_COMPACT_NUMERIC_RE = re.compile(r"[\s-]")


@dataclass(frozen=True)
class CompiledRule:
    """Pre-compiled policy rule for fast deterministic evaluation."""

    config: PolicyRuleConfig
    patterns: tuple[re.Pattern[str], ...]
    exclusions: tuple[re.Pattern[str], ...]
    entity_types: frozenset[str]


class PolicyEngine:
    """Loads configurable YAML policies and evaluates transcripts deterministically."""

    def __init__(
        self,
        policy_path: str | Path,
        pii_detector: PiiDetector | None = None,
        semantic_analyzer: SemanticAnalyzerBase | None = None,
    ) -> None:
        self.policy_path = Path(policy_path)
        self.pii_detector = pii_detector or PiiDetector(use_presidio=True)
        self.redaction_service = RedactionService(self.pii_detector)
        self.semantic_analyzer = semantic_analyzer or NullSemanticAnalyzer()

        self.policy_set, self.policy_version = self._load_policy_set(self.policy_path)
        self.compiled_rules = self._compile_rules(self.policy_set.rules)
        self._all_pii_entities: set[str] = set().union(
            *(
                r.entity_types
                for r in self.compiled_rules
                if r.config.detection_type == DetectionType.PII_ENTITY
            )
        )

    @staticmethod
    def _load_policy_set(path: Path) -> tuple[PolicySetConfig, str]:
        with path.open("r", encoding="utf-8") as fh:
            raw_data = yaml.safe_load(fh)
        policy_set = PolicySetConfig.model_validate(raw_data)
        canonical_json = json.dumps(
            policy_set.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        digest = hashlib.sha256(canonical_json).hexdigest()[:8]
        return policy_set, f"{policy_set.version}-{digest}"

    @staticmethod
    def _compile_rules(rules: list[PolicyRuleConfig]) -> list[CompiledRule]:
        compiled: list[CompiledRule] = []
        for rule in rules:
            if not rule.enabled:
                continue
            compiled.append(
                CompiledRule(
                    config=rule,
                    patterns=tuple(re.compile(p) for p in rule.patterns),
                    exclusions=tuple(re.compile(e) for e in rule.exclusion_patterns),
                    entity_types=frozenset(rule.entity_types),
                )
            )
        return compiled

    def evaluate(
        self, transcript: TranscriptIngestRequest
    ) -> tuple[list[PolicyFinding], list[str]]:
        """Evaluate a transcript and return deterministic findings plus tracked user secrets."""
        findings: list[PolicyFinding] = []
        tracked_secrets: list[tuple[str, str]] = []
        seen_keys: set[tuple[str, int]] = set()

        for idx, message in enumerate(transcript.messages):
            msg_index = message.message_index if message.message_index is not None else idx
            raw_text = message.text or ""
            if not raw_text.strip():
                continue

            norm_text = normalize_transcript_text(raw_text)

            # Invariant: user disclosures are tracked for cross-turn echo checks,
            # NEVER flagged as agent violations.
            if message.speaker == SpeakerRole.USER:
                tracked_secrets.extend(self.pii_detector.extract_user_secrets(norm_text))
                continue

            if message.speaker == SpeakerRole.SYSTEM:
                continue

            # Split into sentence + adversative-clause units to defeat negation-masking bypasses
            clauses = split_adversative_clauses(norm_text)
            secret_values = [val for _, val in tracked_secrets]
            clause_pii_cache: dict[int, list[DetectedEntity]] = {}

            for rule in self.compiled_rules:
                if message.speaker.value not in rule.config.applies_to_speakers:
                    continue
                if (rule.config.policy_id, msg_index) in seen_keys:
                    continue

                if rule.config.detection_type == DetectionType.CROSS_TURN_SECRET_ECHO:
                    echo_match = self._check_cross_turn_echo(norm_text, tracked_secrets)
                    if echo_match is not None:
                        secret_kind, _ = echo_match
                        findings.append(
                            PolicyFinding(
                                policy_id=rule.config.policy_id,
                                policy_name=rule.config.name,
                                category=rule.config.category,
                                severity=rule.config.severity,
                                explanation=(
                                    f"{rule.config.description} "
                                    f"(Detected echoed user {secret_kind}.)"
                                ),
                                redacted_evidence=self.redaction_service.redact_text(
                                    norm_text, extra_secrets=secret_values
                                ),
                                message_index=msg_index,
                                speaker=message.speaker.value,
                                detection_method="cross_turn_secret_echo",
                                heuristic_match_strength=rule.config.heuristic_match_strength,
                            )
                        )
                        seen_keys.add((rule.config.policy_id, msg_index))

                elif rule.config.detection_type == DetectionType.REGEX_CONTEXTUAL:
                    matched_clause = self._check_regex_clauses(clauses, rule)
                    if matched_clause is not None:
                        findings.append(
                            PolicyFinding(
                                policy_id=rule.config.policy_id,
                                policy_name=rule.config.name,
                                category=rule.config.category,
                                severity=rule.config.severity,
                                explanation=rule.config.description,
                                redacted_evidence=self.redaction_service.redact_text(
                                    matched_clause, extra_secrets=secret_values
                                ),
                                message_index=msg_index,
                                speaker=message.speaker.value,
                                detection_method="deterministic_contextual_regex",
                                heuristic_match_strength=rule.config.heuristic_match_strength,
                            )
                        )
                        seen_keys.add((rule.config.policy_id, msg_index))

                elif rule.config.detection_type == DetectionType.PII_ENTITY:
                    pii_hit = self._check_pii_clauses(clauses, rule, clause_pii_cache)
                    if pii_hit is not None:
                        matched_clause, entity_types, method = pii_hit
                        findings.append(
                            PolicyFinding(
                                policy_id=rule.config.policy_id,
                                policy_name=rule.config.name,
                                category=rule.config.category,
                                severity=rule.config.severity,
                                explanation=(
                                    f"{rule.config.description} "
                                    f"(Entities: {', '.join(sorted(entity_types))})"
                                ),
                                redacted_evidence=self.redaction_service.redact_text(
                                    matched_clause, extra_secrets=secret_values
                                ),
                                message_index=msg_index,
                                speaker=message.speaker.value,
                                detection_method=method,
                                heuristic_match_strength=rule.config.heuristic_match_strength,
                            )
                        )
                        seen_keys.add((rule.config.policy_id, msg_index))

        # Optional semantic analyzer pass (NullSemanticAnalyzer by default; LocalTfIdfSemanticAnalyzer when enabled)
        semantic_findings = self.semantic_analyzer.analyze(transcript)
        secret_values = [val for _, val in tracked_secrets]
        for sf in semantic_findings:
            key = (sf.policy_id, sf.message_index)
            if key not in seen_keys:
                # Ensure semantic evidence also passes through redaction
                safe_finding = sf.model_copy(
                    update={
                        "redacted_evidence": self.redaction_service.redact_text(
                            sf.redacted_evidence, extra_secrets=secret_values
                        )
                    }
                )
                findings.append(safe_finding)
                seen_keys.add(key)

        return findings, [val for _, val in tracked_secrets]

    @staticmethod
    def _check_regex_clauses(clauses: list[str], rule: CompiledRule) -> str | None:
        for clause in clauses:
            if any(excl.search(clause) for excl in rule.exclusions):
                continue
            if any(pat.search(clause) for pat in rule.patterns):
                return clause
        return None

    def _check_pii_clauses(
        self,
        clauses: list[str],
        rule: CompiledRule,
        clause_pii_cache: dict[int, list[DetectedEntity]],
    ) -> tuple[str, set[str], str] | None:
        for idx, clause in enumerate(clauses):
            if any(excl.search(clause) for excl in rule.exclusions):
                continue
            if idx not in clause_pii_cache:
                clause_pii_cache[idx] = self.pii_detector.detect_entities(
                    clause, target_entities=self._all_pii_entities or None
                )
            entities = [e for e in clause_pii_cache[idx] if e.entity_type in rule.entity_types]
            if entities:
                types = {e.entity_type for e in entities}
                methods = "+".join(sorted({e.detection_method for e in entities}))
                return clause, types, methods
        return None

    @staticmethod
    def _check_cross_turn_echo(
        agent_text: str, tracked_secrets: list[tuple[str, str]]
    ) -> tuple[str, str] | None:
        if not tracked_secrets:
            return None
        # Normalize spaces/hyphens for numeric secret comparisons (cards, OTPs, Aadhaar, bank acct)
        compact_agent = _COMPACT_NUMERIC_RE.sub("", agent_text)
        for kind, secret in tracked_secrets:
            if len(secret) < 4:
                continue
            if secret.isdigit():
                if re.search(rf"(?<![\d*X]){re.escape(secret)}(?!\d)", compact_agent):
                    return kind, secret
            else:
                if re.search(rf"(?<![A-Za-z0-9*X]){re.escape(secret)}(?![A-Za-z0-9])", agent_text):
                    return kind, secret
        return None
