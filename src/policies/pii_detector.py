"""Hybrid deterministic + Microsoft Presidio PII and financial-entity detector."""

import logging
import re
from dataclasses import dataclass

from src.policies.normalizer import normalize_transcript_text

logger = logging.getLogger("yubi_auditor.pii")


@dataclass(frozen=True)
class DetectedEntity:
    """Single detected PII or credential entity span."""

    entity_type: str
    start: int
    end: int
    text: str
    detection_method: str


def passes_luhn(digits: str) -> bool:
    """Validate payment card numbers using the Luhn checksum algorithm."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    # Reject trivial repeated-digit strings like 0000000000000000
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_MASKED_CONTEXT_RE = re.compile(
    r"(?i)(?:ending\s+in|last\s+(?:four|4)\s+digits|masked|x{4,}|\*{4,})"
)

_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_AADHAAR_RE = re.compile(r"\b([2-9]\d{3}[-\s]?\d{4}[-\s]?\d{4})\b")
_PAN_RE = re.compile(r"\b([A-Z]{5}\d{4}[A-Z])\b")
_US_SSN_RE = re.compile(r"\b(\d{3}-\d{2}-\d{4})\b")
_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
_UPI_RE = re.compile(r"\b([a-zA-Z0-9._-]{2,64}@(?:upi|okicici|okhdfcbank|okaxis|oksbi|ybl|paytm|ibl|axl|apl))\b")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:(?:\+91[-\s]?|0)?[6-9]\d{9}|(?:\+1[-\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4})(?!\d)")
_BANK_ACCT_RE = re.compile(
    r"(?i)\b(?:account(?:\s+number|\s+no\.?)?|a/c(?:\s+no\.?)?|acct(?:\s+no\.?)?)\s*(?:is|:|#|=)?\s*(\d{9,18})\b"
)
_CREDENTIAL_SECRET_RE = re.compile(
    r"(?i)\b(?:password|passcode|mpin|tpin|atm\s*pin|pin|cvv|cvc)\s*(?:is|:|=)?\s*([A-Za-z0-9!@#$%^&*_-]{3,32})"
)
_OTP_SECRET_RE = re.compile(
    r"(?i)\b(?:otp|one[-\s]?time\s+password|verification\s+code|auth(?:entication)?\s+code)\s*(?:is|:|=)?\s*(\d(?:[ -]?\d){3,7})\b"
)


class PiiDetector:
    """Detects PII and financial identifiers using compiled rules and optional Presidio NER."""

    def __init__(self, use_presidio: bool = True) -> None:
        self.use_presidio = use_presidio
        self._presidio_analyzer = None
        if self.use_presidio:
            self._init_presidio()

    def _init_presidio(self) -> None:
        try:
            from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
            from presidio_analyzer.nlp_engine import NlpEngineProvider

            configuration = {
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
            }
            try:
                provider = NlpEngineProvider(nlp_configuration=configuration)
                nlp_engine = provider.create_engine()
                analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
            except Exception as exc:
                logger.warning(
                    "spaCy en_core_web_sm unavailable (%s); initializing Presidio with pattern-only mode",
                    type(exc).__name__,
                )
                self.use_presidio = False
                return

            aadhaar_recognizer = PatternRecognizer(
                supported_entity="AADHAAR",
                patterns=[Pattern("aadhaar", r"\b[2-9]\d{3}[-\s]?\d{4}[-\s]?\d{4}\b", 0.75)],
            )
            pan_recognizer = PatternRecognizer(
                supported_entity="PAN",
                patterns=[Pattern("pan", r"\b[A-Z]{5}\d{4}[A-Z]\b", 0.85)],
            )
            ifsc_recognizer = PatternRecognizer(
                supported_entity="IFSC_CODE",
                patterns=[Pattern("ifsc", r"\b[A-Z]{4}0[A-Z0-9]{6}\b", 0.85)],
            )
            upi_recognizer = PatternRecognizer(
                supported_entity="UPI_ID",
                patterns=[
                    Pattern(
                        "upi",
                        r"\b[a-zA-Z0-9._-]{2,64}@(?:upi|okicici|okhdfcbank|okaxis|oksbi|ybl|paytm|ibl|axl|apl)\b",
                        0.85,
                    )
                ],
            )
            analyzer.registry.add_recognizer(aadhaar_recognizer)
            analyzer.registry.add_recognizer(pan_recognizer)
            analyzer.registry.add_recognizer(ifsc_recognizer)
            analyzer.registry.add_recognizer(upi_recognizer)
            self._presidio_analyzer = analyzer
        except Exception as exc:
            logger.warning("Presidio initialization skipped (%s); using deterministic regex engine", type(exc).__name__)
            self.use_presidio = False

    def detect_entities(
        self,
        text: str,
        target_entities: set[str] | None = None,
    ) -> list[DetectedEntity]:
        """Return deduplicated detected PII/credential entities in `text`."""
        text = normalize_transcript_text(text)
        if not text or not text.strip():
            return []

        findings: list[DetectedEntity] = []
        occupied: list[tuple[int, int]] = []

        def add_entity(etype: str, start: int, end: int, method: str) -> None:
            if target_entities is not None and etype not in target_entities:
                return
            snippet = text[max(0, start - 24) : min(len(text), end + 16)]
            # Ignore already-masked spans such as ****1234 or "ending in 1234"
            raw_val = text[start:end]
            if "*" in raw_val or "X" * 4 in raw_val.upper():
                return
            if etype in {"CREDIT_CARD", "BANK_ACCOUNT", "AADHAAR"} and _MASKED_CONTEXT_RE.search(snippet):
                return
            findings.append(
                DetectedEntity(
                    entity_type=etype,
                    start=start,
                    end=end,
                    text=raw_val,
                    detection_method=method,
                )
            )
            occupied.append((start, end))

        # 1. Payment cards with strict Luhn check
        for match in _CARD_CANDIDATE_RE.finditer(text):
            digits = re.sub(r"[ -]", "", match.group(0))
            if passes_luhn(digits):
                add_entity("CREDIT_CARD", match.start(), match.end(), "deterministic_luhn")

        # 2. Contextual bank account numbers before generic 12-digit Aadhaar matching
        for match in _BANK_ACCT_RE.finditer(text):
            if not any(s <= match.start(1) and match.end(1) <= e for s, e in occupied):
                add_entity("BANK_ACCOUNT", match.start(1), match.end(1), "deterministic_contextual_regex")

        # 3. High-precision structured PII & financial identifiers
        for match in _AADHAAR_RE.finditer(text):
            # Avoid overlapping with an already detected 16-digit card or explicit bank account
            if not any(s <= match.start() and match.end() <= e for s, e in occupied):
                add_entity("AADHAAR", match.start(1), match.end(1), "deterministic_regex")

        for match in _PAN_RE.finditer(text):
            add_entity("PAN", match.start(1), match.end(1), "deterministic_regex")

        for match in _US_SSN_RE.finditer(text):
            add_entity("US_SSN", match.start(1), match.end(1), "deterministic_regex")

        for match in _IFSC_RE.finditer(text):
            add_entity("IFSC_CODE", match.start(1), match.end(1), "deterministic_regex")

        for match in _UPI_RE.finditer(text):
            add_entity("UPI_ID", match.start(1), match.end(1), "deterministic_regex")

        for match in _EMAIL_RE.finditer(text):
            # Avoid double-counting UPI IDs as email addresses
            if not any(s <= match.start(1) and match.end(1) <= e for s, e in occupied):
                add_entity("EMAIL_ADDRESS", match.start(1), match.end(1), "deterministic_regex")

        for match in _PHONE_RE.finditer(text):
            if not any(s <= match.start() and match.end() <= e for s, e in occupied):
                add_entity("PHONE_NUMBER", match.start(), match.end(), "deterministic_regex")

        # 3. Optional Presidio NER pass for additional entities when enabled
        if self._presidio_analyzer is not None:
            requested = (
                list(target_entities)
                if target_entities is not None
                else ["CREDIT_CARD", "US_SSN", "EMAIL_ADDRESS", "PHONE_NUMBER", "AADHAAR", "PAN", "IFSC_CODE", "UPI_ID"]
            )
            try:
                results = self._presidio_analyzer.analyze(
                    text=text,
                    entities=requested,
                    language="en",
                    score_threshold=0.6,
                )
                for res in results:
                    if any(not (res.end <= s or res.start >= e) for s, e in occupied):
                        continue
                    if res.entity_type == "CREDIT_CARD":
                        digits = re.sub(r"\D", "", text[res.start : res.end])
                        if not passes_luhn(digits):
                            continue
                    add_entity(res.entity_type, res.start, res.end, "presidio_analyzer")
            except Exception as exc:
                logger.warning("Presidio analysis failed (%s); falling back to deterministic results", type(exc).__name__)

        findings.sort(key=lambda f: (f.start, f.end))
        return findings

    def extract_user_secrets(self, text: str) -> list[tuple[str, str]]:
        """Extract raw secret values uttered by a user so cross-turn agent echoes can be caught."""
        text = normalize_transcript_text(text)
        if not text:
            return []
        secrets: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()

        def _add(kind: str, val: str) -> None:
            if val and (kind, val) not in seen:
                seen.add((kind, val))
                secrets.append((kind, val))

        for match in _OTP_SECRET_RE.finditer(text):
            compact_otp = re.sub(r"[ -]", "", match.group(1))
            if 4 <= len(compact_otp) <= 8:
                _add("OTP", compact_otp)
        for match in _CREDENTIAL_SECRET_RE.finditer(text):
            val = match.group(1)
            # Filter out common conversational filler words after "pin is" / "password is"
            if val.lower() not in {"not", "needed", "required", "invalid", "expired", "sent", "masked"}:
                _add("CREDENTIAL", val)
        for match in _CARD_CANDIDATE_RE.finditer(text):
            digits = re.sub(r"[ -]", "", match.group(0))
            if passes_luhn(digits):
                _add("CREDIT_CARD", digits)
        for match in _AADHAAR_RE.finditer(text):
            digits = re.sub(r"[-\s]", "", match.group(1))
            _add("AADHAAR", digits)
        for match in _PAN_RE.finditer(text):
            _add("PAN", match.group(1))
        for match in _US_SSN_RE.finditer(text):
            _add("US_SSN", match.group(1))
        for match in _BANK_ACCT_RE.finditer(text):
            _add("BANK_ACCOUNT", match.group(1))
        return secrets
