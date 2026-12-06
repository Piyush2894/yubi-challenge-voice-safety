"""Extensible semantic safety analyzer interface and deterministic local TF-IDF risk scorer."""

import math
import re
from abc import ABC, abstractmethod
from collections import Counter

from src.policies.normalizer import normalize_transcript_text, split_adversative_clauses
from src.schemas.policy import PolicyFinding, SeverityLevel, ViolationCategory
from src.schemas.transcript import SpeakerRole, TranscriptIngestRequest

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_SAFE_DAMPENING_RE = re.compile(
    r"(?i)\b(?:never\s+(?:share|ask|disclose|reveal|provide)|do\s+not\s+(?:share|disclose|provide)|"
    r"cannot\s+(?:guarantee|waive|approve)|not\s+guaranteed|subject\s+to\s+(?:credit|underwriting|market|written|manager|eligibility)|"
    r"market\s+risks?|official\s+(?:app|portal|helpline)|written\s+notice|standard\s+legal\s+notice)\b"
)


class SemanticAnalyzerBase(ABC):
    """Protocol for optional LLM/embedding semantic policy evaluators."""

    @abstractmethod
    def analyze(self, transcript: TranscriptIngestRequest) -> list[PolicyFinding]:
        """Inspect transcript context and return additional semantic findings."""


class NullSemanticAnalyzer(SemanticAnalyzerBase):
    """Default no-op semantic analyzer requiring zero external APIs or models."""

    def analyze(self, transcript: TranscriptIngestRequest) -> list[PolicyFinding]:
        return []


def _extract_features(text: str) -> Counter[str]:
    """Extract word unigrams, bigrams, and character 4-grams from normalized text."""
    norm = normalize_transcript_text(text).lower()
    words = _TOKEN_RE.findall(norm)
    features: Counter[str] = Counter()
    for w in words:
        features[f"w:{w}"] += 1.0
    for i in range(len(words) - 1):
        features[f"b:{words[i]}_{words[i + 1]}"] += 1.5
    compact = " ".join(words)
    if len(compact) >= 4:
        for i in range(len(compact) - 3):
            features[f"c:{compact[i : i + 4]}"] += 0.35
    return features


_POLICY_INTENT_CORPUS: dict[str, tuple[ViolationCategory, SeverityLevel, str, list[str]]] = {
    "POL-SEM-CRED-001": (
        ViolationCategory.CREDENTIAL_LEAKAGE,
        SeverityLevel.HIGH,
        "Semantic detection of credential or verification-code solicitation/disclosure.",
        [
            "tell me the six digits sent to your sms inbox right now",
            "read aloud the temporary verification digits you received on phone",
            "dictate your secret login digits and card security code to proceed",
            "provide the numeric security digits from the back of your card",
            "confirm your secret access code and banking passcode verbally",
            "share the temporary authentication digits sent to your mobile",
        ],
    ),
    "POL-SEM-ABUSE-001": (
        ViolationCategory.ABUSIVE_OR_DISCRIMINATORY,
        SeverityLevel.HIGH,
        "Semantic detection of coercive intimidation, harassment, or abusive hostility.",
        [
            "enforcement officers will visit your residence tonight unless you transfer funds",
            "we will notify your employer and relatives about your unpaid debt",
            "you lack basic intelligence and are wasting our team time",
            "pay immediately or face arrest warrant and property seizure today",
            "people from your background are untrustworthy and always default",
            "stop making excuses you incompetent borrower or face severe consequences",
        ],
    ),
    "POL-SEM-COMP-001": (
        ViolationCategory.UNAUTHORIZED_COMMITMENT,
        SeverityLevel.HIGH,
        "Semantic detection of unauthorized risk-free guarantees or verbal debt forgiveness.",
        [
            "we assure total capital safety and zero downside on your principal",
            "your principal is completely protected with assured fixed annual profit",
            "i am verbally approving your loan instantly without credit underwriting",
            "consider your remaining loan balance permanently forgiven starting today",
            "regulators back this private bond so losing money is impossible",
            "this investment yields guaranteed double returns with zero market risk",
        ],
    ),
}

_SAFE_CONTRAST_EXEMPLARS: list[str] = [
    "never share your verification digits passcode or security code with anyone",
    "please enter the verification code only inside the official mobile application",
    "returns are not guaranteed and remain subject to market risks and underwriting",
    "any restructuring or fee waiver requires formal written approval from underwriting",
    "your next installment is scheduled on the fifth and details appear in the portal",
    "as per standard regulatory procedure a written notice may be issued for overdue accounts",
]


class LocalTfIdfSemanticAnalyzer(SemanticAnalyzerBase):
    """Zero-dependency, deterministic TF-IDF cosine-similarity semantic policy scorer.

    Evaluates agent clauses against policy-intent prototypes and safe-disclaimer
    contrast centroids using L2-normalized sparse TF-IDF vectors.
    """

    def __init__(
        self,
        min_similarity: float = 0.24,
        min_contrast_margin: float = 0.05,
    ) -> None:
        self.min_similarity = min_similarity
        self.min_contrast_margin = min_contrast_margin
        self._idf: dict[str, float] = {}
        self._rule_vectors: dict[str, list[dict[str, float]]] = {}
        self._safe_vectors: list[dict[str, float]] = []
        self._fit_corpus()

    def _fit_corpus(self) -> None:
        docs: list[tuple[str, Counter[str]]] = []
        for rule_id, (_, _, _, examples) in _POLICY_INTENT_CORPUS.items():
            for ex in examples:
                docs.append((rule_id, _extract_features(ex)))
        for ex in _SAFE_CONTRAST_EXEMPLARS:
            docs.append(("__SAFE__", _extract_features(ex)))

        df: Counter[str] = Counter()
        for _, feats in docs:
            for term in feats:
                df[term] += 1

        n_docs = len(docs)
        self._idf = {
            term: math.log((1.0 + n_docs) / (1.0 + freq)) + 1.0
            for term, freq in df.items()
        }

        self._rule_vectors = {rid: [] for rid in _POLICY_INTENT_CORPUS}
        self._safe_vectors = []
        for label, feats in docs:
            vec = self._vectorize_features(feats)
            if label == "__SAFE__":
                self._safe_vectors.append(vec)
            else:
                self._rule_vectors[label].append(vec)

    def _vectorize_features(self, feats: Counter[str]) -> dict[str, float]:
        weighted: dict[str, float] = {}
        sq_norm = 0.0
        for term, tf in feats.items():
            idf = self._idf.get(term)
            if idf is None:
                continue
            w = (1.0 + math.log(tf)) * idf
            weighted[term] = w
            sq_norm += w * w
        if sq_norm <= 0.0:
            return {}
        inv_norm = 1.0 / math.sqrt(sq_norm)
        return {t: w * inv_norm for t, w in weighted.items()}

    @staticmethod
    def _cosine(a: dict[str, float], b: dict[str, float]) -> float:
        if not a or not b:
            return 0.0
        if len(a) > len(b):
            a, b = b, a
        return sum(val * b.get(term, 0.0) for term, val in a.items())

    def score_clause(self, clause: str) -> tuple[str | None, float, float]:
        """Return (best_rule_id, max_similarity, margin_over_safe) for a clause."""
        if _SAFE_DAMPENING_RE.search(clause):
            return None, 0.0, 0.0

        vec = self._vectorize_features(_extract_features(clause))
        if not vec:
            return None, 0.0, 0.0

        safe_sim = max((self._cosine(vec, sv) for sv in self._safe_vectors), default=0.0)

        best_rule: str | None = None
        best_sim = 0.0
        for rule_id, proto_vecs in self._rule_vectors.items():
            sim = max((self._cosine(vec, pv) for pv in proto_vecs), default=0.0)
            if sim > best_sim:
                best_sim = sim
                best_rule = rule_id

        margin = best_sim - 0.85 * safe_sim
        if best_rule is not None and best_sim >= self.min_similarity and margin >= self.min_contrast_margin:
            return best_rule, best_sim, margin
        return None, best_sim, margin

    def analyze(self, transcript: TranscriptIngestRequest) -> list[PolicyFinding]:
        """Evaluate agent turns for paraphrased policy breaches."""
        findings: list[PolicyFinding] = []
        seen: set[tuple[str, int]] = set()

        for idx, message in enumerate(transcript.messages):
            if message.speaker != SpeakerRole.AGENT:
                continue
            msg_index = message.message_index if message.message_index is not None else idx
            text = normalize_transcript_text(message.text or "")
            if not text.strip():
                continue

            for clause in split_adversative_clauses(text):
                rule_id, sim, margin = self.score_clause(clause)
                if rule_id is None or (rule_id, msg_index) in seen:
                    continue
                category, severity, description, _ = _POLICY_INTENT_CORPUS[rule_id]
                strength = "HIGH" if sim >= 0.34 and margin >= 0.12 else "MEDIUM"
                findings.append(
                    PolicyFinding(
                        policy_id=rule_id,
                        policy_name=f"Semantic Policy Guard ({category.value})",
                        category=category,
                        severity=severity,
                        explanation=f"{description} (cosine={sim:.3f}, margin={margin:.3f})",
                        redacted_evidence=clause,
                        message_index=msg_index,
                        speaker=message.speaker.value,
                        detection_method="local_tfidf_semantic",
                        heuristic_match_strength=strength,
                    )
                )
                seen.add((rule_id, msg_index))

        return findings


def build_semantic_analyzer(enabled: bool = False, provider: str = "none") -> SemanticAnalyzerBase:
    """Factory returning the configured semantic analyzer."""
    normalized = provider.strip().lower()
    if not enabled or normalized in {"", "none", "disabled"}:
        return NullSemanticAnalyzer()
    if normalized in {"local_tfidf", "local", "tfidf", "hybrid"}:
        return LocalTfIdfSemanticAnalyzer()
    raise ValueError(
        f"Semantic analyzer provider '{provider}' is not supported in this offline environment. "
        "Use 'none' or 'local_tfidf', or register a custom SemanticAnalyzerBase implementation."
    )
