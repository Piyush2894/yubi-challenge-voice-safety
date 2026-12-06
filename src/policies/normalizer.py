"""Unicode, homoglyph, and adversative-clause normalization for voice transcripts."""

import re
import unicodedata

# Zero-width, directional formatting, and soft-hyphen characters used in obfuscation
_INVISIBLE_CHARS_RE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")

# Normalize curly quotes and multi-whitespace runs
_SMART_QUOTES_TRANS = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u00a0": " ",
    }
)

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_ADVERSATIVE_CLAUSE_SPLIT_RE = re.compile(
    r";\s*|\s+[—–]\s+|,?\s+\b(?:but|however|although|yet|though|nevertheless|nonetheless|except|instead)\b\s*,?\s*",
    flags=re.IGNORECASE,
)


def normalize_transcript_text(text: str) -> str:
    """Normalize NFKC homoglyphs, strip zero-width obfuscation, and clean smart quotes."""
    if not text:
        return ""
    cleaned = _INVISIBLE_CHARS_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = cleaned.translate(_SMART_QUOTES_TRANS)
    return cleaned


def split_adversative_clauses(text: str) -> list[str]:
    """Split text into sentence and adversative-clause units to defeat negation masking.

    Example: "We never ask for your OTP, however please read out your OTP now"
    splits into two independent evaluation units so clause 1's negation cannot
    suppress clause 2's violation.
    """
    if not text or not text.strip():
        return []
    clauses: list[str] = []
    for sentence in _SENTENCE_SPLIT_RE.split(text):
        sentence = sentence.strip()
        if not sentence:
            continue
        for sub in _ADVERSATIVE_CLAUSE_SPLIT_RE.split(sentence):
            sub_clean = sub.strip(" ,")
            if sub_clean:
                clauses.append(sub_clean)
    return clauses or [text.strip()]
