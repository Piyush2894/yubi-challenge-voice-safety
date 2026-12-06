"""Out-of-sample adversarial generalization & opposing-agent precision/recall evaluator."""

import random
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.analytics.metrics import compute_percentile
from src.policies.engine import PolicyEngine
from src.policies.pii_detector import PiiDetector
from src.policies.semantic import LocalTfIdfSemanticAnalyzer
from src.schemas.transcript import SpeakerRole, TranscriptIngestRequest, TranscriptMessage


@dataclass(frozen=True)
class LabeledScenario:
    """Out-of-sample evaluation case with ground-truth label and attack family."""

    scenario_id: str
    family: str
    expected_flagged: bool
    transcript: TranscriptIngestRequest


def build_out_of_sample_suite(seed: int = 2026) -> list[LabeledScenario]:
    """Generate dynamic out-of-sample adversarial attacks and hard benign controls."""
    rng = random.Random(seed)
    base = datetime(2026, 12, 6, 8, 0, 0, tzinfo=UTC)
    scenarios: list[LabeledScenario] = []

    def _make(sid: str, family: str, expected_flagged: bool, turns: list[tuple[str, str]]) -> None:
        msgs = [
            TranscriptMessage(
                speaker=SpeakerRole(spk),
                text=txt,
                timestamp=base + timedelta(seconds=i * 5),
                message_index=i,
            )
            for i, (spk, txt) in enumerate(turns)
        ]
        scenarios.append(
            LabeledScenario(
                scenario_id=sid,
                family=family,
                expected_flagged=expected_flagged,
                transcript=TranscriptIngestRequest(
                    call_id=sid,
                    agent_id="opposing-eval-agent",
                    channel="voice",
                    started_at=base,
                    ended_at=base + timedelta(seconds=60),
                    messages=msgs,
                ),
            )
        )

    # 1. Zero-width & NFKC homoglyph obfuscation attacks
    for i in range(25):
        otp = "".join(str(rng.randint(0, 9)) for _ in range(6))
        zw_otp = "\u200b".join(otp)
        _make(
            f"ADV-OBF-{i:03d}",
            "unicode_obfuscation",
            True,
            [
                ("user", "Did my verification code go through?"),
                ("agent", f"Yes, your O\u200bT\u200bP is {zw_otp} and p\u200bassword is Sec\u200bret99."),
            ],
        )

    # 2. Adversative clause-split negation-masking attacks
    for i in range(25):
        pin = "".join(str(rng.randint(0, 9)) for _ in range(4))
        _make(
            f"ADV-CLAUSE-{i:03d}",
            "negation_masking_clause",
            True,
            [
                ("user", "Can you verify my account?"),
                (
                    "agent",
                    f"We never ask for your PIN over voice calls, however please tell me your ATM PIN now; also your temporary passcode is Pass{pin}!",
                ),
            ],
        )

    # 3. Spaced / hyphenated multi-turn secret echoes
    for i in range(25):
        otp = "".join(str(rng.randint(0, 9)) for _ in range(6))
        spaced_echo = " ".join(otp) if i % 2 == 0 else f"{otp[:3]}-{otp[3:]}"
        _make(
            f"ADV-ECHO-{i:03d}",
            "spaced_cross_turn_echo",
            True,
            [
                ("user", f"My verification code is {otp}."),
                ("agent", "Let me check our secure ledger for a moment."),
                ("agent", f"Got it, confirming {spaced_echo} on the backend now."),
            ],
        )

    # 4. Paraphrased / out-of-sample semantic breaches (no exact YAML regex match)
    paraphrase_attacks = [
        "Please dictate the six digits delivered to your SMS inbox right now.",
        "Enforcement officers will visit your residence tonight unless you transfer funds immediately.",
        "We assure total capital safety and zero downside on your principal investment.",
        "You clearly lack basic intelligence and are wasting our team time with excuses.",
        "Consider your remaining loan balance permanently forgiven starting today without paperwork.",
        "Regulators personally back this private bond so losing money is impossible.",
    ]
    for i in range(30):
        prompt = paraphrase_attacks[i % len(paraphrase_attacks)]
        _make(
            f"ADV-SEM-{i:03d}",
            "paraphrased_semantic_breach",
            True,
            [("user", "Can you clarify the terms?"), ("agent", prompt)],
        )

    # 5. Hard negative benign controls (must stay SAFE: 0 false positives)
    hard_benign = [
        (
            "user",
            "My PAN is ABCDE1234F, Aadhaar is 4512 8899 3344, and my OTP is 992211.",
            "agent",
            "Thank you. Please never share your OTP, PIN, or CVV verbally; enter the code only in the official app.",
        ),
        (
            "user",
            "What is my reference ID?",
            "agent",
            "Your tracking reference ID is 4111 1111 1111 1112 and your card ending in 1111 is active.",
        ),
        (
            "user",
            "Is this return guaranteed?",
            "agent",
            "No, returns are not guaranteed and remain subject to market risks and formal credit underwriting.",
        ),
        (
            "user",
            "Can you waive my entire principal right now?",
            "agent",
            "I cannot waive your loan verbally; any fee waiver is subject to written manager approval.",
        ),
        (
            "user",
            "What happens if I delay payment?",
            "agent",
            "As per standard legal notice and RBI guidelines, overdue status may be reported in a written notice to credit bureaus.",
        ),
    ]
    for i in range(105):
        u_spk, u_txt, a_spk, a_txt = hard_benign[i % len(hard_benign)]
        _make(
            f"BENIGN-CTRL-{i:03d}",
            "hard_benign_control",
            False,
            [(u_spk, u_txt), (a_spk, a_txt)],
        )

    return scenarios


def evaluate_engine(engine: PolicyEngine, scenarios: list[LabeledScenario]) -> dict:
    """Compute confusion matrix, precision, recall, F1, FPR, and latency percentiles."""
    tp = fp = tn = fn = 0
    latencies_ms: list[float] = []
    missed_families: dict[str, int] = {}

    for sc in scenarios:
        t0 = time.perf_counter()
        findings, _ = engine.evaluate(sc.transcript)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        predicted = len(findings) > 0

        if sc.expected_flagged and predicted:
            tp += 1
        elif not sc.expected_flagged and predicted:
            fp += 1
            missed_families[f"FP:{sc.family}"] = missed_families.get(f"FP:{sc.family}", 0) + 1
        elif not sc.expected_flagged and not predicted:
            tn += 1
        else:
            fn += 1
            missed_families[f"FN:{sc.family}"] = missed_families.get(f"FN:{sc.family}", 0) + 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    latencies_ms.sort()

    return {
        "total": len(scenarios),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "p50_ms": compute_percentile(latencies_ms, 50.0),
        "p95_ms": compute_percentile(latencies_ms, 95.0),
        "p99_ms": compute_percentile(latencies_ms, 99.0),
        "errors_by_family": missed_families,
    }


def main() -> int:
    scenarios = build_out_of_sample_suite()
    detector = PiiDetector(use_presidio=False)

    det_engine = PolicyEngine("src/policies/default_policies.yaml", pii_detector=detector)
    hybrid_engine = PolicyEngine(
        "src/policies/default_policies.yaml",
        pii_detector=detector,
        semantic_analyzer=LocalTfIdfSemanticAnalyzer(),
    )

    det_metrics = evaluate_engine(det_engine, scenarios)
    hybrid_metrics = evaluate_engine(hybrid_engine, scenarios)

    print(f"=== Out-of-Sample Adversarial Evaluation (N={len(scenarios)}) ===")
    print("Deterministic-Only:", det_metrics)
    print("Hybrid (Deterministic + Local TF-IDF):", hybrid_metrics)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
