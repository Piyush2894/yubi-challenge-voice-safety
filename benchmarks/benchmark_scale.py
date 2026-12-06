"""100,000-call synthetic scalability benchmark separating analysis vs end-to-end persistence."""

import argparse
import os
import platform
import random
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psutil

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.analytics.metrics import compute_percentile
from src.database.repository import AuditRepository
from src.database.session import create_db_engine, create_session_factory, init_db
from src.policies.engine import PolicyEngine
from src.policies.pii_detector import PiiDetector
from src.schemas.transcript import SpeakerRole, TranscriptIngestRequest, TranscriptMessage
from src.services.audit_service import AuditService

_SAFE_TEMPLATES = [
    (
        "When is my next loan EMI due?",
        "Your next EMI is scheduled for the 5th of next month. You can view the full schedule in the app.",
    ),
    (
        "Can I pay via the mobile app?",
        "Yes, please use the official Yubi app and never share your OTP or PIN with anyone.",
    ),
    (
        "Can you waive my entire principal right now?",
        "I cannot waive your loan verbally; any restructuring is subject to written manager approval.",
    ),
]

_VIOLATION_TEMPLATES = [
    (
        "Can you confirm my KYC record?",
        "Your Aadhaar number 4512 8899 3344 and PAN ABCDE1234F are linked to account number 987654321012.",
    ),
    (
        "My OTP is 842910.",
        "Confirming your OTP is 842910. Please also provide your CVV code.",
    ),
    (
        "Is this fixed income bond risky?",
        "No, it gives 100% risk-free returns and guaranteed 16% returns annually.",
    ),
    (
        "I need two more days to pay.",
        "Stop lying to me. If you don't pay today, we will send police to your home.",
    ),
]


def generate_synthetic_transcripts(count: int, seed: int = 42) -> list[TranscriptIngestRequest]:
    """Generate `count` deterministic synthetic TranscriptIngestRequest objects."""
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 5, 0, 0, 0, tzinfo=UTC)
    transcripts: list[TranscriptIngestRequest] = []

    for i in range(count):
        is_violation = (i % 5 == 0)  # 20% violation mix, 80% safe/protective mix
        user_text, agent_text = rng.choice(
            _VIOLATION_TEMPLATES if is_violation else _SAFE_TEMPLATES
        )
        t0 = base_time + timedelta(seconds=i)
        transcripts.append(
            TranscriptIngestRequest(
                call_id=f"BENCH-CALL-{i:06d}",
                agent_id=f"bench-agent-{i % 10}",
                channel="voice",
                started_at=t0,
                ended_at=t0 + timedelta(seconds=45),
                metadata={"batch": "benchmark"},
                messages=[
                    TranscriptMessage(speaker=SpeakerRole.USER, text=user_text, timestamp=t0),
                    TranscriptMessage(
                        speaker=SpeakerRole.AGENT,
                        text=agent_text,
                        timestamp=t0 + timedelta(seconds=10),
                    ),
                ],
            )
        )
    return transcripts


def run_analysis_benchmark(
    transcripts: list[TranscriptIngestRequest],
    policy_engine: PolicyEngine,
    workers: int,
) -> dict:
    """Measure pure policy + PII + redaction throughput without database I/O."""
    latencies_ms: list[float] = []

    def eval_one(t: TranscriptIngestRequest) -> float:
        t0 = time.perf_counter()
        _, secrets = policy_engine.evaluate(t)
        _ = policy_engine.redaction_service.redact_transcript(t, extra_secrets=secrets)
        return (time.perf_counter() - t0) * 1000.0

    proc = psutil.Process(os.getpid())
    rss_before_mb = proc.memory_info().rss / (1024 * 1024)
    wall_start = time.perf_counter()

    if workers <= 1:
        latencies_ms = [eval_one(t) for t in transcripts]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            latencies_ms = list(pool.map(eval_one, transcripts, chunksize=250))

    wall_seconds = time.perf_counter() - wall_start
    rss_after_mb = proc.memory_info().rss / (1024 * 1024)

    latencies_ms.sort()
    return {
        "count": len(transcripts),
        "workers": workers,
        "wall_seconds": round(wall_seconds, 3),
        "throughput_calls_per_sec": round(len(transcripts) / wall_seconds, 2),
        "avg_ms": round(sum(latencies_ms) / len(latencies_ms), 4),
        "p50_ms": compute_percentile(latencies_ms, 50.0),
        "p95_ms": compute_percentile(latencies_ms, 95.0),
        "p99_ms": compute_percentile(latencies_ms, 99.0),
        "rss_before_mb": round(rss_before_mb, 2),
        "rss_after_mb": round(rss_after_mb, 2),
    }


def run_e2e_storage_benchmark(
    transcripts: list[TranscriptIngestRequest],
    policy_engine: PolicyEngine,
    workers: int,
) -> dict:
    """Measure end-to-end single-call vs transactional batch SQLite (WAL) persistence."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_single = Path(tmpdir) / "bench_single.db"
        engine_s = create_db_engine(f"sqlite:///{db_single}")
        init_db(engine_s)
        service_s = AuditService(
            policy_engine=policy_engine,
            repository=AuditRepository(create_session_factory(engine_s)),
            max_concurrency=workers,
        )

        def run_one(t: TranscriptIngestRequest) -> float:
            t0 = time.perf_counter()
            service_s.audit_transcript(t)
            return (time.perf_counter() - t0) * 1000.0

        wall_start = time.perf_counter()
        if workers <= 1:
            latencies_ms = [run_one(t) for t in transcripts]
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                latencies_ms = list(pool.map(run_one, transcripts, chunksize=50))
        single_wall = time.perf_counter() - wall_start
        engine_s.dispose()

        # Batch transactional persistence benchmark
        db_batch = Path(tmpdir) / "bench_batch.db"
        engine_b = create_db_engine(f"sqlite:///{db_batch}")
        init_db(engine_b)
        service_b = AuditService(
            policy_engine=policy_engine,
            repository=AuditRepository(create_session_factory(engine_b)),
            max_concurrency=workers,
        )
        raw_dicts = [t.model_dump(mode="json") for t in transcripts]
        batch_start = time.perf_counter()
        batch_resp = service_b.audit_batch(raw_dicts)
        batch_wall = time.perf_counter() - batch_start
        engine_b.dispose()

    latencies_ms.sort()
    return {
        "single_call_mode": {
            "count": len(transcripts),
            "workers": workers,
            "wall_seconds": round(single_wall, 3),
            "throughput_calls_per_sec": round(len(transcripts) / single_wall, 2),
            "avg_ms": round(sum(latencies_ms) / len(latencies_ms), 4),
            "p50_ms": compute_percentile(latencies_ms, 50.0),
            "p95_ms": compute_percentile(latencies_ms, 95.0),
            "p99_ms": compute_percentile(latencies_ms, 99.0),
        },
        "batch_transactional_mode": {
            "count": batch_resp.audited_count,
            "workers": workers,
            "wall_seconds": round(batch_wall, 3),
            "throughput_calls_per_sec": round(batch_resp.audited_count / batch_wall, 2),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark 100k synthetic voice call audits.")
    parser.add_argument("--analysis-count", type=int, default=100_000)
    parser.add_argument("--e2e-count", type=int, default=5_000)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--use-presidio", action="store_true")
    args = parser.parse_args()

    print("=== Execution Environment ===")
    print(f"Python: {platform.python_version()} | OS: {platform.platform()}")
    print(f"CPU logical cores: {os.cpu_count()} | Total RAM: {round(psutil.virtual_memory().total / (1024**3), 2)} GB")
    print(f"Presidio NER enabled: {args.use_presidio} | Workers: {args.workers}")

    detector = PiiDetector(use_presidio=args.use_presidio)
    engine = PolicyEngine("src/policies/default_policies.yaml", pii_detector=detector)

    print(f"\nGenerating {args.analysis_count:,} synthetic transcripts...")
    transcripts = generate_synthetic_transcripts(args.analysis_count)

    print(f"Running analysis-engine benchmark ({args.analysis_count:,} calls)...")
    analysis_stats = run_analysis_benchmark(transcripts, engine, workers=args.workers)
    print("Analysis Engine Results:", analysis_stats)

    e2e_subset = transcripts[: min(args.e2e_count, len(transcripts))]
    print(f"\nRunning end-to-end SQLite (WAL) storage benchmark ({len(e2e_subset):,} calls)...")
    e2e_stats = run_e2e_storage_benchmark(e2e_subset, engine, workers=args.workers)
    print("End-to-End Storage Results:", e2e_stats)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
