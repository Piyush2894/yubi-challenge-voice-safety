"""One-command offline end-to-end verification: tests, sample ingestion, and adversarial eval."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from benchmarks.adversarial_eval import build_out_of_sample_suite, evaluate_engine
from src.analytics.metrics import AnalyticsService
from src.database.repository import AuditRepository
from src.database.session import create_db_engine, create_session_factory, init_db
from src.policies.engine import PolicyEngine
from src.policies.pii_detector import PiiDetector
from src.policies.semantic import LocalTfIdfSemanticAnalyzer
from src.services.audit_service import AuditService


def main() -> int:
    print("=== [1/3] Running Automated Test Suite (Unit, Edge-Case, Integration, Invariants) ===")
    test_proc = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=PROJECT_ROOT)
    if test_proc.returncode != 0:
        return test_proc.returncode

    print("\n=== [2/3] Running Sample Dataset Ingestion & Invariant Audit ===")
    detector = PiiDetector(use_presidio=False)
    engine = PolicyEngine(
        PROJECT_ROOT / "src" / "policies" / "default_policies.yaml",
        pii_detector=detector,
        semantic_analyzer=LocalTfIdfSemanticAnalyzer(),
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "offline_eval.db"
        db_engine = create_db_engine(f"sqlite:///{db_path}")
        init_db(db_engine)
        sf = create_session_factory(db_engine)
        repo = AuditRepository(sf)
        service = AuditService(policy_engine=engine, repository=repo, max_concurrency=8)
        analytics = AnalyticsService(sf, policy_version=engine.policy_version)

        res_json = service.ingest_file(PROJECT_ROOT / "sample_data" / "synthetic_calls.json")
        res_jsonl = service.ingest_file(PROJECT_ROOT / "sample_data" / "synthetic_calls.jsonl")
        metrics = analytics.get_metrics()
        db_engine.dispose()

    print(
        f"JSON batch: audited={res_json.audited_count}, invalid={res_json.invalid_count}, "
        f"duration_ms={res_json.batch_duration_ms}"
    )
    print(
        f"JSONL stream: audited={res_jsonl.audited_count}, invalid={res_jsonl.invalid_count}, "
        f"duration_ms={res_jsonl.batch_duration_ms}"
    )
    print("Live DB Metrics:", json.dumps(metrics.model_dump(mode="json"), indent=2))

    print("\n=== [3/3] Running Out-of-Sample Adversarial Generalization Benchmark ===")
    scenarios = build_out_of_sample_suite(seed=2026)
    adv_metrics = evaluate_engine(engine, scenarios)
    print("Adversarial Generalization Metrics:", json.dumps(adv_metrics, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
