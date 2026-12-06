"""Dependency container and FastAPI state helpers."""

import time
from dataclasses import dataclass

from sqlalchemy import Engine, text
from sqlalchemy.orm import Session, sessionmaker

from src.analytics.metrics import AnalyticsService
from src.core.config import Settings
from src.database.repository import AuditRepository
from src.database.session import create_db_engine, create_session_factory, init_db
from src.policies.engine import PolicyEngine
from src.policies.pii_detector import PiiDetector
from src.policies.semantic import build_semantic_analyzer
from src.services.audit_service import AuditService


@dataclass
class AppContainer:
    """Holds initialized singletons for the FastAPI application lifecycle."""

    settings: Settings
    engine: Engine
    session_factory: sessionmaker[Session]
    pii_detector: PiiDetector
    policy_engine: PolicyEngine
    repository: AuditRepository
    audit_service: AuditService
    analytics_service: AnalyticsService
    started_at_monotonic: float

    def check_db_health(self) -> bool:
        try:
            with self.session_factory() as session:
                session.execute(text("SELECT 1"))
            return True
        except Exception:
            return False


def build_container(settings: Settings) -> AppContainer:
    """Construct and wire all application dependencies."""
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = create_session_factory(engine)

    pii_detector = PiiDetector(use_presidio=settings.enable_presidio_ner)
    semantic_analyzer = build_semantic_analyzer(
        enabled=settings.enable_semantic_analyzer,
        provider=settings.semantic_analyzer_provider,
    )
    policy_engine = PolicyEngine(
        policy_path=settings.resolved_policy_path(),
        pii_detector=pii_detector,
        semantic_analyzer=semantic_analyzer,
    )
    repository = AuditRepository(session_factory)
    audit_service = AuditService(
        policy_engine=policy_engine,
        repository=repository,
        store_raw_transcripts=settings.store_raw_transcripts,
        store_redacted_transcripts=settings.store_redacted_transcripts,
        max_concurrency=settings.max_audit_concurrency,
    )
    analytics_service = AnalyticsService(
        session_factory=session_factory,
        policy_version=policy_engine.policy_version,
    )

    return AppContainer(
        settings=settings,
        engine=engine,
        session_factory=session_factory,
        pii_detector=pii_detector,
        policy_engine=policy_engine,
        repository=repository,
        audit_service=audit_service,
        analytics_service=analytics_service,
        started_at_monotonic=time.monotonic(),
    )
