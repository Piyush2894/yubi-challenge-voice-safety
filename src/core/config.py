"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings with privacy-preserving and deterministic defaults."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Yubi Voice Agent Safety & Invariant Auditor"
    app_env: str = "development"
    log_level: str = "INFO"

    database_url: str = "sqlite:///./data/auditor.db"

    # Privacy-first defaults: never store raw transcripts unless explicitly opted in.
    store_raw_transcripts: bool = False
    store_redacted_transcripts: bool = True

    policy_file_path: str = "src/policies/default_policies.yaml"
    enable_presidio_ner: bool = True
    enable_semantic_analyzer: bool = False
    semantic_analyzer_provider: str = "none"

    max_audit_concurrency: int = Field(default=8, ge=1, le=64)
    max_batch_size: int = Field(default=1000, ge=1, le=50000)

    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_base_url: str = "http://localhost:8000"
    streamlit_port: int = 8501

    def resolved_policy_path(self) -> Path:
        """Return resolved Path to the active policy YAML file."""
        return Path(self.policy_file_path)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
