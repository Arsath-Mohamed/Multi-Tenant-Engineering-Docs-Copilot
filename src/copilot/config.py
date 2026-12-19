"""Application configuration loaded from environment variables with fail-closed security."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_WEAK_SECRET_FRAGMENTS = (
    "change-me",
    "dev-only",
    "insecure",
    "placeholder",
    "secret-key",
    "example",
)


class Settings(BaseSettings):
    """Runtime settings for database, multi-tenant auth, hybrid retrieval, and LLMs."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Database
    database_url: str = Field(
        default="",
        description="Admin Postgres connection URI used for schema migrations. Leave blank for embedded Postgres.",
    )
    database_app_url: str = Field(
        default="",
        description="Non-superuser Postgres connection URI (copilot_app) used for RLS-enforced queries.",
    )
    app_db_user: str = "copilot_app"
    app_db_password: str = ""
    embedded_pg_dir: str = ".pgdata"

    # Security & multi-tenancy (fail-closed: must be explicitly configured)
    auth_secret: str = Field(
        default="",
        description="HMAC-SHA256 signing secret (>= 32 chars). Must be explicitly provided.",
    )
    token_ttl_seconds: int = 86400
    tenant_provisioning_key: str = Field(
        default="",
        description="Admin provisioning key required for POST /api/v1/tenants. Empty disables public tenant creation.",
    )
    login_max_attempts: int = 5
    login_ip_max_attempts: int = 20
    login_window_seconds: int = 300
    login_lockout_seconds: int = 300
    max_document_bytes: int = 1_048_576

    # Embedding & generation providers
    embedding_provider: Literal["local", "gemini"] = "local"
    embedding_dim: int = 384
    gemini_embedding_model: str = "gemini-embedding-001"

    llm_provider: Literal["extractive", "gemini"] = "extractive"
    gemini_model: str = "gemini-4-hydrogen"
    gemini_api_key: str = ""

    # Hybrid retrieval & grounding thresholds
    hybrid_rrf_k: int = 60
    hybrid_vector_weight: float = 0.55
    hybrid_lexical_weight: float = 0.45
    min_relevance_rrf: float = 0.008
    min_vector_similarity: float = 0.14
    default_top_k: int = 6

    # Chunking
    chunk_max_chars: int = 1100
    chunk_overlap_chars: int = 180

    # App server (fail-closed: never auto-seed demo admin accounts on startup)
    app_name: str = "Multi-Tenant Engineering Docs Copilot"
    auto_seed: bool = False
    log_level: str = "INFO"


def validate_security_settings(settings: Settings) -> None:
    """Fail closed if AUTH_SECRET is missing, short, or uses a known weak/default value."""
    secret = (settings.auth_secret or "").strip()
    if len(secret) < 32:
        raise RuntimeError(
            "AUTH_SECRET must be explicitly set to a strong secret of at least 32 characters."
        )
    low = secret.lower()
    if any(frag in low for frag in _WEAK_SECRET_FRAGMENTS):
        raise RuntimeError(
            "AUTH_SECRET uses a disallowed weak/placeholder pattern. Generate a random secret."
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
