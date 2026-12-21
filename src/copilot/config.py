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

SUPPORTED_EMBEDDING_DIM = 384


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
        description="Migration/bootstrap Postgres URI. Leave blank for embedded Postgres.",
    )
    database_app_url: str = Field(
        default="",
        description="Non-superuser Postgres URI (copilot_app) for RLS-enforced queries.",
    )
    database_auth_url: str = Field(
        default="",
        description="Non-superuser Postgres URI (copilot_auth) for login/session/rate-limit checks.",
    )
    app_db_user: str = "copilot_app"
    app_db_password: str = ""
    auth_db_user: str = "copilot_auth"
    auth_db_password: str = ""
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
    login_ip_max_attempts: int = 50
    login_distributed_attempts: int = 20
    login_distributed_min_ips: int = 4
    login_window_seconds: int = 300
    login_lockout_seconds: int = 300
    rate_limit_max_entries: int = 10_000
    trust_proxy_headers: bool = False
    trusted_proxy_hops: int = 1
    trusted_proxy_cidrs: str = "127.0.0.1/32,::1/128"
    enable_api_docs: bool = False

    # Upload, extractor DoS caps & chunk quotas
    max_document_bytes: int = 1_048_576
    max_chunks_per_document: int = 1200
    max_chunks_per_tenant: int = 5000
    max_pdf_pages: int = 100
    max_pdf_text_ops: int = 25_000
    max_docx_elements: int = 15_000
    max_extract_seconds: float = 3.0
    max_extracted_text_bytes: int = 2_097_152
    upload_rate_limit_per_minute: int = 60

    # Embedding & generation providers
    embedding_provider: Literal["local", "gemini"] = "local"
    embedding_dim: int = SUPPORTED_EMBEDDING_DIM
    gemini_embedding_model: str = "gemini-embedding-001"

    llm_provider: Literal["extractive", "gemini"] = "extractive"
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_api_key: str = ""

    # Hybrid retrieval & grounding thresholds
    hybrid_rrf_k: int = 30
    hybrid_vector_weight: float = 0.50
    hybrid_lexical_weight: float = 0.50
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


def embedding_model_signature(settings: Settings) -> str:
    """Return canonical identifier for the active embedding model and dimensionality."""
    if settings.embedding_provider == "gemini":
        return f"gemini:{settings.gemini_embedding_model}:{settings.embedding_dim}"
    return f"local:technical-v1:{settings.embedding_dim}"


def validate_security_settings(settings: Settings, *, workers: int = 1) -> None:
    """Fail closed if AUTH_SECRET is missing/weak, EMBEDDING_DIM mismatches, or workers config is unsafe."""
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
    if settings.embedding_dim != SUPPORTED_EMBEDDING_DIM:
        raise RuntimeError(
            f"EMBEDDING_DIM={settings.embedding_dim} does not match schema vector({SUPPORTED_EMBEDDING_DIM})."
        )
    if workers > 1:
        if not (settings.database_url or "").strip():
            raise RuntimeError(
                "Multi-worker mode (--workers > 1) requires an external PostgreSQL DATABASE_URL."
            )
        if not (settings.app_db_password or "").strip() or not (settings.auth_db_password or "").strip():
            raise RuntimeError(
                "Multi-worker mode (--workers > 1) requires explicit APP_DB_PASSWORD and AUTH_DB_PASSWORD."
            )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
