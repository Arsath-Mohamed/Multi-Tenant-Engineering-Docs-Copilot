"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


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
    app_db_password: str = "copilot_app_dev_password"
    embedded_pg_dir: str = ".pgdata"

    # Security & multi-tenancy
    auth_secret: str = "dev-only-insecure-secret-change-in-production"
    token_ttl_seconds: int = 86400
    allow_dev_tenant_header: bool = False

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

    # App server
    app_name: str = "Multi-Tenant Engineering Docs Copilot"
    auto_seed: bool = True
    log_level: str = "INFO"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
