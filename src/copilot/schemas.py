"""Pydantic schemas for Multi-Tenant Engineering Docs Copilot API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

from copilot.security import UserRole, VisibilityTier

DocType = Literal["adr", "runbook", "postmortem", "api_spec", "architecture", "guide"]
RetrievalMode = Literal["hybrid", "vector", "lexical"]


class LoginRequest(BaseModel):
    tenant_slug: str = Field(..., min_length=2, max_length=64)
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=8, max_length=256)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=8, max_length=256)
    new_password: str = Field(..., min_length=10, max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    tenant_id: UUID
    tenant_slug: str
    tenant_name: str
    user_id: UUID
    email: str
    display_name: str
    role: UserRole


class AuthenticatedIdentity(BaseModel):
    tenant_id: UUID
    tenant_slug: str
    user_id: UUID
    email: str
    display_name: str
    role: UserRole


class CreateTenantRequest(BaseModel):
    slug: str = Field(..., pattern=r"^[a-z0-9-]+$", min_length=2, max_length=64)
    name: str = Field(..., min_length=2, max_length=120)
    plan: str = "enterprise"
    admin_email: str
    admin_name: str = "Tenant Admin"
    admin_password: str = Field(..., min_length=12, max_length=256)


class CreateUserRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    display_name: str = Field(..., min_length=2, max_length=120)
    role: UserRole
    password: str = Field(..., min_length=10, max_length=256)


class UpdateUserRequest(BaseModel):
    role: UserRole | None = None
    is_active: bool | None = None


class UserSummary(BaseModel):
    id: UUID
    email: str
    display_name: str
    role: UserRole
    is_active: bool
    token_version: int
    created_at: datetime


class DocumentIngestRequest(BaseModel):
    external_id: str = Field(..., min_length=2, max_length=160)
    title: str = Field(..., min_length=2, max_length=240)
    service: str = Field(default="platform", min_length=1, max_length=80)
    doc_type: DocType = "runbook"
    visibility_tier: VisibilityTier = "internal"
    source_uri: str = ""
    raw_content: str = Field(..., min_length=10)
    metadata: dict[str, Any] = Field(default_factory=dict)
    force: bool = False


class DocumentIngestResponse(BaseModel):
    document_id: UUID
    external_id: str
    status: Literal["created", "updated", "unchanged"]
    chunk_count: int
    content_hash: str
    pii_redactions: dict[str, int] = Field(default_factory=dict)


class DocumentSummary(BaseModel):
    id: UUID
    tenant_id: UUID
    external_id: str
    title: str
    service: str
    doc_type: DocType
    visibility_tier: VisibilityTier
    source_uri: str
    chunk_count: int
    updated_at: datetime


class SearchRequest(BaseModel):
    query: str = Field(..., min_length=2, max_length=1000)
    top_k: int = Field(default=6, ge=1, le=20)
    mode: RetrievalMode = "hybrid"
    service: str | None = None
    doc_type: DocType | None = None


class RetrievedChunk(BaseModel):
    chunk_id: UUID
    document_id: UUID
    external_id: str
    title: str
    section_path: str
    service: str
    doc_type: str
    visibility_tier: str
    chunk_index: int
    content: str
    vector_score: float = 0.0
    lexical_score: float = 0.0
    rrf_score: float = 0.0
    vector_rank: int | None = None
    lexical_rank: int | None = None


class SearchResponse(BaseModel):
    query: str
    mode: RetrievalMode
    tenant_id: UUID
    role: UserRole
    latency_ms: float
    results: list[RetrievedChunk]


class AskRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=2000)
    session_id: UUID | None = None
    top_k: int = Field(default=6, ge=1, le=15)
    mode: RetrievalMode = "hybrid"
    service: str | None = None
    doc_type: DocType | None = None


class Citation(BaseModel):
    ref: str
    chunk_id: UUID
    document_id: UUID
    external_id: str
    title: str
    section_path: str
    service: str
    visibility_tier: str
    excerpt: str
    rrf_score: float
    vector_score: float
    lexical_score: float


class AskResponse(BaseModel):
    session_id: UUID
    question: str
    answer: str
    abstained: bool
    citations: list[Citation]
    retrieved_chunks: list[RetrievedChunk]
    mode: RetrievalMode
    model_used: str
    latency_ms: float
    citations_valid: bool


class AuditLogEntry(BaseModel):
    id: UUID
    tenant_id: UUID
    user_id: UUID | None
    user_role: str
    action: str
    resource_type: str
    resource_id: str
    status: str
    details: dict[str, Any]
    created_at: datetime
