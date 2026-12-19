"""Unit tests for chunking, embeddings, JWT/password auth, PII masking, and config validation."""

from __future__ import annotations

import math
import time
import uuid

import pytest
from fastapi import HTTPException

from copilot.chunking import chunk_engineering_document, content_sha256
from copilot.config import Settings, validate_security_settings
from copilot.embeddings import LocalTechnicalEmbedder
from copilot.pii import mask_pii
from copilot.rag import verify_citations
from copilot.retrieval import extract_exact_identifiers
from copilot.security import (
    TenantContext,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)


def test_chunking_preserves_headings_and_code_fences() -> None:
    doc = """# Auth Architecture

Intro paragraph explaining token exchange.

## Key Rotation

Run this command carefully:

```bash
vault write -f transit/keys/api-jwt/rotate
kubectl rollout restart deploy/auth-api
```

### Verification

Confirm `kid` matches across pods.
"""
    chunks = chunk_engineering_document(doc, title="Auth Architecture", max_chars=220, overlap_chars=40)
    assert len(chunks) >= 2
    assert any("Auth Architecture > Key Rotation" in c.section_path for c in chunks)
    code_chunks = [c for c in chunks if "vault write -f transit/keys/api-jwt/rotate" in c.content]
    assert len(code_chunks) == 1
    assert "kubectl rollout restart deploy/auth-api" in code_chunks[0].content
    assert content_sha256(doc) == content_sha256(doc)


def test_local_embedder_unit_norm_and_semantic_similarity() -> None:
    embedder = LocalTechnicalEmbedder(dim=384)
    v_db = embedder.embed_query("database connection pool exhaustion postgres")
    v_pg = embedder.embed_documents(
        [
            "PgBouncer transaction pooling exhausted PostgreSQL connections during settlement.",
            "Kubernetes H100 GPU NVLink topology mismatch scheduling policy.",
        ]
    )
    assert len(v_db) == 384
    norm = math.sqrt(sum(x * x for x in v_db))
    assert abs(norm - 1.0) < 1e-6

    sim_pg = sum(a * b for a, b in zip(v_db, v_pg[0], strict=True))
    sim_gpu = sum(a * b for a, b in zip(v_db, v_pg[1], strict=True))
    assert sim_pg > sim_gpu


def test_password_hashing_and_jwt_security() -> None:
    pw_hash = hash_password("StrongAdminPass!2026")
    assert pw_hash.startswith("pbkdf2_sha256$")
    assert verify_password("StrongAdminPass!2026", pw_hash)
    assert not verify_password("wrong-password", pw_hash)

    ctx = TenantContext(
        tenant_id=uuid.uuid4(),
        tenant_slug="acme-payments",
        user_id=uuid.uuid4(),
        email="maya@acme.dev",
        display_name="Maya",
        role="admin",
    )
    secret = "a-very-strong-random-signing-secret-32chars"
    token = create_access_token(ctx, secret=secret, ttl_seconds=60)
    decoded = decode_access_token(token, secret=secret)
    assert decoded == ctx

    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(HTTPException) as exc_info:
        decode_access_token(tampered, secret=secret)
    assert exc_info.value.status_code == 401

    expired = create_access_token(ctx, secret=secret, ttl_seconds=-10)
    with pytest.raises(HTTPException) as exc_exp:
        decode_access_token(expired, secret=secret)
    assert exc_exp.value.status_code == 401
    assert time.time() > 0


def test_fail_closed_security_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("AUTH_SECRET", "TENANT_PROVISIONING_KEY", "APP_DB_PASSWORD", "AUTO_SEED"):
        monkeypatch.delenv(var, raising=False)

    defaults = Settings(_env_file=None)
    assert defaults.auto_seed is False
    assert defaults.auth_secret == ""
    assert defaults.tenant_provisioning_key == ""
    assert defaults.app_db_password == ""

    with pytest.raises(RuntimeError):
        validate_security_settings(Settings(_env_file=None, auth_secret=""))
    with pytest.raises(RuntimeError):
        validate_security_settings(
            Settings(_env_file=None, auth_secret="dev-only-insecure-secret-change-in-production")
        )
    with pytest.raises(RuntimeError):
        validate_security_settings(Settings(_env_file=None, auth_secret="too-short"))


def test_pii_masking_for_indian_phone_pan_and_preserved_error_codes() -> None:
    sample = (
        "Contact on-call SRE at +91-9876543210 or +91 98765 43210; "
        "tax PAN is ABCDE1234F, email ops@acme.dev. "
        "Error code ERR_IDEMPOTENCY_CONFLICT returns HTTP 409 on 2025-11-28."
    )
    res = mask_pii(sample)
    assert "+91-9876543210" not in res.text
    assert "+91 98765 43210" not in res.text
    assert "9876543210" not in res.text
    assert "ABCDE1234F" not in res.text
    assert "ops@acme.dev" not in res.text
    assert "[REDACTED_PHONE]" in res.text
    assert "[REDACTED_PAN]" in res.text
    assert "[REDACTED_EMAIL]" in res.text
    # Ensure technical identifiers and dates are preserved untouched
    assert "ERR_IDEMPOTENCY_CONFLICT" in res.text
    assert "HTTP 409" in res.text
    assert "2025-11-28" in res.text


def test_verify_citations_and_identifier_extraction() -> None:
    assert verify_citations("Use retry backoff [S1] and mint new key [S2].", num_sources=3)
    assert not verify_citations("Fabricated citation [S4].", num_sources=2)
    assert not verify_citations("No citations present.", num_sources=2)

    codes = extract_exact_identifiers(
        "Investigating ERR_IDEMPOTENCY_CONFLICT and ledger-cli on HTTP-409."
    )
    assert "ERR_IDEMPOTENCY_CONFLICT" in codes
    assert "ledger-cli" in codes
