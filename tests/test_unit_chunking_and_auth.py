"""Unit tests for chunking, embeddings, constant-work auth, rate limiting, PII masking, and config defaults."""

from __future__ import annotations

import math
import statistics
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
    LoginRateLimiter,
    TenantContext,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
    verify_password_constant_work,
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


def test_password_hashing_constant_work_and_jwt_security() -> None:
    pw_hash = hash_password("StrongAdminPass!2026")
    assert pw_hash.startswith("pbkdf2_sha256$")
    assert verify_password("StrongAdminPass!2026", pw_hash)
    assert not verify_password("wrong-password", pw_hash)
    assert not verify_password_constant_work("wrong-password", None)
    assert verify_password_constant_work("StrongAdminPass!2026", pw_hash)

    # Constant-work verification takes comparable PBKDF2 time whether hash is present or None
    real_times = []
    missing_times = []
    for _ in range(3):
        t0 = time.perf_counter()
        verify_password_constant_work("wrong-password", pw_hash)
        real_times.append(time.perf_counter() - t0)

        t1 = time.perf_counter()
        verify_password_constant_work("wrong-password", None)
        missing_times.append(time.perf_counter() - t1)

    ratio = max(statistics.median(real_times), statistics.median(missing_times)) / max(
        1e-6, min(statistics.median(real_times), statistics.median(missing_times))
    )
    assert ratio < 1.6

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


def test_login_rate_limiter_locks_and_resets() -> None:
    limiter = LoginRateLimiter(max_attempts=3, ip_max_attempts=10, window_seconds=60, lockout_seconds=30)
    assert limiter.check_allowed("1.2.3.4", "acme", "u@acme.dev") is None
    limiter.record_failure("1.2.3.4", "acme", "u@acme.dev")
    limiter.record_failure("1.2.3.4", "acme", "u@acme.dev")
    assert limiter.check_allowed("1.2.3.4", "acme", "u@acme.dev") is None
    limiter.record_failure("1.2.3.4", "acme", "u@acme.dev")
    retry_after = limiter.check_allowed("1.2.3.4", "acme", "u@acme.dev")
    assert retry_after is not None and retry_after >= 1
    limiter.record_success("1.2.3.4", "acme", "u@acme.dev")
    assert limiter.check_allowed("1.2.3.4", "acme", "u@acme.dev") is None


def test_fail_closed_security_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("AUTH_SECRET", "TENANT_PROVISIONING_KEY", "APP_DB_PASSWORD", "AUTO_SEED"):
        monkeypatch.delenv(var, raising=False)

    defaults = Settings(_env_file=None)
    assert defaults.auto_seed is False
    assert defaults.auth_secret == ""
    assert defaults.tenant_provisioning_key == ""
    assert defaults.app_db_password == ""
    assert defaults.max_document_bytes == 1_048_576

    with pytest.raises(RuntimeError):
        validate_security_settings(Settings(_env_file=None, auth_secret=""))
    with pytest.raises(RuntimeError):
        validate_security_settings(
            Settings(_env_file=None, auth_secret="dev-only-insecure-secret-change-in-production")
        )
    with pytest.raises(RuntimeError):
        validate_security_settings(Settings(_env_file=None, auth_secret="too-short"))


def test_pii_masking_14_sensitive_and_6_safe_samples() -> None:
    sensitive_cases = [
        ("Contact +91-9876543210 asap.", "[REDACTED_PHONE]", "9876543210"),
        ("Contact +91 98765 43210 asap.", "[REDACTED_PHONE]", "98765"),
        ("Call (+91) 98765-43210 now.", "[REDACTED_PHONE]", "98765-43210"),
        ("Call 9876543210 without prefix.", "[REDACTED_PHONE]", "9876543210"),
        ("Dial 98765-43210 for escalation.", "[REDACTED_PHONE]", "98765-43210"),
        ("Dial (415) 555-0199 for US NOC.", "[REDACTED_PHONE]", "555-0199"),
        ("Upper PAN ABCDE1234F on file.", "[REDACTED_PAN]", "ABCDE1234F"),
        ("Lower pan abcde1234f on file.", "[REDACTED_PAN]", "abcde1234f"),
        ("Spaced Aadhaar 2345 6789 0123 here.", "[REDACTED_AADHAAR]", "2345 6789 0123"),
        ("Unspaced Aadhaar 234567890123 here.", "[REDACTED_AADHAAR]", "234567890123"),
        ("Card 4242 4242 4242 4242 failed.", "[REDACTED_CARD]", "4242 4242 4242 4242"),
        ("Card 4242424242424242 expired.", "[REDACTED_CARD]", "4242424242424242"),
        ("SSN 123-45-6789 redacted.", "[REDACTED_SSN]", "123-45-6789"),
        ("Email alice.ops@example.com failed.", "[REDACTED_EMAIL]", "alice.ops@example.com"),
    ]
    for sample, expected_tag, raw_secret in sensitive_cases:
        res = mask_pii(sample)
        assert expected_tag in res.text, f"Missing {expected_tag} in {res.text!r}"
        assert raw_secret not in res.text, f"Leaked {raw_secret} in {res.text!r}"
        if expected_tag == "[REDACTED_CARD]":
            assert "[REDACTED_AADHAAR]" not in res.text

    safe_cases = [
        "Error code ERR_IDEMPOTENCY_CONFLICT returns HTTP 409.",
        "Postmortem date 2025-11-28 resolved in 22 minutes.",
        "Connect peer at 10.40.1.10:2380 via TLS.",
        "Checkpoint epoch 1700000000 completed cleanly.",
        "Request key 8f31c0d4-9e77-4b6b-8b0e-1e2f3a4b5c6d locked.",
        "Set max_connections: 10240 and max.poll.interval.ms = 300000.",
    ]
    for safe in safe_cases:
        res = mask_pii(safe)
        assert res.total_redactions == 0, f"False positive on {safe!r}: {res.text!r}"
        assert res.text == safe

    # Ensure a 16-digit non-Luhn number is never mislabeled as 12-digit Aadhaar
    assert "[REDACTED_AADHAAR]" not in mask_pii("Number 4532 1234 5678 9010.").text


def test_verify_citations_and_identifier_extraction() -> None:
    assert verify_citations("Use retry backoff [S1] and mint new key [S2].", num_sources=3)
    assert not verify_citations("Fabricated citation [S4].", num_sources=2)
    assert not verify_citations("No citations present.", num_sources=2)

    codes = extract_exact_identifiers(
        "Investigating ERR_IDEMPOTENCY_CONFLICT and ledger-cli on HTTP-409."
    )
    assert "ERR_IDEMPOTENCY_CONFLICT" in codes
    assert "ledger-cli" in codes
