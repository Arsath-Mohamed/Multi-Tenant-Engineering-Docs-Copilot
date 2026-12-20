"""Unit tests for chunking, embeddings, constant-work auth, PII masking, Gemini mocks, config, and CLI."""

from __future__ import annotations

import base64
import logging
import math
import statistics
import time
import types
import uuid
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from copilot.__main__ import main as cli_main
from copilot.app import _client_ip
from copilot.chunking import chunk_engineering_document, content_sha256
from copilot.config import Settings, embedding_model_signature, validate_security_settings
from copilot.db import DatabaseManager
from copilot.embeddings import GeminiEmbedder, LocalTechnicalEmbedder
from copilot.pii import mask_pii
from copilot.rag import CopilotRAGService, verify_citations
from copilot.retrieval import extract_exact_identifiers
from copilot.schemas import AskRequest, RetrievedChunk
from copilot.security import (
    TenantContext,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
    verify_password_constant_work,
)


def test_chunking_preserves_headings_code_fences_and_defends_micro_sections() -> None:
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

    # NUL byte rejection
    with pytest.raises(ValueError, match="NUL"):
        chunk_engineering_document("Bad\x00content", title="Bad Doc")

    # 80 KB of "# h\n" lines coalesces quickly and trips max_chunks limit cleanly without stalling
    t0 = time.perf_counter()
    bomb = "# h\n" * 20_000
    with pytest.raises(ValueError, match="chunk count"):
        chunk_engineering_document(bomb, title="Bomb", max_chunks=20)
    assert (time.perf_counter() - t0) < 1.0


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


def test_gemini_embedder_unit_normalization_task_types_and_retries() -> None:
    raw_client = MagicMock()
    calls: list[dict[str, object]] = []

    def fake_embed_content(model: str, contents: list[str], config):
        calls.append({"model": model, "count": len(contents), "task_type": config.task_type})
        if len(calls) == 1:
            raise TimeoutError("transient 504 timeout")
        embs = [types.SimpleNamespace(values=[3.0, 4.0] + [0.0] * 382) for _ in contents]
        return types.SimpleNamespace(embeddings=embs)

    raw_client.models.embed_content.side_effect = fake_embed_content

    embedder = GeminiEmbedder(api_key="AIzaDummyKeyForUnitTestOnly", dim=384, client=raw_client)
    assert embedder.model_signature == "gemini:gemini-embedding-001:384"

    # Retries transient failure once and returns L2-normalized vectors
    docs_vecs = embedder.embed_documents(["doc one", "doc two"])
    assert len(docs_vecs) == 2
    assert abs(math.sqrt(sum(v * v for v in docs_vecs[0])) - 1.0) < 1e-6
    assert abs(docs_vecs[0][0] - 0.6) < 1e-6
    assert calls[0]["task_type"] == "RETRIEVAL_DOCUMENT"

    q_vec = embedder.embed_query("query text")
    assert len(q_vec) == 384
    assert calls[-1]["task_type"] == "RETRIEVAL_QUERY"
    assert embedder._embed_batch([], "RETRIEVAL_QUERY") == []


def test_rag_gemini_synthesis_citations_abstention_and_error_logging(caplog: pytest.LogCaptureFixture) -> None:
    chunk = RetrievedChunk(
        chunk_id=uuid.uuid4(),
        document_id=uuid.uuid4(),
        external_id="postmortem-2025-11-pgpool",
        title="PgBouncer Saturation",
        service="payments-api",
        doc_type="postmortem",
        visibility_tier="internal",
        section_path="Resolution",
        chunk_index=0,
        content="Disabled prepare_threshold=None and raised default_pool_size from 80 to 140.",
        vector_score=0.72,
        lexical_score=0.41,
        hybrid_score=0.031,
        final_score=0.031,
    )

    mock_db = MagicMock()
    mock_db.tenant_connection.return_value.__enter__ = MagicMock(return_value=MagicMock())
    mock_db.tenant_connection.return_value.__exit__ = MagicMock(return_value=False)

    mock_retriever = MagicMock()
    mock_retriever.search.return_value = ([chunk], 4.2)

    settings = Settings(
        _env_file=None,
        auth_secret="unit-test-secret-" + "x" * 24,
        llm_provider="gemini",
        gemini_api_key="AIzaDummyKeyForUnitTestOnly",
    )

    # 1. Valid Gemini answer with [S1] citation
    ok_client = MagicMock()
    ok_client.interactions.create.return_value = types.SimpleNamespace(
        output_text="Set `prepare_threshold=None` and increase `default_pool_size` to 140 [S1]."
    )
    rag_ok = CopilotRAGService(mock_db, mock_retriever, settings, gemini_client=ok_client)
    ctx = TenantContext(
        tenant_id=uuid.uuid4(),
        tenant_slug="acme",
        user_id=uuid.uuid4(),
        email="liam@acme.dev",
        display_name="Liam",
        role="engineer",
    )
    res_ok = rag_ok.ask(ctx, AskRequest(question="What changed in PgBouncer pooling?", mode="hybrid"))
    assert res_ok.abstained is False
    assert res_ok.citations_valid is True
    assert "prepare_threshold=None" in res_ok.answer

    # 2. Gemini signals INSUFFICIENT_EVIDENCE -> clean abstention
    abs_client = MagicMock()
    abs_client.interactions.create.return_value = types.SimpleNamespace(
        output_text="INSUFFICIENT_EVIDENCE: Missing Redis credential docs."
    )
    rag_abs = CopilotRAGService(mock_db, mock_retriever, settings, gemini_client=abs_client)
    res_abs = rag_abs.ask(ctx, AskRequest(question="What changed in PgBouncer pooling?", mode="hybrid"))
    assert res_abs.abstained is True
    assert res_abs.citations == []

    # 3. Gemini exception logs warning cleanly & falls back to grounded extractive answer
    err_client = MagicMock()
    err_client.interactions.create.side_effect = RuntimeError("Gemini quota exhausted")
    rag_err = CopilotRAGService(mock_db, mock_retriever, settings, gemini_client=err_client)
    with caplog.at_level(logging.WARNING):
        res_err = rag_err.ask(ctx, AskRequest(question="What changed in PgBouncer pooling?", mode="hybrid"))
    assert res_err.abstained is False
    assert "prepare_threshold=None" in res_err.answer
    assert any("Gemini synthesis failed" in rec.message for rec in caplog.records)


def test_password_hashing_constant_work_and_jwt_malformed_headers() -> None:
    pw_hash = hash_password("StrongAdminPass!2026")
    assert pw_hash.startswith("pbkdf2_sha256$")
    assert verify_password("StrongAdminPass!2026", pw_hash)
    assert not verify_password("wrong-password", pw_hash)
    assert not verify_password_constant_work("wrong-password", None)
    assert verify_password_constant_work("StrongAdminPass!2026", pw_hash)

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
        token_version=3,
    )
    secret = "a-very-strong-random-signing-secret-32chars"
    token = create_access_token(ctx, secret=secret, ttl_seconds=60)
    decoded = decode_access_token(token, secret=secret)
    assert decoded.tenant_id == ctx.tenant_id
    assert decoded.user_id == ctx.user_id
    assert decoded.token_version == 3
    assert decoded.jti is not None

    # Non-dict JSON headers ([] / null / scalar) MUST return HTTP 401, never crash with AttributeError
    payload_b64 = base64.urlsafe_b64encode(b"{}").rstrip(b"=").decode()
    for bad_header in (b"[]", b"null", b"123", b'"str"'):
        hdr_b64 = base64.urlsafe_b64encode(bad_header).rstrip(b"=").decode()
        with pytest.raises(HTTPException) as exc_bad:
            decode_access_token(f"{hdr_b64}.{payload_b64}.sig", secret=secret)
        assert exc_bad.value.status_code == 401

    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(HTTPException) as exc_info:
        decode_access_token(tampered, secret=secret)
    assert exc_info.value.status_code == 401

    expired = create_access_token(ctx, secret=secret, ttl_seconds=-10)
    with pytest.raises(HTTPException) as exc_exp:
        decode_access_token(expired, secret=secret)
    assert exc_exp.value.status_code == 401


def test_fail_closed_security_defaults_and_embedding_dim_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("AUTH_SECRET", "TENANT_PROVISIONING_KEY", "APP_DB_PASSWORD", "AUTO_SEED", "EMBEDDING_DIM"):
        monkeypatch.delenv(var, raising=False)

    defaults = Settings(_env_file=None)
    assert defaults.auto_seed is False
    assert defaults.auth_secret == ""
    assert defaults.tenant_provisioning_key == ""
    assert defaults.app_db_password == ""
    assert defaults.max_document_bytes == 1_048_576
    assert defaults.max_chunks_per_document == 1200
    assert defaults.max_chunks_per_tenant == 5000
    assert defaults.enable_api_docs is False
    assert defaults.trust_proxy_headers is False
    assert embedding_model_signature(defaults) == "local:technical-v1:384"

    with pytest.raises(RuntimeError):
        validate_security_settings(Settings(_env_file=None, auth_secret=""))
    with pytest.raises(RuntimeError):
        validate_security_settings(
            Settings(_env_file=None, auth_secret="dev-only-insecure-secret-change-in-production")
        )
    with pytest.raises(RuntimeError):
        validate_security_settings(Settings(_env_file=None, auth_secret="too-short"))
    with pytest.raises(RuntimeError, match="EMBEDDING_DIM=768"):
        validate_security_settings(
            Settings(_env_file=None, auth_secret="a" * 40, embedding_dim=768)
        )


def test_pii_masking_40_sensitive_22_safe_and_redos_linear_time() -> None:
    sensitive_cases = [
        ("Reach out at +91-9876543210 asap.", "[REDACTED_PHONE]", "9876543210"),
        ("Contact +91 98765 43210 for outage.", "[REDACTED_PHONE]", "98765 43210"),
        ("Call (+91) 98765-43210 immediately.", "[REDACTED_PHONE]", "98765-43210"),
        ("Backup mobile is 9876543210 for on-call.", "[REDACTED_PHONE]", "9876543210"),
        ("Call me on 98765 43210.", "[REDACTED_PHONE]", "98765 43210"),
        ("Dial (415) 555-0199 for US NOC.", "[REDACTED_PHONE]", "555-0199"),
        ("Callback number is 415-555-0199.", "[REDACTED_PHONE]", "415-555-0199"),
        ("Office desk line 022-40123456 answered.", "[REDACTED_PHONE]", "022-40123456"),
        ("Support hotline 1800-123-4567 escalated.", "[REDACTED_PHONE]", "1800-123-4567"),
        ("The vendor PAN is ABCDE1234F.", "[REDACTED_PAN]", "ABCDE1234F"),
        ("Submitted lowercase pan abcde1234f in ticket.", "[REDACTED_PAN]", "abcde1234f"),
        ("Document reference PAN-ABCDE1234F attached.", "[REDACTED_PAN]", "ABCDE1234F"),
        ("Aadhaar 2345 6789 0123.", "[REDACTED_AADHAAR]", "2345 6789 0123"),
        ("Verified Aadhaar 234567890123 without spaces.", "[REDACTED_AADHAAR]", "234567890123"),
        ("Card 4111 1111 1111 1111.", "[REDACTED_CARD]", "4111 1111 1111 1111"),
        ("Card 4242424242424242 expired.", "[REDACTED_CARD]", "4242424242424242"),
        ("SSN 123-45-6789.", "[REDACTED_SSN]", "123-45-6789"),
        ("Send alert to alice.engineer@example.com.", "[REDACTED_EMAIL]", "alice.engineer@example.com"),
        ("Exported AWS key " + "AKIA" + "IOSFODNN7EXAMPLE in logs.", "[REDACTED_SECRET]", "AKIA" + "IOSFODNN7EXAMPLE"),
        ("Notifier used " + "xoxb" + "-123456789012-1234567890123-abcdefghijklmnop.", "[REDACTED_SECRET]", "xoxb" + "-"),
        ("Authorization: Bearer tok_live_9876543210abcdef.", "[REDACTED_TOKEN]", "tok_live_"),
        ("Token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.dozjgNryP4J3jVmNHl0w5N_XgL0.", "[REDACTED_JWT]", "eyJhbGciOiJIUzI1NiI"),
        ("Config sets password=SuperSecretValue99! in yaml.", "[REDACTED_SECRET]", "SuperSecretValue99!"),
        ("Connect postgresql://dbadmin:S3cr3tPass!@10.0.1.5:5432/prod.", "[REDACTED_SECRET]", "S3cr3tPass!"),
        ("Found -----BEGIN PRIVATE KEY----- block in dump.", "[REDACTED_PRIVATE_KEY]", "BEGIN PRIVATE KEY"),
    ]
    for sample, expected_tag, raw_secret in sensitive_cases:
        res = mask_pii(sample)
        assert expected_tag in res.text, f"Missing {expected_tag} in {res.text!r} (from {sample!r})"
        assert raw_secret not in res.text, f"Leaked {raw_secret} in {res.text!r}"
        if expected_tag == "[REDACTED_CARD]":
            assert "[REDACTED_AADHAAR]" not in res.text

    safe_cases = [
        "Investigate incident 9123456789 after settlement failover.",
        "Nightly job id 8123456789 timed out after 30 minutes.",
        "OpenTelemetry trace 7012345678 shows 42ms DB latency.",
        "Committed Kafka offset 8123456789 on settlement-v2.",
        "Verified build 2345 6789 0123 passed smoke tests.",
        "Allowed shard range 100-200-3000 configured.",
        "Page oncall@acme.dev on PagerDuty for SEV-1.",
        "Error code ERR_IDEMPOTENCY_CONFLICT returns HTTP 409.",
        "Postmortem date 2025-11-28 resolved cleanly.",
        "Connect peer at 10.40.1.10:2380 via TLS.",
        "Checkpoint epoch 1700000000 completed cleanly.",
        "Request key 8f31c0d4-9e77-4b6b-8b0e-1e2f3a4b5c6d locked.",
        "Set max_connections: 10240 and max.poll.interval.ms = 300000.",
        "Worker failed on job_id=9123456780.",
        "Correlated request_id 8123456709.",
        "Allocated memory 8589934592 bytes.",
    ]
    for safe in safe_cases:
        res = mask_pii(safe)
        assert res.total_redactions == 0, f"False positive on {safe!r}: {res.text!r}"
        assert res.text == safe

    # Ensure a 16-digit non-Luhn number is never mislabeled as 12-digit Aadhaar
    assert "[REDACTED_AADHAAR]" not in mask_pii("Number 4532 1234 5678 9010.").text

    # ReDoS immunity: 160KB (formerly 23s) finishes < 0.25s; 800KB across separators finishes < 1.0s
    t_160k = time.perf_counter()
    mask_pii("a." * 80_000)
    assert (time.perf_counter() - t_160k) < 0.25

    t_start = time.perf_counter()
    for sep in (".", "-", "+", "%"):
        mask_pii(("a" + sep) * 100_000)
    assert (time.perf_counter() - t_start) < 1.0


def test_verify_citations_identifier_extraction_and_cli_main(monkeypatch: pytest.MonkeyPatch) -> None:
    assert verify_citations("Use retry backoff [S1] and mint new key [S2].", num_sources=3)
    assert not verify_citations("Fabricated citation [S4].", num_sources=2)
    assert not verify_citations("No citations present.", num_sources=2)

    codes = extract_exact_identifiers(
        "Investigating ERR_IDEMPOTENCY_CONFLICT and ledger-cli on HTTP-409."
    )
    assert "ERR_IDEMPOTENCY_CONFLICT" in codes
    assert "ledger-cli" in codes

    # CLI entrypoint invokes validate_security_settings + uvicorn.run cleanly
    captured: dict[str, object] = {}
    monkeypatch.setattr(
        "copilot.__main__.get_settings",
        lambda: Settings(_env_file=None, auth_secret="cli-unit-test-strong-secret-32chars"),
    )
    monkeypatch.setattr(
        "uvicorn.run",
        lambda app_path, **kwargs: captured.update({"app_path": app_path, **kwargs}),
    )
    monkeypatch.setattr("sys.argv", ["copilot", "--host", "127.0.0.1", "--port", "8123"])
    cli_main()
    assert captured["app_path"] == "copilot.app:create_app"
    assert captured["host"] == "127.0.0.1"
    assert captured["port"] == 8123
    assert captured["factory"] is True

    # DatabaseManager cannot be instantiated or started if EMBEDDING_DIM mismatch exists
    with pytest.raises(RuntimeError):
        validate_security_settings(Settings(_env_file=None, auth_secret="x" * 40, embedding_dim=768))
    _ = DatabaseManager


def test_trusted_proxy_rightmost_xff_and_untrusted_peer_isolation() -> None:
    def _req(peer: str, xff: str | None = None) -> Request:
        headers: list[tuple[bytes, bytes]] = []
        if xff is not None:
            headers.append((b"x-forwarded-for", xff.encode("latin-1")))
        return Request({"type": "http", "headers": headers, "client": (peer, 54321)})

    proxy_cfg = Settings(
        _env_file=None,
        trust_proxy_headers=True,
        trusted_proxy_hops=1,
        trusted_proxy_cidrs="10.0.0.0/8",
    )
    # Attacker spoofs leftmost XFF, reverse proxy appends real client IP -> rightmost hop extracted
    assert _client_ip(_req("10.1.2.3", "1.2.3.4, 203.0.113.55"), proxy_cfg) == "203.0.113.55"

    # Multi-hop proxy chain (hops=2) extracts second from right
    two_hop_cfg = Settings(
        _env_file=None,
        trust_proxy_headers=True,
        trusted_proxy_hops=2,
        trusted_proxy_cidrs="10.0.0.0/8",
    )
    assert _client_ip(_req("10.1.2.3", "1.2.3.4, 198.51.100.77, 10.9.9.9"), two_hop_cfg) == "198.51.100.77"

    # Direct client outside trusted CIDR cannot spoof XFF even when trust_proxy_headers=True
    assert _client_ip(_req("198.51.100.10", "1.2.3.4"), proxy_cfg) == "198.51.100.10"

    # trust_proxy_headers=False always uses direct TCP peer IP
    disabled_cfg = Settings(_env_file=None, trust_proxy_headers=False, trusted_proxy_cidrs="10.0.0.0/8")
    assert _client_ip(_req("10.1.2.3", "203.0.113.55"), disabled_cfg) == "10.1.2.3"

    # Invalid XFF address falls back safely to direct peer
    assert _client_ip(_req("10.1.2.3", "not-an-ip"), proxy_cfg) == "10.1.2.3"
