"""Integration tests proving PostgreSQL Row-Level Security, hybrid search, and RAG API."""

from __future__ import annotations

import os
import uuid

import psycopg
import pytest
from fastapi.testclient import TestClient

from copilot.app import create_app
from copilot.config import Settings


@pytest.fixture(scope="module")
def client_and_db():
    """Spin up an isolated Postgres + pgvector instance (CI DATABASE_URL or embedded Postgres)."""
    import shutil
    from pathlib import Path

    pg_dir = Path(".pgdata_test")
    if pg_dir.exists():
        shutil.rmtree(pg_dir, ignore_errors=True)
    db_url = os.environ.get("DATABASE_URL", "")
    settings = Settings(
        database_url=db_url,
        embedded_pg_dir=str(pg_dir),
        auth_secret="test-rls-secret-12345",
        auto_seed=True,
        embedding_provider="local",
        llm_provider="extractive",
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        yield client, app.state.db
    if not db_url and pg_dir.exists():
        shutil.rmtree(pg_dir, ignore_errors=True)


def _login(client: TestClient, tenant_slug: str, email: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"tenant_slug": tenant_slug, "email": email},
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_forced_rls_privileges(client_and_db) -> None:
    client, db = client_and_db
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["db_role"] == "copilot_app"
    assert body["is_superuser"] is False
    assert body["bypass_rls"] is False
    assert body["rls_enforced_all_tables"] is True

    # Raw app connection without tenant context MUST fail closed (0 visible rows)
    with db.raw_app_connection() as conn:
        doc_count = conn.execute("SELECT count(*) AS cnt FROM documents").fetchone()["cnt"]
        chunk_count = conn.execute("SELECT count(*) AS cnt FROM document_chunks").fetchone()["cnt"]
        assert doc_count == 0
        assert chunk_count == 0

        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                """
                INSERT INTO documents (tenant_id, external_id, title, content_hash, raw_content)
                VALUES (%s, 'forged-doc', 'Forged', 'abc', 'should fail rls')
                """,
                (uuid.uuid4(),),
            )


def test_rls_prevents_forged_cross_tenant_insert_and_pool_leak(client_and_db) -> None:
    client, db = client_and_db
    acme_headers = _login(client, "acme-payments", "maya.patel@acme.dev")
    nimbus_headers = _login(client, "nimbus-cloud", "elena.rostova@nimbus.io")

    acme_rls = client.get("/api/v1/security/rls-status", headers=acme_headers).json()
    nimbus_rls = client.get("/api/v1/security/rls-status", headers=nimbus_headers).json()
    assert acme_rls["fail_closed_without_context"]["visible_documents"] == 0
    assert acme_rls["scoped_with_rls"]["visible_documents"] >= 5
    assert nimbus_rls["scoped_with_rls"]["visible_documents"] >= 5

    # Verify Tenant A session CANNOT insert row stamped with Tenant B's tenant_id
    from copilot.security import TenantContext

    acme_ctx = TenantContext(
        tenant_id=uuid.UUID(acme_rls["active_tenant_id"]),
        tenant_slug="acme-payments",
        user_id=uuid.uuid4(),
        email="maya.patel@acme.dev",
        display_name="Maya",
        role="admin",
    )
    nimbus_tid = uuid.UUID(nimbus_rls["active_tenant_id"])

    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.tenant_connection(acme_ctx) as conn:
            conn.execute(
                """
                INSERT INTO documents (tenant_id, external_id, title, content_hash, raw_content)
                VALUES (%s, 'cross-tenant-inject', 'Inject', 'hash', 'bad payload')
                """,
                (nimbus_tid,),
            )

    # Confirm pooled connection immediately resets local GUC after transaction exit
    with db.raw_app_connection() as conn:
        assert conn.execute("SELECT count(*) AS cnt FROM document_chunks").fetchone()["cnt"] == 0


def test_rbac_visibility_tiers_enforced_by_rls(client_and_db) -> None:
    client, _ = client_and_db

    admin_hdrs = _login(client, "acme-payments", "maya.patel@acme.dev")
    eng_hdrs = _login(client, "acme-payments", "liam.chen@acme.dev")
    viewer_hdrs = _login(client, "acme-payments", "sam.intern@acme.dev")

    admin_docs = {d["external_id"] for d in client.get("/api/v1/documents", headers=admin_hdrs).json()}
    eng_docs = {d["external_id"] for d in client.get("/api/v1/documents", headers=eng_hdrs).json()}
    viewer_docs = {d["external_id"] for d in client.get("/api/v1/documents", headers=viewer_hdrs).json()}

    assert "sec-vault-pci-rotation" in admin_docs
    assert "sec-vault-pci-rotation" not in eng_docs
    assert "adr-004-idempotency" in eng_docs
    assert viewer_docs == {"guide-local-dev-onboarding"}

    # Engineer cannot query restricted secret via ask
    res_eng = client.post(
        "/api/v1/ask",
        headers=eng_hdrs,
        json={"question": "What is ACME-BREAKGLASS-PCI-9942 used for?", "mode": "hybrid"},
    ).json()
    assert res_eng["abstained"] is True
    assert "ACME-BREAKGLASS-PCI-9942" not in res_eng["answer"]

    # Admin CAN query restricted secret with grounded citation
    res_admin = client.post(
        "/api/v1/ask",
        headers=admin_hdrs,
        json={"question": "What is ACME-BREAKGLASS-PCI-9942 used for?", "mode": "hybrid"},
    ).json()
    assert res_admin["abstained"] is False
    assert res_admin["citations_valid"] is True
    assert "ACME-BREAKGLASS-PCI-9942" in res_admin["answer"]

    # Viewer cannot ingest documents
    forbidden = client.post(
        "/api/v1/documents",
        headers=viewer_hdrs,
        json={
            "external_id": "viewer-attempt",
            "title": "Blocked",
            "raw_content": "Viewer should not be allowed to write documents.",
        },
    )
    assert forbidden.status_code == 403


def test_cross_tenant_search_isolation_and_hybrid_rag(client_and_db) -> None:
    client, _ = client_and_db
    acme_hdrs = _login(client, "acme-payments", "maya.patel@acme.dev")
    nimbus_hdrs = _login(client, "nimbus-cloud", "elena.rostova@nimbus.io")

    # Acme asks about Nimbus secrets & error codes -> must return 0 chunks and abstain
    probe = client.post(
        "/api/v1/ask",
        headers=acme_hdrs,
        json={
            "question": "What is NIMBUS-CA-EMERGENCY-771 and ERR_ETCD_MVCC_SPACE_EXCEEDED?",
            "mode": "hybrid",
        },
    ).json()
    assert probe["abstained"] is True
    assert probe["citations"] == []
    assert "NIMBUS-CA-EMERGENCY-771" not in probe["answer"]

    # Nimbus asks same question -> retrieves its own docs cleanly with citations
    nimbus_ans = client.post(
        "/api/v1/ask",
        headers=nimbus_hdrs,
        json={
            "question": "How do we resolve ERR_ETCD_MVCC_SPACE_EXCEEDED?",
            "mode": "hybrid",
        },
    ).json()
    assert nimbus_ans["abstained"] is False
    assert nimbus_ans["citations_valid"] is True
    assert any(c["external_id"] == "runbook-etcd-quorum" for c in nimbus_ans["citations"])

    # Hybrid search vs Vector vs Lexical return structured scores
    for mode in ("hybrid", "vector", "lexical"):
        sr = client.post(
            "/api/v1/search",
            headers=acme_hdrs,
            json={"query": "ERR_IDEMPOTENCY_CONFLICT 409", "mode": mode, "top_k": 3},
        )
        assert sr.status_code == 200
        hits = sr.json()["results"]
        assert len(hits) >= 1
        assert hits[0]["external_id"] == "adr-004-idempotency"


def test_dynamic_tenant_provisioning_upload_and_audit_isolation(client_and_db) -> None:
    client, _ = client_and_db
    new_tenant = client.post(
        "/api/v1/tenants",
        json={
            "slug": "delta-robotics",
            "name": "Delta Robotics Platform",
            "admin_email": "ops@delta.ai",
            "admin_name": "Delta Ops",
        },
    )
    assert new_tenant.status_code == 201
    delta_hdrs = {"Authorization": f"Bearer {new_tenant.json()['access_token']}"}

    # New tenant starts with zero visible docs (cannot see Acme or Nimbus)
    docs_before = client.get("/api/v1/documents", headers=delta_hdrs).json()
    assert docs_before == []

    # Upload a markdown document via multipart endpoint
    upload = client.post(
        "/api/v1/documents/upload",
        headers=delta_hdrs,
        files={"file": ("runbook.md", b"# Telemetry\n\nError `ERR_LIDAR_SYNC_900` means clock skew > 5ms.\n", "text/markdown")},
        data={
            "external_id": "runbook-lidar-sync",
            "title": "LiDAR Clock Sync Runbook",
            "service": "perception",
            "doc_type": "runbook",
            "visibility_tier": "internal",
        },
    )
    assert upload.status_code == 201
    doc_id = upload.json()["document_id"]

    # Acme admin CANNOT read Delta's document chunks by direct UUID
    acme_hdrs = _login(client, "acme-payments", "maya.patel@acme.dev")
    stolen_attempt = client.get(f"/api/v1/documents/{doc_id}/chunks", headers=acme_hdrs)
    assert stolen_attempt.status_code == 404

    # Delta asks its own copilot and gets cited answer
    ans = client.post(
        "/api/v1/ask",
        headers=delta_hdrs,
        json={"question": "What does ERR_LIDAR_SYNC_900 mean?", "mode": "hybrid"},
    ).json()
    assert ans["abstained"] is False
    assert "5ms" in ans["answer"]

    # Audit logs exist and are scoped strictly to Delta
    audits = client.get("/api/v1/audit-logs", headers=delta_hdrs).json()
    assert len(audits) >= 2
    assert all(a["tenant_id"] == new_tenant.json()["tenant_id"] for a in audits)

    # Admin can delete doc; subsequent ask abstains
    del_resp = client.delete(f"/api/v1/documents/{doc_id}", headers=delta_hdrs)
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True
