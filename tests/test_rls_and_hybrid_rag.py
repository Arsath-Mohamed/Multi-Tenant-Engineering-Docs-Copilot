"""Integration tests proving auth hardening, chat RLS, immutable audit logs, PII masking, and hybrid RAG."""

from __future__ import annotations

import os
import secrets
import shutil
import statistics
import time
import uuid
from pathlib import Path

import psycopg
import pytest
from fastapi.testclient import TestClient

from copilot.app import create_app
from copilot.config import Settings
from copilot.seed import SEED_TENANTS, seed_tenants_and_docs

_TEST_PROVISIONING_KEY = "prov-" + secrets.token_urlsafe(24)
_TEST_PASSWORDS = {
    u.email: f"Pass-{u.role}-{secrets.token_hex(6)}!"
    for t in SEED_TENANTS
    for u in t.users
}


@pytest.fixture(scope="module")
def client_and_db():
    """Spin up an isolated Postgres + pgvector instance (CI DATABASE_URL or embedded Postgres)."""
    pg_dir = Path(".pgdata_test")
    if pg_dir.exists():
        shutil.rmtree(pg_dir, ignore_errors=True)
    db_url = os.environ.get("DATABASE_URL", "")
    settings = Settings(
        database_url=db_url,
        embedded_pg_dir=str(pg_dir),
        auth_secret="test-rls-secret-" + secrets.token_urlsafe(32),
        tenant_provisioning_key=_TEST_PROVISIONING_KEY,
        auto_seed=False,
        embedding_provider="local",
        llm_provider="extractive",
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        # Confirm auto_seed=False creates zero demo accounts on startup
        with app.state.db.admin_connection() as conn:
            assert conn.execute("SELECT count(*) AS cnt FROM tenants").fetchone()["cnt"] == 0
            assert conn.execute("SELECT count(*) AS cnt FROM users").fetchone()["cnt"] == 0

        seed_tenants_and_docs(
            db=app.state.db,
            ingestion=app.state.ingestion,
            passwords_by_email=_TEST_PASSWORDS,
        )
        yield client, app.state.db
    if not db_url and pg_dir.exists():
        shutil.rmtree(pg_dir, ignore_errors=True)


def _login(client: TestClient, tenant_slug: str, email: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "tenant_slug": tenant_slug,
            "email": email,
            "password": _TEST_PASSWORDS[email],
        },
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_auth_requires_password_and_disables_user_enumeration(client_and_db) -> None:
    client, _ = client_and_db

    # Public tenant/user/role enumeration endpoint must NOT exist
    enum_resp = client.get("/api/v1/auth/tenants")
    assert enum_resp.status_code == 404

    # Passwordless login rejected with 422
    no_pw = client.post(
        "/api/v1/auth/login",
        json={"tenant_slug": "acme-payments", "email": "maya.patel@acme.dev"},
    )
    assert no_pw.status_code == 422

    # Wrong password rejected with 401
    bad_pw = client.post(
        "/api/v1/auth/login",
        json={
            "tenant_slug": "acme-payments",
            "email": "maya.patel@acme.dev",
            "password": "not-the-real-password",
        },
    )
    assert bad_pw.status_code == 401

    # Unauthenticated tenant creation rejected
    unauth_create = client.post(
        "/api/v1/tenants",
        json={
            "slug": "rogue-co",
            "name": "Rogue",
            "admin_email": "rogue@rogue.io",
            "admin_password": "StrongPassword123!",
        },
    )
    assert unauth_create.status_code == 401

    wrong_key = client.post(
        "/api/v1/tenants",
        headers={"X-Provisioning-Key": "wrong-key-0000000000"},
        json={
            "slug": "rogue-co",
            "name": "Rogue",
            "admin_email": "rogue@rogue.io",
            "admin_password": "StrongPassword123!",
        },
    )
    assert wrong_key.status_code == 401


def test_login_timing_parity_and_rate_limit_lockout(client_and_db) -> None:
    client, _ = client_and_db

    # Known email + wrong password vs unknown email must both execute full PBKDF2 work
    known_times = []
    unknown_times = []
    for idx in range(3):
        t0 = time.perf_counter()
        r_known = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_slug": "acme-payments",
                "email": "maya.patel@acme.dev",
                "password": f"wrong-pass-{idx}",
            },
        )
        known_times.append((time.perf_counter() - t0) * 1000.0)
        assert r_known.status_code == 401

        t1 = time.perf_counter()
        r_unknown = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_slug": "acme-payments",
                "email": f"does-not-exist-{idx}@acme.dev",
                "password": f"wrong-pass-{idx}",
            },
        )
        unknown_times.append((time.perf_counter() - t1) * 1000.0)
        assert r_unknown.status_code == 401

    med_known = statistics.median(known_times)
    med_unknown = statistics.median(unknown_times)
    ratio = max(med_known, med_unknown) / max(1.0, min(med_known, med_unknown))
    assert min(med_known, med_unknown) >= 40.0
    assert ratio < 1.8

    # 5 failed attempts lock out subsequent logins with 429 Too Many Requests + Retry-After
    for idx in range(5):
        resp = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_slug": "acme-payments",
                "email": "liam.chen@acme.dev",
                "password": f"brute-force-{idx}",
            },
        )
        assert resp.status_code == 401

    blocked = client.post(
        "/api/v1/auth/login",
        json={
            "tenant_slug": "acme-payments",
            "email": "liam.chen@acme.dev",
            "password": _TEST_PASSWORDS["liam.chen@acme.dev"],
        },
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 1

    # Clear limiter state so subsequent tests can log in normally
    client.app.state.login_limiter._account_failures.clear()
    client.app.state.login_limiter._ip_failures.clear()
    client.app.state.login_limiter._locked_until.clear()


def test_upload_and_ingest_rejects_oversized_documents_413(client_and_db) -> None:
    client, _ = client_and_db
    admin_hdrs = _login(client, "acme-payments", "maya.patel@acme.dev")

    oversized_json = client.post(
        "/api/v1/documents",
        headers=admin_hdrs,
        json={
            "external_id": "too-large-json",
            "title": "Oversized JSON Doc",
            "raw_content": "X" * (1_048_576 + 512),
        },
    )
    assert oversized_json.status_code == 413

    six_mb_payload = b"Y" * (6 * 1024 * 1024)
    oversized_upload = client.post(
        "/api/v1/documents/upload",
        headers=admin_hdrs,
        files={"file": ("huge.md", six_mb_payload, "text/markdown")},
        data={
            "external_id": "too-large-upload",
            "title": "6MB Upload",
            "service": "platform",
            "doc_type": "runbook",
            "visibility_tier": "internal",
        },
    )
    assert oversized_upload.status_code == 413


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

    with db.raw_app_connection() as conn:
        assert conn.execute("SELECT count(*) AS cnt FROM documents").fetchone()["cnt"] == 0
        assert conn.execute("SELECT count(*) AS cnt FROM document_chunks").fetchone()["cnt"] == 0
        assert conn.execute("SELECT count(*) AS cnt FROM chat_messages").fetchone()["cnt"] == 0

        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                """
                INSERT INTO documents (tenant_id, external_id, title, content_hash, raw_content)
                VALUES (%s, 'forged-doc', 'Forged', 'abc', 'should fail rls')
                """,
                (uuid.uuid4(),),
            )


def test_chat_history_blocks_viewer_from_admin_restricted_answers(client_and_db) -> None:
    client, db = client_and_db
    admin_hdrs = _login(client, "acme-payments", "maya.patel@acme.dev")
    viewer_hdrs = _login(client, "acme-payments", "sam.intern@acme.dev")
    eng_hdrs = _login(client, "acme-payments", "liam.chen@acme.dev")

    # Admin asks a restricted question; answer contains ACME-BREAKGLASS-PCI-9942
    adm_ans = client.post(
        "/api/v1/ask",
        headers=admin_hdrs,
        json={"question": "What is ACME-BREAKGLASS-PCI-9942 used for?", "mode": "hybrid"},
    ).json()
    assert adm_ans["abstained"] is False
    assert "ACME-BREAKGLASS-PCI-9942" in adm_ans["answer"]
    admin_session_id = adm_ans["session_id"]

    # Viewer and Engineer CANNOT list admin's session or read its messages via API
    assert all(
        s["id"] != admin_session_id
        for s in client.get("/api/v1/sessions", headers=viewer_hdrs).json()
    )
    assert all(
        s["id"] != admin_session_id
        for s in client.get("/api/v1/sessions", headers=eng_hdrs).json()
    )
    assert client.get(f"/api/v1/sessions/{admin_session_id}/messages", headers=viewer_hdrs).status_code == 404
    assert client.get(f"/api/v1/sessions/{admin_session_id}/messages", headers=eng_hdrs).status_code == 404

    # Even at direct SQL level under viewer's tenant_connection, chat_messages returns 0 rows
    viewer_me = client.get("/api/v1/auth/me", headers=viewer_hdrs).json()
    from copilot.security import TenantContext

    viewer_ctx = TenantContext(
        tenant_id=uuid.UUID(viewer_me["tenant_id"]),
        tenant_slug=viewer_me["tenant_slug"],
        user_id=uuid.UUID(viewer_me["user_id"]),
        email=viewer_me["email"],
        display_name=viewer_me["display_name"],
        role="viewer",
    )
    with db.tenant_connection(viewer_ctx) as conn:
        rows = conn.execute(
            "SELECT content FROM chat_messages WHERE session_id = %s",
            (uuid.UUID(admin_session_id),),
        ).fetchall()
        assert rows == []


def test_audit_log_is_strictly_immutable_even_for_company_admin(client_and_db) -> None:
    client, db = client_and_db
    admin_hdrs = _login(client, "acme-payments", "maya.patel@acme.dev")
    me = client.get("/api/v1/auth/me", headers=admin_hdrs).json()

    # Trigger an audit event
    client.post(
        "/api/v1/ask",
        headers=admin_hdrs,
        json={"question": "What triggers ERR_IDEMPOTENCY_CONFLICT?", "mode": "hybrid"},
    )
    logs = client.get("/api/v1/audit-logs", headers=admin_hdrs).json()
    assert len(logs) >= 1
    target_id = uuid.UUID(logs[0]["id"])

    from copilot.security import TenantContext

    admin_ctx = TenantContext(
        tenant_id=uuid.UUID(me["tenant_id"]),
        tenant_slug=me["tenant_slug"],
        user_id=uuid.UUID(me["user_id"]),
        email=me["email"],
        display_name=me["display_name"],
        role="admin",
    )

    # Company admin CANNOT UPDATE or DELETE their own audit rows
    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.tenant_connection(admin_ctx) as conn:
        conn.execute(
            "UPDATE audit_logs SET status = 'tampered' WHERE id = %s",
            (target_id,),
        )

    with pytest.raises(psycopg.errors.InsufficientPrivilege), db.tenant_connection(admin_ctx) as conn:
        conn.execute("DELETE FROM audit_logs WHERE id = %s", (target_id,))


def test_pii_masking_end_to_end_on_upload_search_and_ask(client_and_db) -> None:
    client, _ = client_and_db
    admin_hdrs = _login(client, "acme-payments", "maya.patel@acme.dev")

    ingest_resp = client.post(
        "/api/v1/documents",
        headers=admin_hdrs,
        json={
            "external_id": "runbook-escalation-pii",
            "title": "Settlement Escalation Contact",
            "service": "payments-api",
            "doc_type": "runbook",
            "visibility_tier": "internal",
            "raw_content": (
                "# Failover Escalation\n\n"
                "Page backup lead at +91-9876543210 (PAN ABCDE1234F) when settlement queue stalls.\n"
            ),
        },
    )
    assert ingest_resp.status_code == 201
    ingest_body = ingest_resp.json()
    assert ingest_body["pii_redactions"].get("phone", 0) >= 1
    assert ingest_body["pii_redactions"].get("pan", 0) >= 1
    doc_id = ingest_body["document_id"]

    # Stored chunks must be redacted
    chunks_body = client.get(f"/api/v1/documents/{doc_id}/chunks", headers=admin_hdrs).json()
    chunk_text = " ".join(c["content"] for c in chunks_body["chunks"])
    assert "+91-9876543210" not in chunk_text
    assert "9876543210" not in chunk_text
    assert "ABCDE1234F" not in chunk_text
    assert "[REDACTED_PHONE]" in chunk_text
    assert "[REDACTED_PAN]" in chunk_text

    # Ask response must also never expose raw phone or PAN
    ask_body = client.post(
        "/api/v1/ask",
        headers=admin_hdrs,
        json={"question": "Who do we page when settlement queue stalls?", "mode": "hybrid"},
    ).json()
    assert "+91-9876543210" not in ask_body["answer"]
    assert "9876543210" not in ask_body["answer"]
    assert "ABCDE1234F" not in ask_body["answer"]
    assert "[REDACTED_PHONE]" in ask_body["answer"]


def test_rls_prevents_forged_cross_tenant_insert_and_pool_leak(client_and_db) -> None:
    client, db = client_and_db
    acme_headers = _login(client, "acme-payments", "maya.patel@acme.dev")
    nimbus_headers = _login(client, "nimbus-cloud", "elena.rostova@nimbus.io")

    acme_rls = client.get("/api/v1/security/rls-status", headers=acme_headers).json()
    nimbus_rls = client.get("/api/v1/security/rls-status", headers=nimbus_headers).json()
    assert acme_rls["fail_closed_without_context"]["visible_documents"] == 0
    assert acme_rls["scoped_with_rls"]["visible_documents"] >= 5
    assert nimbus_rls["scoped_with_rls"]["visible_documents"] >= 5

    acme_me = client.get("/api/v1/auth/me", headers=acme_headers).json()
    from copilot.security import TenantContext

    acme_ctx = TenantContext(
        tenant_id=uuid.UUID(acme_me["tenant_id"]),
        tenant_slug="acme-payments",
        user_id=uuid.UUID(acme_me["user_id"]),
        email=acme_me["email"],
        display_name=acme_me["display_name"],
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

    res_eng = client.post(
        "/api/v1/ask",
        headers=eng_hdrs,
        json={"question": "What is ACME-BREAKGLASS-PCI-9942 used for?", "mode": "hybrid"},
    ).json()
    assert res_eng["abstained"] is True
    assert "ACME-BREAKGLASS-PCI-9942" not in res_eng["answer"]

    res_admin = client.post(
        "/api/v1/ask",
        headers=admin_hdrs,
        json={"question": "What is ACME-BREAKGLASS-PCI-9942 used for?", "mode": "hybrid"},
    ).json()
    assert res_admin["abstained"] is False
    assert res_admin["citations_valid"] is True
    assert "ACME-BREAKGLASS-PCI-9942" in res_admin["answer"]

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


def test_authenticated_tenant_provisioning_upload_and_user_management(client_and_db) -> None:
    client, _ = client_and_db
    new_tenant = client.post(
        "/api/v1/tenants",
        headers={"X-Provisioning-Key": _TEST_PROVISIONING_KEY},
        json={
            "slug": "delta-robotics",
            "name": "Delta Robotics Platform",
            "admin_email": "ops@delta.ai",
            "admin_name": "Delta Ops",
            "admin_password": "DeltaAdminPassword!99",
        },
    )
    assert new_tenant.status_code == 201
    delta_hdrs = {"Authorization": f"Bearer {new_tenant.json()['access_token']}"}

    # Tenant admin can create a tenant-scoped engineer and verify password login
    new_eng = client.post(
        "/api/v1/users",
        headers=delta_hdrs,
        json={
            "email": "eng@delta.ai",
            "display_name": "Delta Eng",
            "role": "engineer",
            "password": "DeltaEngPass!2026",
        },
    )
    assert new_eng.status_code == 201
    eng_hdrs = {
        "Authorization": "Bearer "
        + client.post(
            "/api/v1/auth/login",
            json={
                "tenant_slug": "delta-robotics",
                "email": "eng@delta.ai",
                "password": "DeltaEngPass!2026",
            },
        ).json()["access_token"]
    }

    assert client.get("/api/v1/documents", headers=delta_hdrs).json() == []

    upload = client.post(
        "/api/v1/documents/upload",
        headers=eng_hdrs,
        files={
            "file": (
                "runbook.md",
                b"# Telemetry\n\nError `ERR_LIDAR_SYNC_900` means clock skew > 5ms.\n",
                "text/markdown",
            )
        },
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

    acme_hdrs = _login(client, "acme-payments", "maya.patel@acme.dev")
    assert client.get(f"/api/v1/documents/{doc_id}/chunks", headers=acme_hdrs).status_code == 404

    ans = client.post(
        "/api/v1/ask",
        headers=eng_hdrs,
        json={"question": "What does ERR_LIDAR_SYNC_900 mean?", "mode": "hybrid"},
    ).json()
    assert ans["abstained"] is False
    assert "5ms" in ans["answer"]

    audits = client.get("/api/v1/audit-logs", headers=delta_hdrs).json()
    assert len(audits) >= 2
    assert all(a["tenant_id"] == new_tenant.json()["tenant_id"] for a in audits)

    del_resp = client.delete(f"/api/v1/documents/{doc_id}", headers=delta_hdrs)
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True
