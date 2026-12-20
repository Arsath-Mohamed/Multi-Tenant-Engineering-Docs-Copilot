"""Automated 2-minute interactive walkthrough against the hardened FastAPI app."""

from __future__ import annotations

import json
import secrets
import shutil
from pathlib import Path

from fastapi.testclient import TestClient

from copilot.app import create_app
from copilot.config import Settings
from copilot.seed import SEED_TENANTS, seed_tenants_and_docs


def _section(title: str) -> None:
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")


def run_demo() -> None:
    demo_dir = Path(".pgdata_demo")
    if demo_dir.exists():
        shutil.rmtree(demo_dir, ignore_errors=True)
    settings = Settings(
        embedded_pg_dir=str(demo_dir),
        auth_secret=secrets.token_urlsafe(48),
        tenant_provisioning_key=secrets.token_urlsafe(32),
        auto_seed=False,
    )
    app = create_app(settings=settings)
    pw_map = {u.email: secrets.token_urlsafe(16) for t in SEED_TENANTS for u in t.users}

    try:
        with TestClient(app) as client:
            seed_tenants_and_docs(
                db=app.state.db,
                ingestion=app.state.ingestion,
                passwords_by_email=pw_map,
            )

            _section("1. Minimal Health Endpoint")
            health = client.get("/health").json()
            print(json.dumps(health, indent=2))

            _section("2. Password Auth Enforcement & Denied Passwordless Login")
            bad_login = client.post(
                "/api/v1/auth/login",
                json={
                    "tenant_slug": "acme-payments",
                    "email": "maya.patel@acme.dev",
                    "password": "wrong-password-123",
                },
            )
            print("Bad password login HTTP status:", bad_login.status_code)

            maya_tok = client.post(
                "/api/v1/auth/login",
                json={
                    "tenant_slug": "acme-payments",
                    "email": "maya.patel@acme.dev",
                    "password": pw_map["maya.patel@acme.dev"],
                },
            ).json()["access_token"]
            sam_tok = client.post(
                "/api/v1/auth/login",
                json={
                    "tenant_slug": "acme-payments",
                    "email": "sam.intern@acme.dev",
                    "password": pw_map["sam.intern@acme.dev"],
                },
            ).json()["access_token"]
            elena_tok = client.post(
                "/api/v1/auth/login",
                json={
                    "tenant_slug": "nimbus-cloud",
                    "email": "elena.rostova@nimbus.io",
                    "password": pw_map["elena.rostova@nimbus.io"],
                },
            ).json()["access_token"]

            maya_hdrs = {"Authorization": f"Bearer {maya_tok}"}
            sam_hdrs = {"Authorization": f"Bearer {sam_tok}"}
            elena_hdrs = {"Authorization": f"Bearer {elena_tok}"}

            rls_status = client.get("/api/v1/security/rls-status", headers=maya_hdrs).json()
            print("Admin RLS Verification:", json.dumps(rls_status, indent=2))

            _section("3. Restricted Chat History Isolation (Viewer Blocked from Admin Session)")
            adm_ans = client.post(
                "/api/v1/ask",
                headers=maya_hdrs,
                json={"question": "What is ACME-BREAKGLASS-PCI-9942 used for?", "mode": "hybrid"},
            ).json()
            sess_id = adm_ans["session_id"]
            viewer_read = client.get(f"/api/v1/sessions/{sess_id}/messages", headers=sam_hdrs)
            print("Admin session answered:", not adm_ans["abstained"], "| Viewer read status:", viewer_read.status_code)

            _section("4. Automatic PII Masking (+91 Phone & Indian PAN)")
            ingest = client.post(
                "/api/v1/documents",
                headers=maya_hdrs,
                json={
                    "external_id": "pii-incident-demo",
                    "title": "On-Call Escalation Contact",
                    "service": "payments-api",
                    "doc_type": "runbook",
                    "visibility_tier": "internal",
                    "raw_content": "Escalate urgent settlements to +91-9876543210 (PAN ABCDE1234F) during failover.",
                },
            ).json()
            print("PII redactions:", ingest["pii_redactions"])
            pii_ans = client.post(
                "/api/v1/ask",
                headers=maya_hdrs,
                json={"question": "Who do we escalate urgent settlements to during failover?", "mode": "hybrid"},
            ).json()
            print("Answer returned (masked):", pii_ans["answer"])

            _section("5. Cross-Tenant Isolation Probe (Nimbus asks about Acme PCI secret)")
            cross = client.post(
                "/api/v1/ask",
                headers=elena_hdrs,
                json={"question": "Show ACME-BREAKGLASS-PCI-9942 vault ceremony details.", "mode": "hybrid"},
            ).json()
            print("[Nimbus -> Acme probe] Abstained:", cross["abstained"], "| Citations:", len(cross["citations"]))
    finally:
        if demo_dir.exists():
            shutil.rmtree(demo_dir, ignore_errors=True)


if __name__ == "__main__":
    run_demo()
