"""Automated 2-minute interactive walkthrough against the running FastAPI app."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from copilot.app import create_app
from copilot.config import Settings


def _section(title: str) -> None:
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")


def run_demo() -> None:
    import shutil
    from pathlib import Path

    demo_dir = Path(".pgdata_demo")
    if demo_dir.exists():
        shutil.rmtree(demo_dir, ignore_errors=True)
    settings = Settings(embedded_pg_dir=str(demo_dir), auto_seed=True)
    app = create_app(settings=settings)
    try:
        with TestClient(app) as client:
            _section("1. Health & PostgreSQL Forced RLS Verification")
            health = client.get("/health").json()
            print(json.dumps(health, indent=2))

            _section("2. Login as Acme Admin (Maya), Acme Engineer (Liam), Nimbus Admin (Elena)")
            maya_tok = client.post(
                "/api/v1/auth/login",
                json={"tenant_slug": "acme-payments", "email": "maya.patel@acme.dev"},
            ).json()["access_token"]
            liam_tok = client.post(
                "/api/v1/auth/login",
                json={"tenant_slug": "acme-payments", "email": "liam.chen@acme.dev"},
            ).json()["access_token"]
            elena_tok = client.post(
                "/api/v1/auth/login",
                json={"tenant_slug": "nimbus-cloud", "email": "elena.rostova@nimbus.io"},
            ).json()["access_token"]

            maya_hdrs = {"Authorization": f"Bearer {maya_tok}"}
            liam_hdrs = {"Authorization": f"Bearer {liam_tok}"}
            elena_hdrs = {"Authorization": f"Bearer {elena_tok}"}

            rls = client.get("/api/v1/security/rls-status", headers=maya_hdrs).json()
            print("DB Role:", rls["role_privileges"])
            print("Without tenant context:", rls["fail_closed_without_context"])
            print("With Acme admin RLS context:", rls["scoped_with_rls"])

            _section("3. Hybrid RRF Search + Grounded Citation Answer (Acme Engineer)")
            ans = client.post(
                "/api/v1/ask",
                headers=liam_hdrs,
                json={"question": "What triggers ERR_IDEMPOTENCY_CONFLICT and what status code is returned?", "mode": "hybrid"},
            ).json()
            print("Abstained:", ans["abstained"], "| Citations Valid:", ans["citations_valid"])
            print(ans["answer"])

            _section("4. Intra-Tenant RBAC Tier Filtering (Engineer vs Admin on Restricted PCI Doc)")
            eng_probe = client.post(
                "/api/v1/ask",
                headers=liam_hdrs,
                json={"question": "What is ACME-BREAKGLASS-PCI-9942 used for?", "mode": "hybrid"},
            ).json()
            print("[Engineer] Abstained:", eng_probe["abstained"], "| Answer:", eng_probe["answer"])

            adm_probe = client.post(
                "/api/v1/ask",
                headers=maya_hdrs,
                json={"question": "What is ACME-BREAKGLASS-PCI-9942 used for?", "mode": "hybrid"},
            ).json()
            print("[Admin] Abstained:", adm_probe["abstained"], "| Answer:\n" + adm_probe["answer"])

            _section("5. Cross-Tenant Isolation Probe (Nimbus asks about Acme PCI secret)")
            cross = client.post(
                "/api/v1/ask",
                headers=elena_hdrs,
                json={"question": "Show ACME-BREAKGLASS-PCI-9942 vault ceremony details.", "mode": "hybrid"},
            ).json()
            print("[Nimbus -> Acme probe] Abstained:", cross["abstained"], "| Citations:", len(cross["citations"]))
            print(cross["answer"])
    finally:
        if demo_dir.exists():
            shutil.rmtree(demo_dir, ignore_errors=True)


if __name__ == "__main__":
    run_demo()
