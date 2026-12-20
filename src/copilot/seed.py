"""Explicit CLI/test seed loader with per-user hashed passwords (never auto-runs in prod)."""

from __future__ import annotations

import json
import os
import secrets
import uuid
from dataclasses import dataclass
from pathlib import Path

from copilot.config import get_settings
from copilot.db import DatabaseManager
from copilot.embeddings import create_embedder
from copilot.ingestion import IngestionService
from copilot.schemas import DocumentIngestRequest
from copilot.security import TenantContext, UserRole, VisibilityTier, hash_password

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SEED_DOCS_DIR = PROJECT_ROOT / "data" / "seed_docs"


@dataclass(frozen=True)
class SeedUser:
    email: str
    display_name: str
    role: UserRole


@dataclass(frozen=True)
class SeedTenant:
    slug: str
    name: str
    plan: str
    users: tuple[SeedUser, ...]


SEED_TENANTS: tuple[SeedTenant, ...] = (
    SeedTenant(
        slug="acme-payments",
        name="Acme Payments Engineering",
        plan="enterprise",
        users=(
            SeedUser("maya.patel@acme.dev", "Maya Patel (Principal SRE)", "admin"),
            SeedUser("liam.chen@acme.dev", "Liam Chen (Staff Engineer)", "engineer"),
            SeedUser("sam.intern@acme.dev", "Sam Rivera (Onboarding Viewer)", "viewer"),
        ),
    ),
    SeedTenant(
        slug="nimbus-cloud",
        name="Nimbus Cloud Control Plane",
        plan="enterprise",
        users=(
            SeedUser("elena.rostova@nimbus.io", "Elena Rostova (VP Infra)", "admin"),
            SeedUser("devon.brooks@nimbus.io", "Devon Brooks (Control Plane Eng)", "engineer"),
            SeedUser("alex.guest@nimbus.io", "Alex Kim (Partner Viewer)", "viewer"),
        ),
    ),
)


def seed_tenants_and_docs(
    db: DatabaseManager,
    ingestion: IngestionService,
    docs_dir: Path = SEED_DOCS_DIR,
    passwords_by_email: dict[str, str] | None = None,
) -> dict[str, dict[str, object]]:
    """Create sample tenants/users with hashed passwords and ingest seed docs via RLS."""
    summary: dict[str, dict[str, object]] = {}
    generated_credentials: dict[str, str] = {}

    for tenant_spec in SEED_TENANTS:
        with db.admin_connection() as conn:
            row = conn.execute(
                "SELECT id FROM tenants WHERE slug = %s",
                (tenant_spec.slug,),
            ).fetchone()
            if row is None:
                tenant_id = uuid.uuid4()
                conn.execute(
                    "INSERT INTO tenants (id, slug, name, plan) VALUES (%s, %s, %s, %s)",
                    (tenant_id, tenant_spec.slug, tenant_spec.name, tenant_spec.plan),
                )
            else:
                tenant_id = row["id"]

            admin_ctx: TenantContext | None = None
            for user_spec in tenant_spec.users:
                urow = conn.execute(
                    "SELECT id FROM users WHERE tenant_id = %s AND email = %s",
                    (tenant_id, user_spec.email),
                ).fetchone()
                if urow is None:
                    raw_pw = (
                        passwords_by_email[user_spec.email]
                        if passwords_by_email and user_spec.email in passwords_by_email
                        else secrets.token_urlsafe(16)
                    )
                    generated_credentials[f"{tenant_spec.slug}/{user_spec.email}"] = raw_pw
                    pw_hash = hash_password(raw_pw)
                    user_id = uuid.uuid4()
                    conn.execute(
                        """
                        INSERT INTO users (id, tenant_id, email, display_name, role, password_hash)
                        VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        (
                            user_id,
                            tenant_id,
                            user_spec.email,
                            user_spec.display_name,
                            user_spec.role,
                            pw_hash,
                        ),
                    )
                else:
                    user_id = urow["id"]
                    if passwords_by_email and user_spec.email in passwords_by_email:
                        conn.execute(
                            "UPDATE users SET password_hash = %s WHERE id = %s",
                            (hash_password(passwords_by_email[user_spec.email]), user_id),
                        )

                if user_spec.role == "admin" and admin_ctx is None:
                    admin_ctx = TenantContext(
                        tenant_id=tenant_id,
                        tenant_slug=tenant_spec.slug,
                        user_id=user_id,
                        email=user_spec.email,
                        display_name=user_spec.display_name,
                        role="admin",
                    )
            conn.commit()

        if admin_ctx is None:
            raise RuntimeError(f"Missing admin user for seeded tenant '{tenant_spec.slug}'")
        manifest_path = docs_dir / tenant_spec.slug / "manifest.json"
        ingested_count = 0
        if manifest_path.exists():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            for item in manifest:
                doc_path = docs_dir / tenant_spec.slug / item["filename"]
                raw = doc_path.read_text(encoding="utf-8")
                tier: VisibilityTier = item.get("visibility_tier", "internal")
                req = DocumentIngestRequest(
                    external_id=item["external_id"],
                    title=item["title"],
                    service=item["service"],
                    doc_type=item["doc_type"],
                    visibility_tier=tier,
                    source_uri=f"seed://{tenant_spec.slug}/{item['filename']}",
                    raw_content=raw,
                    metadata=item.get("metadata", {}),
                )
                ingestion.ingest_document(admin_ctx, req)
                ingested_count += 1

        summary[tenant_spec.slug] = {
            "tenant_id": str(tenant_id),
            "docs_processed": ingested_count,
        }

    if generated_credentials:
        summary["_generated_credentials"] = generated_credentials
    return summary


def main() -> int:
    """Explicitly seed local demo corpus when invoked directly (`python -m copilot.seed`)."""
    settings = get_settings()
    db = DatabaseManager(settings)
    db.start()
    try:
        embedder = create_embedder(settings)
        ingestion = IngestionService(db=db, embedder=embedder, settings=settings)
        env_pw = os.environ.get("DEMO_SEED_PASSWORD")
        pw_map = (
            {u.email: env_pw for t in SEED_TENANTS for u in t.users} if env_pw else None
        )
        result = seed_tenants_and_docs(db=db, ingestion=ingestion, passwords_by_email=pw_map)
        print("Seeded tenants and docs:")
        for slug, info in result.items():
            if slug == "_generated_credentials":
                print("\nGenerated one-time dev credentials:")
                for acct, pw in info.items():  # type: ignore[union-attr]
                    print(f"  {acct} -> password: {pw}")
            else:
                print(f"  {slug}: {info}")
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
