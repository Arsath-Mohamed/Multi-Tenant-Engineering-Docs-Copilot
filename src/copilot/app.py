"""FastAPI application for Multi-Tenant Engineering Docs Copilot."""

from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from copilot.config import Settings, get_settings, validate_security_settings
from copilot.db import DatabaseManager
from copilot.embeddings import create_embedder
from copilot.ingestion import IngestionService
from copilot.rag import CopilotRAGService
from copilot.retrieval import HybridRetriever
from copilot.schemas import (
    AskRequest,
    AskResponse,
    AuditLogEntry,
    AuthenticatedIdentity,
    CreateTenantRequest,
    CreateUserRequest,
    DocType,
    DocumentIngestRequest,
    DocumentIngestResponse,
    DocumentSummary,
    LoginRequest,
    SearchRequest,
    SearchResponse,
    TokenResponse,
    UserSummary,
)
from copilot.security import (
    LoginRateLimiter,
    TenantContext,
    VisibilityTier,
    create_access_token,
    get_tenant_context,
    hash_password,
    require_provisioning_key,
    require_roles,
    verify_password_constant_work,
)
from copilot.seed import seed_tenants_and_docs

STATIC_DIR = Path(__file__).resolve().parent / "static"
REPORTS_DIR = Path(__file__).resolve().parents[2] / "evals" / "reports"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()
    validate_security_settings(resolved_settings)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        db = DatabaseManager(resolved_settings)
        db.start()
        embedder = create_embedder(resolved_settings)
        ingestion = IngestionService(db=db, embedder=embedder, settings=resolved_settings)
        retriever = HybridRetriever(db=db, embedder=embedder, settings=resolved_settings)
        rag = CopilotRAGService(db=db, retriever=retriever, settings=resolved_settings)

        application.state.settings = resolved_settings
        application.state.db = db
        application.state.embedder = embedder
        application.state.ingestion = ingestion
        application.state.retriever = retriever
        application.state.rag = rag
        application.state.login_limiter = LoginRateLimiter(
            max_attempts=resolved_settings.login_max_attempts,
            ip_max_attempts=resolved_settings.login_ip_max_attempts,
            window_seconds=resolved_settings.login_window_seconds,
            lockout_seconds=resolved_settings.login_lockout_seconds,
        )

        if resolved_settings.auto_seed:
            seed_tenants_and_docs(db=db, ingestion=ingestion)

        try:
            yield
        finally:
            db.close()

    application = FastAPI(
        title=resolved_settings.app_name,
        version="0.2.0",
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings

    if STATIC_DIR.exists():
        application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @application.get("/", include_in_schema=False)
    def serve_ui():
        index_path = STATIC_DIR / "index.html"
        if index_path.exists():
            return FileResponse(str(index_path))
        return {"message": resolved_settings.app_name, "docs_url": "/docs"}

    @application.get("/health")
    def health(request: Request) -> dict[str, object]:
        db: DatabaseManager = request.app.state.db
        rls_info = db.verify_rls_role()
        role = rls_info.get("role", {})
        tables = rls_info.get("tables", [])
        all_rls_forced = bool(tables) and all(
            t["relrowsecurity"] and t["relforcerowsecurity"] for t in tables
        )
        return {
            "status": "ok",
            "app": resolved_settings.app_name,
            "db_role": role.get("role_name"),
            "is_superuser": role.get("is_superuser"),
            "bypass_rls": role.get("bypass_rls"),
            "rls_enforced_all_tables": all_rls_forced,
            "embedding_provider": resolved_settings.embedding_provider,
            "llm_provider": resolved_settings.llm_provider,
        }

    @application.post("/api/v1/auth/login", response_model=TokenResponse)
    def login(payload: LoginRequest, request: Request) -> TokenResponse:
        limiter: LoginRateLimiter = request.app.state.login_limiter
        client_ip = request.client.host if request.client else "unknown"
        retry_after = limiter.check_allowed(client_ip, payload.tenant_slug, payload.email)
        if retry_after is not None:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )

        db: DatabaseManager = request.app.state.db
        with db.admin_connection() as conn:
            row = conn.execute(
                """
                SELECT u.id AS user_id, u.email, u.display_name, u.role, u.password_hash,
                       t.id AS tenant_id, t.slug AS tenant_slug, t.name AS tenant_name
                FROM users u
                JOIN tenants t ON t.id = u.tenant_id
                WHERE t.slug = %s AND lower(u.email) = lower(%s)
                """,
                (payload.tenant_slug, payload.email),
            ).fetchone()

        stored_hash = row["password_hash"] if row is not None else None
        if not verify_password_constant_work(payload.password, stored_hash):
            limiter.record_failure(client_ip, payload.tenant_slug, payload.email)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid tenant slug, email, or password",
            )

        limiter.record_success(client_ip, payload.tenant_slug, payload.email)
        assert row is not None

        ctx = TenantContext(
            tenant_id=row["tenant_id"],
            tenant_slug=row["tenant_slug"],
            user_id=row["user_id"],
            email=row["email"],
            display_name=row["display_name"],
            role=row["role"],
        )
        token = create_access_token(
            ctx,
            secret=resolved_settings.auth_secret,
            ttl_seconds=resolved_settings.token_ttl_seconds,
        )
        return TokenResponse(
            access_token=token,
            tenant_id=ctx.tenant_id,
            tenant_slug=ctx.tenant_slug,
            tenant_name=row["tenant_name"],
            user_id=ctx.user_id,
            email=ctx.email,
            display_name=ctx.display_name,
            role=ctx.role,
        )

    @application.get("/api/v1/auth/me", response_model=AuthenticatedIdentity)
    def auth_me(ctx: TenantContext = Depends(get_tenant_context)) -> AuthenticatedIdentity:
        return AuthenticatedIdentity(
            tenant_id=ctx.tenant_id,
            tenant_slug=ctx.tenant_slug,
            user_id=ctx.user_id,
            email=ctx.email,
            display_name=ctx.display_name,
            role=ctx.role,
        )

    @application.post(
        "/api/v1/tenants",
        response_model=TokenResponse,
        status_code=201,
        dependencies=[Depends(require_provisioning_key)],
    )
    def create_tenant(payload: CreateTenantRequest, request: Request) -> TokenResponse:
        """Provision a new isolated tenant workspace (requires X-Provisioning-Key)."""
        db: DatabaseManager = request.app.state.db
        pw_hash = hash_password(payload.admin_password)
        with db.admin_connection() as conn:
            exists = conn.execute(
                "SELECT id FROM tenants WHERE slug = %s",
                (payload.slug,),
            ).fetchone()
            if exists is not None:
                raise HTTPException(status_code=409, detail="Tenant slug already exists")

            tenant_id = uuid.uuid4()
            user_id = uuid.uuid4()
            conn.execute(
                "INSERT INTO tenants (id, slug, name, plan) VALUES (%s, %s, %s, %s)",
                (tenant_id, payload.slug, payload.name, payload.plan),
            )
            conn.execute(
                """
                INSERT INTO users (id, tenant_id, email, display_name, role, password_hash)
                VALUES (%s, %s, %s, %s, 'admin', %s)
                """,
                (user_id, tenant_id, payload.admin_email, payload.admin_name, pw_hash),
            )
            conn.commit()

        ctx = TenantContext(
            tenant_id=tenant_id,
            tenant_slug=payload.slug,
            user_id=user_id,
            email=payload.admin_email,
            display_name=payload.admin_name,
            role="admin",
        )
        token = create_access_token(
            ctx,
            secret=resolved_settings.auth_secret,
            ttl_seconds=resolved_settings.token_ttl_seconds,
        )
        return TokenResponse(
            access_token=token,
            tenant_id=tenant_id,
            tenant_slug=payload.slug,
            tenant_name=payload.name,
            user_id=user_id,
            email=payload.admin_email,
            display_name=payload.admin_name,
            role="admin",
        )

    @application.get("/api/v1/users", response_model=list[UserSummary])
    def list_tenant_users(
        request: Request,
        ctx: TenantContext = Depends(require_roles("admin")),
    ) -> list[UserSummary]:
        db: DatabaseManager = request.app.state.db
        with db.tenant_connection(ctx) as conn:
            rows = conn.execute(
                "SELECT id, email, display_name, role, created_at FROM users ORDER BY email ASC"
            ).fetchall()
            return [UserSummary(**r) for r in rows]

    @application.post("/api/v1/users", response_model=UserSummary, status_code=201)
    def create_tenant_user(
        payload: CreateUserRequest,
        request: Request,
        ctx: TenantContext = Depends(require_roles("admin")),
    ) -> UserSummary:
        db: DatabaseManager = request.app.state.db
        pw_hash = hash_password(payload.password)
        user_id = uuid.uuid4()
        with db.tenant_connection(ctx) as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE tenant_id = %s AND lower(email) = lower(%s)",
                (ctx.tenant_id, payload.email),
            ).fetchone()
            if existing is not None:
                raise HTTPException(status_code=409, detail="User email already exists in tenant")
            row = conn.execute(
                """
                INSERT INTO users (id, tenant_id, email, display_name, role, password_hash)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING id, email, display_name, role, created_at
                """,
                (user_id, ctx.tenant_id, payload.email, payload.display_name, payload.role, pw_hash),
            ).fetchone()
            conn.execute(
                """
                INSERT INTO audit_logs (tenant_id, user_id, user_role, action, resource_type, resource_id, status, details)
                VALUES (%s, %s, %s, 'create_user', 'user', %s, 'created', %s::jsonb)
                """,
                (
                    ctx.tenant_id,
                    ctx.user_id,
                    ctx.role,
                    str(user_id),
                    json.dumps({"role": payload.role}),
                ),
            )
            return UserSummary(**row)

    @application.get("/api/v1/documents", response_model=list[DocumentSummary])
    def list_documents(
        request: Request,
        ctx: TenantContext = Depends(get_tenant_context),
    ) -> list[DocumentSummary]:
        ingestion: IngestionService = request.app.state.ingestion
        rows = ingestion.list_documents(ctx)
        return [DocumentSummary(**r) for r in rows]

    @application.post("/api/v1/documents", response_model=DocumentIngestResponse, status_code=201)
    def ingest_document(
        payload: DocumentIngestRequest,
        request: Request,
        ctx: TenantContext = Depends(require_roles("admin", "engineer")),
    ) -> DocumentIngestResponse:
        if payload.visibility_tier == "restricted" and ctx.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only admin role can ingest restricted visibility documents",
            )
        raw_bytes = len(payload.raw_content.encode("utf-8"))
        if raw_bytes > resolved_settings.max_document_bytes:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"Document size ({raw_bytes} bytes) exceeds limit of "
                    f"{resolved_settings.max_document_bytes} bytes."
                ),
            )
        ingestion: IngestionService = request.app.state.ingestion
        return ingestion.ingest_document(ctx, payload)

    @application.post("/api/v1/documents/upload", response_model=DocumentIngestResponse, status_code=201)
    async def upload_document(
        request: Request,
        file: UploadFile = File(...),
        external_id: str = Form(...),
        title: str = Form(...),
        service: str = Form("platform"),
        doc_type: DocType = Form("runbook"),
        visibility_tier: VisibilityTier = Form("internal"),
        ctx: TenantContext = Depends(require_roles("admin", "engineer")),
    ) -> DocumentIngestResponse:
        if visibility_tier == "restricted" and ctx.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only admin role can ingest restricted visibility documents",
            )
        max_bytes = resolved_settings.max_document_bytes
        chunks_buf = bytearray()
        while True:
            part = await file.read(65536)
            if not part:
                break
            chunks_buf.extend(part)
            if len(chunks_buf) > max_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=f"Uploaded file exceeds maximum allowed size of {max_bytes} bytes.",
                )
        raw_text = bytes(chunks_buf).decode("utf-8", errors="replace")
        ingestion: IngestionService = request.app.state.ingestion
        req = DocumentIngestRequest(
            external_id=external_id,
            title=title,
            service=service,
            doc_type=doc_type,
            visibility_tier=visibility_tier,
            source_uri=f"upload://{file.filename or external_id}",
            raw_content=raw_text,
        )
        return ingestion.ingest_document(ctx, req)

    @application.get("/api/v1/documents/{document_id}/chunks")
    def get_document_chunks(
        document_id: uuid.UUID,
        request: Request,
        ctx: TenantContext = Depends(get_tenant_context),
    ) -> dict[str, object]:
        ingestion: IngestionService = request.app.state.ingestion
        chunks = ingestion.get_document_chunks(ctx, document_id)
        if not chunks:
            raise HTTPException(status_code=404, detail="Document not found or denied by RLS")
        return {"document_id": str(document_id), "chunks": chunks}

    @application.delete("/api/v1/documents/{document_id}")
    def delete_document(
        document_id: uuid.UUID,
        request: Request,
        ctx: TenantContext = Depends(require_roles("admin")),
    ) -> dict[str, object]:
        ingestion: IngestionService = request.app.state.ingestion
        deleted = ingestion.delete_document(ctx, document_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Document not found in tenant")
        return {"deleted": True, "document_id": str(document_id)}

    @application.post("/api/v1/search", response_model=SearchResponse)
    def hybrid_search(
        payload: SearchRequest,
        request: Request,
        ctx: TenantContext = Depends(get_tenant_context),
    ) -> SearchResponse:
        retriever: HybridRetriever = request.app.state.retriever
        results, latency_ms = retriever.search(
            ctx=ctx,
            query=payload.query,
            top_k=payload.top_k,
            mode=payload.mode,
            service=payload.service,
            doc_type=payload.doc_type,
        )
        return SearchResponse(
            query=payload.query,
            mode=payload.mode,
            tenant_id=ctx.tenant_id,
            role=ctx.role,
            latency_ms=latency_ms,
            results=results,
        )

    @application.post("/api/v1/ask", response_model=AskResponse)
    def ask_copilot(
        payload: AskRequest,
        request: Request,
        ctx: TenantContext = Depends(get_tenant_context),
    ) -> AskResponse:
        rag: CopilotRAGService = request.app.state.rag
        return rag.ask(ctx=ctx, req=payload)

    @application.get("/api/v1/sessions")
    def list_sessions(
        request: Request,
        ctx: TenantContext = Depends(get_tenant_context),
    ) -> list[dict[str, object]]:
        """List chat sessions strictly isolated per tenant, user_id, and visibility tier via RLS."""
        db: DatabaseManager = request.app.state.db
        with db.tenant_connection(ctx) as conn:
            rows = conn.execute(
                """
                SELECT id, title, max_visibility_tier, created_at, updated_at
                FROM chat_sessions
                ORDER BY updated_at DESC
                LIMIT 25
                """
            ).fetchall()
            return [dict(r) for r in rows]

    @application.get("/api/v1/sessions/{session_id}/messages")
    def list_session_messages(
        session_id: uuid.UUID,
        request: Request,
        ctx: TenantContext = Depends(get_tenant_context),
    ) -> list[dict[str, object]]:
        """Return messages for caller's own session; returns 404 if owned by another user or higher tier."""
        db: DatabaseManager = request.app.state.db
        with db.tenant_connection(ctx) as conn:
            sess = conn.execute(
                "SELECT id FROM chat_sessions WHERE id = %s",
                (session_id,),
            ).fetchone()
            if sess is None:
                raise HTTPException(
                    status_code=404,
                    detail="Chat session not found or denied by RLS",
                )
            rows = conn.execute(
                """
                SELECT id, role, content, citations, retrieval_debug, abstained, max_visibility_tier, created_at
                FROM chat_messages
                WHERE session_id = %s
                ORDER BY created_at ASC
                """,
                (session_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    @application.get("/api/v1/audit-logs", response_model=list[AuditLogEntry])
    def list_audit_logs(
        request: Request,
        ctx: TenantContext = Depends(require_roles("admin")),
    ) -> list[AuditLogEntry]:
        db: DatabaseManager = request.app.state.db
        with db.tenant_connection(ctx) as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, user_id, user_role, action, resource_type,
                       resource_id, status, details, created_at
                FROM audit_logs
                ORDER BY created_at DESC
                LIMIT 50
                """
            ).fetchall()
            return [AuditLogEntry(**r) for r in rows]

    @application.get("/api/v1/security/rls-status")
    def rls_status(
        request: Request,
        ctx: TenantContext = Depends(get_tenant_context),
    ) -> dict[str, object]:
        """Prove PostgreSQL RLS enforcement live: compare scoped vs unset context."""
        db: DatabaseManager = request.app.state.db
        meta = db.verify_rls_role()
        with db.raw_app_connection() as raw_conn:
            unset_docs = raw_conn.execute("SELECT count(*) AS cnt FROM documents").fetchone()["cnt"]
            unset_chunks = raw_conn.execute(
                "SELECT count(*) AS cnt FROM document_chunks"
            ).fetchone()["cnt"]
        with db.tenant_connection(ctx) as scoped_conn:
            scoped_docs = scoped_conn.execute("SELECT count(*) AS cnt FROM documents").fetchone()[
                "cnt"
            ]
            scoped_chunks = scoped_conn.execute(
                "SELECT count(*) AS cnt FROM document_chunks"
            ).fetchone()["cnt"]
        return {
            "active_tenant_slug": ctx.tenant_slug,
            "active_tenant_id": str(ctx.tenant_id),
            "active_role": ctx.role,
            "role_privileges": meta["role"],
            "tables": meta["tables"],
            "fail_closed_without_context": {
                "visible_documents": unset_docs,
                "visible_chunks": unset_chunks,
            },
            "scoped_with_rls": {
                "visible_documents": scoped_docs,
                "visible_chunks": scoped_chunks,
            },
        }

    @application.get("/api/v1/evals/latest")
    def latest_evals() -> dict[str, object]:
        report_path = REPORTS_DIR / "latest_report.json"
        if not report_path.exists():
            return {"available": False, "message": "Run `python -m evals.runner` to generate report."}
        return {"available": True, "report": json.loads(report_path.read_text(encoding="utf-8"))}

    return application


try:
    app = create_app()
except RuntimeError:
    # Allow importing copilot.app for tests; create_app() / --factory fails closed if AUTH_SECRET is unset
    app = None  # type: ignore[assignment]
