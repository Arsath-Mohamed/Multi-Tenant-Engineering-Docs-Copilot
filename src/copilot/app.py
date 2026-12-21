"""FastAPI application for Multi-Tenant Engineering Docs Copilot."""

from __future__ import annotations

import ipaddress
import json
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path

import psycopg
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from psycopg_pool import PoolTimeout
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from copilot.config import Settings, get_settings, validate_security_settings
from copilot.db import DatabaseManager
from copilot.embeddings import create_embedder
from copilot.extractors import DocumentExtractionError, extract_document_text
from copilot.ingestion import (
    DatabaseBusyError,
    DocumentConflictError,
    IngestionService,
    TenantQuotaExceededError,
)
from copilot.rag import CopilotRAGService
from copilot.retrieval import HybridRetriever
from copilot.schemas import (
    AskRequest,
    AskResponse,
    AuditLogEntry,
    AuthenticatedIdentity,
    ChangePasswordRequest,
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
    UpdateUserRequest,
    UserSummary,
)
from copilot.security import (
    PostgresLoginRateLimiter,
    PostgresUploadRateLimiter,
    TenantContext,
    VisibilityTier,
    create_access_token,
    get_tenant_context,
    hash_password,
    require_provisioning_key,
    require_roles,
    verify_password,
    verify_password_constant_work,
)
from copilot.seed import seed_tenants_and_docs

STATIC_DIR = Path(__file__).resolve().parent / "static"
REPORTS_DIR = Path(__file__).resolve().parents[2] / "evals" / "reports"


def _is_trusted_proxy_ip(ip_str: str, settings: Settings) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for raw_cidr in settings.trusted_proxy_cidrs.split(","):
        cidr = raw_cidr.strip()
        if not cidr:
            continue
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def _client_ip(request: Request, settings: Settings) -> str:
    """Resolve client IP safely: read rightmost untrusted hop only when peer is a trusted proxy."""
    peer_host = request.client.host if request.client else "unknown"
    if not settings.trust_proxy_headers:
        return peer_host
    if not _is_trusted_proxy_ip(peer_host, settings):
        return peer_host

    xff = request.headers.get("X-Forwarded-For", "")
    if not xff:
        return peer_host

    hops = [part.strip() for part in xff.split(",") if part.strip()]
    hop_offset = max(1, settings.trusted_proxy_hops)
    if len(hops) < hop_offset:
        return peer_host

    candidate = hops[-hop_offset]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return peer_host


def _is_https_request(request: Request, settings: Settings) -> bool:
    if str(request.scope.get("scheme", "")).lower() == "https":
        return True
    if not settings.trust_proxy_headers:
        return False
    peer_host = request.client.host if request.client else "unknown"
    if not _is_trusted_proxy_ip(peer_host, settings):
        return False
    xfp = request.headers.get("X-Forwarded-Proto", "")
    if not xfp:
        return False
    hops = [part.strip().lower() for part in xfp.split(",") if part.strip()]
    return bool(hops) and hops[-1] == "https"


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
        limiter = PostgresLoginRateLimiter(
            db=db,
            max_attempts=resolved_settings.login_max_attempts,
            ip_max_attempts=resolved_settings.login_ip_max_attempts,
            distributed_attempts=resolved_settings.login_distributed_attempts,
            distributed_min_ips=resolved_settings.login_distributed_min_ips,
            window_seconds=resolved_settings.login_window_seconds,
            lockout_seconds=resolved_settings.login_lockout_seconds,
            max_entries=resolved_settings.rate_limit_max_entries,
        )
        upload_limiter = PostgresUploadRateLimiter(
            db=db,
            max_per_minute=resolved_settings.upload_rate_limit_per_minute,
            max_entries=resolved_settings.rate_limit_max_entries,
        )

        application.state.settings = resolved_settings
        application.state.db = db
        application.state.embedder = embedder
        application.state.ingestion = ingestion
        application.state.retriever = retriever
        application.state.rag = rag
        application.state.login_limiter = limiter
        application.state.upload_limiter = upload_limiter

        if resolved_settings.auto_seed:
            seed_tenants_and_docs(db=db, ingestion=ingestion)

        try:
            yield
        finally:
            db.close()

    docs_url = "/docs" if resolved_settings.enable_api_docs else None
    redoc_url = "/redoc" if resolved_settings.enable_api_docs else None
    openapi_url = "/openapi.json" if resolved_settings.enable_api_docs else None

    application = FastAPI(
        title=resolved_settings.app_name,
        version="0.3.0",
        lifespan=lifespan,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
    )
    application.state.settings = resolved_settings

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if _is_https_request(request, resolved_settings):
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        return response

    if STATIC_DIR.exists():
        application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @application.get("/", include_in_schema=False)
    def serve_ui():
        index_path = STATIC_DIR / "index.html"
        if index_path.exists():
            return FileResponse(str(index_path))
        return {"message": resolved_settings.app_name}

    @application.get("/health")
    def health() -> dict[str, str]:
        """Minimal unauthenticated liveness check without DB queries or config disclosure."""
        return {"status": "ok"}

    @application.post("/api/v1/auth/login", response_model=TokenResponse)
    def login(payload: LoginRequest, request: Request) -> TokenResponse:
        limiter: PostgresLoginRateLimiter = request.app.state.login_limiter
        ip_addr = _client_ip(request, resolved_settings)
        retry_after = limiter.check_allowed(ip_addr, payload.tenant_slug, payload.email)
        if retry_after is not None:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )

        db: DatabaseManager = request.app.state.db
        with db.auth_connection() as conn:
            row = conn.execute(
                "SELECT * FROM auth_lookup_login(%s, %s)",
                (payload.tenant_slug, payload.email),
            ).fetchone()

        stored_hash = row["password_hash"] if row is not None else None
        ok = verify_password_constant_work(payload.password, stored_hash)
        if not ok or row is None or not row["is_active"]:
            limiter.record_failure(ip_addr, payload.tenant_slug, payload.email)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid tenant slug, email, or password",
            )

        limiter.record_success(ip_addr, payload.tenant_slug, payload.email)

        role = row["role"]
        if role not in ("admin", "engineer", "viewer"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid role")

        ctx = TenantContext(
            tenant_id=row["tenant_id"],
            tenant_slug=row["tenant_slug"],
            user_id=row["user_id"],
            email=row["email"],
            display_name=row["display_name"],
            role=role,
            jti=uuid.uuid4(),
            token_version=int(row["token_version"]),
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

    @application.post("/api/v1/auth/logout")
    def logout(
        request: Request,
        ctx: TenantContext = Depends(get_tenant_context),
    ) -> dict[str, bool]:
        if ctx.jti is None:
            raise HTTPException(status_code=400, detail="Token missing jti")
        db: DatabaseManager = request.app.state.db
        exp_dt = datetime.fromtimestamp(ctx.expires_at or 0, tz=UTC)
        with db.auth_connection() as conn:
            conn.execute("SELECT auth_revoke_token(%s, %s)", (ctx.jti, exp_dt))
        return {"revoked": True}

    @application.post("/api/v1/auth/change-password")
    def change_password(
        payload: ChangePasswordRequest,
        request: Request,
        ctx: TenantContext = Depends(get_tenant_context),
    ) -> dict[str, object]:
        db: DatabaseManager = request.app.state.db
        with db.auth_connection() as conn:
            row = conn.execute(
                "SELECT * FROM auth_lookup_login(%s, %s)",
                (ctx.tenant_slug, ctx.email),
            ).fetchone()
            if row is None or not verify_password(payload.current_password, row["password_hash"]):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Current password is incorrect",
                )
            new_hash = hash_password(payload.new_password)
            new_ver_row = conn.execute(
                "SELECT auth_change_password(%s, %s, %s) AS ver",
                (ctx.tenant_id, ctx.user_id, new_hash),
            ).fetchone()
            if ctx.jti is not None:
                exp_dt = datetime.fromtimestamp(ctx.expires_at or 0, tz=UTC)
                conn.execute("SELECT auth_revoke_token(%s, %s)", (ctx.jti, exp_dt))

        return {
            "updated": True,
            "token_version": int(new_ver_row["ver"]) if new_ver_row else ctx.token_version + 1,
        }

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
        """Provision a new isolated tenant workspace via non-superuser copilot_auth."""
        db: DatabaseManager = request.app.state.db
        pw_hash = hash_password(payload.admin_password)
        tenant_id = uuid.uuid4()
        user_id = uuid.uuid4()
        try:
            with db.auth_connection() as conn:
                conn.execute(
                    "SELECT provision_tenant_with_admin(%s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        tenant_id,
                        payload.slug,
                        payload.name,
                        payload.plan,
                        user_id,
                        payload.admin_email,
                        payload.admin_name,
                        pw_hash,
                    ),
                )
        except psycopg.errors.UniqueViolation as exc:
            raise HTTPException(status_code=409, detail="Tenant slug already exists") from exc

        ctx = TenantContext(
            tenant_id=tenant_id,
            tenant_slug=payload.slug,
            user_id=user_id,
            email=payload.admin_email,
            display_name=payload.admin_name,
            role="admin",
            jti=uuid.uuid4(),
            token_version=1,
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
                "SELECT id, email, display_name, role, is_active, token_version, created_at "
                "FROM users ORDER BY email ASC"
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
                INSERT INTO users (
                    id, tenant_id, email, display_name, role, password_hash, is_active, token_version
                )
                VALUES (%s, %s, %s, %s, %s, %s, true, 1)
                RETURNING id, email, display_name, role, is_active, token_version, created_at
                """,
                (user_id, ctx.tenant_id, payload.email, payload.display_name, payload.role, pw_hash),
            ).fetchone()
            conn.execute(
                """
                INSERT INTO audit_logs (
                    tenant_id, user_id, user_role, action, resource_type, resource_id, status, details
                )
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

    @application.patch("/api/v1/users/{target_user_id}", response_model=UserSummary)
    def update_tenant_user(
        target_user_id: uuid.UUID,
        payload: UpdateUserRequest,
        request: Request,
        ctx: TenantContext = Depends(require_roles("admin")),
    ) -> UserSummary:
        """Update role or active status and increment token_version to invalidate stale tokens."""
        if payload.role is None and payload.is_active is None:
            raise HTTPException(status_code=422, detail="Provide role or is_active to update")
        if target_user_id == ctx.user_id and payload.is_active is False:
            raise HTTPException(status_code=400, detail="Admin cannot disable their own account")

        db: DatabaseManager = request.app.state.db
        with db.tenant_connection(ctx) as conn:
            active_admins = conn.execute(
                "SELECT id FROM users WHERE role = 'admin' AND is_active = true FOR UPDATE"
            ).fetchall()
            current = conn.execute(
                "SELECT id, role, is_active FROM users WHERE id = %s",
                (target_user_id,),
            ).fetchone()
            if current is None:
                raise HTTPException(status_code=404, detail="User not found in tenant")

            next_role = payload.role if payload.role is not None else current["role"]
            next_active = payload.is_active if payload.is_active is not None else current["is_active"]

            if (
                current["role"] == "admin"
                and current["is_active"]
                and (next_role != "admin" or not next_active)
            ):
                other_admins = [r["id"] for r in active_admins if r["id"] != target_user_id]
                if not other_admins:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="Cannot demote or deactivate the sole active admin of the tenant",
                    )

            updated = conn.execute(
                """
                UPDATE users
                SET role = %s,
                    is_active = %s,
                    token_version = token_version + 1
                WHERE id = %s
                RETURNING id, email, display_name, role, is_active, token_version, created_at
                """,
                (next_role, next_active, target_user_id),
            ).fetchone()
            conn.execute(
                """
                INSERT INTO audit_logs (
                    tenant_id, user_id, user_role, action, resource_type, resource_id, status, details
                )
                VALUES (%s, %s, %s, 'update_user', 'user', %s, 'updated', %s::jsonb)
                """,
                (
                    ctx.tenant_id,
                    ctx.user_id,
                    ctx.role,
                    str(target_user_id),
                    json.dumps({"role": next_role, "is_active": next_active}),
                ),
            )
            return UserSummary(**updated)

    @application.delete("/api/v1/users/{target_user_id}")
    def delete_tenant_user(
        target_user_id: uuid.UUID,
        request: Request,
        ctx: TenantContext = Depends(require_roles("admin")),
    ) -> dict[str, object]:
        db: DatabaseManager = request.app.state.db
        with db.tenant_connection(ctx) as conn:
            active_admins = conn.execute(
                "SELECT id FROM users WHERE role = 'admin' AND is_active = true FOR UPDATE"
            ).fetchall()
            other_admins = [r["id"] for r in active_admins if r["id"] != target_user_id]
            target_row = conn.execute(
                "SELECT id, role, is_active FROM users WHERE id = %s",
                (target_user_id,),
            ).fetchone()
            if target_row is None:
                raise HTTPException(status_code=404, detail="User not found in tenant")
            if target_row["role"] == "admin" and target_row["is_active"] and not other_admins:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot delete the sole active admin of the tenant",
                )
            if target_user_id == ctx.user_id:
                raise HTTPException(status_code=400, detail="Admin cannot delete their own active account")
            row = conn.execute(
                "DELETE FROM users WHERE id = %s RETURNING id",
                (target_user_id,),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="User not found in tenant")
            conn.execute(
                """
                INSERT INTO audit_logs (
                    tenant_id, user_id, user_role, action, resource_type, resource_id, status, details
                )
                VALUES (%s, %s, %s, 'delete_user', 'user', %s, 'deleted', '{}'::jsonb)
                """,
                (ctx.tenant_id, ctx.user_id, ctx.role, str(target_user_id)),
            )
        return {"deleted": True, "user_id": str(target_user_id)}

    @application.get("/api/v1/documents", response_model=list[DocumentSummary])
    def list_documents(
        request: Request,
        ctx: TenantContext = Depends(get_tenant_context),
    ) -> list[DocumentSummary]:
        ingestion: IngestionService = request.app.state.ingestion
        rows = ingestion.list_documents(ctx)
        return [DocumentSummary(**r) for r in rows]

    def _check_upload_rate_limit(request: Request, ctx: TenantContext) -> None:
        upload_limiter: PostgresUploadRateLimiter = request.app.state.upload_limiter
        retry_after = upload_limiter.check_and_record(ctx.tenant_id, ctx.user_id)
        if retry_after is not None:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Upload rate limit exceeded. Wait before submitting additional documents.",
                headers={"Retry-After": str(retry_after)},
            )

    def _run_ingest(ingestion: IngestionService, ctx: TenantContext, req: DocumentIngestRequest) -> DocumentIngestResponse:
        try:
            return ingestion.ingest_document(ctx, req)
        except DocumentConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except TenantQuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except (DatabaseBusyError, PoolTimeout) as exc:
            raise HTTPException(
                status_code=503,
                detail=str(exc),
                headers={"Retry-After": "2"},
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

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
        _check_upload_rate_limit(request, ctx)
        ingestion: IngestionService = request.app.state.ingestion
        return _run_ingest(ingestion, ctx, payload)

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

        raw_bytes = bytes(chunks_buf)
        ingestion: IngestionService = request.app.state.ingestion

        def _extract_and_ingest() -> DocumentIngestResponse:
            _check_upload_rate_limit(request, ctx)
            try:
                raw_text = extract_document_text(
                    raw_bytes,
                    filename=file.filename,
                    content_type=file.content_type,
                    max_pdf_pages=resolved_settings.max_pdf_pages,
                    max_extracted_bytes=resolved_settings.max_extracted_text_bytes,
                    max_pdf_text_ops=resolved_settings.max_pdf_text_ops,
                    max_docx_elements=resolved_settings.max_docx_elements,
                    max_extract_seconds=resolved_settings.max_extract_seconds,
                )
            except DocumentExtractionError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

            try:
                req = DocumentIngestRequest(
                    external_id=external_id,
                    title=title,
                    service=service,
                    doc_type=doc_type,
                    visibility_tier=visibility_tier,
                    source_uri=f"upload://{file.filename or external_id}",
                    raw_content=raw_text,
                )
            except ValidationError as exc:
                raise HTTPException(status_code=422, detail=exc.errors()) from exc

            return _run_ingest(ingestion, ctx, req)

        return await run_in_threadpool(_extract_and_ingest)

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
        ctx: TenantContext = Depends(require_roles("admin")),
    ) -> dict[str, object]:
        """Admin-only live PostgreSQL RLS diagnostic comparing scoped vs unset context."""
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
    def latest_evals(
        ctx: TenantContext = Depends(require_roles("admin")),
    ) -> dict[str, object]:
        """Admin-only endpoint returning latest RAG & security evaluation report."""
        report_path = REPORTS_DIR / "latest_report.json"
        if not report_path.exists():
            return {"available": False, "message": "Run `python -m evals.runner` to generate report."}
        return {"available": True, "report": json.loads(report_path.read_text(encoding="utf-8"))}

    return application
