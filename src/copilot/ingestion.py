"""Tenant-scoped engineering document ingestion with size/chunk caps and PII redaction."""

from __future__ import annotations

import json
import uuid
from typing import Any

import psycopg
from pgvector import Vector
from psycopg_pool import PoolTimeout

from copilot.chunking import chunk_engineering_document, content_sha256
from copilot.config import Settings, embedding_model_signature
from copilot.db import DatabaseManager
from copilot.embeddings import EmbeddingProvider
from copilot.pii import mask_pii
from copilot.schemas import DocumentIngestRequest, DocumentIngestResponse
from copilot.security import TenantContext


class DocumentConflictError(Exception):
    """Raised when document external_id conflicts with an existing record."""


class TenantQuotaExceededError(Exception):
    """Raised when tenant chunk quota is exceeded."""


class DatabaseBusyError(Exception):
    """Raised when concurrent database contention or pool saturation requires retry."""


class IngestionService:
    """Ingests markdown & engineering specs into RLS-enforced Postgres tables."""

    def __init__(
        self,
        db: DatabaseManager,
        embedder: EmbeddingProvider,
        settings: Settings,
    ) -> None:
        self.db = db
        self.embedder = embedder
        self.settings = settings
        self.model_signature = embedding_model_signature(settings)

    def ingest_document(
        self,
        ctx: TenantContext,
        req: DocumentIngestRequest,
    ) -> DocumentIngestResponse:
        """Enforce limits, mask PII across all fields, chunk, embed, and upsert within RLS context."""
        for field_val in (req.external_id, req.title, req.service, req.source_uri, req.raw_content):
            if "\x00" in field_val:
                raise ValueError("Input contains invalid NUL bytes")

        raw_bytes = len(req.raw_content.encode("utf-8"))
        if raw_bytes > self.settings.max_document_bytes:
            raise ValueError(
                f"Document size ({raw_bytes} bytes) exceeds limit of {self.settings.max_document_bytes} bytes"
            )

        masked_ext = mask_pii(req.external_id)
        masked_svc = mask_pii(req.service)
        masked_title = mask_pii(req.title)
        masked_body = mask_pii(req.raw_content)
        masked_uri = mask_pii(req.source_uri)

        redactions: dict[str, int] = {}
        for source in (
            masked_ext.counts,
            masked_svc.counts,
            masked_title.counts,
            masked_body.counts,
            masked_uri.counts,
        ):
            for k, v in source.items():
                redactions[k] = redactions.get(k, 0) + v

        clean_ext = masked_ext.text
        clean_svc = masked_svc.text
        clean_title = masked_title.text
        clean_content = masked_body.text
        clean_uri = masked_uri.text
        doc_hash = content_sha256(clean_content)

        chunks = chunk_engineering_document(
            raw_content=clean_content,
            title=clean_title,
            max_chars=self.settings.chunk_max_chars,
            overlap_chars=self.settings.chunk_overlap_chars,
            max_chunks=self.settings.max_chunks_per_document,
        )
        if not chunks:
            raise ValueError("Document produced zero indexable chunks")

        try:
            # Phase A: quick read-only check for unchanged doc or obvious quota overflow (no advisory lock)
            with self.db.tenant_connection(ctx) as conn:
                existing_rows = conn.execute(
                    """
                    SELECT id, visibility_tier, content_hash, chunk_count, embedding_model
                    FROM documents
                    WHERE tenant_id = %s AND external_id = %s
                    ORDER BY updated_at DESC
                    """,
                    (ctx.tenant_id, clean_ext),
                ).fetchall()

                if (
                    len(existing_rows) == 1
                    and existing_rows[0]["visibility_tier"] == req.visibility_tier
                    and existing_rows[0]["content_hash"] == doc_hash
                    and existing_rows[0]["embedding_model"] == self.model_signature
                    and not req.force
                ):
                    existing = existing_rows[0]
                    conn.execute(
                        """
                        INSERT INTO audit_logs (
                            tenant_id, user_id, user_role, action, resource_type, resource_id, status, details
                        )
                        VALUES (%s, %s, %s, 'ingest_document', 'document', %s, 'unchanged', %s::jsonb)
                        """,
                        (
                            ctx.tenant_id,
                            ctx.user_id,
                            ctx.role,
                            str(existing["id"]),
                            json.dumps({"external_id": clean_ext, "pii_redactions": redactions}),
                        ),
                    )
                    return DocumentIngestResponse(
                        document_id=existing["id"],
                        external_id=clean_ext,
                        status="unchanged",
                        chunk_count=int(existing["chunk_count"]),
                        content_hash=doc_hash,
                        pii_redactions=redactions,
                    )

                tenant_chunk_count = int(
                    conn.execute("SELECT count(*) AS cnt FROM document_chunks").fetchone()["cnt"]
                )
                old_chunks_pre = sum(int(r["chunk_count"]) for r in existing_rows)
                projected_pre = tenant_chunk_count - old_chunks_pre + len(chunks)
                if projected_pre > self.settings.max_chunks_per_tenant:
                    raise TenantQuotaExceededError(
                        f"Tenant chunk quota exceeded ({projected_pre} > {self.settings.max_chunks_per_tenant})"
                    )

            # Phase B: compute embeddings outside Postgres connection and lock
            embed_inputs = [
                f"{clean_title}\nService: {clean_svc} | Type: {req.doc_type}\nSection: {c.section_path}\n{c.content}"
                for c in chunks
            ]
            vectors = self.embedder.embed_documents(embed_inputs)

            # Phase C: fast atomic transaction under per-tenant advisory lock
            with self.db.tenant_connection(ctx) as conn:
                conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (str(ctx.tenant_id),),
                )
                existing_rows = conn.execute(
                    """
                    SELECT id, visibility_tier, content_hash, chunk_count, embedding_model
                    FROM documents
                    WHERE tenant_id = %s AND external_id = %s
                    ORDER BY updated_at DESC
                    """,
                    (ctx.tenant_id, clean_ext),
                ).fetchall()

                tenant_chunk_count = int(
                    conn.execute("SELECT count(*) AS cnt FROM document_chunks").fetchone()["cnt"]
                )
                old_chunks = sum(int(r["chunk_count"]) for r in existing_rows)
                projected = tenant_chunk_count - old_chunks + len(chunks)
                if projected > self.settings.max_chunks_per_tenant:
                    raise TenantQuotaExceededError(
                        f"Tenant chunk quota exceeded ({projected} > {self.settings.max_chunks_per_tenant})"
                    )

                if existing_rows:
                    primary = next(
                        (r for r in existing_rows if r["visibility_tier"] == req.visibility_tier),
                        existing_rows[0],
                    )
                    doc_id = primary["id"]
                    status_label = "updated"
                    # Delete any other visible tier copies first so tier reclassification never duplicates or leaves weaker tier readable
                    extra_ids = [r["id"] for r in existing_rows if r["id"] != doc_id]
                    if extra_ids:
                        conn.execute(
                            "DELETE FROM documents WHERE tenant_id = %s AND id = ANY(%s)",
                            (ctx.tenant_id, extra_ids),
                        )
                    conn.execute(
                        """
                        UPDATE documents
                        SET title = %s,
                            service = %s,
                            doc_type = %s,
                            visibility_tier = %s,
                            source_uri = %s,
                            content_hash = %s,
                            raw_content = %s,
                            metadata = %s::jsonb,
                            chunk_count = %s,
                            embedding_model = %s,
                            updated_at = now()
                        WHERE id = %s AND tenant_id = %s
                        """,
                        (
                            clean_title,
                            clean_svc,
                            req.doc_type,
                            req.visibility_tier,
                            clean_uri,
                            doc_hash,
                            clean_content,
                            json.dumps(req.metadata),
                            len(chunks),
                            self.model_signature,
                            doc_id,
                            ctx.tenant_id,
                        ),
                    )
                    conn.execute(
                        "DELETE FROM document_chunks WHERE document_id = %s AND tenant_id = %s",
                        (doc_id, ctx.tenant_id),
                    )
                else:
                    doc_id = uuid.uuid4()
                    status_label = "created"
                    conn.execute(
                        """
                        INSERT INTO documents (
                            id, tenant_id, external_id, title, service, doc_type,
                            visibility_tier, source_uri, content_hash, raw_content,
                            metadata, chunk_count, embedding_model
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                        """,
                        (
                            doc_id,
                            ctx.tenant_id,
                            clean_ext,
                            clean_title,
                            clean_svc,
                            req.doc_type,
                            req.visibility_tier,
                            clean_uri,
                            doc_hash,
                            clean_content,
                            json.dumps(req.metadata),
                            len(chunks),
                            self.model_signature,
                        ),
                    )

                chunk_rows = [
                    (
                        uuid.uuid4(),
                        ctx.tenant_id,
                        doc_id,
                        chunk.chunk_index,
                        clean_title,
                        mask_pii(chunk.section_path).text,
                        clean_svc,
                        req.doc_type,
                        req.visibility_tier,
                        mask_pii(chunk.content).text,
                        chunk.token_count,
                        json.dumps(req.metadata),
                        Vector(vec),
                        self.model_signature,
                        self.settings.embedding_dim,
                    )
                    for chunk, vec in zip(chunks, vectors, strict=True)
                ]
                with conn.cursor() as cur:
                    cur.executemany(
                        """
                        INSERT INTO document_chunks (
                            id, tenant_id, document_id, chunk_index, title,
                            section_path, service, doc_type, visibility_tier,
                            content, token_count, metadata, embedding,
                            embedding_model, embedding_dim
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s)
                        """,
                        chunk_rows,
                    )

                conn.execute(
                    """
                    INSERT INTO audit_logs (
                        tenant_id, user_id, user_role, action, resource_type, resource_id, status, details
                    )
                    VALUES (%s, %s, %s, 'ingest_document', 'document', %s, %s, %s::jsonb)
                    """,
                    (
                        ctx.tenant_id,
                        ctx.user_id,
                        ctx.role,
                        str(doc_id),
                        status_label,
                        json.dumps(
                            {
                                "external_id": clean_ext,
                                "chunk_count": len(chunks),
                                "visibility_tier": req.visibility_tier,
                                "embedding_model": self.model_signature,
                                "pii_redactions": redactions,
                            }
                        ),
                    ),
                )

                return DocumentIngestResponse(
                    document_id=doc_id,
                    external_id=clean_ext,
                    status=status_label,  # type: ignore[arg-type]
                    chunk_count=len(chunks),
                    content_hash=doc_hash,
                    pii_redactions=redactions,
                )
        except (psycopg.errors.LockNotAvailable, psycopg.errors.QueryCanceled, PoolTimeout) as exc:
            raise DatabaseBusyError(
                "Database temporarily busy under concurrent ingestion load; please retry."
            ) from exc
        except psycopg.errors.UniqueViolation as exc:
            # Occurs if an engineer collides with a hidden restricted document external_id
            raise DocumentConflictError(
                "A document with this external_id cannot be created due to an identifier conflict."
            ) from exc

    def list_documents(self, ctx: TenantContext) -> list[dict[str, Any]]:
        """List documents visible to caller's tenant and role with PII-masked fields."""
        with self.db.tenant_connection(ctx) as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, external_id, title, service, doc_type,
                       visibility_tier, source_uri, chunk_count, updated_at
                FROM documents
                ORDER BY updated_at DESC, external_id ASC
                """
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["external_id"] = mask_pii(str(item["external_id"])).text
                item["service"] = mask_pii(str(item["service"])).text
                item["title"] = mask_pii(str(item["title"])).text
                item["source_uri"] = mask_pii(str(item["source_uri"])).text
                out.append(item)
            return out

    def get_document_chunks(self, ctx: TenantContext, document_id: uuid.UUID) -> list[dict[str, Any]]:
        """Return PII-masked chunks for a document (returns [] if nonexistent or denied by RLS)."""
        with self.db.tenant_connection(ctx) as conn:
            rows = conn.execute(
                """
                SELECT id, document_id, chunk_index, section_path, content,
                       token_count, visibility_tier, service, doc_type
                FROM document_chunks
                WHERE document_id = %s
                ORDER BY chunk_index ASC
                """,
                (document_id,),
            ).fetchall()
            out = []
            for r in rows:
                item = dict(r)
                item["service"] = mask_pii(str(item["service"])).text
                item["section_path"] = mask_pii(str(item["section_path"])).text
                item["content"] = mask_pii(str(item["content"])).text
                out.append(item)
            return out

    def delete_document(self, ctx: TenantContext, document_id: uuid.UUID) -> bool:
        """Delete a document (requires admin role enforced by PostgreSQL RLS)."""
        with self.db.tenant_connection(ctx) as conn:
            row = conn.execute(
                "DELETE FROM documents WHERE id = %s RETURNING id",
                (document_id,),
            ).fetchone()
            deleted = row is not None
            conn.execute(
                """
                INSERT INTO audit_logs (tenant_id, user_id, user_role, action, resource_type, resource_id, status, details)
                VALUES (%s, %s, %s, 'delete_document', 'document', %s, %s, '{}'::jsonb)
                """,
                (
                    ctx.tenant_id,
                    ctx.user_id,
                    ctx.role,
                    str(document_id),
                    "deleted" if deleted else "not_found_or_denied",
                ),
            )
            return deleted
