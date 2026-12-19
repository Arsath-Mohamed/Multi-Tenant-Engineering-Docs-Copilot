"""Tenant-scoped engineering document ingestion and chunk indexing service."""

from __future__ import annotations

import json
import uuid
from typing import Any

from pgvector import Vector

from copilot.chunking import chunk_engineering_document, content_sha256
from copilot.config import Settings
from copilot.db import DatabaseManager
from copilot.embeddings import EmbeddingProvider
from copilot.schemas import DocumentIngestRequest, DocumentIngestResponse
from copilot.security import TenantContext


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

    def ingest_document(
        self,
        ctx: TenantContext,
        req: DocumentIngestRequest,
    ) -> DocumentIngestResponse:
        """Chunk, embed, and upsert a document strictly within caller's tenant RLS context."""
        doc_hash = content_sha256(req.raw_content)

        with self.db.tenant_connection(ctx) as conn:
            existing = conn.execute(
                """
                SELECT id, content_hash, chunk_count
                FROM documents
                WHERE tenant_id = %s AND external_id = %s
                """,
                (ctx.tenant_id, req.external_id),
            ).fetchone()

            if existing and existing["content_hash"] == doc_hash and not req.force:
                conn.execute(
                    """
                    INSERT INTO audit_logs (tenant_id, user_id, user_role, action, resource_type, resource_id, status, details)
                    VALUES (%s, %s, %s, 'ingest_document', 'document', %s, 'unchanged', %s::jsonb)
                    """,
                    (
                        ctx.tenant_id,
                        ctx.user_id,
                        ctx.role,
                        str(existing["id"]),
                        json.dumps({"external_id": req.external_id}),
                    ),
                )
                return DocumentIngestResponse(
                    document_id=existing["id"],
                    external_id=req.external_id,
                    status="unchanged",
                    chunk_count=int(existing["chunk_count"]),
                    content_hash=doc_hash,
                )

            chunks = chunk_engineering_document(
                raw_content=req.raw_content,
                title=req.title,
                max_chars=self.settings.chunk_max_chars,
                overlap_chars=self.settings.chunk_overlap_chars,
            )
            if not chunks:
                raise ValueError("Document produced zero indexable chunks")

            embed_inputs = [
                f"{req.title}\nService: {req.service} | Type: {req.doc_type}\nSection: {c.section_path}\n{c.content}"
                for c in chunks
            ]
            vectors = self.embedder.embed_documents(embed_inputs)

            if existing:
                doc_id = existing["id"]
                status_label = "updated"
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
                        updated_at = now()
                    WHERE id = %s AND tenant_id = %s
                    """,
                    (
                        req.title,
                        req.service,
                        req.doc_type,
                        req.visibility_tier,
                        req.source_uri,
                        doc_hash,
                        req.raw_content,
                        json.dumps(req.metadata),
                        len(chunks),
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
                        metadata, chunk_count
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                    """,
                    (
                        doc_id,
                        ctx.tenant_id,
                        req.external_id,
                        req.title,
                        req.service,
                        req.doc_type,
                        req.visibility_tier,
                        req.source_uri,
                        doc_hash,
                        req.raw_content,
                        json.dumps(req.metadata),
                        len(chunks),
                    ),
                )

            with conn.cursor() as cur:
                for chunk, vec in zip(chunks, vectors, strict=True):
                    cur.execute(
                        """
                        INSERT INTO document_chunks (
                            id, tenant_id, document_id, chunk_index, title,
                            section_path, service, doc_type, visibility_tier,
                            content, token_count, metadata, embedding
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                        """,
                        (
                            uuid.uuid4(),
                            ctx.tenant_id,
                            doc_id,
                            chunk.chunk_index,
                            req.title,
                            chunk.section_path,
                            req.service,
                            req.doc_type,
                            req.visibility_tier,
                            chunk.content,
                            chunk.token_count,
                            json.dumps(req.metadata),
                            Vector(vec),
                        ),
                    )

            conn.execute(
                """
                INSERT INTO audit_logs (tenant_id, user_id, user_role, action, resource_type, resource_id, status, details)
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
                            "external_id": req.external_id,
                            "chunk_count": len(chunks),
                            "visibility_tier": req.visibility_tier,
                        }
                    ),
                ),
            )

            return DocumentIngestResponse(
                document_id=doc_id,
                external_id=req.external_id,
                status=status_label,  # type: ignore[arg-type]
                chunk_count=len(chunks),
                content_hash=doc_hash,
            )

    def list_documents(self, ctx: TenantContext) -> list[dict[str, Any]]:
        """List documents visible to the caller's tenant and role via RLS."""
        with self.db.tenant_connection(ctx) as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, external_id, title, service, doc_type,
                       visibility_tier, source_uri, chunk_count, updated_at
                FROM documents
                ORDER BY updated_at DESC, external_id ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_document_chunks(self, ctx: TenantContext, document_id: uuid.UUID) -> list[dict[str, Any]]:
        """Return chunks for a document (returns [] if nonexistent or denied by RLS)."""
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
            return [dict(r) for r in rows]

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
