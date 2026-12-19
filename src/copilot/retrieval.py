"""PostgreSQL RLS-enforced hybrid search combining pgvector cosine + FTS + identifier boost + RRF."""

from __future__ import annotations

import re
import time

from pgvector import Vector

from copilot.config import Settings
from copilot.db import DatabaseManager
from copilot.embeddings import EmbeddingProvider
from copilot.pii import mask_pii
from copilot.schemas import DocType, RetrievalMode, RetrievedChunk
from copilot.security import TenantContext

# Detect exact engineering codes/tokens like ERR_IDEMPOTENCY_CONFLICT, HTTP-409, ADR-004, pgbouncer.ini
_TECH_CODE_RE = re.compile(
    r"\b(?:[A-Z]{2,}[A-Z0-9_/-]*\d+[A-Z0-9_-]*|[A-Za-z0-9]+_[A-Za-z0-9_]+|[A-Za-z0-9]+-(?:cli|dlq|v\d+)|[A-Za-z0-9]+\.[A-Za-z0-9]{2,4})\b"
)
_LEX_WORD_RE = re.compile(r"[A-Za-z0-9]{2,}")
_LEX_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "what", "when", "where",
        "which", "how", "why", "are", "was", "were", "does", "did", "can", "could",
        "should", "would", "into", "about", "our", "your", "show", "tell", "use", "used",
    }
)


def extract_exact_identifiers(query: str) -> list[str]:
    """Extract technical identifiers (error codes, CLI tools, versioned IDs) for exact boost."""
    seen: list[str] = []
    for m in _TECH_CODE_RE.findall(query):
        cleaned = m.strip(".,:;!?()[]{}\"'`")
        if len(cleaned) >= 4 and cleaned not in seen:
            seen.append(cleaned)
    return seen[:6]


def build_relaxed_or_tsquery(query: str) -> str:
    """Build an OR-joined tsquery string from meaningful query tokens."""
    tokens = [
        t.lower()
        for t in _LEX_WORD_RE.findall(query)
        if t.lower() not in _LEX_STOPWORDS
    ]
    unique: list[str] = []
    for tok in tokens:
        if tok not in unique:
            unique.append(tok)
    return " | ".join(unique[:12])


class HybridRetriever:
    """Executes tenant-isolated vector, lexical, and RRF hybrid search in Postgres."""

    def __init__(
        self,
        db: DatabaseManager,
        embedder: EmbeddingProvider,
        settings: Settings,
    ) -> None:
        self.db = db
        self.embedder = embedder
        self.settings = settings

    def search(
        self,
        ctx: TenantContext,
        query: str,
        top_k: int = 6,
        mode: RetrievalMode = "hybrid",
        service: str | None = None,
        doc_type: DocType | None = None,
        use_or_fallback: bool = True,
    ) -> tuple[list[RetrievedChunk], float]:
        """Run RLS-enforced retrieval and return (chunks, latency_ms)."""
        t0 = time.perf_counter()
        query_vec = Vector(self.embedder.embed_query(query))
        exact_codes = extract_exact_identifiers(query)
        or_tsquery = build_relaxed_or_tsquery(query) if use_or_fallback else ""
        candidate_limit = max(top_k * 6, 36)
        rrf_k = self.settings.hybrid_rrf_k
        vec_weight = self.settings.hybrid_vector_weight
        lex_weight = self.settings.hybrid_lexical_weight

        # Build exact-code matching bonus expression using parameterized ILIKE patterns
        code_patterns = [f"%{code}%" for code in exact_codes]

        sql_query = """
        WITH scoped_chunks AS (
            SELECT
                c.id AS chunk_id,
                c.document_id,
                d.external_id,
                c.title,
                c.section_path,
                c.service,
                c.doc_type,
                c.visibility_tier,
                c.chunk_index,
                c.content,
                c.embedding,
                c.fts
            FROM document_chunks c
            JOIN documents d ON d.id = c.document_id
            WHERE (%s::text IS NULL OR c.service = %s::text)
              AND (%s::text IS NULL OR c.doc_type = %s::text)
        ),
        vector_candidates AS (
            SELECT
                chunk_id,
                GREATEST(0.0, 1.0 - (embedding <=> %s::vector)) AS vector_score,
                ROW_NUMBER() OVER (ORDER BY embedding <=> %s::vector ASC) AS vector_rank
            FROM scoped_chunks
            ORDER BY embedding <=> %s::vector ASC
            LIMIT %s
        ),
        lexical_scored AS (
            SELECT
                sc.chunk_id,
                (
                    coalesce(
                        ts_rank_cd(sc.fts, websearch_to_tsquery('english', %s), 32),
                        0.0
                    )
                    + CASE
                        WHEN %s <> ''
                        THEN coalesce(ts_rank_cd(sc.fts, to_tsquery('english', %s), 32), 0.0) * 0.45
                        ELSE 0.0
                    END
                    + CASE
                        WHEN cardinality(%s::text[]) > 0
                         AND (sc.content ILIKE ANY (%s::text[]) OR sc.title ILIKE ANY (%s::text[]))
                        THEN 0.85
                        ELSE 0.0
                    END
                    + GREATEST(word_similarity(%s, sc.title || ' ' || sc.section_path), 0.0) * 0.25
                ) AS lexical_score
            FROM scoped_chunks sc
            WHERE (
                sc.fts @@ websearch_to_tsquery('english', %s)
                OR (%s <> '' AND sc.fts @@ to_tsquery('english', %s))
                OR (cardinality(%s::text[]) > 0 AND (sc.content ILIKE ANY (%s::text[]) OR sc.title ILIKE ANY (%s::text[])))
                OR word_similarity(%s, sc.title || ' ' || sc.section_path) > 0.28
            )
        ),
        lexical_candidates AS (
            SELECT
                chunk_id,
                lexical_score,
                ROW_NUMBER() OVER (ORDER BY lexical_score DESC) AS lexical_rank
            FROM lexical_scored
            WHERE lexical_score > 0.0
            ORDER BY lexical_score DESC
            LIMIT %s
        ),
        combined AS (
            SELECT
                COALESCE(v.chunk_id, l.chunk_id) AS chunk_id,
                COALESCE(v.vector_score, 0.0) AS vector_score,
                COALESCE(l.lexical_score, 0.0) AS lexical_score,
                v.vector_rank,
                l.lexical_rank,
                (
                    CASE WHEN v.vector_rank IS NOT NULL THEN (%s::float8 / (%s::float8 + v.vector_rank)) ELSE 0.0 END
                    + CASE WHEN l.lexical_rank IS NOT NULL THEN (%s::float8 / (%s::float8 + l.lexical_rank)) ELSE 0.0 END
                ) AS rrf_score
            FROM vector_candidates v
            FULL OUTER JOIN lexical_candidates l ON v.chunk_id = l.chunk_id
        )
        SELECT
            sc.chunk_id,
            sc.document_id,
            sc.external_id,
            sc.title,
            sc.section_path,
            sc.service,
            sc.doc_type,
            sc.visibility_tier,
            sc.chunk_index,
            sc.content,
            cb.vector_score::float8 AS vector_score,
            cb.lexical_score::float8 AS lexical_score,
            cb.rrf_score::float8 AS rrf_score,
            cb.vector_rank,
            cb.lexical_rank
        FROM combined cb
        JOIN scoped_chunks sc ON sc.chunk_id = cb.chunk_id
        WHERE (
            (%s = 'hybrid')
            OR (%s = 'vector' AND cb.vector_rank IS NOT NULL)
            OR (%s = 'lexical' AND cb.lexical_rank IS NOT NULL)
        )
        ORDER BY
            CASE
                WHEN %s = 'vector' THEN cb.vector_score
                WHEN %s = 'lexical' THEN cb.lexical_score
                ELSE cb.rrf_score
            END DESC,
            cb.vector_score DESC
        LIMIT %s
        """

        params = (
            service,
            service,
            doc_type,
            doc_type,
            query_vec,
            query_vec,
            query_vec,
            candidate_limit,
            query,
            or_tsquery,
            or_tsquery,
            code_patterns,
            code_patterns,
            code_patterns,
            query,
            query,
            or_tsquery,
            or_tsquery,
            code_patterns,
            code_patterns,
            code_patterns,
            query,
            candidate_limit,
            vec_weight,
            rrf_k,
            lex_weight,
            rrf_k,
            mode,
            mode,
            mode,
            mode,
            mode,
            top_k,
        )

        with self.db.tenant_connection(ctx) as conn:
            rows = conn.execute(sql_query, params).fetchall()

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        results = [
            RetrievedChunk(
                chunk_id=r["chunk_id"],
                document_id=r["document_id"],
                external_id=r["external_id"],
                title=mask_pii(r["title"]).text,
                section_path=mask_pii(r["section_path"]).text,
                service=r["service"],
                doc_type=r["doc_type"],
                visibility_tier=r["visibility_tier"],
                chunk_index=int(r["chunk_index"]),
                content=mask_pii(r["content"]).text,
                vector_score=round(float(r["vector_score"]), 5),
                lexical_score=round(float(r["lexical_score"]), 5),
                rrf_score=round(float(r["rrf_score"]), 6),
                vector_rank=int(r["vector_rank"]) if r["vector_rank"] is not None else None,
                lexical_rank=int(r["lexical_rank"]) if r["lexical_rank"] is not None else None,
            )
            for r in rows
        ]
        return results, latency_ms
