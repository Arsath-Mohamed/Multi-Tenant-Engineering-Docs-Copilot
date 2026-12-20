"""PostgreSQL RLS-enforced hybrid search with named parameters and embedding-model isolation."""

from __future__ import annotations

import re
import time

from pgvector import Vector

from copilot.config import Settings, embedding_model_signature
from copilot.db import DatabaseManager
from copilot.embeddings import EmbeddingProvider
from copilot.pii import mask_pii
from copilot.schemas import DocType, RetrievalMode, RetrievedChunk
from copilot.security import TenantContext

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
        self.model_signature = embedding_model_signature(settings)
        self._iterative_scan_checked = False
        self._supports_iterative_scan = False

    def _maybe_enable_iterative_scan(self, conn) -> None:
        # Force pgvector shared library init so hnsw.* GUC settings are visible in pg_settings
        conn.execute("SELECT '[0,0]'::vector(2)").fetchone()
        if not self._iterative_scan_checked:
            names = {
                r["name"]
                for r in conn.execute(
                    "SELECT name FROM pg_settings WHERE name IN ('hnsw.iterative_scan', 'hnsw.ef_search')"
                ).fetchall()
            }
            self._supports_iterative_scan = "hnsw.iterative_scan" in names
            self._supports_ef_search = "hnsw.ef_search" in names
            self._iterative_scan_checked = True
        if self._supports_iterative_scan:
            conn.execute("SET LOCAL hnsw.iterative_scan = relaxed_order")
        if getattr(self, "_supports_ef_search", False):
            conn.execute("SET LOCAL hnsw.ef_search = 100")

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
        """Run RLS-enforced retrieval using named SQL parameters and model compatibility filter."""
        t0 = time.perf_counter()
        query_vec = Vector(self.embedder.embed_query(query))
        exact_codes = extract_exact_identifiers(query)
        or_tsquery = build_relaxed_or_tsquery(query) if use_or_fallback else ""
        candidate_limit = max(top_k * 5, 25)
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
            WHERE (%(service)s::text IS NULL OR c.service = %(service)s::text)
              AND (%(doc_type)s::text IS NULL OR c.doc_type = %(doc_type)s::text)
              AND c.embedding_model = %(embedding_model)s
        ),
        vector_candidates AS (
            SELECT
                chunk_id,
                GREATEST(0.0, 1.0 - (embedding <=> %(query_vec)s::vector)) AS vector_score,
                ROW_NUMBER() OVER (ORDER BY embedding <=> %(query_vec)s::vector ASC) AS vector_rank
            FROM scoped_chunks
            ORDER BY embedding <=> %(query_vec)s::vector ASC
            LIMIT %(candidate_limit)s
        ),
        lexical_scored AS (
            SELECT
                sc.chunk_id,
                (
                    coalesce(
                        ts_rank_cd('{0.1, 0.45, 0.65, 1.0}'::float4[], sc.fts, websearch_to_tsquery('english', %(query)s), 32),
                        0.0
                    )
                    + CASE
                        WHEN %(or_tsquery)s <> ''
                        THEN coalesce(ts_rank('{0.1, 0.45, 0.65, 1.0}'::float4[], sc.fts, to_tsquery('english', %(or_tsquery)s), 1), 0.0) * 0.65
                        ELSE 0.0
                    END
                    + CASE
                        WHEN cardinality(%(code_patterns)s::text[]) > 0
                         AND (sc.content ILIKE ANY (%(code_patterns)s::text[]) OR sc.title ILIKE ANY (%(code_patterns)s::text[]))
                        THEN 0.85
                        ELSE 0.0
                    END
                    + GREATEST(word_similarity(%(query)s, sc.title || ' ' || sc.section_path || ' ' || left(sc.content, 240)), 0.0) * 0.25
                ) AS lexical_score
            FROM scoped_chunks sc
            WHERE (
                sc.fts @@ websearch_to_tsquery('english', %(query)s)
                OR (%(or_tsquery)s <> '' AND sc.fts @@ to_tsquery('english', %(or_tsquery)s))
                OR (cardinality(%(code_patterns)s::text[]) > 0 AND (sc.content ILIKE ANY (%(code_patterns)s::text[]) OR sc.title ILIKE ANY (%(code_patterns)s::text[])))
                OR word_similarity(%(query)s, sc.title || ' ' || sc.section_path || ' ' || left(sc.content, 240)) > 0.26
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
            LIMIT %(candidate_limit)s
        ),
        combined AS (
            SELECT
                COALESCE(v.chunk_id, l.chunk_id) AS chunk_id,
                COALESCE(v.vector_score, 0.0) AS vector_score,
                COALESCE(l.lexical_score, 0.0) AS lexical_score,
                v.vector_rank,
                l.lexical_rank,
                (
                    CASE WHEN v.vector_rank IS NOT NULL THEN (%(vec_weight)s::float8 / (%(rrf_k)s::float8 + v.vector_rank)) ELSE 0.0 END
                    + CASE WHEN l.lexical_rank IS NOT NULL THEN (%(lex_weight)s::float8 / (%(rrf_k)s::float8 + l.lexical_rank)) ELSE 0.0 END
                    + COALESCE(v.vector_score, 0.0) * 0.005
                    + LEAST(COALESCE(l.lexical_score, 0.0), 1.0) * 0.015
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
            (%(mode)s = 'hybrid')
            OR (%(mode)s = 'vector' AND cb.vector_rank IS NOT NULL)
            OR (%(mode)s = 'lexical' AND cb.lexical_rank IS NOT NULL)
        )
        ORDER BY
            CASE
                WHEN %(mode)s = 'vector' THEN cb.vector_score
                WHEN %(mode)s = 'lexical' THEN cb.lexical_score
                ELSE cb.rrf_score
            END DESC,
            cb.vector_score DESC
        LIMIT %(top_k)s
        """

        params = {
            "service": service,
            "doc_type": doc_type,
            "embedding_model": self.model_signature,
            "query_vec": query_vec,
            "candidate_limit": candidate_limit,
            "query": query,
            "or_tsquery": or_tsquery,
            "code_patterns": code_patterns,
            "vec_weight": self.settings.hybrid_vector_weight,
            "lex_weight": self.settings.hybrid_lexical_weight,
            "rrf_k": self.settings.hybrid_rrf_k,
            "mode": mode,
            "top_k": top_k,
        }

        with self.db.tenant_connection(ctx) as conn:
            self._maybe_enable_iterative_scan(conn)
            rows = conn.execute(sql_query, params).fetchall()

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        results = [
            RetrievedChunk(
                chunk_id=r["chunk_id"],
                document_id=r["document_id"],
                external_id=mask_pii(r["external_id"]).text,
                title=mask_pii(r["title"]).text,
                section_path=mask_pii(r["section_path"]).text,
                service=mask_pii(r["service"]).text,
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
