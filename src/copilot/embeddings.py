"""Embedding provider abstraction supporting local deterministic vectors and Gemini API."""

from __future__ import annotations

import hashlib
import math
import re
from typing import Protocol

from copilot.config import Settings

_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "how",
        "in",
        "into",
        "is",
        "it",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "was",
        "we",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "with",
    }
)

# Lightweight engineering domain concept groups to bridge paraphrases in local mode
_SYNONYM_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"latency", "slow", "p99", "timeout", "degradation", "lag"}),
    frozenset({"outage", "incident", "postmortem", "downtime", "sev1", "failure"}),
    frozenset({"secret", "credential", "key", "token", "rotation", "vault", "kms"}),
    frozenset({"auth", "authentication", "authorization", "jwt", "oauth", "rbac", "mtls"}),
    frozenset({"failover", "recovery", "quorum", "disaster", "backup", "restore", "rpo", "rto"}),
    frozenset({"postgres", "postgresql", "database", "db", "pgbouncer", "pool", "connection"}),
    frozenset({"kubernetes", "k8s", "pod", "etcd", "scheduler", "node", "ingress"}),
    frozenset({"kafka", "consumer", "broker", "offset", "lag", "dlq", "partition"}),
    frozenset({"idempotency", "retry", "deduplication", "duplicate", "conflict"}),
    frozenset({"rollback", "canary", "deploy", "deployment", "release", "terraform", "drift"}),
)

_SYNONYM_MAP: dict[str, str] = {}
for _idx, _group in enumerate(_SYNONYM_GROUPS):
    _tag = f"__concept_{_idx}__"
    for _term in _group:
        _SYNONYM_MAP[_term] = _tag

_TOKEN_RE = re.compile(r"[A-Za-z0-9_./:-]+")
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z])(?=[A-Z])|[_./:-]+")


def _stem(token: str) -> str:
    """Light deterministic suffix normalization for English technical terms."""
    if len(token) <= 4:
        return token
    for suffix in ("ation", "ment", "ness", "ing", "ies", "ied", "ed", "es", "s"):
        if token.endswith(suffix) and len(token) - len(suffix) >= 3:
            if suffix == "ies":
                return token[:-3] + "y"
            return token[: -len(suffix)]
    return token


def _l2_normalize(vec: list[float]) -> list[float]:
    norm = math.sqrt(sum(v * v for v in vec))
    if norm <= 1e-12:
        return [1.0 / math.sqrt(len(vec))] * len(vec)
    return [v / norm for v in vec]


def _hash_feature(feature: str, dim: int) -> tuple[int, float]:
    digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
    bucket = int.from_bytes(digest[:4], "little") % dim
    sign = 1.0 if (digest[4] & 1) == 0 else -1.0
    return bucket, sign


class EmbeddingProvider(Protocol):
    """Protocol for document & query vector embedders."""

    dim: int

    def embed_documents(self, texts: list[str]) -> list[list[float]]: ...

    def embed_query(self, text: str) -> list[float]: ...


class LocalTechnicalEmbedder:
    """Deterministic multi-view hashed embedding model for offline & CI execution."""

    def __init__(self, dim: int = 384) -> None:
        self.dim = dim

    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        raw_tokens = _TOKEN_RE.findall(text)
        base_tokens: list[str] = []

        for tok in raw_tokens:
            low = tok.lower()
            if low not in _STOPWORDS:
                base_tokens.append(low)
                # Preserve exact identifier weight
                b, s = _hash_feature(f"exact:{low}", self.dim)
                vec[b] += s * 1.4

            # Split snake_case / CamelCase / dotted identifiers
            for sub in _CAMEL_SPLIT_RE.split(tok):
                sub_low = sub.lower()
                if len(sub_low) >= 2 and sub_low not in _STOPWORDS:
                    stemmed = _stem(sub_low)
                    b, s = _hash_feature(f"tok:{stemmed}", self.dim)
                    vec[b] += s * 1.0
                    if stemmed in _SYNONYM_MAP:
                        cb, cs = _hash_feature(_SYNONYM_MAP[stemmed], self.dim)
                        vec[cb] += cs * 1.15
                    elif sub_low in _SYNONYM_MAP:
                        cb, cs = _hash_feature(_SYNONYM_MAP[sub_low], self.dim)
                        vec[cb] += cs * 1.15

                    # Character 4-grams capture typos and technical prefixes
                    if len(sub_low) >= 4:
                        for i in range(len(sub_low) - 3):
                            ng = sub_low[i : i + 4]
                            nb, ns = _hash_feature(f"ng4:{ng}", self.dim)
                            vec[nb] += ns * 0.25

        # Word bigrams on normalized tokens
        for i in range(len(base_tokens) - 1):
            t1 = _stem(base_tokens[i])
            t2 = _stem(base_tokens[i + 1])
            b, s = _hash_feature(f"bi:{t1}_{t2}", self.dim)
            vec[b] += s * 0.85

        return _l2_normalize(vec)

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._embed_one(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._embed_one(text)


class GeminiEmbedder:
    """Google GenAI SDK embedder using gemini-embedding-001 or gemini-embedding-2."""

    def __init__(self, api_key: str, model: str = "gemini-embedding-001", dim: int = 384) -> None:
        from google import genai

        if not api_key:
            raise ValueError("GEMINI_API_KEY is required when embedding_provider='gemini'")
        self.client = genai.Client(api_key=api_key)
        self.model = model
        self.dim = dim

    def _embed_batch(self, texts: list[str], task_type: str) -> list[list[float]]:
        from google.genai import types

        if not texts:
            return []

        config_kwargs: dict[str, object] = {"output_dimensionality": self.dim}
        if self.model == "gemini-embedding-001":
            config_kwargs["task_type"] = task_type

        results: list[list[float]] = []
        batch_size = 32
        for i in range(0, len(texts), batch_size):
            batch = texts[i : i + batch_size]
            response = self.client.models.embed_content(
                model=self.model,
                contents=batch,
                config=types.EmbedContentConfig(**config_kwargs),
            )
            for emb in response.embeddings or []:
                values = list(emb.values or [])
                if self.dim < 3072:
                    values = _l2_normalize(values)
                results.append(values)
        return results

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return self._embed_batch(texts, task_type="RETRIEVAL_DOCUMENT")

    def embed_query(self, text: str) -> list[float]:
        vectors = self._embed_batch([text], task_type="RETRIEVAL_QUERY")
        return vectors[0]


def create_embedder(settings: Settings) -> EmbeddingProvider:
    """Instantiate configured embedding provider with safe local fallback."""
    if settings.embedding_provider == "gemini" and settings.gemini_api_key:
        return GeminiEmbedder(
            api_key=settings.gemini_api_key,
            model=settings.gemini_embedding_model,
            dim=settings.embedding_dim,
        )
    return LocalTechnicalEmbedder(dim=settings.embedding_dim)
