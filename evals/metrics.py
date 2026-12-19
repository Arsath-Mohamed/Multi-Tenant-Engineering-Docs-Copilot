"""Information retrieval and RAG grounding evaluation metrics."""

from __future__ import annotations

import math


def hit_rate_at_k(retrieved_doc_ids: list[str], expected_doc_ids: list[str]) -> float:
    """1.0 if at least one expected document appears in top-k retrieved docs, else 0.0."""
    if not expected_doc_ids:
        return 1.0
    retrieved_set = set(retrieved_doc_ids)
    return 1.0 if any(doc_id in retrieved_set for doc_id in expected_doc_ids) else 0.0


def recall_at_k(retrieved_doc_ids: list[str], expected_doc_ids: list[str]) -> float:
    """Fraction of expected documents appearing anywhere in top-k unique retrieved doc IDs."""
    if not expected_doc_ids:
        return 1.0
    retrieved_set = set(retrieved_doc_ids)
    hits = sum(1 for doc_id in expected_doc_ids if doc_id in retrieved_set)
    return hits / len(expected_doc_ids)


def reciprocal_rank(retrieved_doc_ids: list[str], expected_doc_ids: list[str]) -> float:
    """Reciprocal rank of the first relevant unique document in ranked order."""
    if not expected_doc_ids:
        return 1.0
    expected_set = set(expected_doc_ids)
    seen: set[str] = set()
    rank = 0
    for doc_id in retrieved_doc_ids:
        if doc_id in seen:
            continue
        seen.add(doc_id)
        rank += 1
        if doc_id in expected_set:
            return 1.0 / rank
    return 0.0


def ndcg_at_k(retrieved_doc_ids: list[str], expected_doc_ids: list[str]) -> float:
    """Normalized Discounted Cumulative Gain over deduplicated document ranks."""
    if not expected_doc_ids:
        return 1.0
    expected_set = set(expected_doc_ids)
    unique_docs: list[str] = []
    for d in retrieved_doc_ids:
        if d not in unique_docs:
            unique_docs.append(d)

    dcg = 0.0
    for idx, doc_id in enumerate(unique_docs, start=1):
        if doc_id in expected_set:
            dcg += 1.0 / math.log2(idx + 1)

    ideal_hits = min(len(expected_set), len(unique_docs))
    if ideal_hits == 0:
        return 0.0
    idcg = sum(1.0 / math.log2(idx + 1) for idx in range(1, ideal_hits + 1))
    return dcg / idcg if idcg > 0 else 0.0
