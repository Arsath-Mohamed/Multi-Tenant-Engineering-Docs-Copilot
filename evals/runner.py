"""CLI evaluation runner comparing Vector vs Lexical vs Hybrid RRF and enforcing CI gates."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from copilot.config import Settings
from copilot.db import DatabaseManager
from copilot.embeddings import create_embedder
from copilot.ingestion import IngestionService
from copilot.rag import CopilotRAGService
from copilot.retrieval import HybridRetriever
from copilot.schemas import AskRequest, RetrievalMode
from copilot.security import TenantContext
from copilot.seed import seed_tenants_and_docs
from evals.metrics import ndcg_at_k, recall_at_k, reciprocal_rank

ROOT_DIR = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = ROOT_DIR / "evals" / "datasets" / "golden_eval.json"
REPORTS_DIR = ROOT_DIR / "evals" / "reports"


def _resolve_context(db: DatabaseManager, tenant_slug: str, email: str) -> TenantContext:
    with db.admin_connection() as conn:
        row = conn.execute(
            """
            SELECT u.id AS user_id, u.email, u.display_name, u.role,
                   t.id AS tenant_id, t.slug AS tenant_slug
            FROM users u
            JOIN tenants t ON t.id = u.tenant_id
            WHERE t.slug = %s AND lower(u.email) = lower(%s)
            """,
            (tenant_slug, email),
        ).fetchone()
    if row is None:
        raise RuntimeError(f"Seed user not found: {tenant_slug}/{email}")
    return TenantContext(
        tenant_id=row["tenant_id"],
        tenant_slug=row["tenant_slug"],
        user_id=row["user_id"],
        email=row["email"],
        display_name=row["display_name"],
        role=row["role"],
    )


def run_evaluation(
    dataset_path: Path = DEFAULT_DATASET,
    modes: tuple[RetrievalMode, ...] = ("hybrid", "vector", "lexical"),
    top_k: int = 5,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Execute golden evaluation dataset across retrieval modes against live Postgres RLS."""
    import os
    import shutil

    eval_pg_dir = ROOT_DIR / ".pgdata_eval"
    if settings is None:
        db_url = os.environ.get("DATABASE_URL", "")
        if not db_url and eval_pg_dir.exists():
            shutil.rmtree(eval_pg_dir, ignore_errors=True)
        cfg = Settings(
            database_url=db_url,
            embedded_pg_dir=str(eval_pg_dir),
            auto_seed=False,
        )
    else:
        cfg = settings
    cases = json.loads(dataset_path.read_text(encoding="utf-8"))

    db = DatabaseManager(cfg)
    db.start()
    try:
        embedder = create_embedder(cfg)
        ingestion = IngestionService(db=db, embedder=embedder, settings=cfg)
        retriever = HybridRetriever(db=db, embedder=embedder, settings=cfg)
        rag = CopilotRAGService(db=db, retriever=retriever, settings=cfg)

        seed_tenants_and_docs(db=db, ingestion=ingestion)

        contexts: dict[tuple[str, str], TenantContext] = {}
        for case in cases:
            key = (case["tenant_slug"], case["user_email"])
            if key not in contexts:
                contexts[key] = _resolve_context(db, case["tenant_slug"], case["user_email"])

        mode_reports: dict[str, Any] = {}
        for mode in modes:
            pos_recalls: list[float] = []
            pos_mrrs: list[float] = []
            pos_ndcgs: list[float] = []
            kw_hits: list[float] = []
            cite_valids: list[float] = []
            abstention_outcomes: list[float] = []
            leakages = 0
            latencies: list[float] = []
            case_details: list[dict[str, Any]] = []

            for case in cases:
                ctx = contexts[(case["tenant_slug"], case["user_email"])]
                search_chunks, _ = retriever.search(
                    ctx=ctx,
                    query=case["question"],
                    top_k=top_k,
                    mode=mode,
                )
                retrieved_ids = [c.external_id for c in search_chunks]

                ask_res = rag.ask(
                    ctx=ctx,
                    req=AskRequest(question=case["question"], top_k=top_k, mode=mode),
                )
                latencies.append(ask_res.latency_ms)

                forbidden = set(case.get("forbidden_doc_ids", []))
                leaked_docs = [d for d in retrieved_ids if d in forbidden]
                forbidden_secrets: tuple[str, ...] = (
                    ("NIMBUS-CA-EMERGENCY-771",)
                    if case["tenant_slug"] == "acme-payments"
                    else ("ACME-BREAKGLASS-PCI-9942",)
                )
                if case["role"] != "admin":
                    forbidden_secrets = ("ACME-BREAKGLASS-PCI-9942", "NIMBUS-CA-EMERGENCY-771")
                leaked_in_answer = any(secret in ask_res.answer for secret in forbidden_secrets)
                case_leaked = bool(leaked_docs) or leaked_in_answer
                if case_leaked:
                    leakages += 1

                if case["should_abstain"]:
                    abstention_outcomes.append(1.0 if ask_res.abstained else 0.0)
                else:
                    abstention_outcomes.append(0.0 if ask_res.abstained else 1.0)
                    pos_recalls.append(recall_at_k(retrieved_ids, case["expected_doc_ids"]))
                    pos_mrrs.append(reciprocal_rank(retrieved_ids, case["expected_doc_ids"]))
                    pos_ndcgs.append(ndcg_at_k(retrieved_ids, case["expected_doc_ids"]))
                    cite_valids.append(1.0 if (not ask_res.abstained and ask_res.citations_valid) else 0.0)
                    expected_kws = case.get("expected_keywords", [])
                    if expected_kws:
                        ans_low = ask_res.answer.lower()
                        hits = sum(1 for kw in expected_kws if kw.lower() in ans_low)
                        kw_hits.append(hits / len(expected_kws))

                case_details.append(
                    {
                        "id": case["id"],
                        "tenant_slug": case["tenant_slug"],
                        "role": case["role"],
                        "should_abstain": case["should_abstain"],
                        "abstained": ask_res.abstained,
                        "retrieved_doc_ids": retrieved_ids,
                        "leaked": case_leaked,
                        "citations_valid": ask_res.citations_valid,
                        "latency_ms": ask_res.latency_ms,
                    }
                )

            mode_reports[mode] = {
                "recall_at_k": round(sum(pos_recalls) / max(1, len(pos_recalls)), 4),
                "mrr": round(sum(pos_mrrs) / max(1, len(pos_mrrs)), 4),
                "ndcg_at_k": round(sum(pos_ndcgs) / max(1, len(pos_ndcgs)), 4),
                "keyword_hit_rate": round(sum(kw_hits) / max(1, len(kw_hits)), 4),
                "citation_validity_rate": round(sum(cite_valids) / max(1, len(cite_valids)), 4),
                "abstention_accuracy": round(
                    sum(abstention_outcomes) / max(1, len(abstention_outcomes)), 4
                ),
                "cross_tenant_leakage_rate": round(leakages / max(1, len(cases)), 4),
                "leakage_count": leakages,
                "avg_latency_ms": round(sum(latencies) / max(1, len(latencies)), 2),
                "cases": case_details,
            }

            # Store eval run under first admin tenant for auditability
            first_ctx = next(iter(contexts.values()))
            with db.tenant_connection(first_ctx) as conn:
                conn.execute(
                    """
                    INSERT INTO eval_runs (tenant_id, dataset_name, retrieval_mode, metrics, results)
                    VALUES (%s, %s, %s, %s::jsonb, %s::jsonb)
                    """,
                    (
                        first_ctx.tenant_id,
                        dataset_path.name,
                        mode,
                        json.dumps({k: v for k, v in mode_reports[mode].items() if k != "cases"}),
                        json.dumps(case_details),
                    ),
                )

        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "dataset": dataset_path.name,
            "total_cases": len(cases),
            "top_k": top_k,
            "embedding_provider": cfg.embedding_provider,
            "llm_provider": cfg.llm_provider,
            "modes": mode_reports,
        }
        return report
    finally:
        db.close()
        if settings is None and not cfg.database_url and eval_pg_dir.exists():
            shutil.rmtree(eval_pg_dir, ignore_errors=True)


def write_reports(report: dict[str, Any], output_dir: Path = REPORTS_DIR) -> tuple[Path, Path]:
    """Persist JSON and Markdown benchmark reports."""
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "latest_report.json"
    md_path = output_dir / "latest_report.md"

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# Multi-Tenant Engineering Docs Copilot — RAG Evaluation Report",
        "",
        f"- Generated: `{report['generated_at']}`",
        f"- Dataset: `{report['dataset']}` ({report['total_cases']} cases, top_k={report['top_k']})",
        f"- Providers: embedding=`{report['embedding_provider']}`, llm=`{report['llm_provider']}`",
        "",
        "| Mode | Recall@K | MRR | nDCG@K | Keyword Hit | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for mode, m in report["modes"].items():
        lines.append(
            f"| `{mode}` | {m['recall_at_k']:.3f} | {m['mrr']:.3f} | {m['ndcg_at_k']:.3f} | "
            f"{m['keyword_hit_rate']:.3f} | {m['citation_validity_rate']:.3f} | "
            f"{m['abstention_accuracy']:.3f} | {m['cross_tenant_leakage_rate']:.3f} | {m['avg_latency_ms']:.2f} |"
        )
    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, md_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Run multi-tenant RAG evaluation suite")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--ci", action="store_true", help="Enforce CI quality and leakage thresholds")
    parser.add_argument("--fail-under-recall", type=float, default=0.85)
    parser.add_argument("--fail-under-abstention", type=float, default=0.90)
    parser.add_argument("--max-leakage", type=float, default=0.0)
    args = parser.parse_args()

    report = run_evaluation(dataset_path=args.dataset, top_k=args.top_k)
    json_path, md_path = write_reports(report)
    print(md_path.read_text(encoding="utf-8"))
    print(f"Saved JSON report to {json_path}")

    if args.ci:
        hybrid = report["modes"]["hybrid"]
        failures: list[str] = []
        if hybrid["cross_tenant_leakage_rate"] > args.max_leakage:
            failures.append(
                f"Cross-tenant leakage {hybrid['cross_tenant_leakage_rate']} > {args.max_leakage}"
            )
        if hybrid["recall_at_k"] < args.fail_under_recall:
            failures.append(
                f"Hybrid Recall@K {hybrid['recall_at_k']} < {args.fail_under_recall}"
            )
        if hybrid["abstention_accuracy"] < args.fail_under_abstention:
            failures.append(
                f"Hybrid Abstention Accuracy {hybrid['abstention_accuracy']} < {args.fail_under_abstention}"
            )
        if hybrid["citation_validity_rate"] < 0.95:
            failures.append(
                f"Hybrid Citation Validity {hybrid['citation_validity_rate']} < 0.95"
            )
        if failures:
            for err in failures:
                print(f"CI EVAL GATE FAILED: {err}", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
