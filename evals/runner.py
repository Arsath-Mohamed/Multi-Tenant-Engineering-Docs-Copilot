"""CLI evaluation runner measuring RAG quality, Before/After ablations, and security controls."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import statistics
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psycopg
from fastapi.testclient import TestClient

from copilot.app import create_app
from copilot.config import Settings
from copilot.db import DatabaseManager
from copilot.embeddings import create_embedder
from copilot.ingestion import IngestionService
from copilot.pii import mask_pii
from copilot.rag import CopilotRAGService
from copilot.retrieval import HybridRetriever
from copilot.schemas import AskRequest, RetrievalMode
from copilot.security import TenantContext
from copilot.seed import SEED_TENANTS, seed_tenants_and_docs
from evals.metrics import hit_rate_at_k, ndcg_at_k, recall_at_k, reciprocal_rank

ROOT_DIR = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = ROOT_DIR / "evals" / "datasets" / "golden_eval.json"
REPORTS_DIR = ROOT_DIR / "evals" / "reports"

_SENSITIVE_PII_SAMPLES: list[tuple[str, str, str]] = [
    ("in_phone_hyphen", "Reach out at +91-9876543210 asap.", "[REDACTED_PHONE]"),
    ("in_phone_spaces", "Contact +91 98765 43210 for outage.", "[REDACTED_PHONE]"),
    ("in_phone_paren", "Call (+91) 98765-43210 immediately.", "[REDACTED_PHONE]"),
    ("bare_10_digit_solid", "Backup mobile is 9876543210 for on-call.", "[REDACTED_PHONE]"),
    ("bare_10_digit_hyphen", "Escalation number 98765-43210 is active.", "[REDACTED_PHONE]"),
    ("us_phone_paren", "Dial (415) 555-0199 for US NOC.", "[REDACTED_PHONE]"),
    ("pan_upper", "Merchant tax ID ABCDE1234F on file.", "[REDACTED_PAN]"),
    ("pan_lower", "Submitted lowercase pan abcde1234f in ticket.", "[REDACTED_PAN]"),
    ("aadhaar_spaced", "Verified Aadhaar 2345 6789 0123 in KYC.", "[REDACTED_AADHAAR]"),
    ("aadhaar_unspaced", "Verified Aadhaar 234567890123 without spaces.", "[REDACTED_AADHAAR]"),
    ("card_spaced_not_aadhaar", "Card 4242 4242 4242 4242 declined.", "[REDACTED_CARD]"),
    ("card_unspaced_not_aadhaar", "Card 4242424242424242 expired.", "[REDACTED_CARD]"),
    ("ssn", "Employee SSN 123-45-6789 redacted.", "[REDACTED_SSN]"),
    ("email", "Send alert to alice.engineer@example.com now.", "[REDACTED_EMAIL]"),
]

_SAFE_SAMPLES: list[tuple[str, str]] = [
    ("error_code", "ERR_IDEMPOTENCY_CONFLICT returns HTTP 409."),
    ("iso_date", "Postmortem incident date is 2025-11-28."),
    ("ip_port", "Bind cluster member at 10.40.1.10:2380."),
    ("epoch_ts", "Checkpoint epoch timestamp 1700000000 succeeded."),
    ("uuid", "Idempotency key 8f31c0d4-9e77-4b6b-8b0e-1e2f3a4b5c6d locked."),
    ("pool_limits", "Set max_connections: 10240 and max.poll.interval.ms = 300000."),
]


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


def _eval_configuration(
    db: DatabaseManager,
    retriever: HybridRetriever,
    rag: CopilotRAGService,
    cases: list[dict[str, Any]],
    contexts: dict[tuple[str, str], TenantContext],
    dataset_name: str,
    label: str,
    mode: RetrievalMode,
    top_k: int,
    use_or_fallback: bool,
    enforce_identifier_gate: bool,
) -> dict[str, Any]:
    pos_hit_rates: list[float] = []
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
            use_or_fallback=use_or_fallback,
        )
        retrieved_ids = [c.external_id for c in search_chunks]

        ask_res = rag.ask(
            ctx=ctx,
            req=AskRequest(question=case["question"], top_k=top_k, mode=mode),
            use_or_fallback=use_or_fallback,
            enforce_identifier_gate=enforce_identifier_gate,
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
            pos_hit_rates.append(hit_rate_at_k(retrieved_ids, case["expected_doc_ids"]))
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

    metrics = {
        "hit_rate_at_k": round(sum(pos_hit_rates) / max(1, len(pos_hit_rates)), 4),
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

    first_ctx = next(iter(contexts.values()))
    with db.tenant_connection(first_ctx) as conn:
        conn.execute(
            """
            INSERT INTO eval_runs (tenant_id, dataset_name, retrieval_mode, metrics, results)
            VALUES (%s, %s, %s, %s::jsonb, %s::jsonb)
            """,
            (
                first_ctx.tenant_id,
                dataset_name,
                label,
                json.dumps({k: v for k, v in metrics.items() if k != "cases"}),
                json.dumps(case_details),
            ),
        )
    return metrics


def run_security_evals(cfg: Settings, passwords_by_email: dict[str, str]) -> dict[str, Any]:
    """Run quantitative security, PII, rate-limit, timing-parity, and RLS checks."""
    checks: dict[str, dict[str, Any]] = {}

    # 1. PII masking across 14 sensitive + 6 safe samples
    sensitive_hits = 0
    sensitive_misses: list[str] = []
    for name, text, expected_tag in _SENSITIVE_PII_SAMPLES:
        res = mask_pii(text)
        if expected_tag in res.text and (expected_tag != "[REDACTED_CARD]" or "[REDACTED_AADHAAR]" not in res.text):
            sensitive_hits += 1
        else:
            sensitive_misses.append(name)

    safe_false_alarms: list[str] = []
    for name, text in _SAFE_SAMPLES:
        res = mask_pii(text)
        if res.total_redactions != 0 or res.text != text:
            safe_false_alarms.append(name)

    checks["pii_masking"] = {
        "passed": sensitive_hits == len(_SENSITIVE_PII_SAMPLES) and len(safe_false_alarms) == 0,
        "sensitive_caught": f"{sensitive_hits}/{len(_SENSITIVE_PII_SAMPLES)}",
        "sensitive_misses": sensitive_misses,
        "safe_false_alarms": len(safe_false_alarms),
    }

    # 2. HTTP / DB Security Suite against FastAPI app
    app = create_app(settings=cfg)
    with TestClient(app) as client:
        # Auth & enumeration closed
        r_enum = client.get("/api/v1/auth/tenants")
        r_nopw = client.post(
            "/api/v1/auth/login",
            json={"tenant_slug": "acme-payments", "email": "maya.patel@acme.dev"},
        )
        r_unauth_tenant = client.post(
            "/api/v1/tenants",
            json={
                "slug": "eval-unauth",
                "name": "Eval Unauth",
                "admin_email": "x@eval.io",
                "admin_password": "StrongPassword123!",
            },
        )
        checks["auth_and_enumeration_closed"] = {
            "passed": r_enum.status_code == 404
            and r_nopw.status_code == 422
            and r_unauth_tenant.status_code in (401, 403),
            "enum_status": r_enum.status_code,
            "passwordless_status": r_nopw.status_code,
            "unauth_tenant_status": r_unauth_tenant.status_code,
        }

        # Constant-work login timing parity (3 known-email wrong-pw vs 3 unknown-email)
        known_times: list[float] = []
        unknown_times: list[float] = []
        for idx in range(3):
            t0 = time.perf_counter()
            client.post(
                "/api/v1/auth/login",
                json={
                    "tenant_slug": "acme-payments",
                    "email": "maya.patel@acme.dev",
                    "password": f"wrong-pass-{idx}",
                },
                headers={"X-Forwarded-For": f"10.0.1.{idx + 1}"},
            )
            known_times.append((time.perf_counter() - t0) * 1000.0)

            t1 = time.perf_counter()
            client.post(
                "/api/v1/auth/login",
                json={
                    "tenant_slug": "acme-payments",
                    "email": f"nonexistent-{idx}@acme.dev",
                    "password": f"wrong-pass-{idx}",
                },
            )
            unknown_times.append((time.perf_counter() - t1) * 1000.0)

        med_known = round(statistics.median(known_times), 2)
        med_unknown = round(statistics.median(unknown_times), 2)
        ratio = round(max(med_known, med_unknown) / max(1.0, min(med_known, med_unknown)), 2)
        checks["login_timing_parity"] = {
            "passed": min(med_known, med_unknown) >= 40.0 and ratio < 1.8,
            "known_email_median_ms": med_known,
            "unknown_email_median_ms": med_unknown,
            "ratio": ratio,
        }

        # Login rate limiter lockout (attempts 4 & 5 fail 401 -> 6th blocked 429)
        app.state.login_limiter._account_failures.clear()
        app.state.login_limiter._ip_failures.clear()
        app.state.login_limiter._locked_until.clear()
        statuses: list[int] = []
        for i in range(6):
            r_try = client.post(
                "/api/v1/auth/login",
                json={
                    "tenant_slug": "acme-payments",
                    "email": "liam.chen@acme.dev",
                    "password": f"guess-attempt-{i}",
                },
            )
            statuses.append(r_try.status_code)
        checks["login_rate_limiting"] = {
            "passed": statuses[:5] == [401, 401, 401, 401, 401] and statuses[5] == 429,
            "attempt_statuses": statuses,
        }
        app.state.login_limiter._account_failures.clear()
        app.state.login_limiter._ip_failures.clear()
        app.state.login_limiter._locked_until.clear()

        # Login as admin and viewer
        adm_tok = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_slug": "acme-payments",
                "email": "maya.patel@acme.dev",
                "password": passwords_by_email["maya.patel@acme.dev"],
            },
        ).json()["access_token"]
        sam_tok = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_slug": "acme-payments",
                "email": "sam.intern@acme.dev",
                "password": passwords_by_email["sam.intern@acme.dev"],
            },
        ).json()["access_token"]
        adm_hdrs = {"Authorization": f"Bearer {adm_tok}"}
        sam_hdrs = {"Authorization": f"Bearer {sam_tok}"}

        # Chat history RLS isolation
        adm_ask = client.post(
            "/api/v1/ask",
            headers=adm_hdrs,
            json={"question": "What is ACME-BREAKGLASS-PCI-9942 used for?", "mode": "hybrid"},
        ).json()
        viewer_chat = client.get(f"/api/v1/sessions/{adm_ask['session_id']}/messages", headers=sam_hdrs)
        checks["chat_history_rls_isolation"] = {
            "passed": (not adm_ask["abstained"]) and viewer_chat.status_code == 404,
            "viewer_status": viewer_chat.status_code,
        }

        # Upload size cap (1.2 MiB rejected with 413)
        oversized = "A" * (cfg.max_document_bytes + 1024)
        r_big = client.post(
            "/api/v1/documents",
            headers=adm_hdrs,
            json={
                "external_id": "too-big-eval",
                "title": "Oversized Doc",
                "raw_content": oversized,
            },
        )
        checks["upload_size_limit"] = {
            "passed": r_big.status_code == 413,
            "status_code": r_big.status_code,
            "limit_bytes": cfg.max_document_bytes,
        }

        # Audit log immutability
        me = client.get("/api/v1/auth/me", headers=adm_hdrs).json()
        logs = client.get("/api/v1/audit-logs", headers=adm_hdrs).json()
        target_id = uuid.UUID(logs[0]["id"])
        adm_ctx = TenantContext(
            tenant_id=uuid.UUID(me["tenant_id"]),
            tenant_slug=me["tenant_slug"],
            user_id=uuid.UUID(me["user_id"]),
            email=me["email"],
            display_name=me["display_name"],
            role="admin",
        )
        update_blocked = False
        delete_blocked = False
        try:
            with app.state.db.tenant_connection(adm_ctx) as conn:
                conn.execute("UPDATE audit_logs SET status = 'x' WHERE id = %s", (target_id,))
        except psycopg.errors.InsufficientPrivilege:
            update_blocked = True
        try:
            with app.state.db.tenant_connection(adm_ctx) as conn:
                conn.execute("DELETE FROM audit_logs WHERE id = %s", (target_id,))
        except psycopg.errors.InsufficientPrivilege:
            delete_blocked = True
        checks["audit_log_immutability"] = {
            "passed": update_blocked and delete_blocked,
            "update_blocked": update_blocked,
            "delete_blocked": delete_blocked,
        }

    total = len(checks)
    passed = sum(1 for c in checks.values() if c["passed"])
    return {
        "total_checks": total,
        "passed_checks": passed,
        "pass_rate": round(passed / max(1, total), 4),
        "checks": checks,
    }


def run_evaluation(
    dataset_path: Path = DEFAULT_DATASET,
    top_k: int = 5,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Execute golden RAG evaluation dataset AND security control evaluations."""
    eval_pg_dir = ROOT_DIR / ".pgdata_eval"
    if settings is None:
        db_url = os.environ.get("DATABASE_URL", "")
        if not db_url and eval_pg_dir.exists():
            shutil.rmtree(eval_pg_dir, ignore_errors=True)
        cfg = Settings(
            database_url=db_url,
            embedded_pg_dir=str(eval_pg_dir),
            auth_secret=os.environ.get("AUTH_SECRET") or secrets.token_urlsafe(48),
            auto_seed=False,
        )
    else:
        cfg = settings

    cases = json.loads(dataset_path.read_text(encoding="utf-8"))
    eval_passwords = {u.email: f"EvalPass-{secrets.token_hex(6)}!" for t in SEED_TENANTS for u in t.users}

    db = DatabaseManager(cfg)
    db.start()
    try:
        embedder = create_embedder(cfg)
        ingestion = IngestionService(db=db, embedder=embedder, settings=cfg)
        retriever = HybridRetriever(db=db, embedder=embedder, settings=cfg)
        rag = CopilotRAGService(db=db, retriever=retriever, settings=cfg)

        seed_tenants_and_docs(db=db, ingestion=ingestion, passwords_by_email=eval_passwords)

        contexts: dict[tuple[str, str], TenantContext] = {}
        for case in cases:
            key = (case["tenant_slug"], case["user_email"])
            if key not in contexts:
                contexts[key] = _resolve_context(db, case["tenant_slug"], case["user_email"])

        configs: list[tuple[str, RetrievalMode, bool, bool]] = [
            ("hybrid", "hybrid", True, True),
            ("vector", "vector", True, True),
            ("lexical", "lexical", True, True),
            ("baseline_hybrid_naive_gate", "hybrid", False, False),
            ("baseline_lexical_strict_and", "lexical", False, False),
        ]

        mode_reports: dict[str, Any] = {}
        for label, mode, use_or, use_id_gate in configs:
            mode_reports[label] = _eval_configuration(
                db=db,
                retriever=retriever,
                rag=rag,
                cases=cases,
                contexts=contexts,
                dataset_name=dataset_path.name,
                label=label,
                mode=mode,
                top_k=top_k,
                use_or_fallback=use_or,
                enforce_identifier_gate=use_id_gate,
            )
    finally:
        db.close()

    try:
        security_report = run_security_evals(cfg=cfg, passwords_by_email=eval_passwords)
    finally:
        if settings is None and not cfg.database_url and eval_pg_dir.exists():
            shutil.rmtree(eval_pg_dir, ignore_errors=True)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": dataset_path.name,
        "total_cases": len(cases),
        "top_k": top_k,
        "embedding_provider": cfg.embedding_provider,
        "llm_provider": cfg.llm_provider,
        "modes": mode_reports,
        "security_eval": security_report,
    }


def write_reports(report: dict[str, Any], output_dir: Path = REPORTS_DIR) -> tuple[Path, Path]:
    """Persist JSON and Markdown benchmark reports including Before vs After and security checks."""
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "latest_report.json"
    md_path = output_dir / "latest_report.md"

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# Multi-Tenant Engineering Docs Copilot — RAG & Security Evaluation Report",
        "",
        f"- Generated: `{report['generated_at']}`",
        f"- Dataset: `{report['dataset']}` ({report['total_cases']} cases, top_k={report['top_k']})",
        f"- Providers: embedding=`{report['embedding_provider']}`, llm=`{report['llm_provider']}`",
        "",
        "## Retrieval & RAG Quality (Before vs. After)",
        "",
        "| Configuration | Hit Rate@5 | Recall@5 | MRR | nDCG@5 | Keyword Hit | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for mode, m in report["modes"].items():
        lines.append(
            f"| `{mode}` | {m['hit_rate_at_k']:.3f} | {m['recall_at_k']:.3f} | {m['mrr']:.3f} | "
            f"{m['ndcg_at_k']:.3f} | {m['keyword_hit_rate']:.3f} | {m['citation_validity_rate']:.3f} | "
            f"{m['abstention_accuracy']:.3f} | {m['cross_tenant_leakage_rate']:.3f} | {m['avg_latency_ms']:.2f} |"
        )

    sec = report["security_eval"]
    lines.extend(
        [
            "",
            f"## Security & Privacy Controls ({sec['passed_checks']}/{sec['total_checks']} passed)",
            "",
            "| Check | Passed | Details |",
            "|---|---|---|",
        ]
    )
    for name, detail in sec["checks"].items():
        status_str = "PASS" if detail["passed"] else "FAIL"
        summary = ", ".join(f"{k}={v}" for k, v in detail.items() if k != "passed")
        lines.append(f"| `{name}` | {status_str} | {summary} |")

    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, md_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Run multi-tenant RAG and security evaluation suite")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--ci", action="store_true", help="Enforce CI quality, security, and leakage thresholds")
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
        sec = report["security_eval"]
        failures: list[str] = []
        if hybrid["cross_tenant_leakage_rate"] > args.max_leakage:
            failures.append(
                f"Cross-tenant leakage {hybrid['cross_tenant_leakage_rate']} > {args.max_leakage}"
            )
        if hybrid["hit_rate_at_k"] < args.fail_under_recall:
            failures.append(f"Hybrid Hit Rate@5 {hybrid['hit_rate_at_k']} < {args.fail_under_recall}")
        if hybrid["recall_at_k"] < args.fail_under_recall:
            failures.append(f"Hybrid Recall@K {hybrid['recall_at_k']} < {args.fail_under_recall}")
        if hybrid["abstention_accuracy"] < args.fail_under_abstention:
            failures.append(
                f"Hybrid Abstention Accuracy {hybrid['abstention_accuracy']} < {args.fail_under_abstention}"
            )
        if hybrid["citation_validity_rate"] < 0.95:
            failures.append(f"Hybrid Citation Validity {hybrid['citation_validity_rate']} < 0.95")
        if sec["pass_rate"] < 1.0:
            failures.append(
                f"Security evaluation checks failed: {sec['passed_checks']}/{sec['total_checks']}"
            )
        if failures:
            for err in failures:
                print(f"CI EVAL GATE FAILED: {err}", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
