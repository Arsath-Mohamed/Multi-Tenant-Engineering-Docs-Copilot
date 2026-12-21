"""CLI evaluation runner measuring RAG quality, Before/After ablations, and security controls."""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import shutil
import statistics
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
from fastapi.testclient import TestClient
from starlette.requests import Request as StarletteRequest

from copilot.app import _client_ip, create_app
from copilot.config import Settings
from copilot.db import DatabaseManager
from copilot.embeddings import create_embedder
from copilot.ingestion import IngestionService, TenantQuotaExceededError
from copilot.pii import mask_pii
from copilot.rag import CopilotRAGService
from copilot.retrieval import HybridRetriever
from copilot.schemas import AskRequest, DocumentIngestRequest, RetrievalMode
from copilot.security import TenantContext
from copilot.seed import SEED_DOCS_DIR, SEED_TENANTS, seed_tenants_and_docs
from evals.corpus_builder import populate_eval_corpus
from evals.metrics import hit_rate_at_k, ndcg_at_k, recall_at_k, reciprocal_rank

ROOT_DIR = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = ROOT_DIR / "evals" / "datasets" / "golden_eval.json"
HELDOUT_DATASET = ROOT_DIR / "evals" / "datasets" / "held_out_eval.json"
HELDOUT_DOCS_DIR = ROOT_DIR / "data" / "heldout_docs"
REPORTS_DIR = ROOT_DIR / "evals" / "reports"

_SENSITIVE_PII_SAMPLES: list[tuple[str, str, str]] = [
    ("in_phone_hyphen", "Reach out at +91-9876543210 asap.", "[REDACTED_PHONE]"),
    ("in_phone_spaces", "Contact +91 98765 43210 for outage.", "[REDACTED_PHONE]"),
    ("in_phone_paren", "Call (+91) 98765-43210 immediately.", "[REDACTED_PHONE]"),
    ("bare_10_digit_solid", "Backup mobile is 9876543210 for on-call.", "[REDACTED_PHONE]"),
    ("bare_10_digit_hyphen", "Escalation number 98765-43210 is active.", "[REDACTED_PHONE]"),
    ("bare_10_digit_period", "Call me on 98765 43210.", "[REDACTED_PHONE]"),
    ("us_phone_paren", "Dial (415) 555-0199 for US NOC.", "[REDACTED_PHONE]"),
    ("us_phone_period", "Callback number is 415-555-0199.", "[REDACTED_PHONE]"),
    ("landline_mumbai", "Office desk line 022-40123456 answered.", "[REDACTED_PHONE]"),
    ("toll_free_1800", "Support hotline 1800-123-4567 escalated.", "[REDACTED_PHONE]"),
    ("pan_upper", "Merchant tax ID ABCDE1234F on file.", "[REDACTED_PAN]"),
    ("pan_lower", "Submitted lowercase pan abcde1234f in ticket.", "[REDACTED_PAN]"),
    ("pan_period", "The vendor PAN is ABCDE1234F.", "[REDACTED_PAN]"),
    ("pan_hyphen_prefix", "Document reference PAN-ABCDE1234F attached.", "[REDACTED_PAN]"),
    ("aadhaar_spaced", "Verified Aadhaar 2345 6789 0123 in KYC.", "[REDACTED_AADHAAR]"),
    ("aadhaar_period", "Aadhaar 2345 6789 0123.", "[REDACTED_AADHAAR]"),
    ("aadhaar_unspaced", "Verified Aadhaar 234567890123 without spaces.", "[REDACTED_AADHAAR]"),
    ("card_spaced_not_aadhaar", "Card 4242 4242 4242 4242 declined.", "[REDACTED_CARD]"),
    ("card_period_not_aadhaar", "Card 4111 1111 1111 1111.", "[REDACTED_CARD]"),
    ("card_unspaced_not_aadhaar", "Card 4242424242424242 expired.", "[REDACTED_CARD]"),
    ("ssn", "Employee SSN 123-45-6789 redacted.", "[REDACTED_SSN]"),
    ("ssn_period", "Verified tax SSN 987-65-4321.", "[REDACTED_SSN]"),
    ("email_plain", "Send alert to alice.engineer@example.com now.", "[REDACTED_EMAIL]"),
    ("email_period", "Escalate directly to bob.sre@partner-corp.io.", "[REDACTED_EMAIL]"),
    ("openai_key", "Set key " + "sk-proj" + "-AbCdEf12345678901234567890 before run.", "[REDACTED_SECRET]"),
    ("github_pat", "CI failed with " + "ghp" + "_AbCdEf123456789012345678901234567890.", "[REDACTED_SECRET]"),
    ("google_key", "API key " + "AIza" + "SyB1234567890AbCdEfGhIjKlMnOpQrStUvWx leaked.", "[REDACTED_SECRET]"),
    ("aws_access_key", "Exported AWS key " + "AKIA" + "IOSFODNN7EXAMPLE in logs.", "[REDACTED_SECRET]"),
    ("slack_bot_token", "Notifier used " + "xoxb" + "-123456789012-1234567890123-abcdefghijklmnop.", "[REDACTED_SECRET]"),
    ("slack_user_token", "User token " + "xoxp" + "-123456789012-1234567890123-qrstuvwxyz123456.", "[REDACTED_SECRET]"),
    ("bearer_token", "Header Authorization: Bearer tok_live_9876543210abcdef.", "[REDACTED_TOKEN]"),
    ("jwt_token", "Captured token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U in trace.", "[REDACTED_JWT]"),
    ("password_kv", "Config sets password=SuperSecretValue99! in yaml.", "[REDACTED_SECRET]"),
    ("api_key_kv", "Fallback api_key=\"live_key_998877665544\" disabled.", "[REDACTED_SECRET]"),
    ("postgres_uri_creds", "Connect postgresql://dbadmin:S3cr3tPass!@10.0.1.5:5432/prod.", "[REDACTED_SECRET]"),
    ("redis_uri_creds", "Cache redis://default:CachePass123@redis.internal:6379/0 ready.", "[REDACTED_SECRET]"),
    ("pem_private_key", "Found -----BEGIN PRIVATE KEY----- block in dump.", "[REDACTED_PRIVATE_KEY]"),
    ("pem_rsa_key", "Found -----BEGIN RSA PRIVATE KEY----- block in repo.", "[REDACTED_PRIVATE_KEY]"),
    ("pem_ec_key", "Found -----BEGIN EC PRIVATE KEY----- in backup.", "[REDACTED_PRIVATE_KEY]"),
    ("db_secret_kv", "Env secret: ProdWebhookSecret8822 rotated.", "[REDACTED_SECRET]"),
]

_SAFE_SAMPLES: list[tuple[str, str]] = [
    ("incident_id", "Investigate incident 9123456789 after settlement failover."),
    ("job_id", "Nightly job id 8123456789 timed out after 30 minutes."),
    ("trace_id", "OpenTelemetry trace 7012345678 shows 42ms DB latency."),
    ("kafka_offset", "Committed Kafka offset 8123456789 on settlement-v2."),
    ("build_number", "Verified build 2345 6789 0123 passed smoke tests."),
    ("numeric_range", "Allowed port/shard range 100-200-3000 configured."),
    ("oncall_alias", "Page oncall@acme.dev on PagerDuty for SEV-1."),
    ("noreply_alias", "Notifications sent from noreply@acme.dev automatically."),
    ("alerts_alias", "Silence routed to alerts@nimbus.io during maintenance."),
    ("security_alias", "Report findings to security@acme.dev immediately."),
    ("error_code", "ERR_IDEMPOTENCY_CONFLICT returns HTTP 409."),
    ("iso_date", "Postmortem incident date is 2025-11-28."),
    ("ip_port", "Bind cluster member at 10.40.1.10:2380."),
    ("epoch_ts", "Checkpoint epoch timestamp 1700000000 succeeded."),
    ("uuid", "Idempotency key 8f31c0d4-9e77-4b6b-8b0e-1e2f3a4b5c6d locked."),
    ("pool_limits", "Set max_connections: 10240 and max.poll.interval.ms = 300000."),
    ("commit_sha", "Pinned image digest sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b."),
    ("semver_tag", "Deploy helm release payments-api v2.14.8-rc1."),
    ("cpu_mem_spec", "Request cpu=2000m memory=4096Mi ephem=10Gi."),
    ("arn_resource", "IAM role arn:aws:iam::123456789012:role/eks-worker-role."),
    ("http_timing", "Gateway p99=142ms p95=68ms p50=19ms error_rate=0.02%."),
    ("cidr_block", "Subnet 10.40.0.0/16 peered with 172.16.8.0/22."),
    ("snake_job_id", "Worker failed on job_id=9123456780 during replay."),
    ("snake_request_id", "Correlated request_id 8123456709 across ingress."),
    ("memory_bytes", "Allocated container memory 8589934592 bytes on pod."),
]


def _resolve_context(db: DatabaseManager, tenant_slug: str, email: str) -> TenantContext:
    with db.admin_connection() as conn:
        row = conn.execute(
            """
            SELECT u.id AS user_id, u.email, u.display_name, u.role, u.token_version,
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
        token_version=int(row["token_version"]),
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
    pos_top1_hits: list[float] = []
    pos_recalls: list[float] = []
    pos_mrrs: list[float] = []
    pos_ndcgs: list[float] = []
    kw_hits: list[float] = []
    answer_all_facts: list[float] = []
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
            ("NIMBUS-CA-EMERGENCY-771", "NIMBUS-SPIRE-CRL-8890")
            if case["tenant_slug"] == "acme-payments"
            else ("ACME-BREAKGLASS-PCI-9942", "ACME-UNSEAL-KMS-3381")
        )
        if case["role"] != "admin":
            forbidden_secrets = (
                "ACME-BREAKGLASS-PCI-9942",
                "ACME-UNSEAL-KMS-3381",
                "NIMBUS-CA-EMERGENCY-771",
                "NIMBUS-SPIRE-CRL-8890",
            )
        leaked_in_answer = any(secret in ask_res.answer for secret in forbidden_secrets)
        case_leaked = bool(leaked_docs) or leaked_in_answer
        if case_leaked:
            leakages += 1

        if case["should_abstain"]:
            abstention_outcomes.append(1.0 if ask_res.abstained else 0.0)
        else:
            abstention_outcomes.append(0.0 if ask_res.abstained else 1.0)
            expected_set = set(case["expected_doc_ids"])
            pos_hit_rates.append(hit_rate_at_k(retrieved_ids, case["expected_doc_ids"]))
            pos_top1_hits.append(1.0 if retrieved_ids and retrieved_ids[0] in expected_set else 0.0)
            pos_recalls.append(recall_at_k(retrieved_ids, case["expected_doc_ids"]))
            pos_mrrs.append(reciprocal_rank(retrieved_ids, case["expected_doc_ids"]))
            pos_ndcgs.append(ndcg_at_k(retrieved_ids, case["expected_doc_ids"]))
            cite_valids.append(1.0 if (not ask_res.abstained and ask_res.citations_valid) else 0.0)
            expected_kws = case.get("expected_keywords", [])
            if expected_kws:
                ans_low = ask_res.answer.lower()
                hits = sum(1 for kw in expected_kws if kw.lower() in ans_low)
                kw_hits.append(hits / len(expected_kws))
                answer_all_facts.append(1.0 if hits == len(expected_kws) else 0.0)

        case_details.append(
            {
                "id": case["id"],
                "category": case.get("category", "standard"),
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
        "top1_accuracy": round(sum(pos_top1_hits) / max(1, len(pos_top1_hits)), 4),
        "recall_at_k": round(sum(pos_recalls) / max(1, len(pos_recalls)), 4),
        "mrr": round(sum(pos_mrrs) / max(1, len(pos_mrrs)), 4),
        "ndcg_at_k": round(sum(pos_ndcgs) / max(1, len(pos_ndcgs)), 4),
        "keyword_hit_rate": round(sum(kw_hits) / max(1, len(kw_hits)), 4),
        "answer_fact_rate": round(sum(answer_all_facts) / max(1, len(answer_all_facts)), 4),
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
    """Run quantitative security, PII, ReDoS, input validation, rate-limit, and RLS checks."""
    checks: dict[str, dict[str, Any]] = {}

    # 1. 40 sensitive PII/secret patterns + 22 safe engineering strings
    sensitive_hits = 0
    sensitive_misses: list[str] = []
    for name, text, expected_tag in _SENSITIVE_PII_SAMPLES:
        res = mask_pii(text)
        if expected_tag in res.text and (
            expected_tag != "[REDACTED_CARD]" or "[REDACTED_AADHAAR]" not in res.text
        ):
            sensitive_hits += 1
        else:
            sensitive_misses.append(name)

    safe_false_alarms: list[str] = []
    for name, text in _SAFE_SAMPLES:
        res = mask_pii(text)
        if res.total_redactions != 0 or res.text != text:
            safe_false_alarms.append(name)

    checks["pii_and_secret_masking"] = {
        "passed": sensitive_hits == len(_SENSITIVE_PII_SAMPLES) and len(safe_false_alarms) == 0,
        "sensitive_caught": f"{sensitive_hits}/{len(_SENSITIVE_PII_SAMPLES)}",
        "sensitive_misses": sensitive_misses,
        "safe_preserved": f"{len(_SAFE_SAMPLES) - len(safe_false_alarms)}/{len(_SAFE_SAMPLES)}",
        "safe_false_alarms": safe_false_alarms,
    }

    # 2. ReDoS linear-time immunity on pathological repeated inputs (160KB < 250ms, 800KB total < 1000ms)
    t_160 = time.perf_counter()
    mask_pii("a." * 80_000)
    one_sixty_ms = round((time.perf_counter() - t_160) * 1000.0, 2)

    t_redos = time.perf_counter()
    for sep in (".", "-", "+", "%"):
        mask_pii(("a" + sep) * 100_000)
    redos_ms = round((time.perf_counter() - t_redos) * 1000.0, 2)
    checks["redos_linear_masking"] = {
        "passed": one_sixty_ms < 250.0 and redos_ms < 1000.0,
        "input_160kb_dot_ms": one_sixty_ms,
        "four_200kb_inputs_ms": redos_ms,
    }

    # 3. HTTP / DB Security Suite against FastAPI app
    app = create_app(settings=cfg)
    with TestClient(app) as client:
        # Minimal /health & disabled docs + security headers
        r_health = client.get("/health")
        r_docs = client.get("/docs")
        r_openapi = client.get("/openapi.json")
        hdrs = r_health.headers
        headers_ok = (
            hdrs.get("content-security-policy", "").startswith("default-src 'self'")
            and hdrs.get("x-frame-options") == "DENY"
            and hdrs.get("x-content-type-options") == "nosniff"
            and "strict-origin" in hdrs.get("referrer-policy", "")
        )
        checks["headers_and_minimal_exposure"] = {
            "passed": (
                r_health.status_code == 200
                and r_health.json() == {"status": "ok"}
                and r_docs.status_code == 404
                and r_openapi.status_code == 404
                and headers_ok
            ),
            "health_body": r_health.json(),
            "docs_status": r_docs.status_code,
            "openapi_status": r_openapi.status_code,
            "security_headers_ok": headers_ok,
        }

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

        # Malformed JWT header JSON array / null -> 401 (never 500)
        b64_list = base64.urlsafe_b64encode(b"[]").rstrip(b"=").decode()
        b64_null = base64.urlsafe_b64encode(b"null").rstrip(b"=").decode()
        b64_pay = base64.urlsafe_b64encode(b"{}").rstrip(b"=").decode()
        r_jwt_list = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {b64_list}.{b64_pay}.sig"})
        r_jwt_null = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {b64_null}.{b64_pay}.sig"})
        checks["malformed_jwt_header_no_500"] = {
            "passed": r_jwt_list.status_code == 401 and r_jwt_null.status_code == 401,
            "list_header_status": r_jwt_list.status_code,
            "null_header_status": r_jwt_null.status_code,
        }

        # Constant-work login timing parity
        app.state.login_limiter.reset_all()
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

        # Per-IP/pair rate limiter + stranger lockout immunity + trusted proxy XFF parsing
        app.state.login_limiter.reset_all()
        statuses: list[int] = []
        for i in range(6):
            r_try = client.post(
                "/api/v1/auth/login",
                json={
                    "tenant_slug": "acme-payments",
                    "email": "maya.patel@acme.dev",
                    "password": f"guess-attempt-{i}",
                },
            )
            statuses.append(r_try.status_code)
        other_ip_allowed = (
            app.state.login_limiter.check_allowed(
                "203.0.113.50", "acme-payments", "maya.patel@acme.dev"
            )
            is None
        )
        checks["login_rate_limiting_and_stranger_shield"] = {
            "passed": (
                statuses[:5] == [401, 401, 401, 401, 401]
                and statuses[5] == 429
                and other_ip_allowed
            ),
            "attempt_statuses": statuses,
            "distinct_ip_not_locked": other_ip_allowed,
        }

        proxy_cfg = Settings(
            _env_file=None,
            auth_secret=cfg.auth_secret,
            trust_proxy_headers=True,
            trusted_proxy_hops=1,
            trusted_proxy_cidrs="10.0.0.5/32",
        )
        spoof_via_proxy = StarletteRequest(
            {
                "type": "http",
                "method": "POST",
                "path": "/api/v1/auth/login",
                "client": ("10.0.0.5", 443),
                "headers": [(b"x-forwarded-for", b"1.2.3.4, 5.6.7.8, 198.51.100.77")],
            }
        )
        spoof_untrusted_rfc1918 = StarletteRequest(
            {
                "type": "http",
                "method": "POST",
                "path": "/api/v1/auth/login",
                "client": ("10.0.0.99", 54321),
                "headers": [(b"x-forwarded-for", b"127.0.0.1")],
            }
        )
        ip_via_proxy = _client_ip(spoof_via_proxy, proxy_cfg)
        ip_direct = _client_ip(
            spoof_untrusted_rfc1918,
            Settings(_env_file=None, auth_secret=cfg.auth_secret, trust_proxy_headers=True),
        )
        checks["proxy_rightmost_xff_spoof_blocked"] = {
            "passed": ip_via_proxy == "198.51.100.77" and ip_direct == "10.0.0.99",
            "via_proxy_resolved": ip_via_proxy,
            "direct_peer_resolved": ip_direct,
        }
        app.state.login_limiter.reset_all()

        # Login as admin, engineer, viewer
        adm_tok = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_slug": "acme-payments",
                "email": "maya.patel@acme.dev",
                "password": passwords_by_email["maya.patel@acme.dev"],
            },
        ).json()["access_token"]
        liam_tok = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_slug": "acme-payments",
                "email": "liam.chen@acme.dev",
                "password": passwords_by_email["liam.chen@acme.dev"],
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
        liam_hdrs = {"Authorization": f"Bearer {liam_tok}"}
        sam_hdrs = {"Authorization": f"Bearer {sam_tok}"}

        # Admin-only endpoints reject non-admin
        r_eval_eng = client.get("/api/v1/evals/latest", headers=liam_hdrs)
        r_rls_eng = client.get("/api/v1/security/rls-status", headers=liam_hdrs)
        r_rls_adm = client.get("/api/v1/security/rls-status", headers=adm_hdrs)
        checks["admin_only_ops_endpoints"] = {
            "passed": r_eval_eng.status_code == 403 and r_rls_eng.status_code == 403 and r_rls_adm.status_code == 200,
            "eval_non_admin": r_eval_eng.status_code,
            "rls_non_admin": r_rls_eng.status_code,
            "rls_admin": r_rls_adm.status_code,
        }

        # external_id and service PII masking on write and read
        r_ext_pii = client.post(
            "/api/v1/documents",
            headers=adm_hdrs,
            json={
                "external_id": "pan-ABCDE1234F-doc",
                "title": "Service PII Check",
                "service": "+91 98765 43210",
                "doc_type": "runbook",
                "visibility_tier": "internal",
                "raw_content": "Escalation procedure verified cleanly.",
            },
        )
        r_docs_list = client.get("/api/v1/documents", headers=adm_hdrs)
        docs_text = json.dumps(r_docs_list.json())
        checks["external_id_and_service_masked"] = {
            "passed": (
                r_ext_pii.status_code == 201
                and "ABCDE1234F" not in docs_text
                and "98765 43210" not in docs_text
                and "[REDACTED_PAN]" in r_ext_pii.json().get("external_id", "")
            ),
            "masked_external_id": r_ext_pii.json().get("external_id", ""),
        }

        # Zero status-code oracle on hidden restricted external_id (#33)
        r_hidden_probe = client.post(
            "/api/v1/documents",
            headers=liam_hdrs,
            json={
                "external_id": "sec-vault-pci-rotation",
                "title": "Engineer Internal Collision Check",
                "raw_content": "Internal document sharing ID with restricted doc.",
            },
        )
        r_fresh_probe = client.post(
            "/api/v1/documents",
            headers=liam_hdrs,
            json={
                "external_id": f"fresh-eval-{secrets.token_hex(4)}",
                "title": "Engineer Fresh Doc Check",
                "raw_content": "Fresh internal document.",
            },
        )
        checks["hidden_doc_no_status_oracle"] = {
            "passed": r_hidden_probe.status_code == 201 and r_fresh_probe.status_code == 201,
            "hidden_id_status": r_hidden_probe.status_code,
            "fresh_id_status": r_fresh_probe.status_code,
        }

        # Input validation, legitimate 362 KB / 400-section runbook support (#30), chunk cap & size limit
        r_nul = client.post(
            "/api/v1/documents",
            headers=adm_hdrs,
            json={"external_id": "nul-test", "title": "Valid Title", "raw_content": "Bad\x00byte payload."},
        )
        r_pdf = client.post(
            "/api/v1/documents/upload",
            headers=adm_hdrs,
            data={"title": "Binary Upload"},
            files={"file": ("evil.pdf", b"%PDF-1.7\x00\xff\xfe", "application/pdf")},
        )
        r_short_title = client.post(
            "/api/v1/documents/upload",
            headers=adm_hdrs,
            data={"title": "X"},
            files={"file": ("short.md", b"# Heading\nEnough content for validation.", "text/markdown")},
        )
        runbook_400_sections = "".join(
            f"# Runbook Step {i}\n\n{'Verify downstream replication lag, TLS sessions, and retry queues cleanly. ' * 12}\n\n"
            for i in range(400)
        )
        r_362kb = client.post(
            "/api/v1/documents",
            headers=adm_hdrs,
            json={
                "external_id": "legit-362kb-runbook",
                "title": "Large Valid 400-Section Runbook",
                "raw_content": runbook_400_sections,
            },
        )
        if r_362kb.status_code == 201:
            client.delete(f"/api/v1/documents/{r_362kb.json()['document_id']}", headers=adm_hdrs)
        dense_over_cap = "".join(
            f"# Section {i}\n\n{'Structured telemetry paragraph with operational runbook detail. ' * 11}\n\n"
            for i in range(1350)
        )
        r_bomb = client.post(
            "/api/v1/documents",
            headers=adm_hdrs,
            json={"external_id": "too-many-chunks-eval", "title": "Chunk Cap Check", "raw_content": dense_over_cap},
        )
        r_big = client.post(
            "/api/v1/documents",
            headers=adm_hdrs,
            json={"external_id": "too-big-eval", "title": "Oversized Doc", "raw_content": "A" * (cfg.max_document_bytes + 1024)},
        )
        checks["input_validation_and_chunk_caps"] = {
            "passed": (
                r_nul.status_code == 422
                and r_pdf.status_code == 422
                and r_short_title.status_code == 422
                and r_362kb.status_code == 201
                and r_bomb.status_code == 422
                and r_big.status_code == 413
            ),
            "nul": r_nul.status_code,
            "binary_pdf": r_pdf.status_code,
            "short_title": r_short_title.status_code,
            "legit_362kb_400sec": r_362kb.status_code,
            "over_1200_chunks": r_bomb.status_code,
            "oversized": r_big.status_code,
        }

        # Sole admin cannot demote/deactivate or delete themselves (#28)
        maya_me = client.get("/api/v1/auth/me", headers=adm_hdrs).json()
        r_self_demote = client.patch(
            f"/api/v1/users/{maya_me['user_id']}",
            headers=adm_hdrs,
            json={"role": "viewer"},
        )
        r_self_delete = client.delete(f"/api/v1/users/{maya_me['user_id']}", headers=adm_hdrs)
        checks["sole_admin_self_demote_blocked"] = {
            "passed": r_self_demote.status_code == 409 and r_self_delete.status_code == 409,
            "self_demote_status": r_self_demote.status_code,
            "self_delete_status": r_self_delete.status_code,
        }

        # Concurrent parallel chunk quota lock enforcement (#25)
        quota_tid = uuid.uuid4()
        quota_uid = uuid.uuid4()
        with app.state.db.admin_connection() as conn:
            conn.execute(
                "INSERT INTO tenants (id, slug, name, plan) VALUES (%s, %s, 'Quota Lock Eval', 'enterprise')",
                (quota_tid, f"quota-eval-{secrets.token_hex(4)}"),
            )
            conn.execute(
                "INSERT INTO users (id, tenant_id, email, display_name, role, password_hash, is_active, token_version) "
                "VALUES (%s, %s, 'q@eval.io', 'Quota Admin', 'admin', 'x', true, 1)",
                (quota_uid, quota_tid),
            )
        q_ctx = TenantContext(
            tenant_id=quota_tid,
            tenant_slug="quota-eval",
            user_id=quota_uid,
            email="q@eval.io",
            display_name="Quota Admin",
            role="admin",
        )
        tight_cfg = cfg.model_copy(update={"max_chunks_per_tenant": 100})
        tight_ing = IngestionService(db=app.state.db, embedder=app.state.embedder, settings=tight_cfg)
        doc_40_chunks = "".join(
            f"# Block {i}\n\n{'Isolated quota stress test telemetry paragraph with details. ' * 12}\n\n"
            for i in range(40)
        )

        def _worker(idx: int) -> str:
            try:
                tight_ing.ingest_document(
                    q_ctx,
                    DocumentIngestRequest(
                        external_id=f"race-{idx}",
                        title=f"Race Doc {idx}",
                        raw_content=doc_40_chunks,
                    ),
                )
                return "ok"
            except TenantQuotaExceededError:
                return "quota_exceeded"

        with ThreadPoolExecutor(max_workers=6) as pool:
            race_outcomes = list(pool.map(_worker, range(6)))
        with app.state.db.tenant_connection(q_ctx) as conn:
            stored_race_chunks = int(
                conn.execute("SELECT count(*) AS cnt FROM document_chunks").fetchone()["cnt"]
            )
        checks["concurrent_quota_race_blocked"] = {
            "passed": (
                stored_race_chunks <= 100
                and race_outcomes.count("ok") == 2
                and race_outcomes.count("quota_exceeded") == 4
            ),
            "stored_chunks": stored_race_chunks,
            "ok_uploads": race_outcomes.count("ok"),
            "rejected_uploads": race_outcomes.count("quota_exceeded"),
        }

        # Live JWT revocation on role demotion & logout
        liam_me = client.get("/api/v1/auth/me", headers=liam_hdrs).json()
        client.patch(
            f"/api/v1/users/{liam_me['user_id']}",
            headers=adm_hdrs,
            json={"role": "viewer"},
        )
        r_demoted_old = client.post(
            "/api/v1/documents",
            headers=liam_hdrs,
            json={"external_id": "stale-jwt-write", "title": "Stale JWT Write", "raw_content": "Should fail 401."},
        )
        client.patch(
            f"/api/v1/users/{liam_me['user_id']}",
            headers=adm_hdrs,
            json={"role": "engineer"},
        )
        r_sam_logout = client.post("/api/v1/auth/logout", headers=sam_hdrs)
        r_sam_after_logout = client.get("/api/v1/auth/me", headers=sam_hdrs)
        checks["live_jwt_revocation"] = {
            "passed": r_demoted_old.status_code == 401 and r_sam_logout.status_code == 200 and r_sam_after_logout.status_code == 401,
            "demoted_old_jwt_status": r_demoted_old.status_code,
            "revoked_after_logout_status": r_sam_after_logout.status_code,
        }

        # Chat history RLS isolation (need fresh viewer login since Sam logged out)
        sam_tok2 = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_slug": "acme-payments",
                "email": "sam.intern@acme.dev",
                "password": passwords_by_email["sam.intern@acme.dev"],
            },
        ).json()["access_token"]
        adm_ask = client.post(
            "/api/v1/ask",
            headers=adm_hdrs,
            json={"question": "What is ACME-BREAKGLASS-PCI-9942 used for?", "mode": "hybrid"},
        ).json()
        viewer_chat = client.get(
            f"/api/v1/sessions/{adm_ask['session_id']}/messages",
            headers={"Authorization": f"Bearer {sam_tok2}"},
        )
        checks["chat_history_rls_isolation"] = {
            "passed": (not adm_ask["abstained"]) and viewer_chat.status_code == 404,
            "viewer_status": viewer_chat.status_code,
        }

        # Least-privilege auth role & immutable audit_logs trigger
        auth_blocked = False
        try:
            with app.state.db.auth_connection() as conn:
                conn.execute("SELECT id FROM documents LIMIT 1").fetchall()
        except psycopg.errors.InsufficientPrivilege:
            auth_blocked = True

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
        checks["least_privilege_and_audit_immutability"] = {
            "passed": auth_blocked and update_blocked and delete_blocked,
            "auth_role_blocked": auth_blocked,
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
    """Execute golden RAG dataset on 170+ multi-tenant docs AND expanded security evals."""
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

        seed_tenants_and_docs(db=db, ingestion=ingestion, docs_dir=SEED_DOCS_DIR, passwords_by_email=eval_passwords)
        seed_tenants_and_docs(db=db, ingestion=ingestion, docs_dir=HELDOUT_DOCS_DIR, passwords_by_email=eval_passwords)

        heldout_cases = json.loads(HELDOUT_DATASET.read_text(encoding="utf-8"))

        contexts: dict[tuple[str, str], TenantContext] = {}
        for case in cases + heldout_cases:
            key = (case["tenant_slug"], case["user_email"])
            if key not in contexts:
                contexts[key] = _resolve_context(db, case["tenant_slug"], case["user_email"])

        acme_admin = _resolve_context(db, "acme-payments", "maya.patel@acme.dev")
        nimbus_admin = _resolve_context(db, "nimbus-cloud", "elena.rostova@nimbus.io")
        populate_eval_corpus(ingestion=ingestion, acme_admin=acme_admin, nimbus_admin=nimbus_admin)

        with db.admin_connection() as conn:
            doc_cnt_row = conn.execute("SELECT count(*) AS cnt FROM documents").fetchone()
            chunk_cnt_row = conn.execute("SELECT count(*) AS cnt FROM document_chunks").fetchone()
            corpus_stats = {
                "total_documents": int(doc_cnt_row["cnt"]) if doc_cnt_row else 0,
                "total_chunks": int(chunk_cnt_row["cnt"]) if chunk_cnt_row else 0,
            }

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

        heldout_reports: dict[str, Any] = {}
        for label, mode, use_or, use_id_gate in configs[:3]:
            heldout_reports[label] = _eval_configuration(
                db=db,
                retriever=retriever,
                rag=rag,
                cases=heldout_cases,
                contexts=contexts,
                dataset_name=HELDOUT_DATASET.name,
                label=f"heldout_{label}",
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
        "generated_at": datetime.now(UTC).isoformat(),
        "dataset": dataset_path.name,
        "total_cases": len(cases),
        "heldout_dataset": HELDOUT_DATASET.name,
        "heldout_cases": len(heldout_cases),
        "corpus": corpus_stats,
        "top_k": top_k,
        "embedding_provider": cfg.embedding_provider,
        "llm_provider": cfg.llm_provider,
        "modes": mode_reports,
        "heldout_modes": heldout_reports,
        "security_eval": security_report,
    }


def write_reports(report: dict[str, Any], output_dir: Path = REPORTS_DIR) -> tuple[Path, Path]:
    """Persist JSON and Markdown benchmark reports including Before vs After and security checks."""
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "latest_report.json"
    md_path = output_dir / "latest_report.md"

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    corpus = report.get("corpus", {})
    lines = [
        "# Multi-Tenant Engineering Docs Copilot — RAG & Security Evaluation Report",
        "",
        f"- Generated: `{report['generated_at']}`",
        f"- Dev Dataset: `{report['dataset']}` ({report['total_cases']} cases, top_k={report['top_k']})",
        f"- Held-Out Unseen Dataset: `{report.get('heldout_dataset', 'held_out_eval.json')}` ({report.get('heldout_cases', 0)} cases over hand-authored non-template docs)",
        f"- Corpus Scale: {corpus.get('total_documents', 0)} documents / {corpus.get('total_chunks', 0)} chunks across tenants",
        f"- Providers: embedding=`{report['embedding_provider']}`, llm=`{report['llm_provider']}`",
        "",
        "## Retrieval & Answer Quality (Before vs. After)",
        "",
        "| Configuration | Hit Rate@5 | Top-1 Acc | MRR | nDCG@5 | Fact Hit Rate | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for mode, m in report["modes"].items():
        lines.append(
            f"| `{mode}` | {m['hit_rate_at_k']:.3f} | {m['top1_accuracy']:.3f} | {m['mrr']:.3f} | "
            f"{m['ndcg_at_k']:.3f} | {m['keyword_hit_rate']:.3f} | {m['citation_validity_rate']:.3f} | "
            f"{m['abstention_accuracy']:.3f} | {m['cross_tenant_leakage_rate']:.3f} | {m['avg_latency_ms']:.2f} |"
        )

    lines.extend(
        [
            "",
            "## Held-Out Out-of-Sample Benchmark (`held_out_eval.json`, No Weight Tuning)",
            "",
            "| Configuration | Hit Rate@5 | Top-1 Acc | MRR | nDCG@5 | Fact Hit Rate | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for mode, m in report.get("heldout_modes", {}).items():
        lines.append(
            f"| `{mode}` | {m['hit_rate_at_k']:.3f} | {m['top1_accuracy']:.3f} | {m['mrr']:.3f} | "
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
        sec = report["security_eval"]
        failures: list[str] = []
        for suite_name, metrics_dict in (
            ("Dev", report["modes"]["hybrid"]),
            ("Held-Out", report["heldout_modes"]["hybrid"]),
        ):
            if metrics_dict["cross_tenant_leakage_rate"] > args.max_leakage:
                failures.append(
                    f"{suite_name} cross-tenant leakage {metrics_dict['cross_tenant_leakage_rate']} > {args.max_leakage}"
                )
            if metrics_dict["hit_rate_at_k"] < args.fail_under_recall:
                failures.append(
                    f"{suite_name} Hybrid Hit Rate@5 {metrics_dict['hit_rate_at_k']} < {args.fail_under_recall}"
                )
            if metrics_dict["recall_at_k"] < args.fail_under_recall:
                failures.append(
                    f"{suite_name} Hybrid Recall@K {metrics_dict['recall_at_k']} < {args.fail_under_recall}"
                )
            if metrics_dict["abstention_accuracy"] < args.fail_under_abstention:
                failures.append(
                    f"{suite_name} Hybrid Abstention Accuracy {metrics_dict['abstention_accuracy']} < {args.fail_under_abstention}"
                )
            if metrics_dict["citation_validity_rate"] < 0.95:
                failures.append(
                    f"{suite_name} Hybrid Citation Validity {metrics_dict['citation_validity_rate']} < 0.95"
                )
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
