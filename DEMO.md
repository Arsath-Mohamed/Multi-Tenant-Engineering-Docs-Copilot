# 2-Minute Demo Script — Multi-Tenant Engineering Docs Copilot

Run locally with one command (generates fresh `.env` secrets automatically on first boot; pass `-SeedDemo` / `SEED_DEMO=1` only if you want sample tenants & generated one-time passwords):

```powershell
# Windows (with sample demo accounts & one-time generated passwords printed to console):
.\run.ps1 -SeedDemo

# Or run the automated security + RAG walkthrough directly:
.\.venv\Scripts\python.exe scripts\demo_walkthrough.py
```

Open `http://127.0.0.1:8000` and sign in with `Tenant Slug`, `Email`, and `Password`.

---

## 0:00 – 0:25 | Password Auth, Fail-Closed RLS & Immutable Audit Logs
1. Sign in via `POST /api/v1/auth/login` (requiring PBKDF2-SHA256 verified password; no user enumeration endpoint exists).
2. Open the **PostgreSQL RLS & Evals** tab.
3. Show:
   - Role `copilot_app` (`is_superuser = false`, `bypass_rls = false`), `FORCE ROW LEVEL SECURITY` on all 8 tables, and `0` rows returned without tenant context.
   - `audit_logs` is append-only (`REVOKE UPDATE/DELETE`, no `UPDATE/DELETE` RLS policy, plus trigger `trg_audit_logs_immutable`).

## 0:25 – 0:55 | Hybrid Search & Masking Common PII Formats
1. Open **Docs & Ingestion** and ingest text containing `+91-9876543210` and PAN `ABCDE1234F`.
2. Show `pii_redactions` count returned on ingestion and confirm `[REDACTED_PHONE]` / `[REDACTED_PAN]` appear in both stored chunks and `/api/v1/ask` responses.
3. Run a hybrid query (`ERR_IDEMPOTENCY_CONFLICT`) and inspect `[S1]` citations and `rrf` / `vec` / `lex` scores.

## 0:55 – 1:30 | Per-User + Per-Tier Chat RLS & Cross-Tenant Isolation
1. Ask a restricted question as an `admin` (`ACME-BREAKGLASS-PCI-9942`), note the `session_id`.
2. Sign in as a `viewer` in the same tenant:
   - Restricted docs are invisible, and `GET /api/v1/sessions/{session_id}/messages` returns `404` (enforced by PostgreSQL RLS checking `user_id` and `max_visibility_tier`).
3. Probe across tenants (`nimbus-cloud` asking about `acme-payments`) — returns `0` chunks and abstains cleanly.

## 1:30 – 2:00 | RAG Eval Benchmark & CI Quality Gate
1. View the **Before vs. After** benchmark table (`Hit Rate@5 = 1.000`, `Abstention Acc = 0.950`, `Cross-Tenant Leakage = 0.0%`, `Security Checks = 7/7 PASS`).
2. Highlight `.github/workflows/ci.yml` verifying Ruff, adversarial security & RLS tests, eval gates, and Docker build against `pgvector/pgvector:pg16`.
