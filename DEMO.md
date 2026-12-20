# 2-Minute Demo Script — Multi-Tenant Engineering Docs Copilot

Run locally with one command (generates restrictive `.env` secrets automatically on first boot; pass `-SeedDemo` / `SEED_DEMO=1` only for local sample tenants & one-time generated passwords):

```powershell
# Windows:
.\run.ps1 -SeedDemo

# Or run the automated security + RAG walkthrough directly:
.\.venv\Scripts\python.exe scripts\demo_walkthrough.py
```

Open `http://127.0.0.1:8000` and sign in with `Tenant Slug`, `Email`, and `Password`.

---

## 0:00 – 0:25 | Password Auth, Fail-Closed RLS & Immutable Audit Logs
1. Sign in via `POST /api/v1/auth/login` (PBKDF2-SHA256 verified password + DB-persisted rate limiter; `/api/v1/auth/tenants` returns `404` and `/docs` is disabled by default).
2. As an `admin`, inspect `GET /api/v1/security/rls-status`:
   - Role `copilot_app` (`is_superuser = false`, `bypass_rls = false`), `FORCE ROW LEVEL SECURITY` on all 8 tables, and `0` rows returned without tenant context.
   - `audit_logs` is append-only (`REVOKE UPDATE/DELETE` plus trigger `trg_audit_logs_immutable`).

## 0:25 – 0:55 | Hybrid Search & Linear-Time PII/Secret Masking
1. Ingest a runbook containing `+91-9876543210` and PAN `ABCDE1234F`.
2. Verify `[REDACTED_PHONE]` and `[REDACTED_PAN]` are persisted cleanly (while engineering IDs like `incident 9123456789` remain searchable).
3. Query `ERR_IDEMPOTENCY_CONFLICT` or `"What did we change after the connection pooling outage?"` and inspect grounded `[S1]` citations and `rrf` / `vec` / `lex` scores.

## 0:55 – 1:30 | Per-User + Per-Tier Chat RLS, Live Revocation & Cross-Tenant Isolation
1. Ask a restricted question as an `admin` (`ACME-BREAKGLASS-PCI-9942`), note the `session_id`.
2. Sign in as a `viewer` in the same tenant:
   - Restricted docs are hidden, and `GET /api/v1/sessions/{session_id}/messages` returns `404` (enforced by PostgreSQL RLS checking `user_id` and `max_visibility_tier`).
3. Demote, disable, delete, or log out a token — subsequent API calls with that JWT immediately return `401`.
4. Probe across tenants (`nimbus-cloud` asking about `acme-payments`) — returns `0` chunks and abstains cleanly.

## 1:30 – 2:00 | 170-Doc / 332-Chunk Eval Benchmark & CI Quality Gate
1. Highlight the 170-document benchmark in [README.md](README.md) (`hybrid` Hit Rate@5 = `1.000`, Abstention = `1.000`, Cross-Tenant Leakage = `0.000`, `13/13` security controls passing).
2. Highlight `.github/workflows/ci.yml` running Ruff, Bandit, pytest (including v1-to-v3 schema migrations), the 170-doc CI eval gate, and non-root Docker build.
