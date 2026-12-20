# Multi-Tenant Engineering Docs Copilot

A Multi-Tenant Engineering Documentation Copilot built with **FastAPI**, **PostgreSQL Row-Level Security (RLS)**, **pgvector HNSW + full-text (`tsvector` + `pg_trgm`) Hybrid Search with Reciprocal Rank Fusion (RRF)**, **grounded inline citations with abstention**, an **automated RAG + security evaluation harness**, and **GitHub Actions CI**.

---

## Architecture Overview

```mermaid
flowchart LR
    U["Tenant User (Email + Password -> Live-Checked JWT)"] --> SEC["Security Headers + Auth/Token Checks"]
    SEC --> AUTH["Postgres copilot_auth (Rate Limiter, Revocation, PBKDF2)"]
    SEC --> PII["Linear-Time O(N) PII & Secret Masker + Quotas"]
    PII --> POOL["psycopg Pool (Least-Privilege copilot_app)"]
    POOL --> TX["BEGIN; SET LOCAL tenant_id, user_id & user_role"]
    TX --> RLS["PostgreSQL Forced RLS (Docs, Per-User/Tier Chat, Immutable Audit)"]
    RLS --> VEC["pgvector HNSW (iterative_scan) Cosine"]
    RLS --> FTS["tsvector GIN + Exact ID / pg_trgm"]
    VEC --> RRF["Hybrid RRF Fusion (k=30)"]
    FTS --> RRF
    RRF --> RAG["Grounded Synthesis + Citation Verifier + Entity Gate"]
    RAG --> RESP["Cited Answer [S1..Sn] + Score Breakdown"]
```

---

## Key Capabilities & Security Controls

1. **Zero-Runtime-Superuser PostgreSQL Auth & Forced RLS**
   - **Least-privilege DB separation**: Regular data traffic runs on `copilot_app` (`NOSUPERUSER NOBYPASSRLS`) with `FORCE ROW LEVEL SECURITY` across all 8 tenant-scoped tables. Login lookups, tenant provisioning, persistent login rate limiting (`login_attempts` bounded by `RATE_LIMIT_MAX_ENTRIES`), password rotation, and token revocation (`revoked_tokens`) run via `copilot_auth` using narrow `SECURITY DEFINER` helpers — with zero `SELECT` privileges on `documents`, `document_chunks`, `chat_sessions`, `chat_messages`, or `audit_logs`.
   - **Live database session verification on every request**: Every JWT carries `jti` and `ver` (`token_version`) claims; `get_tenant_context` validates against PostgreSQL on every request so role demotions (`PATCH /api/v1/users/{id}`), account disabling, deletion (`DELETE /api/v1/users/{id}`), password changes (`POST /api/v1/auth/change-password`), and logouts (`POST /api/v1/auth/logout`) revoke stale tokens immediately (`401`). Sole active tenant admins are protected against self-demotion (`409`) and self-deactivation/deletion (`400`/`409`) to prevent tenant lockout.
   - **Constant-work login, 3-tier lockout & trusted-proxy IP resolution**: Salted PBKDF2-HMAC-SHA256 (`600,000` iterations) executes full dummy-hash verification for unknown emails. `PostgresLoginRateLimiter` separates `(tenant, email, ip)` failures (cap `5`), per-IP flooding (cap `50`), and distributed spraying (`>=20` failures across `>=4` distinct IPs while keeping previously authenticated trusted IPs unblocked so strangers cannot lock out legitimate admins). When `TRUST_PROXY_HEADERS=true`, `X-Forwarded-For` is parsed from the rightmost trusted hop (`TRUSTED_PROXY_CIDRS`, `TRUSTED_PROXY_HOPS`) rather than client-spoofed leftmost entries. Also enforces `404` (no user enumeration), malformed JWT header rejection (`[]`/`null` -> `401`), and `TENANT_PROVISIONING_KEY`-gated tenant creation.
   - **Browser hardening & minimal unauthenticated exposure**: Sets strict `Content-Security-Policy` (`default-src 'self'`, externalized JS/CSS), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Strict-Transport-Security`; returns only `{"status": "ok"}` on `/health`; disables `/docs`, `/redoc`, and `/openapi.json` by default (`ENABLE_API_DOCS=false`); and restricts `/api/v1/security/rls-status` and `/api/v1/evals/latest` to `admin` callers.
   - **Per-user + per-tier chat isolation & role-enforced audit logs**: `chat_sessions` and `chat_messages` restrict visibility by both `user_id` and `app_can_read_tier(max_visibility_tier)`, while `audit_logs` enforces `SELECT`/`INSERT`-only privileges plus trigger `trg_audit_logs_immutable` for runtime/non-superuser roles (see Known Limitations below).
   - **Idempotent schema migrations**: `sql/001_init.sql`, `sql/002_migrations.sql`, and `sql/003_rls.sql` cleanly upgrade legacy v1 databases forward (adding auth columns, tier-scoped `(tenant_id, visibility_tier, external_id)` uniqueness, `embedding_model`/`embedding_dim`, `chat_messages.user_id`, `login_attempts.meta`, backfills, and indexes) without wiping data.

2. **Linear-Time $O(N)$ PII/Secret Masking, Input Caps & Hybrid Search**
   - **Masks common PII & secret formats without ReDoS**: Scans `@` and `://` indices directly and uses flat non-backtracking patterns (`160 KB` adversarial dot/hyphen/plus/percent inputs finish in `< 100 ms` total) to redact `+91`/`(+91)`/landline/`1800-`/bare 10-digit phones, uppercase/lowercase PAN (including trailing periods and `PAN-...` prefixes), spaced/unspaced Aadhaar, Luhn-validated payment cards (prioritized before Aadhaar), SSNs, personal emails, AWS `AKIA`, Slack `xox*-`, `Bearer`, JWTs (`[REDACTED_JWT]`), key=value secrets (`password=...`), credential URIs (`postgres://...`), and PEM private keys — across document bodies, `external_id`, `service`, `title`, and `source_uri` — while preserving operational IDs (`incident ...`, `job id ...`, `job_id=...`, `request_id ...`, `trace ...`, `Kafka offset ...`, `build ...`, memory/size unit suffixes such as `8589934592 bytes`, shard ranges `100-200-3000`, and `oncall@` aliases).
   - **Honest scope note**: Redaction is regex- and Luhn-checksum-based; unstructured PII such as person names and street addresses is not detected or masked. Masking runs prior to persistent indexing so raw PII in masked fields is not stored verbatim.
   - **Hostile-input validation & race-safe tenant quotas**: Rejects NUL bytes, binary/non-UTF-8 file uploads, invalid schema parameters (`422`), payloads over `1 MiB` (`413`), coalesces micro-heading bombs safely, scopes `external_id` uniqueness per `(tenant_id, visibility_tier, external_id)` so hidden `restricted` IDs do not create a `409` status oracle for non-admins (`201` on `internal` tier), aligns `MAX_CHUNKS_PER_DOCUMENT=1200` with `1 MiB` uploads (allowing legitimate 400-section / ~362 KB runbooks while rejecting `>1200` chunks with `422`), and serializes per-tenant chunk quota checks (`MAX_CHUNKS_PER_TENANT=5000`, `429`) via transaction-scoped Postgres advisory locks (`pg_advisory_xact_lock`).
   - **Hybrid RRF + model isolation**: Queries filter by active `embedding_model` (failing fast at startup if `EMBEDDING_DIM != 384`), enable `pgvector` HNSW `iterative_scan = relaxed_order` and `ef_search = 100` after library initialization, and fuse vector similarity with balanced `ts_rank` (`{0.1, 0.45, 0.65, 1.0}`), exact identifier `ILIKE`, and `pg_trgm` `word_similarity`.
   - **Providers**: Includes an offline deterministic hashed+synonym `LocalTechnicalEmbedder` + extractive synthesizer (`local` + `extractive`) for self-contained CI and testing, plus optional `GeminiEmbedder` (`gemini-embedding-001`, HTTP timeout + `tenacity` retries) and `gemini-4-hydrogen` synthesis via `google-genai` (verified via mocked SDK unit tests; live Gemini API requires `GEMINI_API_KEY`).

---

## Quick Start

### Option A: One-Command Local Run (Embedded PostgreSQL 18.6 + pgvector)

```powershell
# Windows (generates 0600-equivalent user-only .env secrets automatically; pass -SeedDemo to load sample data):
.\run.ps1
```

```bash
# macOS / Linux (creates .env with 0600 permissions via umask 077):
./run.sh

# Or inside an active venv (requires AUTH_SECRET set in .env or env):
python -m copilot --port 8000
```

Open `http://127.0.0.1:8000` for the web console, see [DEMO.md](DEMO.md), or run `python scripts/demo_walkthrough.py`.

### Option B: Hardened Docker Compose (`pgvector/pgvector:pg16`)

Non-root `appuser`, pinned `requirements.lock`, `.dockerignore`, built-in `/health` `HEALTHCHECK`, and no host port exposed for Postgres `5432`:

```bash
# Ensure POSTGRES_PASSWORD, AUTH_SECRET (>= 32 chars), and APP_DB_PASSWORD are set in .env
docker compose up --build
```

---

## Verification, Coverage & Evaluation Results

```bash
ruff check src tests evals scripts
bandit -r src -q
pytest -v --cov=src --cov-report=term-missing
python -m evals.runner --ci --fail-under-recall 0.85 --fail-under-abstention 0.90 --max-leakage 0.0
```

- **Tests & Coverage**: `20/20` tests passing (`91%` statement coverage across `src/`, `0` Bandit issues, `0` `assert` statements in `src/`).
- **Dev Evaluation (`evals/datasets/golden_eval.json`, 30 cases across 182 documents / 344 chunks, `top_k=5`, `local` + `extractive`)**:

| Configuration | Hit Rate@5 | Top-1 Acc | MRR | nDCG@5 | Fact Hit Rate | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hybrid` | **1.000** | 0.789 | 0.879 | **0.909** | **0.921** | **1.000** | **1.000** | **0.000** | 43.64 |
| `lexical` | 0.947 | **0.842** | **0.895** | 0.908 | 0.886 | 1.000 | 1.000 | 0.000 | 45.15 |
| `vector` | 0.842 | 0.789 | 0.816 | 0.823 | 0.737 | 0.842 | 0.900 | 0.000 | 44.42 |
| `baseline_hybrid_naive_gate` | 0.842 | 0.789 | 0.816 | 0.823 | 0.737 | 0.842 | 0.867 | 0.000 | 26.95 |
| `baseline_lexical_strict_and` | 0.684 | 0.684 | 0.684 | 0.684 | 0.649 | 0.684 | 0.800 | 0.000 | 24.55 |

- **Held-Out Out-of-Sample Benchmark (`evals/datasets/held_out_eval.json`, 16 unseen queries over 12 non-template docs in `data/heldout_docs/`, no weight tuning)**:

| Configuration | Hit Rate@5 | Top-1 Acc | MRR | nDCG@5 | Fact Hit Rate | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hybrid` | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** | **1.000** | **0.000** | 47.14 |
| `vector` | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 45.67 |
| `lexical` | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 45.96 |

- **Security & Privacy Controls (`17/17` checks passing)**:
  - `pii_and_secret_masking`: `40/40` sensitive patterns caught; `25/25` safe engineering strings preserved (including `job_id=9123456780`, `request_id 8123456709`, and `memory 8589934592 bytes`, `0` false alarms).
  - `redos_linear_masking`: `160 KB` adversarial dot-prefix input completed in `75.33 ms`; `4 × 200 KB` (`.`, `-`, `+`, `%`) inputs completed in `386.31 ms`.
  - `headers_and_minimal_exposure`: `/health` returns `{"status": "ok"}`; `/docs` & `/openapi.json` return `404`; CSP / `X-Frame-Options` / `nosniff` / `Referrer-Policy` headers verified.
  - `auth_and_enumeration_closed` (`404` / `422` / `403`), `malformed_jwt_header_no_500` (`401`), `login_timing_parity` (`ratio=1.01`), `login_rate_limiting_and_stranger_shield` (cross-IP stranger lockout leaves distinct IP open), `proxy_rightmost_xff_spoof_blocked` (rightmost trusted XFF extracted; untrusted peer ignored), `admin_only_ops_endpoints`, `external_id_and_service_masked`, `hidden_doc_no_status_oracle` (`201` on both hidden and fresh `external_id`), `input_validation_and_chunk_caps` (NUL, binary PDF, 1-char title `422`, legitimate 362 KB / 400-sec runbook `201`, >1200 chunks `422`, oversized `413`), `sole_admin_self_demote_blocked` (`409`), `concurrent_quota_race_blocked` (8 concurrent uploads under quota `100` store `80` chunks via advisory lock), `live_jwt_revocation` (demotion & logout), `chat_history_rls_isolation` (`404`), `least_privilege_and_audit_immutability` (`copilot_auth` denied data reads; `audit_logs` `UPDATE`/`DELETE` blocked for runtime roles).

---

## Known Limitations & Design Trade-offs

- **Database Superuser Scope on Audit Immutability & RLS**: PostgreSQL `FORCE ROW LEVEL SECURITY`, `SELECT`/`INSERT` role grants, and trigger `trg_audit_logs_immutable` block `copilot_app`, `copilot_auth`, and table-owner sessions from modifying or deleting `audit_logs`, but a PostgreSQL `SUPERUSER` (or host root) can disable triggers or bypass RLS. Compliance environments that protect against compromised DBAs require streaming audit events off-host to append-only / WORM storage.
- **Per-Request Live Token Check Overhead**: `get_tenant_context` checks `users.is_active`, `users.role`, `users.token_version`, and `revoked_tokens` in PostgreSQL on every request so demotions, deletions, password resets, and logouts take effect with zero delay (`401`). This intentionally trades an extra indexed database lookup per request (mitigated via enlarged connection pools `max_size=24`) for immediate revocation instead of stateless JWT caching.
- **Irreversible Regex/Luhn PII Redaction Scope**: Masking runs prior to chunking and storage, permanently redacting matched sensitive values (so unmasked secrets are never persisted or returned). Because matching relies on regex and Luhn checks rather than an NER model, free-text person names and street addresses are not masked, while numeric identifiers outside the safe-prefix/unit allowlist (or trailing unit suffixes) are permanently replaced.
- **Offline CI Corpus Scale & Mocked Gemini Coverage**: Automated CI benchmarks run against the deterministic `LocalTechnicalEmbedder` + extractive synthesizer across 182 documents (160 template-generated distractors, 10 seeded core runbooks/ADRs, and 12 hand-authored held-out documents in `data/heldout_docs/`). Live Gemini API calls (`gemini-embedding-001` and `gemini-4-hydrogen`) require `GEMINI_API_KEY` and are verified offline via mocked `google-genai` SDK unit tests; behavior beyond 40k chunks per tenant is not continuously benchmarked in CI.

---

## Project Structure

```text
├── sql/
│   ├── 001_init.sql               # Core schema, HNSW/GIN/trgm indexes, auth tables
│   ├── 002_migrations.sql         # Idempotent v1 -> v3 forward upgrades & backfills
│   └── 003_rls.sql                # copilot_app & copilot_auth SECURITY DEFINER roles + forced RLS
├── src/copilot/
│   ├── app.py                     # FastAPI routes, security headers middleware, user lifecycle
│   ├── config.py                  # Fail-closed settings & startup EMBEDDING_DIM guard
│   ├── db.py                      # Database lifecycle, migrations, separate app & auth pools
│   ├── pii.py                     # Linear-time O(N) regex/Luhn PII & secret masker
│   ├── security.py                # DB-backed login rate limiter, PBKDF2, live-checked JWTs
│   ├── chunking.py                # Structure-aware chunker with micro-section coalescing & caps
│   ├── embeddings.py              # LocalTechnicalEmbedder & retried GeminiEmbedder
│   ├── ingestion.py               # Quota-enforced, NUL-safe, masked document ingestion
│   ├── retrieval.py               # Named-param pgvector HNSW iterative_scan + FTS RRF retriever
│   ├── rag.py                     # Entity-grounded RAG synthesis, citation verifier & chat logging
│   ├── seed.py                    # Explicit CLI demo loader (AUTO_SEED=false by default)
│   └── static/                    # Externalized strict-CSP UI (index.html, styles.css, app.js)
├── data/
│   ├── heldout_docs/              # 12 hand-authored non-template held-out docs across tenants
│   └── seed_docs/                 # 10 core engineering runbooks, ADRs & postmortems
├── evals/
│   ├── corpus_builder.py          # 160-doc multi-domain distractor corpus generator
│   ├── datasets/
│   │   ├── golden_eval.json       # 30 paraphrase, typo, RBAC, unanswerable & leakage dev cases
│   │   └── held_out_eval.json     # 16 unseen out-of-sample evaluation cases (no weight tuning)
│   └── runner.py                  # Dev + Held-Out RAG ablation runner + 17 security checks
├── tests/                         # Unit tests (mocked Gemini, proxy XFF & CLI) + Postgres/migration integration tests
├── .github/workflows/ci.yml       # Ruff, Bandit, pytest, 182-doc eval gate & Docker build
├── Dockerfile & requirements.lock # Non-root container, HEALTHCHECK, pinned runtime lockfile
└── docker-compose.yml             # Private internal Postgres + copilot app service
```
