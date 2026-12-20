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
    VEC --> RRF["Hybrid RRF Fusion (k=15)"]
    FTS --> RRF
    RRF --> RAG["Grounded Synthesis + Citation Verifier + Entity Gate"]
    RAG --> RESP["Cited Answer [S1..Sn] + Score Breakdown"]
```

---

## Key Capabilities & Security Controls

1. **Zero-Runtime-Superuser PostgreSQL Auth & Forced RLS**
   - **Least-privilege DB separation**: Regular data traffic runs on `copilot_app` (`NOSUPERUSER NOBYPASSRLS`) with `FORCE ROW LEVEL SECURITY` across all 8 tenant-scoped tables. Login lookups, tenant provisioning, persistent login rate limiting (`login_attempts` bounded by `RATE_LIMIT_MAX_ENTRIES`), password rotation, and token revocation (`revoked_tokens`) run via `copilot_auth` using narrow `SECURITY DEFINER` helpers — with zero `SELECT` privileges on `documents`, `document_chunks`, `chat_sessions`, `chat_messages`, or `audit_logs`.
   - **Live database session verification on every request**: Every JWT carries `jti` and `ver` (`token_version`) claims; `get_tenant_context` validates against PostgreSQL on every request so role demotions (`PATCH /api/v1/users/{id}`), account disabling, deletion (`DELETE /api/v1/users/{id}`), password changes (`POST /api/v1/auth/change-password`), and logouts (`POST /api/v1/auth/logout`) revoke stale tokens immediately (`401`).
   - **Constant-work login & persistent lockout**: Salted PBKDF2-HMAC-SHA256 (`600,000` iterations) executes full dummy-hash verification for unknown emails, paired with DB-persisted account and IP sliding-window lockouts (`429 Retry-After`), no user enumeration endpoint (`404`), malformed JWT header protection (`[]`/`null` -> `401`), and `TENANT_PROVISIONING_KEY`-gated tenant creation.
   - **Browser hardening & minimal unauthenticated exposure**: Sets strict `Content-Security-Policy` (`default-src 'self'`, externalized JS/CSS), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Strict-Transport-Security`; returns only `{"status": "ok"}` on `/health`; disables `/docs`, `/redoc`, and `/openapi.json` by default (`ENABLE_API_DOCS=false`); and restricts `/api/v1/security/rls-status` and `/api/v1/evals/latest` to `admin` callers.
   - **Per-user + per-tier chat isolation & immutable audit logs**: `chat_sessions` and `chat_messages` restrict visibility by both `user_id` and `app_can_read_tier(max_visibility_tier)`, while `audit_logs` enforces `SELECT`/`INSERT`-only privileges plus trigger `trg_audit_logs_immutable`.
   - **Idempotent schema migrations**: `sql/001_init.sql`, `sql/002_migrations.sql`, and `sql/003_rls.sql` cleanly upgrade legacy v1 databases forward (adding auth columns, `embedding_model`/`embedding_dim`, `chat_messages.user_id`, backfills, and indexes) without wiping data.

2. **Linear-Time $O(N)$ PII/Secret Masking, Input Caps & Hybrid Search**
   - **Masks common PII & secret formats without ReDoS**: Scans `@` and `://` indices directly and uses flat non-backtracking patterns (`160 KB` adversarial dot/hyphen/plus/percent inputs finish in `< 100 ms` total) to redact `+91`/`(+91)`/landline/`1800-`/bare 10-digit phones, uppercase/lowercase PAN (including trailing periods and `PAN-...` prefixes), spaced/unspaced Aadhaar, Luhn-validated payment cards (prioritized before Aadhaar), SSNs, personal emails, AWS `AKIA`, Slack `xox*-`, `Bearer`, JWTs (`[REDACTED_JWT]`), key=value secrets (`password=...`), credential URIs (`postgres://...`), and PEM private keys — across document bodies, `external_id`, `service`, `title`, and `source_uri` — while preserving operational IDs (`incident ...`, `job id ...`, `trace ...`, `Kafka offset ...`, `build ...`, shard ranges `100-200-3000`, and `oncall@` aliases).
   - **Honest scope note**: Redaction is regex- and Luhn-checksum-based; unstructured PII such as person names and street addresses is not detected or masked. Masking runs prior to persistent indexing so raw PII in masked fields is not stored verbatim.
   - **Hostile-input validation & tenant chunk quotas**: Rejects NUL bytes, binary/non-UTF-8 file uploads, invalid schema parameters (`422`), hidden restricted `external_id` collisions (`409`), payloads over `1 MiB` (`413`), coalesces micro-heading bombs safely, and bounds chunk creation via `MAX_CHUNKS_PER_DOCUMENT=200` (`422`) and `MAX_CHUNKS_PER_TENANT=5000` (`429`).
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

- **Tests & Coverage**: `19/19` tests passing (`92%` statement coverage across `src/`, `0` Bandit issues, `0` `assert` statements in `src/`).
- **Multi-Tenant Evaluation (`evals/datasets/golden_eval.json` across 170 documents / 332 chunks, `top_k=5`, `local` + `extractive`)**:

| Configuration | Hit Rate@5 | Top-1 Acc | MRR | nDCG@5 | Fact Hit Rate | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hybrid` | **1.000** | **0.895** | **0.925** | **0.944** | **0.965** | **1.000** | **1.000** | **0.000** | 47.55 |
| `lexical` | 0.947 | 0.895 | 0.921 | 0.928 | 0.912 | 1.000 | 1.000 | 0.000 | 48.14 |
| `vector` | 0.842 | 0.842 | 0.842 | 0.842 | 0.763 | 0.842 | 0.900 | 0.000 | 47.12 |
| `baseline_hybrid_naive_gate` | 0.842 | 0.842 | 0.842 | 0.842 | 0.763 | 0.842 | 0.867 | 0.000 | 26.89 |
| `baseline_lexical_strict_and` | 0.684 | 0.684 | 0.684 | 0.684 | 0.649 | 0.684 | 0.800 | 0.000 | 23.61 |

- **Security & Privacy Controls (`13/13` checks passing)**:
  - `pii_and_secret_masking`: `40/40` sensitive patterns caught; `22/22` safe engineering strings preserved (`0` false alarms).
  - `redos_linear_masking`: `160 KB` adversarial dot-prefix input completed in `79.14 ms`; `4 × 200 KB` (`.`, `-`, `+`, `%`) inputs completed in `359.07 ms`.
  - `headers_and_minimal_exposure`: `/health` returns `{"status": "ok"}`; `/docs` & `/openapi.json` return `404`; CSP / `X-Frame-Options` / `nosniff` / `Referrer-Policy` headers verified.
  - `auth_and_enumeration_closed` (`404` / `422` / `403`), `malformed_jwt_header_no_500` (`401`), `login_timing_parity` (`ratio=1.08`), `login_rate_limiting` (cross-IP `429`), `admin_only_ops_endpoints`, `external_id_and_service_masked`, `input_validation_and_chunk_caps` (NUL, binary PDF, 1-char title `422`, hidden `external_id` `409`, chunk cap `422`, oversized `413`), `live_jwt_revocation` (demotion & logout), `chat_history_rls_isolation` (`404`), `least_privilege_and_audit_immutability` (`copilot_auth` denied data reads; `audit_logs` `UPDATE`/`DELETE` blocked).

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
├── evals/
│   ├── corpus_builder.py          # 160-doc multi-domain distractor corpus generator
│   ├── datasets/golden_eval.json  # 30 paraphrase, typo, RBAC, unanswerable & leakage cases
│   └── runner.py                  # RAG ablation runner + 13 automated security control checks
├── tests/                         # Unit tests (including mocked Gemini & CLI) + Postgres/migration integration tests
├── .github/workflows/ci.yml       # Ruff, Bandit, pytest, 170-doc eval gate & Docker build
├── Dockerfile & requirements.lock # Non-root container, HEALTHCHECK, pinned runtime lockfile
└── docker-compose.yml             # Private internal Postgres + copilot app service
```
