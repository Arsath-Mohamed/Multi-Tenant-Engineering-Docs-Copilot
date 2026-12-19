# Multi-Tenant Engineering Docs Copilot

A reference Multi-Tenant Engineering Documentation Copilot built with **FastAPI**, **PostgreSQL Row-Level Security (RLS)**, **pgvector + full-text (`tsvector` + trigram) Hybrid Search with Reciprocal Rank Fusion (RRF)**, **grounded inline citations with abstention**, an **automated RAG + security evaluation harness**, and **GitHub Actions CI**.

---

## Architecture Overview

```mermaid
flowchart LR
    U["Tenant User (Email + Password -> HS256 JWT)"] --> API["FastAPI API + Login UI"]
    API --> AUTH["Rate Limiter + Constant-Work PBKDF2 + PII Masking"]
    AUTH --> POOL["psycopg Pool (non-superuser copilot_app)"]
    POOL --> TX["BEGIN; SET LOCAL tenant_id, user_id & user_role"]
    TX --> RLS["PostgreSQL Forced RLS (Docs, Per-User/Tier Chat, Immutable Audit)"]
    RLS --> VEC["pgvector HNSW Cosine Search"]
    RLS --> FTS["tsvector GIN + Exact Identifier / Trigram Boost"]
    VEC --> RRF["Reciprocal Rank Fusion (RRF)"]
    FTS --> RRF
    RRF --> RAG["Grounded Synthesis + Citation Verifier + PII Output Masking"]
    RAG --> RESP["Cited Answer [S1..Sn] + Score Breakdown"]
```

---

## Key Capabilities & Security Controls

1. **Fail-Closed Authentication, PostgreSQL Row-Level Security (RLS) & Immutability**
   - **Constant-work password auth & rate limiting**: Salted PBKDF2-HMAC-SHA256 (`600,000` iterations) with dummy-hash verification when an account does not exist (eliminating user-existence timing leaks), sliding-window login rate limiting + temporary lockout (`429 Too Many Requests` after 5 failures), no public user/role enumeration endpoint, `TENANT_PROVISIONING_KEY`-gated tenant creation (`POST /api/v1/tenants`), fail-closed `AUTH_SECRET` validation (`>= 32` chars, rejects placeholders), and `AUTO_SEED=false` by default.
   - **Non-superuser DB role & forced RLS**: Runs queries under `copilot_app` (`NOSUPERUSER NOBYPASSRLS`) with `FORCE ROW LEVEL SECURITY` across all 8 tenant-scoped tables and transaction-local `app.current_tenant_id`, `app.current_user_id`, and `app.current_user_role`.
   - **Per-user + per-tier chat isolation**: `chat_sessions` and `chat_messages` enforce both `user_id = app_current_user_id()` and `app_can_read_tier(max_visibility_tier)` in PostgreSQL RLS so lower-role users cannot read another user's restricted chat history.
   - **Immutable append-only audit log**: `audit_logs` revokes `UPDATE`/`DELETE` from `copilot_app`, enforces `SELECT`/`INSERT`-only RLS policies, and attaches a `BEFORE UPDATE OR DELETE` PostgreSQL trigger (`trg_audit_logs_immutable`) blocking mutations even by company admins.

2. **Regex & Checksum PII Masking, Size Limits & Hybrid Search (`pgvector` + `FTS` + RRF)**
   - **Masks common PII formats**: Redacts common patterns at ingestion and response time — `+91` / `(+91)` / E.164 / bare 10-digit phone numbers (`[REDACTED_PHONE]`), uppercase & lowercase Indian PAN (`[REDACTED_PAN]`), spaced & unspaced 12-digit Aadhaar (`[REDACTED_AADHAAR]`), Luhn-validated payment cards evaluated before Aadhaar (`[REDACTED_CARD]`), US SSN (`[REDACTED_SSN]`), emails (`[REDACTED_EMAIL]`), and common API token prefixes (`[REDACTED_SECRET]`), while preserving technical error codes and ISO dates. *Limitation: regex/checksum only — unstructured PII such as person names and street addresses is not masked.*
   - **Upload size cap**: Rejects JSON payloads and streamed file uploads exceeding `MAX_DOCUMENT_BYTES` (`1,048,576` bytes / `1 MiB` default) with HTTP `413`.
   - **Structure-aware chunking & Hybrid RRF**: Splits Markdown by heading hierarchy (`section_path`) keeping fenced code blocks intact, then fuses dense similarity (`pgvector` HNSW cosine) and lexical ranking (`ts_rank_cd` + OR fallback + exact identifier `ILIKE` + `pg_trgm` `word_similarity`) via Reciprocal Rank Fusion.
   - **Providers**: Deterministic offline embeddings/synthesis (`local` + `extractive`) for CI and local testing, plus optional Google Gemini embeddings (`gemini-embedding-001`) and generation (`gemini-4-hydrogen` via `google-genai`).

3. **Grounded Citations & RAG + Security Evaluation Suite**
   - Verifies every `[Sk]` inline citation maps to retrieved sources and abstains when evidence or requested technical identifiers are absent.
   - Evaluates **Hybrid RRF** vs **Vector-only** vs **Lexical-only** vs **Baseline Ablations**, alongside automated security & privacy control checks, with CI threshold gating.

---

## Quick Start

### Option A: One-Command Local Run (Embedded PostgreSQL 18.6 + pgvector)

No separate Docker or PostgreSQL daemon installation required on Windows/macOS/Linux:

```powershell
# Windows (generates local random .env secrets automatically; pass -SeedDemo to seed sample tenants/docs):
.\run.ps1
```

```bash
# macOS / Linux:
./run.sh

# Or inside an active environment (requires AUTH_SECRET set in .env or env):
python -m copilot --port 8000
```

Open `http://127.0.0.1:8000` to sign in and use the Engineering Copilot Web Console (or `http://127.0.0.1:8000/docs` for Swagger OpenAPI). See [DEMO.md](DEMO.md) or run `python scripts/demo_walkthrough.py` for the 2-minute interactive walkthrough.

### Option B: Docker Compose (`pgvector/pgvector:pg16`)

Set `POSTGRES_PASSWORD`, `AUTH_SECRET` (`>= 32` random chars), and `APP_DB_PASSWORD` in `.env`, then run:

```bash
docker compose up --build
```

### Run Tests & RAG + Security Evaluation Suite

```bash
ruff check src tests evals scripts
pytest -v
python -m evals.runner --ci --fail-under-recall 0.85 --fail-under-abstention 0.90 --max-leakage 0.0
```

#### Measured Benchmark (`evals/datasets/golden_eval.json`, 20 cases, `top_k=5`, `local` + `extractive`)

| Configuration | Hit Rate@5 | Recall@5 | MRR | nDCG@5 | Keyword Hit | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hybrid` (Improved: RRF + OR fallback + ID gate) | **1.000** | **1.000** | **1.000** | **1.000** | **0.885** | **1.000** | **0.950** | **0.000** | 7.26 |
| `vector` (Dense pgvector only) | 1.000 | 1.000 | 1.000 | 1.000 | 0.718 | 0.846 | 0.850 | 0.000 | 6.09 |
| `lexical` (FTS + exact code + OR fallback) | 1.000 | 1.000 | 1.000 | 1.000 | 0.885 | 1.000 | 0.950 | 0.000 | 5.67 |
| `baseline_hybrid_naive_gate` (Before ID gate) | 1.000 | 1.000 | 1.000 | 1.000 | 0.769 | 0.923 | 0.850 | 0.000 | 4.17 |
| `baseline_lexical_strict_and` (Before OR fallback) | 0.538 | 0.538 | 0.538 | 0.538 | 0.372 | 0.538 | 0.700 | 0.000 | 3.82 |

#### Measured Security & Privacy Checks (7/7 Passed)

- `pii_masking`: `14/14` sensitive formats masked (including lowercase PAN, `(+91) 98765-43210`, bare 10-digit phones, unspaced Aadhaar, and Luhn cards without Aadhaar mislabeling); `0` false alarms on 6 safe engineering samples.
- `auth_and_enumeration_closed`: user list endpoint `404`, passwordless login `422`, unauthenticated tenant create `403`.
- `login_timing_parity`: known-email wrong-password `327.11 ms` median vs unknown-email `319.76 ms` median (`ratio=1.02`).
- `login_rate_limiting`: attempts 1–5 return `401`; attempt 6 blocked with `429` (`Retry-After`).
- `chat_history_rls_isolation`: viewer opening admin restricted session returns `404`.
- `upload_size_limit`: `> 1 MiB` document rejected with `413`.
- `audit_log_immutability`: company admin `UPDATE` and `DELETE` on `audit_logs` both blocked (`InsufficientPrivilege`).

### Optional: Enable Google Gemini Embeddings & Generation

Copy `.env.example` to `.env` and configure:

```env
EMBEDDING_PROVIDER=gemini
LLM_PROVIDER=gemini
GEMINI_API_KEY=your-key-here
```

---

## Project Structure

```text
├── sql/
│   ├── 001_init.sql               # Core schema, pgvector HNSW, FTS GIN, trigram indexes
│   └── 002_rls.sql                # copilot_app grants, forced RLS policies & immutable audit trigger
├── src/copilot/
│   ├── app.py                     # FastAPI server, rate-limited auth, upload caps, search, ask, RLS status
│   ├── config.py                  # Fail-closed settings & AUTH_SECRET validation
│   ├── db.py                      # Database lifecycle, migrations, transaction-local RLS pool
│   ├── pii.py                     # Regex/Luhn masking for common PII & token formats
│   ├── security.py                # Constant-work PBKDF2 hashing, rate limiter, HS256 JWT & RBAC guards
│   ├── chunking.py                # Heading & code-fence-aware engineering doc chunker
│   ├── embeddings.py              # LocalTechnicalEmbedder & GeminiEmbedder
│   ├── ingestion.py               # Size-capped, PII-masked tenant-scoped document indexing
│   ├── retrieval.py               # pgvector + FTS + exact code + RRF hybrid retriever
│   ├── rag.py                     # Grounded synthesis, citation verification, tier-scoped chat
│   ├── seed.py                    # Explicit CLI demo corpus loader (disabled by default)
│   └── static/index.html          # Authenticated single-page web console
├── scripts/demo_walkthrough.py    # Automated 2-minute security + RAG walkthrough
├── data/seed_docs/                # Acme Payments & Nimbus Cloud engineering corpora
├── evals/                         # 20-case golden dataset, security eval suite & CI gate runner
├── tests/                         # Unit tests & adversarial PostgreSQL RLS/security tests
├── .github/workflows/ci.yml       # Postgres pgvector CI pipeline + eval artifact upload
├── Dockerfile
└── docker-compose.yml
```
