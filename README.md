# Multi-Tenant Engineering Docs Copilot

A production-grade multi-tenant Engineering Documentation Copilot built with **FastAPI**, **PostgreSQL Row-Level Security (RLS)**, **pgvector + full-text (`tsvector` + trigram) Hybrid Search with Reciprocal Rank Fusion (RRF)**, **grounded inline citations with abstention**, an **automated RAG evaluation harness**, and **GitHub Actions CI**.

---

## Architecture Overview

```mermaid
flowchart LR
    U["Tenant User (Bearer HS256 JWT)"] --> API["FastAPI API + Web Console"]
    API --> AUTH["Verify tenant_id & role"]
    AUTH --> POOL["psycopg Pool (non-superuser copilot_app)"]
    POOL --> TX["BEGIN; SET LOCAL app.current_tenant_id & app.current_user_role"]
    TX --> RLS["PostgreSQL Forced RLS Policies (documents, document_chunks, audit_logs, chat_*)"]
    RLS --> VEC["pgvector HNSW Cosine Search"]
    RLS --> FTS["tsvector GIN + Exact Identifier / Trigram Boost"]
    VEC --> RRF["Reciprocal Rank Fusion (RRF)"]
    FTS --> RRF
    RRF --> RAG["Grounded Synthesis + Citation Verifier + Abstention Guardrail"]
    RAG --> RESP["Cited Answer [S1..Sn] + Score Breakdown"]
```

---

## Key Capabilities

1. **Fail-Closed PostgreSQL Row-Level Security (RLS)**
   - Runs application queries under a dedicated non-superuser role (`copilot_app` with `NOSUPERUSER NOBYPASSRLS`).
   - Enforces `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` across all 8 tenant-scoped tables (`tenants`, `users`, `documents`, `document_chunks`, `chat_sessions`, `chat_messages`, `audit_logs`, `eval_runs`).
   - Binds tenant & role context strictly inside transaction-local GUCs (`set_config(..., true)`) so pooled connections never leak tenant state across requests and unset contexts fail closed (`0` rows).
   - Combines tenant isolation with **intra-tenant RBAC visibility tiers** (`public`, `internal`, `restricted` enforced directly inside SQL RLS policies for `admin`, `engineer`, and `viewer`).

2. **Structure-Aware Chunking & Hybrid Search (`pgvector` + `FTS` + Exact Code Boost + RRF)**
   - Splits Markdown/engineering specs by heading hierarchy (`section_path`) while keeping fenced code blocks intact.
   - Fuses dense semantic similarity (`pgvector` HNSW cosine distance) and lexical ranking (`ts_rank_cd` over weighted `tsvector` + exact identifier `ILIKE` + `pg_trgm` `word_similarity`) via Reciprocal Rank Fusion:
     $$\text{RRF}(d) = \frac{w_{\text{vec}}}{k + r_{\text{vec}}(d)} + \frac{w_{\text{lex}}}{k + r_{\text{lex}}(d)}$$
   - Supports zero-dependency deterministic local embeddings (`local`) or Google Gemini embeddings (`gemini-embedding-001` via `google-genai`), and grounded extractive or Gemini (`gemini-4-hydrogen`) synthesis.

3. **Grounded Citations, Abstention & Audit Trail**
   - Every factual claim carries verified `[Sk]` inline source tags mapped back to document ID, section path, visibility tier, and retrieval scores.
   - Refuses cleanly (`abstained=true`) when evidence falls below relevance thresholds or when a tenant/role lacks access.
   - Records immutable per-tenant `audit_logs` for document ingestions, deletions, and Q&A queries.

4. **RAG Evaluation Harness & CI Gate**
   - Evaluates **Hybrid RRF** vs **Vector-only** vs **Lexical-only** across `Recall@K`, `MRR`, `nDCG@K`, `Keyword Hit Rate`, `Citation Validity`, `Abstention Accuracy`, and `Cross-Tenant Leakage Rate`.
   - GitHub Actions workflow runs `ruff`, unit & RLS integration tests, RAG eval threshold gates against `pgvector/pgvector:pg16`, and Docker build verification.

---

## Quick Start

### Option A: One-Command Local Run (Embedded PostgreSQL 18.6 + pgvector)

No separate Docker or PostgreSQL daemon installation required on Windows/macOS/Linux:

```powershell
# Windows (auto-creates .venv if missing, installs deps, starts Postgres + FastAPI UI):
.\run.ps1
```

```bash
# macOS / Linux:
./run.sh

# Or inside an active environment:
python -m copilot --port 8000
```

Open `http://127.0.0.1:8000` for the interactive Engineering Copilot Web Console (or `http://127.0.0.1:8000/docs` for Swagger OpenAPI). See [DEMO.md](DEMO.md) or run `python scripts/demo_walkthrough.py` for the 2-minute interactive walkthrough.

### Option B: Docker Compose (`pgvector/pgvector:pg16`)

```bash
docker compose up --build
```

### Run Tests & RAG Evaluation Benchmark

```bash
ruff check src tests evals scripts
pytest -v
python -m evals.runner --ci --fail-under-recall 0.85 --fail-under-abstention 0.90 --max-leakage 0.0
```

#### Before vs. After Improvements (`evals/datasets/golden_eval.json`, 14 cases, `top_k=5`)

| Configuration | Hit Rate@5 | Recall@5 | MRR | nDCG@5 | Keyword Hit | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hybrid` (Improved: RRF + OR fallback + ID gate) | **1.000** | **1.000** | **1.000** | **1.000** | **0.850** | **1.000** | **1.000** | **0.000** | 6.99 |
| `vector` (Dense pgvector only) | 1.000 | 1.000 | 1.000 | 1.000 | 0.783 | 0.900 | 0.929 | 0.000 | 6.02 |
| `lexical` (FTS + exact code + OR fallback) | 1.000 | 1.000 | 1.000 | 1.000 | 0.850 | 1.000 | 1.000 | 0.000 | 6.17 |
| `baseline_hybrid_naive_gate` (Before ID gate) | 1.000 | 1.000 | 1.000 | 1.000 | 0.850 | 1.000 | 0.929 | 0.000 | 3.73 |
| `baseline_lexical_strict_and` (Before OR fallback) | 0.700 | 0.700 | 0.700 | 0.700 | 0.483 | 0.700 | 0.786 | 0.000 | 3.37 |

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
│   └── 002_rls.sql                # copilot_app grants + forced RLS policies & RBAC tiers
├── src/copilot/
│   ├── app.py                     # FastAPI server, auth, documents, search, ask, RLS status
│   ├── config.py                  # Pydantic settings
│   ├── db.py                      # Database lifecycle, migrations, transaction-local RLS pool
│   ├── security.py                # HS256 JWT tokens & role guards
│   ├── chunking.py                # Heading & code-fence-aware engineering doc chunker
│   ├── embeddings.py              # LocalTechnicalEmbedder & GeminiEmbedder
│   ├── ingestion.py               # Idempotent tenant-scoped document indexing
│   ├── retrieval.py               # pgvector + FTS + exact code + RRF hybrid retriever
│   ├── rag.py                     # Grounded synthesis, citation verification, abstention
│   ├── seed.py                    # Two-tenant demo corpus loader
│   └── static/index.html          # Interactive single-page web console
├── data/seed_docs/                # Acme Payments & Nimbus Cloud engineering corpora
├── evals/                         # Golden evaluation dataset, metrics & CI gate runner
├── tests/                         # Unit tests & adversarial PostgreSQL RLS integration tests
├── .github/workflows/ci.yml       # Postgres pgvector CI pipeline + eval artifact upload
├── Dockerfile
└── docker-compose.yml
```
