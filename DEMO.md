# 2-Minute Demo Script — Multi-Tenant Engineering Docs Copilot

Run the app with one command:

```powershell
# Windows (zero external DB needed)
.\run.ps1
# Or Docker Compose (PostgreSQL 16 + pgvector)
docker compose up --build
```

Open `http://127.0.0.1:8000` (or run `python scripts/demo_walkthrough.py` for an automated terminal walkthrough).

---

## 0:00 – 0:25 | Architecture & Fail-Closed PostgreSQL RLS
1. Open the **PostgreSQL RLS & Evals** tab (`http://127.0.0.1:8000`).
2. Highlight that queries execute under the non-superuser role `copilot_app` (`is_superuser = false`, `bypass_rls = false`) with `FORCE ROW LEVEL SECURITY` enabled on all 8 tables.
3. Point to the live comparison card:
   - **Unset context**: `0 docs / 0 chunks` (fail-closed)
   - **Scoped tenant context**: `5 docs / N chunks`

## 0:25 – 0:55 | Hybrid Search (`pgvector` + FTS + Exact Code + RRF)
1. Switch to **Copilot & Hybrid Search** as `Acme Payments Engineering` (`Maya Patel [admin]`).
2. Click **`Acme: ERR_IDEMPOTENCY_CONFLICT`**.
3. Show the grounded response with `[S1]` inline citations and inspect the right-hand **RRF Breakdown** (`rrf`, `vec`, `lex` scores) and `< 10 ms` retrieval latency.

## 0:55 – 1:30 | Intra-Tenant RBAC & Cross-Tenant Isolation Proof
1. Switch the Identity dropdown from `Maya Patel [admin]` to `Liam Chen [engineer]` and click **`Acme Restricted: PCI HSM key`**.
   - Postgres RLS blocks `sec-vault-pci-rotation` (`restricted`), so the copilot abstains cleanly without leaking `ACME-BREAKGLASS-PCI-9942`.
2. Switch back to `Maya Patel [admin]` and click **`Cross-Tenant Probe`** (asking about Nimbus's `NIMBUS-CA-EMERGENCY-771` and `ERR_ETCD_MVCC_SPACE_EXCEEDED`).
   - Returns `0` Nimbus chunks and cleanly abstains.
3. Switch Tenant to `Nimbus Cloud Control Plane` and click **`Nimbus: etcd quorum loss`** — Nimbus retrieves its own runbooks cleanly.

## 1:30 – 2:00 | RAG Evals & CI Quality Gate
1. Return to **PostgreSQL RLS & Evals** and show the **RAG Evaluation Suite Benchmark** table (`Hit Rate@5 = 1.000`, `MRR = 1.000`, `Abstention Acc = 1.000`, `Cross-Tenant Leakage = 0.0%`) vs baseline ablations.
2. Mention `.github/workflows/ci.yml` runs `ruff`, `pytest` (including adversarial RLS tests), and `evals.runner --ci` against `pgvector/pgvector:pg16` on every push.
