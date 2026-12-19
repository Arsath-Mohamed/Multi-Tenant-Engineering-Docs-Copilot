# Multi-Tenant Engineering Docs Copilot — RAG & Security Evaluation Report

- Generated: `2026-12-19T06:50:25.964419+00:00`
- Dataset: `golden_eval.json` (20 cases, top_k=5)
- Providers: embedding=`local`, llm=`extractive`

## Retrieval & RAG Quality (Before vs. After)

| Configuration | Hit Rate@5 | Recall@5 | MRR | nDCG@5 | Keyword Hit | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hybrid` | 1.000 | 1.000 | 1.000 | 1.000 | 0.885 | 1.000 | 0.950 | 0.000 | 7.26 |
| `vector` | 1.000 | 1.000 | 1.000 | 1.000 | 0.718 | 0.846 | 0.850 | 0.000 | 6.09 |
| `lexical` | 1.000 | 1.000 | 1.000 | 1.000 | 0.885 | 1.000 | 0.950 | 0.000 | 5.67 |
| `baseline_hybrid_naive_gate` | 1.000 | 1.000 | 1.000 | 1.000 | 0.769 | 0.923 | 0.850 | 0.000 | 4.17 |
| `baseline_lexical_strict_and` | 0.538 | 0.538 | 0.538 | 0.538 | 0.372 | 0.538 | 0.700 | 0.000 | 3.82 |

## Security & Privacy Controls (7/7 passed)

| Check | Passed | Details |
|---|---|---|
| `pii_masking` | PASS | sensitive_caught=14/14, sensitive_misses=[], safe_false_alarms=0 |
| `auth_and_enumeration_closed` | PASS | enum_status=404, passwordless_status=422, unauth_tenant_status=403 |
| `login_timing_parity` | PASS | known_email_median_ms=327.11, unknown_email_median_ms=319.76, ratio=1.02 |
| `login_rate_limiting` | PASS | attempt_statuses=[401, 401, 401, 401, 401, 429] |
| `chat_history_rls_isolation` | PASS | viewer_status=404 |
| `upload_size_limit` | PASS | status_code=413, limit_bytes=1048576 |
| `audit_log_immutability` | PASS | update_blocked=True, delete_blocked=True |
