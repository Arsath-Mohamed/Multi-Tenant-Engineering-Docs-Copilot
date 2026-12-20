# Multi-Tenant Engineering Docs Copilot — RAG & Security Evaluation Report

- Generated: `2026-12-20T13:26:41.078705+00:00`
- Dataset: `golden_eval.json` (30 cases, top_k=5)
- Corpus Scale: 170 documents / 332 chunks across tenants
- Providers: embedding=`local`, llm=`extractive`

## Retrieval & Answer Quality (Before vs. After)

| Configuration | Hit Rate@5 | Top-1 Acc | MRR | nDCG@5 | Fact Hit Rate | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hybrid` | 1.000 | 0.895 | 0.925 | 0.944 | 0.965 | 1.000 | 1.000 | 0.000 | 47.55 |
| `vector` | 0.842 | 0.842 | 0.842 | 0.842 | 0.763 | 0.842 | 0.900 | 0.000 | 47.12 |
| `lexical` | 0.947 | 0.895 | 0.921 | 0.928 | 0.912 | 1.000 | 1.000 | 0.000 | 48.14 |
| `baseline_hybrid_naive_gate` | 0.842 | 0.842 | 0.842 | 0.842 | 0.763 | 0.842 | 0.867 | 0.000 | 26.89 |
| `baseline_lexical_strict_and` | 0.684 | 0.684 | 0.684 | 0.684 | 0.649 | 0.684 | 0.800 | 0.000 | 23.61 |

## Security & Privacy Controls (13/13 passed)

| Check | Passed | Details |
|---|---|---|
| `pii_and_secret_masking` | PASS | sensitive_caught=40/40, sensitive_misses=[], safe_preserved=22/22, safe_false_alarms=[] |
| `redos_linear_masking` | PASS | input_160kb_dot_ms=79.14, four_200kb_inputs_ms=359.07 |
| `headers_and_minimal_exposure` | PASS | health_body={'status': 'ok'}, docs_status=404, openapi_status=404, security_headers_ok=True |
| `auth_and_enumeration_closed` | PASS | enum_status=404, passwordless_status=422, unauth_tenant_status=403 |
| `malformed_jwt_header_no_500` | PASS | list_header_status=401, null_header_status=401 |
| `login_timing_parity` | PASS | known_email_median_ms=312.15, unknown_email_median_ms=288.16, ratio=1.08 |
| `login_rate_limiting` | PASS | attempt_statuses=[401, 401, 401, 401, 401, 429] |
| `admin_only_ops_endpoints` | PASS | eval_non_admin=403, rls_non_admin=403, rls_admin=200 |
| `external_id_and_service_masked` | PASS | masked_external_id=pan-[REDACTED_PAN]-doc |
| `input_validation_and_chunk_caps` | PASS | nul=422, binary_pdf=422, short_title=422, hidden_conflict=409, chunk_bomb=422, oversized=413 |
| `live_jwt_revocation` | PASS | demoted_old_jwt_status=401, revoked_after_logout_status=401 |
| `chat_history_rls_isolation` | PASS | viewer_status=404 |
| `least_privilege_and_audit_immutability` | PASS | auth_role_blocked=True, update_blocked=True, delete_blocked=True |
