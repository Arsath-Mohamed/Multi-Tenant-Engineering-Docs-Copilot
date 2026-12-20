# Multi-Tenant Engineering Docs Copilot — RAG & Security Evaluation Report

- Generated: `2026-12-20T15:05:51.970896+00:00`
- Dev Dataset: `golden_eval.json` (30 cases, top_k=5)
- Held-Out Unseen Dataset: `held_out_eval.json` (16 cases over hand-authored non-template docs)
- Corpus Scale: 182 documents / 344 chunks across tenants
- Providers: embedding=`local`, llm=`extractive`

## Retrieval & Answer Quality (Before vs. After)

| Configuration | Hit Rate@5 | Top-1 Acc | MRR | nDCG@5 | Fact Hit Rate | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hybrid` | 1.000 | 0.789 | 0.879 | 0.909 | 0.921 | 1.000 | 1.000 | 0.000 | 43.64 |
| `vector` | 0.842 | 0.789 | 0.816 | 0.823 | 0.737 | 0.842 | 0.900 | 0.000 | 44.42 |
| `lexical` | 0.947 | 0.842 | 0.895 | 0.908 | 0.886 | 1.000 | 1.000 | 0.000 | 45.15 |
| `baseline_hybrid_naive_gate` | 0.842 | 0.789 | 0.816 | 0.823 | 0.737 | 0.842 | 0.867 | 0.000 | 26.95 |
| `baseline_lexical_strict_and` | 0.684 | 0.684 | 0.684 | 0.684 | 0.649 | 0.684 | 0.800 | 0.000 | 24.55 |

## Held-Out Out-of-Sample Benchmark (`held_out_eval.json`, No Weight Tuning)

| Configuration | Hit Rate@5 | Top-1 Acc | MRR | nDCG@5 | Fact Hit Rate | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hybrid` | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 47.14 |
| `vector` | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 45.67 |
| `lexical` | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 45.96 |

## Security & Privacy Controls (17/17 passed)

| Check | Passed | Details |
|---|---|---|
| `pii_and_secret_masking` | PASS | sensitive_caught=40/40, sensitive_misses=[], safe_preserved=25/25, safe_false_alarms=[] |
| `redos_linear_masking` | PASS | input_160kb_dot_ms=75.33, four_200kb_inputs_ms=386.31 |
| `headers_and_minimal_exposure` | PASS | health_body={'status': 'ok'}, docs_status=404, openapi_status=404, security_headers_ok=True |
| `auth_and_enumeration_closed` | PASS | enum_status=404, passwordless_status=422, unauth_tenant_status=403 |
| `malformed_jwt_header_no_500` | PASS | list_header_status=401, null_header_status=401 |
| `login_timing_parity` | PASS | known_email_median_ms=285.45, unknown_email_median_ms=283.92, ratio=1.01 |
| `login_rate_limiting_and_stranger_shield` | PASS | attempt_statuses=[401, 401, 401, 401, 401, 429], distinct_ip_not_locked=True |
| `proxy_rightmost_xff_spoof_blocked` | PASS | via_proxy_resolved=198.51.100.77, direct_peer_resolved=203.0.113.99 |
| `admin_only_ops_endpoints` | PASS | eval_non_admin=403, rls_non_admin=403, rls_admin=200 |
| `external_id_and_service_masked` | PASS | masked_external_id=pan-[REDACTED_PAN]-doc |
| `hidden_doc_no_status_oracle` | PASS | hidden_id_status=201, fresh_id_status=201 |
| `input_validation_and_chunk_caps` | PASS | nul=422, binary_pdf=422, short_title=422, legit_362kb_400sec=201, over_1200_chunks=422, oversized=413 |
| `sole_admin_self_demote_blocked` | PASS | self_demote_status=409, self_delete_status=409 |
| `concurrent_quota_race_blocked` | PASS | stored_chunks=80, ok_uploads=2, rejected_uploads=4 |
| `live_jwt_revocation` | PASS | demoted_old_jwt_status=401, revoked_after_logout_status=401 |
| `chat_history_rls_isolation` | PASS | viewer_status=404 |
| `least_privilege_and_audit_immutability` | PASS | auth_role_blocked=True, update_blocked=True, delete_blocked=True |
