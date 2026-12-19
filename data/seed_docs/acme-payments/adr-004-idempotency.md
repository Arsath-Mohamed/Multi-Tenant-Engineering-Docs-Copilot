# ADR-004: Distributed Idempotency Keys & Conflict Handling

## Context
Charge and payout endpoints on `payments-api` receive aggressive retries from mobile SDKs and partner webhooks. Without deterministic deduplication, transient 502 responses can double-charge merchant settlements.

## Decision
Every mutating endpoint (`POST /v2/charges`, `POST /v2/payouts`) requires an `X-Idempotency-Key` UUIDv4 header scoped per `merchant_id`.

### Two-Tier Locking Flow
1. Acquire a short-lived Redis lease (`SET idemp:{merchant_id}:{key} NX PX 30000`) with a 250ms spin retry before touching PostgreSQL.
2. Persist canonical SHA-256 `request_payload_hash` and serialized response inside the `idempotency_records` table in the same database transaction as the ledger entry.
3. Retain idempotency records for 72 hours before archival compaction.

## Error Codes and Edge Cases
- **ERR_IDEMPOTENCY_CONFLICT (HTTP 409)**: Raised when a client reuses an existing `X-Idempotency-Key` with a different canonical request body hash. Callers must generate a fresh UUIDv4 key instead of retrying.
- **ERR_IDEMPOTENCY_IN_PROGRESS (HTTP 425)**: Raised when an in-flight request still holds the Redis lease after 250ms. Clients should back off 500ms with jitter and retry with the identical payload.

```json
{
  "error": "ERR_IDEMPOTENCY_CONFLICT",
  "http_status": 409,
  "idempotency_key": "8f31c0d4-9e77-4b6b-8b0e-1e2f3a4b5c6d",
  "action": "mint_new_key"
}
```
