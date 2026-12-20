# ADR-009: Webhook HMAC Replay Window

## Decision
Outbound webhooks include `X-Acme-Signature` computed via HMAC-SHA256 over `{timestamp}.{raw_body}` and reject callbacks outside a 300-second clock skew tolerance (`ERR_WEBHOOK_REPLAY_WINDOW`, HTTP 401).

## Operational Notes
- Store processed delivery IDs in a 10-minute sliding deduplication bloom filter before dispatching retries.
- Never parse signatures from query parameters; headers only.
