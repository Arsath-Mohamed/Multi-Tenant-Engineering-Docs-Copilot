# Postmortem PM-2025-11: PgBouncer Pool Exhaustion During Settlement

## Incident Summary
On November 28, 2025, checkout authorization latency spiked to 14 seconds p99 for 22 minutes and 4.8% of requests failed with `ERR_PGBOUNCER_WAIT_TIMEOUT`.

## Root Cause
A batch reconciliation worker deployed with `psycopg` server-side prepared statements exhausted `PgBouncer` transaction pool connections (`default_pool_size = 80`) because prepared statement pins forced connections into session-hold behavior while `max_client_conn` was capped at `2500`.

## Resolution & Action Items
- Disabled automatic prepared statements (`prepare_threshold=None`) on all transaction-pooled services.
- Raised `default_pool_size` from `80` to `140` on the settlement PgBouncer cluster and added a dedicated pool `batch_ro` for reconciliation jobs.
- Added alert rule `PgBouncerClientWaitSeconds > 0.5` wired directly to `#eng-payments-oncall`.
