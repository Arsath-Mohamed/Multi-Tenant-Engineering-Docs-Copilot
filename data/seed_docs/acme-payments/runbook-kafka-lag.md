# Runbook: Ledger Settlement Kafka Consumer Lag & DLQ Replay

## Triage Thresholds
Alert `KafkaConsumerLagHigh` pages on-call when consumer group `ledger-settlement-v2` lags more than 50,000 messages for 5 consecutive minutes or when `ERR_OFFSET_COMMIT_TIMEOUT` exceeds 10 events/minute.

## Root Cause Checklist
1. Check Grafana panel `Streaming / Ledger Consumer` for partition rebalance storms caused by long downstream DB locks exceeding `max.poll.interval.ms` (`300000` ms).
2. Inspect poison-pill deserialization errors routed to topic `settlement-dlq`.
3. Verify Postgres `core-ledger` replica lag is below 250ms before scaling consumer replicas.

## Remediation & DLQ Replay
Never bump consumer replicas above the topic partition count (`24` partitions). To safely replay poison-pill messages after deploying a schema fix, run a dry-run first:

```bash
ledger-cli dlq replay --topic settlement-dlq --group ledger-settlement-v2 --dry-run
ledger-cli dlq replay --topic settlement-dlq --group ledger-settlement-v2 --batch-size 200 --execute
```

If offsets remain stuck due to a stalled coordinator, recycle only the affected consumer pod and confirm `consumer_group_state == Stable`.
