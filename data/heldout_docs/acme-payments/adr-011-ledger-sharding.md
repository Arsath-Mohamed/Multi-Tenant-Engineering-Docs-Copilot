# ADR-011: Merchant Account Shard Rebalancing

## Decision
Ledger writes route by deterministic Murmur3 hash on `merchant_account_id` across 64 logical shards.

## Rebalance Procedure
Run `shard-ops move --drain-shard` during low-traffic windows while enforcing a 15-second Postgres advisory lease to prevent split-brain dual writes.
