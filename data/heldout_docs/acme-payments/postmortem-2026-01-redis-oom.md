# Postmortem PM-2026-01: Redis Lua Key Leak OOM

## Summary
Cache evictions stalled for 14 minutes on Redis Sentinel shards after a deployment omitted TTL expiration inside a Lua sliding-counter script (`ERR_REDIS_OOM_LUA`).

## Remediations
- Added explicit `EXPIRE` inside the atomic Lua script and raised `maxmemory-samples` from `5` to `10`.
- Enabled alert `RedisUnexpiringKeysRatio > 0.15` routed to `#eng-payments-oncall`.
