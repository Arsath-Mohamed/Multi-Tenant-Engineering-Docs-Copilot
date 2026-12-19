# Postmortem PM-2025-10: BGP Route Flap & Envoy mTLS Cascade

## Incident Summary
On October 14, 2025, `us-east-1` edge ingress dropped 38% of customer traffic for 17 minutes due to BGP session resets coupled with Envoy upstream connection pool saturation.

## Root Cause
An expired RPKI validator cache triggered `ERR_BGP_RPKI_STALE_VRO`, causing edge routers to drop valid prefixes and oscillate routes across availability zones. Reconnecting mTLS handshakes overwhelmed Envoy listeners configured below peak burst limits.

## Mitigations
- Configured RPKI cache pinning with a 4-hour grace stale window and redundant Routinator instances.
- Increased Envoy circuit breaker `max_connections: 10240` and `max_pending_requests: 4096` on tier-1 edge clusters.
- Escalation Slack channel: `#nimbus-net-oncall`.
