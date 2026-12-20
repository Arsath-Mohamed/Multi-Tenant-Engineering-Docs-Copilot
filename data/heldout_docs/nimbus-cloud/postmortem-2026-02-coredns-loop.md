# Postmortem PM-2026-02: CoreDNS Search Path Amplification

## Root Cause & Fix
Kubernetes default `ndots:5` multiplied external DNS lookups 6x, triggering `ERR_DNS_NDOTS_LOOP` packet drops. Updated workloads to `ndots:2` in pod `dnsConfig` and kept the Corefile `loop` plugin active.
