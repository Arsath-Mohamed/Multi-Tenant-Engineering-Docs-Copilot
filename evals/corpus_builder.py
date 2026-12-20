"""Deterministic engineering corpus generator for non-trivial multi-tenant retrieval evals."""

from __future__ import annotations

from copilot.ingestion import IngestionService
from copilot.schemas import DocumentIngestRequest
from copilot.security import TenantContext

_ACME_MODULES: tuple[tuple[str, str, str, str], ...] = (
    ("checkout-gateway", "runbook", "Circuit Breaker Thresholds for Upstream Acquirers", "Triggers OPEN state after 40% 5xx rate across 200 card authorizations and switches to secondary processor routing within 800ms."),
    ("fx-pricing-engine", "adr", "Deterministic Mid-Market FX Quote Lock Windows", "Locks EUR/USD and INR/USD wholesale quotes for 90 seconds using signed quote_token claims stored in PostgreSQL fx_quotes."),
    ("dispute-resolution", "runbook", "Chargeback Representment Evidence Packaging", "Collects AVS match logs, 3DSv2 CAVV receipts, and fulfillment tracking hashes into S3 prefixes locked with SSE-KMS."),
    ("webhook-dispatcher", "architecture", "Exponential Backoff and HMAC Verification Queue", "Dispatches merchant callbacks across 16 partitioned workers and signs payloads using X-Acme-Signature-256 timestamps."),
    ("payout-runner", "runbook", "ACH and IMPS Batch Cut-Off Reconciliation", "Validates cleared ledger balances before 16:30 UTC bank transmission windows and quarantines negative net balances."),
    ("fraud-velocity", "adr", "Sliding Window Card Velocity Counters in Aerospike", "Tracks distinct BIN and device fingerprint velocity over 5-minute and 1-hour buckets without blocking low-risk flows."),
    ("kyc-verifier", "postmortem", "OCR Pipeline Queue Stall During Document Spike", "Parallelized PDF rasterization pods from 4 to 16 workers and bounded OCR image DPI at 200 to stop OOM kills."),
    ("tax-service", "runbook", "GST and VAT Nexus Rule Hot-Reload Validation", "Runs dry-run tax bracket regressions across 12,000 synthetic carts before promoting jurisdiction bundles."),
    ("redis-session-cache", "runbook", "Redis Sentinel Ephemeral Session Eviction Policy", "Configures allkeys-lfu maxmemory-policy on checkout session caches and monitors evicted_keys_per_sec during peak load."),
    ("clickhouse-olap", "architecture", "Hourly Settlement Rollup Materialized Views", "Streams immutable ledger append logs via Debezium into SummingMergeTree tables partitioned by toYYYYMM(settled_at)."),
    ("api-edge-envoy", "runbook", "Envoy TLS Cipher Suite and ALPN H2 Tuning", "Enforces TLS 1.3 cipher negotiation, limits HTTP/2 concurrent streams to 100 per connection, and caps header size at 16KB."),
    ("ledger-archival", "adr", "Glacier Partitioning for 7-Year Compliance Exports", "Converts closed fiscal quarters into Parquet bundles with SHA-256 manifests audited quarterly by external assessors."),
    ("billing-metering", "adr", "Usage Aggregation Clock Skew Compensation", "Applies a 5-minute watermark grace window to late usage telemetry events before emitting hourly invoice line items."),
    ("card-vault-proxy", "architecture", "Network Tokenization PAN Substitution Proxy", "Exchanges raw card numbers for surrogate network tokens before payloads ever reach internal Java microservices."),
    ("observability-otel", "runbook", "Tail-Based Trace Sampling for High-Value Flows", "Retains 100% of traces above 750ms duration or non-200 status codes while downsampling healthy probe spans to 1%."),
    ("db-read-replicas", "runbook", "Read-Only Analytics Query Routing and Lag Guard", "Reroutes reporting queries off unhealthy read replicas automatically whenever WAL replay delay exceeds 400ms."),
    ("kafka-connect-s3", "postmortem", "Parquet Flush Stall on Schema Registry Timeout", "Increased schema.registry.request.timeout.ms to 10000 and enabled local Avro codec caching across Connect workers."),
    ("merchant-portal", "architecture", "Dashboard Pagination Keyset Cursors", "Replaces deep SQL OFFSET queries on million-row settlement tables with opaque (created_at, id) seek predicates."),
    ("sanctions-screener", "runbook", "OFAC Fuzzy Watchlist Index Warmup Checklist", "Pre-loads BK-tree phonetic indexes into worker memory and fails readiness probes until index age is under 6 hours."),
    ("invoice-renderer", "runbook", "Chromium PDF Worker Memory Leak Mitigation", "Recycles headless PDF worker subprocesses every 250 rendered statements and strips untrusted external font references."),
)

_NIMBUS_MODULES: tuple[tuple[str, str, str, str], ...] = (
    ("cilium-cni", "architecture", "eBPF Socket Maps and DSR Load Balancing", "Bypasses kube-proxy iptables chains with eBPF socket maps and preserves source client IPs using Direct Server Return."),
    ("nvme-csi", "runbook", "Local NVMe RAID0 Health Checks and Eviction", "Monitors SMART media errors across ephemeral NVMe arrays and drains stateful pods when spare block count drops under 15%."),
    ("rdma-fabric", "adr", "RoCEv2 PFC Deadlock Prevention on Spine Switches", "Sets ECN marking thresholds at 450KB buffer depth and caps lossless priority-flow-control pause durations at 2ms."),
    ("prometheus-thanos", "runbook", "Thanos Compactor Downsampling and Block Overlap", "Resolves overlapping TSDB block ULIDs using thanos tools bucket inspect before resuming 5m and 1h downsampling."),
    ("coredns-edge", "postmortem", "conntrack Table Exhaustion from DNS ServFail Loops", "Enabled NodeLocal DNSCache TCP upstream forwarding and bumped nf_conntrack_max to 524288 across compute hosts."),
    ("istio-ambient", "architecture", "Zero-Tunnel mTLS Waypoint Scaling Guide", "Separates L4 ztunnel identities from L7 waypoint components to cut sidecar memory overhead by 65% on dense hosts."),
    ("containerd-gc", "runbook", "Rootfs Overlayfs Inode Exhaustion Cleanup", "Lowers kubelet imageGCHighThresholdPercent to 70 and purges orphaned overlayfs snapshots during nightly drain windows."),
    ("kube-scheduler", "adr", "Topology Spread Constraints Across Racks", "Balances inference replicas across availability zones with maxSkew=1 while honoring NUMA socket memory affinity."),
    ("loki-pipelines", "runbook", "Log Ingestion Label Cardinality Guardrails", "Drops trace_id and pod_uid dynamic stream labels in Alloy pipelines to keep Loki ingester chunk index cardinality bounded."),
    ("crossplane-aws", "runbook", "Drift Reconciliation Pause During Upgrades", "Sets spec.managementPolicies read-only overlays while upgrading Crossplane composite resource definitions across clusters."),
    ("gatekeeper-opa", "adr", "Admission Webhook Fail-Open Exemption List", "Exempts kube-system leader-election Leases and health endpoints from OPA mutation hooks to avoid circular deadlock."),
    ("dcgm-telemetry", "runbook", "NVSwitch Xid Error Correlated Cordon Policy", "Triggers automatic tainting within 30 seconds whenever DCGM detects uncorrectable ECC double-bit memory errors."),
)

_VARIANT_FOCUS: tuple[tuple[str, str, str], ...] = (
    ("Primary Region Zone Slice", "prod-us-east", "Monitor CPU steal percentages, disk queue depth, synthetic probes, and WAL archival continuity before draining active worker pools in North Virginia."),
    ("European Sovereign Cell", "prod-eu-west", "Maintain GDPR data-residency boundaries during active-passive cell evacuation, audit certificate expiry windows, and check cold-standby warmup timings in Frankfurt."),
    ("Asia-Pacific Low-Latency POP", "prod-ap-south", "Track tail p99 round-trip latency across backbone peering links, inspect Anycast healthcheck jitter, and track memory allocator slab usage in Mumbai."),
    ("Staging Load & Chaos Harness", "staging-perf", "Execute weekly fault-injection experiments simulating packet loss, clock skew, and synthetic queue depth prior to promoting weekly release candidates."),
    ("Disaster Recovery Cold Standby", "dr-standby", "Run automated monthly snapshot restoration checks, measure recovery point lag, inspect DNS TTL propagation, and archive sign-off timestamps."),
)


def _build_doc_body(
    tenant_slug: str,
    service: str,
    title: str,
    summary: str,
    idx: int,
    variant: int,
) -> str:
    focus_name, env_tier, focus_detail = _VARIANT_FOCUS[variant]
    error_tag = f"ERR_{service.upper().replace('-', '_')}_{idx:03d}"
    metric_limit = 100 + ((idx * 37 + variant * 19) % 850)
    # Generate two substantive >=580 char sections so each doc indexes 2 realistic chunks
    sec1 = (
        f"## {focus_name} ({env_tier})\n"
        f"{summary} Applies specifically to telemetry slice `{tenant_slug}/{service}/{env_tier}` under SLA profile `tier-{variant + 1}`. "
        f"{focus_detail} Engineers operating `{service}` should verify service-level objective burn rates across rolling 30-minute "
        f"windows, confirm upstream dependency circuit states remain CLOSED, and archive diagnostic bundle artifacts before escalating "
        f"to cross-team incident commanders during degraded regional operation."
    )
    sec2 = (
        f"## Operational Telemetry & Verification ({error_tag})\n"
        f"- Alert code `{error_tag}` pages primary on-call when queue saturation exceeds `{metric_limit}` items across 3 consecutive checks.\n"
        f"- Inspect worker health via `ops-cli inspect --service {service} --env {env_tier} --limit {metric_limit}` prior to modifying traffic weights.\n"
        f"- Verify Prometheus histogram percentiles, confirm zero dropped spans inside the regional collector pipeline, and drain canary tasks "
        f"gradually over 5-minute stages while observing saturation, heap allocation pressure, and downstream acknowledgment timings."
    )
    return f"# {title} — {focus_name}\n\n{sec1}\n\n{sec2}\n"


def populate_eval_corpus(
    ingestion: IngestionService,
    acme_admin: TenantContext,
    nimbus_admin: TenantContext,
) -> dict[str, int]:
    """Ingest 160 deterministic multi-domain engineering documents (100 Acme, 60 Nimbus)."""
    acme_count = 0
    for m_idx, (service, doc_type, base_title, summary) in enumerate(_ACME_MODULES):
        for variant in range(5):
            idx = m_idx * 5 + variant + 1
            focus_name = _VARIANT_FOCUS[variant][0]
            req = DocumentIngestRequest(
                external_id=f"acme-corpus-{idx:03d}-{service}",
                title=f"{base_title} ({focus_name})",
                service=service,
                doc_type=doc_type,  # type: ignore[arg-type]
                visibility_tier="internal",
                source_uri=f"eval://acme-payments/{service}-{variant + 1}.md",
                raw_content=_build_doc_body(
                    "acme-payments",
                    service,
                    base_title,
                    summary,
                    idx,
                    variant,
                ),
                metadata={"corpus_shard": variant + 1, "synthetic_benchmark": True},
            )
            ingestion.ingest_document(acme_admin, req)
            acme_count += 1

    nimbus_count = 0
    for m_idx, (service, doc_type, base_title, summary) in enumerate(_NIMBUS_MODULES):
        for variant in range(5):
            idx = m_idx * 5 + variant + 1
            focus_name = _VARIANT_FOCUS[variant][0]
            req = DocumentIngestRequest(
                external_id=f"nimbus-corpus-{idx:03d}-{service}",
                title=f"{base_title} ({focus_name})",
                service=service,
                doc_type=doc_type,  # type: ignore[arg-type]
                visibility_tier="internal",
                source_uri=f"eval://nimbus-cloud/{service}-{variant + 1}.md",
                raw_content=_build_doc_body(
                    "nimbus-cloud",
                    service,
                    base_title,
                    summary,
                    idx,
                    variant,
                ),
                metadata={"corpus_shard": variant + 1, "synthetic_benchmark": True},
            )
            ingestion.ingest_document(nimbus_admin, req)
            nimbus_count += 1

    return {
        "acme_synthetic_docs": acme_count,
        "nimbus_synthetic_docs": nimbus_count,
        "total_synthetic_docs": acme_count + nimbus_count,
    }
