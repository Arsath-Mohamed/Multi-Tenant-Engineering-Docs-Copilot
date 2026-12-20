# Runbook: Degraded NVMe RAID0 Eviction & Rebuild

When `ERR_NVME_DEGRADED_ARRAY` fires or `mdadm --detail` shows SMART reallocated sectors above `8`, drain the node via `kubectl cordon` and relocate ephemeral volumes immediately.
