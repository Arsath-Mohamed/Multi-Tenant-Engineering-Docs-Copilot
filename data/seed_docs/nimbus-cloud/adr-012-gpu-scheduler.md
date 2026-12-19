# ADR-012: Topology-Aware H100 GPU Scheduling & MIG Slicing

## Decision
Training workloads requiring `>= 4` GPUs must be scheduled with strict NVLink switch affinity, while inference pods under `24GB` VRAM use `3g.40gb` MIG slices.

## Preemption & Error Handling
- Spot batch jobs carry a **45-second preemption grace window** (`terminationGracePeriodSeconds: 45`) to flush checkpoints to NVMe cache.
- **ERR_GPU_TOPO_MISMATCH**: Emitted by the Nimbus scheduler plugin when a pod requests `nvlink-fabric=full` on a node whose GPU PCIe/NVSwitch topology map is degraded. Reschedule onto healthy `h100-nvlink-pool` nodes.
