# Runbook: Kubernetes etcd Quorum Loss Recovery & Compaction

## Quorum Loss Detection
A 3-node Kubernetes control plane loses etcd write availability when two availability zones go unreachable simultaneously.

## Compaction & Space Quota Errors
If API server writes fail with `ERR_ETCD_MVCC_SPACE_EXCEEDED`, the backend DB quota (`8GB`) is exhausted due to missing compaction. Defragment sequentially per member:

```bash
etcdctl compact $(etcdctl endpoint status --write-out=json | jq '.[0].Status.header.revision')
etcdctl defrag --cluster
etcdctl alarm disarm
```

## Snapshot Restore (RPO < 60s)
To restore consensus when two members suffer permanent disk loss, pull the latest encrypted S3 snapshot (`RPO < 60 seconds`) and initialize a fresh single-member cluster before rejoining peers:

```bash
etcdutl snapshot restore /var/backups/etcd-latest.db --name cp-01 --initial-cluster cp-01=https://10.40.1.10:2380
```
