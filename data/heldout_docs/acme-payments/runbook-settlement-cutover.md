# Runbook: Nightly Settlement Cutover & Reconciliation

## Cutover Steps
1. Freeze NEFT/RTGS settlement writes at `23:45 IST` before running dual-ledger verification.
2. Execute `reconcile-cli --strict-checksum --window 24h` from the bastion host.
3. Halt automated bank disbursement if unmatched dead-letter transfers exceed `500` items.
