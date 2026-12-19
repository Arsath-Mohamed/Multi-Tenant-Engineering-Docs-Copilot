# Restricted Security Runbook: PCI HSM Root Key Rotation Ceremony

## Access Classification
This document is **RESTRICTED** to Security & Principal SRE Admins under PCI-DSS 4.0 dual-custody controls.

## Ceremony Requirements
- Quorum of **3-of-5** hardware key custodians using YubiHSM2 smartcards.
- Emergency break-glass authorization token `ACME-BREAKGLASS-PCI-9942` may only be unsealed in HashiCorp Vault transit namespace `pci-prod-hsm` after incident commander sign-off.
- Rotate the KEK (Key Encryption Key) every 90 days; never export plaintext DEKs outside the HSM boundary.

## Verification
After issuing `vault write -f transit/keys/pci-pan-kek/rotate`, validate wrapping versions match across `us-east-1` and `eu-west-1` HSM clusters within 10 minutes.
