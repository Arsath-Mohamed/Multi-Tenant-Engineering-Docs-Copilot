# Restricted Security Runbook: SPIFFE/SPIRE Root CA Air-Gapped Ceremony

## Classification
**RESTRICTED** to Nimbus Identity Security Admins.

## Emergency Revocation & Signing
- Intermediate CA certificates rotate automatically every `72h` via SPIRE server upstream authority.
- Emergency CRL publication override token `NIMBUS-CA-EMERGENCY-771` requires offline hardware YubiKey sign-off from two VP Security approvers before pushing to the mesh trust bundle.
