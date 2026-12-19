# Engineering Guide: Acme Payments Local Onboarding & Sandbox

## Getting Started
Welcome to Acme Payments Engineering! Every new engineer starts in the sandbox environment before requesting production access.

## Health & Escalation Channels
- Staging health probe: `GET https://sandbox.acme.dev/healthz`
- Primary engineering support: `#eng-payments-help`
- Production on-call escalation: `#eng-payments-oncall`

## Sandbox API Credentials
Use test merchant ID `merch_sandbox_001` with synthetic card numbers documented in the sandbox portal. Never paste real customer PANs into staging logs or Slack threads.
