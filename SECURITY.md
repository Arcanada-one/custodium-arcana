# Security policy

## Supported scope

Custodium Arcana is currently a specification and implementation-planning project. No production release is supported yet. Deployment or security assurances must not be inferred from the presence of contracts or examples.

## Reporting a vulnerability

Send a confidential report to **security@arcanada.ai**. Do not publish credential values, private endpoints, affected users' data or exploit details in a public issue. Provide a minimal synthetic reproducer, the affected revision, expected and observed behavior, and a way to contact you.

The ecosystem policy targets acknowledgement within 72 hours and triage within seven days. Remediation targets are 90 days for high or critical findings, 180 days for medium findings, and best effort for low findings. Coordinated public disclosure is targeted within 14 days after a fix or 120 days after the report, whichever comes first.

## Design invariants

Generated code must not receive provider credentials or unconstrained I/O. Search and classification cannot grant rights. Every operation is authenticated, authorized, contract-checked and audited. Revocation and compatibility checks apply to cached programs, resumptions and response delivery.

Review the [security specification](docs/reference/03-security-and-access.md) and [acceptance suite](docs/reference/08-acceptance.md). Proposed controls remain requirements until verified against an implementation.
