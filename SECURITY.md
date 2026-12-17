# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in `ephor` through public GitHub issues.

Report vulnerabilities privately via GitHub Security Advisories for this repository (or by contacting the maintainers directly). Include:

- Affected `ephor` version and OS/architecture.
- Steps to reproduce or a minimal proof of concept.
- Potential impact (e.g., command injection in adapter arguments, path traversal, secret leakage in reports, bypass of fail-closed checks).

## Response Targets

- Acknowledgement within **3 business days**.
- Status update and remediation plan within **7 business days**.
- Coordinated disclosure once a fix is released.

## Security Guarantees

- `ephor scan` is offline-first and never transmits source code or secrets over the network.
- `ephor setup` and `ephor update` verify downloaded binary artifacts against pinned SHA-256 digests before installation.
- Secret values detected by secret scanners are redacted before entering canonical reports.
