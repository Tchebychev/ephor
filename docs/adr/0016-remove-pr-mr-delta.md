# ADR 0016: Remove PR/MR Delta scans and feedback

- **Status**: Accepted
- **Date**: 2026-12-29
- **Supersedes**: PR/MR feedback scope in [ADR 0006](./0006-ephor-server-architecture.md) and PR/MR Delta decision in [ADR 0007](./0007-git-reference-scopes.md)

## Context

PR/MR Delta scans maintained a separate alert scope from tracked branches. That scope crossed the scan-ingestion API, alert correlation and triage, Security Gates, CLI metadata, UI filters, and GitHub/GitLab feedback.

## Decision

- Remove PR/MR Delta scan scopes, alert filtering, Security Gate evaluation, and GitHub/GitLab PR/MR feedback.
- Keep GitLab merge-request webhook path synchronization and OIDC fork checks; they protect repository identity and do not create PR-scoped scan results.
- Associate supported scans with a tracked branch or tag. Keep generic CLI `--diff` and `--staged` modes; CI templates no longer derive a diff base from a pull request or merge request.
- Reject legacy PR/MR scan metadata and alert filters with `400 Bad Request`.
- Preserve historical PR/MR rows and settings in existing database columns and tables. Exclude legacy PR-scoped rows from current alert and scan APIs, retain the legacy scan discriminator for filtering and retention, and do not rewrite already stored webhook-delivery payloads.

## Consequences

- Findings and Security Gates are available only in tracked branch/tag scopes; there is no separate PR/MR result or feedback surface.
- Existing PR/MR rows are retained in PostgreSQL but hidden from current alert and scan APIs. Previously stored webhook deliveries keep their original payloads.
- Generic local diff and staged scans remain available and are not tied to a PR/MR identifier.
