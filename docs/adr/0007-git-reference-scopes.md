# ADR 0007: Track Git branches and tags as distinct scan scopes

- **Status**: Accepted
- **Date**: 2026-12-20

## Context

A Git branch and tag can share a short name, even at the same commit. Combining their results would let a scan of one reference resolve alerts on the other. Some projects have only tag scans or no scans at all. The push ingestion model in [ADR 0006](./0006-ephor-server-architecture.md) does not require a configured SCM provider.

## Decision

- Identify a tracked reference by its project, kind, and short name; expose the full Git reference at API boundaries. Reuse existing scope IDs so alert history and incoming links survive migration. Legacy scopes remain branches rather than inferring tags by name.
- List only references with a successfully processed non-PR scan and at least one successful engine. Discovery does not require contacting GitHub or GitLab; an empty, successful scan still makes its reference visible.
- Isolate scan-derived presence and Security Gates by reference. Keep triage decisions scoped to the project and fingerprint, and keep PR/MR deltas separate with a branch as their base.

## Consequences

- A name or commit alone is not a cross-reference alert identity. The legacy `branch` filter still selects only branches.
- Unscanned refs are absent. The selector is a history of scanned refs, not a live SCM inventory.
- The new uniqueness constraint preserves data but requires coordinating the API and worker upgrade. See the [operations runbook](../server-operations.md#alerts-by-git-reference) for rollback.
