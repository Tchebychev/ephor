# ADR 0007: Git Reference Scan Scopes and Removal of PR/MR Delta

- **Status**: Accepted
- **Date**: 2026-12-20
- **Updated**: 2026-12-30

## Context

A Git branch and tag can share a short name, even at the same commit; combining them would let a scan of one reference close alerts on the other. Push ingestion ([ADR 0006](./0006-ephor-server-architecture.md)) also operates without requiring a configured SCM provider. Separately, maintaining PR/MR Delta scan scopes and GitHub/GitLab PR/MR feedback added a parallel scope across ingestion, correlation, triage, Security Gates, CLI metadata, UI filters, and provider clients.

## Decision

1. **Distinct branch and tag scopes**: Identify each **TrackedReference** by `(project_id, ref_kind, name)` (`branch` or `tag`) and expose canonical full references (`refs/heads/...`, `refs/tags/...`) at API boundaries. Reuse existing scope IDs so alert history survives upgrades, and treat legacy scopes as branches rather than inferring tags by name.
2. **Scan-driven reference discovery**: List only references with a completed scan and at least one successful engine (including scans with zero findings). Discovery never requires contacting GitHub or GitLab.
3. **Reference-scoped presence, project-scoped triage**: Isolate **Alert** presence (`Open`, `Fixed`, `SuppressedInCode`) and **SecurityGate** evaluation per **TrackedReference**. Keep **TriageDecision**s scoped to `(Project, Fingerprint)` so human dispositions propagate across branches and tags of the same **Project**.
4. **No PR/MR Delta scans or SCM PR/MR feedback**: Associate every supported **ScanRun** with a tracked branch or tag. Remove PR/MR Delta scopes, alert filters, Security Gate evaluation, and GitHub/GitLab PR/MR feedback. Reject legacy PR/MR scan metadata (`pr_number`, `pr_base_branch`) and alert query filters (`pr_number`) with `400 Bad Request`.
5. **Preserve identity safeguards and historical records**: Keep GitLab merge-request webhook path synchronization and OIDC `source_project_id` fork protection (they protect repository identity without creating PR-scoped scans). Keep generic **ephor CLI** `--diff` and `--staged` modes without automatic PR/MR base derivation in CI templates. Retain historical PR-scoped rows in PostgreSQL — hidden from current scan/alert APIs and governed by ephemeral scan retention — without rewriting stored webhook deliveries.

## Consequences

- A short name or commit SHA alone is never a cross-reference alert identity; the legacy `branch` filter selects branches only, while `ref` accepts `refs/heads/...` or `refs/tags/...`.
- Unscanned references are absent from the reference selector, which reflects scan history rather than live SCM inventory.
- All **Alert**s, **DependencyGraph** snapshots, and **SecurityGate** verdicts live solely in tracked branch or tag scopes; PR/MR feedback is out of scope.
- Upgrading from pre-tag-scope schemas requires coordinated API and worker rollout; see the [operations runbook](../server-operations.md#alerts-by-git-reference).
