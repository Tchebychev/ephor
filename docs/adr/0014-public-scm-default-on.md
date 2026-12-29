# ADR 0014: Public GitHub and GitLab Repositories Available by Default

- **Status**: Superseded in part by ADR 0015
- **Date**: 2026-12-27

## Context

[ADR 0013](./0013-public-scm-repositories.md) made public repository import an organization opt-in. That gate added a setup step even though a user must explicitly submit each repository URL, public access is verified before import, and the feature is limited to the official GitHub.com and GitLab.com hosts. The gate also made public import less discoverable than the existing provider integrations.

## Decision

1. **Make public GitHub.com and GitLab.com repository import available by default.** Remove the organization-level enable/disable control and its API field. SecurityLead or Admin authorization is still required for probes and imports.
2. **Keep the existing security boundaries.** Accept canonical HTTPS URLs only on `github.com` and `gitlab.com`; verify anonymous Git reference access and immutable provider identity before import; re-check identity before each public ScanJob. Optional provider tokens remain encrypted and are used only for API reads, never Git fetches.
3. **Keep shared rate and resource controls.** Provider cooldowns, adaptive API pacing, priority reservations for interactive probes, distributed request leases, and probe-cache bounds remain in force. The organization-specific public ScanJob limit defaults to unlimited (`0`); the global worker pool still bounds execution, and an Admin can configure an optional per-organization cap. Git Smart HTTP stays anonymous and has a separate request budget.
4. **Backfill existing organizations as available.** Migration `0033` sets persisted legacy enable values and their default to `TRUE`; migration `0035` creates missing settings rows so the preceding application version also sees existing organizations as enabled on rollback. The column is retained temporarily; the new application no longer reads or writes it.

## Considered Options

- **Keep the organization opt-in**: Preserves a manual safeguard, but adds a setup step without changing the authorization required to probe or import a specific repository. Rejected because the existing provider allowlist, role checks, anonymous Git validation, and shared rate limits remain in force.
- **Remove shared provider rate limits and worker-capacity controls**: Would simplify configuration but could amplify anonymous provider traffic and make public ScanJobs less resilient. Rejected; provider budgets and global worker capacity remain, while the organization-specific queue cap defaults to unlimited.

## Consequences

- Admins no longer enable public repository support before importing. They can still configure provider-specific read-only API tokens and shared cache/concurrency settings.
- The `enabled` field is removed from the public SCM settings API. The database column remains temporarily for rollback compatibility and is always migrated to `TRUE`.
- Anonymous provider availability and throttling remain external dependencies; API `429` responses identify local pacing versus provider throttling and include a JSON retry delay plus `Retry-After`. Rate-limited ScanJobs remain deferred without consuming an attempt.
