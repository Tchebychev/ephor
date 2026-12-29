# ADR 0015: Fixed Public SCM Cache and Queue Policy

- **Status**: Accepted
- **Date**: 2026-12-29
- **Supersedes**: Relevant portions of ADR 0013 and ADR 0014

## Context

ADR 0013 introduced Organization-specific public repository cache freshness and active ScanJob limits. ADR 0014 made public repository imports available by default but retained an optional Organization-level ScanJob cap. These controls add settings and UI without improving the shared provider budgets or the scanner's global concurrency bound.

## Decision

1. Public repository probes and reference inventories use a fixed 10-minute freshness period. Negative probe results remain cached for 2 minutes. A positive probe may be used stale for up to 24 hours only when the provider is temporarily unavailable or rate-limiting; stale data is never accepted for imports or fresh ScanJob identity checks.
2. Public ScanJobs have no per-Organization queue cap. Provider request budgets and the global scanner worker pool continue to bound external requests and execution concurrency.
3. Remove `inventory_cache_ttl_secs` and `max_active_scan_jobs` from Organization public SCM settings and storage. Migration `0038` drops the corresponding columns and resets existing positive probe-cache expiry to the fixed 10-minute lifetime.
4. All other public SCM security boundaries and shared provider pacing decisions in ADR 0013 and ADR 0014 remain in force.

## Consequences

- Admins can no longer configure public repository cache freshness or a per-Organization active ScanJob limit.
- The migration discards the removed per-Organization setting values. Existing public repository cache entries receive the fixed freshness period.
- Public scanning can queue without an Organization-specific cap, but actual concurrent execution remains bounded by the global scanner worker pool.
