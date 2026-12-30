# ADR 0011: Public GitHub and GitLab Repositories

- **Status**: Accepted
- **Date**: 2026-12-27
- **Updated**: 2026-12-30

## Context

Private SCM server-side scanning ([ADR 0008](./0008-opt-in-server-side-scanning.md)) requires configuring a GitHub App or GitLab connection. Organizations also need to import and scan public `github.com` and `gitlab.com` repositories without private provider setup or CI access. Because public provider APIs and Git-over-HTTP share egress-IP rate limits across replicas, uncoordinated probes or scans from multiple API and **Scanner** pods could exhaust the deployment's quota.

## Decision

1. **Default-available, strict host allowlist**:
   - Public repository import is available by default in every **Organization** (no organization enable/disable toggle) and accepts only canonical HTTPS repository URLs on `github.com` and `gitlab.com`.
   - Reject userinfo, query strings, fragments, redirects, and non-canonical hosts, and enforce the server SSRF policy on every outbound request. Self-managed Git hosts and arbitrary Git URLs remain out of scope.
2. **Verified public identity & atomic import**:
   - `SecurityLead` or `Admin` users may probe and import public repositories.
   - Require both provider API metadata (confirming public visibility and returning an immutable provider repository ID) and anonymous Git Smart HTTP reference discovery (preferring protocol v2 `ls-refs`, falling back to bounded v0 only when v2 is unavailable).
   - Import atomically creates the **Project** (using the repository name, a unique organization slug, and the whole repository), its immutable `public_project_links` identity, default **TrackedBranch**, initial reference inventory, audit event, and mandatory initial server-side **ScanJob**.
3. **Separate from private SCM integrations & anonymous Git fetches**:
   - Public **ScanJob**s revalidate the immutable provider ID before every anonymous hardened Git fetch (suspending the link when the ID or public visibility no longer matches), measure and purge the ephemeral workspace under the [ADR 0008](./0008-opt-in-server-side-scanning.md) lifecycle, and defer rate-limited runs without consuming a queue attempt.
   - An Organization `Admin` may optionally save a GitHub (no scopes required) or GitLab (`read_user` scope only) personal access token. Tokens are verified against the provider before `KeyRing`-encrypted write-only storage, used exclusively for provider API metadata requests and conditional `ETag` revalidation, and **never** sent to Git-over-HTTP. A cached `ETag` is sent only with a PAT when the cache entry matches the expected immutable repository ID: a conditional `304 Not Modified` confirms that unchanged representation (an unexpected `304` without a cached authenticated `ETag` is rejected), and `last_identity_verified_at` alone never bypasses revalidation.
   - Public projects do not inherit private integration features such as webhooks.
4. **Shared PostgreSQL rate-limiting & adaptive pacing**:
   - Persist provider cooldowns, local request pacing, and expiring single-flight leases in PostgreSQL shared across all API and **Scanner** replicas, keyed by `(host, channel, scope)` (anonymous egress IP or verified provider user ID).
   - Anonymous API calls enforce a `2 s` minimum while `> 15` requests remain, pace the final `15` requests across the provider reset window, and fall back to `72 s` when quota headers are absent. Authenticated API calls use a `1 s` baseline and adaptively pace remaining budgets of `<= 100` requests across the reset window.
   - Background **ScanJob**s yield the final `10` anonymous or `25` authenticated API requests to interactive probes. Git Smart HTTP has a separate `1 s` minimum and stays strictly anonymous. Provider cooldown and reset headers take precedence over local pacing.
5. **Fixed cache & queue policy**:
   - Shared cross-Organization probe and reference-inventory caches use fixed lifetimes: **10 minutes** positive freshness, **2 minutes** negative cache, and up to **24 hours** of stale grace only for read-only probe display during temporary provider outages or throttling (never accepted for import or ScanJob identity verification).
   - Public **ScanJob**s have no per-Organization queue cap; shared provider budgets and the global `--role scanner` worker pool bound external requests and execution concurrency.
6. **Diagnosable throttling & non-secret status**:
   - Probes check provider API metadata before starting Git reference discovery so exhausted API budgets never trigger redundant Git calls.
   - Throttled `429` responses include both `Retry-After` and JSON `retry_after_secs` with distinct error codes (`public_scm_local_pacing`, `public_scm_request_in_progress`, `public_scm_provider_rate_limited`, `public_scm_git_rate_limited`).
   - Settings responses return only non-secret token presence and the Organization's active API + anonymous Git quota status (never provider account IDs).

## Alternatives Considered

- **Organization opt-in toggle and per-Organization cache/queue knobs**: Added setup steps and UI controls without strengthening the existing security boundaries (RBAC, host allowlist, immutable ID checks) or improving shared provider and worker limits.
- **Allowing self-managed Git hosts in V1**: Expands the outbound fetch surface and requires an explicit host trust model; deferred.
- **Sending optional PATs to Git-over-HTTP**: Unnecessary for public repositories and widens credential exposure.
- **In-memory rate limiting**: Lets multiple API and scanner replicas independently exhaust the shared egress-IP quota.
- **Unbounded stale probe caching**: Could treat a deleted, moved, or newly private repository as public indefinitely.

## Consequences

- Authorized users can import public `github.com` and `gitlab.com` repositories immediately without private integration setup, and Admins can optionally attach narrow read-only API tokens to raise metadata quotas.
- Provider availability and external throttling remain external dependencies, surfaced cleanly through distinct `429` responses, quota status cards, deferred ScanJobs, and secret-scrubbed failure logs.
- Features requiring repository webhooks remain exclusive to private GitHub App and GitLab connections.
