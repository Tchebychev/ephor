# ADR 0013: Public GitHub and GitLab Repositories

- **Status**: Superseded in part by ADR 0014
- **Date**: 2026-12-27

## Context

[ADR 0006](./0006-ephor-server-architecture.md) keeps repository access optional, and [ADR 0008](./0008-opt-in-server-side-scanning.md) limits server scans to projects with an explicit read-enabled SCM link. Users also need to import public GitHub.com and GitLab.com projects without configuring a GitHub App or GitLab connection. Public provider APIs and Git-over-HTTP have separate, shared rate limits; blindly probing anonymous repositories from multiple API and scanner replicas could exhaust the deployment's egress quota.

## Decision

1. **Only support `github.com` and `gitlab.com` in V1.** Accept canonical HTTPS repository URLs, reject userinfo, query strings, fragments, redirects, and non-canonical hosts, and continue to validate every outbound request with the existing SSRF policy. Self-managed hosts and arbitrary Git URLs remain out of scope.
2. **Prove public access before import.** Require anonymous Git Smart HTTP reference discovery and provider API metadata that confirms the repository is public and returns its immutable provider ID. Prefer protocol v2 `ls-refs`; use the bounded v0 fallback only when v2 is unavailable. Re-check the immutable ID before every server-side scan; suspend a link when the ID or public-access state no longer matches.
3. **Keep the feature opt-in per Organization.** It defaults to disabled. An Admin can enable it, set a cache TTL and public ScanJob limit, and optionally configure a GitHub or GitLab personal access token. Tokens are encrypted with the existing `KeyRing`, are write-only in the API, are used only for provider API requests, and are never sent to Git-over-HTTP. SecurityLeads can probe and import repositories.
4. **Share provider budgets across replicas.** Persist request pacing, provider cooldowns, and expiring leases in PostgreSQL, keyed by provider host, API versus Git channel, and anonymous egress or verified provider-account scope. Use a conservative 72-second minimum interval for anonymous API requests and a one-second interval for authenticated API and Git operations. Provider retry/reset headers take precedence over local backoff.
5. **Cache public probe data without caching credentials.** Cache positive and short-lived negative probes by normalized provider host and repository path, and cache project reference inventories separately. Apply each Organization's configured freshness TTL; retain a positive result for up to 24 hours of stale grace only when the provider is temporarily unavailable or rate-limiting. Never use stale data to create an import or silently treat a confirmed private/missing repository as public.
6. **Keep public projects distinct from private SCM integrations.** Create the Project, its immutable `public_project_links` identity, default tracked branch, initial reference inventory, and audit event in one transaction. Public ScanJobs use anonymous hardened Git fetches, revalidate identity first, respect a per-Organization active-job limit, and defer rate-limited work without consuming a queue attempt. Measure the ephemeral workspace while Git fetch and checkout run, then purge it under the existing ADR 0008 lifecycle.

## Considered Options

- **Allow self-managed Git hosts in V1**: Broadens provider coverage, but turns repository URLs into a more general outbound-fetch surface and needs an explicit host trust/configuration model. Defer until that model is designed.
- **Send optional PATs to Git-over-HTTP**: Could increase access and change provider quotas, but is unnecessary for public repositories and expands credential exposure. Keep Git anonymous.
- **Keep rate limits in process memory**: Simpler, but each API or scanner replica could independently spend the same egress-IP quota. Use PostgreSQL state and expiring leases instead.
- **Serve stale probe data without a bound**: Improves availability but can preserve a moved, deleted, or private repository indefinitely. Cap stale grace at 24 hours and require fresh identity for import and scans.

## Consequences

- New organization settings, public-link, probe-cache, reference-cache, rate-limit, and lease records are stored in PostgreSQL; public SCM remains disabled by default.
- The settings API exposes only non-secret status. Token replacement is verified against the provider before encrypted storage, and audit events record whether a token changed without recording its value.
- Anonymous provider availability and throttling remain external dependencies. API callers receive `429` with `Retry-After`; scanner jobs are rescheduled without exhausting attempts.
- Public repositories do not inherit GitHub App or GitLab integration features such as webhooks or provider feedback. Those features still require the corresponding private integration.
