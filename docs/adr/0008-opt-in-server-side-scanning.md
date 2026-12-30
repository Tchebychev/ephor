# ADR 0008: Opt-In Server-Side Scanning, Isolated Scanner Workers & Capacity Reporting

- **Status**: Accepted
- **Date**: 2026-12-21
- **Updated**: 2026-12-30

## Context

[ADR 0006](./0006-ephor-server-architecture.md) (§5) established Push-only ingestion so **ephor Server** requires zero repository read permissions by default. However, inactive repositories do not surface newly disclosed OSV advisories or rules until CI runs, and importing existing repositories cannot produce an initial security posture without modifying every CI pipeline first. Operating isolated multi-slot scanner workers also requires live pool capacity visibility for administrators.

## Decision

Extend **ephor Server** into a **hybrid opt-in model** while keeping Push CI as the default:

1. **Per-integration opt-in for private SCMs (`server_scan_enabled`, default `false`)**:
   - Server-side scanning is disabled by default on private GitLab and GitHub integrations so Push-only organizations never grant repository read permissions.
   - Enabling it verifies the required read scope: `read_repository` on GitLab (required for Group/Project Access Tokens over Git-over-HTTP, since `api` alone does not grant Git access) and `contents:read` on GitHub Apps. Public GitHub.com and GitLab.com projects follow [ADR 0011](./0011-public-scm-repositories.md).
2. **Isolated `--role scanner` worker and separate OCI image**:
   - Execute **ScanJob**s exclusively in dedicated `--role scanner` workers consuming a segregated PostgreSQL `SKIP LOCKED` queue (`queue = 'scanner'`), packaged in `packaging/docker/Dockerfile.scanner` (`ephor-scanner`, non-root UID/GID `65532`, bundling `ephor-server`, `git`, `opengrep`, `osv-scanner`, curated rules, and offline OSV databases).
   - Keep the distroless API image (`packaging/docker/Dockerfile.server`) free of `git` and scan engines, and leave scanning disabled under `--role all` unless `--enable-scanner` is passed explicitly for local development.
3. **Ephemeral hardened full-history Git fetch**:
   - Fetch the canonical full reference (`refs/heads/<name>` or `refs/tags/<name>`, preserving [ADR 0007](./0007-git-reference-scopes.md)) with full branch/tag commit history so `ephor-secrets` scans Git history with fingerprints identical to **ephor CLI**.
   - Enforce Git hardening (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.symlinks=false`, `--no-recurse-submodules`, HTTPS-only, in-memory credential headers never written to URLs or `.git/config`, custom CA via `GIT_SSL_CAINFO`, SSRF validation) and unconditionally purge the ephemeral workspace after every **ScanJob**.
4. **Strict repository `ephor.toml` trust boundary**:
   - Honor only the confined safe subset: `[scan].exclude`, `[engines.sca].exclude`, repository-confined `[scan].baseline` (no `..`, absolute paths, or symlinks), and `suppressions` (`ephor:ignore[...]` and `honor_legacy_ignores`).
   - Ignore `[[plugins]]`, custom external rule/config paths, `[server]`, and repository `scan.pillars` so repository commits cannot execute arbitrary commands or silently disable server-requested pillars.
5. **Offline-first OSV execution & unified correlation**:
   - Run `osv-scanner` in `--offline` mode against a local OSV database (image-baked or mounted PVC), with opt-in periodic atomic sync in connected environments ([ADR 0002](./0002-offline-first-toolchain.md)).
   - Submit completed **ScanJob** results as standard `full` **ScanRun**s into alert correlation, **SecurityGate** evaluation, and outbound webhooks, and persist sanitized **ScanJobLog** records.
6. **Triggers, schedules & operational quotas**:
   - Support manual **ScanJob**s, optional post-import scans for private SCM imports, mandatory initial scans for public imports, and project-level or organization-level **ScanSchedule**s (5-field POSIX cron expression, IANA timezone defaulting to `UTC`, ≥ 1-hour interval floor, deterministic anti-spike jitter, re-execution even when the commit SHA is unchanged).
   - Organization-level **ScanSchedule**s materialize per-project `scan_schedules` rows to preserve scheduler HA and jitter. `all_projects = true` automatically enrolls all current and future organization projects on scheduler ticks; explicit `project_ids` targets only the selected subset.
   - Enforce at most one active (`Queued`/`Running`) **ScanJob** per `(Project, TrackedReference)`, cancellation for `Queued`/`Running` jobs, lease heartbeats, and configurable quotas (defaults: concurrency `2`, timeout `15 min`, workspace cap `2 GiB`, lease timeout `300 s`).
7. **Live scanner worker capacity & RBAC**:
   - Each `--role scanner` process registers `worker_id`, configured `concurrency`, heartbeat, and `lease_expires_at` in PostgreSQL (`scanner_workers`), renewing at `min(configured_heartbeat, lease_timeout / 3)` (default `30 s` heartbeat, `300 s` lease) and removing its row on graceful shutdown; crashed processes expire automatically at `lease_expires_at`.
   - Report capacity in concurrent execution slots (`total_slots` summing live worker concurrency, `active_slots` counting live scanner queue leases, `waiting_slots = total_slots - active_slots`) via `scanner_worker_pool` on `GET /api/v1/organizations/{org}/scan-jobs` (instance-wide capacity alongside Organization-scoped active jobs, without enumerating worker IDs).
   - RBAC: project `ScanJob`s/logs (`Viewer+` read, `Developer+` trigger/cancel), project `ScanSchedule`s (`Viewer+` read, `SecurityLead+` manage), organization `ScanSchedule`s (`SecurityLead+` on every selected project, or Organization `SecurityLead+` for `all_projects`), and Organization-level active `ScanJob` monitoring/capacity plus private `server_scan_enabled` toggles (Organization `Admin` only).

## Alternatives Considered

- **SCM tarball archive API instead of hardened Git fetch**: Avoids `git`, but cannot scan commit history for leaked secrets, breaking parity with **ephor CLI**.
- **Bundling scan engines into `Dockerfile.server`**: Avoids a second OCI image, but compromises the distroless, read-only root filesystem posture of the internet-facing API tier.
- **Honoring full `ephor.toml` including `[[plugins]]`**: Gives any repository committer arbitrary command execution inside a **Scanner** holding database and SCM credentials.
- **Persistent on-disk Git mirror cache**: Speeds up large clones, but violates the zero-persisted-source-code invariant and complicates cross-organization isolation and deletion.
- **Inferring scanner capacity from running jobs or process counts**: Cannot distinguish idle capacity from an empty pool, and hides multi-slot concurrency per worker process.

## Consequences

- **Amends [ADR 0006](./0006-ephor-server-architecture.md) §5**: Push CI remains the default, while opt-in server-side scanning is a first-class topology.
- **Two runtime OCI images**: `packaging/docker/Dockerfile.server` (`ephor-server`, distroless API + core worker) and `packaging/docker/Dockerfile.scanner` (`ephor-scanner`, hardened scanner worker) both build from the same `ephor-server` binary and SemVer release tag (release CI currently publishes `ephor` and `ephor-server`; `ephor-scanner` is built from `Dockerfile.scanner`).
- **Eventually consistent capacity**: `scanner_worker_pool` may reflect a crashed worker until its lease expires (`300 s` default) and exposes instance-wide slot totals to Organization `Admin`s while keeping `items` Organization-scoped.
- **Webhook-triggered scans remain deferred**: V1 focuses on manual, post-import, and scheduled scans; webhook-triggered branch/tag scans can layer onto **ScanJob** later.
