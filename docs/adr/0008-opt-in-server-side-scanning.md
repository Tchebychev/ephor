# ADR 0008: Opt-in Server-Side Scanning via Isolated Scanner Workers

- **Status**: Accepted
- **Date**: 2026-12-21

## Context

[ADR 0006](./0006-ephor-server-architecture.md) (§5) established a Push-only ingestion model where **ephor Server** never clones repositories or executes scan engines. While this minimizes server permissions for organizations that prohibit source-code access outside CI, it leaves two operational gaps: inactive repositories never surface newly disclosed OSV advisories or new SAST/Secrets rules until a CI pipeline runs, and importing existing GitLab or GitHub repositories cannot yield an initial security posture without modifying every repository's CI configuration first.

## Decision

Extend **ephor Server** into a **hybrid opt-in model** while keeping Push CI as the default:

1. **Per-integration opt-in (`server_scan_enabled`, default `false`)**:
   - Server-side scanning is disabled by default on GitLab and GitHub integrations so organizations using Push-only mode never have to grant repository read permissions.
   - When enabled on an integration, live connection verification checks the required read scope: `read_repository` on GitLab (required for Group/Project Access Tokens over Git-over-HTTP, since `api` alone does not grant Git-over-HTTP on GrAT/PrAT) and `contents:read` on GitHub Apps.

2. **Isolated `--role scanner` worker and separate OCI image**:
   - Execute **ScanJob**s exclusively in a dedicated `--role scanner` worker consuming the existing PostgreSQL `SKIP LOCKED` queue, packaged in a separate OCI image bundling `ephor-server`, `git`, `opengrep`, `osv-scanner`, curated rules, and a local offline OSV database.
   - Keep the hardened distroless API image (`Dockerfile.server`) untouched and leave scanning disabled by default under `--role all` (opt-in `--enable-scanner` flag for local development only).

3. **Ephemeral hardened full-history Git fetch per reference**:
   - Acquire code via hardened Git fetch targeting the exact canonical full reference (`refs/heads/<name>` or `refs/tags/<name>`, preserving [ADR 0007](./0007-git-reference-scopes.md) disambiguation) with full branch/tag commit history so the native Rust secrets engine scans Git history (`git log -p`) with fingerprints identical to **ephor CLI**.
   - Enforce strict Git hardening (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.symlinks=false`, `--no-recurse-submodules`, HTTPS-only protocol, in-memory credential headers never persisted in URLs or `.git/config`, custom CA via `GIT_SSL_CAINFO`, SSRF validation) and unconditionally purge the ephemeral workspace after every **ScanJob** so **ephor Server** never persists source code.

4. **Strict trust boundary on repository `ephor.toml`**:
   - Honor only the safe, repository-scoped subset (`exclude`, repo-confined `baseline`, and `suppressions` / `ephor:ignore[...]`).
   - Strictly ignore or reject `[[plugins]]`, rule paths escaping the repository, and `[server]` blocks to prevent remote code execution on **Scanner** workers.
   - Server-configured pillars (`sast`, `sca`, `secrets` by default) take precedence over repository `ephor.toml` so repository commits cannot silently disable pillars.

5. **Offline-first OSV execution & unified correlation**:
   - Run `osv-scanner` in `--offline` mode by default against a local OSV database (baked into the scanner image or mounted volume), with opt-in periodic sync in connected environments ([ADR 0002](./0002-offline-first-toolchain.md)).
   - Feed completed **ScanJob** outputs as standard `full` **ScanRun**s into the existing alert correlation, Security Gate, and outbound webhook pipeline (without publishing SCM Commit Statuses or Check Runs by default on branch scans).

6. **V1 Triggers, scheduling, RBAC & operational guardrails**:
   - Support manual **ScanJob**s, optional post-import scans for private GitHub/GitLab imports, and mandatory initial scans for public-repository imports. Support project-level **ScanSchedule**s and organization-level cron groups expressed as 5-field POSIX cron with configurable IANA timezone (`UTC` default), minimum 1-hour interval floor, jitter, and re-execution even when the commit SHA has not changed.
   - Organization cron groups materialize one existing worker schedule per target project, preserving the scheduler's HA and jitter behavior. `All projects` is a snapshot of the projects present when the group is created; newly created projects require updating the group.
   - Enforce RBAC (`Viewer+` read, `Developer+` trigger/cancel manual **ScanJob**, `SecurityLead+` manage schedules on authorized projects, organization-wide scope requires organization `SecurityLead+`, `Admin` toggle private integration opt-in), at most one active (`Queued`/`Running`) **ScanJob** per `(Project, TrackedReference)`, cancellation for `Queued`/`Running` jobs, lease heartbeats, and configurable quotas (default: concurrency `2`, timeout `15 min`, workspace cap `2 GiB`).

## Considered Options

- **SCM tarball archive API instead of hardened Git fetch**: Simpler and zero `git` dependency, but cannot scan Git commit history for leaked secrets (breaking parity with **ephor CLI** and secret-revocation triage).
- **Bundling scan engines into `Dockerfile.server`**: Avoids a second OCI image, but compromises the hardened distroless, read-only root filesystem posture of the internet-facing API tier.
- **Honoring full `ephor.toml` including `[[plugins]]`**: Preserves custom CLI plugins, but gives any repository committer arbitrary command execution inside the **Scanner** container holding database and SCM credentials.
- **Persistent on-disk Git mirror cache per project**: Faster on very large repositories, but breaks the "never persist repository source code" invariant and complicates cross-organization isolation and deletion.

## Consequences

- **ADR 0006 §5 is amended**: Push CI remains the default mode, while opt-in server-side scanning becomes a first-class supported topology.
- **Two runtime OCI images**: `ephor-server` (distroless API + core worker) and `ephor-scanner` (hardened scanner worker with `git`, `opengrep`, `osv-scanner`, rules, and offline OSV DB), both built from the same binary and synchronized on the same SemVer release.
- **PR/MR webhooks and generic Git URLs remain deferred**: V1 focuses on GitLab and GitHub linked projects via manual and scheduled scans; webhook-triggered `push`/PR/MR scans can layer cleanly onto **ScanJob** in V2.
