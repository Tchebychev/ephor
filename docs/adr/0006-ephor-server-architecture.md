# ADR 0006: ephor Server Architecture, PostgreSQL Queue, Push Ingestion & MSRV 1.94

- **Status**: Accepted
- **Date**: 2026-12-18

## Context

`ephor CLI` provides offline-first SAST, SCA, and native Rust secret scanning ([ADR 0001](./0001-rust-meta-orchestrator-strangler-fig.md), [ADR 0002](./0002-offline-first-toolchain.md), [ADR 0003](./0003-canonical-finding-and-fingerprinting.md), [ADR 0005](./0005-native-rust-secrets-engine.md)), but its findings remain ephemeral per CI run or developer workstation. Organizations need a 100% open-source (Apache 2.0), self-hosted, air-gapped-ready platform (`ephor Server`) for centralized posture visibility, persistent `Alert` lifecycle tracking, collaborative `TriageDecision` governance, PR/MR feedback on GitHub and GitLab (without requiring GHAS or GitLab Ultimate), enterprise authentication (SSO/LDAP/Local + RBAC), and Kubernetes High Availability deployment.

Designing `ephor Server` introduces several foundational, hard-to-reverse architectural choices:

1. **Repository & crate layout**: sharing `ephor-core` canonical types (`ScanReport`, `Finding`, `Pillar`, `Severity`, deterministic `Fingerprint`) and `ephor-engines` secret redaction without schema drift.
2. **Workspace MSRV**: current stable 2026 Rust server dependencies (`sqlx 0.9`, `utoipa 6`, `openidconnect 4.1`, `ldap3 0.12`) require Rust 1.94+, exceeding the previous workspace MSRV of Rust `1.82`.
3. **Runtime topology & datastores**: minimizing operational complexity in self-hosted and air-gapped Kubernetes deployments while supporting horizontal scaling and HA without single points of failure.
4. **Ingestion model**: preserving `ephor CLI`'s strict offline-first default ([ADR 0002](./0002-offline-first-toolchain.md)) while avoiding server-side repository cloning, build-runner orchestration, and build-credential custody.
5. **Release & versioning discipline**: aligning server OCI images and Helm charts with existing `release-plz` bare SemVer releases ([ADR 0004](./0004-workflow-semver-semantic-release.md)).

## Decision

1. **Single Cargo Monorepo with `crates/ephor-server`**:
   - Add `crates/ephor-server` (library + multi-role binary `ephor-server`) directly to the root Cargo workspace, inheriting `[lints] workspace = true` (`unsafe_code = "forbid"`, `missing_debug_implementations = "warn"`, `clippy::pedantic`).
   - Depend directly on `ephor-core` (canonical `ScanReport`, `Finding`, `Fingerprint`) and `ephor-engines` (defense-in-depth `Secrets` redaction). `ephor-core` remains strictly synchronous, offline, and free of async or web dependencies.

2. **Bump Workspace MSRV to Rust `1.94`**:
   - Advance `[workspace.package].rust-version` from `"1.82"` to `"1.94"` so the workspace can adopt actively maintained, security-patched Rust server crates (`sqlx 0.9`, `utoipa 6`, `utoipa-swagger-ui 10`, `tower-http 0.7`, `openidconnect 4.1`, `ldap3 0.12`) without pinning legacy branches.

3. **Pure-Rust HTTP + Single PostgreSQL Datastore (`axum` + `sqlx`)**:
   - Build the HTTP API and SPA host on `axum 0.8` + `tower` + `tower-http` (tracing, CORS, gzip compression/decompression, request body limits) over `tokio`.
   - Use **PostgreSQL** as the sole stateful datastore via pure-Rust `sqlx 0.9` (`runtime-tokio`, `tls-rustls` backed by `ring`, zero C `libpq` / OpenSSL dependencies).
   - Use runtime-checked typed queries (`FromRow` / `query_as`) verified in black-box integration tests against real ephemeral PostgreSQL databases rather than committing `.sqlx/` query caches, keeping `cargo check` and `cargo clippy` 100% offline.
   - Embed versioned SQL migrations (`crates/ephor-server/migrations/`) executed by `ephor-server migrate` (and opt-in `--auto-migrate` for standalone/dev) inside a PostgreSQL session advisory lock (`pg_advisory_lock`) on a dedicated connection so concurrent pods and Helm pre-upgrade jobs serialize safely and idempotently.

4. **HA PostgreSQL Job Queue (`SKIP LOCKED`) & Multi-Role Single Binary**:
   - Run all asynchronous workloads (scan ingestion/correlation, `AcceptedRisk` expiry, GitHub/GitLab feedback, outbound webhooks, retention sweeps) on a PostgreSQL `jobs` table using atomic `SELECT ... FOR UPDATE SKIP LOCKED` claims with exponential retry backoff, lease timeout recovery, and `dead_letter` visibility. Zero Redis, Valkey, or NATS dependency in V1.
   - Ship a single `ephor-server` binary supporting:
     - `--role all` (default standalone/dev mode running HTTP API + worker loop together),
     - `--role api` (stateless HTTP pods),
     - `--role worker` (asynchronous job consumer pods),
     - `migrate` subcommand (pre-install / pre-upgrade migration Job),
     with graceful `SIGTERM` / `Ctrl-C` shutdown and idempotent default `Organization` bootstrap.

5. **Asynchronous `Push` Ingestion Model**:
   - `ephor CLI` remains 100% offline by default ([ADR 0002](./0002-offline-first-toolchain.md)); uploading requires explicit opt-in (`ephor scan --upload` or `ephor push`).
   - `ephor Server` never clones source repositories or runs build toolchains; it accepts gzip-compressed `ScanReport` (or SARIF 2.1.0) payloads idempotently, responds fast (`202 Accepted`), and delegates correlation and downstream integrations to the PostgreSQL worker queue.

6. **Air-Gapped OpenAPI 3.1 & Single-Image Distribution**:
   - Generate OpenAPI 3.1 contracts at compile time via `utoipa 6` (`GET /api/v1/openapi.json`) and gate optional interactive documentation (`/api/v1/docs`) behind `--enable-swagger-ui` using `utoipa-swagger-ui` with the `vendored` feature so builds and runtime make zero external network requests.

7. **Synchronized SemVer 2.0.0 Versioning**:
   - Retain `ephor-cli` as the single synchronized workspace tagger in `release-plz.toml` (bare SemVer `X.Y.Z` tags per [ADR 0004](./0004-workflow-semver-semantic-release.md)), mark `ephor-server` as `release = false`, and include `ephor-server` in the unified `CHANGELOG.md`. Every release tag `X.Y.Z` versions `ephor CLI`, the `ephor-server` OCI image, and the Helm chart together.

## Consequences

- **Zero schema drift between CLI and Server**: `ScanReport`, `Finding`, `Fingerprint`, and secret redaction live in one workspace and compile together.
- **Simple HA operations & air-gapped compliance**: one binary, one OCI image, one stateful dependency (PostgreSQL), and zero build-time or runtime external CDN/download requirements.
- **Higher compiler floor**: contributors building from source must use Rust `1.94+` (up from `1.82+`).
- **Clear seam for integration testing**: every server feature can be tested end-to-end as a black box against a real `axum` server bound to `127.0.0.1:0` and an ephemeral PostgreSQL database.
