# ADR 0006: ephor Server Architecture, PostgreSQL Queue, Push Ingestion & MSRV 1.94

- **Status**: Accepted (amended by [ADR 0008](./0008-opt-in-server-side-scanning.md) for opt-in server-side scanning)
- **Date**: 2026-12-18
- **Updated**: 2026-12-30

## Context

**ephor CLI** produces ephemeral findings per CI run or workstation ([ADR 0001](./0001-rust-meta-orchestrator-strangler-fig.md)–[ADR 0005](./0005-native-rust-secrets-engine.md)). Organizations need a 100% open-source (Apache 2.0), self-hosted, air-gapped-ready platform (**ephor Server**) for centralized posture visibility, persistent **Alert** lifecycle tracking, collaborative **TriageDecision** governance, outbound webhooks, enterprise authentication (OIDC/LDAP/Local + RBAC), and Kubernetes High Availability deployment — without schema drift from **ephor CLI** or heavy external infrastructure dependencies.

## Decision

1. **Single Cargo monorepo (`crates/ephor-server`)**:
   - Add `crates/ephor-server` directly to the root Cargo workspace, inheriting workspace lints (`unsafe_code = "forbid"`, `clippy::pedantic`) and depending on `ephor-core` (canonical `ScanReport`, `Finding`, `Fingerprint`, `DependencyGraph`) and `ephor-engines` (defense-in-depth secret redaction). `ephor-core` stays synchronous, offline, and free of async or web dependencies.
2. **Workspace MSRV `1.94`**:
   - Set `[workspace.package].rust-version = "1.94"` so the server uses maintained pure-Rust crates (`axum 0.8`, `sqlx 0.9`, `utoipa 6`, `utoipa-swagger-ui 10`, `tower-http 0.7`, `openidconnect 4.1`, `ldap3 0.12`).
3. **Pure-Rust HTTP + single PostgreSQL datastore (`axum` + `sqlx`)**:
   - Build the HTTP API and embedded SPA host on `axum 0.8` + `tower-http` over `tokio`.
   - Use **PostgreSQL** as the sole stateful datastore via pure-Rust `sqlx 0.9` (`tls-rustls` backed by `ring`, zero `libpq`/OpenSSL). Runtime-checked typed queries (`FromRow`/`query_as`), verified in black-box tests against ephemeral PostgreSQL instances, keep `cargo check` and `cargo clippy` offline without `.sqlx/` caches.
   - Serialize embedded SQL migrations (`ephor-server migrate`, or `--auto-migrate` for standalone/dev) with `pg_advisory_lock` on a dedicated connection so concurrent pods and Helm hooks run safely and idempotently.
4. **HA PostgreSQL job queue (`SKIP LOCKED`) & multi-role single binary**:
   - Dispatch queued asynchronous jobs (scan ingestion/correlation and outbound webhooks on the `core` queue, plus isolated server-side **ScanJob**s on the `scanner` queue per [ADR 0008](./0008-opt-in-server-side-scanning.md)) via a PostgreSQL `jobs` table using `SELECT ... FOR UPDATE SKIP LOCKED` with exponential backoff, lease recovery, and `dead_letter` visibility — zero Redis, Valkey, or NATS dependency.
   - Run periodic maintenance sweeps (`AcceptedRisk` expiry, retention sweeps, **ScanSchedule** ticks, OIDC JTI cleanup, and integration health checks) directly inside `--role worker` (and `--role all`).
   - Ship one `ephor-server` binary with subcommands `serve`, `migrate`, `rotate-keys`, and `openapi`, supporting `--role all` (standalone/dev API + core worker), `--role api` (stateless HTTP pods), `--role worker` (core job pods), and `--role scanner` (added in [ADR 0008](./0008-opt-in-server-side-scanning.md)), with graceful shutdown and idempotent default **Organization** bootstrap.
5. **Asynchronous Push ingestion as default**:
   - **ephor CLI** stays offline by default ([ADR 0002](./0002-offline-first-toolchain.md)); uploads require explicit opt-in (`ephor scan --upload` or `ephor push`).
   - By default, **ephor Server** never clones repositories: it accepts gzip-compressed `ScanReport` or SARIF 2.1.0 payloads idempotently (`202 Accepted`) and correlates asynchronously. Opt-in isolated server-side scanning is layered on top per [ADR 0008](./0008-opt-in-server-side-scanning.md).
6. **Air-gapped OpenAPI 3.1**:
   - Generate OpenAPI 3.1 specs at compile time via `utoipa` (`GET /api/v1/openapi.json` and `ephor-server openapi`), gating optional interactive docs (`/api/v1/docs`) behind `--enable-swagger-ui` using `utoipa-swagger-ui`'s `vendored` assets (zero external network calls).
7. **Synchronized SemVer 2.0.0 releases**:
   - Keep `ephor-cli` as the single workspace tagger in `release-plz.toml` (bare `X.Y.Z` tags per [ADR 0004](./0004-workflow-semver-semantic-release.md)), mark `ephor-server` as `release = false`, and include it in the unified `CHANGELOG.md` so CLI, OCI images, and the Helm chart version in lockstep.

## Consequences

- **Zero CLI/Server schema drift**: canonical models and secret redaction live in one workspace and compile together.
- **Simple HA & air-gapped operations**: one binary, one stateful dependency (PostgreSQL), and zero external CDN/runtime downloads.
- **Higher compiler floor**: building from source requires Rust `1.94+`.
- **Black-box testability**: server features run end-to-end against a real `axum` listener (`127.0.0.1:0`) and ephemeral PostgreSQL.
