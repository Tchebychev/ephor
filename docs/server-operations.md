# ephor Server Production Operations Runbook

This runbook covers production High Availability (HA) Kubernetes deployment, PostgreSQL backup and restore, `EPHOR_ENCRYPTION_KEY` lifecycle management, air-gapped operation, observability, and retention governance for **`ephor-server`**.

---

## 1. Deployment Topologies

### Quickstart (Local Evaluation)

Run the standalone stack (API + PG `SKIP LOCKED` worker + embedded SPA + PostgreSQL 16) in one command:

```bash
docker compose up --build
```

Open `http://localhost:8080` and inspect internal Prometheus metrics at `http://127.0.0.1:9090/metrics`.

Select an alert to open its detail panel. Close it with **×** or press **Escape** from inside the panel to return to the alert list.

In the alert inspector, `~ À modifier` marks an excerpt that needs a change when no replacement is shown. Proposed changes keep the `-` / `+` diff, and secret values remain masked.

### Guided administration setup

Use the three-step assistant to create or edit a GitHub App, a GitLab connection, an OIDC provider, or an LDAP/AD directory. Outbound webhooks (destination, then events) and API tokens (scope, then permissions and expiration) use the same two-step layout. Steps and contextual help appear to the left of the fields on wide screens and above them on narrow screens. Use **Retour** to change earlier values without losing your draft; nothing is saved until you submit the final step (**Enregistrer**).

On all guided administration pages (GitHub, GitLab, SSO, LDAP, API Tokens, and Webhooks), the assistant appears above the list of configured entries.

When editing, leave a credential blank to keep the stored value. For OIDC, use the explicit removal checkbox to delete the client secret. From the web console, saving a GitLab, GitHub, OIDC, or LDAP/AD configuration sends `verify_connection: true` so the server validates connectivity, credentials, and required scopes/permissions before persisting anything (returning `422 Unprocessable Entity` on failure with no database or secret writes; API callers default to `verify_connection: false` for backward compatibility). Configured entries display a live connection status badge (**Connecté** / **Échec**) and a **Tester** button backed by `POST .../test` (`integrations/gitlab/{id}/test`, `integrations/github/{id}/test`, `auth/oidc/{provider}/test`, `auth/ldap/{provider}/test`). A new webhook's signing secret and a new API token's raw value are shown only once after creation.

Required scopes and permissions on external providers:

- **GitLab (Service Account, Project or Group Access Token):** scope `api` for connection verification and project discovery; the server does not publish Commit Statuses or Merge Request notes. When opt-in **server-side scanning (`server_scan_enabled`)** is enabled on a Group or Project Access Token, also grant `read_repository` for hardened Git-over-HTTP fetches.
- **GitHub App:** repository permission `metadata:read`. When opt-in **server-side scanning (`server_scan_enabled`)** is enabled, also grant `contents:read` (read-only).
- **SSO (OIDC):** `openid` (added automatically), plus `profile`, `email`, and `groups` (or your IdP's groups scope) when mapping IdP groups to teams and roles.

### Opt-in server-side scanning (`--role scanner`)

By default, `ephor-server` runs in **Push CI** mode with zero repository read permissions and a minimal distroless API image (`packaging/docker/Dockerfile.server`). To enable manual (**Lancer l’analyse**), post-import, project-level cron, and organization-level cron scans (5-field POSIX expressions, IANA timezones, ≥ 1 hour minimum interval; see [ADR 0008](./adr/0008-opt-in-server-side-scanning.md)):

1. Deploy the dedicated non-root `ephor-scanner` OCI image (`packaging/docker/Dockerfile.scanner`, bundling `ephor-server`, `git`, `opengrep`, `osv-scanner`, curated rules, and pre-synced offline OSV databases):
   ```bash
   helm upgrade --install ephor-server ./charts/ephor-server \
     --set scanner.enabled=true \
     --set scanner.replicaCount=2 \
     --set scanner.concurrency=2 \
     --set scanner.timeoutSecs=900 \
     --set scanner.maxWorkspaceBytes=2147483648
   ```
   For air-gapped clusters, mirror both `ephor-server` and `ephor-scanner` to your private registry (`global.imageRegistry`) and optionally mount a pre-synced OSV DB PVC (`scanner.osvDb.existingClaim`). Leave `scanner.osvSyncIntervalSecs` unset (`null`) for strictly offline execution, or set an interval in seconds in connected environments for opt-in atomic OSV DB refreshes.
2. Under `--role all` (local development only), server-side scanning remains disabled by default; pass `--enable-scanner` explicitly if `git`, `opengrep`, and `osv-scanner` are installed locally.
3. Enable **Activer l’analyse côté serveur** (`server_scan_enabled`) on each approved GitLab connection or GitHub installation. Every **ScanJob** performs an ephemeral hardened full-history Git fetch (`refs/heads/...` or `refs/tags/...`, hooks/symlinks/submodules disabled, HTTPS-only, in-memory credentials, private CA via `GIT_SSL_CAINFO`, guaranteed workspace purge), honors only the safe `ephor.toml` subset (`exclude`, confined `baseline`, `suppressions` — ignoring `[[plugins]]`, external rule paths, `[server]`, and `scan.pillars`), and feeds results through standard **ScanRun** correlation and outbound webhooks.

Only the selected Organization's `Admin` can view **Administration → Analyses serveur** or call `GET /api/v1/organizations/{org}/scan-jobs`; a `SecurityLead` alone is not sufficient. The response keeps active ScanJobs scoped to the selected Organization and includes `scanner_worker_pool`, an instance-wide capacity summary: `active_slots`, `waiting_slots`, and `total_slots`. Each live scanner process registers its configured concurrency in PostgreSQL; active slots count live scanner queue leases, including the brief interval before the corresponding ScanJob changes from `queued` to `running`. The configured heartbeat interval is capped at one third of the worker lease timeout, so live registrations renew before expiration. Waiting slots are the remaining capacity. Worker registrations expire after the configured worker lease timeout (300 seconds by default) and are removed on graceful shutdown. The UI shows these counts instead of enumerating workers.

### Public GitHub.com and GitLab.com projects

Public repository import is available by default and separate from private GitHub App/GitLab connections (see [ADR 0014](./adr/0014-public-scm-default-on.md)). In **Administration → GitHub** or **Administration → GitLab**, select **Dépôt public** to import a public repository or **Intégration privée** to manage private provider connections. V1 accepts only canonical HTTPS URLs on `github.com` and `gitlab.com`; self-managed hosts and arbitrary Git URLs are not accepted.

- A SecurityLead or Admin enters the repository URL and clicks **Importer le projet**. Ephor checks anonymous Git access and provider identity as part of the import; the user does not choose a project name, slug, subdirectory, or whether to scan initially.
- The project name comes from the repository name, the slug is generated uniquely within the organization, and the imported project covers the entire repository. Import always queues one initial server-side ScanJob on the default branch; it does not require access to the repository's CI configuration.
- Active public repository links are server-scan eligible by default. Use the project's **Analyses serveur** section for later manual scans and project cron schedules, or **Administration → Planifications** for a cron across all current projects or a selected subset. Organization-level `All projects` is a snapshot; projects added later are not automatically included.
- Import reuses a successful probe while its cache entry is fresh; it does not immediately repeat provider requests when the identity was checked recently.
- An Admin may optionally save a GitHub or GitLab personal access token. GitHub public reads need no scopes; a GitLab personal token needs only `read_user` for Ephor's identity check. Ephor checks the token identity before storing it encrypted, returns only whether a token is configured, and uses it only for provider API reads. Git clones remain anonymous. Token values are write-only and never appear in audit records. See [the integrations guide](./integrations.md#4-public-repositories-in-ephor-server) for provider documentation.
- `GET /api/v1/organizations/{org}/integrations/public-scm` returns non-secret token configuration and quota state to SecurityLeads and Admins. Its four quota entries cover the active API scope for each provider and anonymous Git; no provider account ID or unrelated account quota is returned. `PATCH` on the same path requires Admin and accepts only optional `github_token` / `gitlab_token` replacements or `clear_github_token` / `clear_gitlab_token` flags. The shared public repository probe cache uses a fixed 10-minute lifetime, and public ScanJobs have no per-Organization queue cap. Provider request pacing and worker execution concurrency remain enforced separately. `POST .../probe` and `POST .../import` require SecurityLead or Admin.
- Provider quotas and request slots are shared in PostgreSQL across API and scanner replicas. Anonymous API calls use a 2-second minimum while more than 15 requests remain, then spread the final 15 across the provider reset (2–72 seconds); if a successful response omits quota headers, Ephor falls back to 72 seconds. Authenticated API calls normally use 1 second and spread budgets of 100 or fewer remaining requests over the reset window (1–60 seconds). Background ScanJobs yield the final 10 anonymous or 25 authenticated requests to interactive work. Git Smart HTTP has a separate 1-second minimum and always remains anonymous, even when an API token is configured.
- The probe checks provider API metadata before fetching Git references, so an unavailable API budget does not start a Git inventory request. A `429` includes `Retry-After` and `retry_after_secs`; `error` distinguishes `public_scm_local_pacing`, `public_scm_request_in_progress`, `public_scm_provider_rate_limited`, and `public_scm_git_rate_limited`.
- Positive public repository probes and reference inventories are cached across Organizations for a fixed 10 minutes; negative probe results are cached for 2 minutes. During a temporary provider outage or rate limit, an existing positive probe may be shown stale for at most 24 hours; stale data is never accepted for import or as a fresh ScanJob identity check.
- Public ScanJobs verify the immutable provider ID before each anonymous Git fetch and defer on rate limits without consuming a queue attempt. Their per-Organization queue has no cap; actual parallel execution remains bounded by scanner worker capacity. With a PAT, an ETag is used only when its cache entry matches that immutable ID; a matching `304` avoids transferring unchanged metadata but never bypasses identity verification. The PAT is never sent to Git. ScanJob failure logs include a bounded, secret-scrubbed reason.
- Server-side scans honor repository `ephor.toml` exclusions: `[scan].exclude` applies to every pillar, while `[engines.sca].exclude` filters only dependency manifests. This can omit test-fixture lockfiles from the dependency graph without changing SAST or secret-scanning coverage.
- `--scanner-max-workspace-bytes` / `EPHOR_SCANNER_MAX_WORKSPACE_BYTES` defaults to 2 GiB and protects the host from oversized full-history clones. The local demo uses 10 GiB (`10737418240` bytes) and a 1,800-second timeout; the prior 8 GiB cap could not fit the Linux workspace at `8594224844` bytes. This is not the production default and requires sufficient disk space. In Helm, `scanner.workDir.sizeLimit` must also exceed the configured workspace cap.

### Dependency graphs and private registries

A project's **Dépendances** view shows the dependency tree of the selected reference, with vulnerable packages linked to their Alerts (`Viewer+`, API: `GET /api/v1/organizations/{org}/projects/{project}/dependencies?ref=refs/heads/main`). The graphs come from the latest `full` scan whose SCA engine succeeded: upload with `ephor scan . --upload` or run a **ScanJob**. Migrations `0027` and `0028` add the storage.

`ScanJob`s always resolve Maven, Gradle and Go dependency graphs during SCA. Maven Central and `proxy.golang.org` are used by default; an **Organization** `Admin` can add private registries in **Administration → Registres de paquets** (Maven repository URL with its `settings.xml` id, or a `GOPROXY` URL) and test their connection. There is no enable/disable flag, and no build tool is executed. Registry requests follow the scanner's SSRF policy.

- Passwords are encrypted with `EPHOR_ENCRYPTION_KEY` and never returned; every change is in the `AuditLog`.
- Requests follow the SSRF policy, proxies and `EPHOR_EXTRA_CA_CERTS`. Internal registries on private addresses must be allowed with `EPHOR_OUTBOUND_ALLOWED_HOSTS` or `EPHOR_OUTBOUND_ALLOWED_CIDRS` on the scanner (and API, for the connection test); plain HTTP additionally requires `EPHOR_OUTBOUND_ALLOW_HTTP=true`.
- Vulnerabilities of packages found by resolution require the offline OSV database; `ephor update` now syncs Packagist and NuGet too.

### Scoped and personal API tokens

API tokens support three scopes in the current organization: **Organisation** (`ephor_org_`, Admin only), **Projet** (`ephor_proj_`, single project selected through a searchable virtualized list), and **Personnel** (`ephor_user_`, created for oneself by any organization member). Each token carries an explicit non-empty subset of `scans:write`, `scans:read`, and `alerts:read`.

Personal tokens evaluate the owner's live RBAC roles and account status on every request: role downgrades, membership removals, or account deactivation take effect immediately. API tokens never grant alert write actions (triage, reopen, comments) or access to other endpoints. Migration `0014_api_token_scopes_and_personal_tokens.sql` preserves existing tokens with `["scans:write", "scans:read"]` and does not grant `alerts:read` retroactively.

### Alerts by Git reference

Open a project and choose a branch or tag in **Référence Git**. The project opens on the default branch if scanned, otherwise on the most recently scanned reference. A successful scan with no findings still appears in the selector; a project with no scanned references shows **Aucune référence Git scannée**. Use **Toutes les références** to see the combined list.

The alert list, counts, and Security Gate follow the selected branch or tag. A scan that fixes an alert on a branch does not fix it on a tag, even if they share a name. Manual triage still applies to the same fingerprint across the project.

Each organization has a named default Security Gate; an Admin can create policies with per-pillar severity thresholds and maximum alert counts, then assign a project override. Conditions represent violations, and nested `ET`/`OU` groups combine them; the Gate fails when the complete expression is true. Expressions allow at most 18 conditions and 8 group levels. Conditions count open, untriaged alerts in the selected scan scope. Flat `conditions` and `condition_logic` API payloads remain accepted as one group; responses keep those fields as a legacy projection, but editing a nested Gate requires its `expression`. The legacy `quality_gate_min_severity` API fields also remain for compatibility; see [ADR 0009](./adr/0009-organization-scoped-security-gates.md), [ADR 0010](./adr/0010-configurable-security-gate-condition-logic.md), and [ADR 0011](./adr/0011-nested-security-gate-expressions.md) for the policy and authorization contracts.

To upload a report for a tag from a local checkout, pass the full reference; GitHub Actions and GitLab CI provide this context automatically:

```bash
ephor push report.json --project acme/payments-api --ref refs/tags/1.0.0
```

For API clients, list scanned references with `GET /api/v1/organizations/{org}/projects/{project}/refs` (`limit`, `offset`). Filter alerts with `ref=refs/tags/1.0.0` or `ref=refs/heads/main`; the legacy `branch=main` filter still matches branches only. Choose one of `ref` or `branch`. PR/MR Delta filters and scan metadata are no longer supported; requests using them return `400 Bad Request`.

When upgrading an existing deployment, back up PostgreSQL before migration 0013. Stop the old API and workers before migrating, then start the matching new API and workers: the old binaries still use the previous uniqueness constraint. Existing branch-scoped scans and alerts keep their IDs and remain branches. Historical PR/MR-scoped rows keep their stored IDs and scopes but are excluded from current scan and alert APIs. To recover to the old release after accepting tag scans, restore the pre-upgrade backup rather than collapsing tags into branches.

### Kubernetes HA Production (Default Helm Chart Mode)

The official Helm chart (`oci://ghcr.io/tchebychev/charts/ephor-server`) deploys **`mode: ha`** by default:

- **`api` Deployment** (`--role api`, >= 2 replicas, `HPA`, `PodDisruptionBudget`, `topologySpreadConstraints`, `/healthz` + `/readyz` probes).
- **`worker` Deployment** (`--role worker`, >= 2 replicas, `PodDisruptionBudget`, graceful `SIGTERM` job lease drainage).
- **`migrate` Job** (`helm.sh/hook: pre-install,pre-upgrade`, runs `ephor-server migrate` serialized by `pg_advisory_lock`).
- **External PostgreSQL** (CloudNativePG, Patroni, RDS, Cloud SQL, Azure Flexible Server) — single stateful datastore; zero Redis/NATS dependency.
- **Strict Pod Security**: `runAsNonRoot: true`, `UID/GID 65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`.

```bash
helm upgrade --install ephor-server oci://ghcr.io/tchebychev/charts/ephor-server \
  --version 0.3.0 \
  --namespace ephor --create-namespace \
  --set secrets.existingSecret=ephor-server-secrets \
  --set config.publicBaseUrl=https://ephor.example.com \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=ephor.example.com
```

For single-replica development clusters, pass `--set mode=standalone --set postgresql.devBundled.enabled=true` (explicitly non-HA).

---

## 2. Backup & Restore

`ephor Server` maintains **only two stateful assets**:

1. **PostgreSQL database** (all organizations, projects, alerts, alert events, triage decisions, sessions, tokens, encrypted secrets, audit logs, job queue).
2. **`EPHOR_ENCRYPTION_KEY`** (the 32-byte AES-256-GCM master key encrypting OIDC/LDAP/SCM/webhook secrets stored in `encrypted_secrets`).

> **Critical:** A PostgreSQL backup without the matching `EPHOR_ENCRYPTION_KEY` (or historical keys in `EPHOR_ENCRYPTION_KEYS`) cannot decrypt stored integration secrets. Back up the master key offline in a dedicated HSM, KMS, or break-glass vault separate from database dumps.

### Logical Backup & Restore (`pg_dump` / `pg_restore`)

```bash
# Consistent logical backup in PostgreSQL custom format
pg_dump --format=custom --no-owner --no-acl "$DATABASE_URL" > ephor-$(date -u +%Y%m%dT%H%M%SZ).dump

# Restore into a fresh database
createdb -h "$PGHOST" -U "$PGUSER" ephor_restore
pg_restore --no-owner --no-acl --single-transaction -d ephor_restore ephor-20261218T000000Z.dump
```

### Continuous Archiving & PITR (CloudNativePG / Managed PostgreSQL)

For HA production clusters, prefer continuous WAL archiving with Point-In-Time Recovery (PITR) — e.g. CloudNativePG `ScheduledBackup` + Barman object-store WAL shipping, or cloud-managed automated backups with PITR enabled:

1. Enable continuous WAL archiving (`archive_mode = on`) with at least 14–30 days of PITR retention.
2. Perform quarterly restore drills into an isolated staging namespace and verify:
   - `ephor-server migrate` succeeds idempotently.
   - `GET /readyz` returns `200 {"status":"ready","database":"ok"}`.
   - Stored integration secrets decrypt cleanly using the vaulted `EPHOR_ENCRYPTION_KEY`.

---

## 3. `EPHOR_ENCRYPTION_KEY` Generation & Zero-Downtime Rotation

Generate a 32-byte versioned AES-256-GCM key:

```bash
echo "v1:$(openssl rand -base64 32)"
```

Store `DATABASE_URL`, `EPHOR_ENCRYPTION_KEY` (and optional `EPHOR_BOOTSTRAP_ADMIN_PASSWORD`) in a Kubernetes Secret managed by External Secrets Operator, Vault, or Sealed Secrets, and reference it via `secrets.existingSecret`.

### Zero-Downtime Key Rotation (`v1` -> `v2`)

1. Generate the new key: `v2:$(openssl rand -base64 32)`.
2. Update your Secret to provide BOTH keys, with the new active key first:
   - `EPHOR_ENCRYPTION_KEY="v2:<new-base64>"`
   - `EPHOR_ENCRYPTION_KEYS="v1:<old-base64>"`
3. Roll out `ephor-server` pods so all API and worker replicas can encrypt with `v2` and decrypt both `v2` and `v1`.
4. Run the batched re-encryption CLI command (safe online):
   ```bash
   ephor-server rotate-keys \
     --database-url "$DATABASE_URL" \
     --encryption-key "$EPHOR_ENCRYPTION_KEY" \
     --encryption-keys "$EPHOR_ENCRYPTION_KEYS" \
     --batch-size 100
   ```
5. Verify zero rows remain on `v1` (`SELECT key_id, COUNT(*) FROM encrypted_secrets GROUP BY key_id;`), then remove `v1` from `EPHOR_ENCRYPTION_KEYS` and roll out pods.

---

## 4. Air-Gapped Operations & Private PKI

`ephor-server` requires **zero outbound internet access** at runtime: the Web Console SPA, `@fontsource` fonts, `lucide-react` icons, and vendored Swagger UI are bundled inside the single OCI image, and OIDC providers support offline pinned JWKS (`pinned_jwks_json`).

### Registry Mirroring

Mirror the single OCI image into your private registry:

```bash
crane copy ghcr.io/tchebychev/ephor-server:0.3.0 registry.internal:5000/tchebychev/ephor-server:0.3.0
```

Deploy with `global.imageRegistry` and `imagePullSecrets`:

```bash
helm upgrade --install ephor-server ./charts/ephor-server \
  --set global.imageRegistry=registry.internal:5000 \
  --set imagePullSecrets[0].name=regcred \
  --set extraCaCerts.configMapName=corp-root-ca \
  --set extraCaCerts.key=ca-certificates.crt \
  --set networkPolicy.enabled=true
```

### Private TLS CAs & Corporate Proxies

- **`extraCaCerts`**: Mounts a `ConfigMap` or `Secret` containing PEM CA certificates read-only at `/etc/ephor/certs` and sets `EPHOR_EXTRA_CA_CERTS` so `rustls` trusts internal GHES, GitLab Self-Managed, OIDC IdP, LDAP, and webhook endpoints.
- **Proxies**: Configure `config.proxy.httpsProxy`, `config.proxy.httpProxy`, and `config.proxy.noProxy` to populate `HTTPS_PROXY`, `HTTP_PROXY`, and `NO_PROXY`.

---

## 5. Observability (Logs, Prometheus & Opt-In OTLP)

### Structured JSON Logs

- Emitted to `stdout` via `tracing-subscriber` JSON formatter with `request_id` (`X-Request-Id` propagation) and W3C `trace_id` (`traceparent`).
- Control verbosity via `RUST_LOG` (default `info`).
- Request/response headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-CSRF-Token`, webhook secrets), query strings, and request bodies are **never** logged.

### Prometheus Metrics (`:9090/metrics`)

- Served exclusively on the dedicated internal metrics listener (`--metrics-bind 0.0.0.0:9090`, disableable with `--metrics-bind none`).
- **Never** mounted on the public `:8080` API Service, `Ingress`, or `HTTPRoute`.
- Enable `metrics.serviceMonitor.enabled=true` in Helm to auto-register a Prometheus Operator `ServiceMonitor` scraping the internal `<release>-metrics` service.
- The worker checks enabled GitHub, GitLab, OIDC, and LDAP connections every 5 minutes with bounded concurrency and jitter. After two consecutive failures, the next checks back off to 15 minutes and then 60 minutes maximum; a success or configuration update resets the schedule. A non-failing result older than 3 hours is reported as stale; a confirmed failing state remains failing.
- Outbound webhooks are monitored passively from real delivery results; automatic health checks never send `webhook.test`. No attempt for 7 days is stale; one dead-letter is degraded and two consecutive dead-letters are failing.
- Exported metrics:
  - `ephor_http_requests_total{method,path,status}`
  - `ephor_http_request_duration_seconds_{bucket,sum,count}{method,path}`
  - `ephor_db_pool_connections`, `ephor_db_pool_idle`
  - `ephor_jobs_pending`, `ephor_jobs_dead_letter`, `ephor_jobs_oldest_pending_seconds`
  - `ephor_scans_ingested_total{format,status}`
  - `ephor_outbound_errors_total{target}`
  - `ephor_scan_jobs_total{trigger,status}`
  - `ephor_scan_job_duration_seconds_{bucket,sum,count}{status}`
  - `ephor_scan_jobs_queued`, `ephor_scan_jobs_running`
  - `ephor_scanner_osv_db_last_sync_timestamp_seconds`
  - `ephor_integration_up{provider}` (`1` if every configured connection is healthy or degraded after one failure; `0` if any is unknown, failing, or stale)
  - `ephor_integration_connections{provider,status}` (connection counts by bounded provider/status labels)
  - `ephor_integration_last_success_timestamp_seconds{provider}` (oldest latest success for that provider; `0` if any connection has no success)

Integration health metrics are aggregated across organizations. They do not include connection IDs, URLs, names, credentials, or error messages as labels. Per-connection details are available to authorized users through the Admin UI.

Recommended Prometheus alerts:

- `ephor_jobs_dead_letter > 0` (failed ingestion / SCM / webhook jobs requiring triage).
- `ephor_jobs_oldest_pending_seconds > 300` (worker starvation or PostgreSQL saturation).
- `rate(ephor_outbound_errors_total[5m]) > 0` (SCM or webhook delivery errors).

### Opt-In OpenTelemetry OTLP Traces

- Disabled by default (zero network traffic when unset).
- Set `OTEL_EXPORTER_OTLP_ENDPOINT` (or Helm `config.otelExporterOtlpEndpoint`) to enable OTLP/HTTP trace export via `rustls`.

---

## 6. Retention Policies & Audit Governance

The background worker runs an advisory-locked PostgreSQL retention sweep (`pg_advisory_xact_lock`) every `EPHOR_RETENTION_SWEEP_INTERVAL_SECS` (default `3600` seconds).

Per-organization defaults (configurable by `Admin` via `GET/PUT /api/v1/organizations/{org}/retention`):

| Category | Default | Behavior |
|---|---|---|
| Failed scan `raw_payload` | `7` days | Sets `raw_payload = NULL` on `status = 'failed'` scans (successful scan payloads are already purged immediately after correlation). |
| Ephemeral PR `scan_runs` | `90` days | Deletes completed/failed PR or non-tracked-branch `scan_runs`. |
| `Fixed` `alerts` | `365` days | Deletes only `presence = 'fixed'` alerts past `fixed_at` without active triage. **Active alerts (`open`, `suppressed_in_code`, triaged) are NEVER automatically purged.** |
| `audit_logs` | `365` days | Pruned only inside the advisory-locked retention transaction; normal `UPDATE`/`DELETE` remains blocked by PostgreSQL trigger. Export to SIEM via `GET /api/v1/organizations/{org}/audit-logs/export` before expiry. |
| Revoked API token records | `90` days | Deletes the `api_tokens` row 90 days after `revoked_at`; the separate audit event remains governed by `audit_log_retention_days`. |
| Expired `sessions`, `oidc_jti_replay`, `oidc_auth_states` | Immediate | Purged automatically once expired. |
