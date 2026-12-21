use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sqlx::{FromRow, PgPool};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth::ldap::{test_ldap_connection_with_extra_ca, LdapProviderRecord};
use crate::auth::oidc::test_oidc_provider_connection;
use crate::crypto::load_encrypted_secret;
use crate::error::{ServerError, ServerResult};
use crate::integrations::github::client::GitHubApiClient;
use crate::integrations::github::{GitHubInstallationRow, SECRET_PURPOSE_GITHUB_PRIVATE_KEY};
use crate::integrations::gitlab::client::{build_connection_http_client, GitLabClient};
use crate::integrations::gitlab::models::{GitLabAuthKind, GitLabConnectionRow};
use crate::integrations::gitlab::SECRET_PURPOSE_GITLAB_TOKEN;
use crate::routes::integration_health::IntegrationHealthStatus;
use crate::state::AppState;

const HEALTH_CHECK_BATCH_SIZE: i64 = 8;
const HEALTH_CHECK_LEASE_SECS: i64 = 300;
const HEALTH_CHECK_RETRY_SECS: i64 = 30;
const HEALTH_CHECK_JITTER_SECS: u64 = 60;
const HEALTH_CHECK_POLL_INTERVAL_SECS: u64 = 30;
const HEALTH_CHECK_SECOND_FAILURE_INTERVAL_SECS: u64 = 15 * 60;
const HEALTH_CHECK_MAX_INTERVAL_SECS: u64 = 60 * 60;

/// Grace period after the maximum backoff before an active connection is marked stale.
pub(crate) const ACTIVE_CHECK_STALE_HOURS: i64 = 3;

/// A webhook without a delivery attempt for this many days is marked stale.
pub(crate) const WEBHOOK_STALE_AFTER_DAYS: i64 = 7;

/// Maximum time between scheduled connection checks when no failures occur.
pub(crate) const ACTIVE_CHECK_INTERVAL_SECS: u64 = 5 * 60;

/// Returns the state and next interval after one active integration check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HealthTransition {
    status: IntegrationHealthStatus,
    consecutive_failures: i32,
    interval: Duration,
}

fn transition_after_check(previous_failures: i32, succeeded: bool) -> HealthTransition {
    if succeeded {
        return HealthTransition {
            status: IntegrationHealthStatus::Healthy,
            consecutive_failures: 0,
            interval: Duration::from_secs(ACTIVE_CHECK_INTERVAL_SECS),
        };
    }

    let consecutive_failures = previous_failures.saturating_add(1).max(1);
    let interval = match consecutive_failures {
        1 => Duration::from_secs(ACTIVE_CHECK_INTERVAL_SECS),
        2 => Duration::from_secs(HEALTH_CHECK_SECOND_FAILURE_INTERVAL_SECS),
        _ => Duration::from_secs(HEALTH_CHECK_MAX_INTERVAL_SECS),
    };

    HealthTransition {
        status: if consecutive_failures == 1 {
            IntegrationHealthStatus::Degraded
        } else {
            IntegrationHealthStatus::Failing
        },
        consecutive_failures,
        interval,
    }
}

/// Active connection check claimed by one worker replica.
#[derive(Debug, Clone, FromRow)]
pub(crate) struct DueIntegrationHealthCheck {
    /// Fixed provider label (`github`, `gitlab`, `oidc`, or `ldap`).
    pub(crate) provider: String,
    /// Provider configuration UUID.
    pub(crate) integration_id: Uuid,
    /// Owning organization UUID.
    pub(crate) organization_id: Uuid,
    /// Configuration version captured when this check was claimed.
    pub(crate) source_updated_at: DateTime<Utc>,
    /// Failure count immediately before this check.
    pub(crate) consecutive_failures: i32,
}

/// Provider-aggregated health data rendered by the internal Prometheus listener.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct IntegrationHealthMetrics {
    pub(crate) provider: String,
    pub(crate) up: bool,
    pub(crate) last_success_timestamp_seconds: i64,
    pub(crate) status_counts: BTreeMap<String, u64>,
}

#[derive(Debug, FromRow)]
struct ActiveHealthMetricRow {
    provider: String,
    status: String,
    last_checked_at: Option<DateTime<Utc>>,
    last_success_at: Option<DateTime<Utc>>,
}

#[derive(Debug, FromRow)]
struct WebhookMetricRow {
    last_attempt_at: Option<DateTime<Utc>>,
    last_success_at: Option<DateTime<Utc>>,
    latest_status: Option<String>,
    previous_status: Option<String>,
}

#[derive(Debug)]
struct IntegrationHealthMetricsAccumulator {
    up: bool,
    all_connections_have_succeeded: bool,
    oldest_last_success: Option<i64>,
    status_counts: BTreeMap<String, u64>,
}

impl Default for IntegrationHealthMetricsAccumulator {
    fn default() -> Self {
        Self {
            up: true,
            all_connections_have_succeeded: true,
            oldest_last_success: None,
            status_counts: BTreeMap::new(),
        }
    }
}

impl IntegrationHealthMetricsAccumulator {
    fn record(&mut self, status: IntegrationHealthStatus, last_success: Option<DateTime<Utc>>) {
        self.up &= matches!(
            status,
            IntegrationHealthStatus::Healthy | IntegrationHealthStatus::Degraded
        );
        let count = self
            .status_counts
            .entry(status.as_str().to_string())
            .or_insert(0);
        *count = count.saturating_add(1);

        if let Some(last_success) = last_success {
            let timestamp = last_success.timestamp();
            self.oldest_last_success = Some(
                self.oldest_last_success
                    .map_or(timestamp, |oldest| oldest.min(timestamp)),
            );
        } else {
            self.all_connections_have_succeeded = false;
        }
    }

    fn finish(self, provider: String) -> IntegrationHealthMetrics {
        IntegrationHealthMetrics {
            provider,
            up: self.up,
            last_success_timestamp_seconds: if self.all_connections_have_succeeded {
                self.oldest_last_success.unwrap_or(0)
            } else {
                0
            },
            status_counts: self.status_counts,
        }
    }
}

pub(crate) fn effective_active_health_status(
    status: IntegrationHealthStatus,
    last_checked_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> IntegrationHealthStatus {
    if status == IntegrationHealthStatus::Failing {
        return status;
    }

    match last_checked_at {
        Some(checked_at) if checked_at < now - ChronoDuration::hours(ACTIVE_CHECK_STALE_HOURS) => {
            IntegrationHealthStatus::Stale
        }
        None => IntegrationHealthStatus::Unknown,
        Some(_) => status,
    }
}

pub(crate) fn derive_webhook_health_status(
    last_attempt_at: Option<DateTime<Utc>>,
    latest_status: Option<&str>,
    previous_status: Option<&str>,
    now: DateTime<Utc>,
) -> (IntegrationHealthStatus, i32) {
    let consecutive_failures = if latest_status == Some("dead_letter") {
        if previous_status == Some("dead_letter") {
            2
        } else {
            1
        }
    } else {
        0
    };

    let status = match last_attempt_at {
        None => IntegrationHealthStatus::Unknown,
        Some(attempted_at)
            if attempted_at < now - ChronoDuration::days(WEBHOOK_STALE_AFTER_DAYS) =>
        {
            IntegrationHealthStatus::Stale
        }
        Some(_) => match (latest_status, consecutive_failures) {
            (Some("dead_letter"), 1) => IntegrationHealthStatus::Degraded,
            (Some("dead_letter"), _) => IntegrationHealthStatus::Failing,
            (Some("delivered"), _) => IntegrationHealthStatus::Healthy,
            _ => IntegrationHealthStatus::Unknown,
        },
    };

    (status, consecutive_failures)
}

/// Loads bounded-cardinality provider summaries for the Prometheus `/metrics` listener.
pub(crate) async fn load_integration_health_metrics(
    pool: &PgPool,
) -> ServerResult<Vec<IntegrationHealthMetrics>> {
    let active_rows: Vec<ActiveHealthMetricRow> = sqlx::query_as(
        "WITH configured AS (
             SELECT 'github'::text AS provider, id AS integration_id, updated_at
             FROM github_installations
             UNION ALL
             SELECT 'gitlab'::text, id, updated_at
             FROM gitlab_connections
             UNION ALL
             SELECT 'oidc'::text, id, updated_at
             FROM oidc_providers
             WHERE enabled = TRUE
             UNION ALL
             SELECT 'ldap'::text, id, updated_at
             FROM ldap_providers
             WHERE enabled = TRUE
         )
         SELECT c.provider,
                COALESCE(h.status, 'unknown') AS status,
                h.last_checked_at,
                h.last_success_at
         FROM configured c
         LEFT JOIN integration_health_checks h
           ON h.provider = c.provider
          AND h.integration_id = c.integration_id
          AND h.source_updated_at = c.updated_at",
    )
    .fetch_all(pool)
    .await?;

    let now = Utc::now();
    let mut metrics = BTreeMap::<String, IntegrationHealthMetricsAccumulator>::new();
    for row in active_rows {
        let status = IntegrationHealthStatus::parse(&row.status).map_err(|_| {
            ServerError::Config("invalid persisted integration health status".into())
        })?;
        metrics.entry(row.provider).or_default().record(
            effective_active_health_status(status, row.last_checked_at, now),
            row.last_success_at,
        );
    }

    // Legacy rows use their delivery record time until a real attempt has populated this field.
    let webhook_rows: Vec<WebhookMetricRow> = sqlx::query_as(
        "SELECT activity.last_attempt_at,
                activity.last_success_at,
                latest.status AS latest_status,
                previous.status AS previous_status
         FROM outbound_webhooks w
         LEFT JOIN LATERAL (
             SELECT GREATEST(
                        MAX(last_attempt_at),
                        MAX(COALESCE(delivered_at, created_at)) FILTER (
                            WHERE last_attempt_at IS NULL
                              AND (attempt_count > 0 OR status = 'dead_letter')
                        )
                    ) AS last_attempt_at,
                    MAX(delivered_at) AS last_success_at
             FROM webhook_deliveries
             WHERE webhook_id = w.id
         ) activity ON TRUE
         LEFT JOIN LATERAL (
             SELECT status
             FROM webhook_deliveries
             WHERE webhook_id = w.id AND status IN ('delivered', 'dead_letter')
             ORDER BY created_at DESC, id DESC
             LIMIT 1
         ) latest ON TRUE
         LEFT JOIN LATERAL (
             SELECT status
             FROM webhook_deliveries
             WHERE webhook_id = w.id AND status IN ('delivered', 'dead_letter')
             ORDER BY created_at DESC, id DESC
             LIMIT 1 OFFSET 1
         ) previous ON TRUE
         WHERE w.enabled = TRUE",
    )
    .fetch_all(pool)
    .await?;

    for row in webhook_rows {
        let (status, _) = derive_webhook_health_status(
            row.last_attempt_at,
            row.latest_status.as_deref(),
            row.previous_status.as_deref(),
            now,
        );
        metrics
            .entry("webhook".to_string())
            .or_default()
            .record(status, row.last_success_at);
    }

    Ok(metrics
        .into_iter()
        .map(|(provider, aggregate)| aggregate.finish(provider))
        .collect())
}

const UPSERT_CONFIGURED_CONNECTIONS: &str = r"
    INSERT INTO integration_health_checks (
        provider, integration_id, organization_id, source_updated_at
    )
    SELECT provider, integration_id, organization_id, source_updated_at
    FROM (
        SELECT 'github'::text AS provider, id AS integration_id, organization_id, updated_at AS source_updated_at
        FROM github_installations
        UNION ALL
        SELECT 'gitlab'::text, id, organization_id, updated_at
        FROM gitlab_connections
        UNION ALL
        SELECT 'oidc'::text, id, organization_id, updated_at
        FROM oidc_providers
        WHERE enabled = TRUE
        UNION ALL
        SELECT 'ldap'::text, id, organization_id, updated_at
        FROM ldap_providers
        WHERE enabled = TRUE
    ) AS configured
    ON CONFLICT (provider, integration_id) DO UPDATE
    SET organization_id = EXCLUDED.organization_id,
        status = 'unknown',
        consecutive_failures = 0,
        last_checked_at = NULL,
        last_success_at = NULL,
        next_check_at = now(),
        lease_until = NULL,
        source_updated_at = EXCLUDED.source_updated_at,
        updated_at = now()
    WHERE integration_health_checks.organization_id IS DISTINCT FROM EXCLUDED.organization_id
       OR integration_health_checks.source_updated_at IS DISTINCT FROM EXCLUDED.source_updated_at
";

const DELETE_ORPHANED_CONNECTIONS: &str = r"
    DELETE FROM integration_health_checks h
    WHERE NOT EXISTS (
        SELECT 1 FROM github_installations c
        WHERE h.provider = 'github' AND c.id = h.integration_id
        UNION ALL
        SELECT 1 FROM gitlab_connections c
        WHERE h.provider = 'gitlab' AND c.id = h.integration_id
        UNION ALL
        SELECT 1 FROM oidc_providers c
        WHERE h.provider = 'oidc' AND c.id = h.integration_id AND c.enabled = TRUE
        UNION ALL
        SELECT 1 FROM ldap_providers c
        WHERE h.provider = 'ldap' AND c.id = h.integration_id AND c.enabled = TRUE
    )
";

/// Creates state rows for active connections, resets checks after config edits, and removes orphans.
pub(crate) async fn reconcile_integration_health(pool: &PgPool) -> ServerResult<()> {
    sqlx::query(UPSERT_CONFIGURED_CONNECTIONS)
        .execute(pool)
        .await?;
    sqlx::query(DELETE_ORPHANED_CONNECTIONS)
        .execute(pool)
        .await?;
    Ok(())
}

/// Claims a bounded batch of due health checks using PostgreSQL row locks and short leases.
pub(crate) async fn claim_due_integration_health_checks(
    pool: &PgPool,
) -> ServerResult<Vec<DueIntegrationHealthCheck>> {
    let mut tx = pool.begin().await?;
    let checks: Vec<DueIntegrationHealthCheck> = sqlx::query_as(
        "WITH due AS (
             SELECT provider, integration_id
             FROM integration_health_checks
             WHERE next_check_at <= now()
               AND (lease_until IS NULL OR lease_until <= now())
             ORDER BY next_check_at ASC, provider ASC, integration_id ASC
             LIMIT $1
             FOR UPDATE SKIP LOCKED
         )
         UPDATE integration_health_checks h
         SET lease_until = now() + ($2::bigint * INTERVAL '1 second'),
             updated_at = now()
         FROM due
         WHERE h.provider = due.provider
           AND h.integration_id = due.integration_id
         RETURNING h.provider, h.integration_id, h.organization_id,
                   h.source_updated_at, h.consecutive_failures",
    )
    .bind(HEALTH_CHECK_BATCH_SIZE)
    .bind(HEALTH_CHECK_LEASE_SECS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(checks)
}

/// Records one completed check only if the configuration has not changed since it was claimed.
pub(crate) async fn record_integration_health_check(
    pool: &PgPool,
    check: &DueIntegrationHealthCheck,
    succeeded: bool,
) -> ServerResult<bool> {
    let transition = transition_after_check(check.consecutive_failures, succeeded);
    let interval_seconds = i64::try_from(transition.interval.as_secs())
        .unwrap_or(i64::MAX)
        .saturating_add(i64::from(check_jitter_seconds(
            &check.provider,
            check.integration_id,
        )));
    let result = sqlx::query(
        "UPDATE integration_health_checks
         SET status = $3,
             consecutive_failures = $4,
             last_checked_at = now(),
             last_success_at = CASE WHEN $5 THEN now() ELSE last_success_at END,
             next_check_at = now() + ($6::bigint * INTERVAL '1 second'),
             lease_until = NULL,
             updated_at = now()
         WHERE provider = $1
           AND integration_id = $2
           AND source_updated_at = $7",
    )
    .bind(&check.provider)
    .bind(check.integration_id)
    .bind(transition.status.as_str())
    .bind(transition.consecutive_failures)
    .bind(succeeded)
    .bind(interval_seconds)
    .bind(check.source_updated_at)
    .execute(pool)
    .await?;

    Ok(result.rows_affected() == 1)
}

/// Releases a claim after an internal check error without counting it as an upstream failure.
pub(crate) async fn release_integration_health_check(
    pool: &PgPool,
    check: &DueIntegrationHealthCheck,
) -> ServerResult<()> {
    sqlx::query(
        "UPDATE integration_health_checks
         SET lease_until = NULL,
             next_check_at = now() + ($3::bigint * INTERVAL '1 second'),
             updated_at = now()
         WHERE provider = $1
           AND integration_id = $2
           AND source_updated_at = $4",
    )
    .bind(&check.provider)
    .bind(check.integration_id)
    .bind(HEALTH_CHECK_RETRY_SECS)
    .bind(check.source_updated_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Runs one bounded, cross-replica-safe batch of due active integration checks.
pub(crate) async fn run_integration_health_cycle(state: &AppState) -> ServerResult<()> {
    reconcile_integration_health(&state.pool).await?;
    loop {
        let checks = claim_due_integration_health_checks(&state.pool).await?;
        if checks.is_empty() {
            break;
        }

        let mut tasks = JoinSet::new();
        for check in checks {
            let state = state.clone();
            tasks.spawn(async move {
                let result = probe_integration(&state, &check).await;
                (check, result)
            });
        }

        while let Some(result) = tasks.join_next().await {
            match result {
                Ok((check, Ok(Some(succeeded)))) => {
                    let updated =
                        record_integration_health_check(&state.pool, &check, succeeded).await?;
                    if updated && !succeeded {
                        let transition = transition_after_check(check.consecutive_failures, false);
                        tracing::warn!(
                            provider = %check.provider,
                            integration_id = %check.integration_id,
                            consecutive_failures = transition.consecutive_failures,
                            "scheduled integration health check failed"
                        );
                    }
                }
                Ok((check, Ok(None))) => {
                    delete_integration_health_check(&state.pool, &check).await?;
                }
                Ok((check, Err(err))) => {
                    tracing::error!(
                        provider = %check.provider,
                        integration_id = %check.integration_id,
                        error = %err,
                        "scheduled integration health check could not run"
                    );
                    if let Err(release_err) =
                        release_integration_health_check(&state.pool, &check).await
                    {
                        tracing::error!(
                            provider = %check.provider,
                            integration_id = %check.integration_id,
                            error = %release_err,
                            "failed to release integration health check claim"
                        );
                    }
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "scheduled integration health check task failed"
                    );
                }
            }
        }
    }

    Ok(())
}

/// Runs health-check cycles until the worker is cancelled.
pub(crate) async fn run_periodic_integration_health_checks(
    state: AppState,
    shutdown: CancellationToken,
) -> ServerResult<()> {
    let mut interval = tokio::time::interval(Duration::from_secs(HEALTH_CHECK_POLL_INTERVAL_SECS));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            _ = interval.tick() => {
                if let Err(err) = run_integration_health_cycle(&state).await {
                    tracing::error!(error = %err, "scheduled integration health cycle failed");
                }
            }
        }
    }

    Ok(())
}

async fn probe_integration(
    state: &AppState,
    check: &DueIntegrationHealthCheck,
) -> ServerResult<Option<bool>> {
    match check.provider.as_str() {
        "github" => probe_github_installation(state, check).await,
        "gitlab" => probe_gitlab_connection(state, check).await,
        "oidc" => probe_oidc_provider(state, check).await,
        "ldap" => probe_ldap_provider(state, check).await,
        _ => Err(ServerError::Config(
            "unknown integration health provider".to_string(),
        )),
    }
}

async fn probe_github_installation(
    state: &AppState,
    check: &DueIntegrationHealthCheck,
) -> ServerResult<Option<bool>> {
    let installation: Option<GitHubInstallationRow> = sqlx::query_as(
        "SELECT id, organization_id, name, app_id, client_id, installation_id, api_base_url,
                private_key_secret_id, webhook_secret_id, custom_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json, oidc_allowed_owner_id,
                auto_provision_enabled, pr_comment_enabled_default, server_scan_enabled,
                created_at, updated_at
         FROM github_installations
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(check.integration_id)
    .bind(check.organization_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(installation) = installation else {
        return Ok(None);
    };

    let Some(keyring) = state.github.encryption_keyring.as_deref() else {
        return Ok(Some(false));
    };
    let private_key_pem = match load_encrypted_secret(
        &state.pool,
        keyring,
        installation.organization_id,
        SECRET_PURPOSE_GITHUB_PRIVATE_KEY,
        installation.private_key_secret_id,
    )
    .await
    {
        Ok(Some(secret)) => secret,
        Ok(None) | Err(ServerError::Crypto(_) | ServerError::Config(_)) => {
            return Ok(Some(false));
        }
        Err(ServerError::Database(err)) => return Err(ServerError::Database(err)),
        Err(err) => return Err(err),
    };

    let Ok(http) = state
        .github
        .build_http_client(installation.custom_ca_pem.as_deref())
    else {
        return Ok(Some(false));
    };
    let api = GitHubApiClient::new(&installation.api_base_url, http);
    let issuer = installation
        .client_id
        .clone()
        .unwrap_or_else(|| installation.app_id.to_string());
    let result = api
        .verify_installation_with_options(
            &issuer,
            installation.installation_id,
            private_key_pem.as_slice(),
            installation.server_scan_enabled,
        )
        .await;

    Ok(Some(result.is_ok()))
}

async fn probe_gitlab_connection(
    state: &AppState,
    check: &DueIntegrationHealthCheck,
) -> ServerResult<Option<bool>> {
    let connection: Option<GitLabConnectionRow> = sqlx::query_as(
        "SELECT id, organization_id, display_name, base_url, auth_kind,
                token_secret_id, webhook_secret_id, extra_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json,
                auto_provision_enabled, allowed_namespace_ids_json,
                mr_note_enabled_default, server_scan_enabled, created_at, updated_at
         FROM gitlab_connections
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(check.integration_id)
    .bind(check.organization_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(connection) = connection else {
        return Ok(None);
    };
    let Ok(auth_kind) = connection.auth_kind.parse::<GitLabAuthKind>() else {
        return Ok(Some(false));
    };
    let Some(keyring) = state.keyring.as_deref() else {
        return Ok(Some(false));
    };
    let token_secret = match load_encrypted_secret(
        &state.pool,
        keyring,
        connection.organization_id,
        SECRET_PURPOSE_GITLAB_TOKEN,
        connection.token_secret_id,
    )
    .await
    {
        Ok(Some(secret)) => secret,
        Ok(None) | Err(ServerError::Crypto(_) | ServerError::Config(_)) => {
            return Ok(Some(false));
        }
        Err(ServerError::Database(err)) => return Err(ServerError::Database(err)),
        Err(err) => return Err(err),
    };
    let token = match String::from_utf8(token_secret.to_vec()) {
        Ok(token) => Zeroizing::new(token),
        Err(_) => return Ok(Some(false)),
    };
    let Ok(http) = build_connection_http_client(
        &state.outbound_http_base,
        connection.extra_ca_pem.as_deref(),
    ) else {
        return Ok(Some(false));
    };
    let Ok(client) = GitLabClient::new(connection.base_url, token, http) else {
        return Ok(Some(false));
    };

    let result = client
        .verify_connection_with_options(auth_kind, connection.server_scan_enabled)
        .await;
    Ok(Some(result.is_ok()))
}

#[derive(Debug, FromRow)]
struct OidcHealthProbeRow {
    issuer_url: String,
    pinned_jwks_json: Option<serde_json::Value>,
}

async fn probe_oidc_provider(
    state: &AppState,
    check: &DueIntegrationHealthCheck,
) -> ServerResult<Option<bool>> {
    let provider: Option<OidcHealthProbeRow> = sqlx::query_as(
        "SELECT issuer_url, pinned_jwks_json
         FROM oidc_providers
         WHERE id = $1 AND organization_id = $2 AND enabled = TRUE",
    )
    .bind(check.integration_id)
    .bind(check.organization_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(provider) = provider else {
        return Ok(None);
    };

    Ok(Some(
        test_oidc_provider_connection(
            &state.outbound_http,
            &provider.issuer_url,
            provider.pinned_jwks_json.as_ref(),
        )
        .await
        .is_ok(),
    ))
}

async fn probe_ldap_provider(
    state: &AppState,
    check: &DueIntegrationHealthCheck,
) -> ServerResult<Option<bool>> {
    let provider: Option<LdapProviderRecord> = sqlx::query_as(
        "SELECT id, organization_id, slug, display_name, url, tls_mode, ca_cert_pem, bind_dn,
                bind_password_secret_id, user_base_dn, user_filter_template, uid_attribute,
                email_attribute, display_name_attribute, group_attribute, group_base_dn,
                group_filter, group_mappings_json, enabled, created_at, updated_at
         FROM ldap_providers
         WHERE id = $1 AND organization_id = $2 AND enabled = TRUE",
    )
    .bind(check.integration_id)
    .bind(check.organization_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(provider) = provider else {
        return Ok(None);
    };
    let Some(keyring) = state.keyring.as_deref() else {
        return Ok(Some(false));
    };

    match test_ldap_connection_with_extra_ca(
        &state.pool,
        &provider,
        keyring,
        state.outbound_http_base.extra_ca_certs_path.as_deref(),
        &state.outbound_http_base.extra_ca_certs_pem,
    )
    .await
    {
        Ok(result) => Ok(Some(result.ok)),
        Err(err) => {
            tracing::warn!(
                integration_id = %check.integration_id,
                error_code = err.code,
                "scheduled LDAP health probe failed to evaluate provider"
            );
            Ok(Some(false))
        }
    }
}

async fn delete_integration_health_check(
    pool: &PgPool,
    check: &DueIntegrationHealthCheck,
) -> ServerResult<()> {
    sqlx::query(
        "DELETE FROM integration_health_checks
         WHERE provider = $1 AND integration_id = $2 AND source_updated_at = $3",
    )
    .bind(&check.provider)
    .bind(check.integration_id)
    .bind(check.source_updated_at)
    .execute(pool)
    .await?;
    Ok(())
}

fn check_jitter_seconds(provider: &str, integration_id: Uuid) -> i32 {
    let id_hash = integration_id.as_bytes().iter().fold(0_u64, |hash, byte| {
        hash.wrapping_mul(31).wrapping_add(u64::from(*byte))
    });
    let provider_hash = provider.bytes().fold(0_u64, |hash, byte| {
        hash.wrapping_mul(31).wrapping_add(u64::from(byte))
    });
    i32::try_from(id_hash.wrapping_add(provider_hash) % HEALTH_CHECK_JITTER_SECS).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use chrono::{DateTime, Duration as ChronoDuration, Utc};
    use sqlx::{FromRow, PgPool};
    use uuid::Uuid;

    use crate::routes::integration_health::IntegrationHealthStatus;

    use super::{
        claim_due_integration_health_checks, effective_active_health_status,
        reconcile_integration_health, record_integration_health_check,
        run_integration_health_cycle, transition_after_check, AppState,
    };

    #[derive(Debug, FromRow)]
    struct HealthCheckSnapshot {
        status: String,
        consecutive_failures: i32,
        last_checked_at: Option<DateTime<Utc>>,
        last_success_at: Option<DateTime<Utc>>,
        seconds_until_next_check: f64,
    }

    async fn seed_health_provider() -> Option<(crate::test_harness::TestDb, Uuid)> {
        let test_db = crate::test_harness::TestDb::with_migrations().await?;
        let pool = test_db.pool();
        let organization =
            crate::db::bootstrap_default_organization(pool, "health-checks", "Health Checks")
                .await
                .expect("bootstrap organization");
        let provider_id: Uuid = sqlx::query_scalar(
            "INSERT INTO oidc_providers (
                organization_id, slug, display_name, issuer_url, client_id
             ) VALUES ($1, 'health-checks', 'Health Checks SSO', 'https://idp.example.test', 'client')
             RETURNING id",
        )
        .bind(organization.id)
        .fetch_one(pool)
        .await
        .expect("seed OIDC provider");

        Some((test_db, provider_id))
    }

    async fn read_health_check(pool: &PgPool, provider_id: Uuid) -> HealthCheckSnapshot {
        sqlx::query_as(
            "SELECT status, consecutive_failures, last_checked_at, last_success_at,
                    EXTRACT(epoch FROM next_check_at - now())::float8 AS seconds_until_next_check
             FROM integration_health_checks
             WHERE provider = 'oidc' AND integration_id = $1",
        )
        .bind(provider_id)
        .fetch_one(pool)
        .await
        .expect("query integration health state")
    }

    async fn make_health_check_due(pool: &PgPool, provider_id: Uuid) {
        sqlx::query(
            "UPDATE integration_health_checks
             SET next_check_at = now()
             WHERE provider = 'oidc' AND integration_id = $1",
        )
        .bind(provider_id)
        .execute(pool)
        .await
        .expect("make health check due");
    }

    async fn record_next_health_check(pool: &PgPool, provider_id: Uuid, succeeded: bool) {
        let mut checks = claim_due_integration_health_checks(pool)
            .await
            .expect("claim health check");
        assert_eq!(checks.len(), 1);
        let check = checks.pop().expect("claimed health check");
        assert_eq!(check.integration_id, provider_id);
        assert!(record_integration_health_check(pool, &check, succeeded)
            .await
            .expect("record health check result"));
    }

    #[test]
    fn failures_degrade_then_fail_and_use_progressive_backoff() {
        let first = transition_after_check(0, false);
        assert_eq!(first.status, IntegrationHealthStatus::Degraded);
        assert_eq!(first.consecutive_failures, 1);
        assert_eq!(first.interval, Duration::from_mins(5));

        let second = transition_after_check(1, false);
        assert_eq!(second.status, IntegrationHealthStatus::Failing);
        assert_eq!(second.consecutive_failures, 2);
        assert_eq!(second.interval, Duration::from_mins(15));

        let later = transition_after_check(2, false);
        assert_eq!(later.status, IntegrationHealthStatus::Failing);
        assert_eq!(later.consecutive_failures, 3);
        assert_eq!(later.interval, Duration::from_hours(1));
    }

    #[test]
    fn success_resets_failures_and_restores_the_five_minute_interval() {
        let success = transition_after_check(4, true);
        assert_eq!(success.status, IntegrationHealthStatus::Healthy);
        assert_eq!(success.consecutive_failures, 0);
        assert_eq!(success.interval, Duration::from_mins(5));
    }

    #[test]
    fn active_health_becomes_stale_after_three_hours_but_keeps_failure_state() {
        let now = Utc::now();
        let stale_check = Some(now - ChronoDuration::hours(3) - ChronoDuration::seconds(1));
        assert_eq!(
            effective_active_health_status(IntegrationHealthStatus::Healthy, stale_check, now,),
            IntegrationHealthStatus::Stale
        );
        assert_eq!(
            effective_active_health_status(IntegrationHealthStatus::Failing, stale_check, now),
            IntegrationHealthStatus::Failing
        );
        assert_eq!(
            effective_active_health_status(IntegrationHealthStatus::Healthy, None, now),
            IntegrationHealthStatus::Unknown
        );
    }

    #[tokio::test]
    async fn health_state_leases_checks_and_persists_progressive_backoff() {
        let Some((test_db, provider_id)) = seed_health_provider().await else {
            return;
        };
        let pool = test_db.pool();

        reconcile_integration_health(pool)
            .await
            .expect("create initial health state");
        let mut checks = claim_due_integration_health_checks(pool)
            .await
            .expect("claim initial check");
        assert_eq!(checks.len(), 1);
        assert!(
            claim_due_integration_health_checks(pool)
                .await
                .expect("second worker claim")
                .is_empty(),
            "a live lease must prevent duplicate checks across worker replicas"
        );
        let check = checks.remove(0);

        assert!(record_integration_health_check(pool, &check, false)
            .await
            .expect("record first failure"));
        let first = read_health_check(pool, provider_id).await;
        assert_eq!(first.status, "degraded");
        assert_eq!(first.consecutive_failures, 1);
        assert!(first.last_success_at.is_none());
        assert!((290.0..=365.0).contains(&first.seconds_until_next_check));

        make_health_check_due(pool, provider_id).await;
        record_next_health_check(pool, provider_id, false).await;
        let second = read_health_check(pool, provider_id).await;
        assert_eq!(second.status, "failing");
        assert_eq!(second.consecutive_failures, 2);
        assert!((890.0..=965.0).contains(&second.seconds_until_next_check));

        make_health_check_due(pool, provider_id).await;
        record_next_health_check(pool, provider_id, true).await;
        let recovered = read_health_check(pool, provider_id).await;
        assert_eq!(recovered.status, "healthy");
        assert_eq!(recovered.consecutive_failures, 0);
        assert!(recovered.last_success_at.is_some());
        assert!((290.0..=365.0).contains(&recovered.seconds_until_next_check));
    }

    #[tokio::test]
    async fn health_state_reconciles_config_changes() {
        let Some((test_db, provider_id)) = seed_health_provider().await else {
            return;
        };
        let pool = test_db.pool();
        reconcile_integration_health(pool)
            .await
            .expect("create initial health state");

        sqlx::query(
            "UPDATE integration_health_checks
             SET status = 'failing', consecutive_failures = 2,
                 last_checked_at = now(), last_success_at = now()
             WHERE provider = 'oidc' AND integration_id = $1",
        )
        .bind(provider_id)
        .execute(pool)
        .await
        .expect("seed previous health state");
        sqlx::query(
            "UPDATE oidc_providers
             SET updated_at = updated_at + INTERVAL '1 second'
             WHERE id = $1",
        )
        .bind(provider_id)
        .execute(pool)
        .await
        .expect("update provider config timestamp");
        reconcile_integration_health(pool)
            .await
            .expect("reset state after config update");
        let reset = read_health_check(pool, provider_id).await;
        assert_eq!(reset.status, "unknown");
        assert_eq!(reset.consecutive_failures, 0);
        assert!(reset.last_checked_at.is_none());
    }

    #[tokio::test]
    async fn scheduled_oidc_checks_persist_failure_state_without_audit_events() {
        let Some(test_db) = crate::test_harness::TestDb::with_migrations().await else {
            return;
        };
        let pool = test_db.pool();
        let organization =
            crate::db::bootstrap_default_organization(pool, "health-probe", "Health Probe")
                .await
                .expect("bootstrap organization");
        let provider_id: Uuid = sqlx::query_scalar(
            "INSERT INTO oidc_providers (
                organization_id, slug, display_name, issuer_url, client_id
             ) VALUES ($1, 'blocked-issuer', 'Blocked Issuer', 'http://127.0.0.1:9', 'client')
             RETURNING id",
        )
        .bind(organization.id)
        .fetch_one(pool)
        .await
        .expect("seed OIDC provider");
        let state = AppState::new(pool.clone(), organization.clone(), false);

        run_integration_health_cycle(&state)
            .await
            .expect("run first OIDC health check");
        let first: (String, i32, bool) = sqlx::query_as(
            "SELECT status, consecutive_failures, last_success_at IS NULL
             FROM integration_health_checks
             WHERE provider = 'oidc' AND integration_id = $1",
        )
        .bind(provider_id)
        .fetch_one(pool)
        .await
        .expect("query first OIDC health result");
        assert_eq!(first.0, "degraded");
        assert_eq!(first.1, 1);
        assert!(first.2);

        sqlx::query(
            "UPDATE integration_health_checks
             SET next_check_at = now()
             WHERE provider = 'oidc' AND integration_id = $1",
        )
        .bind(provider_id)
        .execute(pool)
        .await
        .expect("make second OIDC check due");
        run_integration_health_cycle(&state)
            .await
            .expect("run second OIDC health check");
        let second: (String, i32) = sqlx::query_as(
            "SELECT status, consecutive_failures
             FROM integration_health_checks
             WHERE provider = 'oidc' AND integration_id = $1",
        )
        .bind(provider_id)
        .fetch_one(pool)
        .await
        .expect("query second OIDC health result");
        assert_eq!(second.0, "failing");
        assert_eq!(second.1, 2);

        let test_events: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs WHERE action = 'oidc_provider.tested'",
        )
        .fetch_one(pool)
        .await
        .expect("count manual OIDC test audit events");
        assert_eq!(test_events, 0);
    }
}
