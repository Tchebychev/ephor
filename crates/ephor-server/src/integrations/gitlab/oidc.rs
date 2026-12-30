//! GitLab CI `id_tokens` keyless OIDC (`RS256`) JWT verification, JWKS caching/pinning,
//! immutable `project_id`/`namespace_id` authorization, `source_project_id` fork protection,
//! `ref_protected` enforcement, PostgreSQL `jti` anti-replay, and opt-in auto-provisioning.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::db::{self, Organization};
use crate::error::{ApiError, ApiResult};
use crate::integrations::gitlab::client::build_connection_http_client;
use crate::integrations::gitlab::models::{GitLabConnectionRow, GitLabProjectLinkRow};
use crate::net::OutboundHttpConfig;
use crate::routes::projects::ProjectRow;

/// Allowed clock skew for JWT `exp` and `nbf` validation (60 seconds).
const OIDC_CLOCK_SKEW_SECS: i64 = 60;

/// Cached JWKS time-to-live before a proactive background/inline refresh.
const JWKS_CACHE_TTL: Duration = Duration::from_secs(3600);

/// Minimum interval between JWKS refetches on unknown `kid` to prevent `kid`-miss `DoS`.
const JWKS_MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// Parsed JSON Web Key Set (`{ "keys": [...] }`).
#[derive(Debug, Clone, Deserialize)]
pub struct JwkSet {
    /// List of public JSON Web Keys.
    pub keys: Vec<JwkKey>,
}

/// Single JSON Web Key entry (RSA signing key).
#[derive(Debug, Clone, Deserialize)]
pub struct JwkKey {
    /// Key type (must be `"RSA"` for `RS256`).
    pub kty: String,
    /// Optional key identifier matched against JWT header `kid`.
    #[serde(default)]
    pub kid: Option<String>,
    /// Optional intended key usage (`"sig"`).
    #[serde(rename = "use", default)]
    pub key_use: Option<String>,
    /// Optional algorithm constraint (`"RS256"`).
    #[serde(default)]
    pub alg: Option<String>,
    /// Base64url-encoded RSA modulus `n`.
    #[serde(default)]
    pub n: Option<String>,
    /// Base64url-encoded RSA public exponent `e`.
    #[serde(default)]
    pub e: Option<String>,
}

impl JwkKey {
    /// Returns `true` when this JWK can verify `RS256` signatures.
    pub fn is_usable_rs256(&self) -> bool {
        self.kty == "RSA"
            && self
                .key_use
                .as_deref()
                .is_none_or(|u| u.eq_ignore_ascii_case("sig"))
            && self
                .alg
                .as_deref()
                .is_none_or(|a| a.eq_ignore_ascii_case("RS256"))
            && self.n.as_deref().is_some_and(|v| !v.is_empty())
            && self.e.as_deref().is_some_and(|v| !v.is_empty())
    }
}

/// Validates a JSON value intended for offline `pinned_jwks_json` storage, rejecting any
/// private or symmetric JWK secret fields (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`).
pub fn validate_jwks_json(value: &Value) -> ApiResult<JwkSet> {
    crate::auth::oidc::ensure_public_jwks_json(value).map_err(ApiError::bad_request)?;
    let jwks: JwkSet = serde_json::from_value(value.clone())
        .map_err(|err| ApiError::bad_request(format!("invalid JWKS JSON structure: {err}")))?;
    if !jwks.keys.iter().any(JwkKey::is_usable_rs256) {
        return Err(ApiError::bad_request(
            "JWKS JSON must contain at least one usable RSA (RS256) signing key with 'n' and 'e'",
        ));
    }
    Ok(jwks)
}

#[derive(Debug, Clone)]
struct CachedJwksEntry {
    jwks: JwkSet,
    fetched_at: Instant,
    last_refresh_attempt: Instant,
}

/// Thread-safe in-memory JWKS cache shared across HTTP handlers with rate-limited `kid`-miss refresh.
#[derive(Debug, Default, Clone)]
pub struct JwksCache {
    entries: Arc<RwLock<HashMap<(Uuid, String), CachedJwksEntry>>>,
}

impl JwksCache {
    /// Creates an empty [`JwksCache`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Invalidates all cached JWKS entries belonging to `connection_id` (e.g. on config update/delete).
    pub async fn invalidate_connection(&self, connection_id: Uuid) {
        let mut guard = self.entries.write().await;
        guard.retain(|(conn_id, _), _| *conn_id != connection_id);
    }

    async fn get_or_fetch(
        &self,
        connection: &GitLabConnectionRow,
        issuer_url: &str,
        kid: Option<&str>,
        outbound_base: &OutboundHttpConfig,
    ) -> ApiResult<JwkSet> {
        let key = (connection.id, issuer_url.to_string());
        let now = Instant::now();

        {
            let guard = self.entries.read().await;
            if let Some(entry) = guard.get(&key) {
                let not_expired = now.duration_since(entry.fetched_at) < JWKS_CACHE_TTL;
                let has_requested_kid = match kid {
                    Some(target_kid) => entry
                        .jwks
                        .keys
                        .iter()
                        .any(|k| k.is_usable_rs256() && k.kid.as_deref() == Some(target_kid)),
                    None => true,
                };
                let refresh_throttled =
                    now.duration_since(entry.last_refresh_attempt) < JWKS_MIN_REFRESH_INTERVAL;

                if not_expired && (has_requested_kid || refresh_throttled) {
                    return Ok(entry.jwks.clone());
                }
            }
        }

        // Record refresh attempt timestamp before outbound call to rate-limit concurrent `kid` misses.
        let fetched = fetch_remote_jwks(
            issuer_url,
            connection.extra_ca_pem.as_deref(),
            outbound_base,
        )
        .await;

        match fetched {
            Ok(jwks) => {
                let mut guard = self.entries.write().await;
                guard.insert(
                    key,
                    CachedJwksEntry {
                        jwks: jwks.clone(),
                        fetched_at: Instant::now(),
                        last_refresh_attempt: Instant::now(),
                    },
                );
                Ok(jwks)
            }
            Err(err) => {
                let mut guard = self.entries.write().await;
                if let Some(existing) = guard.get_mut(&key) {
                    existing.last_refresh_attempt = Instant::now();
                }
                Err(err)
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDoc {
    jwks_uri: String,
}

async fn fetch_remote_jwks(
    issuer_url: &str,
    extra_ca_pem: Option<&str>,
    outbound_base: &OutboundHttpConfig,
) -> ApiResult<JwkSet> {
    let http = build_connection_http_client(outbound_base, extra_ca_pem).map_err(|err| {
        ApiError::unauthorized(format!("failed to initialize OIDC HTTP client: {err}"))
    })?;

    let issuer = issuer_url.trim_end_matches('/');
    let discovery_url = format!("{issuer}/.well-known/openid-configuration");

    let jwks_uri = match http.get(&discovery_url).await {
        Ok(resp) if resp.status().is_success() => {
            let bytes = resp.bytes().await.map_err(|err| {
                ApiError::unauthorized(format!("failed reading OIDC discovery: {err}"))
            })?;
            let doc: OidcDiscoveryDoc = serde_json::from_slice(&bytes).map_err(|err| {
                ApiError::unauthorized(format!("invalid OIDC discovery document: {err}"))
            })?;
            doc.jwks_uri
        }
        _ => format!("{issuer}/oauth/discovery/keys"),
    };

    let resp = http
        .get(&jwks_uri)
        .await
        .map_err(|err| ApiError::unauthorized(format!("failed to fetch OIDC JWKS: {err}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::unauthorized(format!(
            "OIDC JWKS endpoint returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|err| ApiError::unauthorized(format!("failed reading OIDC JWKS body: {err}")))?;
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|err| ApiError::unauthorized(format!("invalid OIDC JWKS JSON: {err}")))?;
    validate_jwks_json(&val)
        .map_err(|_| ApiError::unauthorized("OIDC JWKS contains no usable RS256 keys"))
}

/// Minimal JWT JOSE header parsed prior to signature verification.
#[derive(Debug, Clone, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// RFC 7519 `aud` claim supporting either a single string or an array of strings.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum JwtAudience {
    /// Single audience string.
    Single(String),
    /// Multiple audience strings.
    Multiple(Vec<String>),
}

impl JwtAudience {
    /// Returns `true` if `expected` matches an exact audience entry.
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(s) => s == expected,
            Self::Multiple(list) => list.iter().any(|s| s == expected),
        }
    }
}

/// Claims extracted from a verified GitLab CI `id_tokens` OIDC JWT.
#[derive(Debug, Clone, Deserialize)]
pub struct GitLabOidcClaims {
    /// Token issuer URL (`https://gitlab.com` or Self-Managed external URL).
    pub iss: String,
    /// Subject claim (`project_path:...`).
    pub sub: String,
    /// Dedicated audience (`aud`).
    pub aud: JwtAudience,
    /// Expiration timestamp (Unix seconds).
    pub exp: i64,
    /// Optional Not-Before timestamp (Unix seconds).
    #[serde(default)]
    pub nbf: Option<i64>,
    /// Optional Issued-At timestamp (Unix seconds).
    #[serde(default)]
    pub iat: Option<i64>,
    /// Unique JWT identifier required for PostgreSQL `oidc_jti_replay` anti-replay enforcement.
    #[serde(default)]
    pub jti: String,
    /// Immutable numeric GitLab project ID.
    #[serde(deserialize_with = "deserialize_i64_or_string")]
    pub project_id: i64,
    /// Immutable numeric GitLab namespace ID.
    #[serde(deserialize_with = "deserialize_i64_or_string")]
    pub namespace_id: i64,
    /// Informational GitLab project path (`group/project`).
    #[serde(default)]
    pub project_path: Option<String>,
    /// Optional immutable project ID running the job (GitLab >= 18.4).
    #[serde(default, deserialize_with = "deserialize_opt_i64_or_string")]
    pub job_project_id: Option<i64>,
    /// Optional immutable source project ID for MR pipelines (GitLab >= 19.5; fork impersonation guard).
    #[serde(default, deserialize_with = "deserialize_opt_i64_or_string")]
    pub source_project_id: Option<i64>,
    /// Whether the Git ref is protected in GitLab (`"true"` / `true`).
    #[serde(default, deserialize_with = "deserialize_bool_or_string")]
    pub ref_protected: bool,
    /// Optional Git branch/tag ref name.
    #[serde(rename = "ref", default)]
    pub ref_name: Option<String>,
    /// Optional full Git ref path, provided by recent GitLab versions.
    #[serde(default)]
    pub ref_path: Option<String>,
    /// Optional Git ref type (`branch` / `tag`).
    #[serde(default)]
    pub ref_type: Option<String>,
    /// Optional Git commit SHA.
    #[serde(default)]
    pub sha: Option<String>,
    /// Optional GitLab pipeline ID used as the scan's CI run identifier.
    #[serde(default, deserialize_with = "deserialize_opt_string_or_i64")]
    pub pipeline_id: Option<String>,
    /// Optional GitLab job ID.
    #[serde(default, deserialize_with = "deserialize_opt_string_or_i64")]
    pub job_id: Option<String>,
}

/// Cryptographically verified GitLab CI OIDC identity, before project auto-provisioning.
#[derive(Debug)]
pub struct VerifiedGitLabOidcToken {
    /// Cryptographically verified GitLab OIDC claims.
    pub claims: GitLabOidcClaims,
    connection: GitLabConnectionRow,
    existing_project: Option<ProjectRow>,
    jti: String,
    normalized_iss: String,
}

/// Returns `true` when a raw Bearer token looks like a compact JWS (`header.payload.signature`)
/// rather than an `ephor_` static API token.
pub fn looks_like_jwt(raw_token: &str) -> bool {
    let trimmed = raw_token.trim();
    if trimmed.starts_with("ephor_") {
        return false;
    }
    let mut parts = trimmed.split('.');
    let Some(h) = parts.next() else { return false };
    let Some(p) = parts.next() else { return false };
    let Some(s) = parts.next() else { return false };
    parts.next().is_none() && !h.is_empty() && !p.is_empty() && !s.is_empty()
}

/// Verifies a GitLab CI `id_tokens` OIDC JWT, enforces cryptographic `RS256` signature, `iss`,
/// dedicated `aud`, `exp`/`nbf`, immutable project identity, and `jti` anti-replay. Project creation
/// is deferred until the request payload has passed scan-scope validation.
#[allow(clippy::too_many_lines)]
pub async fn verify_gitlab_oidc_token(
    pool: &PgPool,
    jwks_cache: &JwksCache,
    outbound_base: &OutboundHttpConfig,
    org: &Organization,
    project_ref: &str,
    raw_jwt: &str,
) -> ApiResult<VerifiedGitLabOidcToken> {
    let (signing_input, header, claims, signature_bytes) = parse_unverified_jwt(raw_jwt)?;

    if !header.alg.eq_ignore_ascii_case("RS256") {
        return Err(ApiError::unauthorized(format!(
            "unsupported OIDC JWT algorithm '{}' (only RS256 is permitted)",
            header.alg
        )));
    }

    let jti = claims.jti.trim().to_string();
    if jti.is_empty() || jti.len() > 256 {
        return Err(ApiError::unauthorized(
            "OIDC JWT is missing a valid non-empty jti claim",
        ));
    }

    let normalized_iss = claims.iss.trim().trim_end_matches('/').to_string();
    if normalized_iss.is_empty() {
        return Err(ApiError::unauthorized("OIDC JWT is missing iss claim"));
    }

    let now_unix = Utc::now().timestamp();
    if now_unix > claims.exp.saturating_add(OIDC_CLOCK_SKEW_SECS) {
        return Err(ApiError::unauthorized("OIDC JWT has expired"));
    }
    if let Some(nbf) = claims.nbf {
        if now_unix.saturating_add(OIDC_CLOCK_SKEW_SECS) < nbf {
            return Err(ApiError::unauthorized("OIDC JWT is not yet valid (nbf)"));
        }
    }

    let connections: Vec<GitLabConnectionRow> = sqlx::query_as(
        "SELECT id, organization_id, display_name, base_url, auth_kind,
                token_secret_id, webhook_secret_id, extra_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json,
                auto_provision_enabled, allowed_namespace_ids_json,
                server_scan_enabled, created_at, updated_at
         FROM gitlab_connections
         WHERE organization_id = $1
           AND rtrim(oidc_issuer_url, '/') = $2
         ORDER BY created_at ASC",
    )
    .bind(org.id)
    .bind(&normalized_iss)
    .fetch_all(pool)
    .await?;

    if connections.is_empty() {
        return Err(ApiError::unauthorized(
            "no GitLab connection configured for this OIDC issuer in organization",
        ));
    }

    // Resolve target project first so multi-instance and monorepo subpath links select the exact
    // connection bound to `project_ref` (still constrained to the matching `oidc_issuer_url`).
    let existing_project = find_project_optional(pool, org.id, project_ref).await?;

    let linked_connection_id: Option<Uuid> = if let Some(ref project) = existing_project {
        sqlx::query_scalar(
            "SELECT l.connection_id
             FROM gitlab_project_links l
             JOIN gitlab_connections c ON c.id = l.connection_id
             WHERE l.project_id = $1
               AND c.organization_id = $2
               AND rtrim(c.oidc_issuer_url, '/') = $3",
        )
        .bind(project.id)
        .bind(org.id)
        .bind(&normalized_iss)
        .fetch_optional(pool)
        .await?
    } else {
        sqlx::query_scalar(
            "SELECT l.connection_id
             FROM gitlab_project_links l
             JOIN gitlab_connections c ON c.id = l.connection_id
             WHERE c.organization_id = $1
               AND rtrim(c.oidc_issuer_url, '/') = $2
               AND l.gitlab_project_id = $3
             LIMIT 1",
        )
        .bind(org.id)
        .bind(&normalized_iss)
        .bind(claims.project_id)
        .fetch_optional(pool)
        .await?
    };

    let connection = linked_connection_id
        .and_then(|cid| connections.iter().find(|c| c.id == cid))
        .or_else(|| {
            connections
                .iter()
                .find(|c| claims.aud.contains(&c.oidc_audience))
        })
        .ok_or_else(|| {
            ApiError::unauthorized("OIDC JWT audience does not match configured GitLab connection")
        })?;

    if !claims.aud.contains(&connection.oidc_audience) {
        return Err(ApiError::unauthorized(
            "OIDC JWT audience does not match configured dedicated audience",
        ));
    }

    // Resolve JWKS (offline pinned JWKS takes precedence for air-gapped environments).
    let jwks = if let Some(ref pinned) = connection.pinned_jwks_json {
        validate_jwks_json(pinned)
            .map_err(|_| ApiError::unauthorized("configured pinned_jwks_json is invalid"))?
    } else {
        jwks_cache
            .get_or_fetch(
                connection,
                &normalized_iss,
                header.kid.as_deref(),
                outbound_base,
            )
            .await?
    };

    // Cryptographically verify RS256 signature BEFORE touching `oidc_jti_replay` or provisioning!
    verify_rs256_signature(
        &jwks,
        header.kid.as_deref(),
        &signing_input,
        &signature_bytes,
    )?;

    // Reject already-replayed `jti` immediately with 401 Unauthorized.
    let already_replayed: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM oidc_jti_replay
            WHERE jti = $1 AND expires_at >= now()
         )",
    )
    .bind(&jti)
    .fetch_one(pool)
    .await?;
    if already_replayed {
        return Err(ApiError::unauthorized(
            "OIDC token jti replay detected; token has already been used",
        ));
    }

    if let Some(project) = existing_project.as_ref() {
        authorize_existing_project_link(pool, connection, project, &claims).await?;
    } else {
        if !connection.auto_provision_enabled {
            return Err(ApiError::not_found(format!(
                "project '{project_ref}' not found and GitLab auto-provisioning is disabled"
            )));
        }
        validate_auto_provision_gitlab_project(pool, connection, project_ref, &claims).await?;
    }

    Ok(VerifiedGitLabOidcToken {
        claims,
        connection: connection.clone(),
        existing_project,
        jti,
        normalized_iss,
    })
}

/// Marks a verified token as used when its scan payload is rejected before project provisioning.
pub async fn consume_gitlab_oidc_jti(
    pool: &PgPool,
    oidc: &VerifiedGitLabOidcToken,
) -> ApiResult<()> {
    let expires_at = DateTime::<Utc>::from_timestamp(oidc.claims.exp, 0)
        .unwrap_or_else(|| Utc::now() + chrono::Duration::minutes(10));
    consume_jti_once(pool, &oidc.jti, &oidc.normalized_iss, expires_at).await
}

/// Authorizes or provisions the target project after the verified token is consumed.
pub async fn authorize_or_auto_provision_gitlab_project(
    pool: &PgPool,
    org: &Organization,
    project_ref: &str,
    oidc: VerifiedGitLabOidcToken,
) -> ApiResult<ProjectRow> {
    if let Some(project) = oidc.existing_project {
        Ok(project)
    } else {
        auto_provision_gitlab_project(pool, org, &oidc.connection, project_ref, &oidc.claims).await
    }
}

async fn authorize_existing_project_link(
    pool: &PgPool,
    connection: &GitLabConnectionRow,
    project: &ProjectRow,
    claims: &GitLabOidcClaims,
) -> ApiResult<()> {
    let link: Option<GitLabProjectLinkRow> = sqlx::query_as(
        "SELECT project_id, connection_id, gitlab_project_id, path_with_namespace,
                require_protected_ref, allowed_source_project_ids_json, created_at
         FROM gitlab_project_links
         WHERE project_id = $1",
    )
    .bind(project.id)
    .fetch_optional(pool)
    .await?;

    let Some(link) = link else {
        return Err(ApiError::forbidden(
            "project is not linked to a GitLab project for OIDC ingestion",
        ));
    };

    if link.connection_id != connection.id {
        return Err(ApiError::forbidden(
            "OIDC token issuer does not match the GitLab connection linked to this project",
        ));
    }

    // Immutable numeric project_id check (prevents path-recycling / namespace squatting).
    if link.gitlab_project_id != claims.project_id {
        return Err(ApiError::forbidden(format!(
            "OIDC project_id ({}) does not match linked immutable gitlab_project_id ({})",
            claims.project_id, link.gitlab_project_id
        )));
    }

    if let Some(job_pid) = claims.job_project_id {
        if job_pid != link.gitlab_project_id {
            return Err(ApiError::forbidden(
                "OIDC job_project_id does not match linked immutable gitlab_project_id",
            ));
        }
    }

    // Fork impersonation guard: `source_project_id` MUST match the linked project OR be explicitly allowlisted.
    if let Some(source_pid) = claims.source_project_id {
        let allowed_forks = link.allowed_source_project_ids();
        if source_pid != link.gitlab_project_id && !allowed_forks.contains(&source_pid) {
            return Err(ApiError::forbidden(format!(
                "OIDC source_project_id ({source_pid}) is not authorized for project {} (fork impersonation blocked)",
                link.gitlab_project_id
            )));
        }
    }

    if link.require_protected_ref && !claims.ref_protected {
        return Err(ApiError::forbidden(
            "OIDC upload requires a protected ref (ref_protected=true) for this project",
        ));
    }

    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn auto_provision_gitlab_project(
    pool: &PgPool,
    org: &Organization,
    connection: &GitLabConnectionRow,
    project_ref: &str,
    claims: &GitLabOidcClaims,
) -> ApiResult<ProjectRow> {
    let slug =
        validate_auto_provision_gitlab_project(pool, connection, project_ref, claims).await?;

    let path_with_namespace = claims
        .project_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&slug)
        .to_string();
    let display_name = path_with_namespace
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(&slug)
        .to_string();
    let default_branch = claims
        .ref_name
        .as_deref()
        .filter(|_| claims.ref_type.as_deref().unwrap_or("branch") == "branch")
        .map(|r| r.trim().strip_prefix("refs/heads/").unwrap_or(r.trim()))
        .filter(|s| !s.is_empty() && s.len() <= 255)
        .unwrap_or("main")
        .to_string();

    let mut tx = pool.begin().await?;
    let project: ProjectRow = sqlx::query_as(
        "INSERT INTO projects (
            organization_id, slug, name, default_branch,
            scm_provider, scm_external_repo_id, scm_repo_full_name
         )
         VALUES ($1, $2, $3, $4, 'gitlab', $5, $6)
         RETURNING id, organization_id, slug, name, subpath, default_branch,
                   quality_gate_min_severity, security_gate_id, scm_provider, scm_external_repo_id,
                   scm_repo_full_name, created_at, updated_at",
    )
    .bind(org.id)
    .bind(&slug)
    .bind(&display_name)
    .bind(&default_branch)
    .bind(claims.project_id.to_string())
    .bind(&path_with_namespace)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO tracked_branches (project_id, name, is_default)
         VALUES ($1, $2, TRUE)",
    )
    .bind(project.id)
    .bind(&default_branch)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO gitlab_project_links (
            project_id, connection_id, gitlab_project_id, path_with_namespace,
            require_protected_ref, allowed_source_project_ids_json
         )
         VALUES ($1, $2, $3, $4, FALSE, '[]'::jsonb)",
    )
    .bind(project.id)
    .bind(connection.id)
    .bind(claims.project_id)
    .bind(&path_with_namespace)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    let actor_label = format!("oidc:gitlab:project:{}", claims.project_id);
    let target_id = project.id.to_string();
    let _ = audit::record_event(
        pool,
        AuditEvent {
            organization_id: org.id,
            actor_user_id: None,
            actor_label: &actor_label,
            action: "gitlab.project.auto_provisioned",
            target_type: "project",
            target_id: Some(&target_id),
            metadata: json!({
                "slug": project.slug,
                "gitlab_project_id": claims.project_id,
                "gitlab_namespace_id": claims.namespace_id,
                "path_with_namespace": path_with_namespace,
                "connection_id": connection.id,
            }),
        },
    )
    .await;

    Ok(project)
}

async fn validate_auto_provision_gitlab_project(
    pool: &PgPool,
    connection: &GitLabConnectionRow,
    project_ref: &str,
    claims: &GitLabOidcClaims,
) -> ApiResult<String> {
    // Never allow a fork MR to auto-provision an upstream project.
    if let Some(source_pid) = claims.source_project_id {
        if source_pid != claims.project_id {
            return Err(ApiError::forbidden(
                "fork MR (source_project_id != project_id) cannot auto-provision a project",
            ));
        }
    }
    if let Some(job_pid) = claims.job_project_id {
        if job_pid != claims.project_id {
            return Err(ApiError::forbidden(
                "OIDC job_project_id must match project_id for auto-provisioning",
            ));
        }
    }

    let allowed_namespaces = connection.allowed_namespace_ids();
    if !allowed_namespaces.is_empty() && !allowed_namespaces.contains(&claims.namespace_id) {
        return Err(ApiError::forbidden(format!(
            "OIDC namespace_id ({}) is not in connection allowed_namespace_ids for auto-provisioning",
            claims.namespace_id
        )));
    }

    // Prevent stealing or duplicating an already-linked root `gitlab_project_id` on this connection.
    let existing_link_project: Option<Uuid> = sqlx::query_scalar(
        "SELECT gpl.project_id
         FROM gitlab_project_links gpl
         JOIN projects p ON p.id = gpl.project_id
         WHERE gpl.connection_id = $1
           AND gpl.gitlab_project_id = $2
           AND p.subpath IS NULL
         LIMIT 1",
    )
    .bind(connection.id)
    .bind(claims.project_id)
    .fetch_optional(pool)
    .await?;
    if existing_link_project.is_some() {
        return Err(ApiError::conflict(format!(
            "gitlab_project_id {} is already linked to another root project on this connection",
            claims.project_id
        )));
    }

    db::normalize_slug(project_ref, "project slug")
}

async fn consume_jti_once(
    pool: &PgPool,
    jti: &str,
    issuer: &str,
    expires_at: DateTime<Utc>,
) -> ApiResult<()> {
    // Purge an expired entry with the same `jti` if one lingered past its TTL.
    sqlx::query("DELETE FROM oidc_jti_replay WHERE jti = $1 AND expires_at < now()")
        .bind(jti)
        .execute(pool)
        .await?;

    let inserted: Option<String> = sqlx::query_scalar(
        "INSERT INTO oidc_jti_replay (jti, issuer, expires_at)
         VALUES ($1, $2, $3)
         ON CONFLICT (jti) DO NOTHING
         RETURNING jti",
    )
    .bind(jti)
    .bind(issuer)
    .bind(expires_at)
    .fetch_optional(pool)
    .await?;

    if inserted.is_none() {
        return Err(ApiError::unauthorized(
            "OIDC token jti replay detected; token has already been used",
        ));
    }

    Ok(())
}

async fn find_project_optional(
    pool: &PgPool,
    organization_id: Uuid,
    project_ref: &str,
) -> ApiResult<Option<ProjectRow>> {
    let parsed_uuid = Uuid::parse_str(project_ref).ok();
    let row: Option<ProjectRow> = sqlx::query_as(
        "SELECT id, organization_id, slug, name, subpath, default_branch,
                quality_gate_min_severity, security_gate_id, scm_provider, scm_external_repo_id,
                scm_repo_full_name, created_at, updated_at
         FROM projects
         WHERE organization_id = $1
           AND (slug = $2 OR ($3::uuid IS NOT NULL AND id = $3))",
    )
    .bind(organization_id)
    .bind(project_ref)
    .bind(parsed_uuid)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

fn parse_unverified_jwt(
    raw_jwt: &str,
) -> ApiResult<(String, JwtHeader, GitLabOidcClaims, Vec<u8>)> {
    let mut parts = raw_jwt.trim().split('.');
    let header_b64 = parts
        .next()
        .ok_or_else(|| ApiError::unauthorized("malformed OIDC JWT"))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| ApiError::unauthorized("malformed OIDC JWT"))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| ApiError::unauthorized("malformed OIDC JWT"))?;
    if parts.next().is_some() {
        return Err(ApiError::unauthorized("malformed OIDC JWT"));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| ApiError::unauthorized("invalid base64url OIDC JWT header"))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| ApiError::unauthorized("invalid JSON OIDC JWT header"))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ApiError::unauthorized("invalid base64url OIDC JWT payload"))?;
    let claims: GitLabOidcClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|err| ApiError::unauthorized(format!("invalid GitLab OIDC JWT claims: {err}")))?;

    let signature_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| ApiError::unauthorized("invalid base64url OIDC JWT signature"))?;

    let signing_input = format!("{header_b64}.{payload_b64}");
    Ok((signing_input, header, claims, signature_bytes))
}

fn verify_rs256_signature(
    jwks: &JwkSet,
    kid: Option<&str>,
    signing_input: &str,
    signature_bytes: &[u8],
) -> ApiResult<()> {
    let candidates: Vec<&JwkKey> = jwks
        .keys
        .iter()
        .filter(|k| k.is_usable_rs256())
        .filter(|k| match kid {
            Some(target) => k.kid.as_deref() == Some(target),
            None => true,
        })
        .collect();

    if candidates.is_empty() {
        return Err(ApiError::unauthorized(
            "no matching RS256 signing key found in JWKS",
        ));
    }

    for jwk in candidates {
        let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
            continue;
        };
        let (Ok(n_bytes), Ok(e_bytes)) =
            (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64))
        else {
            continue;
        };
        let pub_key = RsaPublicKeyComponents {
            n: n_bytes.as_slice(),
            e: e_bytes.as_slice(),
        };
        if pub_key
            .verify(
                &RSA_PKCS1_2048_8192_SHA256,
                signing_input.as_bytes(),
                signature_bytes,
            )
            .is_ok()
        {
            return Ok(());
        }
    }

    Err(ApiError::unauthorized(
        "OIDC JWT RS256 signature verification failed",
    ))
}

fn deserialize_i64_or_string<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::Number(n) => n
            .as_i64()
            .ok_or_else(|| serde::de::Error::custom("expected signed 64-bit integer")),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| serde::de::Error::custom("expected integer or integer string")),
        _ => Err(serde::de::Error::custom("expected integer or string")),
    }
}

fn deserialize_opt_i64_or_string<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("expected signed 64-bit integer")),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .map(Some)
            .map_err(|_| serde::de::Error::custom("expected integer or integer string")),
        _ => Err(serde::de::Error::custom("expected integer or string")),
    }
}

fn deserialize_opt_string_or_i64<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        _ => Err(serde::de::Error::custom("expected string or integer")),
    }
}

fn deserialize_bool_or_string<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(b),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" | "" => Ok(false),
            other => Err(serde::de::Error::custom(format!(
                "invalid boolean claim value '{other}'"
            ))),
        },
        _ => Err(serde::de::Error::custom("expected boolean or string")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validate_jwks_json_rejects_private_and_symmetric_jwk_fields() {
        let rsa_with_private_d = json!({
            "keys": [{
                "kty": "RSA",
                "kid": "k1",
                "n": "AQAB",
                "e": "AQAB",
                "d": "private-exponent-secret"
            }]
        });
        assert!(
            validate_jwks_json(&rsa_with_private_d).is_err(),
            "GitLab pinned_jwks_json must reject private JWK field 'd'"
        );

        let symmetric_with_k = json!({
            "keys": [
                { "kty": "RSA", "kid": "k1", "n": "AQAB", "e": "AQAB" },
                { "kty": "oct", "kid": "sym1", "k": "c2VjcmV0LWtleQ" }
            ]
        });
        assert!(
            validate_jwks_json(&symmetric_with_k).is_err(),
            "GitLab pinned_jwks_json must reject symmetric JWK field 'k'"
        );
    }
}
