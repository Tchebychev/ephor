//! GitHub Actions keyless CI OIDC JWT validation, offline/cached JWKS, immutable
//! `repository_id` binding, optional `ref`/`job_workflow_ref` glob filters, PostgreSQL
//! `oidc_jti_replay` anti-replay, and opt-in project auto-provisioning.

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use globset::Glob;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::db::{self, Organization};
use crate::error::{ApiError, ApiResult};
use crate::integrations::github::{GitHubInstallationRow, GitHubRuntime};
use crate::routes::projects::{find_project, ProjectRow};

/// Default JWKS cache TTL (1 hour).
const JWKS_CACHE_TTL: Duration = Duration::from_secs(3600);

/// Minimum delay between forced JWKS refreshes on unknown `kid` (anti-DoS).
const JWKS_MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Clock skew leeway accepted on `exp` / `nbf` claims (30 seconds).
const OIDC_CLOCK_LEEWAY_SECS: u64 = 30;

/// Returns `true` when `raw_token` has compact 3-part JWS JWT structure (`eyJ...`).
pub fn looks_like_jwt(raw_token: &str) -> bool {
    let trimmed = raw_token.trim();
    trimmed.starts_with("eyJ") && trimmed.matches('.').count() == 2
}

/// Single JWK entry parsed from an OIDC JWKS document or offline `pinned_jwks_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkKey {
    /// Key type (must be `"RSA"` for GitHub Actions `RS256`).
    pub kty: String,
    /// Optional key ID matching JWT header `kid`.
    #[serde(default)]
    pub kid: Option<String>,
    /// Optional algorithm hint (`"RS256"`).
    #[serde(default)]
    pub alg: Option<String>,
    /// Optional key usage (`"sig"`).
    #[serde(default, rename = "use")]
    pub key_use: Option<String>,
    /// Base64url-encoded RSA modulus (`n`).
    #[serde(default)]
    pub n: Option<String>,
    /// Base64url-encoded RSA public exponent (`e`).
    #[serde(default)]
    pub e: Option<String>,
}

/// Standard JSON Web Key Set (`{ "keys": [...] }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwksDocument {
    /// Public signing keys published by the OIDC provider.
    pub keys: Vec<JwkKey>,
}

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDocument {
    jwks_uri: String,
}

#[derive(Debug, Clone)]
struct CachedJwks {
    doc: JwksDocument,
    fetched_at: Instant,
    last_refresh_attempt: Instant,
}

/// In-memory JWKS cache keyed by normalized OIDC issuer URL with TTL and rate-limited `kid` refresh.
#[derive(Default)]
pub struct JwksCache {
    entries: RwLock<HashMap<String, CachedJwks>>,
}

impl fmt::Debug for JwksCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwksCache").finish_non_exhaustive()
    }
}

impl JwksCache {
    /// Creates an empty [`JwksCache`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns cached keys if still within TTL, otherwise fetches fresh discovery + JWKS via `runtime`.
    pub async fn get_or_fetch(
        &self,
        runtime: &GitHubRuntime,
        issuer_url: &str,
        custom_ca_pem: Option<&str>,
        force_refresh: bool,
    ) -> Result<JwksDocument, String> {
        let key = normalize_url_base(issuer_url);
        let now = Instant::now();

        {
            let guard = self.entries.read().await;
            if let Some(cached) = guard.get(&key) {
                let fresh = now.duration_since(cached.fetched_at) < JWKS_CACHE_TTL;
                if !force_refresh && fresh {
                    return Ok(cached.doc.clone());
                }
                if force_refresh
                    && now.duration_since(cached.last_refresh_attempt) < JWKS_MIN_REFRESH_INTERVAL
                {
                    return Ok(cached.doc.clone());
                }
            }
        }

        let http = runtime
            .build_http_client(custom_ca_pem)
            .map_err(|err| format!("failed to build OIDC HTTP client: {err}"))?;

        let discovery_url = format!("{key}/.well-known/openid-configuration");
        let disc_resp = http
            .get(&discovery_url)
            .await
            .map_err(|err| format!("OIDC discovery request failed: {err}"))?;
        if !disc_resp.status().is_success() {
            return Err(format!(
                "OIDC discovery endpoint returned HTTP {}",
                disc_resp.status()
            ));
        }
        let discovery: OidcDiscoveryDocument = disc_resp
            .json()
            .await
            .map_err(|err| format!("invalid OIDC discovery JSON: {err}"))?;

        let jwks_resp = http
            .get(&discovery.jwks_uri)
            .await
            .map_err(|err| format!("OIDC JWKS fetch failed: {err}"))?;
        if !jwks_resp.status().is_success() {
            return Err(format!(
                "OIDC JWKS endpoint returned HTTP {}",
                jwks_resp.status()
            ));
        }
        let doc: JwksDocument = jwks_resp
            .json()
            .await
            .map_err(|err| format!("invalid OIDC JWKS JSON: {err}"))?;

        let mut guard = self.entries.write().await;
        guard.insert(
            key,
            CachedJwks {
                doc: doc.clone(),
                fetched_at: Instant::now(),
                last_refresh_attempt: Instant::now(),
            },
        );
        Ok(doc)
    }

    /// Evicts cached JWKS for `issuer_url`.
    pub async fn invalidate(&self, issuer_url: &str) {
        let mut guard = self.entries.write().await;
        guard.remove(&normalize_url_base(issuer_url));
    }
}

/// Validates an offline `pinned_jwks_json` value, rejecting private/symmetric JWK secret fields
/// and ensuring it contains at least one parseable public RSA key.
pub fn validate_pinned_jwks(value: &Value) -> Result<JwksDocument, String> {
    crate::auth::oidc::ensure_public_jwks_json(value)?;
    let doc: JwksDocument = serde_json::from_value(value.clone())
        .map_err(|err| format!("invalid pinned_jwks_json format: {err}"))?;
    let mut valid_rsa_keys = 0usize;
    for key in &doc.keys {
        if key.kty.eq_ignore_ascii_case("RSA") {
            let (Some(n), Some(e)) = (key.n.as_deref(), key.e.as_deref()) else {
                return Err("RSA JWK in pinned_jwks_json is missing 'n' or 'e'".to_string());
            };
            DecodingKey::from_rsa_components(n, e)
                .map_err(|err| format!("invalid RSA JWK components in pinned_jwks_json: {err}"))?;
            valid_rsa_keys += 1;
        }
    }
    if valid_rsa_keys == 0 {
        return Err("pinned_jwks_json must contain at least one valid RSA signing key".to_string());
    }
    Ok(doc)
}

/// Verified GitHub Actions OIDC JWT claims (both `github.com` and GHES).
#[derive(Debug, Clone, Deserialize)]
pub struct GitHubOidcClaims {
    /// Issuer URL (`https://token.actions.githubusercontent.com` or `https://<ghes>/_services/token`).
    pub iss: String,
    /// Subject claim.
    #[serde(default)]
    pub sub: Option<String>,
    /// Unique token identifier stored in `oidc_jti_replay` to prevent replay.
    #[serde(default)]
    pub jti: String,
    /// Expiration UNIX timestamp (seconds).
    pub exp: i64,
    /// Optional not-before UNIX timestamp (seconds).
    #[serde(default)]
    pub nbf: Option<i64>,
    /// Optional issued-at UNIX timestamp (seconds).
    #[serde(default)]
    pub iat: Option<i64>,
    /// Repository full name (`owner/repo`).
    #[serde(default)]
    pub repository: String,
    /// Immutable numeric GitHub `repository_id` (emitted as string by GitHub Actions).
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub repository_id: i64,
    /// Repository owner login.
    #[serde(default)]
    pub repository_owner: Option<String>,
    /// Immutable numeric GitHub `repository_owner_id` (emitted as string by GitHub Actions).
    #[serde(deserialize_with = "deserialize_positive_i64")]
    pub repository_owner_id: i64,
    /// Git ref (`refs/heads/main`, `refs/pull/42/merge`, etc.).
    #[serde(default, rename = "ref")]
    pub git_ref: Option<String>,
    /// Git ref type (`branch` / `tag`).
    #[serde(default)]
    pub ref_type: Option<String>,
    /// Whether the ref is protected (`"true"`/`"false"` or boolean).
    #[serde(default, deserialize_with = "deserialize_optional_string_or_bool")]
    pub ref_protected: Option<bool>,
    /// Triggering Git commit SHA.
    #[serde(default)]
    pub sha: Option<String>,
    /// Reusable or caller workflow reference (`owner/repo/.github/workflows/ci.yml@refs/heads/main`).
    #[serde(default)]
    pub job_workflow_ref: Option<String>,
    /// Top-level workflow reference.
    #[serde(default)]
    pub workflow_ref: Option<String>,
    /// GitHub Actions workflow run ID.
    #[serde(default, deserialize_with = "deserialize_optional_string_or_i64")]
    pub run_id: Option<String>,
    /// Triggering event name (`push`, `pull_request`, etc.).
    #[serde(default)]
    pub event_name: Option<String>,
    /// Pull request base branch name (if applicable).
    #[serde(default)]
    pub base_ref: Option<String>,
    /// Pull request head branch name (if applicable).
    #[serde(default)]
    pub head_ref: Option<String>,
}

/// Verified GitHub Actions OIDC identity bound to a configured `github_installations` record.
#[derive(Debug, Clone)]
pub struct VerifiedGitHubOidc {
    /// Database UUID of the matching `github_installations` row.
    pub installation_uuid: Uuid,
    /// Owning `Organization` UUID.
    pub organization_id: Uuid,
    /// Whether opt-in CI auto-provisioning is enabled on the installation.
    pub auto_provision_enabled: bool,
    /// Optional numeric GitHub owner/org restriction for auto-provisioning.
    pub oidc_allowed_owner_id: Option<i64>,
    /// Cryptographically verified OIDC JWT claims.
    pub claims: GitHubOidcClaims,
}

impl VerifiedGitHubOidc {
    /// Returns a safe, non-secret audit actor label for this CI OIDC identity.
    pub fn actor_label(&self) -> String {
        let repo = if self.claims.repository.trim().is_empty() {
            "unknown"
        } else {
            self.claims.repository.trim()
        };
        format!("github-oidc:{repo}#{}", self.claims.repository_id)
    }
}

/// Verifies a GitHub Actions OIDC Bearer JWT against configured installations in `organization_id`,
/// checks RS256 signature (offline `pinned_jwks_json` or cached live JWKS), strict `aud`/`iss`/`exp`/`nbf`,
/// and enforces single-use `jti` anti-replay in PostgreSQL (`oidc_jti_replay`).
pub async fn verify_github_oidc_token(
    pool: &PgPool,
    runtime: &GitHubRuntime,
    organization_id: Uuid,
    raw_jwt: &str,
) -> ApiResult<VerifiedGitHubOidc> {
    verify_github_oidc_token_for_project(pool, runtime, organization_id, None, raw_jwt).await
}

/// Verifies a GitHub Actions OIDC Bearer JWT while preferring the installation explicitly linked
/// to `project_ref` (when multiple installations in the organization share an OIDC issuer).
pub async fn verify_github_oidc_token_for_project(
    pool: &PgPool,
    runtime: &GitHubRuntime,
    organization_id: Uuid,
    project_ref: Option<&str>,
    raw_jwt: &str,
) -> ApiResult<VerifiedGitHubOidc> {
    let header = jsonwebtoken::decode_header(raw_jwt)
        .map_err(|_| ApiError::unauthorized("invalid OIDC JWT header"))?;

    if header.alg != Algorithm::RS256 {
        return Err(ApiError::unauthorized(
            "unsupported OIDC JWT algorithm (RS256 required)",
        ));
    }

    let unverified_iss = peek_unverified_issuer(raw_jwt)
        .ok_or_else(|| ApiError::unauthorized("OIDC JWT missing 'iss' claim"))?;
    let normalized_iss = normalize_url_base(&unverified_iss);

    let mut candidates: Vec<GitHubInstallationRow> = sqlx::query_as(
        "SELECT id, organization_id, name, app_id, client_id, installation_id, api_base_url,
                private_key_secret_id, webhook_secret_id, custom_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json, oidc_allowed_owner_id,
                auto_provision_enabled, pr_comment_enabled_default, server_scan_enabled, created_at, updated_at
         FROM github_installations
         WHERE organization_id = $1
           AND rtrim(oidc_issuer_url, '/') = $2
         ORDER BY created_at ASC",
    )
    .bind(organization_id)
    .bind(&normalized_iss)
    .fetch_all(pool)
    .await?;

    if candidates.is_empty() {
        return Err(ApiError::unauthorized(
            "OIDC token issuer is not configured for this organization",
        ));
    }

    if let Some(proj_ref) = project_ref {
        prioritize_linked_installation(pool, organization_id, proj_ref, &mut candidates).await?;
    }

    let mut verified_match: Option<(GitHubInstallationRow, GitHubOidcClaims)> = None;

    for inst in candidates {
        let jwks = match resolve_jwks_for_installation(runtime, &inst, header.kid.as_deref()).await
        {
            Ok(doc) => doc,
            Err(err) => {
                tracing::warn!(
                    installation_id = %inst.id,
                    error = %err,
                    "failed to resolve OIDC JWKS for GitHub installation"
                );
                continue;
            }
        };

        if let Some(claims) = verify_jwt_against_jwks(
            raw_jwt,
            header.kid.as_deref(),
            &jwks,
            &inst,
            &unverified_iss,
        ) {
            verified_match = Some((inst, claims));
            break;
        }
    }

    let (inst, claims) = verified_match.ok_or_else(|| {
        ApiError::unauthorized("OIDC JWT signature, audience, or claims verification failed")
    })?;

    let jti = claims.jti.trim();
    if jti.is_empty() {
        return Err(ApiError::unauthorized(
            "OIDC JWT is missing required 'jti' anti-replay claim",
        ));
    }

    let expires_at = DateTime::<Utc>::from_timestamp(claims.exp, 0)
        .ok_or_else(|| ApiError::unauthorized("OIDC JWT has invalid 'exp' timestamp"))?;

    let inserted_jti: Option<String> = sqlx::query_scalar(
        "INSERT INTO oidc_jti_replay (jti, issuer, expires_at)
         VALUES ($1, $2, $3)
         ON CONFLICT (jti) DO NOTHING
         RETURNING jti",
    )
    .bind(jti)
    .bind(&normalized_iss)
    .bind(expires_at)
    .fetch_optional(pool)
    .await?;

    if inserted_jti.is_none() {
        return Err(ApiError::unauthorized(
            "OIDC token jti has already been used (replay detected)",
        ));
    }

    Ok(VerifiedGitHubOidc {
        installation_uuid: inst.id,
        organization_id: inst.organization_id,
        auto_provision_enabled: inst.auto_provision_enabled,
        oidc_allowed_owner_id: inst.oidc_allowed_owner_id,
        claims,
    })
}

async fn prioritize_linked_installation(
    pool: &PgPool,
    organization_id: Uuid,
    project_ref: &str,
    candidates: &mut Vec<GitHubInstallationRow>,
) -> ApiResult<()> {
    let Ok(project) = find_project(pool, organization_id, project_ref).await else {
        return Ok(());
    };
    let linked_inst: Option<Uuid> = sqlx::query_scalar(
        "SELECT installation_id FROM github_project_links WHERE project_id = $1",
    )
    .bind(project.id)
    .fetch_optional(pool)
    .await?;
    if let Some(target_inst) = linked_inst {
        if let Some(pos) = candidates.iter().position(|c| c.id == target_inst) {
            if pos > 0 {
                let preferred = candidates.remove(pos);
                candidates.insert(0, preferred);
            }
        }
    }
    Ok(())
}

async fn resolve_jwks_for_installation(
    runtime: &GitHubRuntime,
    inst: &GitHubInstallationRow,
    kid: Option<&str>,
) -> Result<JwksDocument, String> {
    if let Some(ref pinned) = inst.pinned_jwks_json {
        return validate_pinned_jwks(pinned);
    }

    let doc = runtime
        .jwks_cache
        .get_or_fetch(
            runtime,
            &inst.oidc_issuer_url,
            inst.custom_ca_pem.as_deref(),
            false,
        )
        .await?;

    if let Some(target_kid) = kid {
        let has_kid = doc
            .keys
            .iter()
            .any(|k| k.kid.as_deref() == Some(target_kid));
        if !has_kid {
            return runtime
                .jwks_cache
                .get_or_fetch(
                    runtime,
                    &inst.oidc_issuer_url,
                    inst.custom_ca_pem.as_deref(),
                    true,
                )
                .await;
        }
    }

    Ok(doc)
}

fn verify_jwt_against_jwks(
    raw_jwt: &str,
    kid: Option<&str>,
    jwks: &JwksDocument,
    inst: &GitHubInstallationRow,
    issuer_exact: &str,
) -> Option<GitHubOidcClaims> {
    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.leeway = OIDC_CLOCK_LEEWAY_SECS;
    validation.set_audience(&[inst.oidc_audience.trim()]);
    validation.set_issuer(&[issuer_exact]);

    let matching_keys: Vec<&JwkKey> = jwks
        .keys
        .iter()
        .filter(|k| {
            if !k.kty.eq_ignore_ascii_case("RSA") {
                return false;
            }
            if let Some(use_val) = k.key_use.as_deref() {
                if !use_val.eq_ignore_ascii_case("sig") {
                    return false;
                }
            }
            match kid {
                Some(target) => k.kid.as_deref() == Some(target),
                None => true,
            }
        })
        .collect();

    for key in matching_keys {
        let (Some(n), Some(e)) = (key.n.as_deref(), key.e.as_deref()) else {
            continue;
        };
        let Ok(decoding_key) = DecodingKey::from_rsa_components(n, e) else {
            continue;
        };
        if let Ok(token_data) =
            jsonwebtoken::decode::<GitHubOidcClaims>(raw_jwt, &decoding_key, &validation)
        {
            return Some(token_data.claims);
        }
    }

    None
}

#[derive(Debug, sqlx::FromRow)]
struct ProjectLinkPolicyRow {
    installation_id: Uuid,
    repository_id: i64,
    repository_owner_id: Option<i64>,
    allowed_refs_json: Value,
    allowed_workflow_refs_json: Value,
}

/// Authorizes a verified GitHub Actions OIDC identity against an existing linked `Project`,
/// or creates & links a new `Project` when opt-in `auto_provision_enabled` is active.
#[allow(clippy::too_many_lines)]
pub async fn authorize_or_auto_provision_project(
    pool: &PgPool,
    org: &Organization,
    project_ref: &str,
    oidc: &VerifiedGitHubOidc,
) -> ApiResult<ProjectRow> {
    match find_project(pool, org.id, project_ref).await {
        Ok(project) => {
            let link: Option<ProjectLinkPolicyRow> = sqlx::query_as(
                "SELECT installation_id, repository_id, repository_owner_id,
                        allowed_refs_json, allowed_workflow_refs_json
                 FROM github_project_links
                 WHERE project_id = $1",
            )
            .bind(project.id)
            .fetch_optional(pool)
            .await?;

            let link = link.ok_or_else(|| {
                ApiError::forbidden("project is not linked to a GitHub repository for OIDC upload")
            })?;

            if link.installation_id != oidc.installation_uuid
                || link.repository_id != oidc.claims.repository_id
            {
                return Err(ApiError::forbidden(
                    "OIDC repository_id does not match this project's immutable GitHub link",
                ));
            }

            if let Some(expected_owner_id) = link.repository_owner_id {
                if expected_owner_id != oidc.claims.repository_owner_id {
                    return Err(ApiError::forbidden(
                        "OIDC repository_owner_id does not match this project's immutable GitHub link",
                    ));
                }
            }

            enforce_glob_allowlist(
                &link.allowed_refs_json,
                oidc.claims.git_ref.as_deref(),
                "ref",
            )?;
            enforce_glob_allowlist(
                &link.allowed_workflow_refs_json,
                oidc.claims.job_workflow_ref.as_deref(),
                "job_workflow_ref",
            )?;

            Ok(project)
        }
        Err(err) if err.status == axum::http::StatusCode::NOT_FOUND => {
            if !oidc.auto_provision_enabled {
                return Err(ApiError::forbidden(
                    "project does not exist and auto-provisioning is disabled for this GitHub installation",
                ));
            }

            if let Some(allowed_owner_id) = oidc.oidc_allowed_owner_id {
                if oidc.claims.repository_owner_id != allowed_owner_id {
                    return Err(ApiError::forbidden(
                        "GitHub repository_owner_id is not permitted for auto-provisioning",
                    ));
                }
            }

            let existing_repo_project: Option<Uuid> = sqlx::query_scalar(
                "SELECT gpl.project_id
                 FROM github_project_links gpl
                 JOIN projects p ON p.id = gpl.project_id
                 WHERE gpl.installation_id = $1
                   AND gpl.repository_id = $2
                   AND p.subpath IS NULL
                 LIMIT 1",
            )
            .bind(oidc.installation_uuid)
            .bind(oidc.claims.repository_id)
            .fetch_optional(pool)
            .await?;

            if existing_repo_project.is_some() {
                return Err(ApiError::conflict(
                    "GitHub repository_id is already linked to another root project on this installation",
                ));
            }

            let slug = db::normalize_slug(project_ref, "project slug")?;
            let repo_full_name = if oidc.claims.repository.trim().is_empty() {
                format!("repo-{}", oidc.claims.repository_id)
            } else {
                oidc.claims.repository.trim().to_string()
            };
            let display_name = repo_full_name
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(&slug)
                .to_string();
            let default_branch = derive_default_branch(&oidc.claims);
            let external_repo_id = oidc.claims.repository_id.to_string();

            let mut tx = pool.begin().await?;

            let project: ProjectRow = sqlx::query_as(
                "INSERT INTO projects (
                    organization_id, slug, name, default_branch,
                    scm_provider, scm_external_repo_id, scm_repo_full_name
                 )
                 VALUES ($1, $2, $3, $4, 'github', $5, $6)
                 RETURNING id, organization_id, slug, name, subpath, default_branch,
                           quality_gate_min_severity, security_gate_id, scm_provider, scm_external_repo_id,
                           scm_repo_full_name, created_at, updated_at",
            )
            .bind(org.id)
            .bind(&slug)
            .bind(&display_name)
            .bind(&default_branch)
            .bind(&external_repo_id)
            .bind(&repo_full_name)
            .fetch_one(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO tracked_branches (project_id, name, is_default)
                 VALUES ($1, $2, TRUE)
                 ON CONFLICT (project_id, ref_kind, name) DO NOTHING",
            )
            .bind(project.id)
            .bind(&default_branch)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO github_project_links (
                    project_id, installation_id, repository_id, repository_owner_id, repo_full_name
                 )
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(project.id)
            .bind(oidc.installation_uuid)
            .bind(oidc.claims.repository_id)
            .bind(oidc.claims.repository_owner_id)
            .bind(&repo_full_name)
            .execute(&mut *tx)
            .await?;

            tx.commit().await?;

            let actor = oidc.actor_label();
            let target_id = project.id.to_string();
            let _ = audit::record_event(
                pool,
                AuditEvent {
                    organization_id: org.id,
                    actor_user_id: None,
                    actor_label: &actor,
                    action: "project.auto_provisioned",
                    target_type: "project",
                    target_id: Some(&target_id),
                    metadata: json!({
                        "provider": "github",
                        "slug": project.slug,
                        "repository_id": oidc.claims.repository_id,
                        "repository_owner_id": oidc.claims.repository_owner_id,
                        "repo_full_name": repo_full_name,
                        "default_branch": default_branch,
                    }),
                },
            )
            .await;

            Ok(project)
        }
        Err(other) => Err(other),
    }
}

/// Deletes expired rows from `oidc_jti_replay` so the anti-replay table stays bounded.
pub async fn purge_expired_oidc_jtis(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let result = sqlx::query("DELETE FROM oidc_jti_replay WHERE expires_at < now()")
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

fn derive_default_branch(claims: &GitHubOidcClaims) -> String {
    if let Some(base) = claims
        .base_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return base.to_string();
    }
    if let Some(branch) = claims
        .git_ref
        .as_deref()
        .and_then(|r| r.trim().strip_prefix("refs/heads/"))
        .filter(|s| !s.is_empty())
    {
        return branch.to_string();
    }
    "main".to_string()
}

fn enforce_glob_allowlist(
    patterns_json: &Value,
    actual: Option<&str>,
    claim_name: &str,
) -> ApiResult<()> {
    let patterns: Vec<String> = serde_json::from_value(patterns_json.clone()).unwrap_or_default();
    let non_empty: Vec<&str> = patterns
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    if non_empty.is_empty() {
        return Ok(());
    }

    let candidate = actual
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::forbidden(format!(
                "OIDC token is missing '{claim_name}' required by project policy"
            ))
        })?;

    for pattern in non_empty {
        if let Ok(glob) = Glob::new(pattern) {
            if glob.compile_matcher().is_match(candidate) {
                return Ok(());
            }
        } else if pattern == candidate {
            return Ok(());
        }
    }

    Err(ApiError::forbidden(format!(
        "OIDC '{claim_name}' claim '{candidate}' is not permitted by project allowlist"
    )))
}

/// Extracts the unverified `iss` claim from a compact JWT purely to route to the matching provider.
pub fn peek_unverified_issuer(raw_jwt: &str) -> Option<String> {
    let payload_b64 = raw_jwt.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: Value = serde_json::from_slice(&decoded).ok()?;
    val.get("iss")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Normalizes a base URL by trimming whitespace and trailing slashes.
pub fn normalize_url_base(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_string()
}

fn deserialize_positive_i64<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrInt {
        Int(i64),
        Str(String),
    }

    let val = match StringOrInt::deserialize(deserializer)? {
        StringOrInt::Int(n) => n,
        StringOrInt::Str(s) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| serde::de::Error::custom("expected numeric string or integer"))?,
    };
    if val <= 0 {
        return Err(serde::de::Error::custom("expected positive integer ID"));
    }
    Ok(val)
}

fn deserialize_optional_string_or_i64<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Val {
        Str(String),
        Int(i64),
    }

    Ok(Option::<Val>::deserialize(deserializer)?.map(|v| match v {
        Val::Str(s) => s,
        Val::Int(n) => n.to_string(),
    }))
}

fn deserialize_optional_string_or_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Val {
        Bool(bool),
        Str(String),
    }

    match Option::<Val>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Val::Bool(b)) => Ok(Some(b)),
        Some(Val::Str(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            _ => Ok(None),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validate_pinned_jwks_rejects_private_and_symmetric_jwk_fields() {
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
            validate_pinned_jwks(&rsa_with_private_d).is_err(),
            "GitHub pinned_jwks_json must reject private JWK field 'd'"
        );

        let symmetric_with_k = json!({
            "keys": [
                { "kty": "RSA", "kid": "k1", "n": "AQAB", "e": "AQAB" },
                { "kty": "oct", "kid": "sym1", "k": "c2VjcmV0LWtleQ" }
            ]
        });
        assert!(
            validate_pinned_jwks(&symmetric_with_k).is_err(),
            "GitHub pinned_jwks_json must reject symmetric JWK field 'k'"
        );
    }
}
