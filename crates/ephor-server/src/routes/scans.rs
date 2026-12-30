//! Asynchronous scan ingestion (`POST /api/v1/projects/{org}/{project}/scans`) and
//! `ScanRun` status polling (`GET /api/v1/scans/{id}`).

use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::fmt;
use std::io::Read;
use std::str::FromStr;

use axum::body::Body;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::auth::session::{sha256_hex, AuthenticatedSession};
use crate::auth::token::{verify_bearer_token, ApiTokenPermission, AuthenticatedApiToken};
use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::git_refs::{ensure_tracked_reference, GitRefKind, GitReference};
use crate::ingestion::{
    QualityGateStatus, ScanFormat, ScanRunMode, ScanRunStatus, INGEST_SCAN_MAX_ATTEMPTS,
    JOB_TYPE_INGEST_SCAN,
};
use crate::integrations::github::oidc::{
    authorize_or_auto_provision_project, looks_like_jwt, normalize_url_base,
    peek_unverified_issuer, verify_github_oidc_token_for_project,
};
use crate::integrations::gitlab::oidc::{
    authorize_or_auto_provision_gitlab_project, consume_gitlab_oidc_jti, verify_gitlab_oidc_token,
};
use crate::rbac::{require_project_role, RbacRole};
use crate::routes::projects::find_project;
use crate::state::AppState;

const UNSUPPORTED_PR_MR_DELTA_MESSAGE: &str = "PR/MR Delta scans are no longer supported";

#[derive(Debug, Default)]
struct OidcScanHints {
    sha: Option<String>,
    ref_name: Option<String>,
    ref_type: Option<String>,
    base_ref: Option<String>,
    ci_run_id: Option<String>,
    prefer_oidc_ci_run_id: bool,
}

/// Authenticated caller on scan ingestion / status endpoints: scoped Bearer API token,
/// keyless CI OIDC JWT (`GitHub Actions` / `GitLab CI`), or browser `AuthenticatedSession`.
#[derive(Clone)]
pub enum IngestionPrincipal {
    /// Machine-to-machine `Organization`- or `Project`-scoped API token.
    ApiToken(AuthenticatedApiToken),
    /// Raw compact OIDC JWT (verified against organization GitHub/GitLab OIDC configs).
    OidcJwt(String),
    /// Authenticated human browser session.
    Session(AuthenticatedSession),
}

impl fmt::Debug for IngestionPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApiToken(token) => f.debug_tuple("ApiToken").field(token).finish(),
            Self::OidcJwt(_) => f.debug_tuple("OidcJwt").field(&"[REDACTED]").finish(),
            Self::Session(session) => f.debug_tuple("Session").field(session).finish(),
        }
    }
}

impl IngestionPrincipal {
    async fn authorize_project(
        &self,
        pool: &PgPool,
        organization_id: Uuid,
        project_id: Uuid,
        required_permission: ApiTokenPermission,
        min_session_role: RbacRole,
    ) -> ApiResult<()> {
        match self {
            Self::ApiToken(token) => {
                token
                    .authorize_project_action(
                        pool,
                        organization_id,
                        project_id,
                        required_permission,
                        min_session_role,
                    )
                    .await
            }
            Self::OidcJwt(_) => Err(ApiError::unauthorized(
                "OIDC CI upload tokens are single-use for POST /scans; use a session or Bearer API token to poll scan status",
            )),
            Self::Session(session) => {
                require_project_role(
                    pool,
                    session.user.id,
                    organization_id,
                    project_id,
                    min_session_role,
                )
                .await?;
                Ok(())
            }
        }
    }

    fn actor_user_id(&self) -> Option<Uuid> {
        match self {
            Self::ApiToken(token) => token.owner_user_id,
            Self::OidcJwt(_) => None,
            Self::Session(session) => Some(session.user.id),
        }
    }

    fn actor_label(&self) -> String {
        match self {
            Self::ApiToken(token) => format!("token:{}:{}", token.name, token.token_prefix),
            Self::OidcJwt(_) => "oidc:ci".to_string(),
            Self::Session(session) => session.user.email.clone(),
        }
    }
}

impl FromRequestParts<AppState> for IngestionPrincipal {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(auth_val) = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            let raw_token = auth_val
                .strip_prefix("Bearer ")
                .or_else(|| auth_val.strip_prefix("bearer "))
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| ApiError::unauthorized("invalid Authorization header scheme"))?;
            if looks_like_jwt(raw_token) {
                return Ok(Self::OidcJwt(raw_token.to_string()));
            }
            let verified = verify_bearer_token(&state.pool, raw_token).await?;
            return Ok(Self::ApiToken(verified));
        }

        if let Some(session) = parts.extensions.get::<AuthenticatedSession>().cloned() {
            return Ok(Self::Session(session));
        }

        Err(ApiError::unauthorized(
            "authentication required (Bearer API token, CI OIDC JWT, or active session)",
        ))
    }
}

/// Optional query parameters for `POST /api/v1/projects/{org}/{project}/scans`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
pub struct IngestScanQuery {
    /// Explicit report format override (`ephor_json` or `sarif`).
    #[serde(default)]
    pub format: Option<String>,
}

/// Scan execution metadata accepted inside a `{ context, report }` JSON envelope or via
/// `X-Ephor-*` HTTP headers.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct IngestScanContext {
    /// Git commit SHA analyzed by the scan (required via header or envelope).
    #[serde(default)]
    pub commit_sha: Option<String>,
    /// Branch name or full `refs/heads/...` / `refs/tags/...` reference.
    #[serde(default, alias = "ref")]
    pub ref_name: Option<String>,
    /// Scan execution mode (`full`, `diff`, or `staged`; defaults to `full`).
    #[serde(default)]
    pub mode: Option<ScanRunMode>,
    /// Legacy PR/MR Delta metadata, accepted only to return an explicit unsupported-feature error.
    #[serde(default)]
    #[schema(ignore)]
    pub pr_number: Option<i32>,
    /// Legacy PR/MR Delta metadata, accepted only to return an explicit unsupported-feature error.
    #[serde(default)]
    #[schema(ignore)]
    pub pr_base_branch: Option<String>,
    /// Optional explicit idempotency key (overrides natural composite key).
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Optional CI pipeline / job run identifier.
    #[serde(default)]
    pub ci_run_id: Option<String>,
    /// Optional format override (`ephor_json` or `sarif`).
    #[serde(default)]
    pub format: Option<ScanFormat>,
}

fn has_unsupported_pr_mr_metadata(
    envelope_ctx: Option<&IngestScanContext>,
    headers: &HeaderMap,
    ref_name: Option<&str>,
    base_ref: Option<&str>,
) -> bool {
    envelope_ctx.is_some_and(|ctx| ctx.pr_number.is_some() || ctx.pr_base_branch.is_some())
        || envelope_ctx
            .and_then(|ctx| ctx.ref_name.as_deref())
            .is_some_and(is_unsupported_pr_mr_ref)
        || header_str(headers, "x-ephor-pr-number").is_some()
        || header_str(headers, "x-ephor-pr-base-branch").is_some()
        || header_str(headers, "x-ephor-ref").is_some_and(is_unsupported_pr_mr_ref)
        || ref_name.is_some_and(is_unsupported_pr_mr_ref)
        || base_ref.is_some_and(|value| !value.trim().is_empty())
}

fn is_unsupported_pr_mr_ref(value: &str) -> bool {
    let value = value.trim();
    value.starts_with("refs/pull/") || value.starts_with("refs/merge-requests/")
}

/// Response returned immediately with `202 Accepted` when a `ScanRun` is queued (or replayed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct IngestScanAcceptedResponse {
    /// Identifier of the newly created or idempotently matched `ScanRun`.
    pub scan_run_id: Uuid,
    /// Current `ScanRun` processing status (`queued`, `processing`, `completed`, or `failed`).
    pub status: ScanRunStatus,
    /// `true` when this request matched an existing `Idempotency-Key` without enqueuing a duplicate job.
    pub idempotent_replay: bool,
}

/// Detailed `ScanRun` status, outcomes, summary, and Security Gate verdict returned by
/// `GET /api/v1/scans/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ScanRunResponse {
    /// Unique `ScanRun` identifier.
    pub id: Uuid,
    /// Owning `Project` identifier.
    pub project_id: Uuid,
    /// Owning `Organization` slug.
    pub organization_slug: String,
    /// Owning `Project` slug.
    pub project_slug: String,
    /// Associated `TrackedBranch` identifier.
    pub tracked_branch_id: Option<Uuid>,
    /// Normalized branch or ref name.
    pub ref_name: String,
    /// Full Git reference for a branch or tag scan.
    pub git_ref: Option<String>,
    /// Git commit SHA.
    pub commit_sha: String,
    /// Execution mode (`full`, `diff`, `staged`).
    pub mode: ScanRunMode,
    /// Ingested report format (`ephor_json`, `sarif`).
    pub format: ScanFormat,
    /// Resolved idempotency key stored for deduplication.
    pub idempotency_key: String,
    /// Optional CI pipeline / job run identifier.
    pub ci_run_id: Option<String>,
    /// Originating `ScanJob` UUID when produced by `--role scanner`, `None` for CI/CLI uploads.
    pub scan_job_id: Option<Uuid>,
    /// Ingestion origin (`ci_upload` or `server_scanner`).
    pub source: String,
    /// Current asynchronous worker status.
    pub status: ScanRunStatus,
    /// Server-side Security Gate verdict (`pending`, `pass`, `fail`).
    pub quality_gate_status: QualityGateStatus,
    /// Per-pillar engine outcomes recorded from the ingested report.
    pub outcomes: Value,
    /// Structured correlation and finding summary counters.
    pub summary: Value,
    /// Safe failure description when `status == "failed"`.
    pub error_message: Option<String>,
    /// `true` once the raw ingestion payload has been purged from PostgreSQL.
    pub raw_payload_purged: bool,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Completion timestamp (UTC), if completed or failed.
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, sqlx::FromRow)]
struct ScanRunDetailRow {
    id: Uuid,
    project_id: Uuid,
    organization_id: Uuid,
    organization_slug: String,
    project_slug: String,
    tracked_branch_id: Option<Uuid>,
    ref_name: String,
    ref_kind: Option<GitRefKind>,
    tracked_ref_name: Option<String>,
    commit_sha: String,
    mode: String,
    format: String,
    idempotency_key: String,
    ci_run_id: Option<String>,
    scan_job_id: Option<Uuid>,
    source: String,
    status: String,
    quality_gate_status: String,
    outcomes_json: Value,
    summary_json: Value,
    error_message: Option<String>,
    raw_payload_purged: bool,
    created_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
}

/// Ingests an `ephor` native `ScanReport` JSON or `SARIF 2.1.0` report asynchronously (`202 Accepted`).
///
/// Supports `Content-Encoding: gzip` with strict bounded decompression (`413 Payload Too Large`
/// against zip bombs), idempotency via `Idempotency-Key` or natural scan key, and Bearer API token
/// or authenticated session (`>= Developer`) authorization.
#[utoipa::path(
    post,
    path = "/api/v1/projects/{org}/{project}/scans",
    tag = "scans",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        IngestScanQuery,
    ),
    responses(
        (status = 202, description = "ScanRun accepted and queued (or idempotently replayed)", body = IngestScanAcceptedResponse),
        (status = 400, description = "Malformed payload, unsupported format, or missing scan context", body = ApiErrorBody),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Insufficient permissions or token scope mismatch", body = ApiErrorBody),
        (status = 404, description = "Organization or project not found", body = ApiErrorBody),
        (status = 409, description = "Idempotency key already used for a different scan scope", body = ApiErrorBody),
        (status = 413, description = "Decompressed payload exceeds configured max_ingestion_bytes limit", body = ApiErrorBody),
    )
)]
#[allow(clippy::too_many_lines)]
pub async fn ingest_scan(
    State(state): State<AppState>,
    principal: IngestionPrincipal,
    Path((org_ref, project_ref)): Path<(String, String)>,
    Query(query): Query<IngestScanQuery>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<IngestScanAcceptedResponse>)> {
    let mut request_body = Some(body);
    let mut pre_parsed_payload: Option<(IngestScanContext, Value, Vec<u8>)> = None;
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let (project, oidc_hints, actor_user_id, actor_label) =
        if let IngestionPrincipal::OidcJwt(raw_jwt) = &principal {
            let is_github_issuer = if let Some(iss) = peek_unverified_issuer(raw_jwt) {
                let norm = normalize_url_base(&iss);
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (
                        SELECT 1 FROM github_installations
                        WHERE organization_id = $1 AND rtrim(oidc_issuer_url, '/') = $2
                    )",
                )
                .bind(org.id)
                .bind(&norm)
                .fetch_one(&state.pool)
                .await?
            } else {
                false
            };

            if is_github_issuer {
                let verified = verify_github_oidc_token_for_project(
                    &state.pool,
                    &state.github,
                    org.id,
                    Some(&project_ref),
                    raw_jwt,
                )
                .await?;
                let oidc_ref_name = verified.claims.git_ref.as_deref();
                let oidc_base_ref = verified.claims.base_ref.as_deref();
                if verified.auto_provision_enabled {
                    let body = request_body.take().ok_or_else(|| {
                        ApiError::internal("scan request body was already consumed")
                    })?;
                    let parsed_payload =
                        parse_scan_payload(body, &headers, state.max_ingestion_bytes).await?;
                    if has_unsupported_pr_mr_metadata(
                        Some(&parsed_payload.0),
                        &headers,
                        oidc_ref_name,
                        oidc_base_ref,
                    ) {
                        return Err(ApiError::bad_request(UNSUPPORTED_PR_MR_DELTA_MESSAGE));
                    }
                    pre_parsed_payload = Some(parsed_payload);
                }
                let project =
                    authorize_or_auto_provision_project(&state.pool, &org, &project_ref, &verified)
                        .await?;
                let label = verified.actor_label();
                let hints = OidcScanHints {
                    sha: verified.claims.sha,
                    ref_name: verified.claims.git_ref,
                    ref_type: verified.claims.ref_type,
                    base_ref: verified
                        .claims
                        .base_ref
                        .filter(|base_ref| !base_ref.trim().is_empty()),
                    ci_run_id: verified.claims.run_id,
                    prefer_oidc_ci_run_id: false,
                };
                (project, hints, None, label)
            } else {
                let verified = verify_gitlab_oidc_token(
                    &state.pool,
                    &state.jwks_cache,
                    &state.outbound_http_base,
                    &org,
                    &project_ref,
                    raw_jwt,
                )
                .await?;
                let label = format!("oidc:gitlab:project:{}", verified.claims.project_id);
                let hints = OidcScanHints {
                    sha: verified.claims.sha.clone(),
                    ref_name: verified
                        .claims
                        .ref_path
                        .clone()
                        .or_else(|| verified.claims.ref_name.clone()),
                    ref_type: verified.claims.ref_type.clone(),
                    base_ref: None,
                    ci_run_id: verified.claims.pipeline_id.clone(),
                    prefer_oidc_ci_run_id: true,
                };
                let body = request_body
                    .take()
                    .ok_or_else(|| ApiError::internal("scan request body was already consumed"))?;
                let parsed_payload =
                    match parse_scan_payload(body, &headers, state.max_ingestion_bytes).await {
                        Ok(parsed_payload) => parsed_payload,
                        Err(err) => {
                            consume_gitlab_oidc_jti(&state.pool, &verified).await?;
                            return Err(err);
                        }
                    };
                if has_unsupported_pr_mr_metadata(
                    Some(&parsed_payload.0),
                    &headers,
                    hints.ref_name.as_deref(),
                    hints.base_ref.as_deref(),
                ) {
                    consume_gitlab_oidc_jti(&state.pool, &verified).await?;
                    return Err(ApiError::bad_request(UNSUPPORTED_PR_MR_DELTA_MESSAGE));
                }
                consume_gitlab_oidc_jti(&state.pool, &verified).await?;
                pre_parsed_payload = Some(parsed_payload);
                let project = authorize_or_auto_provision_gitlab_project(
                    &state.pool,
                    &org,
                    &project_ref,
                    verified,
                )
                .await?;
                (project, hints, None, label)
            }
        } else {
            let project = find_project(&state.pool, org.id, &project_ref).await?;
            principal
                .authorize_project(
                    &state.pool,
                    org.id,
                    project.id,
                    ApiTokenPermission::ScansWrite,
                    RbacRole::Developer,
                )
                .await?;
            (
                project,
                OidcScanHints::default(),
                principal.actor_user_id(),
                principal.actor_label(),
            )
        };

    let explicit_query_format = query
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| ScanFormat::from_str(raw).map_err(ApiError::bad_request))
        .transpose()?;

    let (envelope_ctx, mut report_value, _unredacted_payload) = if let Some(parsed_payload) =
        pre_parsed_payload
    {
        parsed_payload
    } else {
        let body = request_body
            .take()
            .ok_or_else(|| ApiError::internal("scan request body was already consumed"))?;
        let parsed_payload = parse_scan_payload(body, &headers, state.max_ingestion_bytes).await?;
        if has_unsupported_pr_mr_metadata(
            Some(&parsed_payload.0),
            &headers,
            oidc_hints.ref_name.as_deref(),
            oidc_hints.base_ref.as_deref(),
        ) {
            return Err(ApiError::bad_request(UNSUPPORTED_PR_MR_DELTA_MESSAGE));
        }
        parsed_payload
    };

    let format = resolve_format(
        explicit_query_format,
        &headers,
        envelope_ctx.format,
        &report_value,
    )?;

    let commit_sha = resolve_commit_sha(
        &headers,
        envelope_ctx
            .commit_sha
            .as_deref()
            .or(oidc_hints.sha.as_deref()),
    )?;
    let mode = resolve_mode(&headers, envelope_ctx.mode)?;
    let (ref_name, tracked_ref) = resolve_scan_reference(
        &headers,
        envelope_ctx.ref_name.as_deref(),
        &oidc_hints,
        &project.default_branch,
    )?;
    let verified_oidc_ci_run_id = if oidc_hints.prefer_oidc_ci_run_id {
        oidc_hints
            .ci_run_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let ci_run_id = if let Some(pid) = verified_oidc_ci_run_id {
        if pid.len() > 256 {
            return Err(ApiError::bad_request(
                "ci_run_id must be at most 256 characters",
            ));
        }
        Some(pid.to_string())
    } else {
        resolve_optional_header_or_ctx(
            &headers,
            "x-ephor-ci-run-id",
            envelope_ctx
                .ci_run_id
                .as_deref()
                .or(oidc_hints.ci_run_id.as_deref()),
            256,
            "ci_run_id",
        )?
    };

    let explicit_idempotency_key = resolve_idempotency_header_or_ctx(&headers, &envelope_ctx)?;
    let idempotency_key = match explicit_idempotency_key {
        Some(key) => format!("key:{key}"),
        None => compute_natural_idempotency_key(
            project.id,
            &commit_sha,
            &ref_name,
            mode,
            format,
            ci_run_id.as_deref(),
            &report_value,
        ),
    };
    // Tag keys must not replay legacy branch records or explicit keys used for a branch.
    let idempotency_key = if tracked_ref.kind == GitRefKind::Tag {
        format!("tag:{idempotency_key}")
    } else {
        idempotency_key
    };

    // Synchronously scrub unredacted secret values before writing `scan_runs.raw_payload` so
    // raw credentials never touch PostgreSQL heap/WAL or survive in 7d failed retention.
    let raw_payload =
        crate::ingestion::redaction::scrub_raw_payload_for_storage(format, &mut report_value);

    let mut tx = state.pool.begin().await?;

    let tracked_branch_id = Some(
        ensure_tracked_reference(&mut tx, project.id, tracked_ref.kind, tracked_ref.name).await?,
    );

    let inserted: Option<(Uuid, String)> = sqlx::query_as(
        "INSERT INTO scan_runs (
            project_id, tracked_branch_id, ref_name, commit_sha,
            mode, format, idempotency_key, ci_run_id, status, quality_gate_status, raw_payload
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'queued', 'pending', $9)
         ON CONFLICT (project_id, idempotency_key) DO NOTHING
         RETURNING id, status",
    )
    .bind(project.id)
    .bind(tracked_branch_id)
    .bind(&ref_name)
    .bind(&commit_sha)
    .bind(mode.as_str())
    .bind(format.as_str())
    .bind(&idempotency_key)
    .bind(&ci_run_id)
    .bind(&raw_payload)
    .fetch_optional(&mut *tx)
    .await?;

    let (scan_run_id, status_str, idempotent_replay) = if let Some((id, status)) = inserted {
        sqlx::query(
            "INSERT INTO jobs (job_type, payload, max_attempts)
             VALUES ($1, $2, $3)",
        )
        .bind(JOB_TYPE_INGEST_SCAN)
        .bind(json!({ "scan_run_id": id }))
        .bind(INGEST_SCAN_MAX_ATTEMPTS)
        .execute(&mut *tx)
        .await?;
        (id, status, false)
    } else {
        let (existing_id, existing_status, existing_ref): (Uuid, String, Option<Uuid>) =
            sqlx::query_as(
                "SELECT id, status, tracked_branch_id
             FROM scan_runs
             WHERE project_id = $1 AND idempotency_key = $2",
            )
            .bind(project.id)
            .bind(&idempotency_key)
            .fetch_one(&mut *tx)
            .await?;
        if existing_ref != tracked_branch_id {
            return Err(ApiError::conflict(
                "idempotency key already used for a different scan scope",
            ));
        }
        (existing_id, existing_status, true)
    };

    tx.commit().await?;

    if !idempotent_replay {
        crate::observability::record_scan_ingested(format.as_str(), "accepted");
        let target_id = scan_run_id.to_string();
        let _ = audit::record_event(
            &state.pool,
            AuditEvent {
                organization_id: org.id,
                actor_user_id,
                actor_label: &actor_label,
                action: "scan.ingested",
                target_type: "scan_run",
                target_id: Some(&target_id),
                metadata: json!({
                    "project_slug": project.slug,
                    "ref_name": ref_name,
                    "commit_sha": commit_sha,
                    "mode": mode.as_str(),
                    "format": format.as_str(),
                }),
            },
        )
        .await;
    }

    let status = ScanRunStatus::from_str(&status_str).map_err(ApiError::internal)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(IngestScanAcceptedResponse {
            scan_run_id,
            status,
            idempotent_replay,
        }),
    ))
}

/// Fetches the current status, summary, Security Gate verdict, and error details of a `ScanRun`.
#[utoipa::path(
    get,
    path = "/api/v1/scans/{id}",
    tag = "scans",
    params(("id" = Uuid, Path, description = "ScanRun UUID")),
    responses(
        (status = 200, description = "ScanRun details", body = ScanRunResponse),
        (status = 401, description = "Authentication required", body = ApiErrorBody),
        (status = 403, description = "Insufficient permissions or token scope mismatch", body = ApiErrorBody),
        (status = 404, description = "ScanRun not found", body = ApiErrorBody),
    )
)]
pub async fn get_scan_run(
    State(state): State<AppState>,
    principal: IngestionPrincipal,
    Path(scan_id): Path<Uuid>,
) -> ApiResult<Json<ScanRunResponse>> {
    let row: Option<ScanRunDetailRow> = sqlx::query_as(
        "SELECT sr.id,
                sr.project_id,
                p.organization_id,
                o.slug AS organization_slug,
                p.slug AS project_slug,
                CASE WHEN tb.ref_kind = 'branch' THEN sr.tracked_branch_id END AS tracked_branch_id,
                sr.ref_name,
                tb.ref_kind,
                tb.name AS tracked_ref_name,
                sr.commit_sha,
                sr.mode,
                sr.format,
                sr.idempotency_key,
                sr.ci_run_id,
                sr.scan_job_id,
                sr.source,
                sr.status,
                sr.quality_gate_status,
                sr.outcomes_json,
                sr.summary_json,
                sr.error_message,
                (sr.raw_payload IS NULL) AS raw_payload_purged,
                sr.created_at,
                sr.completed_at
         FROM scan_runs sr
         JOIN projects p ON p.id = sr.project_id
         JOIN organizations o ON o.id = p.organization_id
         LEFT JOIN tracked_branches tb ON tb.id = sr.tracked_branch_id
         WHERE sr.id = $1
           AND sr.pr_number IS NULL",
    )
    .bind(scan_id)
    .fetch_optional(&state.pool)
    .await?;

    let row = row.ok_or_else(|| ApiError::not_found(format!("scan_run '{scan_id}' not found")))?;

    principal
        .authorize_project(
            &state.pool,
            row.organization_id,
            row.project_id,
            ApiTokenPermission::ScansRead,
            RbacRole::Viewer,
        )
        .await?;

    let mode = ScanRunMode::from_str(&row.mode).map_err(ApiError::internal)?;
    let format = ScanFormat::from_str(&row.format).map_err(ApiError::internal)?;
    let status = ScanRunStatus::from_str(&row.status).map_err(ApiError::internal)?;
    let quality_gate_status =
        QualityGateStatus::from_str(&row.quality_gate_status).map_err(ApiError::internal)?;

    Ok(Json(ScanRunResponse {
        id: row.id,
        project_id: row.project_id,
        organization_slug: row.organization_slug,
        project_slug: row.project_slug,
        tracked_branch_id: row.tracked_branch_id,
        ref_name: row.ref_name,
        git_ref: row
            .ref_kind
            .zip(row.tracked_ref_name)
            .map(|(kind, name)| kind.qualify(&name)),
        commit_sha: row.commit_sha,
        mode,
        format,
        idempotency_key: row.idempotency_key,
        ci_run_id: row.ci_run_id,
        scan_job_id: row.scan_job_id,
        source: row.source,
        status,
        quality_gate_status,
        outcomes: row.outcomes_json,
        summary: row.summary_json,
        error_message: row.error_message,
        raw_payload_purged: row.raw_payload_purged,
        created_at: row.created_at,
        completed_at: row.completed_at,
    }))
}

async fn parse_scan_payload(
    body: Body,
    headers: &HeaderMap,
    max_bytes: usize,
) -> ApiResult<(IngestScanContext, Value, Vec<u8>)> {
    let payload_bytes = read_bounded_body(body, headers, max_bytes).await?;
    if payload_bytes.is_empty() {
        return Err(ApiError::bad_request("request body must not be empty"));
    }

    let root_value: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|err| ApiError::bad_request(format!("invalid JSON payload: {err}")))?;
    extract_envelope_or_report(root_value, payload_bytes, max_bytes)
}

async fn read_bounded_body(
    mut body: Body,
    headers: &HeaderMap,
    max_bytes: usize,
) -> ApiResult<Vec<u8>> {
    let still_gzipped = headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|enc| {
            enc.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("gzip"))
        });

    if !still_gzipped {
        if let Some(cl) = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
        {
            if cl > max_bytes {
                return Err(ApiError::payload_too_large(format!(
                    "payload exceeds maximum allowed size of {max_bytes} bytes"
                )));
            }
        }
    }

    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|err| classify_body_stream_error(&err, max_bytes))?;
        if let Ok(data) = frame.into_data() {
            if buf.len().saturating_add(data.len()) > max_bytes {
                return Err(ApiError::payload_too_large(format!(
                    "decompressed payload exceeds maximum allowed size of {max_bytes} bytes"
                )));
            }
            buf.extend_from_slice(&data);
        }
    }

    if still_gzipped {
        return decompress_gzip_bounded(&buf, max_bytes);
    }

    Ok(buf)
}

fn classify_body_stream_error(err: &axum::Error, max_bytes: usize) -> ApiError {
    if is_length_limit_error(err) {
        return ApiError::payload_too_large(format!(
            "decompressed payload exceeds maximum allowed size of {max_bytes} bytes"
        ));
    }
    ApiError::bad_request(format!("failed to read or decompress request body: {err}"))
}

fn is_length_limit_error(err: &(dyn StdError + 'static)) -> bool {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = current {
        if e.is::<http_body_util::LengthLimitError>()
            || e.to_string()
                .to_ascii_lowercase()
                .contains("length limit exceeded")
        {
            return true;
        }
        current = e.source();
    }
    false
}

fn decompress_gzip_bounded(compressed: &[u8], max_bytes: usize) -> ApiResult<Vec<u8>> {
    let decoder = GzDecoder::new(compressed);
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX - 1)
        .saturating_add(1);
    let mut out = Vec::new();
    decoder
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|err| ApiError::bad_request(format!("invalid gzip payload: {err}")))?;
    if out.len() > max_bytes {
        return Err(ApiError::payload_too_large(format!(
            "decompressed payload exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    Ok(out)
}

fn extract_envelope_or_report(
    root: Value,
    original_bytes: Vec<u8>,
    max_bytes: usize,
) -> ApiResult<(IngestScanContext, Value, Vec<u8>)> {
    let is_envelope = root.as_object().is_some_and(|obj| {
        obj.contains_key("report")
            && (obj.contains_key("context")
                || (!obj.contains_key("schema_version") && !obj.contains_key("runs")))
    });

    if !is_envelope {
        return Ok((IngestScanContext::default(), root, original_bytes));
    }

    let Value::Object(mut obj) = root else {
        unreachable!("checked above");
    };

    let ctx: IngestScanContext = match obj.remove("context") {
        Some(ctx_val) => serde_json::from_value(ctx_val)
            .map_err(|err| ApiError::bad_request(format!("invalid envelope context: {err}")))?,
        None => IngestScanContext::default(),
    };

    let report_val = obj
        .remove("report")
        .ok_or_else(|| ApiError::bad_request("envelope missing 'report' field"))?;

    let report_bytes = serde_json::to_vec(&report_val)
        .map_err(|err| ApiError::bad_request(format!("failed to serialize report: {err}")))?;

    if report_bytes.len() > max_bytes {
        return Err(ApiError::payload_too_large(format!(
            "payload exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }

    Ok((ctx, report_val, report_bytes))
}

fn resolve_format(
    query_format: Option<ScanFormat>,
    headers: &HeaderMap,
    ctx_format: Option<ScanFormat>,
    report: &Value,
) -> ApiResult<ScanFormat> {
    if let Some(fmt) = query_format {
        return Ok(fmt);
    }

    if let Some(ct) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        let media_type = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if media_type == "application/sarif+json" {
            return Ok(ScanFormat::Sarif);
        }
        if !media_type.is_empty()
            && !matches!(
                media_type.as_str(),
                "application/json" | "application/octet-stream"
            )
            && !media_type.ends_with("+json")
        {
            return Err(ApiError::bad_request(format!(
                "unsupported Content-Type '{media_type}' (expected application/json or application/sarif+json)"
            )));
        }
    }

    if let Some(fmt) = ctx_format {
        return Ok(fmt);
    }

    if let Some(obj) = report.as_object() {
        let looks_like_sarif = obj.get("runs").is_some_and(Value::is_array)
            && !obj.contains_key("schema_version")
            && obj
                .get("version")
                .and_then(Value::as_str)
                .is_some_and(|v| v.starts_with("2.1."));
        if looks_like_sarif {
            return Ok(ScanFormat::Sarif);
        }
    }

    Ok(ScanFormat::EphorJson)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn resolve_commit_sha(headers: &HeaderMap, ctx_sha: Option<&str>) -> ApiResult<String> {
    let raw = header_str(headers, "x-ephor-commit-sha")
        .or_else(|| ctx_sha.map(str::trim).filter(|s| !s.is_empty()))
        .ok_or_else(|| {
            ApiError::bad_request(
                "missing commit_sha (provide X-Ephor-Commit-Sha header or context.commit_sha)",
            )
        })?;
    if raw.len() > 128 {
        return Err(ApiError::bad_request(
            "commit_sha must be at most 128 characters",
        ));
    }
    Ok(raw.to_string())
}

fn resolve_mode(headers: &HeaderMap, ctx_mode: Option<ScanRunMode>) -> ApiResult<ScanRunMode> {
    if let Some(raw) = header_str(headers, "x-ephor-mode") {
        return ScanRunMode::from_str(raw).map_err(ApiError::bad_request);
    }
    Ok(ctx_mode.unwrap_or(ScanRunMode::Full))
}

fn resolve_scan_reference<'a>(
    headers: &'a HeaderMap,
    ctx_ref: Option<&'a str>,
    oidc: &'a OidcScanHints,
    default_branch: &'a str,
) -> ApiResult<(String, GitReference<'a>)> {
    let supplied = header_str(headers, "x-ephor-ref")
        .or_else(|| ctx_ref.map(str::trim).filter(|s| !s.is_empty()));
    let claimed = oidc
        .ref_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let claim_is_tag = oidc.ref_type.as_deref() == Some("tag");

    let reference = if let Some(claim) = claimed {
        let short_kind = if claim_is_tag {
            GitRefKind::Tag
        } else {
            GitRefKind::Branch
        };
        let trusted = GitReference::parse_upload(claim, short_kind)?;
        if oidc
            .ref_type
            .as_deref()
            .is_some_and(|kind| kind != trusted.kind.as_str())
        {
            return Err(ApiError::bad_request(
                "inconsistent verified CI reference type",
            ));
        }
        if let Some(raw) = supplied {
            if raw != trusted.name && GitReference::parse_upload(raw, short_kind)? != trusted {
                return Err(ApiError::bad_request(
                    "scan Git reference does not match verified CI reference",
                ));
            }
        }
        trusted
    } else if let Some(raw) = supplied {
        let kind = if claim_is_tag {
            GitRefKind::Tag
        } else {
            GitRefKind::Branch
        };
        let parsed = GitReference::parse_upload(raw, kind)?;
        if oidc
            .ref_type
            .as_deref()
            .is_some_and(|kind| kind != parsed.kind.as_str())
        {
            return Err(ApiError::bad_request(
                "scan Git reference does not match verified CI reference type",
            ));
        }
        parsed
    } else if claim_is_tag {
        return Err(ApiError::bad_request("missing Git tag name"));
    } else {
        GitReference::new(GitRefKind::Branch, default_branch)?
    };
    let name = match reference.kind {
        GitRefKind::Branch => reference.name.to_owned(),
        GitRefKind::Tag => reference.kind.qualify(reference.name),
    };
    Ok((name, reference))
}

fn resolve_optional_header_or_ctx(
    headers: &HeaderMap,
    header_name: &str,
    ctx_val: Option<&str>,
    max_len: usize,
    field_name: &str,
) -> ApiResult<Option<String>> {
    let val = header_str(headers, header_name)
        .or_else(|| ctx_val.map(str::trim).filter(|s| !s.is_empty()))
        .map(str::to_string);
    if let Some(ref s) = val {
        if s.len() > max_len {
            return Err(ApiError::bad_request(format!(
                "{field_name} must be at most {max_len} characters"
            )));
        }
    }
    Ok(val)
}

fn resolve_idempotency_header_or_ctx(
    headers: &HeaderMap,
    ctx: &IngestScanContext,
) -> ApiResult<Option<String>> {
    let val = header_str(headers, "idempotency-key")
        .or_else(|| header_str(headers, "x-idempotency-key"))
        .or_else(|| {
            ctx.idempotency_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_string);
    if let Some(ref s) = val {
        if s.len() > 256 {
            return Err(ApiError::bad_request(
                "idempotency_key must be at most 256 characters",
            ));
        }
    }
    Ok(val)
}

#[allow(clippy::too_many_arguments)]
fn compute_natural_idempotency_key(
    project_id: Uuid,
    commit_sha: &str,
    ref_name: &str,
    mode: ScanRunMode,
    format: ScanFormat,
    ci_run_id: Option<&str>,
    report: &Value,
) -> String {
    let pillars_csv = extract_report_pillars_csv(format, report);
    let ci_str = ci_run_id.unwrap_or("");
    // Keep the legacy empty scope segment so existing branch/tag scans deduplicate.
    let composite = format!(
        "{project_id}|{commit_sha}|{ref_name}||{}|{}|{pillars_csv}|{ci_str}",
        mode.as_str(),
        format.as_str()
    );
    format!("auto:{}", sha256_hex(&composite))
}

fn extract_report_pillars_csv(format: ScanFormat, report: &Value) -> String {
    let mut pillars = BTreeSet::new();
    match format {
        ScanFormat::EphorJson => {
            if let Some(outcomes) = report.get("outcomes").and_then(Value::as_array) {
                for outcome in outcomes {
                    if let Some(p) = outcome.get("pillar").and_then(Value::as_str) {
                        pillars.insert(p.trim().to_ascii_lowercase());
                    }
                }
            }
            if pillars.is_empty() {
                if let Some(findings) = report.get("findings").and_then(Value::as_array) {
                    for finding in findings {
                        if let Some(p) = finding.get("pillar").and_then(Value::as_str) {
                            pillars.insert(p.trim().to_ascii_lowercase());
                        }
                    }
                }
            }
        }
        ScanFormat::Sarif => {
            if let Some(runs) = report.get("runs").and_then(Value::as_array) {
                for run in runs {
                    if let Some(name) = run
                        .pointer("/tool/driver/name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        pillars.insert(format!("tool:{}", name.to_ascii_lowercase()));
                    }
                }
            }
        }
    }
    pillars.into_iter().collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natural_idempotency_key_preserves_legacy_empty_pr_segment() {
        let project_id = Uuid::nil();
        let report = json!({ "outcomes": [{ "pillar": "sast" }] });
        let key = compute_natural_idempotency_key(
            project_id,
            "abc123",
            "refs/heads/main",
            ScanRunMode::Full,
            ScanFormat::EphorJson,
            Some("run-1"),
            &report,
        );
        let legacy_composite = format!(
            "{project_id}|abc123|refs/heads/main||{}|{}|sast|run-1",
            ScanRunMode::Full.as_str(),
            ScanFormat::EphorJson.as_str()
        );

        assert_eq!(key, format!("auto:{}", sha256_hex(&legacy_composite)));
    }
}
