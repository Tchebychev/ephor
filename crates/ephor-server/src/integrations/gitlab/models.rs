//! Domain models, database rows, and `OpenAPI` DTOs for the GitLab integration.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::routes::projects::ProjectResponse;

/// Supported GitLab bot authentication token types (100% available on GitLab Free & Self-Managed CE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitLabAuthKind {
    /// GitLab Project Access Token (Self-Managed CE/EE or `gitlab.com` Premium+).
    ProjectToken,
    /// GitLab Group Access Token (Self-Managed CE/EE or `gitlab.com` Premium+).
    GroupToken,
    /// GitLab Service Account bot PAT (free up to 100 on `gitlab.com` Free & Self-Managed CE/EE).
    ServiceAccount,
}

impl GitLabAuthKind {
    /// Returns the canonical lowercase PostgreSQL text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProjectToken => "project_token",
            Self::GroupToken => "group_token",
            Self::ServiceAccount => "service_account",
        }
    }
}

impl fmt::Display for GitLabAuthKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GitLabAuthKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "project_token" => Ok(Self::ProjectToken),
            "group_token" => Ok(Self::GroupToken),
            "service_account" => Ok(Self::ServiceAccount),
            other => Err(format!(
                "invalid GitLab auth_kind '{other}' (expected project_token, group_token, or service_account)"
            )),
        }
    }
}

/// Raw PostgreSQL row from `gitlab_connections`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GitLabConnectionRow {
    /// Unique connection identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Human-readable label shown in the Admin Console.
    pub display_name: String,
    /// Base URL of the GitLab instance (e.g. `https://gitlab.com` or Self-Managed URL).
    pub base_url: String,
    /// Authentication credential kind (`project_token`, `group_token`, `service_account`).
    pub auth_kind: String,
    /// Foreign key to `encrypted_secrets` storing the bot `PRIVATE-TOKEN`.
    pub token_secret_id: Uuid,
    /// Optional foreign key to `encrypted_secrets` storing the incoming webhook secret.
    pub webhook_secret_id: Option<Uuid>,
    /// Optional private PEM CA certificate bundle for Self-Managed GitLab TLS verification.
    pub extra_ca_pem: Option<String>,
    /// Expected OIDC `iss` claim (defaults to normalized `base_url`).
    pub oidc_issuer_url: String,
    /// Dedicated OIDC `aud` claim required on incoming GitLab CI `id_tokens`.
    pub oidc_audience: String,
    /// Optional static JWKS JSON document for air-gapped OIDC verification.
    pub pinned_jwks_json: Option<Value>,
    /// Whether opt-in CI auto-provisioning of projects is enabled for this connection.
    pub auto_provision_enabled: bool,
    /// Optional JSON array of immutable GitLab `namespace_id` integers allowed for auto-provisioning.
    pub allowed_namespace_ids_json: Value,
    /// Default setting for whether MR summary notes are posted on linked projects.
    pub mr_note_enabled_default: bool,
    /// Opt-in flag enabling server-side `ScanJob` execution on linked projects (default `false`).
    pub server_scan_enabled: bool,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

impl GitLabConnectionRow {
    /// Parses `allowed_namespace_ids_json` into a vector of immutable GitLab namespace IDs.
    pub fn allowed_namespace_ids(&self) -> Vec<i64> {
        parse_i64_json_array(&self.allowed_namespace_ids_json)
    }
}

/// Raw PostgreSQL row from `gitlab_project_links`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GitLabProjectLinkRow {
    /// Linked `ephor` `Project` identifier (primary key).
    pub project_id: Uuid,
    /// Owning `gitlab_connections` identifier.
    pub connection_id: Uuid,
    /// Immutable numeric GitLab project ID.
    pub gitlab_project_id: i64,
    /// Current GitLab `path_with_namespace` (informational; never used as trust anchor).
    pub path_with_namespace: String,
    /// Optional per-project MR note override (`None` inherits `connection.mr_note_enabled_default`).
    pub mr_note_enabled: Option<bool>,
    /// When `true`, GitLab CI OIDC uploads are rejected unless `ref_protected == true`.
    pub require_protected_ref: bool,
    /// JSON array of additional GitLab numeric project IDs allowed as `source_project_id` on fork MRs.
    pub allowed_source_project_ids_json: Value,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

impl GitLabProjectLinkRow {
    /// Parses `allowed_source_project_ids_json` into a vector of allowed source project IDs.
    pub fn allowed_source_project_ids(&self) -> Vec<i64> {
        parse_i64_json_array(&self.allowed_source_project_ids_json)
    }
}

/// Public API representation of a `GitLabConnection` (never exposes decrypted secrets).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GitLabConnectionResponse {
    /// Unique connection identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Human-readable display name.
    pub display_name: String,
    /// Normalized base URL of the GitLab instance.
    pub base_url: String,
    /// Bot credential type.
    pub auth_kind: GitLabAuthKind,
    /// Whether an incoming webhook secret is configured on this connection.
    pub has_webhook_secret: bool,
    /// Whether a custom private PEM CA bundle is configured for this connection.
    pub has_extra_ca_pem: bool,
    /// Whether offline pinned JWKS JSON is configured for air-gapped OIDC verification.
    pub has_pinned_jwks: bool,
    /// Expected GitLab CI OIDC `iss` claim.
    pub oidc_issuer_url: String,
    /// Dedicated GitLab CI OIDC `aud` claim.
    pub oidc_audience: String,
    /// Whether opt-in CI auto-provisioning is enabled.
    pub auto_provision_enabled: bool,
    /// Optional list of immutable GitLab `namespace_id`s permitted for auto-provisioning.
    pub allowed_namespace_ids: Vec<i64>,
    /// Default setting for posting MR summary notes.
    pub mr_note_enabled_default: bool,
    /// Whether opt-in server-side scanning (`ScanJob`) is enabled on this connection.
    pub server_scan_enabled: bool,
    /// Relative incoming webhook path (`POST /api/v1/webhooks/gitlab/{id}`).
    pub webhook_path: String,
    /// Number of `ephor` projects currently linked to this GitLab connection.
    pub linked_projects_count: i64,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// API representation of a GitLab project linked to an Ephor project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GitLabProjectLinkResponse {
    /// Linked Ephor project identifier.
    pub project_id: Uuid,
    /// Linked Ephor project display name.
    pub project_name: String,
    /// Linked Ephor project slug.
    pub project_slug: String,
    /// Ephor project's default tracked branch.
    pub default_branch: String,
    /// Immutable GitLab project ID.
    pub gitlab_project_id: i64,
    /// Current GitLab namespace and project path.
    pub path_with_namespace: String,
    /// Browser URL of the linked repository on its configured GitLab instance.
    pub web_url: String,
    /// Optional per-project override; `null` inherits the connection default.
    pub mr_note_enabled: Option<bool>,
    /// Effective MR note setting after applying the connection default.
    pub effective_mr_note_enabled: bool,
}

/// Request payload for `POST /api/v1/organizations/{org}/integrations/gitlab`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Deserialize, ToSchema)]
pub struct CreateGitLabConnectionRequest {
    /// Human-readable display name (e.g. `"GitLab Self-Managed Prod"`).
    pub display_name: String,
    /// Base URL of the GitLab instance (defaults to `"https://gitlab.com"`).
    #[serde(default)]
    pub base_url: Option<String>,
    /// Bot credential kind (`project_token`, `group_token`, or `service_account`).
    pub auth_kind: GitLabAuthKind,
    /// Raw GitLab bot token (encrypted immediately with AEAD `AES-256-GCM`; never returned).
    pub access_token: String,
    /// Optional incoming webhook secret (supports Standard Webhooks signing secret or `X-Gitlab-Token`).
    #[serde(default)]
    pub webhook_secret: Option<String>,
    /// Optional custom PEM CA bundle for Self-Managed TLS verification.
    #[serde(default)]
    pub extra_ca_pem: Option<String>,
    /// Optional OIDC issuer URL (defaults to normalized `base_url`).
    #[serde(default)]
    pub oidc_issuer_url: Option<String>,
    /// Dedicated OIDC `aud` claim (defaults to server `public_base_url` if set, otherwise required).
    #[serde(default)]
    pub oidc_audience: Option<String>,
    /// Optional offline JWKS JSON (`{ "keys": [...] }`) for air-gapped OIDC verification.
    #[serde(default)]
    pub pinned_jwks_json: Option<Value>,
    /// Enable opt-in project auto-provisioning on first authorized GitLab CI OIDC push.
    #[serde(default)]
    pub auto_provision_enabled: bool,
    /// Optional list of approved immutable GitLab `namespace_id`s for auto-provisioning.
    #[serde(default)]
    pub allowed_namespace_ids: Vec<i64>,
    /// Default setting for posting MR notes on linked projects (defaults to `true`).
    #[serde(default = "default_true")]
    pub mr_note_enabled_default: bool,
    /// Opt-in flag enabling server-side scanning (`ScanJob`) for linked projects (defaults to `false`).
    #[serde(default)]
    pub server_scan_enabled: bool,
    /// When `true`, verifies live GitLab connectivity and token scope before saving.
    #[serde(default)]
    pub verify_connection: bool,
}

impl fmt::Debug for CreateGitLabConnectionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateGitLabConnectionRequest")
            .field("display_name", &self.display_name)
            .field("base_url", &self.base_url)
            .field("auth_kind", &self.auth_kind)
            .field("access_token", &"[REDACTED]")
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("has_extra_ca_pem", &self.extra_ca_pem.is_some())
            .field("oidc_issuer_url", &self.oidc_issuer_url)
            .field("oidc_audience", &self.oidc_audience)
            .field("has_pinned_jwks", &self.pinned_jwks_json.is_some())
            .field("auto_provision_enabled", &self.auto_provision_enabled)
            .field("allowed_namespace_ids", &self.allowed_namespace_ids)
            .field("mr_note_enabled_default", &self.mr_note_enabled_default)
            .field("server_scan_enabled", &self.server_scan_enabled)
            .field("verify_connection", &self.verify_connection)
            .finish()
    }
}

/// Request payload for `PUT /api/v1/organizations/{org}/integrations/gitlab/{id}`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Default, Deserialize, ToSchema)]
pub struct UpdateGitLabConnectionRequest {
    /// Updated display name.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Updated GitLab base URL.
    #[serde(default)]
    pub base_url: Option<String>,
    /// Updated bot credential kind.
    #[serde(default)]
    pub auth_kind: Option<GitLabAuthKind>,
    /// Optional rotated GitLab bot token (re-encrypted in place when provided).
    #[serde(default)]
    pub access_token: Option<String>,
    /// Optional rotated incoming webhook secret.
    #[serde(default)]
    pub webhook_secret: Option<String>,
    /// When `true`, removes the configured webhook secret.
    #[serde(default)]
    pub clear_webhook_secret: bool,
    /// Optional updated private PEM CA bundle.
    #[serde(default)]
    pub extra_ca_pem: Option<String>,
    /// When `true`, clears the custom private PEM CA bundle.
    #[serde(default)]
    pub clear_extra_ca_pem: bool,
    /// Updated OIDC issuer URL.
    #[serde(default)]
    pub oidc_issuer_url: Option<String>,
    /// Updated OIDC audience.
    #[serde(default)]
    pub oidc_audience: Option<String>,
    /// Updated offline pinned JWKS JSON.
    #[serde(default)]
    pub pinned_jwks_json: Option<Value>,
    /// When `true`, clears offline pinned JWKS JSON and reverts to live JWKS discovery.
    #[serde(default)]
    pub clear_pinned_jwks: bool,
    /// Updated opt-in CI auto-provisioning flag.
    #[serde(default)]
    pub auto_provision_enabled: Option<bool>,
    /// Updated list of approved immutable GitLab `namespace_id`s for auto-provisioning.
    #[serde(default)]
    pub allowed_namespace_ids: Option<Vec<i64>>,
    /// Updated default MR note toggle.
    #[serde(default)]
    pub mr_note_enabled_default: Option<bool>,
    /// Updated opt-in flag enabling server-side scanning (`ScanJob`) for linked projects.
    #[serde(default)]
    pub server_scan_enabled: Option<bool>,
    /// When `true`, verifies live GitLab connectivity and token scope before saving.
    #[serde(default)]
    pub verify_connection: bool,
}

impl fmt::Debug for UpdateGitLabConnectionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateGitLabConnectionRequest")
            .field("display_name", &self.display_name)
            .field("base_url", &self.base_url)
            .field("auth_kind", &self.auth_kind)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("clear_webhook_secret", &self.clear_webhook_secret)
            .field("has_extra_ca_pem", &self.extra_ca_pem.is_some())
            .field("clear_extra_ca_pem", &self.clear_extra_ca_pem)
            .field("oidc_issuer_url", &self.oidc_issuer_url)
            .field("oidc_audience", &self.oidc_audience)
            .field("has_pinned_jwks", &self.pinned_jwks_json.is_some())
            .field("clear_pinned_jwks", &self.clear_pinned_jwks)
            .field("auto_provision_enabled", &self.auto_provision_enabled)
            .field("allowed_namespace_ids", &self.allowed_namespace_ids)
            .field("mr_note_enabled_default", &self.mr_note_enabled_default)
            .field("server_scan_enabled", &self.server_scan_enabled)
            .field("verify_connection", &self.verify_connection)
            .finish()
    }
}

/// Remote GitLab project item returned by `GET /api/v1/organizations/{org}/integrations/gitlab/{id}/projects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GitLabBrowseProject {
    /// Immutable numeric GitLab project ID.
    pub gitlab_project_id: i64,
    /// Project display name in GitLab.
    pub name: String,
    /// Project path segment in GitLab.
    pub path: String,
    /// Full path with namespace (e.g. `"platform/payments-api"`).
    pub path_with_namespace: String,
    /// Default branch reported by GitLab (falls back to `"main"` if empty).
    pub default_branch: String,
    /// Optional web URL on the GitLab instance.
    pub web_url: Option<String>,
    /// Optional GitLab visibility (`private`, `internal`, `public`).
    pub visibility: Option<String>,
    /// Optional immutable numeric GitLab namespace ID.
    pub namespace_id: Option<i64>,
    /// `true` if this `gitlab_project_id` is already linked in `ephor Server`.
    pub already_imported: bool,
    /// Linked `ephor` project UUID when `already_imported == true`.
    pub linked_project_id: Option<Uuid>,
    /// Linked `ephor` project slug when `already_imported == true`.
    pub linked_project_slug: Option<String>,
}

/// Single project item in `POST /api/v1/organizations/{org}/integrations/gitlab/{id}/import`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ImportGitLabProjectItem {
    /// Immutable numeric GitLab project ID to import.
    pub gitlab_project_id: i64,
    /// Optional explicit `ephor` project slug (auto-derived from `path_with_namespace` when omitted).
    #[serde(default)]
    pub slug: Option<String>,
    /// Optional explicit display name (defaults to GitLab project `name`).
    #[serde(default)]
    pub name: Option<String>,
    /// Optional relative monorepo subpath.
    #[serde(default)]
    pub subpath: Option<String>,
    /// Optional per-project MR note override (`null` inherits connection default).
    #[serde(default)]
    pub mr_note_enabled: Option<bool>,
    /// Require `ref_protected == true` on GitLab CI OIDC uploads (default `false`).
    #[serde(default)]
    pub require_protected_ref: bool,
    /// Optional list of additional GitLab numeric project IDs permitted as `source_project_id`.
    #[serde(default)]
    pub allowed_source_project_ids: Vec<i64>,
}

/// Request body for `POST /api/v1/organizations/{org}/integrations/gitlab/{id}/import`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ImportGitLabProjectsRequest {
    /// One or more GitLab projects to import and link to immutable `gitlab_project_id`s.
    pub projects: Vec<ImportGitLabProjectItem>,
    /// When `true` and `server_scan_enabled = true` on this connection, enqueues an initial
    /// `ScanJob` (`trigger_kind = import`) on each imported project's default branch.
    #[serde(default)]
    pub trigger_initial_scan: bool,
}

/// Details of one imported GitLab project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ImportedGitLabProjectResponse {
    /// Created `ephor` project including its default `TrackedBranch`.
    pub project: ProjectResponse,
    /// Bound immutable GitLab project ID.
    pub gitlab_project_id: i64,
    /// Current GitLab `path_with_namespace`.
    pub path_with_namespace: String,
    /// Effective MR note setting (`None` inherits connection default).
    pub mr_note_enabled: Option<bool>,
    /// Whether protected ref is required for GitLab CI OIDC uploads.
    pub require_protected_ref: bool,
    /// Additional allowed `source_project_id`s for fork MRs.
    pub allowed_source_project_ids: Vec<i64>,
}

/// Response returned with `201 Created` by `POST /api/v1/organizations/{org}/integrations/gitlab/{id}/import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ImportGitLabProjectsResponse {
    /// Successfully imported and linked GitLab projects.
    pub imported: Vec<ImportedGitLabProjectResponse>,
    /// `ScanJob` UUIDs enqueued when `trigger_initial_scan = true` and `server_scan_enabled = true`.
    #[serde(default)]
    pub scan_job_ids: Vec<Uuid>,
}

/// Response returned by `POST /api/v1/webhooks/gitlab/{connection_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GitLabWebhookAckResponse {
    /// Always `true` when the webhook signature/token verified cleanly.
    pub received: bool,
    /// Verification mechanism used (`standard_webhooks` or `x_gitlab_token`).
    pub verification_mode: String,
    /// GitLab event type parsed from `X-Gitlab-Event` or JSON `object_kind`.
    pub event: String,
    /// Optional numeric GitLab project ID extracted from the event payload.
    pub gitlab_project_id: Option<i64>,
}

fn default_true() -> bool {
    true
}

/// Parses a JSON array of integers (tolerating stringified integers) into `Vec<i64>`.
pub fn parse_i64_json_array(value: &Value) -> Vec<i64> {
    let Some(arr) = value.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        })
        .collect()
}
