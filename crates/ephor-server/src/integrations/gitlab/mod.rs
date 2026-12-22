//! GitLab (`gitlab.com` & Self-Managed CE/EE) integration module:
//! - Encrypted bot credentials (`PrAT`, `GrAT`, and Free `Service Accounts`) over [`crate::net::OutboundHttpClient`]
//! - Incoming webhook verification (Standard Webhooks `HMAC-SHA256` + constant-time `X-Gitlab-Token`)
//! - GitLab CI `id_tokens` keyless `RS256` OIDC validation with immutable `project_id`, `source_project_id`,
//!   `ref_protected`, JWKS caching / offline pinning, and PostgreSQL `jti` anti-replay
//! - Asynchronous MR feedback (`gitlab_mr_feedback` job): Commit Status with `pipeline_id` & `409 Conflict`
//!   retry, plus 1 idempotent MR Note with strict anti-quick-actions sanitization.

pub mod client;
pub mod feedback;
pub mod models;
pub mod oidc;
pub mod sanitize;
pub mod webhook;

/// Encrypted secret `purpose` used for GitLab bot API tokens (`PRIVATE-TOKEN`).
pub const SECRET_PURPOSE_GITLAB_TOKEN: &str = "gitlab_api_token";

/// Encrypted secret `purpose` used for GitLab incoming webhook verification tokens/secrets.
pub const SECRET_PURPOSE_GITLAB_WEBHOOK: &str = "gitlab_webhook_secret";

/// Default GitLab `SaaS` base URL.
pub const DEFAULT_GITLAB_BASE_URL: &str = "https://gitlab.com";

/// Invisible HTML marker inserted into upserted GitLab MR summary notes.
pub const GITLAB_MR_NOTE_MARKER: &str = "<!-- ephor:mr-summary:v1 -->";
