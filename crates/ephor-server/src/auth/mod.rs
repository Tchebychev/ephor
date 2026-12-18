//! Pluggable authentication boundary (`AuthProvider`), local Argon2id provider, and identity resolution.

pub mod ldap;
pub mod oidc;
pub mod password;
pub mod rate_limit;
pub mod session;
pub mod token;

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use thiserror::Error;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::error::{ServerError, ServerResult};

/// Supported authentication methods behind the [`AuthProvider`] boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    /// Local email + Argon2id password authentication.
    Local,
    /// `OpenID` Connect SSO provider (`#59`).
    Oidc,
    /// LDAP / Active Directory bind provider (`#60`).
    Ldap,
}

impl AuthMethod {
    /// Returns the canonical lowercase PostgreSQL string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Oidc => "oidc",
            Self::Ldap => "ldap",
        }
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "oidc" => Ok(Self::Oidc),
            "ldap" => Ok(Self::Ldap),
            other => Err(format!("unknown auth method '{other}'")),
        }
    }
}

/// Active authentication modes configured on this `ephor-server` instance.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuthModeStatus {
    /// Whether standard local email+password logins are permitted.
    pub local_auth_enabled: bool,
    /// Whether designated break-glass local accounts may log in when `local_auth_enabled` is false.
    pub break_glass_enabled: bool,
    /// Whether at least one OIDC SSO provider is configured and enabled (`#59`).
    pub oidc_enabled: bool,
    /// Whether LDAP/AD authentication is configured and enabled (`#60`).
    pub ldap_enabled: bool,
}

/// Persistent `users` record (internal — never serialized directly over HTTP because it holds `password_hash`).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserRecord {
    /// Unique user identifier.
    pub id: Uuid,
    /// Normalized lowercase email address.
    pub email: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Optional PHC-formatted `Argon2id` password hash (`None` for external SSO/LDAP users).
    pub password_hash: Option<String>,
    /// Whether the user account is active.
    pub is_active: bool,
    /// Whether the account is designated as a break-glass local administrator.
    pub is_break_glass: bool,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Public non-secret user summary returned in HTTP API responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct UserSummary {
    /// Unique user identifier.
    pub id: Uuid,
    /// Normalized lowercase email address.
    pub email: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Whether the account is active.
    pub is_active: bool,
    /// Whether the account is a break-glass local administrator.
    pub is_break_glass: bool,
}

impl From<UserRecord> for UserSummary {
    fn from(u: UserRecord) -> Self {
        Self {
            id: u.id,
            email: u.email,
            display_name: u.display_name,
            is_active: u.is_active,
            is_break_glass: u.is_break_glass,
        }
    }
}

/// Verified external or local identity returned by an [`AuthProvider`].
///
/// Anchored strictly on immutable `(provider_id, subject)` — NEVER silently merged by email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthIdentity {
    /// Authentication method (`local`, `oidc`, `ldap`).
    pub provider_type: AuthMethod,
    /// Stable provider identifier (`"local"`, OIDC provider ID, or LDAP config ID).
    pub provider_id: String,
    /// Immutable subject within `provider_id` (`sub`, `objectGUID`/`entryUUID`, or local user UUID).
    pub subject: String,
    /// Reported email address.
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Group claims for dynamic RBAC/team resync (`#59`/`#60`).
    pub groups: Vec<String>,
}

/// Credentials accepted by [`AuthProvider::authenticate`].
pub enum AuthCredentials {
    /// Local email + plaintext password.
    LocalPassword {
        /// User email address.
        email: String,
        /// Plaintext password.
        password: String,
    },
    /// LDAP username/email/sAMAccountName + plaintext password verified via LDAP user re-bind.
    LdapPassword {
        /// User-supplied directory identifier (escaped strictly via RFC 4515 before LDAP search).
        username: String,
        /// Plaintext user password (never persisted or logged).
        password: String,
    },
    /// Pre-verified external identity (from OIDC callback or LDAP re-bind).
    ExternalIdentity(AuthIdentity),
}

impl fmt::Debug for AuthCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalPassword { email, .. } => f
                .debug_struct("LocalPassword")
                .field("email", email)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::LdapPassword { username, .. } => f
                .debug_struct("LdapPassword")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::ExternalIdentity(id) => f.debug_tuple("ExternalIdentity").field(id).finish(),
        }
    }
}

/// Authentication failure modes returned by [`AuthProvider`] and [`resolve_or_provision_identity`].
#[derive(Debug, Error)]
pub enum AuthError {
    /// Unknown user or invalid password.
    #[error("invalid credentials")]
    InvalidCredentials,

    /// Authentication mode is disabled by server policy (e.g. `local_auth_enabled = false`).
    #[error("authentication method disabled: {0}")]
    MethodDisabled(String),

    /// Account exists but has been deactivated.
    #[error("user account is inactive")]
    InactiveUser,

    /// Distinct `(provider_id, subject)` attempted to claim an email already owned by another account.
    #[error("identity conflict: {0}")]
    IdentityConflict(String),

    /// Underlying database or cryptographic error.
    #[error("authentication backend error: {0}")]
    Internal(String),
}

/// Boxed async future returned by [`AuthProvider::authenticate`].
pub type AuthFuture<'a> = Pin<Box<dyn Future<Output = Result<UserSummary, AuthError>> + Send + 'a>>;

/// Pluggable authentication provider abstraction enabling `Local` (`#53`), `OIDC` (`#59`),
/// and `LDAP` (`#60`) to coexist cleanly behind a single contract.
pub trait AuthProvider: Send + Sync + fmt::Debug {
    /// Stable unique provider identifier (e.g. `"local"`).
    fn provider_id(&self) -> &str;

    /// Authentication mechanism implemented by this provider.
    fn method(&self) -> AuthMethod;

    /// Whether this provider is currently enabled.
    fn is_enabled(&self) -> bool;

    /// Authenticates `credentials` against this provider and returns the active [`UserSummary`].
    fn authenticate<'a>(&'a self, pool: &'a PgPool, credentials: AuthCredentials)
        -> AuthFuture<'a>;
}

/// Built-in local authentication provider (`email` + `Argon2id` password hash).
#[derive(Debug, Clone)]
pub struct LocalAuthProvider {
    /// Whether normal local accounts may authenticate.
    pub local_auth_enabled: bool,
    /// Whether break-glass accounts (`is_break_glass = true`) may authenticate when `local_auth_enabled = false`.
    pub break_glass_enabled: bool,
}

impl AuthProvider for LocalAuthProvider {
    fn provider_id(&self) -> &'static str {
        "local"
    }

    fn method(&self) -> AuthMethod {
        AuthMethod::Local
    }

    fn is_enabled(&self) -> bool {
        self.local_auth_enabled || self.break_glass_enabled
    }

    fn authenticate<'a>(
        &'a self,
        pool: &'a PgPool,
        credentials: AuthCredentials,
    ) -> AuthFuture<'a> {
        let local_enabled = self.local_auth_enabled;
        let break_glass_enabled = self.break_glass_enabled;

        Box::pin(async move {
            let AuthCredentials::LocalPassword { email, password } = credentials else {
                return Err(AuthError::InvalidCredentials);
            };

            if !local_enabled && !break_glass_enabled {
                return Err(AuthError::MethodDisabled(
                    "local authentication is disabled".to_string(),
                ));
            }

            let normalized_email = normalize_email(&email);
            if normalized_email.is_empty() || password.is_empty() {
                password::verify_dummy_password(&password).await;
                return Err(AuthError::InvalidCredentials);
            }

            let user: Option<UserRecord> = sqlx::query_as(
                "SELECT id, email, display_name, password_hash, is_active, is_break_glass, created_at, updated_at
                 FROM users
                 WHERE lower(email) = $1",
            )
            .bind(&normalized_email)
            .fetch_optional(pool)
            .await
            .map_err(|err| AuthError::Internal(err.to_string()))?;

            let Some(user) = user else {
                password::verify_dummy_password(&password).await;
                if !local_enabled {
                    return Err(AuthError::MethodDisabled(
                        "local authentication is disabled".to_string(),
                    ));
                }
                return Err(AuthError::InvalidCredentials);
            };

            if !(local_enabled || break_glass_enabled && user.is_break_glass) {
                password::verify_dummy_password(&password).await;
                return Err(AuthError::MethodDisabled(
                    "local authentication is disabled for non-break-glass accounts".to_string(),
                ));
            }

            let Some(ref stored_hash) = user.password_hash else {
                password::verify_dummy_password(&password).await;
                return Err(AuthError::InvalidCredentials);
            };

            let valid = password::verify_password(&password, stored_hash)
                .await
                .map_err(|err| AuthError::Internal(err.to_string()))?;

            if !valid {
                return Err(AuthError::InvalidCredentials);
            }

            if !user.is_active {
                return Err(AuthError::InactiveUser);
            }

            Ok(UserSummary::from(user))
        })
    }
}

/// Normalizes an email address (`trim` + ASCII lowercase).
pub fn normalize_email(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Resolves an external or local identity anchored strictly on `(provider_id, subject)`.
///
/// Guarantees **zero silent email auto-merge**: if `(provider_id, subject)` is not yet linked
/// and another account already owns the same normalized email, returns
/// [`AuthError::IdentityConflict`] instead of linking accounts implicitly.
pub async fn resolve_or_provision_identity(
    pool: &PgPool,
    identity: &AuthIdentity,
) -> Result<UserSummary, AuthError> {
    let provider_id = identity.provider_id.trim();
    let subject = identity.subject.trim();
    let email = normalize_email(&identity.email);
    let display_name = if identity.display_name.trim().is_empty() {
        email.clone()
    } else {
        identity.display_name.trim().to_string()
    };

    if provider_id.is_empty() || subject.is_empty() || email.is_empty() {
        return Err(AuthError::Internal(
            "identity provider_id, subject, and email must be non-empty".to_string(),
        ));
    }

    let mut tx = pool
        .begin()
        .await
        .map_err(|err| AuthError::Internal(err.to_string()))?;

    let existing: Option<UserRecord> = sqlx::query_as(
        "SELECT u.id, u.email, u.display_name, u.password_hash, u.is_active, u.is_break_glass, u.created_at, u.updated_at
         FROM user_identities ui
         JOIN users u ON u.id = ui.user_id
         WHERE ui.provider_id = $1 AND ui.subject = $2",
    )
    .bind(provider_id)
    .bind(subject)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|err| AuthError::Internal(err.to_string()))?;

    if let Some(user) = existing {
        tx.commit()
            .await
            .map_err(|err| AuthError::Internal(err.to_string()))?;
        if !user.is_active {
            return Err(AuthError::InactiveUser);
        }
        return Ok(UserSummary::from(user));
    }

    // Refuse silent email auto-merge across providers (anti-account-takeover invariant).
    let email_owner: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM users WHERE lower(email) = $1")
            .bind(&email)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| AuthError::Internal(err.to_string()))?;

    if email_owner.is_some() {
        return Err(AuthError::IdentityConflict(format!(
            "email '{email}' is already registered under a different identity provider; silent email auto-merge is prohibited"
        )));
    }

    let created: UserRecord = sqlx::query_as(
        "INSERT INTO users (email, display_name, password_hash, is_active, is_break_glass)
         VALUES ($1, $2, NULL, TRUE, FALSE)
         RETURNING id, email, display_name, password_hash, is_active, is_break_glass, created_at, updated_at",
    )
    .bind(&email)
    .bind(&display_name)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| AuthError::Internal(err.to_string()))?;

    sqlx::query(
        "INSERT INTO user_identities (user_id, provider_type, provider_id, subject)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(created.id)
    .bind(identity.provider_type.as_str())
    .bind(provider_id)
    .bind(subject)
    .execute(&mut *tx)
    .await
    .map_err(|err| AuthError::Internal(err.to_string()))?;

    tx.commit()
        .await
        .map_err(|err| AuthError::Internal(err.to_string()))?;

    Ok(UserSummary::from(created))
}

/// Idempotently creates the configured bootstrap `Admin` user (Argon2id hash + `local` identity +
/// `admin` role on `default_org_id`). Safe under concurrent startup across multiple pods; never
/// overwrites an existing user's password hash on subsequent restarts.
pub async fn bootstrap_admin_user(
    pool: &PgPool,
    default_org_id: Uuid,
    email: &str,
    plain_password: &str,
    display_name: &str,
    is_break_glass: bool,
) -> ServerResult<UserSummary> {
    let normalized_email = normalize_email(email);
    if normalized_email.is_empty() || !normalized_email.contains('@') {
        return Err(ServerError::Config(
            "bootstrap admin email must be a valid email address".to_string(),
        ));
    }

    let clean_name = if display_name.trim().is_empty() {
        "Bootstrap Admin".to_string()
    } else {
        display_name.trim().to_string()
    };

    // Fast path: if already created, do not pay Argon2id cost or overwrite password.
    let existing: Option<UserSummary> = sqlx::query_as(
        "SELECT id, email, display_name, is_active, is_break_glass
         FROM users
         WHERE lower(email) = $1",
    )
    .bind(&normalized_email)
    .fetch_optional(pool)
    .await?;

    let (user, created_now) = if let Some(u) = existing {
        (u, false)
    } else {
        let password_hash = password::hash_password(plain_password).await?;
        let inserted: Option<UserSummary> = sqlx::query_as(
            "INSERT INTO users (email, display_name, password_hash, is_active, is_break_glass)
             VALUES ($1, $2, $3, TRUE, $4)
             ON CONFLICT (email) DO NOTHING
             RETURNING id, email, display_name, is_active, is_break_glass",
        )
        .bind(&normalized_email)
        .bind(&clean_name)
        .bind(&password_hash)
        .bind(is_break_glass)
        .fetch_optional(pool)
        .await?;

        if let Some(u) = inserted {
            (u, true)
        } else {
            let fetched: UserSummary = sqlx::query_as(
                "SELECT id, email, display_name, is_active, is_break_glass
                 FROM users
                 WHERE lower(email) = $1",
            )
            .bind(&normalized_email)
            .fetch_one(pool)
            .await?;
            (fetched, false)
        }
    };

    sqlx::query(
        "INSERT INTO user_identities (user_id, provider_type, provider_id, subject)
         VALUES ($1, 'local', 'local', $2)
         ON CONFLICT (provider_id, subject) DO NOTHING",
    )
    .bind(user.id)
    .bind(user.id.to_string())
    .execute(pool)
    .await?;

    sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id, role)
         VALUES ($1, $2, 'admin')
         ON CONFLICT (organization_id, user_id) DO NOTHING",
    )
    .bind(default_org_id)
    .bind(user.id)
    .execute(pool)
    .await?;

    if created_now {
        let target_id = user.id.to_string();
        let _ = audit::record_event(
            pool,
            AuditEvent {
                organization_id: default_org_id,
                actor_user_id: Some(user.id),
                actor_label: "system:bootstrap",
                action: "user.bootstrapped",
                target_type: "user",
                target_id: Some(&target_id),
                metadata: json!({
                    "email": user.email,
                    "is_break_glass": user.is_break_glass,
                }),
            },
        )
        .await;
    }

    Ok(user)
}
