//! Pure-Rust LDAP / Active Directory authentication provider (`ldap3 0.12` + `rustls`/`ring`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchOptions};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use url::Url;
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth::{
    resolve_or_provision_identity, AuthCredentials, AuthError, AuthFuture, AuthIdentity,
    AuthMethod, AuthProvider, UserSummary,
};
use crate::crypto::{load_encrypted_secret, KeyRing};
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::net::ensure_rustls_crypto_provider;
use crate::rbac::RbacRole;

/// Canonical `encrypted_secrets.purpose` for LDAP service bind passwords.
pub const LDAP_BIND_PASSWORD_PURPOSE: &str = "ldap_bind_password";

/// Default RFC 4515 search filter template matching `uid`, `sAMAccountName`, or `mail`.
pub const DEFAULT_USER_FILTER_TEMPLATE: &str =
    "(|(uid={username})(sAMAccountName={username})(mail={username}))";

/// Default immutable UID attribute (`objectGUID` with automatic `entryUUID` fallback).
pub const DEFAULT_UID_ATTRIBUTE: &str = "objectGUID";

/// Default email attribute.
pub const DEFAULT_EMAIL_ATTRIBUTE: &str = "mail";

/// Default display name attribute.
pub const DEFAULT_DISPLAY_NAME_ATTRIBUTE: &str = "displayName";

/// Default user group membership attribute.
pub const DEFAULT_GROUP_ATTRIBUTE: &str = "memberOf";

/// Default secondary group search filter when `group_base_dn` is configured.
pub const DEFAULT_GROUP_FILTER: &str = "(|(member={dn})(uniqueMember={dn})(memberUid={username}))";

/// Default TCP/TLS connection timeout for LDAP operations.
pub const DEFAULT_LDAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Transport encryption policy for an LDAP provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LdapTlsMode {
    /// Implicit TLS (`ldaps://`, default and strongly recommended).
    #[default]
    Ldaps,
    /// RFC 4511 `StartTLS` upgrade over `ldap://` before any bind or credentials are sent.
    Starttls,
    /// Explicit development opt-in permitting unencrypted `ldap://` without `StartTLS`.
    InsecureDevOnly,
}

impl LdapTlsMode {
    /// Returns the canonical PostgreSQL string value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ldaps => "ldaps",
            Self::Starttls => "starttls",
            Self::InsecureDevOnly => "insecure_dev_only",
        }
    }
}

impl fmt::Display for LdapTlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LdapTlsMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ldaps" => Ok(Self::Ldaps),
            "starttls" => Ok(Self::Starttls),
            "insecure_dev_only" => Ok(Self::InsecureDevOnly),
            other => Err(format!(
                "invalid LDAP tls_mode '{other}' (expected 'ldaps', 'starttls', or 'insecure_dev_only')"
            )),
        }
    }
}

/// Mapping rule translating an LDAP group (DN or CN) to an `ephor` `Team` and/or `Organization` role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LdapGroupMapping {
    /// LDAP group DN (e.g. `CN=AppSec,OU=Groups,DC=corp,DC=local`) or short CN (e.g. `appsec`).
    pub ldap_group: String,
    /// Optional `Team` slug inside the provider's `Organization`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_slug: Option<String>,
    /// Optional `Organization`-level RBAC role granted to members of this LDAP group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_role: Option<RbacRole>,
}

/// Persistent `ldap_providers` database record (internal; holds `bind_password_secret_id`).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LdapProviderRecord {
    /// Unique LDAP provider identifier.
    pub id: Uuid,
    /// Owning `Organization` identifier.
    pub organization_id: Uuid,
    /// Globally unique URL-safe provider slug used in `/api/v1/auth/ldap/{slug}/login`.
    pub slug: String,
    /// Human-readable display name shown on the login form and admin console.
    pub display_name: String,
    /// Directory endpoint URL (`ldaps://...` or `ldap://...`).
    pub url: String,
    /// Persisted TLS mode string (`ldaps`, `starttls`, `insecure_dev_only`).
    pub tls_mode: String,
    /// Optional custom PEM CA certificate bundle trusted by `rustls`.
    pub ca_cert_pem: Option<String>,
    /// Service account Distinguished Name used for user lookup searches.
    pub bind_dn: String,
    /// Foreign key referencing `encrypted_secrets(id)` holding the AEAD-encrypted bind password.
    pub bind_password_secret_id: Uuid,
    /// Base DN for user searches.
    pub user_base_dn: String,
    /// RFC 4515 filter template containing `{username}`.
    pub user_filter_template: String,
    /// Primary immutable UID attribute (`objectGUID` or `entryUUID`).
    pub uid_attribute: String,
    /// User email attribute (`mail` by default).
    pub email_attribute: String,
    /// User display name attribute (`displayName` by default).
    pub display_name_attribute: String,
    /// Group membership attribute on the user entry (`memberOf` by default).
    pub group_attribute: String,
    /// Optional base DN for secondary group searches (`groupOfNames`/`posixGroup`).
    pub group_base_dn: Option<String>,
    /// Optional RFC 4515 filter template for secondary group searches (`{dn}` / `{username}`).
    pub group_filter: Option<String>,
    /// Serialized `Vec<LdapGroupMapping>` rules.
    pub group_mappings_json: Value,
    /// Whether this provider accepts logins and appears on the login screen.
    pub enabled: bool,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

impl LdapProviderRecord {
    /// Parses the persisted `tls_mode` column.
    pub fn parsed_tls_mode(&self) -> ApiResult<LdapTlsMode> {
        LdapTlsMode::from_str(&self.tls_mode).map_err(ApiError::internal)
    }

    /// Parses the persisted `group_mappings_json` column.
    pub fn parsed_group_mappings(&self) -> ApiResult<Vec<LdapGroupMapping>> {
        serde_json::from_value(self.group_mappings_json.clone()).map_err(ApiError::internal)
    }

    /// Converts this internal DB record into a safe Admin API response DTO (never leaks secrets).
    pub fn into_response(self) -> ApiResult<LdapProviderResponse> {
        let tls_mode = self.parsed_tls_mode()?;
        let group_mappings = self.parsed_group_mappings()?;
        let has_ca_cert_pem = self
            .ca_cert_pem
            .as_deref()
            .is_some_and(|pem| !pem.trim().is_empty());

        Ok(LdapProviderResponse {
            id: self.id,
            organization_id: self.organization_id,
            slug: self.slug,
            display_name: self.display_name,
            url: self.url,
            tls_mode,
            ca_cert_pem: self.ca_cert_pem,
            has_ca_cert_pem,
            bind_dn: self.bind_dn,
            has_bind_password: true,
            user_base_dn: self.user_base_dn,
            user_filter_template: self.user_filter_template,
            uid_attribute: self.uid_attribute,
            email_attribute: self.email_attribute,
            display_name_attribute: self.display_name_attribute,
            group_attribute: self.group_attribute,
            group_base_dn: self.group_base_dn,
            group_filter: self.group_filter,
            group_mappings,
            enabled: self.enabled,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// Safe Admin API representation of an LDAP provider (never contains bind password or ciphertext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LdapProviderResponse {
    /// Unique provider identifier.
    pub id: Uuid,
    /// Owning `Organization` identifier.
    pub organization_id: Uuid,
    /// Unique URL-safe provider slug.
    pub slug: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Directory endpoint URL (`ldaps://...` or `ldap://...`).
    pub url: String,
    /// Enforced TLS transport mode (`ldaps`, `starttls`, or `insecure_dev_only`).
    pub tls_mode: LdapTlsMode,
    /// Optional custom PEM CA certificate bundle (public X.509 certificates only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_cert_pem: Option<String>,
    /// Whether a custom PEM CA certificate bundle is configured.
    pub has_ca_cert_pem: bool,
    /// Service account bind DN.
    pub bind_dn: String,
    /// Always `true` once stored; actual bind password is AEAD-encrypted and never returned.
    pub has_bind_password: bool,
    /// Base DN for user lookup searches.
    pub user_base_dn: String,
    /// RFC 4515 filter template containing `{username}`.
    pub user_filter_template: String,
    /// Primary immutable UID attribute (`objectGUID` or `entryUUID`).
    pub uid_attribute: String,
    /// Email attribute name.
    pub email_attribute: String,
    /// Display name attribute name.
    pub display_name_attribute: String,
    /// Group membership attribute on user entries.
    pub group_attribute: String,
    /// Optional base DN for secondary group searches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_base_dn: Option<String>,
    /// Optional filter template for secondary group searches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_filter: Option<String>,
    /// Dynamic LDAP group -> `Team` / `Organization` role mapping rules.
    pub group_mappings: Vec<LdapGroupMapping>,
    /// Whether logins via this provider are enabled.
    pub enabled: bool,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Public, non-sensitive summary of an enabled LDAP provider exposed on the login screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct PublicLdapProvider {
    /// Unique provider slug used in `POST /api/v1/auth/ldap/{slug}/login`.
    pub slug: String,
    /// Human-readable display name shown on the login form.
    pub display_name: String,
    /// Owning `Organization` slug.
    pub organization_slug: String,
}

/// Response payload returned by `POST /api/v1/organizations/{org}/auth/ldap/{id}/test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LdapTestConnectionResponse {
    /// Whether TLS handshake, service bind, and base DN probe succeeded.
    pub ok: bool,
    /// Safe diagnostic message (never includes passwords or secrets).
    pub message: String,
    /// End-to-end connection test latency in milliseconds.
    pub latency_ms: u64,
    /// Effective transport security mode verified during the test.
    pub tls_mode: LdapTlsMode,
}

/// Validates LDAP URL syntax and enforces encrypted transport policy (`ldaps` or `starttls` by default).
pub fn validate_ldap_url_and_tls(raw_url: &str, tls_mode: LdapTlsMode) -> ApiResult<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request("LDAP url must not be empty"));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|err| ApiError::bad_request(format!("invalid LDAP url: {err}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::bad_request(
            "LDAP url must not contain embedded credentials; use bind_dn and bind_password",
        ));
    }

    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ApiError::bad_request("LDAP url must include a hostname or IP address"))?;

    match (parsed.scheme(), tls_mode) {
        ("ldaps", LdapTlsMode::Ldaps)
        | ("ldap", LdapTlsMode::Starttls | LdapTlsMode::InsecureDevOnly) => {}
        ("ldap", LdapTlsMode::Ldaps) => {
            return Err(ApiError::bad_request(
                "plaintext 'ldap://' URL is rejected when tls_mode is 'ldaps'; use 'ldaps://', set tls_mode='starttls', or opt in explicitly with tls_mode='insecure_dev_only'",
            ));
        }
        ("ldaps", LdapTlsMode::Starttls) => {
            return Err(ApiError::bad_request(
                "tls_mode 'starttls' requires an 'ldap://' URL; use tls_mode='ldaps' for 'ldaps://'",
            ));
        }
        ("ldaps", LdapTlsMode::InsecureDevOnly) => {
            return Err(ApiError::bad_request(
                "tls_mode 'insecure_dev_only' is only valid with 'ldap://' URLs; use tls_mode='ldaps' for 'ldaps://'",
            ));
        }
        (scheme, _) => {
            return Err(ApiError::bad_request(format!(
                "unsupported LDAP URL scheme '{scheme}'; expected 'ldaps://' or 'ldap://'"
            )));
        }
    }

    // Reconstruct canonical authority URL without accidental path/query junk.
    let canonical = match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };
    Ok(canonical)
}

/// Validates an RFC 4515 user filter template containing `{username}` with balanced parentheses.
pub fn validate_user_filter_template(raw: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request(
            "user_filter_template must not be empty",
        ));
    }
    if !trimmed.contains("{username}") {
        return Err(ApiError::bad_request(
            "user_filter_template must contain the '{username}' placeholder",
        ));
    }
    validate_balanced_filter(trimmed, "user_filter_template")?;
    Ok(trimmed.to_string())
}

/// Validates an optional secondary group search filter containing `{dn}` or `{username}`.
pub fn validate_group_filter_template(raw: Option<&str>) -> ApiResult<Option<String>> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !val.contains("{dn}") && !val.contains("{username}") {
        return Err(ApiError::bad_request(
            "group_filter must contain '{dn}' and/or '{username}' placeholder",
        ));
    }
    validate_balanced_filter(val, "group_filter")?;
    Ok(Some(val.to_string()))
}

fn validate_balanced_filter(filter: &str, field_name: &str) -> ApiResult<()> {
    if !filter.starts_with('(') || !filter.ends_with(')') {
        return Err(ApiError::bad_request(format!(
            "{field_name} must be an RFC 4515 filter enclosed in parentheses"
        )));
    }
    let mut depth: i32 = 0;
    for ch in filter.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return Err(ApiError::bad_request(format!(
                        "{field_name} has unbalanced parentheses"
                    )));
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(ApiError::bad_request(format!(
            "{field_name} has unbalanced parentheses"
        )));
    }
    Ok(())
}

/// Validates and normalizes `LdapGroupMapping` rules.
pub fn validate_group_mappings(mappings: &[LdapGroupMapping]) -> ApiResult<Vec<LdapGroupMapping>> {
    let mut normalized = Vec::with_capacity(mappings.len());
    for rule in mappings {
        let ldap_group = rule.ldap_group.trim().to_string();
        if ldap_group.is_empty() {
            return Err(ApiError::bad_request(
                "each group mapping must have a non-empty ldap_group",
            ));
        }
        let team_slug = match rule
            .team_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(slug) => Some(db::normalize_slug(slug, "group_mappings.team_slug")?),
            None => None,
        };
        if team_slug.is_none() && rule.organization_role.is_none() {
            return Err(ApiError::bad_request(format!(
                "group mapping for '{ldap_group}' must specify team_slug and/or organization_role"
            )));
        }
        normalized.push(LdapGroupMapping {
            ldap_group,
            team_slug,
            organization_role: rule.organization_role,
        });
    }
    Ok(normalized)
}

/// Parses and validates an optional custom PEM CA certificate bundle.
pub fn validate_ca_cert_pem(raw: Option<&str>) -> ApiResult<Option<String>> {
    let Some(pem) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let certs = parse_pem_certificates(pem)?;
    if certs.is_empty() {
        return Err(ApiError::bad_request(
            "ca_cert_pem did not contain any valid PEM X.509 certificates",
        ));
    }
    Ok(Some(pem.to_string()))
}

fn parse_pem_certificates(pem: &str) -> ApiResult<Vec<CertificateDer<'static>>> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = item.map_err(|err| {
            ApiError::bad_request(format!("invalid PEM certificate in ca_cert_pem: {err}"))
        })?;
        certs.push(cert);
    }
    Ok(certs)
}

/// Builds a strict `rustls::ClientConfig` (`ring` provider) trusting optional per-provider private
/// CA certs alongside system root certificates. Never disables certificate verification.
pub fn build_rustls_client_config(ca_cert_pem: Option<&str>) -> ApiResult<Arc<ClientConfig>> {
    build_rustls_client_config_with_extra_ca(ca_cert_pem, None, &[])
}

/// Builds a strict `rustls::ClientConfig` (`ring` provider) trusting optional per-provider
/// `ca_cert_pem`, global `EPHOR_EXTRA_CA_CERTS` (`extra_ca_certs_path` / `extra_ca_certs_pem`),
/// and system root certificates. Never disables certificate verification.
pub fn build_rustls_client_config_with_extra_ca(
    ca_cert_pem: Option<&str>,
    extra_ca_certs_path: Option<&Path>,
    extra_ca_certs_pem: &[Vec<u8>],
) -> ApiResult<Arc<ClientConfig>> {
    ensure_rustls_crypto_provider();
    let mut root_store = RootCertStore::empty();

    if let Some(pem) = ca_cert_pem.map(str::trim).filter(|s| !s.is_empty()) {
        let custom_certs = parse_pem_certificates(pem)?;
        if custom_certs.is_empty() {
            return Err(ApiError::bad_request(
                "ca_cert_pem did not contain any valid PEM X.509 certificates",
            ));
        }
        let (added, _ignored) = root_store.add_parsable_certificates(custom_certs);
        if added == 0 {
            return Err(ApiError::bad_request(
                "no parseable X.509 certificates found in ca_cert_pem",
            ));
        }
    }

    if let Some(path) = extra_ca_certs_path {
        let pem = std::fs::read_to_string(path).map_err(|err| {
            ApiError::internal(format!(
                "failed to read global extra CA bundle '{}': {err}",
                path.display()
            ))
        })?;
        let extra_certs = parse_pem_certificates(&pem).map_err(|err| {
            ApiError::internal(format!(
                "invalid PEM certificate in global extra CA bundle '{}': {}",
                path.display(),
                err.message
            ))
        })?;
        if extra_certs.is_empty() {
            return Err(ApiError::internal(format!(
                "global extra CA bundle '{}' contained no valid PEM certificates",
                path.display()
            )));
        }
        let (added, _ignored) = root_store.add_parsable_certificates(extra_certs);
        if added == 0 {
            return Err(ApiError::internal(format!(
                "no parseable X.509 certificates found in global extra CA bundle '{}'",
                path.display()
            )));
        }
    }

    for (idx, pem_bytes) in extra_ca_certs_pem.iter().enumerate() {
        let pem = std::str::from_utf8(pem_bytes).map_err(|err| {
            ApiError::internal(format!(
                "in-memory extra CA bundle #{idx} is not valid UTF-8 PEM: {err}"
            ))
        })?;
        let extra_certs = parse_pem_certificates(pem).map_err(|err| {
            ApiError::internal(format!(
                "invalid PEM certificate in in-memory extra CA bundle #{idx}: {}",
                err.message
            ))
        })?;
        let (added, _ignored) = root_store.add_parsable_certificates(extra_certs);
        if added == 0 {
            return Err(ApiError::internal(format!(
                "no parseable X.509 certificates found in in-memory extra CA bundle #{idx}"
            )));
        }
    }

    // Also include native OS trust anchors when present (safe no-op on air-gapped scratch images).
    let native = rustls_native_certs::load_native_certs();
    let _ = root_store.add_parsable_certificates(native.certs);

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| {
            ApiError::internal(format!("failed to configure rustls TLS versions: {err}"))
        })?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Applies strict RFC 4515 filter escaping (`ldap3::ldap_escape`) to a user-supplied literal.
pub fn escape_ldap_filter_value(raw: &str) -> String {
    ldap3::ldap_escape(raw).into_owned()
}

/// Renders an RFC 4515 user search filter by substituting `{username}` with its RFC 4515 escaped value.
pub fn render_user_filter(template: &str, username: &str) -> String {
    let escaped = escape_ldap_filter_value(username);
    template.replace("{username}", &escaped)
}

/// Renders an RFC 4515 group search filter substituting `{dn}` and `{username}` with RFC 4515 escaped values.
pub fn render_group_filter(template: &str, user_dn: &str, username: &str) -> String {
    let escaped_dn = escape_ldap_filter_value(user_dn);
    let escaped_user = escape_ldap_filter_value(username);
    template
        .replace("{dn}", &escaped_dn)
        .replace("{username}", &escaped_user)
}

/// Validates a non-empty LDAP attribute name (ASCII alphanumeric, `-`, `;`, `.`).
pub fn validate_attribute_name(raw: &str, field_name: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ApiError::bad_request(format!(
            "{field_name} must be 1..=128 characters"
        )));
    }
    let valid = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b';'));
    if !valid {
        return Err(ApiError::bad_request(format!(
            "{field_name} contains invalid LDAP attribute characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validates a non-empty LDAP Distinguished Name string.
pub fn validate_non_empty_dn(raw: &str, field_name: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(ApiError::bad_request(format!(
            "{field_name} must be 1..=512 characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Pure-Rust LDAP / Active Directory [`AuthProvider`] backed by `ldap3 0.12` + `rustls`/`ring`.
#[derive(Clone)]
pub struct LdapAuthProvider {
    record: LdapProviderRecord,
    stable_provider_id: String,
    keyring: Arc<KeyRing>,
    extra_ca_certs_path: Option<PathBuf>,
    extra_ca_certs_pem: Vec<Vec<u8>>,
}

impl fmt::Debug for LdapAuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapAuthProvider")
            .field("provider_id", &self.stable_provider_id)
            .field("slug", &self.record.slug)
            .field("url", &self.record.url)
            .field("tls_mode", &self.record.tls_mode)
            .field("enabled", &self.record.enabled)
            .field("extra_ca_certs_path", &self.extra_ca_certs_path)
            .field("extra_ca_certs_pem_count", &self.extra_ca_certs_pem.len())
            .field("keyring", &self.keyring)
            .finish()
    }
}

impl LdapAuthProvider {
    /// Creates an [`LdapAuthProvider`] bound to a persisted [`LdapProviderRecord`] and AEAD [`KeyRing`].
    pub fn new(record: LdapProviderRecord, keyring: Arc<KeyRing>) -> Self {
        let stable_provider_id = format!("ldap:{}", record.id);
        Self {
            record,
            stable_provider_id,
            keyring,
            extra_ca_certs_path: None,
            extra_ca_certs_pem: Vec::new(),
        }
    }

    /// Attaches global `EPHOR_EXTRA_CA_CERTS` private CA bundle configuration for LDAPS / `StartTLS`.
    #[must_use]
    pub fn with_extra_ca(
        mut self,
        extra_ca_certs_path: Option<PathBuf>,
        extra_ca_certs_pem: Vec<Vec<u8>>,
    ) -> Self {
        self.extra_ca_certs_path = extra_ca_certs_path;
        self.extra_ca_certs_pem = extra_ca_certs_pem;
        self
    }

    /// Authenticates `username` + `password` against the configured LDAP directory using
    /// service bind -> RFC 4515 escaped DN search -> user re-bind, returning both the resolved
    /// `ephor` [`UserSummary`] and the extracted [`AuthIdentity`] (including group memberships).
    pub async fn authenticate_with_identity(
        &self,
        pool: &PgPool,
        username: &str,
        password: Zeroizing<String>,
    ) -> Result<(UserSummary, AuthIdentity), AuthError> {
        if !self.record.enabled {
            return Err(AuthError::MethodDisabled(format!(
                "LDAP provider '{}' is disabled",
                self.record.slug
            )));
        }

        let identity = authenticate_ldap_directory(
            pool,
            &self.record,
            &self.keyring,
            self.extra_ca_certs_path.as_deref(),
            &self.extra_ca_certs_pem,
            username,
            password,
        )
        .await?;
        let user = resolve_or_provision_identity(pool, &identity).await?;
        sync_ldap_group_memberships(pool, &self.record, user.id, &identity.groups)
            .await
            .map_err(|err| AuthError::Internal(err.message))?;
        Ok((user, identity))
    }
}

impl AuthProvider for LdapAuthProvider {
    fn provider_id(&self) -> &str {
        &self.stable_provider_id
    }

    fn method(&self) -> AuthMethod {
        AuthMethod::Ldap
    }

    fn is_enabled(&self) -> bool {
        self.record.enabled
    }

    fn authenticate<'a>(
        &'a self,
        pool: &'a PgPool,
        credentials: AuthCredentials,
    ) -> AuthFuture<'a> {
        Box::pin(async move {
            match credentials {
                AuthCredentials::LdapPassword { username, password } => {
                    let (user, _identity) = self
                        .authenticate_with_identity(pool, &username, Zeroizing::new(password))
                        .await?;
                    Ok(user)
                }
                AuthCredentials::ExternalIdentity(identity) => {
                    resolve_or_provision_identity(pool, &identity).await
                }
                AuthCredentials::LocalPassword { .. } => Err(AuthError::InvalidCredentials),
            }
        })
    }
}

/// Tests live connectivity, TLS verification (`LDAPS`/`StartTLS`), service bind, and base DN
/// reachability for an LDAP provider without exposing any secrets.
pub async fn test_ldap_connection(
    pool: &PgPool,
    record: &LdapProviderRecord,
    keyring: &KeyRing,
) -> ApiResult<LdapTestConnectionResponse> {
    test_ldap_connection_with_extra_ca(pool, record, keyring, None, &[]).await
}

/// Input parameters for live pre-save or saved LDAP connectivity verification.
pub struct LdapConnectionTestParams<'a> {
    /// Directory URL (`ldaps://...` or `ldap://...`).
    pub url: &'a str,
    /// Enforced TLS mode (`ldaps`, `starttls`, or `insecure_dev_only`).
    pub tls_mode: LdapTlsMode,
    /// Optional per-provider custom PEM CA certificate bundle.
    pub ca_cert_pem: Option<&'a str>,
    /// Service account bind DN.
    pub bind_dn: &'a str,
    /// Service account bind password (zeroized on drop).
    pub bind_password: Zeroizing<String>,
    /// User search base DN probed via a bounded `Scope::Base` search.
    pub user_base_dn: &'a str,
    /// Optional global CA bundle file path (`EPHOR_EXTRA_CA_CERTS`).
    pub extra_ca_certs_path: Option<&'a Path>,
    /// Optional global in-memory CA PEM bundles.
    pub extra_ca_certs_pem: &'a [Vec<u8>],
}

impl fmt::Debug for LdapConnectionTestParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapConnectionTestParams")
            .field("url", &self.url)
            .field("tls_mode", &self.tls_mode)
            .field("has_ca_cert_pem", &self.ca_cert_pem.is_some())
            .field("bind_dn", &self.bind_dn)
            .field("bind_password", &"[REDACTED]")
            .field("user_base_dn", &self.user_base_dn)
            .finish()
    }
}

/// Tests live connectivity, TLS verification (`LDAPS`/`StartTLS`), service bind, and base DN
/// reachability from unsaved or loaded parameters without writing to PostgreSQL.
pub async fn test_ldap_connection_params(
    params: LdapConnectionTestParams<'_>,
) -> LdapTestConnectionResponse {
    let tls_mode = params.tls_mode;
    let started = Instant::now();

    let result = async {
        let mut ldap = connect_and_service_bind_params(
            params.url,
            tls_mode,
            params.ca_cert_pem,
            params.bind_dn,
            params.bind_password,
            params.extra_ca_certs_path,
            params.extra_ca_certs_pem,
        )
        .await?;
        let probe = ldap
            .with_search_options(SearchOptions::new().sizelimit(1).timelimit(5))
            .search(
                params.user_base_dn,
                Scope::Base,
                "(objectClass=*)",
                vec!["dn"],
            )
            .await
            .map_err(|err| format!("base DN probe failed: {err}"))?;
        let _ = ldap.unbind().await;
        if !matches!(probe.1.rc, 0 | 4 | 32) {
            return Err(format!(
                "base DN search returned LDAP result code {}",
                probe.1.rc
            ));
        }
        Ok::<String, String>(format!(
            "Connected via {} and service bind succeeded",
            tls_mode.as_str()
        ))
    }
    .await;

    #[allow(clippy::cast_possible_truncation)]
    let latency_ms = started.elapsed().as_millis() as u64;

    match result {
        Ok(message) => LdapTestConnectionResponse {
            ok: true,
            message,
            latency_ms,
            tls_mode,
        },
        Err(message) => LdapTestConnectionResponse {
            ok: false,
            message,
            latency_ms,
            tls_mode,
        },
    }
}

/// Tests live connectivity, TLS verification (`LDAPS`/`StartTLS`) including global
/// `EPHOR_EXTRA_CA_CERTS`, service bind, and base DN reachability for an LDAP provider.
pub async fn test_ldap_connection_with_extra_ca(
    pool: &PgPool,
    record: &LdapProviderRecord,
    keyring: &KeyRing,
    extra_ca_certs_path: Option<&Path>,
    extra_ca_certs_pem: &[Vec<u8>],
) -> ApiResult<LdapTestConnectionResponse> {
    let tls_mode = record.parsed_tls_mode()?;
    let secret_bytes = match load_encrypted_secret(
        pool,
        keyring,
        record.organization_id,
        LDAP_BIND_PASSWORD_PURPOSE,
        record.bind_password_secret_id,
    )
    .await
    {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Ok(LdapTestConnectionResponse {
                ok: false,
                message: "LDAP service bind password secret not found".to_string(),
                latency_ms: 0,
                tls_mode,
            });
        }
        Err(err) => {
            return Ok(LdapTestConnectionResponse {
                ok: false,
                message: format!("failed to decrypt LDAP service bind password: {err}"),
                latency_ms: 0,
                tls_mode,
            });
        }
    };
    let bind_password = match String::from_utf8(secret_bytes.to_vec()) {
        Ok(pwd) => Zeroizing::new(pwd),
        Err(_) => {
            return Ok(LdapTestConnectionResponse {
                ok: false,
                message: "stored LDAP bind password is not valid UTF-8".to_string(),
                latency_ms: 0,
                tls_mode,
            });
        }
    };

    Ok(test_ldap_connection_params(LdapConnectionTestParams {
        url: &record.url,
        tls_mode,
        ca_cert_pem: record.ca_cert_pem.as_deref(),
        bind_dn: &record.bind_dn,
        bind_password,
        user_base_dn: &record.user_base_dn,
        extra_ca_certs_path,
        extra_ca_certs_pem,
    })
    .await)
}

async fn connect_and_service_bind(
    pool: &PgPool,
    record: &LdapProviderRecord,
    keyring: &KeyRing,
    extra_ca_certs_path: Option<&Path>,
    extra_ca_certs_pem: &[Vec<u8>],
) -> Result<Ldap, String> {
    let tls_mode = record.parsed_tls_mode().map_err(|err| err.message)?;
    let secret_bytes = load_encrypted_secret(
        pool,
        keyring,
        record.organization_id,
        LDAP_BIND_PASSWORD_PURPOSE,
        record.bind_password_secret_id,
    )
    .await
    .map_err(|err| format!("failed to decrypt LDAP service bind password: {err}"))?
    .ok_or_else(|| "LDAP service bind password secret not found".to_string())?;

    let bind_password = Zeroizing::new(
        String::from_utf8(secret_bytes.to_vec())
            .map_err(|_| "stored LDAP bind password is not valid UTF-8".to_string())?,
    );

    connect_and_service_bind_params(
        &record.url,
        tls_mode,
        record.ca_cert_pem.as_deref(),
        &record.bind_dn,
        bind_password,
        extra_ca_certs_path,
        extra_ca_certs_pem,
    )
    .await
}

async fn connect_and_service_bind_params(
    raw_url: &str,
    tls_mode: LdapTlsMode,
    ca_cert_pem: Option<&str>,
    bind_dn: &str,
    bind_password: Zeroizing<String>,
    extra_ca_certs_path: Option<&Path>,
    extra_ca_certs_pem: &[Vec<u8>],
) -> Result<Ldap, String> {
    let url = validate_ldap_url_and_tls(raw_url, tls_mode).map_err(|err| err.message)?;

    let mut settings = LdapConnSettings::new().set_conn_timeout(DEFAULT_LDAP_CONNECT_TIMEOUT);
    match tls_mode {
        LdapTlsMode::Ldaps => {
            let tls_cfg = build_rustls_client_config_with_extra_ca(
                ca_cert_pem,
                extra_ca_certs_path,
                extra_ca_certs_pem,
            )
            .map_err(|err| err.message)?;
            settings = settings.set_config(tls_cfg);
        }
        LdapTlsMode::Starttls => {
            let tls_cfg = build_rustls_client_config_with_extra_ca(
                ca_cert_pem,
                extra_ca_certs_path,
                extra_ca_certs_pem,
            )
            .map_err(|err| err.message)?;
            settings = settings.set_starttls(true).set_config(tls_cfg);
        }
        LdapTlsMode::InsecureDevOnly => {
            // Plaintext ldap:// explicitly opted in for local development only.
        }
    }

    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
        .await
        .map_err(|err| format!("LDAP connection / TLS handshake failed: {err}"))?;
    ldap3::drive!(conn);

    let bind_res = ldap
        .simple_bind(bind_dn, &bind_password)
        .await
        .map_err(|err| format!("LDAP service bind request failed: {err}"))?;
    drop(bind_password);

    if bind_res.rc != 0 {
        let _ = ldap.unbind().await;
        return Err(format!(
            "LDAP service bind rejected with result code {}",
            bind_res.rc
        ));
    }

    Ok(ldap)
}

async fn authenticate_ldap_directory(
    pool: &PgPool,
    record: &LdapProviderRecord,
    keyring: &KeyRing,
    extra_ca_certs_path: Option<&Path>,
    extra_ca_certs_pem: &[Vec<u8>],
    raw_username: &str,
    user_password: Zeroizing<String>,
) -> Result<AuthIdentity, AuthError> {
    let username = raw_username.trim();
    // Reject empty credentials upfront to prevent RFC 4513 anonymous-bind bypass.
    if username.is_empty() || user_password.is_empty() {
        return Err(AuthError::InvalidCredentials);
    }

    let mut ldap = connect_and_service_bind(
        pool,
        record,
        keyring,
        extra_ca_certs_path,
        extra_ca_certs_pem,
    )
    .await
    .map_err(AuthError::Internal)?;

    let entry = search_unique_ldap_user_entry(&mut ldap, record, username).await?;

    let mut groups = extract_string_attr_values(&entry, &record.group_attribute);
    fetch_secondary_groups(&mut ldap, record, &entry.dn, username, &mut groups).await;

    // Re-bind with discovered user DN + user-supplied password; NEVER persist or log password.
    let rebind = ldap
        .simple_bind(&entry.dn, &user_password)
        .await
        .map_err(|err| AuthError::Internal(format!("LDAP user bind failed: {err}")))?;
    drop(user_password);
    let _ = ldap.unbind().await;

    if rebind.rc != 0 {
        return Err(AuthError::InvalidCredentials);
    }

    let subject = extract_immutable_uid(&entry, &record.uid_attribute).ok_or_else(|| {
        AuthError::Internal(format!(
            "LDAP user entry is missing immutable UID attribute '{}' (and objectGUID/entryUUID fallback)",
            record.uid_attribute
        ))
    })?;

    let email = extract_first_string_attr(&entry, &record.email_attribute)
        .filter(|e| e.contains('@'))
        .ok_or_else(|| {
            AuthError::Internal(format!(
                "LDAP user entry is missing valid email attribute '{}'",
                record.email_attribute
            ))
        })?;

    let display_name = extract_first_string_attr(&entry, &record.display_name_attribute)
        .or_else(|| extract_first_string_attr(&entry, "cn"))
        .unwrap_or_else(|| email.clone());

    Ok(AuthIdentity {
        provider_type: AuthMethod::Ldap,
        provider_id: format!("ldap:{}", record.id),
        subject,
        email,
        display_name,
        groups,
    })
}

async fn search_unique_ldap_user_entry(
    ldap: &mut Ldap,
    record: &LdapProviderRecord,
    username: &str,
) -> Result<SearchEntry, AuthError> {
    // Strictly escape user-supplied identifier per RFC 4515 before inserting into search filter.
    let filter = render_user_filter(&record.user_filter_template, username);
    let mut requested_attrs: Vec<String> = vec![
        record.uid_attribute.clone(),
        "objectGUID".to_string(),
        "entryUUID".to_string(),
        record.email_attribute.clone(),
        record.display_name_attribute.clone(),
        record.group_attribute.clone(),
        "cn".to_string(),
        "uid".to_string(),
        "sAMAccountName".to_string(),
    ];
    requested_attrs.sort_unstable();
    requested_attrs.dedup();
    let attr_refs: Vec<&str> = requested_attrs.iter().map(String::as_str).collect();

    let search_res = match ldap
        .with_search_options(SearchOptions::new().sizelimit(2).timelimit(10))
        .search(&record.user_base_dn, Scope::Subtree, &filter, attr_refs)
        .await
    {
        Ok(res) => res,
        Err(err) => {
            let _ = ldap.unbind().await;
            return Err(AuthError::Internal(format!(
                "LDAP user search failed: {err}"
            )));
        }
    };

    // RFC 4511 result code 4 (`sizeLimitExceeded`) with `sizelimit(2)` means >2 entries matched
    // (ambiguous login), which must reject as invalid credentials rather than HTTP 500.
    if search_res.1.rc == 4 {
        let _ = ldap.unbind().await;
        return Err(AuthError::InvalidCredentials);
    }

    let (entries, _ldap_result) = match search_res.success() {
        Ok(res) => res,
        Err(err) => {
            let _ = ldap.unbind().await;
            return Err(AuthError::Internal(format!(
                "LDAP user search error: {err}"
            )));
        }
    };

    // Require exactly one matching entry (0 = unknown user, >1 = ambiguous match).
    let mut iter = entries.into_iter();
    let (Some(single_entry), None) = (iter.next(), iter.next()) else {
        let _ = ldap.unbind().await;
        return Err(AuthError::InvalidCredentials);
    };

    let entry = SearchEntry::construct(single_entry);
    if entry.dn.trim().is_empty() {
        let _ = ldap.unbind().await;
        return Err(AuthError::InvalidCredentials);
    }
    Ok(entry)
}

async fn fetch_secondary_groups(
    ldap: &mut Ldap,
    record: &LdapProviderRecord,
    user_dn: &str,
    username: &str,
    groups: &mut Vec<String>,
) {
    let Some(group_base_dn) = record
        .group_base_dn
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return;
    };

    let group_filter_tpl = record
        .group_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_GROUP_FILTER);
    let group_filter = render_group_filter(group_filter_tpl, user_dn, username);

    if let Ok(group_res) = ldap
        .with_search_options(SearchOptions::new().timelimit(10))
        .search(group_base_dn, Scope::Subtree, &group_filter, vec!["cn"])
        .await
    {
        if let Ok((group_entries, _)) = group_res.success() {
            for raw_group in group_entries {
                let ge = SearchEntry::construct(raw_group);
                if !ge.dn.trim().is_empty() {
                    groups.push(ge.dn);
                }
            }
        }
    }
}

fn extract_immutable_uid(entry: &SearchEntry, primary_attr: &str) -> Option<String> {
    let mut candidates = vec![primary_attr];
    if !primary_attr.eq_ignore_ascii_case("objectGUID") {
        candidates.push("objectGUID");
    }
    if !primary_attr.eq_ignore_ascii_case("entryUUID") {
        candidates.push("entryUUID");
    }

    for attr in candidates {
        if let Some(bytes) = extract_first_binary_attr(entry, attr) {
            if !bytes.is_empty() {
                return Some(normalize_uid_bytes(attr, bytes));
            }
        }
        if let Some(val) = extract_first_string_attr(entry, attr) {
            if !val.is_empty() {
                return Some(normalize_uid_string(attr, &val));
            }
        }
    }
    None
}

fn normalize_uid_bytes(attr: &str, bytes: &[u8]) -> String {
    if bytes.len() == 16 {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(bytes);
        let uuid = if attr.eq_ignore_ascii_case("objectGUID") {
            Uuid::from_bytes_le(arr)
        } else {
            Uuid::from_bytes(arr)
        };
        return uuid.hyphenated().to_string();
    }
    hex::encode(bytes)
}

fn normalize_uid_string(attr: &str, raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        return uuid.hyphenated().to_string();
    }
    // Active Directory objectGUID can occasionally contain 16 bytes that happen to be valid UTF-8.
    if attr.eq_ignore_ascii_case("objectGUID") && raw.len() == 16 {
        return normalize_uid_bytes(attr, raw.as_bytes());
    }
    trimmed.to_string()
}

fn extract_first_binary_attr<'a>(entry: &'a SearchEntry, attr_name: &str) -> Option<&'a [u8]> {
    entry
        .bin_attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(attr_name))
        .and_then(|(_, vals)| vals.first())
        .map(Vec::as_slice)
}

fn extract_first_string_attr(entry: &SearchEntry, attr_name: &str) -> Option<String> {
    entry
        .attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(attr_name))
        .and_then(|(_, vals)| vals.first())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_string_attr_values(entry: &SearchEntry, attr_name: &str) -> Vec<String> {
    entry
        .attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(attr_name))
        .map(|(_, vals)| {
            vals.iter()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

struct GroupMappingTargets {
    desired_team_slugs: HashSet<String>,
    mapped_team_slugs: HashSet<String>,
    desired_org_role: Option<RbacRole>,
    has_any_org_role_mapping: bool,
}

fn compute_group_mapping_targets(
    mappings: &[LdapGroupMapping],
    user_groups: &[String],
) -> GroupMappingTargets {
    let mut desired_team_slugs: HashSet<String> = HashSet::new();
    let mut mapped_team_slugs: HashSet<String> = HashSet::new();
    let mut desired_org_role: Option<RbacRole> = None;
    let mut has_any_org_role_mapping = false;

    for rule in mappings {
        if let Some(ref team_slug) = rule.team_slug {
            mapped_team_slugs.insert(team_slug.clone());
        }
        if rule.organization_role.is_some() {
            has_any_org_role_mapping = true;
        }
        if !user_groups
            .iter()
            .any(|ug| ldap_group_matches(&rule.ldap_group, ug))
        {
            continue;
        }
        if let Some(ref team_slug) = rule.team_slug {
            desired_team_slugs.insert(team_slug.clone());
        }
        if let Some(role) = rule.organization_role {
            desired_org_role = Some(desired_org_role.map_or(role, |cur| cur.max(role)));
        }
    }

    GroupMappingTargets {
        desired_team_slugs,
        mapped_team_slugs,
        desired_org_role,
        has_any_org_role_mapping,
    }
}

/// Synchronizes a user's `Team` memberships and `Organization`-level RBAC role inside
/// `record.organization_id` from their current LDAP group list (`memberOf` + optional
/// `group_base_dn` search). Grants matched rules AND revokes/downgrades previously granted
/// memberships when removed from LDAP groups.
pub async fn sync_ldap_group_memberships(
    pool: &PgPool,
    record: &LdapProviderRecord,
    user_id: Uuid,
    user_groups: &[String],
) -> ApiResult<()> {
    let mappings = record.parsed_group_mappings()?;
    let targets = compute_group_mapping_targets(&mappings, user_groups);

    let mut tx = pool.begin().await?;

    let org_teams: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, slug FROM teams WHERE organization_id = $1")
            .bind(record.organization_id)
            .fetch_all(&mut *tx)
            .await?;
    let slug_to_team_id: HashMap<String, Uuid> =
        org_teams.into_iter().map(|(id, slug)| (slug, id)).collect();

    let desired_team_ids: HashSet<Uuid> = targets
        .desired_team_slugs
        .iter()
        .filter_map(|slug| slug_to_team_id.get(slug).copied())
        .collect();

    let mut managed_team_ids: HashSet<Uuid> = targets
        .mapped_team_slugs
        .iter()
        .filter_map(|slug| slug_to_team_id.get(slug).copied())
        .collect();

    let previously_synced_teams: Vec<Uuid> = sqlx::query_scalar(
        "SELECT team_id
         FROM ldap_synced_team_memberships
         WHERE provider_id = $1 AND user_id = $2",
    )
    .bind(record.id)
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?;
    managed_team_ids.extend(previously_synced_teams);

    for &team_id in &desired_team_ids {
        sqlx::query(
            "INSERT INTO team_members (team_id, user_id)
             VALUES ($1, $2)
             ON CONFLICT (team_id, user_id) DO NOTHING",
        )
        .bind(team_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO ldap_synced_team_memberships (provider_id, user_id, team_id, synced_at)
             VALUES ($1, $2, $3, now())
             ON CONFLICT (provider_id, user_id, team_id)
             DO UPDATE SET synced_at = now()",
        )
        .bind(record.id)
        .bind(user_id)
        .bind(team_id)
        .execute(&mut *tx)
        .await?;
    }

    for team_id in managed_team_ids.difference(&desired_team_ids) {
        sqlx::query("DELETE FROM team_members WHERE team_id = $1 AND user_id = $2")
            .bind(team_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            "DELETE FROM ldap_synced_team_memberships
             WHERE provider_id = $1 AND user_id = $2 AND team_id = $3",
        )
        .bind(record.id)
        .bind(user_id)
        .bind(team_id)
        .execute(&mut *tx)
        .await?;
    }

    sync_ldap_org_role_tx(
        &mut tx,
        record.id,
        record.organization_id,
        user_id,
        targets.desired_org_role,
        targets.has_any_org_role_mapping,
    )
    .await?;

    tx.commit().await?;
    Ok(())
}

async fn sync_ldap_org_role_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    provider_id: Uuid,
    organization_id: Uuid,
    user_id: Uuid,
    desired_org_role: Option<RbacRole>,
    has_any_org_role_mapping: bool,
) -> ApiResult<()> {
    let had_synced_org_role: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM ldap_synced_org_roles
            WHERE provider_id = $1 AND user_id = $2 AND organization_id = $3
        )",
    )
    .bind(provider_id)
    .bind(user_id)
    .bind(organization_id)
    .fetch_one(&mut **tx)
    .await?;

    if let Some(role) = desired_org_role {
        sqlx::query(
            "INSERT INTO organization_members (organization_id, user_id, role)
             VALUES ($1, $2, $3)
             ON CONFLICT (organization_id, user_id)
             DO UPDATE SET role = EXCLUDED.role, updated_at = now()",
        )
        .bind(organization_id)
        .bind(user_id)
        .bind(role.as_str())
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            "INSERT INTO ldap_synced_org_roles (provider_id, user_id, organization_id, synced_at)
             VALUES ($1, $2, $3, now())
             ON CONFLICT (provider_id, user_id, organization_id)
             DO UPDATE SET synced_at = now()",
        )
        .bind(provider_id)
        .bind(user_id)
        .bind(organization_id)
        .execute(&mut **tx)
        .await?;
    } else if had_synced_org_role || has_any_org_role_mapping {
        sqlx::query(
            "DELETE FROM organization_members
             WHERE organization_id = $1 AND user_id = $2",
        )
        .bind(organization_id)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            "DELETE FROM ldap_synced_org_roles
             WHERE provider_id = $1 AND user_id = $2 AND organization_id = $3",
        )
        .bind(provider_id)
        .bind(user_id)
        .bind(organization_id)
        .execute(&mut **tx)
        .await?;
    }

    Ok(())
}

fn normalize_dn_key(raw: &str) -> String {
    raw.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(",")
        .to_ascii_lowercase()
}

fn extract_first_rdn_value(dn: &str) -> Option<String> {
    let first = dn.split(',').next()?.trim();
    let (_attr, val) = first.split_once('=')?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

fn ldap_group_matches(rule_group: &str, user_group: &str) -> bool {
    let rule_norm = normalize_dn_key(rule_group);
    let user_norm = normalize_dn_key(user_group);
    if rule_norm.is_empty() || user_norm.is_empty() {
        return false;
    }
    if rule_norm == user_norm {
        return true;
    }
    if !rule_norm.contains('=') {
        if let Some(rdn_val) = extract_first_rdn_value(user_group) {
            return rdn_val == rule_norm;
        }
    }
    false
}
