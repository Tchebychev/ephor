//! `OpenID` Connect (OIDC) SSO provider models, validation, bounded JWKS/discovery cache,
//! PKCE `S256` state encryption, `AuthProvider` implementation, and dynamic group resync.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey,
    CoreJsonWebKeySet, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
    CoreProviderMetadata, CoreRevocableToken, CoreRevocationErrorResponse,
    CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::{
    AsyncHttpClient, ClaimsVerificationError, Client, ClientId, EmptyExtraTokenFields,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpRequest, HttpResponse, IdToken,
    IdTokenClaims, IdTokenFields, IdTokenVerifier, IssuerUrl, Nonce, SignatureVerificationError,
    StandardErrorResponse, StandardTokenResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth::{
    resolve_or_provision_identity, AuthCredentials, AuthError, AuthFuture, AuthMethod, AuthProvider,
};
use crate::crypto::{EncryptedBlob, KeyRing, NONCE_LEN};
use crate::db;
use crate::error::{ApiError, ApiResult, ServerError, ServerResult};
use crate::net::{OutboundHttpClient, OutboundHttpError};
use crate::rbac::RbacRole;

/// `encrypted_secrets.purpose` value for AEAD-encrypted OIDC `client_secret` entries.
pub const OIDC_CLIENT_SECRET_PURPOSE: &str = "oidc_client_secret";

/// Default space-separated OIDC scopes requested at authorization time.
pub const DEFAULT_OIDC_SCOPES: &str = "openid profile email groups";

/// Default ID token claim name containing `IdP` group memberships.
pub const DEFAULT_GROUPS_CLAIM: &str = "groups";

/// Default in-memory TTL for cached OIDC discovery documents (15 minutes).
pub const DEFAULT_DISCOVERY_CACHE_TTL: Duration = Duration::from_mins(15);

/// Default in-memory TTL for cached OIDC JWKS key sets (10 minutes).
pub const DEFAULT_JWKS_CACHE_TTL: Duration = Duration::from_mins(10);

/// Default minimum cooldown between forced JWKS re-fetches triggered by an unknown `kid`.
pub const DEFAULT_JWKS_MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum number of provider entries held in the bounded discovery/JWKS caches.
pub const MAX_OIDC_CACHE_ENTRIES: usize = 128;

/// Lifetime of a single-use `oidc_auth_states` PKCE/state/nonce row (10 minutes).
pub const OIDC_AUTH_STATE_TTL: Duration = Duration::from_mins(10);

/// Declarative mapping rule translating an `IdP` group claim entry into an `ephor` `Team`
/// membership and/or `Organization`-level RBAC role on every SSO login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GroupMappingRule {
    /// Exact `IdP` group identifier present in the configured `groups_claim`.
    pub idp_group: String,
    /// Optional `Team` slug inside the provider's `Organization`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_slug: Option<String>,
    /// Optional `Organization`-level RBAC role granted to matching users.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_role: Option<RbacRole>,
}

/// Persistent `oidc_providers` row loaded from PostgreSQL.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct OidcProviderRow {
    /// Unique provider identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Globally unique URL-safe slug (`/api/v1/auth/oidc/{slug}/login`).
    pub slug: String,
    /// Human-readable provider display name shown on the Login screen.
    pub display_name: String,
    /// Canonical OIDC issuer URL (e.g. `https://idp.example.com`).
    pub issuer_url: String,
    /// Registered OAuth2/OIDC `client_id`.
    pub client_id: String,
    /// Optional foreign key into `encrypted_secrets` storing the AEAD-encrypted `client_secret`.
    pub client_secret_secret_id: Option<Uuid>,
    /// Space-separated OIDC scopes (always includes `openid`).
    pub scopes: String,
    /// Claim path carrying group memberships (e.g. `groups` or `realm_access.roles`).
    pub groups_claim: String,
    /// Optional pinned public JWKS JSON for air-gapped networks (zero runtime JWKS HTTP fetch).
    pub pinned_jwks_json: Option<Value>,
    /// Declarative `GroupMappingRule` JSON array.
    pub group_mappings_json: Value,
    /// Whether this provider is active for SSO logins.
    pub enabled: bool,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Public admin representation of an OIDC provider (NEVER includes `client_secret`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OidcProviderResponse {
    /// Unique provider identifier.
    pub id: Uuid,
    /// Owning organization identifier.
    pub organization_id: Uuid,
    /// Globally unique URL-safe slug.
    pub slug: String,
    /// Human-readable display name.
    pub display_name: String,
    /// OIDC issuer URL.
    pub issuer_url: String,
    /// OAuth2/OIDC `client_id`.
    pub client_id: String,
    /// Whether an AEAD-encrypted `client_secret` is stored (`false` for public PKCE clients).
    pub has_client_secret: bool,
    /// Requested OIDC scopes.
    pub scopes: Vec<String>,
    /// Claim name or dot-path containing `IdP` groups.
    pub groups_claim: String,
    /// Whether offline pinned JWKS mode is active (zero runtime `/jwks` HTTP fetch).
    pub pinned_jwks_enabled: bool,
    /// Optional pinned public JWKS JSON document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_jwks_json: Option<Value>,
    /// Declarative `IdP` group -> `Team` / `Organization` role mapping rules.
    pub group_mappings: Vec<GroupMappingRule>,
    /// Whether this provider is currently enabled.
    pub enabled: bool,
    /// Relative OIDC redirect callback path to register with the `IdP`.
    pub callback_path: String,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

impl OidcProviderRow {
    /// Parses `group_mappings_json` into typed [`GroupMappingRule`] entries.
    pub fn parsed_group_mappings(&self) -> ApiResult<Vec<GroupMappingRule>> {
        serde_json::from_value(self.group_mappings_json.clone())
            .map_err(|err| ApiError::internal(format!("corrupt oidc group_mappings_json: {err}")))
    }

    /// Converts this database row into a safe [`OidcProviderResponse`] without exposing secrets.
    pub fn into_response(self) -> ApiResult<OidcProviderResponse> {
        let group_mappings = self.parsed_group_mappings()?;
        let scopes = parse_scopes_string(&self.scopes);
        let callback_path = format!("/api/v1/auth/oidc/{}/callback", self.slug);
        Ok(OidcProviderResponse {
            id: self.id,
            organization_id: self.organization_id,
            slug: self.slug,
            display_name: self.display_name,
            issuer_url: self.issuer_url,
            client_id: self.client_id,
            has_client_secret: self.client_secret_secret_id.is_some(),
            scopes,
            groups_claim: self.groups_claim,
            pinned_jwks_enabled: self.pinned_jwks_json.is_some(),
            pinned_jwks_json: self.pinned_jwks_json,
            group_mappings,
            enabled: self.enabled,
            callback_path,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// Public unauthenticated SSO provider descriptor returned by `GET /api/v1/auth/providers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PublicAuthProvider {
    /// URL-safe provider slug.
    pub slug: String,
    /// Human-readable display name shown on the Login button.
    pub display_name: String,
    /// Authentication method (`oidc`).
    pub provider_type: AuthMethod,
    /// Owning organization slug.
    pub organization_slug: String,
    /// Relative login initiation URL (`/api/v1/auth/oidc/{slug}/login`).
    pub login_url: String,
}

/// Splits a space-separated OIDC scope string into deduplicated scope names.
pub fn parse_scopes_string(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for s in raw.split_whitespace() {
        if !out.iter().any(|existing| existing == s) {
            out.push(s.to_string());
        }
    }
    out
}

/// Validates and normalizes requested OIDC scopes, guaranteeing `"openid"` is always first.
pub fn normalize_scopes(raw: Option<Vec<String>>) -> ApiResult<String> {
    let Some(items) = raw else {
        return Ok(DEFAULT_OIDC_SCOPES.to_string());
    };

    let mut normalized = Vec::new();
    for item in items {
        for part in item.split_whitespace() {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.len() > 128
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
            {
                return Err(ApiError::bad_request(format!(
                    "invalid OIDC scope '{trimmed}'"
                )));
            }
            if !normalized.iter().any(|existing| existing == trimmed) {
                normalized.push(trimmed.to_string());
            }
        }
    }

    if normalized.is_empty() {
        return Ok(DEFAULT_OIDC_SCOPES.to_string());
    }
    if !normalized.iter().any(|s| s == "openid") {
        normalized.insert(0, "openid".to_string());
    }
    Ok(normalized.join(" "))
}

/// Validates and normalizes the `groups_claim` setting (defaults to `"groups"`).
pub fn normalize_groups_claim(raw: Option<&str>) -> ApiResult<String> {
    let Some(val) = raw else {
        return Ok(DEFAULT_GROUPS_CLAIM.to_string());
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_GROUPS_CLAIM.to_string());
    }
    if trimmed.len() > 128
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
    {
        return Err(ApiError::bad_request(
            "groups_claim must be a valid 1..=128 char claim name or dot-separated path",
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates and normalizes declarative [`GroupMappingRule`] entries.
pub fn validate_group_mappings(rules: &[GroupMappingRule]) -> ApiResult<Vec<GroupMappingRule>> {
    if rules.len() > 256 {
        return Err(ApiError::bad_request(
            "group_mappings may contain at most 256 rules",
        ));
    }

    let mut validated = Vec::with_capacity(rules.len());
    for rule in rules {
        let idp_group = rule.idp_group.trim().to_string();
        if idp_group.is_empty() || idp_group.len() > 256 {
            return Err(ApiError::bad_request(
                "each group mapping rule requires a non-empty idp_group (1..=256 characters)",
            ));
        }

        let team_slug = match rule.team_slug.as_deref().map(str::trim) {
            Some("") | None => None,
            Some(slug) => Some(db::normalize_slug(slug, "group mapping team_slug")?),
        };

        if team_slug.is_none() && rule.org_role.is_none() {
            return Err(ApiError::bad_request(format!(
                "group mapping for '{idp_group}' must specify at least team_slug or org_role"
            )));
        }

        validated.push(GroupMappingRule {
            idp_group,
            team_slug,
            org_role: rule.org_role,
        });
    }

    Ok(validated)
}

/// Validates that a raw JWKS JSON document contains a non-empty `keys` array of JSON objects
/// with ZERO private or symmetric JWK secret fields (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`).
///
/// Shared across OIDC SSO, GitHub Actions OIDC, and GitLab CI OIDC so private key material is
/// never persisted in plaintext PostgreSQL `pinned_jwks_json` columns.
pub fn ensure_public_jwks_json(value: &Value) -> Result<(), String> {
    const FORBIDDEN_SECRET_FIELDS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

    let Some(keys) = value.get("keys").and_then(Value::as_array) else {
        return Err(
            "pinned_jwks_json must be a JSON object containing a non-empty 'keys' array"
                .to_string(),
        );
    };
    if keys.is_empty() {
        return Err(
            "pinned_jwks_json 'keys' array must contain at least one public JWK".to_string(),
        );
    }

    for key in keys {
        let Some(obj) = key.as_object() else {
            return Err("each entry in pinned_jwks_json.keys must be a JSON object".to_string());
        };
        for forbidden in FORBIDDEN_SECRET_FIELDS {
            if obj.get(forbidden).is_some_and(|v| !v.is_null()) {
                return Err(format!(
                    "pinned_jwks_json must contain ONLY public keys (rejected secret JWK field '{forbidden}')"
                ));
            }
        }
    }

    Ok(())
}

/// Validates a pinned public JWKS JSON document for offline air-gapped ID token verification.
///
/// Explicitly rejects any JWK containing private or symmetric secret fields (`d`, `p`, `q`, `dp`,
/// `dq`, `qi`, `oth`, `k`) so private key material is never stored in `pinned_jwks_json`.
pub fn validate_pinned_jwks(value: &Value) -> ApiResult<CoreJsonWebKeySet> {
    ensure_public_jwks_json(value).map_err(ApiError::bad_request)?;

    let jwks: CoreJsonWebKeySet = serde_json::from_value(value.clone()).map_err(|err| {
        ApiError::bad_request(format!("invalid pinned_jwks_json JWKS document: {err}"))
    })?;

    if jwks.keys().is_empty() {
        return Err(ApiError::bad_request(
            "pinned_jwks_json must contain at least one valid public signing JWK",
        ));
    }

    Ok(jwks)
}

/// Checks whether at least one OIDC provider is enabled in PostgreSQL.
pub async fn has_enabled_oidc_provider(pool: &PgPool) -> ApiResult<bool> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM oidc_providers WHERE enabled = TRUE)")
            .fetch_one(pool)
            .await?;
    Ok(exists)
}

/// Bounded in-memory cache for OIDC Discovery metadata and JWKS key sets with
/// rate-limited forced re-fetch on unknown `kid`.
#[derive(Debug)]
pub struct OidcCache {
    min_forced_refresh_interval: Duration,
    max_entries: usize,
    inner: Mutex<OidcCacheInner>,
}

#[derive(Debug, Default)]
struct OidcCacheInner {
    discovery: HashMap<Uuid, CachedDiscovery>,
    jwks: HashMap<Uuid, CachedJwks>,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedDiscovery {
    pub metadata: CoreProviderMetadata,
    pub fetched_at: Instant,
    pub expires_at: Instant,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedJwks {
    pub jwks: CoreJsonWebKeySet,
    pub fetched_at: Instant,
    pub expires_at: Instant,
    pub last_forced_refresh_at: Option<Instant>,
}

impl Default for OidcCache {
    fn default() -> Self {
        Self::new(DEFAULT_JWKS_MIN_REFRESH_INTERVAL)
    }
}

impl OidcCache {
    /// Creates a bounded [`OidcCache`] enforcing `min_forced_refresh_interval` between
    /// unknown-`kid` forced JWKS re-fetches per provider.
    pub fn new(min_forced_refresh_interval: Duration) -> Self {
        Self {
            min_forced_refresh_interval,
            max_entries: MAX_OIDC_CACHE_ENTRIES,
            inner: Mutex::new(OidcCacheInner::default()),
        }
    }

    /// Evicts cached discovery metadata and JWKS for `provider_id` (called on admin update/delete).
    pub fn invalidate_provider(&self, provider_id: Uuid) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.discovery.remove(&provider_id);
            guard.jwks.remove(&provider_id);
        }
    }

    pub(crate) fn get_discovery(&self, provider_id: Uuid) -> Option<CoreProviderMetadata> {
        let now = Instant::now();
        let guard = self.inner.lock().ok()?;
        guard
            .discovery
            .get(&provider_id)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| entry.metadata.clone())
    }

    pub(crate) fn put_discovery(
        &self,
        provider_id: Uuid,
        metadata: CoreProviderMetadata,
        ttl: Duration,
    ) {
        let now = Instant::now();
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if !guard.discovery.contains_key(&provider_id) && guard.discovery.len() >= self.max_entries
        {
            if let Some(oldest_key) = guard
                .discovery
                .iter()
                .min_by_key(|(_, entry)| entry.fetched_at)
                .map(|(k, _)| *k)
            {
                guard.discovery.remove(&oldest_key);
            }
        }
        guard.discovery.insert(
            provider_id,
            CachedDiscovery {
                metadata,
                fetched_at: now,
                expires_at: now + ttl,
            },
        );
    }

    pub(crate) fn get_jwks(&self, provider_id: Uuid) -> Option<CoreJsonWebKeySet> {
        let now = Instant::now();
        let guard = self.inner.lock().ok()?;
        guard
            .jwks
            .get(&provider_id)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| entry.jwks.clone())
    }

    /// Checks whether a forced JWKS refresh on unknown `kid` is permitted under the per-provider
    /// rate limit, and if so reserves the refresh slot immediately to prevent concurrent thundering herds.
    pub(crate) fn try_begin_forced_jwks_refresh(&self, provider_id: Uuid) -> bool {
        let now = Instant::now();
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        if let Some(entry) = guard.jwks.get_mut(&provider_id) {
            if let Some(last) = entry.last_forced_refresh_at {
                if now.saturating_duration_since(last) < self.min_forced_refresh_interval {
                    return false;
                }
            }
            entry.last_forced_refresh_at = Some(now);
            return true;
        }
        true
    }

    pub(crate) fn put_jwks(
        &self,
        provider_id: Uuid,
        jwks: CoreJsonWebKeySet,
        ttl: Duration,
        forced: bool,
    ) {
        let now = Instant::now();
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if !guard.jwks.contains_key(&provider_id) && guard.jwks.len() >= self.max_entries {
            if let Some(oldest_key) = guard
                .jwks
                .iter()
                .min_by_key(|(_, entry)| entry.fetched_at)
                .map(|(k, _)| *k)
            {
                guard.jwks.remove(&oldest_key);
            }
        }
        let prev_forced = guard
            .jwks
            .get(&provider_id)
            .and_then(|e| e.last_forced_refresh_at);
        guard.jwks.insert(
            provider_id,
            CachedJwks {
                jwks,
                fetched_at: now,
                expires_at: now + ttl,
                last_forced_refresh_at: if forced { Some(now) } else { prev_forced },
            },
        );
    }
}

/// Captures arbitrary additional claims from verified OIDC ID tokens (such as custom `groups_claim`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DynamicOidcClaims {
    /// Additional top-level claims not covered by standard OIDC Core fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl openidconnect::AdditionalClaims for DynamicOidcClaims {}

/// `openidconnect` ID token parameterized with [`DynamicOidcClaims`].
pub type DynamicIdToken = IdToken<
    DynamicOidcClaims,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;

/// `openidconnect` ID token claims parameterized with [`DynamicOidcClaims`].
pub type DynamicIdTokenClaims = IdTokenClaims<DynamicOidcClaims, CoreGenderClaim>;

/// `openidconnect` ID token fields parameterized with [`DynamicOidcClaims`].
pub type DynamicIdTokenFields = IdTokenFields<
    DynamicOidcClaims,
    EmptyExtraTokenFields,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;

/// `openidconnect` token response parameterized with [`DynamicOidcClaims`].
pub type DynamicTokenResponse = StandardTokenResponse<DynamicIdTokenFields, CoreTokenType>;

/// `openidconnect` client parameterized with [`DynamicOidcClaims`].
pub type DynamicOidcClient<
    HasAuthUrl = EndpointSet,
    HasDeviceAuthUrl = EndpointNotSet,
    HasIntrospectionUrl = EndpointNotSet,
    HasRevocationUrl = EndpointNotSet,
    HasTokenUrl = EndpointMaybeSet,
    HasUserInfoUrl = EndpointNotSet,
> = Client<
    DynamicOidcClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    DynamicTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    HasAuthUrl,
    HasDeviceAuthUrl,
    HasIntrospectionUrl,
    HasRevocationUrl,
    HasTokenUrl,
    HasUserInfoUrl,
>;

/// Adapter connecting `openidconnect::AsyncHttpClient` to our SSRF-hardened, air-gapped
/// [`OutboundHttpClient`] (`rustls`, private PEM CA bundles, `HTTPS_PROXY`, zero redirects).
#[derive(Debug, Clone)]
pub struct OutboundOidcHttpClient {
    inner: OutboundHttpClient,
}

impl OutboundOidcHttpClient {
    /// Wraps an [`OutboundHttpClient`] for `openidconnect` protocol exchanges.
    pub fn new(inner: &OutboundHttpClient) -> Self {
        Self {
            inner: inner.clone(),
        }
    }
}

impl<'c> AsyncHttpClient<'c> for OutboundOidcHttpClient {
    type Error = OutboundHttpError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        let client = self.inner.clone();
        Box::pin(async move {
            let method = reqwest::Method::from_bytes(request.method().as_str().as_bytes())
                .map_err(|err| OutboundHttpError::Config(format!("invalid HTTP method: {err}")))?;
            let url = request.uri().to_string();
            let mut req_builder = client.request(method, &url)?;
            for (name, value) in request.headers() {
                if let (Ok(r_name), Ok(r_val)) = (
                    reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes()),
                    reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
                ) {
                    req_builder = req_builder.header(r_name, r_val);
                }
            }
            req_builder = req_builder.body(request.into_body());

            let resp = client.execute(req_builder).await?;
            let status = http::StatusCode::from_u16(resp.status().as_u16())
                .unwrap_or(http::StatusCode::BAD_GATEWAY);
            let mut http_resp = http::Response::builder().status(status);
            for (name, value) in resp.headers() {
                if let (Ok(h_name), Ok(h_val)) = (
                    http::header::HeaderName::from_bytes(name.as_str().as_bytes()),
                    reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
                ) {
                    if let Ok(header_val) = http::HeaderValue::from_bytes(h_val.as_bytes()) {
                        http_resp = http_resp.header(h_name, header_val);
                    }
                }
            }
            let body = resp.bytes().await?.to_vec();
            http_resp.body(body).map_err(|err| {
                OutboundHttpError::Config(format!("failed to build HTTP response: {err}"))
            })
        })
    }
}

/// Parses `Cache-Control: max-age=<secs>` and clamps it to `[min_ttl, max_ttl]`.
pub fn parse_cache_control_ttl(
    headers: &reqwest::header::HeaderMap,
    default_ttl: Duration,
    min_ttl: Duration,
    max_ttl: Duration,
) -> Duration {
    let Some(raw) = headers
        .get(reqwest::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
    else {
        return default_ttl;
    };

    for directive in raw.split(',') {
        let trimmed = directive.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("max-age") {
                if let Ok(secs) = v.trim().trim_matches('"').parse::<u64>() {
                    return Duration::from_secs(secs).clamp(min_ttl, max_ttl);
                }
            }
        }
    }

    default_ttl
}

/// Verifies live OIDC Discovery (`/.well-known/openid-configuration`), issuer match, and signing
/// JWKS reachability (or local pinned JWKS validation when configured for air-gapped networks).
pub async fn test_oidc_provider_connection(
    http: &OutboundHttpClient,
    issuer_url: &str,
    pinned_jwks_json: Option<&Value>,
) -> Result<String, String> {
    let normalized_issuer = issuer_url.trim().trim_end_matches('/');
    let discovery_url = format!("{normalized_issuer}/.well-known/openid-configuration");
    let req = http
        .request(reqwest::Method::GET, &discovery_url)
        .map_err(|err| format!("URL de découverte OIDC bloquée : {err}"))?
        .header(reqwest::header::ACCEPT, "application/json");
    let resp = http
        .execute(req)
        .await
        .map_err(|err| format!("Connexion au fournisseur OIDC impossible : {err}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Le endpoint de découverte OIDC a répondu HTTP {}.",
            resp.status().as_u16()
        ));
    }

    let body = resp
        .bytes()
        .await
        .map_err(|err| format!("Lecture du document de découverte OIDC impossible : {err}"))?;
    let metadata: CoreProviderMetadata = serde_json::from_slice(&body)
        .map_err(|err| format!("Document de découverte OIDC JSON invalide : {err}"))?;

    if metadata.issuer().as_str().trim_end_matches('/') != normalized_issuer {
        return Err(format!(
            "L’émetteur retourné par la découverte ({}) ne correspond pas à l’Issuer URL configurée.",
            metadata.issuer().as_str()
        ));
    }

    if let Some(pinned) = pinned_jwks_json {
        validate_pinned_jwks(pinned).map_err(|err| err.message)?;
        return Ok(
            "Découverte OIDC vérifiée et JWKS hors ligne valide (client et Redirect URI validés à la première connexion).".to_string()
        );
    }

    let jwks_uri = metadata.jwks_uri().as_str();
    let jwks_req = http
        .request(reqwest::Method::GET, jwks_uri)
        .map_err(|err| format!("URL JWKS OIDC bloquée : {err}"))?
        .header(
            reqwest::header::ACCEPT,
            "application/jwk-set+json, application/json",
        );
    let jwks_resp = http
        .execute(jwks_req)
        .await
        .map_err(|err| format!("Récupération du JWKS OIDC impossible : {err}"))?;

    if !jwks_resp.status().is_success() {
        return Err(format!(
            "Le endpoint JWKS OIDC a répondu HTTP {}.",
            jwks_resp.status().as_u16()
        ));
    }

    let jwks_body = jwks_resp
        .bytes()
        .await
        .map_err(|err| format!("Lecture du JWKS OIDC impossible : {err}"))?;
    let jwks: CoreJsonWebKeySet = serde_json::from_slice(&jwks_body)
        .map_err(|err| format!("Document JWKS OIDC JSON invalide : {err}"))?;
    if jwks.keys().is_empty() {
        return Err(
            "Le document JWKS OIDC ne contient aucune clé publique de signature.".to_string(),
        );
    }

    Ok(format!(
        "Découverte OIDC et JWKS vérifiés ({} clé(s) publique(s) ; client et Redirect URI validés à la première connexion).",
        jwks.keys().len()
    ))
}

/// Fetches OIDC Discovery metadata (`/.well-known/openid-configuration`) through
/// [`OutboundHttpClient`] WITHOUT fetching `jwks_uri`, caching the document in [`OidcCache`].
pub async fn fetch_discovery_metadata(
    cache: &OidcCache,
    http: &OutboundHttpClient,
    provider: &OidcProviderRow,
) -> ApiResult<CoreProviderMetadata> {
    if let Some(cached) = cache.get_discovery(provider.id) {
        return Ok(cached);
    }

    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        provider.issuer_url.trim_end_matches('/')
    );
    let req = http
        .request(reqwest::Method::GET, &discovery_url)
        .map_err(|err| ApiError::bad_gateway(format!("OIDC discovery URL blocked: {err}")))?
        .header(reqwest::header::ACCEPT, "application/json");
    let resp = http
        .execute(req)
        .await
        .map_err(|err| ApiError::bad_gateway(format!("OIDC discovery request failed: {err}")))?;

    if !resp.status().is_success() {
        return Err(ApiError::bad_gateway(format!(
            "OIDC discovery endpoint returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let ttl = parse_cache_control_ttl(
        resp.headers(),
        DEFAULT_DISCOVERY_CACHE_TTL,
        Duration::from_secs(60),
        Duration::from_secs(3600),
    );
    let body = resp.bytes().await.map_err(|err| {
        ApiError::bad_gateway(format!("failed reading OIDC discovery body: {err}"))
    })?;

    let metadata: CoreProviderMetadata = serde_json::from_slice(&body)
        .map_err(|err| ApiError::bad_gateway(format!("invalid OIDC discovery JSON: {err}")))?;

    if metadata.issuer().as_str().trim_end_matches('/') != provider.issuer_url.trim_end_matches('/')
    {
        return Err(ApiError::bad_gateway(
            "OIDC discovery document issuer mismatch",
        ));
    }

    cache.put_discovery(provider.id, metadata.clone(), ttl);
    Ok(metadata)
}

/// Resolves the active JWKS for `provider`:
/// - When `pinned_jwks_json` is configured, parses and returns it immediately (ZERO HTTP fetch).
/// - Otherwise returns the cached [`CoreJsonWebKeySet`], or fetches `jwks_uri` through
///   [`OutboundHttpClient`]. Forced refreshes on unknown `kid` enforce per-provider rate limiting.
pub async fn resolve_jwks(
    cache: &OidcCache,
    http: &OutboundHttpClient,
    provider: &OidcProviderRow,
    jwks_uri: &str,
    force_refresh: bool,
) -> ApiResult<CoreJsonWebKeySet> {
    if let Some(ref pinned) = provider.pinned_jwks_json {
        return validate_pinned_jwks(pinned);
    }

    if !force_refresh {
        if let Some(cached) = cache.get_jwks(provider.id) {
            return Ok(cached);
        }
    } else if !cache.try_begin_forced_jwks_refresh(provider.id) {
        return Err(ApiError::unauthorized(
            "ID token references unknown signing key (JWKS refresh rate-limited)",
        ));
    }

    let req = http
        .request(reqwest::Method::GET, jwks_uri)
        .map_err(|err| ApiError::bad_gateway(format!("OIDC JWKS URL blocked: {err}")))?
        .header(
            reqwest::header::ACCEPT,
            "application/jwk-set+json, application/json",
        );
    let resp = http
        .execute(req)
        .await
        .map_err(|err| ApiError::bad_gateway(format!("OIDC JWKS fetch failed: {err}")))?;

    if !resp.status().is_success() {
        return Err(ApiError::bad_gateway(format!(
            "OIDC JWKS endpoint returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let ttl = parse_cache_control_ttl(
        resp.headers(),
        DEFAULT_JWKS_CACHE_TTL,
        Duration::from_secs(30),
        Duration::from_secs(3600),
    );
    let body = resp
        .bytes()
        .await
        .map_err(|err| ApiError::bad_gateway(format!("failed reading OIDC JWKS body: {err}")))?;

    let jwks: CoreJsonWebKeySet = serde_json::from_slice(&body)
        .map_err(|err| ApiError::bad_gateway(format!("invalid OIDC JWKS JSON: {err}")))?;

    cache.put_jwks(provider.id, jwks.clone(), ttl, force_refresh);
    Ok(jwks)
}

/// Allowed asymmetric ID token signing algorithms (explicitly excludes `none` and symmetric `HS*`).
fn allowed_asymmetric_algs() -> [CoreJwsSigningAlgorithm; 9] {
    [
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha384,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha512,
        CoreJwsSigningAlgorithm::RsaSsaPssSha256,
        CoreJwsSigningAlgorithm::RsaSsaPssSha384,
        CoreJwsSigningAlgorithm::RsaSsaPssSha512,
        CoreJwsSigningAlgorithm::EcdsaP256Sha256,
        CoreJwsSigningAlgorithm::EcdsaP384Sha384,
        CoreJwsSigningAlgorithm::EdDsa,
    ]
}

fn verify_id_token_with_jwks(
    id_token: &DynamicIdToken,
    client_id: &str,
    issuer: &IssuerUrl,
    nonce: &Nonce,
    jwks: CoreJsonWebKeySet,
) -> Result<DynamicIdTokenClaims, ClaimsVerificationError> {
    let verifier = IdTokenVerifier::new_public_client(
        ClientId::new(client_id.to_string()),
        issuer.clone(),
        jwks,
    )
    .set_allowed_algs(allowed_asymmetric_algs());

    let claims = id_token.claims(&verifier, nonce)?.clone();

    // Enforce OIDC Core 1.0 Section 3.1.3.7 `azp` claim checks.
    if claims.audiences().len() > 1 {
        let Some(azp) = claims.authorized_party() else {
            return Err(ClaimsVerificationError::InvalidAudience(
                "multi-audience ID token missing required azp claim".to_string(),
            ));
        };
        if azp.as_str() != client_id {
            return Err(ClaimsVerificationError::InvalidAudience(
                "ID token azp claim does not match client_id".to_string(),
            ));
        }
    } else if let Some(azp) = claims.authorized_party() {
        if azp.as_str() != client_id {
            return Err(ClaimsVerificationError::InvalidAudience(
                "ID token azp claim does not match client_id".to_string(),
            ));
        }
    }

    Ok(claims)
}

/// Verifies an OIDC ID token signature, `iss`, `aud`, `azp`, `exp`, and `nonce`.
///
/// Supports offline pinned JWKS (zero `/jwks` fetch) and dynamic bounded JWKS caching with
/// rate-limited forced re-fetch when an unknown `kid` is encountered after `IdP` key rotation.
pub async fn verify_id_token(
    cache: &OidcCache,
    http: &OutboundHttpClient,
    provider: &OidcProviderRow,
    metadata: &CoreProviderMetadata,
    id_token: &DynamicIdToken,
    expected_nonce: &str,
) -> ApiResult<DynamicIdTokenClaims> {
    let nonce = Nonce::new(expected_nonce.to_string());
    let jwks = resolve_jwks(cache, http, provider, metadata.jwks_uri().as_str(), false).await?;

    match verify_id_token_with_jwks(
        id_token,
        &provider.client_id,
        metadata.issuer(),
        &nonce,
        jwks,
    ) {
        Ok(claims) => Ok(claims),
        Err(ClaimsVerificationError::SignatureVerification(
            SignatureVerificationError::NoMatchingKey,
        )) if provider.pinned_jwks_json.is_none() => {
            let refreshed =
                resolve_jwks(cache, http, provider, metadata.jwks_uri().as_str(), true).await?;
            verify_id_token_with_jwks(
                id_token,
                &provider.client_id,
                metadata.issuer(),
                &nonce,
                refreshed,
            )
            .map_err(|err| {
                ApiError::unauthorized(format!(
                    "ID token verification failed after JWKS refresh: {err}"
                ))
            })
        }
        Err(err) => Err(ApiError::unauthorized(format!(
            "ID token verification failed: {err}"
        ))),
    }
}

/// Computes canonical AEAD AAD binding a stored PKCE verifier to `(state_hash, provider_id)`.
fn pkce_state_aad(state_hash: &str, provider_id: Uuid) -> Vec<u8> {
    format!("ephor:oidc_auth_state:v1:{state_hash}:{provider_id}").into_bytes()
}

/// Encrypts a PKCE verifier into a self-contained binary AEAD envelope for `oidc_auth_states`.
///
/// Binary layout: `[key_id_len: u8][key_id UTF-8][nonce: 12 bytes][ciphertext + 16-byte GCM tag]`.
pub fn encrypt_pkce_verifier(
    keyring: &KeyRing,
    state_hash: &str,
    provider_id: Uuid,
    verifier: &str,
) -> ServerResult<Vec<u8>> {
    let aad = pkce_state_aad(state_hash, provider_id);
    let blob = keyring.encrypt(&aad, verifier.as_bytes())?;
    let key_id_bytes = blob.key_id.as_bytes();
    let key_id_len = u8::try_from(key_id_bytes.len())
        .map_err(|_| ServerError::Crypto("encryption key_id too long for PKCE envelope".into()))?;

    let mut out = Vec::with_capacity(1 + key_id_bytes.len() + NONCE_LEN + blob.ciphertext.len());
    out.push(key_id_len);
    out.extend_from_slice(key_id_bytes);
    out.extend_from_slice(&blob.nonce);
    out.extend_from_slice(&blob.ciphertext);
    Ok(out)
}

/// Decrypts a PKCE verifier envelope from `oidc_auth_states`, verifying AAD `(state_hash, provider_id)`.
pub fn decrypt_pkce_verifier(
    keyring: &KeyRing,
    state_hash: &str,
    provider_id: Uuid,
    encoded: &[u8],
) -> ServerResult<Zeroizing<String>> {
    if encoded.is_empty() {
        return Err(ServerError::Crypto("empty PKCE verifier envelope".into()));
    }
    let key_id_len = usize::from(encoded[0]);
    let nonce_start = 1 + key_id_len;
    let ct_start = nonce_start + NONCE_LEN;
    if encoded.len() <= ct_start {
        return Err(ServerError::Crypto(
            "truncated PKCE verifier envelope".into(),
        ));
    }
    let key_id = std::str::from_utf8(&encoded[1..nonce_start])
        .map_err(|_| ServerError::Crypto("non-UTF8 key_id in PKCE verifier envelope".into()))?
        .to_string();
    let blob = EncryptedBlob::from_parts(
        key_id,
        &encoded[nonce_start..ct_start],
        encoded[ct_start..].to_vec(),
    )?;
    let aad = pkce_state_aad(state_hash, provider_id);
    let plain = keyring.decrypt(&aad, &blob)?;
    let text = String::from_utf8(plain.to_vec())
        .map_err(|_| ServerError::Crypto("decrypted PKCE verifier is not valid UTF-8".into()))?;
    Ok(Zeroizing::new(text))
}

/// Sanitizes an optional post-login `redirect_to` parameter to prevent open redirects.
pub fn sanitize_redirect_to(raw: Option<&str>) -> String {
    let Some(candidate) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "/".to_string();
    };
    if candidate.len() > 512
        || !candidate.starts_with('/')
        || candidate.starts_with("//")
        || candidate.contains('\\')
        || candidate.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return "/".to_string();
    }
    candidate.to_string()
}

/// Extracts deduplicated `IdP` group strings from additional ID token claims using `groups_claim`.
///
/// Checks an exact top-level key first (supporting URL/namespaced claim keys) and then falls back
/// to dot-separated nested object traversal (e.g. `"realm_access.roles"`).
pub fn extract_groups_from_claims(
    extra: &BTreeMap<String, Value>,
    groups_claim: &str,
) -> Vec<String> {
    let claim_value = extra.get(groups_claim).or_else(|| {
        let mut segments = groups_claim.split('.');
        let first = segments.next()?;
        let mut current = extra.get(first)?;
        for seg in segments {
            current = current.get(seg)?;
        }
        Some(current)
    });

    let Some(val) = claim_value else {
        return Vec::new();
    };

    let mut seen = HashSet::new();
    let mut groups = Vec::new();
    match val {
        Value::Array(items) => {
            for item in items {
                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    if seen.insert(s.to_string()) {
                        groups.push(s.to_string());
                    }
                }
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                groups.push(trimmed.to_string());
            }
        }
        _ => {}
    }
    groups
}

/// Summary of `Team` memberships and `Organization` role synchronized during an OIDC login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSyncSummary {
    /// `Team` slugs inside the organization the user now belongs to.
    pub synced_team_slugs: Vec<String>,
    /// Resulting `Organization`-level RBAC role, if any mapping matched.
    pub synced_org_role: Option<RbacRole>,
}

/// Synchronizes `user_id`'s OIDC-managed `Team` memberships and `Organization` role inside
/// `organization_id` declaratively from `mappings` and `user_groups` within a single transaction.
///
/// Only memberships managed by `mappings` or previously synced by `provider_id` (tracked in
/// `oidc_synced_team_memberships` / `oidc_synced_org_roles`) are pruned when groups change,
/// preserving manually assigned teams/org roles when `group_mappings` is empty or partial and
/// never removing or downgrading the sole remaining `Organization` `Admin`.
#[allow(clippy::too_many_lines)]
pub async fn sync_oidc_group_memberships(
    pool: &PgPool,
    provider_id: Uuid,
    organization_id: Uuid,
    user_id: Uuid,
    mappings: &[GroupMappingRule],
    user_groups: &[String],
) -> Result<GroupSyncSummary, AuthError> {
    let group_set: HashSet<&str> = user_groups.iter().map(String::as_str).collect();
    let mut desired_team_slugs: HashSet<String> = HashSet::new();
    let mut mapped_team_slugs: HashSet<String> = HashSet::new();
    let mut desired_org_role: Option<RbacRole> = None;
    let mut has_any_org_role_mapping = false;

    for rule in mappings {
        if let Some(ref slug) = rule.team_slug {
            mapped_team_slugs.insert(slug.clone());
        }
        if rule.org_role.is_some() {
            has_any_org_role_mapping = true;
        }
        if !group_set.contains(rule.idp_group.as_str()) {
            continue;
        }
        if let Some(ref slug) = rule.team_slug {
            desired_team_slugs.insert(slug.clone());
        }
        if let Some(role) = rule.org_role {
            desired_org_role = Some(desired_org_role.map_or(role, |cur| cur.max(role)));
        }
    }

    let mut tx = pool
        .begin()
        .await
        .map_err(|err| AuthError::Internal(err.to_string()))?;

    let org_teams: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, slug FROM teams WHERE organization_id = $1")
            .bind(organization_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|err| AuthError::Internal(err.to_string()))?;

    let slug_to_team_id: HashMap<String, Uuid> = org_teams
        .iter()
        .map(|(id, slug)| (slug.clone(), *id))
        .collect();
    let team_id_to_slug: HashMap<Uuid, String> = org_teams.into_iter().collect();

    let desired_team_ids: HashSet<Uuid> = desired_team_slugs
        .iter()
        .filter_map(|slug| slug_to_team_id.get(slug).copied())
        .collect();

    let mut managed_team_ids: HashSet<Uuid> = mapped_team_slugs
        .iter()
        .filter_map(|slug| slug_to_team_id.get(slug).copied())
        .collect();

    let previously_synced_teams: Vec<Uuid> = sqlx::query_scalar(
        "SELECT team_id
         FROM oidc_synced_team_memberships
         WHERE provider_id = $1 AND user_id = $2",
    )
    .bind(provider_id)
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(|err| AuthError::Internal(err.to_string()))?;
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
        .await
        .map_err(|err| AuthError::Internal(err.to_string()))?;

        sqlx::query(
            "INSERT INTO oidc_synced_team_memberships (provider_id, user_id, team_id, synced_at)
             VALUES ($1, $2, $3, now())
             ON CONFLICT (provider_id, user_id, team_id)
             DO UPDATE SET synced_at = now()",
        )
        .bind(provider_id)
        .bind(user_id)
        .bind(team_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| AuthError::Internal(err.to_string()))?;
    }

    for team_id in managed_team_ids.difference(&desired_team_ids) {
        sqlx::query("DELETE FROM team_members WHERE team_id = $1 AND user_id = $2")
            .bind(team_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|err| AuthError::Internal(err.to_string()))?;

        sqlx::query(
            "DELETE FROM oidc_synced_team_memberships
             WHERE provider_id = $1 AND user_id = $2 AND team_id = $3",
        )
        .bind(provider_id)
        .bind(user_id)
        .bind(team_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| AuthError::Internal(err.to_string()))?;
    }

    let had_synced_org_role: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM oidc_synced_org_roles
            WHERE provider_id = $1 AND user_id = $2 AND organization_id = $3
        )",
    )
    .bind(provider_id)
    .bind(user_id)
    .bind(organization_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|err| AuthError::Internal(err.to_string()))?;

    let is_sole_org_admin =
        async |tx: &mut sqlx::Transaction<'_, sqlx::Postgres>| -> Result<bool, AuthError> {
            let current_role: Option<String> = sqlx::query_scalar(
                "SELECT role FROM organization_members
             WHERE organization_id = $1 AND user_id = $2",
            )
            .bind(organization_id)
            .bind(user_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|err| AuthError::Internal(err.to_string()))?;
            if current_role.as_deref() != Some(RbacRole::Admin.as_str()) {
                return Ok(false);
            }
            let other_admins: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM organization_members
             WHERE organization_id = $1 AND role = 'admin' AND user_id <> $2",
            )
            .bind(organization_id)
            .bind(user_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|err| AuthError::Internal(err.to_string()))?;
            Ok(other_admins == 0)
        };

    if let Some(role) = desired_org_role {
        let preserve_admin = role != RbacRole::Admin && is_sole_org_admin(&mut tx).await?;
        let effective_role = if preserve_admin {
            RbacRole::Admin
        } else {
            role
        };

        sqlx::query(
            "INSERT INTO organization_members (organization_id, user_id, role)
             VALUES ($1, $2, $3)
             ON CONFLICT (organization_id, user_id)
             DO UPDATE SET role = EXCLUDED.role, updated_at = now()",
        )
        .bind(organization_id)
        .bind(user_id)
        .bind(effective_role.as_str())
        .execute(&mut *tx)
        .await
        .map_err(|err| AuthError::Internal(err.to_string()))?;

        sqlx::query(
            "INSERT INTO oidc_synced_org_roles (provider_id, user_id, organization_id, synced_at)
             VALUES ($1, $2, $3, now())
             ON CONFLICT (provider_id, user_id, organization_id)
             DO UPDATE SET synced_at = now()",
        )
        .bind(provider_id)
        .bind(user_id)
        .bind(organization_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| AuthError::Internal(err.to_string()))?;
    } else if had_synced_org_role || has_any_org_role_mapping {
        if !is_sole_org_admin(&mut tx).await? {
            sqlx::query(
                "DELETE FROM organization_members
                 WHERE organization_id = $1 AND user_id = $2",
            )
            .bind(organization_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|err| AuthError::Internal(err.to_string()))?;
        }
        sqlx::query(
            "DELETE FROM oidc_synced_org_roles
             WHERE provider_id = $1 AND user_id = $2 AND organization_id = $3",
        )
        .bind(provider_id)
        .bind(user_id)
        .bind(organization_id)
        .execute(&mut *tx)
        .await
        .map_err(|err| AuthError::Internal(err.to_string()))?;
    }

    tx.commit()
        .await
        .map_err(|err| AuthError::Internal(err.to_string()))?;

    let mut synced_team_slugs: Vec<String> = desired_team_ids
        .into_iter()
        .filter_map(|id| team_id_to_slug.get(&id).cloned())
        .collect();
    synced_team_slugs.sort();

    Ok(GroupSyncSummary {
        synced_team_slugs,
        synced_org_role: desired_org_role,
    })
}

/// [`AuthProvider`] implementation for a configured PostgreSQL OIDC SSO provider.
///
/// Anchors identity strictly on immutable `(provider_id, sub)` via
/// [`resolve_or_provision_identity`] (refusing silent email auto-merge) and resynchronizes
/// declarative `Team` memberships and `Organization` roles on every login.
#[derive(Debug, Clone)]
pub struct OidcAuthProvider {
    provider_uuid: Uuid,
    provider_key: String,
    organization_id: Uuid,
    enabled: bool,
    group_mappings: Vec<GroupMappingRule>,
}

impl OidcAuthProvider {
    /// Builds an [`OidcAuthProvider`] from a persistent [`OidcProviderRow`].
    pub fn from_row(row: &OidcProviderRow) -> ApiResult<Self> {
        let group_mappings = row.parsed_group_mappings()?;
        Ok(Self {
            provider_uuid: row.id,
            provider_key: format!("oidc:{}", row.id),
            organization_id: row.organization_id,
            enabled: row.enabled,
            group_mappings,
        })
    }

    /// Returns the canonical `user_identities.provider_id` key (`"oidc:<uuid>"`).
    pub fn provider_key(&self) -> &str {
        &self.provider_key
    }

    /// Returns the parsed declarative group mappings configured on this provider.
    pub fn group_mappings(&self) -> &[GroupMappingRule] {
        &self.group_mappings
    }
}

impl AuthProvider for OidcAuthProvider {
    fn provider_id(&self) -> &str {
        &self.provider_key
    }

    fn method(&self) -> AuthMethod {
        AuthMethod::Oidc
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn authenticate<'a>(
        &'a self,
        pool: &'a PgPool,
        credentials: AuthCredentials,
    ) -> AuthFuture<'a> {
        let provider_uuid = self.provider_uuid;
        let provider_key = self.provider_key.clone();
        let organization_id = self.organization_id;
        let enabled = self.enabled;
        let mappings = self.group_mappings.clone();

        Box::pin(async move {
            if !enabled {
                return Err(AuthError::MethodDisabled(
                    "OIDC provider is disabled".to_string(),
                ));
            }

            let AuthCredentials::ExternalIdentity(identity) = credentials else {
                return Err(AuthError::InvalidCredentials);
            };

            if identity.provider_type != AuthMethod::Oidc || identity.provider_id != provider_key {
                return Err(AuthError::InvalidCredentials);
            }

            let user = resolve_or_provision_identity(pool, &identity).await?;
            let _ = sync_oidc_group_memberships(
                pool,
                provider_uuid,
                organization_id,
                user.id,
                &mappings,
                &identity.groups,
            )
            .await?;

            Ok(user)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KEY_LEN;
    use serde_json::json;

    #[test]
    fn normalize_scopes_ensures_openid_and_deduplicates() {
        assert_eq!(
            normalize_scopes(Some(vec!["email".into(), "profile".into(), "email".into()])).unwrap(),
            "openid email profile"
        );
        assert_eq!(
            normalize_scopes(Some(vec!["openid groups".into()])).unwrap(),
            "openid groups"
        );
    }

    #[test]
    fn validate_pinned_jwks_rejects_private_key_fields() {
        let private_jwk = json!({
            "keys": [{
                "kty": "RSA",
                "kid": "k1",
                "n": "AQAB",
                "e": "AQAB",
                "d": "secret-exponent"
            }]
        });
        assert!(validate_pinned_jwks(&private_jwk).is_err());

        let symmetric_jwk = json!({
            "keys": [{
                "kty": "oct",
                "kid": "s1",
                "k": "secret-key-bytes"
            }]
        });
        assert!(validate_pinned_jwks(&symmetric_jwk).is_err());
    }

    #[test]
    fn pkce_verifier_envelope_roundtrip_and_aad_binding() {
        let keyring = KeyRing::from_raw_key("v1", [0x33u8; KEY_LEN]).unwrap();
        let pid = Uuid::new_v4();
        let state_hash = "a".repeat(64);
        let verifier = "pkce-verifier-random-material-1234567890";

        let encoded = encrypt_pkce_verifier(&keyring, &state_hash, pid, verifier).unwrap();
        let decoded = decrypt_pkce_verifier(&keyring, &state_hash, pid, &encoded).unwrap();
        assert_eq!(decoded.as_str(), verifier);

        // Wrong state_hash or wrong provider_id AAD must fail decryption.
        let other_hash = "b".repeat(64);
        assert!(decrypt_pkce_verifier(&keyring, &other_hash, pid, &encoded).is_err());
        assert!(decrypt_pkce_verifier(&keyring, &state_hash, Uuid::new_v4(), &encoded).is_err());
    }

    #[test]
    fn sanitize_redirect_to_blocks_open_redirects() {
        assert_eq!(sanitize_redirect_to(None), "/");
        assert_eq!(sanitize_redirect_to(Some("/admin/sso")), "/admin/sso");
        assert_eq!(sanitize_redirect_to(Some("//evil.example/phish")), "/");
        assert_eq!(sanitize_redirect_to(Some("https://evil.example")), "/");
        assert_eq!(sanitize_redirect_to(Some("/\\evil.example")), "/");
    }

    #[test]
    fn extract_groups_supports_flat_and_nested_dot_paths() {
        let mut extra = BTreeMap::new();
        extra.insert("groups".into(), json!(["dev", "sec", "dev"]));
        extra.insert(
            "realm_access".into(),
            json!({ "roles": ["appsec-lead", "viewer"] }),
        );
        assert_eq!(
            extract_groups_from_claims(&extra, "groups"),
            vec!["dev", "sec"]
        );
        assert_eq!(
            extract_groups_from_claims(&extra, "realm_access.roles"),
            vec!["appsec-lead", "viewer"]
        );
    }
}
