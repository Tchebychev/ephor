//! HTTP security headers, PostgreSQL session loader, and CSRF protection middleware.

use axum::extract::{FromRequestParts, Request, State};
use axum::http::header::{AUTHORIZATION, COOKIE, HOST, ORIGIN};
use axum::http::request::Parts;
use axum::http::{HeaderName, HeaderValue, Method};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use subtle::ConstantTimeEq;

use crate::auth::session::{
    extract_cookie_value, validate_and_touch_session, AuthenticatedSession, SESSION_COOKIE_NAME,
};
use crate::auth::token::extract_bearer_token;
use crate::error::ApiError;
use crate::state::AppState;

/// Header name carrying the session-bound CSRF token on mutating requests.
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Strict Content-Security-Policy with zero `'unsafe-inline'` in `script-src` and zero external CDNs.
pub const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// `axum` extractor yielding the authenticated browser [`AuthenticatedSession`].
#[derive(Debug, Clone)]
pub struct SessionUser(pub AuthenticatedSession);

impl FromRequestParts<AppState> for SessionUser {
    type Rejection = ApiError;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(
            parts
                .extensions
                .get::<AuthenticatedSession>()
                .cloned()
                .map(Self)
                .ok_or_else(|| ApiError::unauthorized("authentication required")),
        )
    }
}

/// Applies strict browser security headers on every HTTP response.
pub async fn security_headers_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();

    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(STRICT_CSP),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if state.session_cookie_secure {
        headers.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }

    response
}

/// Loads opaque PostgreSQL sessions from `ephor_session` cookies and enforces CSRF validation
/// (`Origin` / `Sec-Fetch-Site` + `X-CSRF-Token`) on every session-authenticated mutating request.
///
/// Bearer-only API-token requests (`Authorization: Bearer ...` with no session cookie) are
/// explicitly exempt from CSRF because browsers never auto-attach `Authorization` headers.
pub async fn session_and_csrf_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let is_mutating = is_mutating_method(&method);
    let is_login_route = path == "/api/v1/auth/login"
        || (path.starts_with("/api/v1/auth/ldap/") && path.ends_with("/login"));

    // Incoming SCM webhook deliveries authenticate strictly via cryptographic webhook signatures
    // or tokens (never browser cookies), so bypass browser session/CSRF middleware entirely.
    if path.starts_with("/api/v1/webhooks/") {
        return next.run(req).await;
    }

    // Block cross-site browser login CSRF attempts if Origin or Sec-Fetch-Site signals cross-site.
    if is_login_route && is_mutating {
        if let Err(err) = validate_optional_browser_origin(&req, state.public_base_url.as_deref()) {
            return err.into_response();
        }
        return next.run(req).await;
    }

    let raw_session_cookie = req
        .headers()
        .get_all(COOKIE)
        .iter()
        .filter_map(|val| val.to_str().ok())
        .find_map(|header_str| extract_cookie_value(header_str, SESSION_COOKIE_NAME))
        .map(str::to_string);

    let has_bearer_header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(extract_bearer_token)
        .is_some();

    if let Some(raw_cookie) = raw_session_cookie {
        match validate_and_touch_session(&state.pool, &raw_cookie, state.session_sliding_ttl).await
        {
            Ok(Some(session)) => {
                if is_mutating {
                    if let Err(err) = validate_csrf_for_session(
                        &req,
                        &session.csrf_token,
                        state.public_base_url.as_deref(),
                    ) {
                        return err.into_response();
                    }
                }
                req.extensions_mut().insert(session);
            }
            Ok(None) => {
                // Cookie present but expired, unknown, or revoked.
                // Protected routes will return 401 via `SessionUser`, or fail fast on mutations.
                if is_mutating && !has_bearer_header {
                    return ApiError::unauthorized("session is invalid, expired, or revoked")
                        .into_response();
                }
            }
            Err(err) => {
                return err.into_response();
            }
        }
    }

    next.run(req).await
}

fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn validate_csrf_for_session(
    req: &Request,
    expected_csrf: &str,
    public_base_url: Option<&str>,
) -> Result<(), ApiError> {
    validate_required_browser_origin(req, public_base_url)?;

    let provided = req
        .headers()
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ApiError::csrf_failed("missing X-CSRF-Token header"))?;

    let matches = provided.len() == expected_csrf.len()
        && bool::from(provided.as_bytes().ct_eq(expected_csrf.as_bytes()));

    if !matches {
        return Err(ApiError::csrf_failed("invalid X-CSRF-Token header"));
    }

    Ok(())
}

/// Validates `Origin` and `Sec-Fetch-Site` when at least one is REQUIRED (session mutations).
fn validate_required_browser_origin(
    req: &Request,
    public_base_url: Option<&str>,
) -> Result<(), ApiError> {
    let sec_fetch_site = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let origin = req
        .headers()
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    if sec_fetch_site.is_none() && origin.is_none() {
        return Err(ApiError::csrf_failed(
            "mutating session request requires Origin or Sec-Fetch-Site header",
        ));
    }

    if let Some(site) = sec_fetch_site {
        if !matches!(site, "same-origin" | "none") {
            return Err(ApiError::csrf_failed(format!(
                "rejected cross-site request (Sec-Fetch-Site: {site})"
            )));
        }
    }

    if let Some(origin_val) = origin {
        if !origin_matches_server(req, origin_val, public_base_url) {
            return Err(ApiError::csrf_failed("Origin header does not match server"));
        }
    }

    Ok(())
}

/// Validates `Origin` and `Sec-Fetch-Site` only if present (used on unauthenticated `/auth/login`
/// so CLI/test HTTP clients work while cross-site browser requests are blocked).
fn validate_optional_browser_origin(
    req: &Request,
    public_base_url: Option<&str>,
) -> Result<(), ApiError> {
    if let Some(site) = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if !matches!(site, "same-origin" | "none") {
            return Err(ApiError::csrf_failed(format!(
                "rejected cross-site login request (Sec-Fetch-Site: {site})"
            )));
        }
    }

    if let Some(origin_val) = req
        .headers()
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if !origin_matches_server(req, origin_val, public_base_url) {
            return Err(ApiError::csrf_failed("Origin header does not match server"));
        }
    }

    Ok(())
}

fn origin_matches_server(req: &Request, origin: &str, public_base_url: Option<&str>) -> bool {
    let normalized_origin = origin.trim_end_matches('/').to_ascii_lowercase();
    if normalized_origin == "null" || normalized_origin.is_empty() {
        return false;
    }

    let Some((scheme, authority)) = split_origin(&normalized_origin) else {
        return false;
    };
    if !matches!(scheme, "http" | "https") || authority.is_empty() {
        return false;
    }

    if let Some(base) = public_base_url {
        let normalized_base = canonical_origin(base)
            .unwrap_or_else(|| base.trim().trim_end_matches('/').to_ascii_lowercase());
        let comparable_origin =
            canonical_origin(&normalized_origin).unwrap_or_else(|| normalized_origin.clone());
        if comparable_origin == normalized_base {
            return true;
        }
    }

    let host = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| h.trim().to_ascii_lowercase());

    host.is_some_and(|h| h == authority)
}

fn canonical_origin(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let serialized = parsed.origin().ascii_serialization();
    (serialized != "null").then(|| serialized.to_ascii_lowercase())
}

fn split_origin(origin: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = origin.split_once("://")?;
    // An HTTP Origin must not contain a path, query, or fragment.
    if rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return None;
    }
    Some((scheme, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_matches_server_handles_path_prefixed_public_base_url_and_default_ports() {
        let req = Request::builder()
            .uri("/api/v1/projects")
            .header(HOST, "internal-pod:8080")
            .body(axum::body::Body::empty())
            .expect("build request");

        assert!(origin_matches_server(
            &req,
            "https://ephor.corp.example",
            Some("https://ephor.corp.example/ephor/")
        ));
        assert!(origin_matches_server(
            &req,
            "https://ephor.corp.example:443",
            Some("https://ephor.corp.example:443")
        ));
        assert!(origin_matches_server(
            &req,
            "https://ephor.corp.example:443",
            Some("https://ephor.corp.example/ephor/")
        ));
        assert!(origin_matches_server(
            &req,
            "http://ephor.corp.example:80",
            Some("http://ephor.corp.example")
        ));
        assert!(!origin_matches_server(
            &req,
            "https://ephor.corp.example:8443",
            Some("https://ephor.corp.example:443")
        ));
        assert!(!origin_matches_server(
            &req,
            "https://ephor.corp.example/ephor",
            Some("https://ephor.corp.example/ephor")
        ));
        assert!(!origin_matches_server(
            &req,
            "https://evil.corp.example",
            Some("https://ephor.corp.example/ephor/")
        ));
        assert!(!origin_matches_server(
            &req,
            "null",
            Some("https://ephor.corp.example")
        ));
    }
}
