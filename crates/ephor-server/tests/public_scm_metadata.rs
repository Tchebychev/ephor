use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::{HeaderValue, Method, Request, Response, StatusCode};
use axum::routing::any;
use axum::Router;
use ephor_server::integrations::public_scm::{
    parse_public_repository_url, PublicRepositoryMetadata, PublicScmApiClient, PublicScmApiError,
    PublicScmApiJsonResponse, PublicScmProvider,
};
use ephor_server::net::{OutboundHttpClient, OutboundHttpConfig, ProxyMode, SsrfPolicy};
use tokio::net::TcpListener;

type RecordedRequest = (Method, String, Option<String>, Option<String>);
type RequestLog = Arc<Mutex<Vec<RecordedRequest>>>;

#[derive(Clone, Copy)]
enum MockMode {
    GitHub,
    GitLab,
    RateLimited,
    PermissionDenied,
    PrivateRepository,
    UserIdentity,
    NotModified,
}

#[derive(Clone)]
struct MockState {
    mode: MockMode,
    requests: RequestLog,
}

async fn mock_scm_api(State(state): State<MockState>, request: Request<Body>) -> Response<Body> {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let token = request
        .headers()
        .get("authorization")
        .or_else(|| request.headers().get("private-token"))
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let etag = request
        .headers()
        .get("if-none-match")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    state.requests.lock().expect("lock request log").push((
        method.clone(),
        path.clone(),
        token.clone(),
        etag,
    ));
    let _ = to_bytes(request.into_body(), 1024).await.unwrap();

    match state.mode {
        MockMode::RateLimited => {
            let mut response = Response::new(Body::from("too many requests"));
            *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            response
                .headers_mut()
                .insert("retry-after", HeaderValue::from_static("30"));
            response
        }
        MockMode::PermissionDenied => {
            let mut response = Response::new(Body::from(
                r#"{"message":"Resource not accessible by integration"}"#,
            ));
            *response.status_mut() = StatusCode::FORBIDDEN;
            response
        }
        MockMode::UserIdentity if path == "/api/user" => {
            let mut response = Response::new(Body::from(r#"{"id":42}"#));
            response
                .headers_mut()
                .insert("content-type", HeaderValue::from_static("application/json"));
            response
                .headers_mut()
                .insert("x-ratelimit-limit", HeaderValue::from_static("5000"));
            response
                .headers_mut()
                .insert("x-ratelimit-remaining", HeaderValue::from_static("4999"));
            response
        }
        MockMode::NotModified if path == "/api/repos/octo/ephor" => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::NOT_MODIFIED;
            response
                .headers_mut()
                .insert("etag", HeaderValue::from_static("\"repo-v1\""));
            response
                .headers_mut()
                .insert("x-ratelimit-limit", HeaderValue::from_static("5000"));
            response
                .headers_mut()
                .insert("x-ratelimit-remaining", HeaderValue::from_static("4999"));
            response
        }
        MockMode::GitHub | MockMode::PrivateRepository if path == "/api/repos/octo/ephor" => {
            let is_private = matches!(state.mode, MockMode::PrivateRepository);
            let mut response = Response::new(Body::from(format!(
                r#"{{"id":12345,"full_name":"octo/ephor","private":{is_private},"default_branch":"main"}}"#
            )));
            response
                .headers_mut()
                .insert("content-type", HeaderValue::from_static("application/json"));
            response
                .headers_mut()
                .insert("x-ratelimit-limit", HeaderValue::from_static("5000"));
            response
                .headers_mut()
                .insert("x-ratelimit-remaining", HeaderValue::from_static("4999"));
            response
                .headers_mut()
                .insert("etag", HeaderValue::from_static("\"repo-v1\""));
            response
        }
        MockMode::GitLab if path == "/api/v4/projects/group%2Fsubgroup%2Fproject" => {
            let mut response = Response::new(Body::from(
                r#"{"id":6789,"path_with_namespace":"group/subgroup/project","visibility":"public","default_branch":"main","repository_access_level":"enabled"}"#,
            ));
            response
                .headers_mut()
                .insert("content-type", HeaderValue::from_static("application/json"));
            response
        }
        _ => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::NOT_FOUND;
            response
        }
    }
}

async fn start_mock(mode: MockMode) -> (String, RequestLog, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .fallback(any(mock_scm_api))
        .with_state(MockState {
            mode,
            requests: Arc::clone(&requests),
        });
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}/api"), requests, server)
}

fn test_client(api_base: &str) -> PublicScmApiClient {
    let policy = SsrfPolicy::new()
        .allow_http(true)
        .allow_loopback_for_tests()
        .allow_cidr("127.0.0.1/32")
        .unwrap();
    let http = OutboundHttpClient::new(
        OutboundHttpConfig::with_ssrf_policy(policy).with_proxy(ProxyMode::Disabled),
    )
    .unwrap();
    PublicScmApiClient::with_test_api_bases(http, format!("{api_base}/"), format!("{api_base}/v4/"))
}

fn fresh_metadata(
    response: PublicScmApiJsonResponse<PublicRepositoryMetadata>,
) -> PublicRepositoryMetadata {
    match response {
        PublicScmApiJsonResponse::Fresh(metadata) => metadata,
        PublicScmApiJsonResponse::NotModified { .. } => {
            panic!("test response unexpectedly reused cached metadata")
        }
    }
}

#[tokio::test]
async fn github_public_metadata_is_read_anonymously_and_returns_immutable_id() {
    let (api_base, requests, server) = start_mock(MockMode::GitHub).await;
    let repository = parse_public_repository_url("https://github.com/octo/ephor").unwrap();

    let response = test_client(&api_base)
        .get_repository_metadata(&repository, None, None)
        .await
        .unwrap();
    let metadata = fresh_metadata(response);

    assert_eq!(metadata.external_repo_id, "12345");
    assert_eq!(metadata.default_branch.as_deref(), Some("main"));
    assert_eq!(metadata.repo_full_name, "octo/ephor");
    assert_eq!(metadata.rate_limit.remaining, Some(4999));
    assert_eq!(metadata.etag.as_deref(), Some("\"repo-v1\""));
    assert_eq!(requests.lock().unwrap()[0].2, None);

    server.abort();
}

#[tokio::test]
async fn gitlab_metadata_encodes_nested_namespace_as_one_api_path_segment() {
    let (api_base, requests, server) = start_mock(MockMode::GitLab).await;
    let repository =
        parse_public_repository_url("https://gitlab.com/group/subgroup/project").unwrap();

    let response = test_client(&api_base)
        .get_repository_metadata(&repository, None, None)
        .await
        .unwrap();
    let metadata = fresh_metadata(response);

    assert_eq!(metadata.external_repo_id, "6789");
    assert_eq!(metadata.repo_full_name, "group/subgroup/project");
    assert_eq!(
        requests.lock().unwrap()[0].1,
        "/api/v4/projects/group%2Fsubgroup%2Fproject"
    );

    server.abort();
}

#[tokio::test]
async fn repository_metadata_distinguishes_rate_limit_from_permission_denial() {
    let (api_base, _requests, server) = start_mock(MockMode::RateLimited).await;
    let repository = parse_public_repository_url("https://github.com/octo/ephor").unwrap();
    let error = test_client(&api_base)
        .get_repository_metadata(&repository, None, None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        PublicScmApiError::RateLimited {
            retry_after_secs: Some(30),
            ..
        }
    ));
    server.abort();

    let (api_base, _requests, server) = start_mock(MockMode::PermissionDenied).await;
    let error = test_client(&api_base)
        .get_repository_metadata(&repository, None, None)
        .await
        .unwrap_err();
    assert_eq!(error, PublicScmApiError::PermissionDenied);
    server.abort();
}

#[tokio::test]
async fn authenticated_metadata_uses_token_only_for_the_read_api_request() {
    let (api_base, requests, server) = start_mock(MockMode::GitHub).await;
    let repository = parse_public_repository_url("https://github.com/octo/ephor").unwrap();

    let response = test_client(&api_base)
        .get_repository_metadata(&repository, Some("example-credential"), None)
        .await
        .unwrap();
    let _metadata = fresh_metadata(response);

    assert_eq!(
        requests.lock().unwrap()[0].2.as_deref(),
        Some("Bearer example-credential")
    );

    server.abort();
}

#[tokio::test]
async fn authenticated_metadata_revalidates_cached_etag_with_not_modified_response() {
    let (api_base, requests, server) = start_mock(MockMode::NotModified).await;
    let repository = parse_public_repository_url("https://github.com/octo/ephor").unwrap();

    let response = test_client(&api_base)
        .get_repository_metadata(&repository, Some("example-credential"), Some("\"repo-v1\""))
        .await
        .unwrap();
    let PublicScmApiJsonResponse::NotModified {
        rate_limit, etag, ..
    } = response
    else {
        panic!("conditional metadata request should reuse the cached representation");
    };

    assert_eq!(etag.as_deref(), Some("\"repo-v1\""));
    assert_eq!(rate_limit.remaining, Some(4999));
    assert_eq!(
        requests.lock().unwrap()[0].3.as_deref(),
        Some("\"repo-v1\"")
    );

    server.abort();
}

#[tokio::test]
async fn token_identity_provides_the_shared_quota_scope() {
    let (api_base, requests, server) = start_mock(MockMode::UserIdentity).await;

    let identity = test_client(&api_base)
        .get_token_identity(PublicScmProvider::GitHub, "example-credential")
        .await
        .unwrap();

    assert_eq!(identity.provider_user_id, 42);
    assert_eq!(identity.rate_limit.remaining, Some(4999));
    assert_eq!(
        requests.lock().unwrap()[0].2.as_deref(),
        Some("Bearer example-credential")
    );

    server.abort();
}

#[tokio::test]
async fn private_repository_is_rejected_even_when_metadata_api_is_authenticated() {
    let (api_base, _requests, server) = start_mock(MockMode::PrivateRepository).await;
    let repository = parse_public_repository_url("https://github.com/octo/ephor").unwrap();

    let error = test_client(&api_base)
        .get_repository_metadata(&repository, Some("example-credential"), None)
        .await
        .unwrap_err();
    assert_eq!(error, PublicScmApiError::NotPublic);

    server.abort();
}
