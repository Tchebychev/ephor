use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::{HeaderValue, Method, Request, Response, StatusCode};
use axum::routing::any;
use axum::Router;
use ephor_server::integrations::git_smart_http::{GitSmartHttpClient, GitSmartHttpError};
use ephor_server::net::{OutboundHttpClient, OutboundHttpConfig, ProxyMode, SsrfPolicy};
use tokio::net::TcpListener;

type RecordedRequest = (Method, String, Vec<u8>);
type RequestLog = Arc<Mutex<Vec<RecordedRequest>>>;

#[derive(Clone, Copy)]
enum MockMode {
    V2,
    V2ServicePreamble,
    V2ResponseEnd,
    V0,
    RateLimited,
    Redirect,
    Oversized,
}

#[derive(Clone)]
struct MockState {
    mode: MockMode,
    requests: RequestLog,
}

async fn mock_git_http(State(state): State<MockState>, request: Request<Body>) -> Response<Body> {
    let method = request.method().clone();
    let uri = request.uri().to_string();
    let headers = request.headers().clone();
    let body = to_bytes(request.into_body(), 1024 * 1024)
        .await
        .expect("read test request body")
        .to_vec();
    state
        .requests
        .lock()
        .expect("lock request log")
        .push((method.clone(), uri.clone(), body));

    match (state.mode, method) {
        (MockMode::RateLimited, Method::GET) => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            response
                .headers_mut()
                .insert("retry-after", HeaderValue::from_static("45"));
            response
        }
        (MockMode::Redirect, Method::GET) => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::MOVED_PERMANENTLY;
            response.headers_mut().insert(
                "location",
                HeaderValue::from_static("https://example.com/repo.git"),
            );
            response
        }
        (MockMode::Oversized, Method::GET) => git_response(vec![b'x'; 16 * 1024 * 1024 + 1]),
        (MockMode::V2 | MockMode::V2ServicePreamble | MockMode::V2ResponseEnd, Method::GET) => {
            assert_eq!(
                headers
                    .get("git-protocol")
                    .and_then(|value| value.to_str().ok()),
                Some("version=2")
            );
            let mut body = Vec::new();
            if matches!(state.mode, MockMode::V2ServicePreamble) {
                body.extend(pkt_line("# service=git-upload-pack\n"));
                body.extend_from_slice(b"0000");
            }
            body.extend(pkt_line("version 2\n"));
            body.extend(pkt_line("ls-refs\n"));
            body.extend(b"0000");
            git_response(body)
        }
        (MockMode::V2 | MockMode::V2ServicePreamble | MockMode::V2ResponseEnd, Method::POST) => {
            assert!(uri.ends_with("/git-upload-pack"));
            assert!(headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("application/x-git-upload-pack-request")));
            let request_body = state.requests.lock().unwrap().last().unwrap().2.clone();
            let request_text = String::from_utf8_lossy(&request_body);
            assert!(request_text.contains("command=ls-refs\n"));
            assert!(request_text.contains("ref-prefix refs/heads/\n"));
            assert!(request_text.contains("ref-prefix refs/tags/\n"));

            let mut body = pkt_line(&format!("{OID_A} HEAD symref-target:refs/heads/main\n"));
            body.extend(pkt_line(&format!("{OID_A} refs/heads/main\n")));
            body.extend(pkt_line(&format!("{OID_B} refs/heads/feature/checkout\n")));
            body.extend(pkt_line(&format!("{OID_C} refs/tags/v1.0\n")));
            body.extend(pkt_line(&format!("{OID_C} refs/tags/v1.0^{{}}\n")));
            body.extend(pkt_line(&format!("{OID_D} refs/pull/42/head\n")));
            body.extend(b"0000");
            if matches!(state.mode, MockMode::V2ResponseEnd) {
                body.extend(b"0002");
            }
            git_response(body)
        }
        (MockMode::V0, Method::GET) => {
            let mut body = pkt_line("# service=git-upload-pack\n");
            body.extend(b"0000");
            body.extend(pkt_line(&format!(
                "{OID_A} HEAD\0multi_ack symref=HEAD:refs/heads/main\n"
            )));
            body.extend(pkt_line(&format!("{OID_A} refs/heads/main\n")));
            body.extend(pkt_line(&format!("{OID_B} refs/heads/feature/checkout\n")));
            body.extend(pkt_line(&format!("{OID_C} refs/tags/v1.0\n")));
            body.extend(pkt_line(&format!("{OID_C} refs/tags/v1.0^{{}}\n")));
            body.extend(pkt_line(&format!("{OID_D} refs/pull/42/head\n")));
            body.extend(b"0000");
            git_response(body)
        }
        _ => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
            response
        }
    }
}

const OID_A: &str = "1111111111111111111111111111111111111111";
const OID_B: &str = "2222222222222222222222222222222222222222";
const OID_C: &str = "3333333333333333333333333333333333333333";
const OID_D: &str = "4444444444444444444444444444444444444444";

fn pkt_line(payload: &str) -> Vec<u8> {
    let mut packet = format!("{:04x}", payload.len() + 4).into_bytes();
    packet.extend_from_slice(payload.as_bytes());
    packet
}

fn git_response(body: Vec<u8>) -> Response<Body> {
    let mut response = Response::new(Body::from(body));
    response.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("application/x-git-upload-pack-advertisement"),
    );
    response
}

async fn start_mock(mode: MockMode) -> (String, RequestLog, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .fallback(any(mock_git_http))
        .with_state(MockState {
            mode,
            requests: Arc::clone(&requests),
        });
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}/owner/repo.git"), requests, server)
}

fn test_client() -> GitSmartHttpClient {
    let policy = SsrfPolicy::new()
        .allow_http(true)
        .allow_loopback_for_tests()
        .allow_cidr("127.0.0.1/32")
        .unwrap();
    let http = OutboundHttpClient::new(
        OutboundHttpConfig::with_ssrf_policy(policy).with_proxy(ProxyMode::Disabled),
    )
    .unwrap();
    GitSmartHttpClient::new(http)
}

#[tokio::test]
async fn protocol_v2_lists_only_branches_and_tags_and_resolves_head_symref() {
    let (clone_url, requests, server) = start_mock(MockMode::V2).await;

    let inventory = test_client().list_references(&clone_url).await.unwrap();

    assert_eq!(
        inventory.protocol,
        ephor_server::integrations::git_smart_http::GitSmartHttpProtocol::V2
    );
    assert_eq!(inventory.default_branch.as_deref(), Some("main"));
    assert_eq!(inventory.references.len(), 3);
    assert!(inventory
        .references
        .iter()
        .any(|reference| reference.name == "feature/checkout"));
    assert!(!inventory
        .references
        .iter()
        .any(|reference| reference.name.starts_with("pull/")));
    assert_eq!(requests.lock().unwrap().len(), 2);

    server.abort();
}

#[tokio::test]
async fn protocol_v2_accepts_response_end_after_the_reference_flush() {
    let (clone_url, _requests, server) = start_mock(MockMode::V2ResponseEnd).await;

    let result = test_client().list_references(&clone_url).await;

    server.abort();
    assert!(
        result.is_ok(),
        "valid Git protocol v2 response-end was rejected: {result:?}"
    );
}

#[tokio::test]
async fn protocol_v2_accepts_http_service_preamble_before_capabilities() {
    let (clone_url, _requests, server) = start_mock(MockMode::V2ServicePreamble).await;

    let result = test_client().list_references(&clone_url).await;

    server.abort();
    assert!(
        result.is_ok(),
        "valid GitHub-style protocol v2 preamble was rejected: {result:?}"
    );
}

#[tokio::test]
async fn protocol_v0_fallback_filters_pull_refs_and_peeled_tags() {
    let (clone_url, requests, server) = start_mock(MockMode::V0).await;

    let inventory = test_client().list_references(&clone_url).await.unwrap();

    assert_eq!(
        inventory.protocol,
        ephor_server::integrations::git_smart_http::GitSmartHttpProtocol::V0
    );
    assert_eq!(inventory.default_branch.as_deref(), Some("main"));
    assert_eq!(inventory.references.len(), 3);
    assert_eq!(requests.lock().unwrap().len(), 1);

    server.abort();
}

#[tokio::test]
async fn git_http_rate_limit_preserves_retry_after() {
    let (clone_url, _requests, server) = start_mock(MockMode::RateLimited).await;

    let error = test_client().list_references(&clone_url).await.unwrap_err();
    assert!(matches!(
        error,
        GitSmartHttpError::RateLimited {
            retry_after_secs: Some(45)
        }
    ));

    server.abort();
}

#[tokio::test]
async fn redirects_are_rejected_without_following_them() {
    let (clone_url, requests, server) = start_mock(MockMode::Redirect).await;

    let error = test_client().list_references(&clone_url).await.unwrap_err();
    assert_eq!(error, GitSmartHttpError::Redirect);
    assert_eq!(requests.lock().unwrap().len(), 1);

    server.abort();
}

#[tokio::test]
async fn response_body_is_bounded_even_when_content_length_is_not_trusted() {
    let (clone_url, _requests, server) = start_mock(MockMode::Oversized).await;

    let error = test_client().list_references(&clone_url).await.unwrap_err();
    assert_eq!(error, GitSmartHttpError::ResponseTooLarge);

    server.abort();
}
