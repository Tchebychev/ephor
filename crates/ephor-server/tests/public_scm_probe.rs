mod common;

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::{HeaderValue, Method, Request, Response, StatusCode};
use axum::routing::any;
use axum::Router;
use common::{git_advertisement_response as git_response, loopback_test_ssrf_policy, pkt_line};
use ephor_server::integrations::git_smart_http::GitSmartHttpClient;
use ephor_server::integrations::public_scm::{
    parse_public_repository_url, probe_public_repository, PublicRepositoryUrl, PublicScmApiClient,
    PublicScmApiError, PublicScmProbeError,
};
use ephor_server::net::{OutboundHttpClient, OutboundHttpConfig, ProxyMode};
use tokio::net::TcpListener;

const OID_MAIN: &str = "1111111111111111111111111111111111111111";
const OID_TAG: &str = "2222222222222222222222222222222222222222";

#[derive(Clone)]
struct ProbeState {
    private: bool,
}

async fn mock_probe_server(
    State(state): State<ProbeState>,
    request: Request<Body>,
) -> Response<Body> {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let _ = to_bytes(request.into_body(), 1024 * 1024).await.unwrap();

    match (method, path.as_str()) {
        (Method::GET, "/api/repos/octo/ephor") => {
            let body = format!(
                r#"{{"id":12345,"full_name":"octo/ephor","private":{},"default_branch":"main"}}"#,
                state.private
            );
            json_response(body)
        }
        (Method::GET, "/owner/repo.git/info/refs") => {
            let mut body = pkt_line("version 2\n");
            body.extend(pkt_line("ls-refs\n"));
            body.extend_from_slice(b"0000");
            git_response(body)
        }
        (Method::POST, "/owner/repo.git/git-upload-pack") => {
            let mut body = pkt_line(&format!("{OID_MAIN} HEAD symref-target:refs/heads/main\n"));
            body.extend(pkt_line(&format!("{OID_MAIN} refs/heads/main\n")));
            body.extend(pkt_line(&format!("{OID_TAG} refs/tags/v1.0\n")));
            body.extend_from_slice(b"0000");
            git_response(body)
        }
        _ => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::NOT_FOUND;
            response
        }
    }
}

fn json_response(body: String) -> Response<Body> {
    let mut response = Response::new(Body::from(body));
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    response
}

async fn start_server(private: bool) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .fallback(any(mock_probe_server))
        .with_state(ProbeState { private });
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}"), server)
}

fn test_clients(base: &str) -> (PublicScmApiClient, GitSmartHttpClient) {
    let http = OutboundHttpClient::new(
        OutboundHttpConfig::with_ssrf_policy(loopback_test_ssrf_policy())
            .with_proxy(ProxyMode::Disabled),
    )
    .unwrap();
    (
        PublicScmApiClient::with_test_api_bases(
            http.clone(),
            format!("{base}/api"),
            format!("{base}/api/v4"),
        ),
        GitSmartHttpClient::new(http),
    )
}

fn local_clone_url(base: &str) -> PublicRepositoryUrl {
    let mut repository = parse_public_repository_url("https://github.com/octo/ephor").unwrap();
    repository.clone_url = format!("{base}/owner/repo.git");
    repository
}

#[tokio::test]
async fn probe_combines_anonymous_refs_with_immutable_public_repository_metadata() {
    let (base, server) = start_server(false).await;
    let (api, git) = test_clients(&base);

    let probe = probe_public_repository(&api, &git, &local_clone_url(&base), None)
        .await
        .unwrap();

    assert_eq!(probe.external_repo_id, "12345");
    assert_eq!(probe.repo_full_name, "octo/ephor");
    assert_eq!(probe.default_branch.as_deref(), Some("main"));
    assert_eq!(probe.references.len(), 2);

    server.abort();
}

#[tokio::test]
async fn probe_rejects_a_repository_that_is_private_in_provider_metadata() {
    let (base, server) = start_server(true).await;
    let (api, git) = test_clients(&base);

    let error = probe_public_repository(&api, &git, &local_clone_url(&base), None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        PublicScmProbeError::Api(PublicScmApiError::NotPublic)
    ));

    server.abort();
}
