use std::collections::HashMap;

use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use ephor_server::integrations::github::client::GitHubApiClient;
use ephor_server::integrations::gitlab::client::GitLabClient;
use ephor_server::net::{OutboundHttpClient, OutboundHttpConfig, ProxyMode, SsrfPolicy};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

async fn gitlab_branches(
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    if headers
        .get("private-token")
        .and_then(|value| value.to_str().ok())
        != Some("test-gitlab-token")
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let page = params
        .get("page")
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or_default();
    let branches = match page {
        1 => {
            let mut branches = (0..100)
                .map(|index| {
                    json!({
                        "name": format!("feature-{index:03}"),
                        "commit": { "committed_date": "2026-12-23T21:10:00Z" }
                    })
                })
                .collect::<Vec<_>>();
            branches[0] = json!({
                "name": "feature/checkout",
                "commit": { "committed_date": "2026-12-23T21:10:00Z" }
            });
            Value::Array(branches)
        }
        2 => json!([{
            "name": "main",
            "commit": { "committed_date": "2026-12-24T00:14:00Z" }
        }]),
        _ => json!([]),
    };

    Ok(Json(branches))
}

async fn gitlab_tags(headers: HeaderMap) -> Result<Json<Value>, StatusCode> {
    if headers
        .get("private-token")
        .and_then(|value| value.to_str().ok())
        != Some("test-gitlab-token")
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    Ok(Json(json!([{ "name": "v2.4.0" }])))
}

async fn github_graphql(
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    if headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        != Some("Bearer test-installation-token")
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let owner = request["variables"]["owner"].as_str().unwrap_or_default();
    if owner == "missing" {
        return Ok(Json(json!({
            "errors": [{ "message": "repository unavailable" }]
        })));
    }
    let prefix = request["variables"]["refPrefix"]
        .as_str()
        .unwrap_or_default();
    let after = request["variables"]["after"].as_str();
    let (refs, has_next_page, end_cursor) = match (prefix, after) {
        ("refs/heads/", None) => (
            json!([{
                "name": "feature/checkout",
                "target": { "committedDate": "2026-12-23T21:10:00Z" }
            }]),
            true,
            Some("heads-page-2"),
        ),
        ("refs/heads/", Some("heads-page-2")) => (
            json!([{
                "name": "main",
                "target": { "committedDate": "2026-12-24T00:14:00Z" }
            }]),
            false,
            None,
        ),
        ("refs/tags/", None) => (json!([{ "name": "v2.4.0", "target": null }]), false, None),
        other => panic!("unexpected Git reference request: {other:?}"),
    };

    Ok(Json(json!({
        "data": {
            "repository": {
                "refs": {
                    "nodes": refs,
                    "pageInfo": {
                        "hasNextPage": has_next_page,
                        "endCursor": end_cursor
                    }
                }
            }
        }
    })))
}

#[tokio::test]
async fn github_reference_inventory_returns_branch_activity_and_tags() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/api/graphql", post(github_graphql))
        .into_make_service();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let policy = SsrfPolicy::new()
        .allow_http(true)
        .allow_loopback_for_tests()
        .allow_cidr("127.0.0.1/32")
        .unwrap();
    let http = OutboundHttpClient::new(
        OutboundHttpConfig::with_ssrf_policy(policy).with_proxy(ProxyMode::Disabled),
    )
    .unwrap();
    let api = GitHubApiClient::new(&format!("http://{address}/api/v3"), http);

    let references = api
        .list_repository_references("test-installation-token", "octo", "payments")
        .await
        .unwrap();

    assert_eq!(references.len(), 3);
    let feature = references
        .iter()
        .find(|reference| reference.name == "feature/checkout")
        .unwrap();
    assert_eq!(
        feature.last_activity_at.unwrap().to_rfc3339(),
        "2026-12-23T21:10:00+00:00"
    );

    let tag = references
        .iter()
        .find(|reference| reference.name == "v2.4.0")
        .unwrap();
    assert_eq!(tag.kind, ephor_server::git_refs::GitRefKind::Tag);
    assert!(tag.last_activity_at.is_none());

    let error = api
        .list_repository_references("test-installation-token", "missing", "payments")
        .await
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("GraphQL reference query returned errors"));

    server.abort();
}

#[tokio::test]
async fn gitlab_reference_inventory_returns_branch_activity_and_tags_without_activity() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route(
            "/api/v4/projects/{project_id}/repository/branches",
            get(gitlab_branches),
        )
        .route(
            "/api/v4/projects/{project_id}/repository/tags",
            get(gitlab_tags),
        )
        .into_make_service();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let policy = SsrfPolicy::new()
        .allow_http(true)
        .allow_loopback_for_tests()
        .allow_cidr("127.0.0.1/32")
        .unwrap();
    let http = OutboundHttpClient::new(
        OutboundHttpConfig::with_ssrf_policy(policy).with_proxy(ProxyMode::Disabled),
    )
    .unwrap();
    let client = GitLabClient::new(
        format!("http://{address}"),
        Zeroizing::new("test-gitlab-token".to_string()),
        http,
    )
    .unwrap();

    let references = client.list_project_references(42).await.unwrap();

    assert_eq!(references.len(), 102);
    let branch = references
        .iter()
        .find(|reference| reference.name == "feature/checkout")
        .unwrap();
    assert_eq!(
        branch.last_activity_at.unwrap().to_rfc3339(),
        "2026-12-23T21:10:00+00:00"
    );

    let tag = references
        .iter()
        .find(|reference| reference.name == "v2.4.0")
        .unwrap();
    assert_eq!(tag.kind, ephor_server::git_refs::GitRefKind::Tag);
    assert!(tag.last_activity_at.is_none());

    server.abort();
}
