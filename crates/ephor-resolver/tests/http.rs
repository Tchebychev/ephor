//! `HttpFetcher` and private repositories against a local, authenticated stub server.

mod common;

use std::time::Duration;

use common::{
    assert_same_shape, fixtures, flat, serve, serve_directory, status, tgf, Requests, Response,
};
use ephor_core::dependencies::{Ecosystem, GraphCompleteness, PackageOrigin};
use ephor_resolver::{
    resolve, Credential, Fetcher, HttpFetcher, MavenRepository, MavenSettings, ResolverSettings,
};

const PASSWORD: &str = "s3cret-pass";
// base64("deploy:s3cret-pass")
const AUTHORIZATION: &str = "Basic ZGVwbG95OnMzY3JldC1wYXNz";

/// The fixture repository behind basic authentication.
fn repository() -> (String, Requests) {
    serve_directory("/maven2/", fixtures("maven/repo"), AUTHORIZATION)
}

fn settings(url: &str, password: &str) -> ResolverSettings {
    ResolverSettings {
        maven: Some(MavenSettings {
            repositories: vec![MavenRepository {
                id: "private".to_string(),
                url: format!("{url}/maven2"),
                credential: Some(Credential {
                    username: "deploy".to_string(),
                    password: password.to_string(),
                }),
            }],
            ..MavenSettings::default()
        }),
        go: None,
    }
}

#[test]
fn a_private_repository_with_authentication_gives_the_full_tree() {
    let (url, requests) = repository();
    let settings = settings(&url, PASSWORD);
    let project = fixtures("maven/projects/mediation");
    let mut graphs = vec![flat("pom.xml", Ecosystem::Maven)];
    let warnings = resolve(&project, &mut graphs, &settings, &HttpFetcher::new());
    let expected = tgf(&std::fs::read_to_string(project.join("dependency-tree.tgf")).expect("tgf"));
    assert_same_shape(&graphs[0], &expected, &format!("{warnings:?}"));
    assert_eq!(graphs[0].completeness, GraphCompleteness::Complete);
    assert!(graphs[0]
        .packages
        .iter()
        .filter(|p| p.origin != PackageOrigin::Workspace)
        .all(|p| p.origin == PackageOrigin::PrivateRegistry
            && p.registry_host.as_deref() == url.strip_prefix("http://")));
    assert!(requests
        .lock()
        .expect("requests")
        .iter()
        .all(|(_, auth)| auth.as_deref() == Some(AUTHORIZATION)));
    let output = format!("{graphs:?}{warnings:?}{settings:?}");
    assert!(!output.contains(PASSWORD), "{output}");
}

#[test]
fn a_refused_repository_marks_packages_and_leaks_nothing() {
    let (url, _) = repository();
    let settings = settings(&url, "wrong-password");
    let mut graphs = vec![flat("pom.xml", Ecosystem::Maven)];
    let warnings = resolve(
        &fixtures("maven/projects/mediation"),
        &mut graphs,
        &settings,
        &HttpFetcher::new(),
    );
    let graph = &graphs[0];
    assert_eq!(graph.completeness, GraphCompleteness::Partial);
    let direct = graph.direct_dependencies();
    assert_ne!(direct.len(), 0);
    for index in direct {
        let problem = graph.packages[index].problem.as_deref().unwrap_or_default();
        assert!(
            problem.contains("HTTP 401") || problem.contains("keeps failing"),
            "{problem}"
        );
    }
    let output = format!("{graphs:?}{warnings:?}{settings:?}");
    assert!(!output.contains("wrong-password"), "{output}");
}

#[test]
fn credentials_stay_on_the_requested_origin() {
    let (other, other_requests) = serve(|_, _| Response {
        status: 200,
        location: None,
        body: b"moved".to_vec(),
    });
    let target = other.clone();
    let (url, requests) = serve(move |_, _| Response {
        status: 302,
        location: Some(format!("{target}/elsewhere")),
        body: Vec::new(),
    });
    let credential = Credential {
        username: "deploy".to_string(),
        password: PASSWORD.to_string(),
    };
    let body = HttpFetcher::new()
        .get(&format!("{url}/a.pom"), Some(&credential))
        .expect("redirected");
    assert_eq!(body.as_deref(), Some(b"moved".as_slice()));
    assert_eq!(
        requests.lock().expect("requests")[0].1.as_deref(),
        Some(AUTHORIZATION)
    );
    assert_eq!(other_requests.lock().expect("requests")[0].1, None);
}

#[test]
fn responses_are_bounded_and_missing_documents_are_none() {
    let (url, _) = serve(|path, _| {
        if path == "/big" {
            Response {
                status: 200,
                location: None,
                body: vec![b'x'; 2_000],
            }
        } else {
            status(404)
        }
    });
    let fetcher = HttpFetcher::with_limits(Duration::from_secs(10), 1_000);
    assert_eq!(fetcher.get(&format!("{url}/absent"), None), Ok(None));
    let error = fetcher
        .get(&format!("{url}/big"), None)
        .expect_err("too large");
    assert!(error.to_string().contains("too large"), "{error}");
    assert!(fetcher.get("ftp://example.test/a", None).is_err());
}
