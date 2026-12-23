#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use ephor_core::dependencies::{DependencyGraph, Ecosystem, GraphCompleteness};
use ephor_resolver::{Credential, FetchError, Fetcher};

pub fn fixtures(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(path)
}

/// Paths requested from a stub server, with their `Authorization` header.
pub type Requests = Arc<Mutex<Vec<(String, Option<String>)>>>;

pub struct Response {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

pub fn status(status: u16) -> Response {
    Response {
        status,
        location: None,
        body: Vec::new(),
    }
}

/// Serves one request per connection on a random local port.
pub fn serve(
    handler: impl Fn(&str, Option<&str>) -> Response + Send + 'static,
) -> (String, Requests) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let requests = Requests::default();
    let recorded = Arc::clone(&requests);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request = String::new();
            if reader.read_line(&mut request).unwrap_or(0) == 0 {
                continue;
            }
            let path = request
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_string();
            let mut authorization = None;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header.trim().is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':') {
                    if name.eq_ignore_ascii_case("authorization") {
                        authorization = Some(value.trim().to_string());
                    }
                }
            }
            let response = handler(&path, authorization.as_deref());
            recorded
                .lock()
                .expect("requests")
                .push((path, authorization));
            let location = response
                .location
                .map(|location| format!("Location: {location}\r\n"))
                .unwrap_or_default();
            let head = format!(
                "HTTP/1.1 {} X\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n",
                response.status,
                response.body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&response.body);
        }
    });
    (url, requests)
}

/// Serves `root` under `prefix` to requests bearing `authorization`; 401 otherwise.
pub fn serve_directory(
    prefix: &'static str,
    root: PathBuf,
    authorization: &'static str,
) -> (String, Requests) {
    serve(move |path, header| {
        if header != Some(authorization) {
            return status(401);
        }
        let Some(path) = path.strip_prefix(prefix) else {
            return status(404);
        };
        match std::fs::read(root.join(path.trim_start_matches('/'))) {
            Ok(body) => Response {
                status: 200,
                location: None,
                body,
            },
            Err(_) => status(404),
        }
    })
}

/// Serves a directory under a URL prefix and records the requested URLs.
pub struct DirectoryFetcher {
    prefix: String,
    root: PathBuf,
    overrides: BTreeMap<String, Result<Option<Vec<u8>>, FetchError>>,
    pub requests: Mutex<Vec<(String, Option<String>)>>,
}

impl DirectoryFetcher {
    pub fn new(prefix: &str, root: PathBuf) -> Self {
        Self {
            prefix: prefix.trim_end_matches('/').to_string(),
            root,
            overrides: BTreeMap::new(),
            requests: Mutex::default(),
        }
    }

    pub fn with(mut self, url: &str, response: Result<Option<Vec<u8>>, FetchError>) -> Self {
        self.overrides.insert(url.to_string(), response);
        self
    }

    pub fn requested(&self) -> Vec<String> {
        self.requests
            .lock()
            .expect("requests")
            .iter()
            .map(|(url, _)| url.clone())
            .collect()
    }
}

impl Fetcher for DirectoryFetcher {
    fn get(
        &self,
        url: &str,
        credential: Option<&Credential>,
    ) -> Result<Option<Vec<u8>>, FetchError> {
        self.requests
            .lock()
            .expect("requests")
            .push((url.to_string(), credential.map(|c| c.username.clone())));
        if let Some(response) = self.overrides.get(url) {
            return response.clone();
        }
        let Some(path) = url.strip_prefix(&format!("{}/", self.prefix)) else {
            return Ok(None);
        };
        match std::fs::read(self.root.join(path)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(FetchError(error.to_string())),
        }
    }
}

pub fn flat(manifest: &str, ecosystem: Ecosystem) -> DependencyGraph {
    DependencyGraph {
        manifest: manifest.to_string(),
        ecosystem,
        completeness: GraphCompleteness::Flat,
        packages: Vec::new(),
        roots: Vec::new(),
        edges: Vec::new(),
    }
}

pub type Nodes = BTreeSet<String>;
pub type Edges = BTreeSet<(String, String)>;

/// Nodes and links of a graph as `name[:type][:classifier]:version:scope`; `jar` is not named.
pub fn shape(graph: &DependencyGraph) -> (Nodes, Edges) {
    let key = |index: usize| {
        let package = &graph.packages[index];
        let mut name = package.name.clone();
        for qualifier in [&package.package_type, &package.classifier]
            .into_iter()
            .flatten()
        {
            name.push(':');
            name.push_str(qualifier);
        }
        format!("{name}:{}:{}", package.version, package.scope.as_str())
    };
    let nodes = (0..graph.packages.len()).map(key).collect();
    let edges = graph.edges.iter().map(|&(a, b)| (key(a), key(b))).collect();
    (nodes, edges)
}

/// Parses `mvn dependency:tree -DoutputType=tgf` into the same shape.
pub fn tgf(text: &str) -> (Nodes, Edges) {
    let mut labels: BTreeMap<String, String> = BTreeMap::new();
    let mut nodes = Nodes::new();
    let mut edges = Edges::new();
    let mut links = false;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        if line.trim() == "#" {
            links = true;
            continue;
        }
        let mut parts = line.split_whitespace();
        let first = parts.next().expect("id");
        let second = parts.next().expect("label or id");
        if links {
            edges.insert((labels[first].clone(), labels[second].clone()));
            continue;
        }
        let fields: Vec<&str> = second.split(':').collect();
        let named = |type_: &str| {
            if type_ == "jar" {
                String::new()
            } else {
                format!(":{type_}")
            }
        };
        let key = match fields.as_slice() {
            // The root: group:artifact:packaging:version.
            [group, artifact, type_, version] => {
                format!("{group}:{artifact}{}:{version}:compile", named(type_))
            }
            [group, artifact, type_, version, scope] => {
                format!("{group}:{artifact}{}:{version}:{scope}", named(type_))
            }
            [group, artifact, type_, classifier, version, scope] => {
                format!(
                    "{group}:{artifact}{}:{classifier}:{version}:{scope}",
                    named(type_)
                )
            }
            _ => panic!("unexpected label {second}"),
        };
        nodes.insert(key.clone());
        labels.insert(first.to_string(), key);
    }
    (nodes, edges)
}

pub fn assert_same_shape(graph: &DependencyGraph, expected: &(Nodes, Edges), context: &str) {
    let (nodes, edges) = shape(graph);
    let missing: Vec<&String> = expected.0.difference(&nodes).collect();
    let extra: Vec<&String> = nodes.difference(&expected.0).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "{context}: nodes differ\n  missing: {missing:#?}\n  extra: {extra:#?}"
    );
    let missing: Vec<_> = expected.1.difference(&edges).collect();
    let extra: Vec<_> = edges.difference(&expected.1).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "{context}: edges differ\n  missing: {missing:#?}\n  extra: {extra:#?}"
    );
}
