//! Package registries used by server-side `ScanJob` dependency resolution (spec #75).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ephor_resolver::{
    Credential, FetchError, Fetcher, GoProxy, GoSettings, MavenRepository, MavenSettings,
    ResolverSettings,
};
use reqwest::{Method, StatusCode};
use sqlx::PgPool;
use tokio::runtime::Handle;
use url::Url;
use uuid::Uuid;

use crate::crypto::{self, KeyRing};
use crate::error::ServerResult;
use crate::net::{OutboundHttpClient, OutboundHttpConfig, OutboundHttpError, RedirectMode};
use crate::routes::registries::RegistryEcosystem;

/// `encrypted_secrets.purpose` of registry passwords and tokens.
pub(crate) const REGISTRY_SECRET_PURPOSE: &str = "package_registry_password";
const MAX_DOCUMENT_BYTES: usize = 10 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const DEFAULT_MAVEN_REGISTRY: &str = "https://repo.maven.apache.org/maven2/";
const DEFAULT_GO_PROXY: &str = "https://proxy.golang.org/";

#[derive(Debug, sqlx::FromRow)]
pub(crate) struct RegistryRow {
    pub ecosystem: RegistryEcosystem,
    pub name: String,
    pub url: String,
    pub username: Option<String>,
    pub secret_id: Option<Uuid>,
}

/// A configured registry with its decrypted credential.
#[derive(Debug, Clone)]
pub(crate) struct Registry {
    base: Url,
    credential: Option<Credential>,
}

/// Registries a `ScanJob` may query.
#[derive(Debug)]
pub(crate) struct RegistryAccess {
    pub settings: ResolverSettings,
    registries: Vec<Registry>,
}

/// HTTP client following registry redirects under the server SSRF policy.
pub(crate) fn registry_client(
    base: &OutboundHttpConfig,
) -> Result<OutboundHttpClient, OutboundHttpError> {
    OutboundHttpClient::new(
        base.clone()
            .with_redirect_mode(RedirectMode::ValidatedHops(MAX_REDIRECTS)),
    )
}

/// Base URL with a trailing slash, so that requests can be matched against it.
pub(crate) fn base_url(raw: &str) -> Option<Url> {
    let mut url = Url::parse(raw.trim()).ok()?;
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Some(url)
}

/// Configured registries of `organization_id` plus the default public registries.
/// Registries whose credential cannot be decrypted are reported in the warnings.
pub(crate) async fn load_registry_access(
    pool: &PgPool,
    keyring: Option<&KeyRing>,
    organization_id: Uuid,
) -> ServerResult<(RegistryAccess, Vec<String>)> {
    let rows: Vec<RegistryRow> = sqlx::query_as(
        "SELECT ecosystem, name, url, username, secret_id
         FROM package_registries
         WHERE organization_id = $1
         ORDER BY created_at, name",
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await?;

    let mut warnings = Vec::new();
    let mut registries = Vec::new();
    let mut maven = Vec::new();
    let mut proxies = Vec::new();
    for row in rows {
        let Some(base) = base_url(&row.url) else {
            warnings.push(format!("registry '{}' has an invalid URL", row.name));
            continue;
        };
        let credential = match load_credential(pool, keyring, organization_id, &row).await {
            Ok(credential) => credential,
            Err(err) => {
                tracing::warn!(error = %err, registry = %row.name, "registry credential unavailable");
                warnings.push(format!(
                    "registry '{}' skipped: its credential cannot be decrypted",
                    row.name
                ));
                continue;
            }
        };
        if row.ecosystem == RegistryEcosystem::Go {
            proxies.push(GoProxy {
                url: row.url,
                credential: None,
                fallback_on_any_error: false,
            });
        } else {
            maven.push(MavenRepository {
                id: row.name,
                url: row.url,
                credential: None,
            });
        }
        registries.push(Registry { base, credential });
    }
    if !maven.iter().any(|repository| {
        repository.url.trim_end_matches('/') == DEFAULT_MAVEN_REGISTRY.trim_end_matches('/')
    }) {
        maven.push(MavenRepository {
            id: "central".to_string(),
            url: DEFAULT_MAVEN_REGISTRY.to_string(),
            credential: None,
        });
        registries.push(Registry {
            base: base_url(DEFAULT_MAVEN_REGISTRY).expect("default Maven URL is valid"),
            credential: None,
        });
    }
    if !proxies
        .iter()
        .any(|proxy| proxy.url.trim_end_matches('/') == DEFAULT_GO_PROXY.trim_end_matches('/'))
    {
        proxies.push(GoProxy {
            url: DEFAULT_GO_PROXY.to_string(),
            credential: None,
            fallback_on_any_error: false,
        });
        registries.push(Registry {
            base: base_url(DEFAULT_GO_PROXY).expect("default Go proxy URL is valid"),
            credential: None,
        });
    }

    let settings = ResolverSettings {
        maven: Some(MavenSettings {
            repositories: maven,
            ..MavenSettings::default()
        }),
        go: Some(GoSettings {
            proxies,
            no_proxy: Vec::new(),
        }),
    };
    Ok((
        RegistryAccess {
            settings,
            registries,
        },
        warnings,
    ))
}

/// Decrypts the credential of `row`; anonymous registries have none.
pub(crate) async fn load_credential(
    pool: &PgPool,
    keyring: Option<&KeyRing>,
    organization_id: Uuid,
    row: &RegistryRow,
) -> ServerResult<Option<Credential>> {
    let Some(secret_id) = row.secret_id else {
        return Ok(None);
    };
    let keyring = keyring.ok_or_else(|| {
        crate::error::ServerError::Config("encryption keyring is not configured".to_string())
    })?;
    let secret = crypto::load_encrypted_secret(
        pool,
        keyring,
        organization_id,
        REGISTRY_SECRET_PURPOSE,
        secret_id,
    )
    .await?
    .ok_or_else(|| crate::error::ServerError::Crypto("registry secret is missing".to_string()))?;
    let password = String::from_utf8(secret.to_vec())
        .map_err(|_| crate::error::ServerError::Crypto("invalid registry secret".to_string()))?;
    Ok(Some(Credential {
        username: row.username.clone().unwrap_or_default(),
        password,
    }))
}

impl RegistryAccess {
    /// Fetcher for the blocking resolver thread; stops as soon as `cancel` is set.
    pub fn fetcher(
        &self,
        client: OutboundHttpClient,
        runtime: Handle,
        cancel: Arc<AtomicBool>,
    ) -> RegistryFetcher {
        RegistryFetcher {
            client,
            runtime,
            registries: self.registries.clone(),
            cancel,
        }
    }
}

/// Only contacts the configured registries, with their own credentials: repositories declared by
/// the scanned code are never queried, so they cannot collect those credentials.
pub(crate) struct RegistryFetcher {
    client: OutboundHttpClient,
    runtime: Handle,
    registries: Vec<Registry>,
    cancel: Arc<AtomicBool>,
}

fn configured<'a>(registries: &'a [Registry], url: &Url) -> Option<&'a Registry> {
    registries.iter().find(|registry| {
        url.scheme() == registry.base.scheme()
            && url.host_str() == registry.base.host_str()
            && url.port_or_known_default() == registry.base.port_or_known_default()
            && url.path().starts_with(registry.base.path())
    })
}

impl Fetcher for RegistryFetcher {
    fn get(&self, url: &str, _: Option<&Credential>) -> Result<Option<Vec<u8>>, FetchError> {
        if self.cancel.load(Ordering::SeqCst) {
            return Err(FetchError("the scan job was cancelled".to_string()));
        }
        let Ok(url) = Url::parse(url) else {
            return Ok(None);
        };
        let Some(registry) = configured(&self.registries, &url) else {
            return Ok(None);
        };
        self.runtime.block_on(fetch_document(
            &self.client,
            &url,
            registry.credential.as_ref(),
        ))
    }
}

/// `Ok(None)` for missing documents; errors never include the URL path or credentials.
pub(crate) async fn fetch_document(
    client: &OutboundHttpClient,
    url: &Url,
    credential: Option<&Credential>,
) -> Result<Option<Vec<u8>>, FetchError> {
    let host = url.host_str().unwrap_or("registry").to_string();
    let failed = |reason: &str| FetchError(format!("{host}: {reason}"));
    let mut request = client
        .request(Method::GET, url.as_str())
        .map_err(|err| failed(&err.to_string()))?;
    if let Some(credential) = credential {
        request = request.basic_auth(&credential.username, Some(&credential.password));
    }
    let mut response = client.execute(request).await.map_err(|err| match err {
        OutboundHttpError::Ssrf(err) => failed(&err.to_string()),
        OutboundHttpError::Http(err) => failed(&err.without_url().to_string()),
        OutboundHttpError::Config(err) => failed(&err),
    })?;
    match response.status() {
        StatusCode::NOT_FOUND | StatusCode::GONE => return Ok(None),
        status if !status.is_success() => return Err(failed(&format!("answered {status}"))),
        _ => {}
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| failed(&err.without_url().to_string()))?
    {
        if body.len() + chunk.len() > MAX_DOCUMENT_BYTES {
            return Err(failed("document exceeds the size limit"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_harness::TestServer;

    #[test]
    fn only_urls_under_a_configured_base_are_contacted() {
        let registries = vec![Registry {
            base: base_url("https://nexus.corp.local/repository/maven").expect("url"),
            credential: None,
        }];
        let matches = |url: &str| configured(&registries, &Url::parse(url).expect("url")).is_some();

        assert!(matches(
            "https://nexus.corp.local/repository/maven/a/b/1/b-1.pom"
        ));
        assert!(!matches("https://attacker.example/repository/maven/a.pom"));
        assert!(!matches("http://nexus.corp.local/repository/maven/a.pom"));
        assert!(!matches(
            "https://nexus.corp.local:8443/repository/maven/a.pom"
        ));
        assert!(!matches("https://nexus.corp.local/repository/mavenX/a.pom"));
        assert!(!matches(
            "https://nexus.corp.local/repository/maven/%2e%2e/private/a.pom"
        ));
    }

    #[tokio::test]
    async fn server_scan_registry_access_includes_public_defaults_without_configuration() {
        let Some(server) = TestServer::spawn().await else {
            return;
        };
        let organization_id = server.default_organization().id;
        let (access, warnings) = load_registry_access(server.pool(), None, organization_id)
            .await
            .expect("load default registries");
        assert_eq!(warnings, Vec::<String>::new());
        assert!(access
            .settings
            .maven
            .as_ref()
            .unwrap()
            .repositories
            .iter()
            .any(|repository| repository.url == DEFAULT_MAVEN_REGISTRY));
        assert!(access
            .settings
            .go
            .as_ref()
            .unwrap()
            .proxies
            .iter()
            .any(|proxy| proxy.url == DEFAULT_GO_PROXY));

        server.shutdown().await;
    }
}
