use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ephor_server::net::{
    AllowedHost, DnsLookup, OutboundHttpClient, OutboundHttpConfig, OutboundHttpError, ProxyConfig,
    ProxyMode, RedirectMode, SsrfError, SsrfPinnedResolver, SsrfPolicy,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig as RustlsServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

#[derive(Debug)]
struct SequenceDnsLookup {
    responses: Mutex<VecDeque<Vec<IpAddr>>>,
    calls: AtomicUsize,
}

impl SequenceDnsLookup {
    fn new(responses: Vec<Vec<IpAddr>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl DnsLookup for SequenceDnsLookup {
    fn lookup(
        &self,
        _host: String,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let next = self
            .responses
            .lock()
            .expect("mutex not poisoned")
            .pop_front();
        Box::pin(async move { next.ok_or_else(|| "no more mock DNS responses".to_string()) })
    }
}

#[test]
fn ssrf_policy_unconditionally_blocks_imds_loopback_and_ipv4_mapped_ipv6() {
    let policy = SsrfPolicy::new();

    let blocked_urls = [
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.170.2/v2/credentials",
        "https://127.0.0.1/admin",
        "https://127.255.255.254/admin",
        "https://[::1]/admin",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[::ffff:127.0.0.1]/admin",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://100.100.100.200/latest/meta-data/",
        "https://192.0.0.192/opc/v2/instance/",
        "https://0.0.0.0/",
        "https://[::]/",
        "https://[fe80::1]/",
        "https://224.0.0.1/",
        "https://255.255.255.255/",
        "https://192.0.2.10/",
        "https://198.18.0.1/",
        "https://[ff02::1]/",
        "https://[2001:db8::1]/",
        "https://localhost/secret",
        "https://api.localhost/secret",
        "https://metadata.google.internal/computeMetadata/v1/",
    ];

    for raw in blocked_urls {
        let err = policy
            .parse_and_validate_url(raw)
            .expect_err(&format!("URL must be unconditionally blocked: {raw}"));
        assert!(
            matches!(
                err,
                SsrfError::UnconditionallyBlockedIp { .. }
                    | SsrfError::UnconditionallyBlockedHost { .. }
            ),
            "expected unconditional block for {raw}, got {err:?}"
        );
    }

    // NAT64 well-known prefix embedding IMDS 169.254.169.254 (64:ff9b::a9fe:a9fe) must also be blocked.
    let nat64_imds = IpAddr::from_str("64:ff9b::a9fe:a9fe").unwrap();
    assert!(
        matches!(
            policy.check_ip(nat64_imds, None, Some(443)),
            Err(SsrfError::UnconditionallyBlockedIp { .. })
        ),
        "NAT64-embedded IMDS IP must be unconditionally blocked"
    );
}

#[test]
fn ssrf_policy_denies_rfc1918_cgnat_ula_by_default_and_rejects_bad_urls() {
    let policy = SsrfPolicy::new();

    let private_urls = [
        "https://10.0.0.5/api/v4",
        "https://172.16.0.10/api/v4",
        "https://192.168.1.10/api/v4",
        "https://100.64.0.1/api",
        "https://[fc00::1]/api",
        "https://[fd12:3456::1]/api",
        "https://[::ffff:10.0.0.5]/api",
    ];
    for raw in private_urls {
        let err = policy
            .parse_and_validate_url(raw)
            .expect_err(&format!("private URL must be denied by default: {raw}"));
        assert!(
            matches!(err, SsrfError::PrivateIpDenied { .. }),
            "expected PrivateIpDenied for {raw}, got {err:?}"
        );
    }

    // Public IP is allowed.
    policy
        .parse_and_validate_url("https://93.184.216.34/hooks")
        .expect("globally routable public IP should be permitted");

    // Non-HTTPS scheme blocked by default, userinfo rejected, backslashes rejected, wildcards rejected.
    assert!(policy
        .parse_and_validate_url("http://93.184.216.34/hooks")
        .is_err());
    assert!(policy.parse_and_validate_url("file:///etc/passwd").is_err());
    assert!(policy
        .parse_and_validate_url("https://user:pass@93.184.216.34/hooks")
        .is_err());
    assert!(policy
        .parse_and_validate_url("https://allowed.example.com\\@169.254.169.254/")
        .is_err());
    assert!(
        AllowedHost::parse("*.corp.local").is_err(),
        "wildcard hosts must be rejected"
    );
}

#[test]
fn admin_allowlist_permits_internal_targets_but_cannot_override_imds_or_loopback() {
    // Even if an admin mistakenly adds IMDS, loopback, 0.0.0.0/0, or localhost to the allowlist,
    // unconditional blocks MUST still hold!
    let policy = SsrfPolicy::new()
        .allow_cidr("10.20.0.0/16")
        .expect("valid RFC 1918 CIDR")
        .allow_cidr("fc00::/7")
        .expect("valid ULA CIDR")
        .allow_cidr("169.254.169.254/32")
        .expect("parsed even though ineffective")
        .allow_cidr("127.0.0.0/8")
        .expect("parsed even though ineffective")
        .allow_cidr("0.0.0.0/0")
        .expect("parsed even though ineffective")
        .allow_cidr("::/0")
        .expect("parsed even though ineffective")
        .allow_host("gitlab.corp.local:8443")
        .expect("valid exact host+port")
        .allow_host("169.254.169.254")
        .expect("parsed even though ineffective")
        .allow_host("127.0.0.1")
        .expect("parsed even though ineffective")
        .allow_host("localhost")
        .expect("parsed even though ineffective");

    // Allowlisted internal RFC 1918 & ULA targets succeed.
    policy
        .parse_and_validate_url("https://10.20.1.55/api/v4")
        .expect("allowlisted 10.20.0.0/16 must be permitted");
    policy
        .parse_and_validate_url("https://[::ffff:10.20.1.55]/api/v4")
        .expect("IPv4-mapped IPv6 inside allowlisted 10.20.0.0/16 must be permitted");
    policy
        .parse_and_validate_url("https://[fd12:3456::10]/api")
        .expect("allowlisted ULA target must be permitted");

    // Port-scoped host allowlist permits port 8443, rejects port 9999.
    policy
        .parse_and_validate_url("https://gitlab.corp.local:8443/api/v4")
        .expect("matching host+port must be permitted");
    assert!(
        matches!(
            policy.parse_and_validate_url("https://gitlab.corp.local:9999/api/v4"),
            Err(SsrfError::PortNotAllowed { .. })
        ),
        "non-matching port on port-scoped allowed host must be rejected"
    );

    // Unconditionally blocked targets MUST STILL BE BLOCKED despite 0.0.0.0/0, ::/0, and explicit entries!
    for still_blocked in [
        "https://169.254.169.254/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://100.100.100.200/latest/meta-data/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[fe80::1]/",
        "https://localhost/",
    ] {
        assert!(
            policy.parse_and_validate_url(still_blocked).is_err(),
            "unconditionally blocked target must NEVER be allowlistable: {still_blocked}"
        );
    }

    // Even an allowlisted hostname resolving to IMDS or loopback must be rejected!
    let imds_ip = IpAddr::from_str("169.254.169.254").unwrap();
    let loopback_ip = IpAddr::from_str("127.0.0.1").unwrap();
    assert!(policy
        .check_ip(imds_ip, Some("gitlab.corp.local"), Some(8443))
        .is_err());
    assert!(policy
        .check_ip(loopback_ip, Some("gitlab.corp.local"), Some(8443))
        .is_err());
}

#[tokio::test]
async fn pinned_resolver_blocks_dns_rebinding_and_mixed_poisoned_records() {
    let policy = Arc::new(SsrfPolicy::new());

    // Simulate classic TTL=0 DNS rebinding:
    // 1st lookup -> public IP 93.184.216.34 (allowed, pinned)
    // 2nd lookup -> private IP 10.0.0.5 (blocked!)
    // 3rd lookup -> cloud IMDS 169.254.169.254 (blocked!)
    // 4th lookup -> mixed [93.184.216.34, 169.254.169.254] (entire response rejected!)
    let dns = Arc::new(SequenceDnsLookup::new(vec![
        vec![IpAddr::from_str("93.184.216.34").unwrap()],
        vec![IpAddr::from_str("10.0.0.5").unwrap()],
        vec![IpAddr::from_str("169.254.169.254").unwrap()],
        vec![
            IpAddr::from_str("93.184.216.34").unwrap(),
            IpAddr::from_str("169.254.169.254").unwrap(),
        ],
    ]));

    let resolver = SsrfPinnedResolver::new(policy, dns);

    let first = resolver
        .resolve_and_validate("rebind.attacker.test")
        .await
        .expect("public IP resolution should succeed");
    assert_eq!(first, vec![IpAddr::from_str("93.184.216.34").unwrap()]);

    assert!(
        matches!(
            resolver.resolve_and_validate("rebind.attacker.test").await,
            Err(SsrfError::PrivateIpDenied { .. })
        ),
        "rebound RFC 1918 IP must be blocked"
    );

    assert!(
        matches!(
            resolver.resolve_and_validate("rebind.attacker.test").await,
            Err(SsrfError::UnconditionallyBlockedIp { .. })
        ),
        "rebound IMDS IP must be blocked"
    );

    assert!(
        matches!(
            resolver.resolve_and_validate("rebind.attacker.test").await,
            Err(SsrfError::UnconditionallyBlockedIp { .. })
        ),
        "mixed DNS response containing any blocked IP must reject the entire lookup"
    );
}

#[derive(Debug)]
struct StaticDnsLookup {
    ip: IpAddr,
}

impl DnsLookup for StaticDnsLookup {
    fn lookup(
        &self,
        _host: String,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send>> {
        let ip = self.ip;
        Box::pin(async move { Ok(vec![ip]) })
    }
}

/// Spawns a local `tokio-rustls` HTTPS server signed by a freshly generated private CA.
/// Returns `(bound_addr, private_ca_pem, abort_handle)`.
async fn spawn_private_ca_https_server(
    dns_san: &str,
) -> (SocketAddr, String, tokio::task::JoinHandle<()>) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut ca_params = CertificateParams::new(Vec::new()).expect("CA params");
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ephor Private Test Root CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().expect("CA keypair");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed CA");
    let ca_pem = ca_cert.pem();

    let mut leaf_params =
        CertificateParams::new(vec![dns_san.to_string()]).expect("server leaf params");
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, dns_san);
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().expect("server leaf keypair");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .expect("signed server cert");

    let cert_chain: Vec<CertificateDer<'static>> =
        vec![leaf_cert.der().clone(), ca_cert.der().clone()];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let tls_cfg = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .expect("valid rustls server config");
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local HTTPS listener");
    let addr = listener.local_addr().expect("listener addr");

    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let Ok(n) = tls_stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let response = if first_line.contains("GET /redirect-imds ") {
                    "HTTP/1.1 302 Found\r\nLocation: https://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                };
                let _ = tls_stream.write_all(response.as_bytes()).await;
                let _ = tls_stream.shutdown().await;
            });
        }
    });

    (addr, ca_pem, task)
}

#[tokio::test]
async fn outbound_http_client_blocks_imds_loopback_rfc1918_and_dns_rebinding() {
    let client = OutboundHttpClient::new(
        OutboundHttpConfig::default()
            .with_proxy(ProxyMode::Disabled)
            .with_timeouts(Duration::from_secs(2), Duration::from_secs(5)),
    )
    .expect("default outbound client should build");

    for blocked in [
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1:443/secret",
        "https://[::1]/secret",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[::ffff:127.0.0.1]/secret",
        "https://[fd00:ec2::254]/latest/meta-data/",
    ] {
        let err = client
            .get(blocked)
            .await
            .expect_err(&format!("client must block {blocked}"));
        assert!(
            matches!(
                err,
                OutboundHttpError::Ssrf(SsrfError::UnconditionallyBlockedIp { .. })
            ),
            "expected UnconditionallyBlockedIp for {blocked}, got {err:?}"
        );
    }

    for private in ["https://10.0.0.5/api", "https://192.168.1.10/api"] {
        let err = client
            .get(private)
            .await
            .expect_err(&format!("client must block private target {private}"));
        assert!(
            matches!(
                err,
                OutboundHttpError::Ssrf(SsrfError::PrivateIpDenied { .. })
            ),
            "expected PrivateIpDenied for {private}, got {err:?}"
        );
    }

    // DNS rebinding through the real reqwest pipeline:
    // Resolver returns 169.254.169.254 -> reqwest calls SsrfPinnedResolver -> surfaced as SsrfError!
    let rebind_dns = Arc::new(SequenceDnsLookup::new(vec![
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
    ]));
    let rebind_client = OutboundHttpClient::with_dns_lookup(
        OutboundHttpConfig::default()
            .with_proxy(ProxyMode::Disabled)
            .with_timeouts(Duration::from_secs(2), Duration::from_secs(5)),
        rebind_dns,
    )
    .expect("client with custom resolver should build");

    let err_imds = rebind_client
        .get("https://rebind.attacker.test/hook")
        .await
        .expect_err("rebound IMDS target must fail");
    assert!(
        matches!(
            err_imds,
            OutboundHttpError::Ssrf(SsrfError::UnconditionallyBlockedIp { .. })
        ),
        "expected UnconditionallyBlockedIp via pinned resolver, got {err_imds:?}"
    );

    let err_priv = rebind_client
        .get("https://rebind.attacker.test/hook")
        .await
        .expect_err("rebound RFC 1918 target must fail");
    assert!(
        matches!(
            err_priv,
            OutboundHttpError::Ssrf(SsrfError::PrivateIpDenied { .. })
        ),
        "expected PrivateIpDenied via pinned resolver, got {err_priv:?}"
    );
}

#[tokio::test]
async fn outbound_http_client_trusts_private_ca_pem_and_path() {
    let (addr, ca_pem, server_task) = spawn_private_ca_https_server("gitlab.corp.local").await;
    let url = format!("https://gitlab.corp.local:{}/api/v4/version", addr.port());
    let dns: Arc<dyn DnsLookup> = Arc::new(StaticDnsLookup {
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
    });

    // 1. Without allowlisting gitlab.corp.local, SSRF policy denies before TLS handshake.
    let unallowlisted_client = OutboundHttpClient::with_dns_lookup(
        OutboundHttpConfig::with_ssrf_policy(SsrfPolicy::new().allow_loopback_for_tests())
            .with_extra_ca_cert_pem(ca_pem.as_bytes())
            .with_proxy(ProxyMode::Disabled),
        dns.clone(),
    )
    .expect("client should build");
    assert!(matches!(
        unallowlisted_client.get(&url).await,
        Err(OutboundHttpError::Ssrf(SsrfError::PrivateIpDenied { .. }))
    ));

    // 2. Allowlisted host WITHOUT private CA fails TLS certificate verification.
    let allowlisted_policy = SsrfPolicy::new()
        .allow_loopback_for_tests()
        .allow_host(&format!("gitlab.corp.local:{}", addr.port()))
        .expect("host allowlist entry");
    let untrusted_client = OutboundHttpClient::with_dns_lookup(
        OutboundHttpConfig::with_ssrf_policy(allowlisted_policy.clone())
            .with_proxy(ProxyMode::Disabled),
        dns.clone(),
    )
    .expect("client without extra CA should build");
    assert!(matches!(
        untrusted_client.get(&url).await,
        Err(OutboundHttpError::Http(_))
    ));

    // 3. Allowlisted host WITH private CA via `extra_ca_certs_pem` succeeds over real TLS.
    let trusted_pem_client = OutboundHttpClient::with_dns_lookup(
        OutboundHttpConfig::with_ssrf_policy(allowlisted_policy.clone())
            .with_extra_ca_cert_pem(ca_pem.as_bytes())
            .with_proxy(ProxyMode::Disabled),
        dns.clone(),
    )
    .expect("client with PEM CA should build");
    let resp = trusted_pem_client
        .get(&url)
        .await
        .expect("TLS handshake with injected private CA PEM must succeed");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.expect("body text"), "{\"ok\":true}");

    // 4. Loading private CA bundle from disk (`extra_ca_certs_path`) also succeeds.
    let ca_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join(format!("test-private-ca-{}.pem", Uuid::new_v4().simple()));
    std::fs::write(&ca_file, ca_pem.as_bytes()).expect("write temporary CA PEM in target/");
    let path_client_res = OutboundHttpClient::with_dns_lookup(
        OutboundHttpConfig::with_ssrf_policy(allowlisted_policy)
            .with_extra_ca_certs_path(&ca_file)
            .with_proxy(ProxyMode::Disabled),
        dns,
    );
    let _ = std::fs::remove_file(&ca_file);

    let trusted_path_client = path_client_res.expect("client with CA file path should build");
    let path_resp = trusted_path_client
        .get(&url)
        .await
        .expect("TLS handshake with CA bundle loaded from path must succeed");
    assert_eq!(path_resp.status(), reqwest::StatusCode::OK);

    // 5. Corrupt PEM bundle fails fast at client construction time.
    let bad_pem = OutboundHttpClient::new(
        OutboundHttpConfig::default().with_extra_ca_cert_pem(b"not-a-valid-pem-cert"),
    );
    assert!(matches!(bad_pem, Err(OutboundHttpError::Config(_))));

    server_task.abort();
}

#[tokio::test]
async fn outbound_http_client_blocks_redirects_by_default_and_revalidates_redirect_hops() {
    let (addr, ca_pem, server_task) = spawn_private_ca_https_server("gitlab.corp.local").await;
    let redirect_url = format!("https://gitlab.corp.local:{}/redirect-imds", addr.port());
    let dns: Arc<dyn DnsLookup> = Arc::new(StaticDnsLookup {
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
    });
    let allowlisted_policy = SsrfPolicy::new()
        .allow_loopback_for_tests()
        .allow_host(&format!("gitlab.corp.local:{}", addr.port()))
        .expect("host allowlist entry");

    // Default RedirectMode::None does NOT follow 302 redirects; returns 302 directly.
    let no_redirect_client = OutboundHttpClient::with_dns_lookup(
        OutboundHttpConfig::with_ssrf_policy(allowlisted_policy.clone())
            .with_extra_ca_cert_pem(ca_pem.as_bytes())
            .with_proxy(ProxyMode::Disabled),
        dns.clone(),
    )
    .expect("no-redirect client should build");
    let redirect_resp = no_redirect_client
        .get(&redirect_url)
        .await
        .expect("Policy::none should return 302 without following");
    assert_eq!(redirect_resp.status(), reqwest::StatusCode::FOUND);

    // RedirectMode::ValidatedHops re-validates hop target and BLOCKS redirect to IMDS.
    let validated_redirect_client = OutboundHttpClient::with_dns_lookup(
        OutboundHttpConfig::with_ssrf_policy(allowlisted_policy)
            .with_extra_ca_cert_pem(ca_pem.as_bytes())
            .with_redirect_mode(RedirectMode::ValidatedHops(3))
            .with_proxy(ProxyMode::Disabled),
        dns,
    )
    .expect("client with validated redirects should build");
    let redir_err = validated_redirect_client
        .get(&redirect_url)
        .await
        .expect_err("redirect to IMDS must be blocked by validated redirect policy");
    assert!(matches!(
        redir_err,
        OutboundHttpError::Ssrf(SsrfError::UnconditionallyBlockedIp { .. })
    ));

    server_task.abort();
}

#[tokio::test]
async fn outbound_http_client_honors_proxy_and_no_proxy_and_redacts_proxy_credentials() {
    // Verify ProxyConfig Debug redacts embedded proxy credentials.
    let proxy_user = "proxy-user";
    let proxy_cred = ["synthetic", "cred", "9876"].join("-");
    let proxy_cfg_with_creds = ProxyConfig {
        https_proxy: Some(format!(
            "http://{proxy_user}:{proxy_cred}@proxy.corp.local:3128"
        )),
        http_proxy: None,
        no_proxy: Some("direct.corp.local".into()),
    };
    let debug_str = format!("{proxy_cfg_with_creds:?}");
    assert!(
        !debug_str.contains(&proxy_cred),
        "ProxyConfig Debug must redact proxy password: {debug_str}"
    );

    // Spawn a minimal local HTTP proxy server and a direct HTTP origin server.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = proxy_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nX-Via-Proxy: yes\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = origin_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp =
                    "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndirect";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let dns: Arc<dyn DnsLookup> = Arc::new(StaticDnsLookup {
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
    });
    let policy = SsrfPolicy::new()
        .allow_http(true)
        .allow_loopback_for_tests()
        .allow_host("proxied.corp.local")
        .expect("allow proxied host")
        .allow_host("direct.corp.local")
        .expect("allow direct host");

    let client = OutboundHttpClient::with_dns_lookup(
        OutboundHttpConfig::with_ssrf_policy(policy).with_proxy(ProxyMode::Explicit(ProxyConfig {
            https_proxy: None,
            http_proxy: Some(format!("http://{proxy_addr}")),
            no_proxy: Some("direct.corp.local".to_string()),
        })),
        dns,
    )
    .expect("proxied client should build");

    // 1. Proxied host routes through HTTP_PROXY.
    let proxied_resp = client
        .get(&format!(
            "http://proxied.corp.local:{}/ping",
            origin_addr.port()
        ))
        .await
        .expect("proxied request should succeed");
    assert_eq!(
        proxied_resp
            .headers()
            .get("x-via-proxy")
            .and_then(|v| v.to_str().ok()),
        Some("yes")
    );
    assert_eq!(proxied_resp.text().await.unwrap(), "proxied");

    // 2. Host listed in NO_PROXY bypasses proxy and reaches origin directly.
    let direct_resp = client
        .get(&format!(
            "http://direct.corp.local:{}/ping",
            origin_addr.port()
        ))
        .await
        .expect("NO_PROXY request should reach direct origin");
    assert!(direct_resp.headers().get("x-via-proxy").is_none());
    assert_eq!(direct_resp.text().await.unwrap(), "direct");

    // 3. IMDS target is STILL blocked pre-flight even with proxy configured!
    let imds_err = client
        .get("http://169.254.169.254/latest/meta-data/")
        .await
        .expect_err("IMDS must remain blocked even when proxy is configured");
    assert!(matches!(
        imds_err,
        OutboundHttpError::Ssrf(SsrfError::UnconditionallyBlockedIp { .. })
    ));

    proxy_task.abort();
    origin_task.abort();
}

#[tokio::test]
async fn outbound_http_client_pins_single_dns_resolution_per_connection_and_stops_rebinding() {
    let (addr, ca_pem, server_task) = spawn_private_ca_https_server("rebind.corp.local").await;
    let url = format!("https://rebind.corp.local:{}/check", addr.port());

    // 1st lookup -> allowlisted 127.0.0.1 (single lookup, pinned straight to TCP connect!)
    // 2nd lookup -> non-allowlisted RFC 1918 10.99.99.99 (blocked!)
    // 3rd lookup -> cloud IMDS 169.254.169.254 (blocked!)
    let dns = Arc::new(SequenceDnsLookup::new(vec![
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        vec![IpAddr::V4(Ipv4Addr::new(10, 99, 99, 99))],
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    ]));

    let policy = SsrfPolicy::new()
        .allow_loopback_for_tests()
        .allow_cidr("127.0.0.1/32")
        .expect("loopback test CIDR");

    let client = OutboundHttpClient::with_dns_lookup(
        OutboundHttpConfig::with_ssrf_policy(policy)
            .with_extra_ca_cert_pem(ca_pem.as_bytes())
            .with_proxy(ProxyMode::Disabled),
        dns.clone(),
    )
    .expect("client should build");

    // Request 1 succeeds and performs EXACTLY ONE DNS resolution (no second lookup at TCP dial!).
    let resp = client
        .get(&url)
        .await
        .expect("initial allowlisted connection should succeed");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        dns.call_count(),
        1,
        "client must resolve DNS exactly once and pin the validated IP to TCP connect"
    );

    // Request 2 sees DNS rebind to non-allowlisted RFC 1918 -> blocked!
    let rebind_priv = client
        .get(&url)
        .await
        .expect_err("rebound RFC 1918 IP must be blocked");
    assert!(matches!(
        rebind_priv,
        OutboundHttpError::Ssrf(SsrfError::PrivateIpDenied { .. })
    ));

    // Request 3 sees DNS rebind to IMDS -> unconditionally blocked!
    let rebind_imds = client
        .get(&url)
        .await
        .expect_err("rebound IMDS IP must be blocked");
    assert!(matches!(
        rebind_imds,
        OutboundHttpError::Ssrf(SsrfError::UnconditionallyBlockedIp { .. })
    ));

    server_task.abort();
}
