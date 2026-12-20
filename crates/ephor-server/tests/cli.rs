use clap::Parser;
use ephor_server::cli::{Action, Cli, Command, Role};

#[test]
fn parses_default_serve_without_subcommand() {
    let cli = Cli::try_parse_from([
        "ephor-server",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
    ])
    .expect("default serve args should parse");

    let resolved = cli.into_action().expect("action should resolve");
    match resolved {
        Action::Serve(cfg) => {
            assert_eq!(cfg.role, Role::All);
            assert_eq!(cfg.bind.to_string(), "0.0.0.0:8080");
            assert_eq!(cfg.database_url, "postgres://postgres@127.0.0.1:5432/ephor");
            assert!(!cfg.auto_migrate);
            assert!(!cfg.enable_swagger_ui);
            assert_eq!(cfg.bootstrap_org_slug, "default");
            assert_eq!(cfg.bootstrap_org_name, "Default Organization");
        }
        other => panic!("expected Serve action, got {other:?}"),
    }
}

#[test]
fn parses_explicit_serve_subcommand_with_all_flags() {
    let cli = Cli::try_parse_from([
        "ephor-server",
        "serve",
        "--role",
        "api",
        "--bind",
        "127.0.0.1:9090",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
        "--auto-migrate",
        "--enable-swagger-ui",
        "--bootstrap-org-slug",
        "acme",
        "--bootstrap-org-name",
        "Acme Security",
    ])
    .expect("serve subcommand should parse");

    assert!(matches!(cli.command, Some(Command::Serve(_))));
    let resolved = cli.into_action().expect("action should resolve");
    match resolved {
        Action::Serve(cfg) => {
            assert_eq!(cfg.role, Role::Api);
            assert_eq!(cfg.bind.to_string(), "127.0.0.1:9090");
            assert!(cfg.auto_migrate);
            assert!(cfg.enable_swagger_ui);
            assert_eq!(cfg.bootstrap_org_slug, "acme");
            assert_eq!(cfg.bootstrap_org_name, "Acme Security");
        }
        other => panic!("expected Serve action, got {other:?}"),
    }
}

#[test]
fn parses_worker_role_without_subcommand() {
    let cli = Cli::try_parse_from([
        "ephor-server",
        "--role",
        "worker",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
    ])
    .expect("worker role should parse");

    let resolved = cli.into_action().expect("action should resolve");
    match resolved {
        Action::Serve(cfg) => {
            assert_eq!(cfg.role, Role::Worker);
        }
        other => panic!("expected Serve action, got {other:?}"),
    }
}

#[test]
fn parses_migrate_subcommand() {
    let cli = Cli::try_parse_from([
        "ephor-server",
        "migrate",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
    ])
    .expect("migrate subcommand should parse");

    assert!(matches!(cli.command, Some(Command::Migrate)));
    let resolved = cli.into_action().expect("action should resolve");
    match resolved {
        Action::Migrate { database_url } => {
            assert_eq!(database_url, "postgres://postgres@127.0.0.1:5432/ephor");
        }
        other => panic!("expected Migrate action, got {other:?}"),
    }
}

#[test]
fn parses_rotate_keys_subcommand_and_redacts_keys_in_debug() {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;

    let k1 = BASE64.encode([0x11u8; 32]);
    let k2 = BASE64.encode([0x22u8; 32]);

    let cli = Cli::try_parse_from([
        "ephor-server",
        "rotate-keys",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
        "--encryption-key",
        &format!("v2:{k2}"),
        "--encryption-keys",
        &format!("v1:{k1}"),
        "--batch-size",
        "25",
    ])
    .expect("rotate-keys subcommand should parse");

    let cli_debug = format!("{cli:?}");
    assert!(
        !cli_debug.contains(&k1) && !cli_debug.contains(&k2),
        "RotateKeysArgs Debug must redact encryption keys: {cli_debug}"
    );

    let resolved = cli
        .into_action()
        .expect("rotate-keys action should resolve");
    match resolved {
        Action::RotateKeys {
            database_url,
            keyring,
            batch_size,
        } => {
            assert_eq!(database_url, "postgres://postgres@127.0.0.1:5432/ephor");
            assert_eq!(keyring.active_key_id(), "v2");
            assert!(keyring.has_key("v1"));
            assert!(keyring.has_key("v2"));
            assert_eq!(batch_size, 25);
        }
        other => panic!("expected RotateKeys action, got {other:?}"),
    }
}

#[test]
fn parses_auth_and_bootstrap_admin_flags_and_redacts_secrets_in_debug() {
    let cli = Cli::try_parse_from([
        "ephor-server",
        "serve",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
        "--bootstrap-admin-email",
        "admin@acme.test",
        "--bootstrap-admin-password",
        "Sup3r-Secret-Bootstrap!",
        "--local-auth-enabled",
        "false",
        "--break-glass-enabled",
        "true",
        "--session-cookie-secure",
        "false",
        "--session-sliding-ttl-secs",
        "3600",
        "--session-absolute-ttl-secs",
        "7200",
    ])
    .expect("auth flags should parse");

    let resolved = cli.into_action().expect("action should resolve");
    match resolved {
        Action::Serve(cfg) => {
            assert!(!cfg.local_auth_enabled);
            assert!(cfg.break_glass_enabled);
            assert!(!cfg.session_cookie_secure);
            assert_eq!(
                cfg.bootstrap_admin_email.as_deref(),
                Some("admin@acme.test")
            );
            let debug_output = format!("{cfg:?}");
            assert!(
                !debug_output.contains("Sup3r-Secret-Bootstrap!"),
                "ServerConfig Debug must redact bootstrap_admin_password"
            );
        }
        other => panic!("expected Serve action, got {other:?}"),
    }

    // Setting email without password must fail validation.
    let partial = Cli::try_parse_from([
        "ephor-server",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
        "--bootstrap-admin-email",
        "admin@acme.test",
    ])
    .expect("partial args parse");
    assert!(
        partial.into_action().is_err(),
        "bootstrap admin email without password must be rejected"
    );
}

#[test]
fn parses_web_dir_flag_on_serve_and_defaults_to_none() {
    let default_cli = Cli::try_parse_from([
        "ephor-server",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
    ])
    .expect("default serve parses");
    match default_cli.into_action().expect("default resolves") {
        Action::Serve(cfg) => assert!(cfg.web_dir.is_none()),
        other => panic!("expected Serve, got {other:?}"),
    }

    let with_web_dir = Cli::try_parse_from([
        "ephor-server",
        "serve",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
        "--web-dir",
        "web/dist",
    ])
    .expect("serve --web-dir parses");
    match with_web_dir.into_action().expect("serve resolves") {
        Action::Serve(cfg) => {
            assert_eq!(cfg.web_dir, Some(std::path::PathBuf::from("web/dist")));
        }
        other => panic!("expected Serve, got {other:?}"),
    }
}

#[test]
fn parses_openapi_subcommand_without_database_url() {
    let stdout_cli = Cli::try_parse_from(["ephor-server", "openapi"]).expect("openapi parses");
    assert!(matches!(stdout_cli.command, Some(Command::Openapi(_))));
    match stdout_cli
        .into_action()
        .expect("openapi resolves without db")
    {
        Action::Openapi { output } => assert!(output.is_none()),
        other => panic!("expected Openapi, got {other:?}"),
    }

    let file_cli = Cli::try_parse_from(["ephor-server", "openapi", "--output", "web/openapi.json"])
        .expect("openapi --output parses");
    match file_cli
        .into_action()
        .expect("openapi resolves with output")
    {
        Action::Openapi { output } => {
            assert_eq!(output, Some(std::path::PathBuf::from("web/openapi.json")));
        }
        other => panic!("expected Openapi, got {other:?}"),
    }
}

#[test]
fn parses_serve_outbound_webhook_and_encryption_flags_with_redacted_debug() {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;

    let k1 = BASE64.encode([0x33u8; 32]);
    let cli = Cli::try_parse_from([
        "ephor-server",
        "serve",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
        "--encryption-key",
        &format!("v1:{k1}"),
        "--outbound-allowed-cidr",
        "10.20.0.0/16",
        "--outbound-allowed-host",
        "siem.corp.local:8443",
        "--outbound-allow-http",
        "false",
        "--webhook-max-attempts",
        "7",
    ])
    .expect("serve webhook flags should parse");

    let cli_debug = format!("{cli:?}");
    assert!(
        !cli_debug.contains(&k1),
        "ServeArgs Debug must redact encryption keys"
    );

    match cli.into_action().expect("serve action resolves") {
        Action::Serve(cfg) => {
            let keyring = cfg.keyring.as_ref().expect("keyring must be populated");
            assert_eq!(keyring.active_key_id(), "v1");
            assert!(!cfg.outbound_ssrf_policy.allows_http());
            assert_eq!(cfg.webhook_max_attempts, 7);
            let cfg_debug = format!("{cfg:?}");
            assert!(!cfg_debug.contains(&k1));
        }
        other => panic!("expected Serve, got {other:?}"),
    }
}

#[test]
fn parses_metrics_bind_default_ephemeral_and_disabled() {
    let default_cli = Cli::try_parse_from([
        "ephor-server",
        "serve",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
    ])
    .expect("default metrics-bind parses");
    match default_cli.into_action().expect("default resolves") {
        Action::Serve(cfg) => {
            assert_eq!(
                cfg.metrics_bind.map(|addr| addr.to_string()).as_deref(),
                Some("0.0.0.0:9090")
            );
        }
        other => panic!("expected Serve, got {other:?}"),
    }

    let disabled_cli = Cli::try_parse_from([
        "ephor-server",
        "serve",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
        "--metrics-bind",
        "none",
    ])
    .expect("metrics-bind=none parses");
    match disabled_cli.into_action().expect("disabled resolves") {
        Action::Serve(cfg) => assert!(cfg.metrics_bind.is_none()),
        other => panic!("expected Serve, got {other:?}"),
    }

    let ephemeral_cli = Cli::try_parse_from([
        "ephor-server",
        "serve",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
        "--metrics-bind",
        "127.0.0.1:0",
    ])
    .expect("ephemeral metrics-bind parses");
    match ephemeral_cli.into_action().expect("ephemeral resolves") {
        Action::Serve(cfg) => {
            assert_eq!(
                cfg.metrics_bind.map(|addr| addr.to_string()).as_deref(),
                Some("127.0.0.1:0")
            );
        }
        other => panic!("expected Serve, got {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn secret_bearing_server_dtos_redact_plaintext_secrets_in_debug() {
    use chrono::Utc;
    use ephor_server::auth::session::{AuthenticatedSession, CreatedSession};
    use ephor_server::auth::token::{
        ApiTokenPermission, ApiTokenScope, ApiTokenSummary, CreatedApiTokenResponse,
    };
    use ephor_server::auth::{AuthMethod, UserSummary};
    use ephor_server::routes::webhooks::{
        CreateOutboundWebhookRequest, UpdateOutboundWebhookRequest,
    };
    use ephor_server::webhooks::{
        CreatedOutboundWebhookResponse, OutboundWebhookResponse, UpdatedOutboundWebhookResponse,
        WebhookEventType,
    };
    use uuid::Uuid;

    let wh_secret = ["whsec_", "DEBUG_REDACT_TEST_", "AAAABBBBCCCCDDDD"].concat();
    let cookie_secret = ["sess_cookie_", "DEBUG_REDACT_TEST_", "11223344"].concat();
    let api_secret = ["ephor_org_", "DEBUG_REDACT_TEST_", "55667788"].concat();

    let create_req = CreateOutboundWebhookRequest {
        name: "SIEM".to_string(),
        target_url: "https://siem.example.com/hook".to_string(),
        project_slug: None,
        subscribed_events: vec![WebhookEventType::ScanCompleted],
        min_severity: None,
        signing_secret: Some(wh_secret.clone()),
        enabled: Some(true),
    };
    let update_req = UpdateOutboundWebhookRequest {
        name: "SIEM".to_string(),
        target_url: "https://siem.example.com/hook".to_string(),
        project_slug: None,
        subscribed_events: vec![WebhookEventType::ScanCompleted],
        min_severity: None,
        enabled: true,
        signing_secret: Some(wh_secret.clone()),
        rotate_secret: Some(false),
    };
    let now = Utc::now();
    let wh_summary = OutboundWebhookResponse {
        id: Uuid::new_v4(),
        organization_id: Uuid::new_v4(),
        project_id: None,
        project_slug: None,
        name: "SIEM".to_string(),
        target_url: "https://siem.example.com/hook".to_string(),
        subscribed_events: vec![WebhookEventType::ScanCompleted],
        min_severity: None,
        enabled: true,
        pending_deliveries: 0,
        dead_letter_deliveries: 0,
        created_at: now,
        updated_at: now,
    };
    let created_resp = CreatedOutboundWebhookResponse {
        webhook: wh_summary.clone(),
        signing_secret: wh_secret.clone(),
    };
    let updated_resp = UpdatedOutboundWebhookResponse {
        webhook: wh_summary,
        signing_secret: Some(wh_secret.clone()),
    };
    let created_session = CreatedSession {
        raw_cookie_token: cookie_secret.clone(),
        session: AuthenticatedSession {
            session_id: Uuid::new_v4(),
            user: UserSummary {
                id: Uuid::new_v4(),
                email: "alice@example.com".to_string(),
                display_name: "Alice".to_string(),
                is_active: true,
                is_break_glass: false,
            },
            csrf_token: "csrf-placeholder".to_string(),
            auth_method: AuthMethod::Local,
            sliding_expires_at: now,
            absolute_expires_at: now,
        },
    };
    let created_api_token = CreatedApiTokenResponse {
        token: ApiTokenSummary {
            id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            project_id: None,
            project_slug: None,
            owner_user_id: None,
            owner_email: None,
            scope: ApiTokenScope::Organization,
            permissions: ApiTokenPermission::DEFAULT_INGESTION.to_vec(),
            name: "ci".to_string(),
            token_prefix: "ephor_or".to_string(),
            expires_at: None,
            last_used_at: None,
            revoked_at: None,
            created_by: None,
            created_at: now,
        },
        raw_token: api_secret.clone(),
    };

    for (label, rendered, forbidden) in [
        (
            "CreateOutboundWebhookRequest",
            format!("{create_req:?}"),
            &wh_secret,
        ),
        (
            "UpdateOutboundWebhookRequest",
            format!("{update_req:?}"),
            &wh_secret,
        ),
        (
            "CreatedOutboundWebhookResponse",
            format!("{created_resp:?}"),
            &wh_secret,
        ),
        (
            "UpdatedOutboundWebhookResponse",
            format!("{updated_resp:?}"),
            &wh_secret,
        ),
        (
            "CreatedSession",
            format!("{created_session:?}"),
            &cookie_secret,
        ),
        (
            "CreatedApiTokenResponse",
            format!("{created_api_token:?}"),
            &api_secret,
        ),
    ] {
        assert!(
            !rendered.contains(forbidden.as_str()),
            "{label} Debug MUST NOT leak secret: {rendered}"
        );
        assert!(
            rendered.contains("[REDACTED]"),
            "{label} Debug must contain [REDACTED]: {rendered}"
        );
    }
}

#[test]
fn extra_ca_certs_is_not_shadowed_by_outbound_ca_cert_path_and_wires_into_otlp_and_ldap() {
    use ephor_server::auth::ldap::build_rustls_client_config_with_extra_ca;
    use ephor_server::observability::build_otlp_tracer_provider_with_ca_path;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use uuid::Uuid;

    let make_ca_pem = |cn: &str| {
        let mut params = CertificateParams::new(Vec::new()).expect("ca params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().expect("key");
        params.self_signed(&key).expect("self-signed ca").pem()
    };

    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("ca-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let ca_primary = dir.join("extra-ca.pem");
    let ca_secondary = dir.join("outbound-ca.pem");
    let bad_ca = dir.join("invalid-ca.pem");
    std::fs::write(&ca_primary, make_ca_pem("Primary Corp CA")).expect("write ca1");
    std::fs::write(&ca_secondary, make_ca_pem("Secondary Corp CA")).expect("write ca2");
    std::fs::write(&bad_ca, "not valid pem").expect("write bad ca");

    // Passing BOTH --extra-ca-certs and --outbound-ca-cert-path must prefer --extra-ca-certs
    // as primary and merge the secondary PEM instead of shadowing!
    let cli = Cli::try_parse_from([
        "ephor-server",
        "serve",
        "--database-url",
        "postgres://postgres@127.0.0.1:5432/ephor",
        "--extra-ca-certs",
        ca_primary.to_str().expect("utf8"),
        "--outbound-ca-cert-path",
        ca_secondary.to_str().expect("utf8"),
    ])
    .expect("parse dual CA flags");

    match cli.into_action().expect("resolve dual CA") {
        Action::Serve(cfg) => {
            assert_eq!(
                cfg.outbound_ca_cert_path.as_deref(),
                Some(ca_primary.as_path())
            );
            assert_eq!(
                cfg.outbound_ca_certs_pem.len(),
                1,
                "secondary --outbound-ca-cert-path must be merged into outbound_ca_certs_pem"
            );
            // LDAP rustls client config trusts BOTH primary path and secondary PEM!
            build_rustls_client_config_with_extra_ca(
                None,
                cfg.outbound_ca_cert_path.as_deref(),
                &cfg.outbound_ca_certs_pem,
            )
            .expect("LDAP rustls config must load global extra CA certs");
        }
        other => panic!("expected Serve, got {other:?}"),
    }

    // OTLP tracer provider accepts valid private CA bundle and rejects invalid PEM cleanly.
    let provider = build_otlp_tracer_provider_with_ca_path(
        "https://otel.corp.internal:4318/v1/traces",
        Some(ca_primary.as_path()),
    )
    .expect("OTLP provider must accept valid private CA bundle");
    let _ = provider.shutdown();

    assert!(
        build_otlp_tracer_provider_with_ca_path(
            "https://otel.corp.internal:4318/v1/traces",
            Some(bad_ca.as_path()),
        )
        .is_err(),
        "OTLP provider must reject malformed PEM CA bundle"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
