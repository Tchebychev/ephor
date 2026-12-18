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
        other @ Action::Migrate { .. } => panic!("expected Serve action, got {other:?}"),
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
        other @ Action::Migrate { .. } => panic!("expected Serve action, got {other:?}"),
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
        other @ Action::Migrate { .. } => panic!("expected Serve action, got {other:?}"),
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
        other @ Action::Serve(_) => panic!("expected Migrate action, got {other:?}"),
    }
}
