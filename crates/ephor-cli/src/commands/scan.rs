use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use ephor_core::baseline::{Baseline, BaselineError};
use ephor_core::config::Config;
use ephor_core::dependencies::mark_unanalyzed;
use ephor_core::git::resolve_diff_scope;
use ephor_core::model::Pillar;
use ephor_core::policy::{evaluate_exit_code, ExitCode};
use ephor_core::runner::{RunOptions, Runner};
use ephor_core::scanner::{ScanMode, ScanRequest};
use ephor_engines::registry::build_scanners_with_dependencies;
use ephor_engines::sca::osv::missing_databases;
use ephor_lockfiles::Collected;
use ephor_reporters::create_reporter;
use ephor_toolchain::resolver::ToolchainResolver;

use crate::args::ScanArgs;
use crate::commands::{collect_dependency_graphs, resolve_config_path, resolve_engine_paths};
use crate::upload::{upload_report_bytes, UploadFormat, UploadMode};

pub fn run(args: &ScanArgs) -> ExitCode {
    let config_path = resolve_config_path(&args.target, args.config.as_deref());
    let mut config = match Config::load_or_default(&config_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::Error;
        }
    };
    if let Some(engine) = args.secrets_engine {
        config.engines.secrets.provider = engine.as_provider().to_string();
    }

    let mode = if args.staged {
        ScanMode::Staged
    } else if let Some(base_ref) = &args.diff {
        ScanMode::Diff {
            base_ref: base_ref.clone(),
        }
    } else {
        ScanMode::Full
    };
    let upload_mode = UploadMode::from(&mode);

    let diff_scope = match resolve_diff_scope(&args.target, &mode) {
        Ok(scope) => scope,
        Err(err) => {
            eprintln!("error: failed to compute git diff scope: {err}");
            return ExitCode::Error;
        }
    };

    let baseline = match load_baseline(args, &config) {
        Ok(baseline) => baseline,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::Error;
        }
    };

    let pillars: Vec<Pillar> = args.only.as_ref().map_or_else(
        || config.scan.pillars.clone(),
        |only| only.iter().copied().map(Pillar::from).collect(),
    );

    let resolver = ToolchainResolver::from_env();
    let engine_paths = resolve_engine_paths(&resolver);
    let offline = args.offline || !args.online;

    let dependencies = scan_dependencies(args, &config, &resolver, &pillars, offline);
    let graphs = dependencies
        .as_ref()
        .map_or(&[][..], |collected| &collected.graphs);
    let scanners = build_scanners_with_dependencies(&config, &engine_paths, graphs);

    let request = ScanRequest {
        target: args.target.clone(),
        mode,
        diff_scope,
        excludes: config.scan.exclude.clone(),
        offline,
    };

    let mut report = Runner.run(
        &scanners,
        &RunOptions {
            request,
            pillars,
            honor_legacy_ignores: config.suppressions.honor_legacy_ignores,
            baseline,
            today_ymd: None,
        },
    );
    if let Some(collected) = dependencies {
        report.dependency_graphs = Some(collected.graphs);
        report.warnings.extend(collected.warnings);
    }

    let reporter = create_reporter(args.format.into());
    let rendered = match reporter.render(&report) {
        Ok(output) => output,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::Error;
        }
    };

    if let Err(err) = write_report(args.output.as_deref(), &rendered) {
        eprintln!("error: {err}");
        return ExitCode::Error;
    }

    let fail_on = args.fail_on.map_or(config.scan.fail_on, Into::into);
    let allow_partial = args.allow_partial || config.scan.allow_partial;
    let scan_exit = evaluate_exit_code(&report, fail_on, allow_partial);

    if !args.upload {
        return scan_exit;
    }

    upload_scan_report(
        args,
        &report,
        upload_mode,
        &config.server,
        config_path.parent(),
        scan_exit,
    )
}

/// Writes the report to `output`, else to standard output.
fn write_report(output: Option<&Path>, rendered: &str) -> Result<(), String> {
    let Some(path) = output else {
        print!("{rendered}");
        return Ok(());
    };
    fs::write(path, rendered)
        .map_err(|err| format!("failed to write report to {}: {err}", path.display()))
}

/// Dependency graphs of the whole target when the SCA pillar runs.
fn scan_dependencies(
    args: &ScanArgs,
    config: &Config,
    resolver: &ToolchainResolver,
    pillars: &[Pillar],
    offline: bool,
) -> Option<Collected> {
    pillars.contains(&Pillar::Sca).then(|| {
        let mut collected = collect_dependency_graphs(
            &args.target,
            &config.scan.exclude,
            &config.engines.sca.exclude,
            !offline,
            &[],
        );
        let missing = if config.engines.sca.provider != "osv" {
            collected.graphs.iter().map(|g| g.ecosystem).collect()
        } else if offline {
            missing_databases(Some(&resolver.osv_db_dir()), &collected.graphs)
        } else {
            BTreeSet::new()
        };
        mark_unanalyzed(&mut collected.graphs, &collected.unread, &missing);
        collected
    })
}

fn load_baseline(args: &ScanArgs, config: &Config) -> Result<Option<Baseline>, BaselineError> {
    match args.baseline.as_ref().or(config.scan.baseline.as_ref()) {
        Some(path) if path.exists() => Baseline::load(path).map(Some),
        _ => Ok(None),
    }
}

fn upload_scan_report(
    args: &ScanArgs,
    report: &ephor_core::model::ScanReport,
    upload_mode: UploadMode,
    server_cfg: &ephor_core::config::ServerConfig,
    config_dir: Option<&std::path::Path>,
    scan_exit: ExitCode,
) -> ExitCode {
    let payload = match serde_json::to_vec(report) {
        Ok(bytes) => bytes,
        Err(err) => {
            if args.allow_upload_failure {
                eprintln!("warning: failed to serialize scan report for upload: {err}");
                return scan_exit;
            }
            eprintln!("error: failed to serialize scan report for upload: {err}");
            return ExitCode::Error;
        }
    };

    let git_dir = if args.target.is_dir() {
        args.target.as_path()
    } else {
        args.target
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
    };

    match upload_report_bytes(
        &payload,
        Some(UploadFormat::EphorJson),
        upload_mode,
        args.diff.as_deref(),
        &args.server,
        server_cfg,
        config_dir,
        &[git_dir],
    ) {
        Ok(outcome) => {
            eprintln!("{}", outcome.format_summary());
            scan_exit
        }
        Err(err) => {
            if args.allow_upload_failure {
                eprintln!("warning: failed to upload scan report: {err}");
                scan_exit
            } else {
                eprintln!("error: failed to upload scan report: {err}");
                ExitCode::Error
            }
        }
    }
}
