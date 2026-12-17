use std::fs;

use ephor_core::baseline::Baseline;
use ephor_core::config::Config;
use ephor_core::git::resolve_diff_scope;
use ephor_core::model::Pillar;
use ephor_core::policy::{evaluate_exit_code, ExitCode};
use ephor_core::runner::{RunOptions, Runner};
use ephor_core::scanner::{ScanMode, ScanRequest};
use ephor_engines::registry::build_scanners;
use ephor_reporters::create_reporter;
use ephor_toolchain::resolver::ToolchainResolver;

use crate::args::ScanArgs;
use crate::commands::{resolve_config_path, resolve_engine_paths};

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

    let diff_scope = match resolve_diff_scope(&args.target, &mode) {
        Ok(scope) => scope,
        Err(err) => {
            eprintln!("error: failed to compute git diff scope: {err}");
            return ExitCode::Error;
        }
    };

    let baseline_path = args.baseline.as_ref().or(config.scan.baseline.as_ref());
    let baseline = match baseline_path {
        Some(path) if path.exists() => match Baseline::load(path) {
            Ok(b) => Some(b),
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::Error;
            }
        },
        _ => None,
    };

    let pillars: Vec<Pillar> = args.only.as_ref().map_or_else(
        || config.scan.pillars.clone(),
        |only| only.iter().copied().map(Pillar::from).collect(),
    );

    let resolver = ToolchainResolver::from_env();
    let engine_paths = resolve_engine_paths(&resolver);
    let scanners = build_scanners(&config, &engine_paths);

    let offline = args.offline || !args.online;
    let request = ScanRequest {
        target: args.target.clone(),
        mode,
        diff_scope,
        excludes: config.scan.exclude.clone(),
        offline,
    };

    let report = Runner.run(
        &scanners,
        &RunOptions {
            request,
            pillars,
            honor_legacy_ignores: config.suppressions.honor_legacy_ignores,
            baseline,
            today_ymd: None,
        },
    );

    let reporter = create_reporter(args.format.into());
    let rendered = match reporter.render(&report) {
        Ok(output) => output,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::Error;
        }
    };

    if let Some(output_path) = &args.output {
        if let Err(err) = fs::write(output_path, &rendered) {
            eprintln!(
                "error: failed to write report to {}: {err}",
                output_path.display()
            );
            return ExitCode::Error;
        }
    } else {
        print!("{rendered}");
    }

    let fail_on = args.fail_on.map_or(config.scan.fail_on, Into::into);
    let allow_partial = args.allow_partial || config.scan.allow_partial;
    evaluate_exit_code(&report, fail_on, allow_partial)
}
