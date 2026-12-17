use ephor_core::baseline::Baseline;
use ephor_core::config::Config;
use ephor_core::policy::ExitCode;
use ephor_core::runner::{RunOptions, Runner};
use ephor_core::scanner::{ScanMode, ScanRequest};
use ephor_engines::registry::build_scanners;
use ephor_toolchain::resolver::ToolchainResolver;

use crate::args::{BaselineAction, BaselineArgs};
use crate::commands::{resolve_config_path, resolve_engine_paths};

pub fn run(args: &BaselineArgs) -> ExitCode {
    match &args.action {
        BaselineAction::Update {
            target,
            output,
            config: config_arg,
            secrets_engine,
        } => {
            let config_path = resolve_config_path(target, config_arg.as_deref());
            let mut config = match Config::load_or_default(&config_path) {
                Ok(cfg) => cfg,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::Error;
                }
            };
            if let Some(engine) = secrets_engine {
                config.engines.secrets.provider = engine.as_provider().to_string();
            }

            let resolver = ToolchainResolver::from_env();
            let engine_paths = resolve_engine_paths(&resolver);
            let scanners = build_scanners(&config, &engine_paths);

            let report = Runner.run(
                &scanners,
                &RunOptions {
                    request: ScanRequest {
                        target: target.clone(),
                        mode: ScanMode::Full,
                        diff_scope: None,
                        excludes: config.scan.exclude.clone(),
                        offline: true,
                    },
                    pillars: config.scan.pillars.clone(),
                    honor_legacy_ignores: config.suppressions.honor_legacy_ignores,
                    baseline: None,
                    today_ymd: None,
                },
            );

            if report.summary.engines_failed > 0 {
                eprintln!(
                    "error: refusing to write baseline because {} engine(s) failed (run `ephor doctor`)",
                    report.summary.engines_failed
                );
                return ExitCode::Error;
            }

            let baseline = Baseline::from_findings(&report.findings);
            if let Err(err) = baseline.save(output) {
                eprintln!("error: {err}");
                return ExitCode::Error;
            }

            println!(
                "Baseline updated: {} fingerprint(s) written to {}",
                baseline.fingerprints.len(),
                output.display()
            );
            ExitCode::Clean
        }
    }
}
