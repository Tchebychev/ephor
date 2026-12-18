use std::fs;
use std::path::Path;

use ephor_core::config::Config;
use ephor_core::policy::ExitCode;

use crate::args::{PushArgs, PushFormatArg, PushModeArg};
use crate::commands::resolve_config_path;
use crate::upload::{upload_report_bytes, UploadFormat, UploadMode};

pub fn run(args: &PushArgs) -> ExitCode {
    let cwd = std::env::current_dir().unwrap_or_else(|_| Path::new(".").to_path_buf());
    let config_path = resolve_config_path(&cwd, args.config.as_deref());
    let config = match Config::load_or_default(&config_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::Error;
        }
    };

    let raw_bytes = match fs::read(&args.file) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!(
                "error: failed to read report file '{}': {err}",
                args.file.display()
            );
            return ExitCode::Error;
        }
    };

    let explicit_format = args.format.map(|fmt| match fmt {
        PushFormatArg::Json => UploadFormat::EphorJson,
        PushFormatArg::Sarif => UploadFormat::Sarif,
    });
    let mode = match args.mode {
        PushModeArg::Full => UploadMode::Full,
        PushModeArg::Diff => UploadMode::Diff,
        PushModeArg::Staged => UploadMode::Staged,
    };

    let mut git_dirs: Vec<&Path> = vec![cwd.as_path()];
    if let Some(parent) = args.file.parent().filter(|p| !p.as_os_str().is_empty()) {
        if parent != cwd.as_path() {
            git_dirs.push(parent);
        }
    }

    match upload_report_bytes(
        &raw_bytes,
        explicit_format,
        mode,
        None,
        &args.server,
        &config.server,
        config_path.parent(),
        &git_dirs,
    ) {
        Ok(outcome) => {
            eprintln!("{}", outcome.format_summary());
            ExitCode::Clean
        }
        Err(err) => {
            eprintln!("error: failed to push report: {err}");
            ExitCode::Error
        }
    }
}
