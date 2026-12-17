use ephor_core::policy::ExitCode;
use ephor_toolchain::installer::ToolchainInstaller;
use ephor_toolchain::manifest::ToolchainManifest;
use ephor_toolchain::resolver::ToolchainResolver;

use crate::args::UpdateArgs;

pub fn run(args: &UpdateArgs) -> ExitCode {
    let resolver = ToolchainResolver::from_env();
    let installer = ToolchainInstaller::new(resolver, ToolchainManifest::default_v1());

    match installer.update_offline_osv_db(args.target.as_deref()) {
        Ok(()) => {
            println!("[OK] Offline OSV vulnerability database updated.");
            if !args.db_only {
                println!(
                    "[INFO] Curated SAST and secret rules are versioned with ephor in V1; update ephor to refresh built-in rules."
                );
            }
            ExitCode::Clean
        }
        Err(err) => {
            eprintln!("error: failed to update offline databases: {err}");
            ExitCode::Error
        }
    }
}
