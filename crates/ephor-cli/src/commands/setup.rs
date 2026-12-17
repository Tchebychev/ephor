use ephor_core::policy::ExitCode;
use ephor_toolchain::installer::ToolchainInstaller;
use ephor_toolchain::manifest::{ToolId, ToolchainManifest};
use ephor_toolchain::resolver::ToolchainResolver;

use crate::args::SetupArgs;

pub fn run(args: &SetupArgs) -> ExitCode {
    let resolver = ToolchainResolver::from_env();
    let manifest = ToolchainManifest::default_v1();
    let installer = ToolchainInstaller::new(resolver.clone(), manifest);

    let tools: Vec<ToolId> = args
        .tool
        .map_or_else(|| ToolId::required().to_vec(), |t| vec![ToolId::from(t)]);

    let mut had_error = false;
    for tool in tools {
        let existing = if args.force {
            None
        } else {
            resolver.resolve_binary(tool)
        };
        if let Some(existing) = existing {
            println!(
                "[OK] {} already available at {}",
                tool.display_name(),
                existing.display()
            );
            continue;
        }

        match installer.install_tool(tool) {
            Ok(path) => {
                println!("[INSTALLED] {} -> {}", tool.display_name(), path.display());
            }
            Err(err) => {
                eprintln!("[ERROR] {}: {err}", tool.display_name());
                had_error = true;
            }
        }
    }

    if !args.skip_db {
        match installer.update_offline_osv_db(None) {
            Ok(()) => println!("[OK] Offline OSV vulnerability database synchronized."),
            Err(err) => {
                eprintln!("[ERROR] Offline OSV DB sync failed: {err}");
                had_error = true;
            }
        }
    }

    if had_error {
        ExitCode::Error
    } else {
        ExitCode::Clean
    }
}
