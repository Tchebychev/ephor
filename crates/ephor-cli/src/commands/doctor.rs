use ephor_core::policy::ExitCode;
use ephor_toolchain::doctor::run_doctor;
use ephor_toolchain::resolver::ToolchainResolver;

use crate::args::DoctorArgs;
use crate::commands::locate_builtin_rules_dir;

pub fn run(args: &DoctorArgs) -> ExitCode {
    let resolver = ToolchainResolver::from_env();
    let rules_dir = locate_builtin_rules_dir(&resolver);
    let report = run_doctor(&resolver, rules_dir.as_deref());

    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("error: failed to serialize doctor report: {err}");
                return ExitCode::Error;
            }
        }
    } else {
        println!("ephor doctor (offline diagnostics)");
        println!("  Cache dir : {}", report.cache_dir);
        println!(
            "  OSV DB    : {} ({})",
            report.osv_db_dir,
            if report.osv_db_present {
                "present"
            } else {
                "missing — run `ephor update`"
            }
        );
        println!(
            "  Rules dir : {}",
            report.builtin_rules_dir.as_deref().unwrap_or("not found")
        );
        for status in &report.tools {
            if status.available {
                println!(
                    "  [OK]      {} -> {} ({})",
                    status.tool,
                    status.path.as_deref().unwrap_or("?"),
                    status.version.as_deref().unwrap_or("version unknown")
                );
            } else {
                println!(
                    "  [MISSING] {} — install on PATH or run `ephor setup`",
                    status.tool
                );
            }
        }
    }

    if report.all_tools_available() {
        ExitCode::Clean
    } else {
        ExitCode::Error
    }
}
