mod args;
mod commands;

use std::process::ExitCode as StdExitCode;

use clap::Parser;

use crate::args::{Cli, Commands};

fn main() -> StdExitCode {
    let cli = Cli::parse();

    let exit = match &cli.command {
        Commands::Scan(args) => commands::scan::run(args),
        Commands::Setup(args) => commands::setup::run(args),
        Commands::Update(args) => commands::update::run(args),
        Commands::Baseline(args) => commands::baseline::run(args),
        Commands::Doctor(args) => commands::doctor::run(args),
    };

    StdExitCode::from(exit.as_u8())
}
