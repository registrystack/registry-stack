// SPDX-License-Identifier: Apache-2.0
use clap::{Parser, Subcommand};
use registry_flow::{
    cli::{run_with_provider, Check, Cli, Operation},
    runtime::{Providers, RuntimeConfig, ENVELOPE},
};
use serde_json::json;
use std::process::ExitCode;

#[cfg(test)]
#[path = "../tests/support/cli_reference.rs"]
mod cli_reference;

#[test]
fn native_cli_reference() {
    cli_reference::check::<Cli<Command>>();
}

#[derive(Subcommand)]
enum Command {
    /// Check the runtime file's shape offline without loading secrets or a package.
    Check(Check),
    #[command(flatten)]
    Worker(Operation),
}

#[tokio::main]
async fn main() -> ExitCode {
    let Cli {
        posture,
        runtime,
        command,
    } = Cli::<Command>::parse();
    let command = match command {
        Command::Check(check) => {
            return check.run::<RuntimeConfig>(
                env!("CARGO_BIN_NAME"),
                ENVELOPE,
                &runtime,
                posture.as_deref(),
                |_| false,
                registry_flow::runtime::check,
            )
        }
        Command::Worker(command) => command,
    };
    let cli = Cli {
        posture,
        runtime,
        command,
    };
    match run_with_provider(cli, Providers::standalone(), Vec::new()).await {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            let mut problem = json!({"code":e.to_string()});
            if let Some(remedy) = e.remedy() {
                problem["remedy"] = json!(remedy);
            }
            eprintln!("{problem}");
            ExitCode::FAILURE
        }
    }
}
