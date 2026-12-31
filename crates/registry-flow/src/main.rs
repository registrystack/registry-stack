// SPDX-License-Identifier: Apache-2.0
use clap::{Parser, Subcommand};
use registry_flow::{
    cli::{run_with_provider, Check, Cli, Findings, Operation},
    runtime::{self, Providers, ENVELOPE},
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
            return check.run(
                env!("CARGO_BIN_NAME"),
                posture.as_deref(),
                |_| false,
                |posture, environment| {
                    let file = runtime::inspect(&runtime, posture, environment);
                    Findings {
                        report: file.report_with(ENVELOPE.kind, runtime::check(&file)),
                        unavailable: file.unavailable,
                        note: Some(
                            "The roles of the clients were not compared with the service file.",
                        ),
                        package_compared: None,
                    }
                },
            )
        }
        Command::Worker(command) => command,
    };
    let cli = Cli {
        posture,
        runtime,
        command,
    };
    let mut diagnostic = None;
    match run_with_provider(cli, Providers::standalone(), Vec::new(), &mut diagnostic).await {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            let mut problem = json!({"code":e.to_string()});
            if let Some(diagnostic) = diagnostic {
                problem["diagnostic"] = json!(diagnostic);
            }
            if let Some(remedy) = e.remedy() {
                problem["remedy"] = json!(remedy);
            }
            eprintln!("{problem}");
            ExitCode::FAILURE
        }
    }
}
