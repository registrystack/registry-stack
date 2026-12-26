// SPDX-License-Identifier: Apache-2.0
use clap::{Parser, Subcommand};
use registry_flow::cli::{Cli, Operation};
use std::{path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(about, version)]
struct Arguments {
    /// Absolute path to the operator's trusted installation.
    #[arg(long)]
    installation: PathBuf,
    #[arg(long)]
    posture: Option<String>,
    #[arg(long)]
    runtime: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Export approved authoring choices before creating a process.
    Catalogue {
        #[arg(long)]
        service: PathBuf,
    },
    #[command(flatten)]
    Worker(Operation),
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Arguments::parse();
    let result = match (cli.command, cli.runtime) {
        (Command::Catalogue { service }, None) => {
            registry_flow_host::catalogue(cli.posture.as_deref(), &cli.installation, &service)
        }
        (Command::Worker(command), Some(runtime)) => {
            registry_flow_host::run(
                Cli {
                    posture: cli.posture,
                    runtime,
                    command,
                },
                &cli.installation,
            )
            .await
        }
        _ => Err(registry_flow::Error::Invalid),
    };
    match result {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}", serde_json::json!({"code":error.to_string()}));
            ExitCode::FAILURE
        }
    }
}
