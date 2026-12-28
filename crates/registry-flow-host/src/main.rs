// SPDX-License-Identifier: Apache-2.0
use clap::Parser;
use registry_flow::cli::Cli;
use std::{path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(about, version)]
struct Arguments {
    /// Absolute path to the operator's trusted installation.
    #[arg(long)]
    installation: PathBuf,
    #[command(flatten)]
    worker: Cli,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Arguments::parse();
    match registry_flow_host::run(cli.worker, &cli.installation).await {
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
