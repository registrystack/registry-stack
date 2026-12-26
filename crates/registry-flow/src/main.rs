// SPDX-License-Identifier: Apache-2.0
use clap::Parser;
use registry_flow::{
    cli::{run_with_provider, Cli},
    runtime::Providers,
};
use serde_json::json;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match run_with_provider(Cli::parse(), Providers::standalone(), Vec::new()).await {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}", json!({"code":e.to_string()}));
            ExitCode::FAILURE
        }
    }
}
