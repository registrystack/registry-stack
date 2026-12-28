// SPDX-License-Identifier: Apache-2.0
use clap::{Parser, Subcommand};
use registry_flow::{
    runtime::{Providers, Runtime},
    Plan, Result,
};
use serde_json::{json, Value};
use std::{path::PathBuf, process::ExitCode, sync::Arc};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(long)]
    posture: Option<String>,
    #[arg(long)]
    runtime: PathBuf,
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Install or verify the two independent PostgreSQL schemas.
    Migrate,
    /// Inspect engine versions, installed capabilities and activation identity.
    Plan,
    /// Compare the approved plan and activate using its predecessor.
    Apply {
        #[arg(long)]
        approved_plan: String,
        #[arg(long)]
        operator: String,
    },
    /// Report installed bindings without running a worker.
    Capabilities,
    /// Run the private HTTP API and embedded worker.
    Serve {
        #[arg(long)]
        prior: Vec<PathBuf>,
    },
}

async fn run(cli: Cli) -> Result<Value> {
    let load =
        |path: &PathBuf| Runtime::load(path, cli.posture.as_deref(), Providers::standalone());
    let runtime = load(&cli.runtime)?;
    if matches!(cli.command, Operation::Capabilities) {
        return runtime.capabilities();
    }
    let db = runtime
        .database(matches!(cli.command, Operation::Migrate))
        .await?;
    match cli.command {
        Operation::Migrate => {
            db.migrate().await?;
            Ok(json!({"migrated":true}))
        }
        Operation::Plan => Ok(runtime.activation_plan(&db).await?.1),
        Operation::Apply {
            approved_plan,
            operator,
        } => runtime.apply(&db, &approved_plan, &operator).await,
        Operation::Capabilities => runtime.capabilities(),
        Operation::Serve { prior } => {
            let previous = prior
                .iter()
                .map(|p| Ok(load(p)?.plan as Arc<dyn Plan>))
                .collect::<Result<Vec<_>>>()?;
            runtime.serve(db, previous).await?;
            Ok(json!({"stopped":true}))
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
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
