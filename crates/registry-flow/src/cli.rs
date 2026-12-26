// SPDX-License-Identifier: Apache-2.0
use crate::{
    runtime::{Providers, Runtime},
    Plan, Result,
};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc};

#[derive(Parser)]
#[command(version, about)]
pub struct Cli {
    #[arg(long)]
    pub posture: Option<String>,
    #[arg(long)]
    pub runtime: PathBuf,
    #[command(subcommand)]
    pub command: Operation,
}

#[derive(Subcommand)]
pub enum Operation {
    /// Use a machine access token from the configured secret providers.
    Call {
        #[arg(long)]
        token_ref: String,
        #[command(subcommand)]
        request: Request,
    },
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

#[derive(Subcommand)]
pub enum Request {
    /// Read the process input from standard input.
    Start {
        process: String,
        #[arg(long)]
        key: String,
    },
    /// Retrieve the allowed status of one run.
    Status { run: uuid::Uuid },
    /// Read a resolved exact business reference from standard input.
    Lookup,
    /// Read one revision-checked command from standard input.
    Command { run: uuid::Uuid },
}

fn body() -> Result<Value> {
    use std::io::Read;
    let mut input = Vec::new();
    std::io::stdin()
        .take(1_048_577)
        .read_to_end(&mut input)
        .map_err(|_| crate::Error::Malformed)?;
    crate::decode(&input)
}

pub async fn run_with_provider(
    cli: Cli,
    providers: Providers,
    mut previous: Vec<Arc<dyn Plan>>,
) -> Result<Value> {
    let load =
        |path: &PathBuf| Runtime::load(path, cli.posture.as_deref(), Providers::standalone());
    let runtime = Runtime::load(&cli.runtime, cli.posture.as_deref(), providers)?;
    if let Operation::Call { token_ref, request } = &cli.command {
        let (client, token) = runtime.caller(token_ref)?;
        return Ok(match request {
            Request::Start { process, key } => {
                json!(client.start(&token, process, key, &body()?).await?)
            }
            Request::Status { run } => json!(client.status(&token, *run).await?),
            Request::Lookup => json!(
                client
                    .lookup(&token, &serde_json::from_value(body()?)?)
                    .await?
            ),
            Request::Command { run } => json!(
                client
                    .command(&token, *run, &serde_json::from_value(body()?)?)
                    .await?
            ),
        });
    }
    if matches!(cli.command, Operation::Capabilities) {
        return runtime.capabilities();
    }
    let db = runtime
        .database(matches!(cli.command, Operation::Migrate))
        .await?;
    match cli.command {
        Operation::Call { .. } => unreachable!(),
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
            previous.extend(
                prior
                    .iter()
                    .map(|p| Ok(load(p)?.plan as Arc<dyn Plan>))
                    .collect::<Result<Vec<_>>>()?,
            );
            runtime.serve(db, previous).await?;
            Ok(json!({"stopped":true}))
        }
    }
}
