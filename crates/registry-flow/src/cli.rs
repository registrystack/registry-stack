// SPDX-License-Identifier: Apache-2.0
use crate::{
    runtime::{Providers, Runtime},
    Plan, Result,
};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc};

mod check;
pub use check::Check;

#[derive(Parser)]
#[command(version, about)]
pub struct Cli<C: Subcommand = Operation> {
    #[arg(long)]
    pub posture: Option<String>,
    #[arg(long)]
    pub runtime: PathBuf,
    #[command(subcommand)]
    pub command: C,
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
    Plan {
        /// Earlier runtime needed by open runs or cancelled deliveries awaiting reconciliation. Repeat for each.
        #[arg(long)]
        prior: Vec<PathBuf>,
    },
    /// Compare the approved plan and activate using its predecessor.
    Apply {
        /// Supply the same prior runtimes as for plan and serve.
        #[arg(long)]
        prior: Vec<PathBuf>,
        #[arg(long)]
        approved_plan: String,
        #[arg(long)]
        operator: String,
    },
    /// Report installed bindings without running a worker.
    Capabilities,
    /// Run the private HTTP API and embedded worker.
    Serve {
        /// Supply the same prior runtimes as for plan and apply.
        #[arg(long)]
        prior: Vec<PathBuf>,
    },
}

impl Operation {
    /// Let the host verify prior runtimes with the same authority as the current one.
    pub fn take_prior(&mut self) -> Vec<PathBuf> {
        match self {
            Self::Plan { prior } | Self::Apply { prior, .. } | Self::Serve { prior } => {
                std::mem::take(prior)
            }
            _ => Vec::new(),
        }
    }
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
    /// Read one page of settled schedule dates. Requires permission to read all runs.
    ScheduleHistory {
        schedule: String,
        /// Return slots strictly before this local date (YYYY-MM-DD).
        #[arg(long)]
        before: Option<chrono::NaiveDate>,
    },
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
        .map_err(|_unreadable_stdin| crate::Error::Malformed)?;
    crate::decode(&input)
}

pub async fn run_with_provider(
    cli: Cli,
    providers: Providers,
    previous: Vec<Arc<dyn Plan>>,
) -> Result<Value> {
    let runtime = Runtime::load(&cli.runtime, cli.posture.as_deref(), providers)?;
    run_loaded(cli.command, runtime, previous).await
}

/// Compose product adapters after installation checks, without reopening
/// the current deployment. Product hosts supply their own verified prior
/// plans. Standalone prior paths are checked with standalone bindings.
pub async fn run_loaded(
    mut command: Operation,
    runtime: Runtime,
    mut previous: Vec<Arc<dyn Plan>>,
) -> Result<Value> {
    if let Operation::Call { token_ref, request } = &command {
        let (client, token) = runtime.caller(token_ref)?;
        return Ok(match request {
            Request::Start { process, key } => {
                json!(client.start(&token, process, key, &body()?).await?)
            }
            Request::Status { run } => json!(client.status(&token, *run).await?),
            Request::ScheduleHistory { schedule, before } => {
                json!(client.schedule_history(&token, schedule, *before).await?)
            }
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
    if matches!(command, Operation::Capabilities) {
        return runtime.capabilities();
    }
    for path in command.take_prior() {
        previous
            .push(Runtime::load(&path, runtime.posture.as_deref(), Providers::standalone())?.plan);
    }
    let db = runtime
        .database(matches!(command, Operation::Migrate))
        .await?;
    match command {
        Operation::Call { .. } => unreachable!(),
        Operation::Migrate => {
            db.migrate_with(runtime.migrations()).await?;
            Ok(json!({"migrated":true}))
        }
        Operation::Plan { .. } => Ok(runtime
            .with_activation_priors(previous)
            .activation_plan(&db)
            .await?
            .1),
        Operation::Apply {
            approved_plan,
            operator,
            ..
        } => {
            runtime
                .with_activation_priors(previous)
                .apply(&db, &approved_plan, &operator)
                .await
        }
        Operation::Capabilities => runtime.capabilities(),
        Operation::Serve { .. } => {
            // Duroxide installs a stdout logger if the application has none.
            // Keep stdout exclusively for the machine-readable shutdown report.
            use tracing_subscriber::{
                filter::LevelFilter, layer::SubscriberExt, util::SubscriberInitExt,
            };
            let _ = tracing_subscriber::registry()
                .with(
                    tracing_subscriber::filter::Targets::new()
                        .with_target("duroxide", LevelFilter::WARN)
                        .with_target("registry_flow", LevelFilter::WARN)
                        .with_target(
                            registry_platform_audit::AUDIT_WRITER_LOG_TARGET,
                            LevelFilter::WARN,
                        ),
                )
                .with(
                    tracing_subscriber::fmt::layer()
                        .json()
                        .with_target(false)
                        .with_current_span(false)
                        .with_span_list(false)
                        .with_writer(std::io::stderr),
                )
                .try_init();
            runtime.serve(db, previous).await?;
            Ok(json!({"stopped":true}))
        }
    }
}
