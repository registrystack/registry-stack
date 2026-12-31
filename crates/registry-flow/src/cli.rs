// SPDX-License-Identifier: Apache-2.0
use crate::{
    runtime::{Providers, Runtime},
    Plan, Result,
};
use clap::{Parser, Subcommand};
use registry_platform_yaml::Diagnostic;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc};

mod check;
pub use check::{Check, Findings};

#[derive(Parser)]
#[command(name = "flow-runtime", version = registry_platform_buildinfo::DISPLAY_VERSION, about)]
pub struct Cli<C: Subcommand = Operation> {
    /// Select production or development for this invocation.
    #[arg(long)]
    pub posture: Option<String>,
    /// Path to the operator's runtime configuration.
    #[arg(long)]
    pub runtime: PathBuf,
    #[command(subcommand)]
    pub command: C,
}

#[derive(Subcommand)]
pub enum Operation {
    /// Use a machine access token from the configured secret providers.
    Call {
        /// Secret reference for the caller's machine access token.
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
        /// Exact planDigest approved after reviewing the installation plan.
        #[arg(long)]
        approved_plan: String,
        /// Operator identifier to record with the approval in the audit log.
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
        /// Process identifier in the active package.
        process: String,
        /// Idempotency key to reuse when retrying this start.
        #[arg(long)]
        key: String,
    },
    /// Retrieve the allowed status of one run.
    Status {
        /// Run identifier returned at admission.
        run: uuid::Uuid,
    },
    /// Read one page of settled schedule dates. Requires permission to read all runs.
    ScheduleHistory {
        /// Schedule identifier in the active package.
        schedule: String,
        /// Return slots strictly before this local date (YYYY-MM-DD).
        #[arg(long)]
        before: Option<chrono::NaiveDate>,
    },
    /// Read a reference as JSON from standard input. Add "page": {} for status links.
    /// Continue with "page": {"cursor":"<nextCursor>"}. Use status RUN for a result.
    Lookup,
    /// Read one revision-checked command from standard input.
    Command {
        /// Run identifier returned at admission.
        run: uuid::Uuid,
    },
}

fn body() -> Result<Value> {
    use std::io::Read;
    let mut input = Vec::new();
    std::io::stdin()
        .take(crate::MAX_JSON_BYTES as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|_unreadable_stdin| crate::Error::Malformed)?;
    crate::decode(&input)
}

pub(crate) async fn lookup(
    client: &crate::client::FlowClient,
    token: &registry_platform_httputil::client::BearerToken,
    input: Value,
) -> Result<Value> {
    let (reference, page) = crate::lookup_request(input)?;
    Ok(match page {
        None => json!(client.lookup(token, &reference).await?),
        Some(page) => json!(
            client
                .lookup_page(token, &reference, page.cursor.as_deref())
                .await?
        ),
    })
}

/// `diagnostic` keeps why a runtime file was refused, for the operator only.
pub async fn run_with_provider(
    cli: Cli,
    providers: Providers,
    previous: Vec<Arc<dyn Plan>>,
    diagnostic: &mut Option<Diagnostic>,
) -> Result<Value> {
    let runtime =
        Runtime::load_with_diagnostic(&cli.runtime, cli.posture.as_deref(), providers, diagnostic)?;
    run_loaded(cli.command, runtime, previous, diagnostic).await
}

/// Compose product adapters after installation checks, without reopening
/// the current deployment. Product hosts supply their own verified prior
/// plans. Standalone prior paths are checked with standalone bindings.
pub async fn run_loaded(
    mut command: Operation,
    runtime: Runtime,
    mut previous: Vec<Arc<dyn Plan>>,
    diagnostic: &mut Option<Diagnostic>,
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
            Request::Lookup => lookup(&client, &token, body()?).await?,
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
        previous.push(
            Runtime::load_with_diagnostic(
                &path,
                Some(runtime.posture().as_str()),
                Providers::standalone(),
                diagnostic,
            )?
            .plan,
        );
    }
    let db = runtime
        .database_with_diagnostic(matches!(command, Operation::Migrate), diagnostic)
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
            runtime.serve(db, previous, diagnostic).await?;
            Ok(json!({"stopped":true}))
        }
    }
}
