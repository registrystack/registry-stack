// SPDX-License-Identifier: Apache-2.0
use clap::{Parser, Subcommand};
use registry_flow::cli::{Check, Cli, Operation};
use registry_flow_host::installation::check_files;
use registry_platform_yaml::Diagnostic;
use std::{path::PathBuf, process::ExitCode};

#[cfg(test)]
#[path = "../../registry-flow/tests/support/cli_reference.rs"]
mod cli_reference;

#[test]
fn native_cli_reference() {
    cli_reference::check::<Arguments>();
}

#[derive(Parser)]
#[command(name = "flow-host", version = registry_platform_buildinfo::DISPLAY_VERSION, about)]
struct Arguments {
    /// Absolute path to the operator's trusted installation.
    #[arg(long)]
    installation: PathBuf,
    /// Earlier approved installation for each --prior runtime, in order.
    #[arg(long, value_name = "FILE")]
    prior_installation: Vec<PathBuf>,
    /// Select production or development for this invocation.
    #[arg(long)]
    posture: Option<String>,
    /// Path to the runtime configuration for worker operations and check.
    #[arg(long)]
    runtime: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check the installation file offline without credentials. With --runtime,
    /// also check the runtime file and compare the package it names.
    Check(Check),
    /// Export approved authoring choices before creating a process.
    Catalogue {
        /// Path to the service definition to inspect.
        #[arg(long)]
        service: PathBuf,
        /// Write a limited, offline service snapshot to a new file.
        #[arg(long, value_name = "FILE")]
        for_check: Option<PathBuf>,
    },
    /// Ask each owner of the runtime once whether its steps can run, and change
    /// nothing. Exit code 0: all can. 3: an owner or a token gives no answer.
    /// 1: one does not fit or must be corrected.
    Doctor {
        /// Supply the same prior runtimes as for serve.
        #[arg(long)]
        prior: Vec<PathBuf>,
    },
    #[command(flatten)]
    Worker(Operation),
}

fn local_id_map(path: &str) -> bool {
    let segments: Vec<_> = path.split('/').collect();
    match segments.as_slice() {
        ["", "providers" | "hooks"] | ["", "providers", _, "operations"] => true,
        ["", "providers", _, "operations", _, "variants", _, field @ ..] => matches!(
            field,
            ["human", "answers" | "outcomes"]
                | ["register", "action", "effects"]
                | ["register", "action", "approval", "answers"]
        ),
        _ => false,
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Arguments::parse();
    if !cli.prior_installation.is_empty()
        && !matches!(&cli.command, Command::Worker(_) | Command::Doctor { .. })
    {
        eprintln!(
            "{}",
            serde_json::json!({"code":registry_flow::Error::Invalid.to_string()})
        );
        return ExitCode::FAILURE;
    }
    let mut diagnostic = None;
    let result = match (cli.command, cli.runtime) {
        (Command::Check(check), runtime) => {
            return check.run(
                env!("CARGO_BIN_NAME"),
                cli.posture.as_deref(),
                local_id_map,
                |posture, environment| {
                    check_files(&cli.installation, runtime.as_deref(), posture, environment)
                },
            )
        }
        (
            Command::Catalogue {
                service,
                for_check: Some(path),
            },
            None,
        ) => {
            match registry_flow_host::catalogue_target(
                cli.posture.as_deref(),
                &cli.installation,
                &service,
                &path,
            ) {
                Ok(summary) => Ok(summary),
                Err(err) => {
                    eprintln!("{}", serde_json::json!(err.diagnostic));
                    return ExitCode::FAILURE;
                }
            }
        }
        (
            Command::Catalogue {
                service,
                for_check: None,
            },
            None,
        ) => registry_flow_host::catalogue_with_diagnostic(
            cli.posture.as_deref(),
            &cli.installation,
            &service,
            &mut diagnostic,
        ),
        (Command::Doctor { prior }, Some(runtime)) => {
            let report = registry_flow_host::doctor(
                cli.posture,
                runtime,
                prior,
                &cli.installation,
                &cli.prior_installation,
                &mut diagnostic,
            )
            .await;
            match report {
                Ok(report) => {
                    println!("{}", report.body);
                    return ExitCode::from(report.exit());
                }
                Err(error) => {
                    let away = matches!(
                        error,
                        registry_flow::Error::Unavailable | registry_flow::Error::NoToken
                    );
                    refuse(&error, diagnostic);
                    return ExitCode::from(if away { 3 } else { 1 });
                }
            }
        }
        (Command::Worker(command), Some(runtime)) => {
            registry_flow_host::run_with_prior_diagnostic(
                Cli {
                    posture: cli.posture,
                    runtime,
                    command,
                },
                &cli.installation,
                &cli.prior_installation,
                &mut diagnostic,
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
            refuse(&error, diagnostic);
            ExitCode::FAILURE
        }
    }
}

fn refuse(error: &registry_flow::Error, diagnostic: Option<Diagnostic>) {
    let mut problem = serde_json::json!({"code":error.to_string()});
    if let Some(remedy) = error.remedy() {
        problem["remedy"] = serde_json::json!(remedy);
    }
    if let Some(diagnostic) = diagnostic {
        problem["diagnostic"] = serde_json::json!(diagnostic);
    }
    eprintln!("{problem}");
}
