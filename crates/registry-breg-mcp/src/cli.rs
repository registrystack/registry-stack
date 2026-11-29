// SPDX-License-Identifier: Apache-2.0

//! The `breg-mcp` command line.

use std::path::PathBuf;

use clap::{Args, CommandFactory, Parser, Subcommand};

use crate::check::OutputFormat;

/// Serve one citizen-facing MCP endpoint over a Base Registry Engine.
#[derive(Debug, Parser)]
#[command(
    override_usage = "breg-mcp [OPTIONS] --runtime-config <FILE> <COMMAND>",
    name = "breg-mcp",
    version = registry_platform_buildinfo::DISPLAY_VERSION,
    about = "Serve a citizen-facing MCP gateway over a Base Registry Engine"
)]
pub struct Cli {
    /// Runtime configuration file. Required for every command.
    #[arg(long = "runtime-config", value_name = "FILE", global = true)]
    pub runtime_config: Option<PathBuf>,
    /// Declared posture: development or production. Unset means production.
    #[arg(long = "posture", value_name = "POSTURE", global = true)]
    pub posture: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check the runtime file offline, reading no secret and opening no socket.
    ///
    /// The check reads the runtime file as `serve` does, with no secret
    /// material, network call, audit file, or listener. It does not prove that
    /// a secret the file names resolves or that the audit directory can be
    /// opened: `serve` proves both when it starts.
    #[command(override_usage = "breg-mcp check [OPTIONS] --runtime-config <FILE>")]
    Check(CheckArgs),
    /// Write authoring artifacts for the gateway.
    #[command(override_usage = "breg-mcp generate [OPTIONS] --runtime-config <FILE> <COMMAND>")]
    Generate {
        #[command(subcommand)]
        command: GenerateCommand,
    },
    /// Serve the gateway until it is terminated.
    #[command(override_usage = "breg-mcp serve [OPTIONS] --runtime-config <FILE>")]
    Serve,
}

#[derive(Debug, Subcommand)]
pub enum GenerateCommand {
    /// Write identity facts for one inbound resourceServer issuer.
    #[command(
        override_usage = "breg-mcp generate identity-facts [OPTIONS] --runtime-config <FILE> --output <FILE>"
    )]
    IdentityFacts {
        /// Write a new identity facts document to this file.
        #[arg(long, value_name = "FILE")]
        output: PathBuf,
        /// Issuer entry id. Required when resourceServer declares several issuers.
        #[arg(long, value_name = "ID")]
        issuer: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Declare production posture.
    #[arg(long)]
    pub production: bool,
    /// Emit the selected command's report in this format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    pub format: OutputFormat,
    /// Exit 1 when a warning is reported.
    /// Development posture listings do not count.
    #[arg(long)]
    pub deny_warnings: bool,
    /// Fill `${NAME}` expressions in the runtime file from the process
    /// environment and check the values they produce. Without it, each
    /// expression is checked by syntax and position only.
    #[arg(long)]
    pub environment: bool,
}

/// The complete clap command tree, built so help and the CLI reference can
/// render it.
#[must_use]
pub fn command() -> clap::Command {
    let mut command = Cli::command();
    command.build();
    command
}
