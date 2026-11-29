// SPDX-License-Identifier: Apache-2.0

//! The canonical `registry-mcp` command tree, shared by the runtime binary and
//! the generated Registry Stack CLI catalog.

use std::path::PathBuf;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};

/// Serve explicitly configured native and adapter MCP capabilities.
#[derive(Debug, Parser)]
#[command(
    override_usage = "registry-mcp [OPTIONS] --runtime-config <FILE> <COMMAND>",
    name = "registry-mcp",
    version = registry_platform_buildinfo::DISPLAY_VERSION,
    about = "Serve explicitly configured native and adapter MCP capabilities"
)]
pub struct Cli {
    /// Runtime configuration file. Required for every command.
    #[arg(long, value_name = "FILE", global = true)]
    pub runtime_config: Option<PathBuf>,
    /// Declared posture: development or production. Unset means production.
    #[arg(long = "posture", value_name = "POSTURE", global = true)]
    pub posture: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check configuration offline, without credentials, sockets or audit writes.
    #[command(override_usage = "registry-mcp check [OPTIONS] --runtime-config <FILE>")]
    Check(CheckArgs),
    /// Write authoring artifacts for the gateway.
    #[command(
        override_usage = "registry-mcp generate [OPTIONS] --runtime-config <FILE> <COMMAND>"
    )]
    Generate {
        #[command(subcommand)]
        command: GenerateCommand,
    },
    /// Serve the configured MCP gateway until it is terminated.
    #[command(override_usage = "registry-mcp serve [OPTIONS] --runtime-config <FILE>")]
    Serve,
}

#[derive(Debug, Subcommand)]
pub enum GenerateCommand {
    /// Write identity facts for one inbound resourceServer issuer.
    #[command(
        override_usage = "registry-mcp generate identity-facts [OPTIONS] --runtime-config <FILE> --output <FILE>"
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
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
    /// Fill environment expressions before checking their resulting values.
    #[arg(long)]
    pub environment: bool,
    /// Exit 1 when a warning is reported.
    /// Development posture listings do not count.
    #[arg(long)]
    pub deny_warnings: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Format {
    Human,
    Json,
}

/// Return the same command tree the `registry-mcp` binary parses.
#[must_use]
pub fn command() -> clap::Command {
    let mut command = Cli::command();
    command.build();
    command
}
