// SPDX-License-Identifier: Apache-2.0

//! Offline Adapter transformations. The command tree is also the CLI reference.

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, CommandFactory, Parser, Subcommand};
use registry_adapter_transform::{Budget, Refusal};
use registry_platform_buildinfo::DISPLAY_VERSION;

mod config;
mod files;

#[derive(Parser)]
#[command(name = "registry-transform", bin_name = "registry-transform", version = DISPLAY_VERSION)]
/// Check and run experimental Adapter mappings on local files, offline.
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Compile the model, schema and referenced code maps without reading any data.
    Check(Model),
    /// Transform one complete snapshot and publish the validated JSON to a new file.
    Run(Run),
}

#[derive(Args)]
struct Model {
    /// AdapterMapping YAML file. Its targetSchema resolves beside this file.
    model: PathBuf,
    /// Reviewed AdapterPack YAML file supplying referenced code maps.
    #[arg(long, value_name = "FILE")]
    pack: Option<PathBuf>,
    /// Refuse the model if a configuration check reports a warning.
    #[arg(long)]
    deny_warnings: bool,
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("source").required(true).args(["input", "dataset"])))]
struct Run {
    #[command(flatten)]
    model: Model,
    /// One JSON document. For joins, supply the root object with all named arrays.
    #[arg(long, value_name = "FILE")]
    input: Option<PathBuf>,
    /// One JSON array for each named dataset in the joins. Repeat for each name.
    #[arg(long, value_name = "NAME=FILE")]
    dataset: Vec<String>,
    /// Create a JSON file here. Existing files are never replaced.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
}

/// The same command tree used by the executable.
#[must_use]
pub fn command() -> clap::Command {
    Cli::command()
}

enum Failure {
    Usage,
    Config(&'static str),
    Input(&'static str),
    Unavailable(&'static str),
    Mapping(Refusal),
    Budget,
    Report,
    Output,
    OutputReserved,
}

impl Failure {
    fn report(self) -> ExitCode {
        let (code, message, exit) = match self {
            Self::Usage => (
                "usage",
                "Check the arguments with registry-transform --help.",
                2,
            ),
            Self::Config(fix) => ("config", fix, 1),
            Self::Input(fix) => ("input", fix, 1),
            Self::Unavailable(code) => {
                (code, "Check that the local file exists and is readable.", 3)
            }
            Self::Mapping(refusal) => {
                eprintln!(
                    "error[adapter.transform.mapping] category={} target={}\n  Check the mapped field or relationship against the source snapshot.",
                    refusal.code, refusal.target.escape_debug()
                );
                return ExitCode::FAILURE;
            }
            Self::Budget => (
                "budget",
                "Reduce the snapshot size or mapping work to fit the transformation limits.",
                1,
            ),
            Self::Report => (
                "report",
                "Check that standard output can receive the review report.",
                3,
            ),
            Self::Output => (
                "output",
                "Choose a new local file in an existing writable directory.",
                3,
            ),
            Self::OutputReserved => (
                "output",
                "An active or interrupted writer may own a private .registry-transform-*.tmp file. Check the writer and retry with a new output name.",
                3,
            ),
        };
        eprintln!("error[adapter.transform.{code}] {message}");
        ExitCode::from(exit)
    }
}

fn execute(action: Action) -> Result<(), Failure> {
    let settings = match &action {
        Action::Check(settings) => settings,
        Action::Run(run) => &run.model,
    };
    let plan = config::compile(settings)?;
    let report = || {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "experimental identity={} capabilities={}",
            plan.identity(),
            plan.model().experimental_capabilities().join(",")
        )
        .and_then(|()| out.flush())
        .map_err(|_| Failure::Report)
    };
    if let Action::Run(run) = action {
        let input = files::input(&run, plan.model())?;
        let result = plan.apply(&input, Budget::default()).map_err(|failure| {
            if failure.code == "mapping.budget" {
                Failure::Budget
            } else {
                Failure::Mapping(failure)
            }
        })?;
        files::publish(&run.output, &result, report)
    } else {
        report()
    }
}

/// Parse command-line arguments without echoing rejected strings.
pub fn run() -> ExitCode {
    match Cli::try_parse() {
        Ok(cli) => execute(cli.action).map_or_else(Failure::report, |()| ExitCode::SUCCESS),
        Err(help) if !help.use_stderr() => {
            print!("{help}");
            ExitCode::SUCCESS
        }
        Err(_) => Failure::Usage.report(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn command_is_consistent() {
        super::command().debug_assert();
    }
}
