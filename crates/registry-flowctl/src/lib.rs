// SPDX-License-Identifier: Apache-2.0
//! The offline Flow command tree, also consumed by the CLI catalog.
use clap::{builder::PossibleValuesParser, CommandFactory, Parser, Subcommand, ValueEnum};
use registry_platform_buildinfo::DISPLAY_VERSION;
use std::path::PathBuf;

pub const STARTERS: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/starters.rs"));

fn templates() -> PossibleValuesParser {
    PossibleValuesParser::new(
        STARTERS
            .iter()
            .filter_map(|(file, _)| file.strip_suffix("/flow.yaml")),
    )
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
}
#[derive(Parser)]
#[command(name="flow",version=DISPLAY_VERSION,about="Check, simulate and package native Registry Flow projects offline.",
after_help="Begin with flow init draft, then flow test draft and flow inspect draft.
Open v1alpha1 or v1alpha2 projects. Commands return FlowReport v1alpha2.
Use flow inspect draft --at PROCESS ID --scaffold ALIAS.NAME to preview native edits.
Use flow inspect draft --from 2027-01-01T00:00:00Z to preview calendar starts.
Local exports describe choices. Examples use invented responses and send nothing.
Review changes with flow review draft. Use flow check draft --target FILE to compare
a host snapshot. The operator and product owners still check live authority.")]
pub struct Cli {
    /// Select readable output or a structured report.
    #[arg(long, global = true, value_enum, default_value = "text")]
    pub format: Format,
    /// Treat unaccepted warnings as errors.
    #[arg(long, global = true)]
    pub deny_warnings: bool,
    #[command(subcommand)]
    pub action: Action,
}
#[derive(Subcommand)]
pub enum Action {
    /// Create a new project from a bundled template.
    Init {
        /// New or empty project directory.
        directory: PathBuf,
        /// Name of the starter to copy.
        #[arg(long, default_value = "blank", value_parser = templates())]
        template: String,
    },
    /// Derive a pinned provider export from an owner explanation and a reviewed mapping.
    Export {
        /// FlowMapping JSON file.
        mapping: PathBuf,
        /// Owner explain report in JSON format.
        #[arg(long)]
        owner_report: PathBuf,
        /// New provider file, never overwritten.
        #[arg(long)]
        output: PathBuf,
        /// Earlier provider export to compare.
        #[arg(long)]
        against: Option<PathBuf>,
    },
    /// Check the native model, contracts and examples.
    Check {
        /// Project directory or flow.yaml file to check.
        #[arg(default_value = ".")]
        project: PathBuf,
        /// Compare the local project with a service-scoped operator snapshot.
        #[arg(long, value_name = "FILE")]
        target: Option<PathBuf>,
        /// Compare document and message steps with an owner's template export. Repeat for each owner.
        #[arg(long, value_name = "FILE")]
        template_contracts: Vec<PathBuf>,
        /// Compare the roles in flow.yaml with the roles of this service.yaml.
        #[arg(long, value_name = "FILE")]
        service: Option<PathBuf>,
    },
    /// Inspect checked operations, eligible inputs, recipients, consumers and schedules.
    Inspect {
        /// Project directory or flow.yaml file to inspect.
        #[arg(default_value = ".")]
        project: PathBuf,
        /// Inspect the incoming state at a node or the state on a named edge.
        #[arg(long,num_args=2,value_names=["PROCESS","ID"])]
        at: Vec<String>,
        /// Preview each schedule's next 10 slots and 366 days of clock changes from this RFC3339 instant (inclusive).
        #[arg(long, value_name = "INSTANT")]
        from: Option<String>,
        /// Show reviewed native edits without changing any source files.
        #[arg(long, value_name = "ALIAS.NAME")]
        scaffold: Option<String>,
    },
    /// Simulate at least one invented example and check decisions, calls and endings offline.
    Test {
        /// Project directory or flow.yaml file to simulate.
        #[arg(default_value = ".")]
        project: PathBuf,
        /// Explain each step and wait in the v1alpha2 examples.
        #[arg(long)]
        trace: bool,
    },
    /// Share a reviewed procedure offline or pin a local copy for review.
    Procedure {
        #[command(subcommand)]
        action: Procedure,
    },
    /// Explain who can start, act and see information in each service.
    Summary {
        /// Checked project directory or flow.yaml file.
        #[arg(default_value = ".")]
        project: PathBuf,
        /// Include changes from this explicitly selected earlier project.
        #[arg(long, value_name = "PROJECT")]
        against: Option<PathBuf>,
    },
    /// Review a complete procedure and optionally compare a previous draft.
    Review {
        /// Draft project directory or flow.yaml file.
        #[arg(default_value = ".")]
        project: PathBuf,
        /// Previous project to compare with this draft.
        #[arg(long, value_name = "PROJECT")]
        against: Option<PathBuf>,
    },
    /// Write a checked package and report its approval digest.
    Build {
        /// Project directory or flow.yaml file to package.
        #[arg(default_value = ".")]
        project: PathBuf,
        /// New directory for the package outside the source project.
        #[arg(long, value_name = "DIRECTORY")]
        output: PathBuf,
    },
    /// Check a package against the independently approved digest.
    Verify {
        /// Package directory written by flow build.
        directory: PathBuf,
        /// Approved sha256 digest with its prefix.
        #[arg(long)]
        digest: String,
    },
}

#[derive(Subcommand)]
pub enum Procedure {
    /// Write one checked source package for local review.
    Export {
        /// Project directory or flow.yaml file containing the procedure.
        #[arg(default_value = ".")]
        project: PathBuf,
        /// New package file outside the source project.
        #[arg(long, value_name = "FILE.flowpkg")]
        output: PathBuf,
    },
    /// Resolve a local call and save the proposed pin in a new project.
    Import {
        /// Calling project directory or flow.yaml file.
        #[arg(default_value = ".")]
        project: PathBuf,
        /// Local package from flow procedure export.
        #[arg(long, value_name = "FILE.flowpkg")]
        source: PathBuf,
        /// Callable process ID in the supplier package.
        #[arg(long, value_name = "ID")]
        process: String,
        /// Call target used by the importing project's BPMN.
        #[arg(long, value_name = "ID")]
        alias: String,
        /// New project directory outside the original.
        #[arg(long, value_name = "DIRECTORY")]
        output: PathBuf,
    },
}

pub fn command() -> clap::Command {
    Cli::command()
}
