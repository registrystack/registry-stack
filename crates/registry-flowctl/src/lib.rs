// SPDX-License-Identifier: Apache-2.0
//! The offline Flow command tree, also consumed by the CLI catalog.
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use registry_platform_buildinfo::DISPLAY_VERSION;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
}
#[derive(Parser)]
#[command(name="flow",version=DISPLAY_VERSION,about="Check, simulate and package native Registry Flow projects offline.")]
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
        #[arg(long, default_value = "blank")]
        template: String,
    },
    /// Check the native model, contracts and examples.
    Check {
        #[arg(default_value = ".")]
        project: PathBuf,
    },
    /// Inspect checked operations, eligible inputs, recipients and consumers.
    Inspect {
        #[arg(default_value = ".")]
        project: PathBuf,
    },
    /// Compare simulated decisions, calls and endings with invented examples.
    Test {
        #[arg(default_value = ".")]
        project: PathBuf,
    },
    /// Compare behaviour with another project on disk.
    Review {
        #[arg(default_value = ".")]
        project: PathBuf,
        /// Previous project to compare with this draft.
        #[arg(long, value_name = "PROJECT")]
        against: PathBuf,
    },
    /// Write a checked package and report its approval digest.
    Build {
        #[arg(default_value = ".")]
        project: PathBuf,
        /// New directory for the package.
        #[arg(long, value_name = "DIRECTORY")]
        output: PathBuf,
    },
    /// Check a package against the independently approved digest.
    Verify {
        directory: PathBuf,
        /// Approved sha256 digest with its prefix.
        #[arg(long)]
        digest: String,
    },
}

pub fn command() -> clap::Command {
    Cli::command()
}
