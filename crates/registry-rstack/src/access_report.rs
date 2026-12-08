// SPDX-License-Identifier: Apache-2.0

use super::{refuse_service, write_stdout, CliFailure, ReportFormat};
use registry_platform_yaml::{Diagnostic, Report, MAXIMUM_DOCUMENT_BYTES};
use registry_rstack_service::{
    access_report::{AccessReport, Change},
    plan, Options,
};
use serde::Serialize;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(clap::Args)]
pub(super) struct Args {
    /// Authored service.yaml file.
    file: PathBuf,
    /// Allow references to sibling projects within this directory.
    #[arg(long)]
    workspace_root: Option<PathBuf>,
    /// Show the facts for one function, while keeping the shared identity header.
    #[arg(long, value_name = "ID")]
    function: Option<String>,
    /// Compare to a previously generated JSON access report.
    #[arg(long, value_name = "REPORT.json", conflicts_with = "since")]
    against: Option<PathBuf>,
    /// Compare to the declaration at this Git revision without changing the working tree.
    #[arg(long, value_name = "GIT-REV")]
    since: Option<String>,
    /// Write the complete human report to access-report.txt beside the service file.
    #[arg(long, conflicts_with = "check")]
    write: bool,
    /// Refuse a stale kept report when access-report.txt exists.
    #[arg(long)]
    check: bool,
}

pub(super) fn run(args: &Args, format: ReportFormat) -> Result<(), CliFailure> {
    let (report, changes) = match prepare(args) {
        Ok(result) => result,
        Err(report) => return refuse_service(report, format),
    };
    match (format, changes) {
        (ReportFormat::Human, Some(changes)) => {
            if changes.is_empty() {
                write_stdout(format_args!(
                    "No widening or narrowing in the reported access facts."
                ))?;
            }
            for change in changes {
                write_stdout(format_args!("{change}"))?;
            }
        }
        (ReportFormat::Human, None) => write_stdout(format_args!(
            "{}",
            report.to_string().trim_end_matches('\n')
        ))?,
        (ReportFormat::Json, changes) => {
            #[derive(Serialize)]
            struct Output {
                #[serde(flatten)]
                report: AccessReport,
                #[serde(skip_serializing_if = "Option::is_none")]
                changes: Option<Vec<Change>>,
            }
            let json = serde_json::to_string(&Output { report, changes })
                .map_err(|error| CliFailure::operational(error.to_string()))?;
            write_stdout(format_args!("{json}"))?;
        }
    }
    Ok(())
}

fn prepare(args: &Args) -> Result<(AccessReport, Option<Vec<Change>>), Report> {
    let plan = plan(
        &args.file,
        Options {
            workspace_root: args.workspace_root.as_deref(),
            ..Default::default()
        },
    )?;
    let mut report = AccessReport::from(&plan);
    if let Some(id) = &args.function {
        if !report
            .functions()
            .iter()
            .any(|function| function.id().as_str() == id)
        {
            return Err(Report::new(vec![Diagnostic::error(
                "rstack.service.access-report-function",
                "/functions",
                "The checked service does not declare the requested function.",
                "Choose a function ID from rstack service access-report without --function.",
            )]));
        }
    }
    if args.check {
        report.check_kept(&plan.file)?;
    }
    let mut baseline = match (&args.against, &args.since) {
        (Some(path), _) => Some(AccessReport::read_baseline(path)?),
        (None, Some(revision)) => Some(historical_report(&plan.file, revision)?),
        (None, None) => None,
    };
    if args.write {
        report.write_kept(&plan.file)?;
    }
    if let Some(function) = &args.function {
        report.retain_function(function);
        if let Some(prior) = &mut baseline {
            prior.retain_function(function);
        }
    }
    let changes = baseline.map(|earlier| report.changes_from(&earlier));
    Ok((report, changes))
}

fn historical_report(file: &Path, revision: &str) -> Result<AccessReport, Report> {
    let fail = |message| {
        Report::new(vec![Diagnostic::error(
            "rstack.service.access-report-revision",
            "",
            message,
            "Use a Git commit containing this service file, or compare with --against REPORT.json.",
        )])
    };
    let directory = file.parent().expect("checked service file has a parent");
    let repository = git(directory, ["rev-parse", "--show-toplevel"])
        .ok_or_else(|| fail("The service file needs to be in a Git working tree for --since."))?;
    let root = Path::new(OsStr::from_bytes(
        repository.strip_suffix(b"\n").unwrap_or(&repository),
    ));
    let relative = file
        .strip_prefix(root)
        .map_err(|_| fail("The checked service file is outside the Git working tree."))?;
    let commit = git(
        directory,
        [
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{revision}^{{commit}}"),
        ],
    )
    .ok_or_else(|| fail("The comparison revision does not name a Git commit."))?;
    let commit = OsStr::from_bytes(commit.strip_suffix(b"\n").unwrap_or(&commit));
    let mut object = OsString::from(commit);
    object.push(":");
    object.push(relative);

    let size = git(
        directory,
        [OsStr::new("cat-file"), OsStr::new("-s"), &object],
    )
    .and_then(|bytes| {
        std::str::from_utf8(&bytes)
            .ok()?
            .trim()
            .parse::<usize>()
            .ok()
    })
    .filter(|size| *size <= MAXIMUM_DOCUMENT_BYTES)
    .ok_or_else(|| {
        fail("The comparison revision does not contain a bounded service declaration at this path.")
    })?;
    let bytes = git(
        directory,
        [OsStr::new("cat-file"), OsStr::new("blob"), &object],
    )
    .filter(|bytes| bytes.len() == size)
    .ok_or_else(|| {
        fail("The service declaration could not be read from the comparison revision.")
    })?;
    let source = format!("{}:{}", commit.to_string_lossy(), relative.display());
    AccessReport::from_declaration(&source, &bytes)
}

fn git(
    directory: &Path,
    arguments: impl IntoIterator<Item = impl AsRef<OsStr>>,
) -> Option<Vec<u8>> {
    let output = Command::new("git")
        .current_dir(directory)
        .args(arguments)
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}
