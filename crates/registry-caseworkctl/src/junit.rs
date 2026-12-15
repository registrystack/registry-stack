// SPDX-License-Identifier: Apache-2.0
//! Map one offline Casework test run to the shared JUnit document.

use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use registry_cli_report::junit::{render_setup_failure, render_suites, Case, Failure, Suite};
use registry_platform_config::has_denied_warnings;
use registry_platform_yaml::{Report, Severity};
use serde_json::Value;

use crate::{report, TestArgs};

pub(super) fn unsupported(mut matches: &clap::ArgMatches, stderr: &mut dyn Write) -> ExitCode {
    let mut path = Vec::new();
    while let Some((name, subcommand)) = matches.subcommand() {
        path.push(name);
        matches = subcommand;
    }
    let command = path.join(" ");
    let written = writeln!(
        stderr,
        "error[caseworkctl.format.unsupported] {command} $.format: The selected Casework command does not provide a JUnit report.\n  next: Rerun caseworkctl {command} with --format human or --format json; only caseworkctl test writes JUnit."
    );
    ExitCode::from(if written.is_ok() {
        report::USAGE_EXIT
    } else {
        report::OPERATIONAL_FAILURE_EXIT
    })
}

pub(super) fn write(
    args: &TestArgs,
    fixtures: &[PathBuf],
    value: &Value,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> io::Result<()> {
    let diagnostics = Report::new(
        serde_json::from_value(value["diagnostics"].clone()).map_err(io::Error::other)?,
    );
    let summary = diagnostics.render_human();
    let xml = if value["status"] == "operational-failure" {
        let message = diagnostics
            .diagnostics()
            .first()
            .map_or(summary.as_str(), |diagnostic| &diagnostic.message);
        render_setup_failure("caseworkctl", "test", message)
    } else {
        let mut check = Report::default();
        let mut files: BTreeMap<_, _> = fixtures
            .iter()
            .map(|path| (path.as_path(), Report::default()))
            .collect();
        for diagnostic in diagnostics.into_diagnostics() {
            let group = diagnostic
                .source
                .as_ref()
                .and_then(|source| files.get_mut(Path::new(&source.file)))
                .unwrap_or(&mut check);
            group.push(diagnostic);
        }
        let deny_warnings = args.deny_warnings;
        let mut suites = vec![suite("check", "caseworkctl check", check, deny_warnings)];
        for (path, report) in files {
            let name = path
                .strip_prefix(&args.project)
                .map_err(io::Error::other)?
                .to_string_lossy();
            suites.push(suite(&name, &name, report, deny_warnings));
        }
        render_suites("caseworkctl", "test", &suites)
    };
    stdout.write_all(xml.as_bytes())?;
    stderr.write_all(summary.as_bytes())
}

fn suite(name: &str, case: &str, report: Report, deny_warnings: bool) -> Suite {
    let failure = report
        .diagnostics()
        .iter()
        .find(|diagnostic| {
            diagnostic.severity == Severity::Error
                || (deny_warnings && has_denied_warnings(std::slice::from_ref(diagnostic)))
        })
        .map(|diagnostic| Failure {
            message: diagnostic.message.clone(),
            detail: Some(report.render_human()),
        });
    Suite {
        name: name.to_owned(),
        cases: vec![Case {
            name: case.to_owned(),
            failure,
        }],
    }
}
