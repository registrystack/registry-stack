// SPDX-License-Identifier: Apache-2.0
//! Map a BReg fixture run to the shared JUnit document.

use std::io::Write;
use std::process::ExitCode;

use registry_cli_report::junit::{render_setup_failure, render_suites, Case, Failure, Suite};

use crate::{
    DiagnosticSeverity, Refusal, SchemaTestSuccessReport, FIXTURE_JOURNEYS_PATH,
    OPERATIONAL_FAILURE_EXIT, USAGE_EXIT,
};

pub(super) fn unsupported(mut matches: &clap::ArgMatches, stderr: &mut dyn Write) -> ExitCode {
    let mut path = Vec::new();
    while let Some((name, subcommand)) = matches.subcommand() {
        path.push(name);
        matches = subcommand;
    }
    let command = path.join(" ");
    let written = writeln!(
        stderr,
        "error[bregctl.format.unsupported] {command} $.format: The selected BReg command does not provide a JUnit report.\n  next: Rerun bregctl {command} with --format human or --format json; only bregctl test writes JUnit."
    );
    ExitCode::from(if written.is_ok() {
        USAGE_EXIT
    } else {
        OPERATIONAL_FAILURE_EXIT
    })
}

fn journeys(cases: Vec<Case>) -> String {
    let suite = Suite {
        name: FIXTURE_JOURNEYS_PATH.to_owned(),
        cases,
    };
    render_suites("bregctl", "test", &[suite])
}

pub(super) fn success(report: &SchemaTestSuccessReport) -> String {
    journeys(
        report
            .successful_journey_ids
            .iter()
            .map(|id| Case {
                name: id.clone(),
                failure: None,
            })
            .collect(),
    )
}

pub(super) fn failure(refusal: &Refusal) -> String {
    let message = match refusal {
        Refusal::Tool(report) => {
            let error = report
                .diagnostics
                .iter()
                .find(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error);
            match error {
                // Execution stops at the first failing step. Only its path is known.
                Some(step) if step.code == "test.step.failed" => {
                    return journeys(vec![Case {
                        name: step.path.clone(),
                        failure: Some(Failure {
                            message: step.message.clone(),
                            detail: None,
                        }),
                    }]);
                }
                other => other.map(|diagnostic| diagnostic.message.as_str()),
            }
        }
        Refusal::Document(document) => document
            .report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.severity == registry_platform_yaml::Severity::Error)
            .map(|diagnostic| diagnostic.message.as_str()),
    };
    render_setup_failure(
        "bregctl",
        "test",
        message.unwrap_or("bregctl test refused."),
    )
}
