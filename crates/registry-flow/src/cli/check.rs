// SPDX-License-Identifier: Apache-2.0
//! Offline checks of the operator's files, before any secret is resolved.

use registry_cli_report::{install_panic_hook, Identity, Report, Status};
use registry_platform_posture::{declared, DeclaredPosture};
use registry_platform_yaml::{Diagnostic, LocalId, Report as Diagnostics};
use serde_json::json;
use std::{
    io::{self, Write},
    process::ExitCode,
};

#[derive(clap::Args)]
pub struct Check {
    /// Use the process environment to fill substitutions in the file.
    #[arg(long)]
    environment: bool,
    /// Refuse a file with any active warning.
    #[arg(long)]
    deny_warnings: bool,
    /// Print a text report or a machine-readable JSON report.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Format {
    Text,
    Json,
}

/// What a check found in the files it read.
pub struct Findings {
    pub report: Diagnostics,
    /// A file could not be read at all.
    pub unavailable: bool,
    /// What the check left out. The text report ends with it.
    pub note: Option<&'static str>,
    /// Whether the check compared the package with the installation, for the
    /// JSON report. A command without an installation leaves it out.
    pub package_compared: Option<bool>,
}

impl Check {
    pub fn run(
        self,
        binary: &'static str,
        posture: Option<&str>,
        local_id_map: fn(&str) -> bool,
        read: impl FnOnce(DeclaredPosture, bool) -> Findings,
    ) -> ExitCode {
        let id = Identity {
            binary,
            api_version: "id.registrystack.org/formats/flow/report/v1alpha2",
            kind: "FlowReport",
            version: registry_platform_buildinfo::DISPLAY_VERSION,
        };
        install_panic_hook(id, matches!(self.format, Format::Json));
        let posture = match declared(posture) {
            Ok(posture) => posture,
            Err(error) => {
                let diagnostic =
                    Diagnostic::error(error.code(), "", error.message(), error.suggested_action());
                let refused = Findings {
                    report: Diagnostics::new(vec![diagnostic]),
                    unavailable: false,
                    note: None,
                    package_compared: None,
                };
                return self.output(id, &refused, 2);
            }
        };
        let mut findings = read(posture, self.environment);
        // Serde decodes a map key as a scalar. In a closed LocalId mapping
        // an invalid name is an unknown key, preserving the reader's span.
        for diagnostic in findings.report.diagnostics_mut() {
            if diagnostic.code == "config.invalid-value"
                && diagnostic
                    .path
                    .rsplit_once('/')
                    .is_some_and(|(parent, key)| local_id_map(parent) && LocalId::new(key).is_err())
            {
                diagnostic.code = "config.unknown-key".into();
            }
        }
        let report = &findings.report;
        let exit = if findings.unavailable {
            3
        } else {
            u8::from(report.has_errors() || (self.deny_warnings && report.warning_count() > 0))
        };
        self.output(id, &findings, exit)
    }

    fn output(&self, id: Identity, findings: &Findings, exit: u8) -> ExitCode {
        let mut out = io::stdout().lock();
        let result = match self.format {
            Format::Text => write!(out, "{}", findings.report.render_human())
                .and_then(|()| findings.note.map_or(Ok(()), |note| writeln!(out, "{note}"))),
            Format::Json => {
                let mut body = json!({
                    "ok": exit == 0,
                    "command": "check",
                    "status": Status::from_exit(exit).as_str(),
                    "apiVersion": id.api_version,
                    "kind": id.kind,
                    "diagnostics": findings.report.to_json_value(),
                });
                if let Some(compared) = findings.package_compared {
                    body["packageCompared"] = json!(compared);
                }
                let report = Report::new(&body, id.version).expect("Flow check report");
                serde_json::to_writer(&mut out, &report)
                    .map_err(io::Error::other)
                    .and_then(|_| writeln!(out))
            }
        };
        ExitCode::from(if result.is_ok() { exit } else { 3 })
    }
}
