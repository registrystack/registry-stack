// SPDX-License-Identifier: Apache-2.0
//! Standalone operator file checks, before any provider or package is opened.

use registry_cli_report::{install_panic_hook, Identity, Report, Status};
use registry_platform_config::{
    RuntimeConfigLoader, RuntimeEnvelope, RuntimeFileCheck, DEFAULT_STAND_IN,
};
use registry_platform_posture::{declared, DeclaredPosture};
use registry_platform_yaml::{Diagnostic, LocalId, Report as Diagnostics};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::{
    io::{self, Write},
    path::Path,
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

impl Check {
    pub fn run<T: DeserializeOwned>(
        self,
        binary: &'static str,
        envelope: RuntimeEnvelope,
        path: &Path,
        posture: Option<&str>,
        local_id_map: fn(&str) -> bool,
        rules: fn(&RuntimeFileCheck<T>) -> Vec<Diagnostic>,
    ) -> ExitCode {
        self.run_with(
            binary,
            envelope.kind,
            posture,
            local_id_map,
            |posture, environment| {
                RuntimeConfigLoader::new(envelope, posture)
                    .require_trusted_ownership()
                    .check_offline::<T>(path, environment, |_| DEFAULT_STAND_IN)
            },
            rules,
        )
    }

    pub fn run_with<T>(
        self,
        binary: &'static str,
        kind: &'static str,
        posture: Option<&str>,
        local_id_map: fn(&str) -> bool,
        read: impl FnOnce(DeclaredPosture, bool) -> RuntimeFileCheck<T>,
        rules: fn(&RuntimeFileCheck<T>) -> Vec<Diagnostic>,
    ) -> ExitCode {
        let id = Identity {
            binary,
            api_version: "id.registrystack.org/formats/flow/report/v1alpha1",
            kind: "FlowReport",
            version: registry_platform_buildinfo::DISPLAY_VERSION,
        };
        install_panic_hook(id, matches!(self.format, Format::Json));
        let posture = match declared(posture) {
            Ok(posture) => posture,
            Err(error) => {
                let diagnostic =
                    Diagnostic::error(error.code(), "", error.message(), error.suggested_action());
                return self.output(id, Diagnostics::new(vec![diagnostic]), 2);
            }
        };
        let check = read(posture, self.environment);
        let mut report = check.report_with(kind, rules(&check));
        // Serde decodes a map key as a scalar. In a closed LocalId mapping
        // an invalid name is an unknown key, preserving the reader's span.
        for diagnostic in report.diagnostics_mut() {
            if diagnostic.code == "config.invalid-value"
                && diagnostic
                    .path
                    .rsplit_once('/')
                    .is_some_and(|(parent, key)| local_id_map(parent) && LocalId::new(key).is_err())
            {
                diagnostic.code = "config.unknown-key".into();
            }
        }
        let exit = if check.unavailable {
            3
        } else {
            u8::from(report.has_errors() || (self.deny_warnings && report.warning_count() > 0))
        };
        self.output(id, report, exit)
    }

    fn output(&self, id: Identity, diagnostics: Diagnostics, exit: u8) -> ExitCode {
        let mut out = io::stdout().lock();
        let result = match self.format {
            Format::Text => write!(out, "{}", diagnostics.render_human()),
            Format::Json => {
                let body = json!({
                    "ok": exit == 0,
                    "command": "check",
                    "status": Status::from_exit(exit).as_str(),
                    "apiVersion": id.api_version,
                    "kind": id.kind,
                    "diagnostics": diagnostics.to_json_value(),
                });
                let report = Report::new(&body, id.version).expect("Flow check report");
                serde_json::to_writer(&mut out, &report)
                    .map_err(io::Error::other)
                    .and_then(|_| writeln!(out))
            }
        };
        ExitCode::from(if result.is_ok() { exit } else { 3 })
    }
}
