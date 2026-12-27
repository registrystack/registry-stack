// SPDX-License-Identifier: Apache-2.0

//! The report envelope every `--format json` command shares, aligned with the
//! sibling ctls.
//!
//! A report is one JSON object on standard output. It opens with `ok`,
//! `command`, and `status`, in that order, then names its own format with
//! `apiVersion` and `kind`, followed by the command's own camelCase members.
//! `ok` is true exactly when the process exits zero;
//! `status` names what happened. A report that is not ok carries a non-empty
//! `diagnostics` array whose entries each name a `suggestedAction`.

use std::io;

use registry_scheduling_core::{SCHEDULING_CTL_REPORT_API_VERSION, SCHEDULING_CTL_REPORT_KIND};
use serde_json::{json, Value};

/// The command refused authored, configuration, or selected input, or its
/// verdict was a failure, such as a failing fixture. Correct the named input.
pub(crate) const DOMAIN_REFUSAL_EXIT: u8 = 1;
/// The command line was incomplete, conflicting, or unsupported.
pub(crate) const USAGE_EXIT: u8 = 2;
/// A file, process, or service the command depends on was unavailable.
pub(crate) const OPERATIONAL_FAILURE_EXIT: u8 = 3;

/// The product-owned format identity attached before common serialization.
const FORMAT: [(&str, &str); 2] = [
    ("apiVersion", SCHEDULING_CTL_REPORT_API_VERSION),
    ("kind", SCHEDULING_CTL_REPORT_KIND),
];

/// The status a failure envelope carries for each exit class.
pub(crate) fn failure_status(exit: u8) -> &'static str {
    match exit {
        USAGE_EXIT => "usage-error",
        OPERATIONAL_FAILURE_EXIT => "operational-failure",
        _ => "domain-refusal",
    }
}

/// A refusal report for a command that did not produce its own: the exit
/// class decides the status, and the diagnostics say what to do next.
pub(crate) fn failure(command: &str, exit: u8, diagnostics: Vec<Value>) -> Value {
    assert!(
        !diagnostics.is_empty(),
        "a failed {command} report carries diagnostics"
    );
    json!({
        "ok": false,
        "command": command,
        "status": failure_status(exit),
        "diagnostics": diagnostics,
    })
}

fn envelope(report: &Value) -> io::Result<Value> {
    let mut members = report
        .as_object()
        .cloned()
        .ok_or_else(|| io::Error::other("a CLI report must be an object"))?;
    for (key, value) in FORMAT {
        members.insert(key.to_owned(), Value::String(value.to_owned()));
    }
    Ok(Value::Object(members))
}

/// Write one report, envelope members first, and its trailing newline.
#[cfg(test)]
pub(crate) fn write(report: &Value, stdout: &mut dyn io::Write) -> io::Result<()> {
    write_with_posture(report, stdout, None)
}

/// The explicit production settings a report carries as its
/// `explicitProductionSettings` member, as the shared report writes them.
fn settings_member(report: &Value) -> Option<Vec<registry_cli_report::ExplicitSettingLine>> {
    let text = |line: &Value, key: &str| line[key].as_str().map(str::to_owned);
    let position = |line: &Value, key: &str| {
        line[key]
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
    };
    Some(
        report
            .get("explicitProductionSettings")?
            .as_array()?
            .iter()
            .map(|line| registry_cli_report::ExplicitSettingLine {
                code: text(line, "code").unwrap_or_default(),
                file: text(line, "file"),
                pointer: text(line, "pointer"),
                line: position(line, "line"),
                column: position(line, "column"),
                summary: text(line, "summary").unwrap_or_default(),
            })
            .collect(),
    )
}

/// Write one report with the posture the command ran under, and its explicit
/// production settings, when it carries them, after `posture`.
pub(crate) fn write_with_posture(
    report: &Value,
    stdout: &mut dyn io::Write,
    posture: Option<registry_platform_config::DeclaredPosture>,
) -> io::Result<()> {
    write_with_settings(report, stdout, posture, settings_member(report))
}

/// [`write_with_posture`] with the explicit production settings given, for a
/// report that is built without them.
pub(crate) fn write_with_settings(
    report: &Value,
    stdout: &mut dyn io::Write,
    posture: Option<registry_platform_config::DeclaredPosture>,
    explicit_settings: Option<Vec<registry_cli_report::ExplicitSettingLine>>,
) -> io::Result<()> {
    let value = envelope(report)?;
    let report =
        registry_cli_report::Report::new(&value, registry_platform_buildinfo::DISPLAY_VERSION)
            .map_err(io::Error::other)?;
    let report = if let Some(declared) = posture {
        report.with_posture(declared)
    } else {
        report
    };
    let report = if let Some(settings) = explicit_settings {
        report.explicit_settings(settings)
    } else {
        report
    };
    serde_json::to_writer_pretty(&mut *stdout, &report).map_err(io::Error::other)?;
    writeln!(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_opens_with_ok_command_and_status_then_names_its_format() {
        let mut out = Vec::new();
        write(
            &json!({"alpha":1,"status":"complete","command":"check","ok":true}),
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with(concat!(
            "{\n  \"ok\": true,\n  \"command\": \"check\",\n  \"status\": \"complete\",\n",
            "  \"apiVersion\": \"id.registrystack.org/formats/scheduling/ctl-report/v1alpha1\",\n",
            "  \"kind\": \"SchedulingCtlReport\","
        )),
            "{text}"
        );
        let report: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            report["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert_eq!(report["diagnostics"], json!([]));
        assert_eq!(report["alpha"], 1);
    }

    #[test]
    fn a_command_cannot_rename_the_report_format() {
        let mut out = Vec::new();
        write(
            &json!({"ok": true, "command": "check", "status": "complete", "kind": "Other", "apiVersion": "other/v1"}),
            &mut out,
        )
        .unwrap();
        let report: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(report["apiVersion"], SCHEDULING_CTL_REPORT_API_VERSION);
        assert_eq!(report["kind"], SCHEDULING_CTL_REPORT_KIND);
        assert_eq!(report.as_object().unwrap().len(), 7);
    }

    #[test]
    fn failure_status_follows_the_exit_class() {
        for (exit, status) in [
            (DOMAIN_REFUSAL_EXIT, "domain-refusal"),
            (USAGE_EXIT, "usage-error"),
            (OPERATIONAL_FAILURE_EXIT, "operational-failure"),
        ] {
            let report = failure("check", exit, vec![json!({"code": "x"})]);
            assert_eq!(report["ok"], false);
            assert_eq!(report["command"], "check");
            assert_eq!(report["status"], status);
            assert_eq!(report["diagnostics"][0]["code"], "x");
        }
    }

    #[test]
    #[should_panic(expected = "carries diagnostics")]
    fn a_failure_without_diagnostics_is_a_programming_error() {
        let _ = failure("check", DOMAIN_REFUSAL_EXIT, Vec::new());
    }
}
