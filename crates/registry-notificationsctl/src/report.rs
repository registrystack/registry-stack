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

use registry_notifications_core::{
    NOTIFICATIONS_CTL_REPORT_API_VERSION, NOTIFICATIONS_CTL_REPORT_KIND,
};
use serde_json::Value;

/// The command refused the configuration, package, preview, message action,
/// or retention cutoff it was given. Correct the named input.
pub(crate) const DOMAIN_REFUSAL_EXIT: u8 = 1;
/// The command line was incomplete, conflicting, or unsupported.
pub(crate) const USAGE_EXIT: u8 = 2;
/// A file, secret, database, audit destination, or service the command
/// depends on was unavailable, a change's commit or audit outcome could not
/// be confirmed, or the report could not be written.
pub(crate) const OPERATIONAL_FAILURE_EXIT: u8 = 3;

/// The product-owned format identity attached before common serialization.
const FORMAT: [(&str, &str); 2] = [
    ("apiVersion", NOTIFICATIONS_CTL_REPORT_API_VERSION),
    ("kind", NOTIFICATIONS_CTL_REPORT_KIND),
];

/// The status a failure envelope carries for each exit class.
pub(crate) fn failure_status(exit: u8) -> &'static str {
    match exit {
        USAGE_EXIT => "usage-error",
        OPERATIONAL_FAILURE_EXIT => "operational-failure",
        _ => "domain-refusal",
    }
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
    write_with_posture(report, stdout, None, None)
}

pub(crate) fn write_with_posture(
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
    use serde_json::json;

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
            "  \"apiVersion\": \"id.registrystack.org/formats/notifications/ctl-report/v1alpha1\",\n",
            "  \"kind\": \"NotificationsCtlReport\","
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
        assert_eq!(report["apiVersion"], NOTIFICATIONS_CTL_REPORT_API_VERSION);
        assert_eq!(report["kind"], NOTIFICATIONS_CTL_REPORT_KIND);
        assert_eq!(report.as_object().unwrap().len(), 7);
    }

    #[test]
    fn failure_status_follows_the_exit_class() {
        for (exit, status) in [
            (DOMAIN_REFUSAL_EXIT, "domain-refusal"),
            (USAGE_EXIT, "usage-error"),
            (OPERATIONAL_FAILURE_EXIT, "operational-failure"),
        ] {
            assert_eq!(failure_status(exit), status);
        }
    }
}
