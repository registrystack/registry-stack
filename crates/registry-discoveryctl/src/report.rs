// SPDX-License-Identifier: Apache-2.0

//! The report envelope every `--format json` command shares, aligned with the
//! sibling ctls.
//!
//! A report is one JSON object on standard output. It opens with `ok`,
//! `command`, `status`, `apiVersion`, and `kind`, in that order, followed by
//! flat command members, the binary version, and diagnostics. `ok` is true
//! exactly when the process exits zero; `status` names what happened. A
//! report that is not ok carries a non-empty `diagnostics` array whose
//! entries each name a `suggestedAction`.

use std::io;

use serde_json::Value;

/// The command line was incomplete, conflicting, or unsupported.
pub(crate) const USAGE_EXIT: u8 = 2;
/// A file, process, or service the command depends on was unavailable.
pub(crate) const OPERATIONAL_FAILURE_EXIT: u8 = 3;

/// The status a failure envelope carries for each exit class.
pub(crate) fn failure_status(exit: u8) -> &'static str {
    match exit {
        USAGE_EXIT => "usage-error",
        OPERATIONAL_FAILURE_EXIT => "operational-failure",
        _ => "domain-refusal",
    }
}

/// Write one report, envelope members first, and its trailing newline.
pub(crate) fn write(
    report: &Value,
    posture: Option<registry_platform_config::DeclaredPosture>,
    stdout: &mut dyn io::Write,
) -> io::Result<()> {
    let report = registry_cli_report::Report::new(report, crate::build_info::DISPLAY_VERSION)
        .map_err(io::Error::other)?;
    let report = match posture {
        Some(declared) => report.with_posture(declared),
        None => report,
    };
    serde_json::to_writer_pretty(&mut *stdout, &report).map_err(io::Error::other)?;
    writeln!(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_report_opens_with_ok_command_and_status_in_that_order() {
        let mut out = Vec::new();
        write(
            &json!({"apiVersion": "v", "kind": "CtlReport", "status": "complete", "command": "check", "ok": true}),
            None,
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with(
                "{\n  \"ok\": true,\n  \"command\": \"check\",\n  \"status\": \"complete\",\n  \"apiVersion\""
            ),
            "{text}"
        );
    }

    #[test]
    fn report_envelope_always_carries_diagnostics_and_binary_version() {
        let mut out = Vec::new();
        write(
            &json!({
                "ok": true,
                "command": "check",
                "status": "complete",
                "apiVersion": "v",
                "kind": "DiscoveryCtlReport",
                "filesChecked": 0
            }),
            None,
            &mut out,
        )
        .unwrap();
        let report: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(report["diagnostics"], json!([]));
        assert_eq!(report["version"], crate::build_info::DISPLAY_VERSION);
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with(concat!(
                "{\n  \"ok\": true,\n  \"command\": \"check\",\n",
                "  \"status\": \"complete\",\n  \"apiVersion\": \"v\",\n",
                "  \"kind\": \"DiscoveryCtlReport\","
            )),
            "{text}"
        );
    }

    #[test]
    fn failure_status_follows_the_exit_class() {
        assert_eq!(failure_status(1), "domain-refusal");
        assert_eq!(failure_status(USAGE_EXIT), "usage-error");
        assert_eq!(
            failure_status(OPERATIONAL_FAILURE_EXIT),
            "operational-failure"
        );
    }
}
