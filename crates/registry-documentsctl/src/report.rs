// SPDX-License-Identifier: Apache-2.0

//! The report envelope every `--format json` command shares, aligned with the
//! sibling ctls.
//!
//! A report is one JSON object on standard output. It opens with `ok`,
//! `command`, and `status`, in that order, then names its own format with
//! `apiVersion` and `kind` and the binary's displayed `version`, followed by
//! the command's own camelCase members and a `diagnostics` array (empty when
//! there are no diagnostics). `ok` is true exactly when the process exits zero;
//! `status` names what happened. A report that is not ok carries a non-empty
//! `diagnostics` array whose entries each name a `suggestedAction`.

use std::io;

use registry_documents_core::{DOCUMENTS_CTL_REPORT_API_VERSION, DOCUMENTS_CTL_REPORT_KIND};
use serde::ser::{Serialize, SerializeMap as _, Serializer};
use serde_json::Value;

/// The command refused the project or runtime configuration it was given.
/// Correct the named input.
pub(crate) const DOMAIN_REFUSAL_EXIT: u8 = 1;
/// The command line was incomplete, conflicting, or unsupported.
pub(crate) const USAGE_EXIT: u8 = 2;
/// A file the command depends on was unavailable, or the report could not
/// be written.
pub(crate) const OPERATIONAL_FAILURE_EXIT: u8 = 3;

/// The members every report opens with, in the order they are written.
const HEAD: [&str; 3] = ["ok", "command", "status"];
/// The members that name the report's format and binary version, written after
/// [`HEAD`].
const FORMAT: [(&str, &str); 3] = [
    ("apiVersion", DOCUMENTS_CTL_REPORT_API_VERSION),
    ("kind", DOCUMENTS_CTL_REPORT_KIND),
    ("version", registry_platform_buildinfo::DISPLAY_VERSION),
];

/// The status a failure envelope carries for each exit class.
pub(crate) fn failure_status(exit: u8) -> &'static str {
    match exit {
        USAGE_EXIT => "usage-error",
        OPERATIONAL_FAILURE_EXIT => "operational-failure",
        _ => "domain-refusal",
    }
}

/// Write one report, envelope members first, and its trailing newline.
pub(crate) fn write(report: &Value, stdout: &mut dyn io::Write) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut *stdout, &Ordered(report)).map_err(io::Error::other)?;
    writeln!(stdout)
}

/// Serialize the top-level object with the envelope members first, whatever
/// order the underlying map keeps.
struct Ordered<'a>(&'a Value);

impl Serialize for Ordered<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Value::Object(members) = self.0 else {
            return self.0.serialize(serializer);
        };
        let named = |key: &str| HEAD.contains(&key) || FORMAT.iter().any(|(name, _)| *name == key);
        let own = members.keys().filter(|key| !named(key)).count();
        let head = HEAD
            .iter()
            .filter(|key| members.contains_key(**key))
            .count();
        let missing_diagnostics = usize::from(!members.contains_key("diagnostics"));
        let mut map =
            serializer.serialize_map(Some(head + FORMAT.len() + own + missing_diagnostics))?;
        for key in HEAD {
            if let Some(value) = members.get(key) {
                map.serialize_entry(key, value)?;
            }
        }
        for (key, value) in FORMAT {
            map.serialize_entry(key, value)?;
        }
        let posture = members.get("posture");
        for (key, value) in members {
            if !named(key)
                && (posture.is_none()
                    || !matches!(
                        key.as_str(),
                        "posture" | "explicitProductionSettings" | "diagnostics" | "outcome"
                    ))
            {
                map.serialize_entry(key, value)?;
            }
        }
        if let Some(posture) = posture {
            let member = PostureMember {
                value: &posture["value"],
                source: &posture["source"],
            };
            map.serialize_entry("posture", &member)?;
            for key in ["explicitProductionSettings", "outcome"] {
                if let Some(value) = members.get(key) {
                    map.serialize_entry(key, value)?;
                }
            }
            if let Some(value) = members.get("diagnostics") {
                map.serialize_entry("diagnostics", value)?;
            } else {
                map.serialize_entry("diagnostics", &[] as &[Value])?;
            }
        } else if !members.contains_key("diagnostics") {
            map.serialize_entry("diagnostics", &[] as &[Value])?;
        }
        map.end()
    }
}

#[derive(serde::Serialize)]
struct PostureMember<'a> {
    value: &'a Value,
    source: &'a Value,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_report_opens_with_ok_command_and_status_then_names_its_format() {
        let mut out = Vec::new();
        write(
            &json!({"alpha": 1, "status": "complete", "command": "check", "ok": true}),
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            format!(
                concat!(
                    "{{\n  \"ok\": true,\n  \"command\": \"check\",\n  \"status\": \"complete\",\n",
                    "  \"apiVersion\": \"id.registrystack.org/formats/documents/ctl-report/v1alpha1\",\n",
                    "  \"kind\": \"DocumentsCtlReport\",\n",
                    "  \"version\": \"{}\",\n",
                    "  \"alpha\": 1,\n",
                    "  \"diagnostics\": []\n}}\n"
                ),
                registry_platform_buildinfo::DISPLAY_VERSION
            )
        );
    }

    #[test]
    fn a_command_cannot_rename_the_report_format() {
        let mut out = Vec::new();
        write(
            &json!({
                "ok": true,
                "command": "check",
                "status": "complete",
                "kind": "Other",
                "apiVersion": "other/v1",
                "version": "0.0.0-spoofed",
            }),
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        let report: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["apiVersion"], DOCUMENTS_CTL_REPORT_API_VERSION);
        assert_eq!(report["kind"], DOCUMENTS_CTL_REPORT_KIND);
        assert_eq!(
            report["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert_eq!(report["diagnostics"], json!([]));
        assert_eq!(report.as_object().unwrap().len(), 7);
        assert!(!text.contains("0.0.0-spoofed"), "{text}");
        assert!(!text.contains("other/v1"), "{text}");
        assert!(!text.contains("\"Other\""), "{text}");
        assert_eq!(text.matches("\"version\"").count(), 1, "{text}");
    }

    #[test]
    fn posture_order_is_preserved_and_absent_diagnostics_defaults_to_empty() {
        let mut out = Vec::new();
        write(
            &json!({
                "ok": true,
                "command": "check",
                "status": "complete",
                "filesChecked": 1,
                "outcome": "accepted",
                "explicitProductionSettings": [],
                "posture": {"source": "default", "value": "production"},
            }),
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        let at = |member: &str| text.find(&format!("\"{member}\"")).unwrap();
        assert!(at("kind") < at("version"), "{text}");
        assert!(at("version") < at("filesChecked"), "{text}");
        assert!(at("filesChecked") < at("posture"), "{text}");
        assert!(at("posture") < at("explicitProductionSettings"), "{text}");
        assert!(at("explicitProductionSettings") < at("outcome"), "{text}");
        assert!(at("outcome") < at("diagnostics"), "{text}");
        let report: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["diagnostics"], json!([]));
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
