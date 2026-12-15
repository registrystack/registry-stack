// SPDX-License-Identifier: Apache-2.0

//! The report envelope every `--format json` command shares, aligned with the
//! sibling ctls.
//!
//! A report is one JSON object on standard output. It opens with `ok`,
//! `command`, and `status`, in that order, then names its own format with
//! `apiVersion` and `kind` and the binary's displayed `version`, followed by
//! the command's own camelCase members.
//! `ok` is true exactly when the process exits zero;
//! `status` names what happened. A report that is not ok carries a non-empty
//! `diagnostics` array whose entries each name a `suggestedAction`.

use std::io;

use serde::ser::{Serialize, SerializeMap as _, Serializer};
use serde_json::{json, Value};

/// The report's apiVersion, derived per CFG-ENV-2 for the ctl's own format.
pub const ADAPTER_CTL_REPORT_API_VERSION: &str =
    "id.registrystack.org/formats/adapter/ctl-report/v1alpha1";

/// The report's kind, prefixed per CFG-ENV-3.
pub const ADAPTER_CTL_REPORT_KIND: &str = "AdapterCtlReport";

/// The command refused authored, configuration, or selected input, or its
/// verdict was a failure. Correct the named input.
pub(crate) const DOMAIN_REFUSAL_EXIT: u8 = 1;
/// The command line was incomplete, conflicting, or unsupported.
pub(crate) const USAGE_EXIT: u8 = 2;
/// A file, process, or service the command depends on was unavailable.
pub(crate) const OPERATIONAL_FAILURE_EXIT: u8 = 3;

/// The members every report opens with, in the order they are written.
const HEAD: [&str; 3] = ["ok", "command", "status"];
/// The members that name the report's format, written after [`HEAD`].
const FORMAT: [(&str, &str); 2] = [
    ("apiVersion", ADAPTER_CTL_REPORT_API_VERSION),
    ("kind", ADAPTER_CTL_REPORT_KIND),
];
/// The member that names the binary's displayed version, written after [`FORMAT`].
const VERSION: &str = "version";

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

/// Describe a command line clap refused by the error kind and the argument
/// name only. Clap's own message is never repeated because it quotes the
/// rejected token, which may carry an operator value. A value one of our
/// own parsers refused is described by that parser's reason instead, as
/// long as the reason does not repeat the value; a reason that does not name
/// the argument follows it.
pub(crate) fn usage_message(error: &clap::Error) -> String {
    use clap::error::ErrorKind;
    let argument = refused_argument(error);
    let named = |text: &str| match &argument {
        Some(argument) => format!("{text} {argument}"),
        None => text.to_owned(),
    };
    match error.kind() {
        ErrorKind::ValueValidation => {
            let general = named("invalid value for");
            match validator_reason(error) {
                Some(reason) if argument.as_deref().is_none_or(|name| reason.contains(name)) => {
                    reason
                }
                Some(reason) => format!("{general}: {reason}"),
                None => general,
            }
        }
        ErrorKind::InvalidValue => named("invalid value for"),
        ErrorKind::UnknownArgument if argument.is_none() && refused_positional(error) => {
            "unexpected positional argument".to_owned()
        }
        ErrorKind::UnknownArgument => named("unexpected argument"),
        ErrorKind::InvalidSubcommand => "unrecognized subcommand".to_owned(),
        ErrorKind::NoEquals => named("an equals sign is required for"),
        ErrorKind::TooManyValues | ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues => {
            named("wrong number of values for")
        }
        ErrorKind::ArgumentConflict => named("conflicting use of"),
        ErrorKind::MissingRequiredArgument => named("missing required argument"),
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            "missing subcommand".to_owned()
        }
        ErrorKind::InvalidUtf8 => "invalid UTF-8 in the command arguments".to_owned(),
        _ => "invalid command arguments".to_owned(),
    }
}

/// The reason one of our own value parsers gave, kept only while it does not
/// repeat the rejected value.
fn validator_reason(error: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue};
    let reason = std::error::Error::source(error)?.to_string();
    let rejected = match error.get(ContextKind::InvalidValue) {
        Some(ContextValue::String(value)) => value.as_str(),
        _ => return None,
    };
    let repeats = !rejected.is_empty() && reason.contains(rejected);
    (!reason.is_empty() && !repeats).then_some(reason)
}

/// The name of the argument clap refused, without any value. An unknown
/// argument is the operator's own token, so it is named only when it has the
/// shape of a long option and only up to any `=`.
fn refused_argument(error: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let names = match error.get(ContextKind::InvalidArg)? {
        ContextValue::String(name) => vec![name.as_str()],
        ContextValue::Strings(names) => names.iter().map(String::as_str).collect(),
        _ => return None,
    };
    let names = names
        .into_iter()
        .filter_map(|name| {
            if error.kind() == ErrorKind::UnknownArgument {
                let option = name.split('=').next()?;
                let flag = option.strip_prefix("--")?;
                let shaped = !flag.is_empty()
                    && flag.chars().all(|character| {
                        character.is_ascii_lowercase()
                            || character.is_ascii_digit()
                            || character == '-'
                    });
                shaped.then(|| option.to_owned())
            } else {
                name.split_whitespace().next().map(str::to_owned)
            }
        })
        .collect::<Vec<_>>();
    (!names.is_empty()).then(|| names.join(", "))
}

/// Whether clap refused a value that is not shaped as a flag: an extra
/// positional. Only the shape is read; the value is never repeated.
fn refused_positional(error: &clap::Error) -> bool {
    use clap::error::{ContextKind, ContextValue};
    matches!(
        error.get(ContextKind::InvalidArg),
        Some(ContextValue::String(token)) if !token.starts_with('-')
    )
}

/// Write one report, envelope members first, and its trailing newline.
pub(crate) fn write(report: &Value, stdout: &mut dyn io::Write) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut *stdout, &Ordered(report)).map_err(io::Error::other)?;
    writeln!(stdout)
}

/// Serialize the top-level object with the envelope members first, whatever
/// order the underlying map keeps. The format and version members are always
/// the report's own, so a command never writes or overrides them.
struct Ordered<'a>(&'a Value);

impl Serialize for Ordered<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Value::Object(members) = self.0 else {
            return self.0.serialize(serializer);
        };
        let named = |key: &str| {
            HEAD.contains(&key) || FORMAT.iter().any(|(name, _)| *name == key) || key == VERSION
        };
        let own = members.keys().filter(|key| !named(key)).count();
        let head = HEAD
            .iter()
            .filter(|key| members.contains_key(**key))
            .count();
        let mut map = serializer.serialize_map(Some(head + FORMAT.len() + 1 + own))?;
        for key in HEAD {
            if let Some(value) = members.get(key) {
                map.serialize_entry(key, value)?;
            }
        }
        for (key, value) in FORMAT {
            map.serialize_entry(key, value)?;
        }
        map.serialize_entry(VERSION, registry_platform_buildinfo::DISPLAY_VERSION)?;
        let settings_after_posture = members.get("command").and_then(Value::as_str)
            == Some("check")
            && members.contains_key("posture");
        for (key, value) in members {
            if named(key) || (settings_after_posture && key == "explicitProductionSettings") {
                continue;
            }
            map.serialize_entry(key, value)?;
            if settings_after_posture && key == "posture" {
                if let Some(settings) = members.get("explicitProductionSettings") {
                    map.serialize_entry("explicitProductionSettings", settings)?;
                }
            }
        }
        map.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validation_error(parser: fn(&str) -> Result<String, String>, value: &str) -> clap::Error {
        clap::Command::new("ctl")
            .arg(
                clap::Arg::new("reference")
                    .long("reference")
                    .value_parser(parser),
            )
            .try_get_matches_from(["ctl", "--reference", value])
            .unwrap_err()
    }

    #[test]
    fn a_reason_that_does_not_name_the_argument_is_prefixed_with_it() {
        let port = |value: &str| {
            clap::Command::new("ctl")
                .arg(
                    clap::Arg::new("port")
                        .long("port")
                        .value_parser(clap::value_parser!(u16)),
                )
                .try_get_matches_from(["ctl", "--port", value])
                .unwrap_err()
        };
        assert_eq!(
            usage_message(&port("x1")),
            "invalid value for --port: invalid digit found in string"
        );
        assert_eq!(usage_message(&port("70000")), "invalid value for --port");
    }

    #[test]
    fn a_validator_reason_is_the_message_unless_it_repeats_the_value() {
        let empty = validation_error(|_| Err("--reference must not be empty".to_owned()), "");
        assert_eq!(usage_message(&empty), "--reference must not be empty");
        let control = validation_error(
            |_| Err("--reference must not contain control characters".to_owned()),
            "change\n42",
        );
        assert_eq!(
            usage_message(&control),
            "--reference must not contain control characters"
        );
        let echoing = validation_error(
            |value| Err(format!("--reference refused {value}")),
            "sentinel-7f3a9c",
        );
        assert_eq!(usage_message(&echoing), "invalid value for --reference");
    }

    /// An extra positional value is called a positional without repeating
    /// it, so the author knows to remove a value rather than look for a
    /// misspelt flag; an unknown flag is still named.
    #[test]
    fn an_unexpected_positional_is_called_one_without_repeating_it() {
        let refused = |arguments: &[&str]| {
            clap::Command::new("ctl")
                .arg(clap::Arg::new("project").required(true))
                .try_get_matches_from(arguments)
                .unwrap_err()
        };
        let extra = usage_message(&refused(&["ctl", "project.yaml", "sentinel-7f3a9c.yaml"]));
        assert_eq!(extra, "unexpected positional argument");
        assert_eq!(
            usage_message(&refused(&["ctl", "project.yaml", "--bogus"])),
            "unexpected argument --bogus"
        );
    }

    #[test]
    fn a_report_opens_with_ok_command_and_status_then_names_its_format() {
        let mut out = Vec::new();
        write(
            &json!({"alpha": 1, "status": "complete", "command": "check", "ok": true}),
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        let expected = format!(
            concat!(
                "{{\n  \"ok\": true,\n  \"command\": \"check\",\n  \"status\": \"complete\",\n",
                "  \"apiVersion\": \"id.registrystack.org/formats/adapter/ctl-report/v1alpha1\",\n",
                "  \"kind\": \"AdapterCtlReport\",\n  \"version\": \"{version}\",\n  \"alpha\": 1\n}}"
            ),
            version = registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert!(text.starts_with(&expected), "{text}");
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
                "version": "0.0.0-spoofed"
            }),
            &mut out,
        )
        .unwrap();
        let report: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(report["apiVersion"], ADAPTER_CTL_REPORT_API_VERSION);
        assert_eq!(report["kind"], ADAPTER_CTL_REPORT_KIND);
        assert_eq!(
            report["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        let example: Value = serde_json::from_slice(include_bytes!(
            "../../../products/adapter/examples/formats/ctl-report.json"
        ))
        .unwrap();
        assert_eq!(example["apiVersion"], report["apiVersion"]);
        assert_eq!(example["kind"], report["kind"]);
        assert!(example["version"]
            .as_str()
            .is_some_and(|version| !version.is_empty()));
        assert_eq!(report.as_object().unwrap().len(), 6);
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
