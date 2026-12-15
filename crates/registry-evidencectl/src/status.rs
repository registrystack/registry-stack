//! Read-only runtime status inspection.
//!
//! `evidencectl status` delegates to the hidden `evidence runtime-status` mode
//! of the version-matched runtime binary and renders its public human and JSON
//! reports without duplicating runtime package or authority binding logic.

use std::{
    io::Write as _,
    path::PathBuf,
    process::{Command, ExitCode},
};

use anyhow::Result;
use clap::Args;
use registry_platform_config::DeclaredPosture;
use serde::{Deserialize, Serialize};

use crate::{evidence_binary, report, OutputFormat};

const ACTIVE_MISMATCH_WARNING: &str = "The newest activation is for another package or target. The runtime will not start until an authority is activated for this package.";
const RUNTIME_STDERR_PREFIX: &str = "evidence: ";

#[derive(Debug, Args)]
pub(crate) struct StatusArgs {
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    pub(crate) posture: Option<String>,
    /// Runtime configuration file.
    #[arg(long, value_name = "FILE")]
    pub(crate) runtime_config: PathBuf,
    /// Path to the matching Evidence runtime binary.
    #[arg(long, hide = true)]
    evidence_bin: Option<PathBuf>,
}

#[derive(Debug)]
pub(crate) struct StatusOperationalDiagnostic {
    pub(crate) code: &'static str,
    pub(crate) message: &'static str,
    pub(crate) suggested_action: &'static str,
}

impl StatusOperationalDiagnostic {
    fn bounds() -> Self {
        Self {
            code: "evidence.status.runtime-status-unavailable",
            message: "The delegated Evidence runtime status check did not complete within its execution bounds.",
            suggested_action: "Confirm the matching Evidence runtime can finish runtime status without exceeding the time or output limit, then rerun status.",
        }
    }

    fn unreadable() -> Self {
        Self {
            code: "evidence.status.report-unreadable",
            message: "Evidence runtime status returned an unreadable report.",
            suggested_action: "Verify the matching Evidence runtime binary, then rerun status.",
        }
    }
}

impl std::fmt::Display for StatusOperationalDiagnostic {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message)
    }
}

impl std::error::Error for StatusOperationalDiagnostic {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
enum AuthorityState {
    Unbound,
    Bound,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StatusActivation {
    sequence: u64,
    revision: String,
    digest: String,
    package_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuntimeStatusPayload {
    package_digest: String,
    authority: AuthorityState,
    active_binds_package: Option<bool>,
    activations: Option<Vec<StatusActivation>>,
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedAuthority {
    Unbound,
    Bound {
        active_binds_package: bool,
        activations: Vec<StatusActivation>,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedRuntimeStatus {
    package_digest: String,
    authority: ParsedAuthority,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusReport<'a> {
    package_digest: &'a str,
    authority: AuthorityState,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_binds_package: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    activations: Option<&'a [StatusActivation]>,
    diagnostics: Vec<serde_json::Value>,
}

pub(crate) fn run(
    args: StatusArgs,
    format: OutputFormat,
    declared: DeclaredPosture,
) -> Result<ExitCode> {
    let evidence = evidence_binary::resolve_matching_within(
        args.evidence_bin.as_deref(),
        evidence_binary::version_handshake_deadline(),
    )
    .map_err(|error| {
        if evidence_binary::is_bound_error(&error) {
            StatusOperationalDiagnostic::bounds().into()
        } else {
            error
        }
    })?;

    let mut command = Command::new(&evidence);
    command
        .arg("runtime-status")
        .args(["--posture", declared.posture.as_str()])
        .arg("--runtime-config")
        .arg(&args.runtime_config)
        .env_remove("REGISTRY_EVIDENCE_RUNTIME");

    let captured = evidence_binary::run_bounded_capture(
        &mut command,
        "Evidence runtime status",
        evidence_binary::delegated_run_deadline(),
        evidence_binary::MAX_DELEGATED_OUTPUT_BYTES,
    )
    .map_err(|error| match error {
        evidence_binary::CapturedRunError::Launch(error) => error,
        evidence_binary::CapturedRunError::Bounded => StatusOperationalDiagnostic::bounds().into(),
    })?;

    match captured.status.code() {
        Some(0) => {
            let Some(parsed) = parse_runtime_status(&captured.stdout) else {
                return Err(StatusOperationalDiagnostic::unreadable().into());
            };
            render_success(&parsed, format, declared)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(code)
            if code == i32::from(report::DOMAIN_REFUSAL_EXIT)
                || code == i32::from(report::OPERATIONAL_FAILURE_EXIT) =>
        {
            let Some(message) = extract_runtime_diagnostic(&captured.stderr) else {
                return Err(StatusOperationalDiagnostic::unreadable().into());
            };
            let exit = u8::try_from(code).expect("exit code is 1 or 3");
            render_runtime_failure(exit, message, format, declared);
            Ok(ExitCode::from(exit))
        }
        _ => Err(StatusOperationalDiagnostic::unreadable().into()),
    }
}

fn parse_runtime_status(bytes: &[u8]) -> Option<ParsedRuntimeStatus> {
    let payload: RuntimeStatusPayload = serde_json::from_slice(bytes).ok()?;
    if payload.package_digest.trim().is_empty() {
        return None;
    }
    let authority = match (
        payload.authority,
        payload.active_binds_package,
        payload.activations,
    ) {
        (AuthorityState::Unbound, None, None) => ParsedAuthority::Unbound,
        (AuthorityState::Bound, Some(active_binds_package), Some(activations)) => {
            ParsedAuthority::Bound {
                active_binds_package,
                activations,
            }
        }
        _ => return None,
    };
    Some(ParsedRuntimeStatus {
        package_digest: payload.package_digest,
        authority,
    })
}

fn extract_runtime_diagnostic(stderr: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(stderr).ok()?.trim();
    let message = text.strip_prefix(RUNTIME_STDERR_PREFIX)?.trim();
    (!message.is_empty()).then_some(message)
}

fn render_success(
    parsed: &ParsedRuntimeStatus,
    format: OutputFormat,
    declared: DeclaredPosture,
) -> Result<()> {
    match format {
        OutputFormat::Json => {
            let report = match &parsed.authority {
                ParsedAuthority::Unbound => StatusReport {
                    package_digest: &parsed.package_digest,
                    authority: AuthorityState::Unbound,
                    active_binds_package: None,
                    activations: None,
                    diagnostics: Vec::new(),
                },
                ParsedAuthority::Bound {
                    active_binds_package,
                    activations,
                } => StatusReport {
                    package_digest: &parsed.package_digest,
                    authority: AuthorityState::Bound,
                    active_binds_package: Some(*active_binds_package),
                    activations: Some(activations.as_slice()),
                    diagnostics: Vec::new(),
                },
            };
            let envelope = crate::command_report("status", serde_json::to_value(&report)?);
            crate::print_report_with_posture(&envelope, Some(declared));
            Ok(())
        }
        OutputFormat::Human => {
            let mut stdout = std::io::stdout().lock();
            write!(stdout, "{}", render_human(parsed))?;
            stdout.flush()?;
            Ok(())
        }
    }
}

fn render_human(parsed: &ParsedRuntimeStatus) -> String {
    let mut output = String::new();
    output.push_str(&format!("Package: {}\n", parsed.package_digest));
    match &parsed.authority {
        ParsedAuthority::Unbound => {
            output.push_str("Authority: unbound\n");
        }
        ParsedAuthority::Bound {
            active_binds_package,
            activations,
        } => {
            output.push_str("Authority: bound\n");
            output.push_str("Activations:\n");
            for activation in activations {
                output.push_str(&format!(
                    "  {} revision={} digest={} package={}\n",
                    activation.sequence,
                    activation.revision,
                    activation.digest,
                    activation.package_digest,
                ));
            }
            if !active_binds_package {
                output.push_str(ACTIVE_MISMATCH_WARNING);
                output.push('\n');
            }
        }
    }
    output
}

fn render_runtime_failure(
    exit: u8,
    message: &str,
    format: OutputFormat,
    declared: DeclaredPosture,
) {
    match format {
        OutputFormat::Human => {
            eprintln!("{message}");
        }
        OutputFormat::Json => {
            let (code, suggested_action) = if exit == report::DOMAIN_REFUSAL_EXIT {
                (
                    "evidence.status.refused",
                    "Correct the runtime configuration, package, posture, or target authority store reported above, then rerun status.",
                )
            } else {
                (
                    "evidence.status.unavailable",
                    "Verify the runtime configuration, deployed package, and target authority store, then rerun status.",
                )
            };
            let diagnostic = serde_json::json!({
                "severity": "error",
                "code": code,
                "artifact": "runtime configuration",
                "path": "$",
                "message": message,
                "suggestedAction": suggested_action,
            });
            crate::print_report_with_posture(
                &report::failure("status", exit, vec![diagnostic]),
                Some(declared),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PKG_V1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const PKG_V2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    const REV_1: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIG_1: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const REV_2: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const DIG_2: &str = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    #[test]
    fn parse_runtime_status_accepts_closed_unbound_and_bound_shapes() {
        let unbound = serde_json::json!({
            "packageDigest": PKG_V1,
            "authority": "unbound",
        })
        .to_string();
        assert_eq!(
            parse_runtime_status(unbound.as_bytes()),
            Some(ParsedRuntimeStatus {
                package_digest: PKG_V1.to_owned(),
                authority: ParsedAuthority::Unbound,
            })
        );

        let bound = serde_json::json!({
            "packageDigest": PKG_V2,
            "authority": "bound",
            "activeBindsPackage": false,
            "activations": [
                {"sequence": 1, "revision": REV_1, "digest": DIG_1, "packageDigest": PKG_V1},
                {"sequence": 2, "revision": REV_2, "digest": DIG_2, "packageDigest": PKG_V1},
            ],
        })
        .to_string();
        assert_eq!(
            parse_runtime_status(bound.as_bytes()),
            Some(ParsedRuntimeStatus {
                package_digest: PKG_V2.to_owned(),
                authority: ParsedAuthority::Bound {
                    active_binds_package: false,
                    activations: vec![
                        StatusActivation {
                            sequence: 1,
                            revision: REV_1.to_owned(),
                            digest: DIG_1.to_owned(),
                            package_digest: PKG_V1.to_owned(),
                        },
                        StatusActivation {
                            sequence: 2,
                            revision: REV_2.to_owned(),
                            digest: DIG_2.to_owned(),
                            package_digest: PKG_V1.to_owned(),
                        },
                    ],
                },
            })
        );
    }

    #[test]
    fn parse_runtime_status_rejects_malformed_or_extended_payloads() {
        let invalid_cases = [
            "{malformed".to_owned(),
            serde_json::json!({"packageDigest": "", "authority": "unbound"}).to_string(),
            serde_json::json!({"authority": "unbound"}).to_string(),
            serde_json::json!({"packageDigest": PKG_V1, "authority": "other"}).to_string(),
            serde_json::json!({
                "packageDigest": PKG_V1,
                "authority": "unbound",
                "activations": [],
            })
            .to_string(),
            serde_json::json!({
                "packageDigest": PKG_V1,
                "authority": "unbound",
                "activeBindsPackage": false,
            })
            .to_string(),
            serde_json::json!({
                "packageDigest": PKG_V1,
                "authority": "bound",
                "activeBindsPackage": true,
            })
            .to_string(),
            serde_json::json!({
                "packageDigest": PKG_V1,
                "authority": "bound",
                "activations": [],
            })
            .to_string(),
            serde_json::json!({
                "packageDigest": PKG_V1,
                "authority": "unbound",
                "extra": "unexpected",
            })
            .to_string(),
            serde_json::json!({
                "packageDigest": PKG_V1,
                "authority": "bound",
                "activeBindsPackage": true,
                "activations": [{"sequence": 1, "revision": REV_1}],
            })
            .to_string(),
        ];

        for payload in invalid_cases {
            assert!(
                parse_runtime_status(payload.as_bytes()).is_none(),
                "expected rejection for {payload}"
            );
        }
    }

    #[test]
    fn extract_runtime_diagnostic_requires_runtime_prefix() {
        assert_eq!(
            extract_runtime_diagnostic(b"evidence: runtime configuration is unavailable\n"),
            Some("runtime configuration is unavailable")
        );
        assert_eq!(
            extract_runtime_diagnostic(
                b"evidence: the configuration reader refused\nerror[evidence.posture.local-assurance] evidence.yaml /assuranceProfile\n"
            ),
            Some(
                "the configuration reader refused\nerror[evidence.posture.local-assurance] evidence.yaml /assuranceProfile"
            )
        );
        assert_eq!(
            extract_runtime_diagnostic(b"arbitrary shell stderr\n"),
            None
        );
        assert_eq!(extract_runtime_diagnostic(b"evidence:   \n"), None);
        assert_eq!(extract_runtime_diagnostic(b""), None);
        assert_eq!(extract_runtime_diagnostic(&[0xff, 0xfe]), None);
    }

    #[test]
    fn render_human_orders_activations_oldest_first_and_warns_only_on_mismatch() {
        let unbound = render_human(&ParsedRuntimeStatus {
            package_digest: PKG_V1.to_owned(),
            authority: ParsedAuthority::Unbound,
        });
        assert!(unbound.contains(PKG_V1));
        assert!(unbound.contains("Authority: unbound"));
        assert!(!unbound.contains(ACTIVE_MISMATCH_WARNING));

        let activations = vec![
            StatusActivation {
                sequence: 1,
                revision: REV_1.to_owned(),
                digest: DIG_1.to_owned(),
                package_digest: PKG_V1.to_owned(),
            },
            StatusActivation {
                sequence: 2,
                revision: REV_2.to_owned(),
                digest: DIG_2.to_owned(),
                package_digest: PKG_V1.to_owned(),
            },
        ];

        let bound_ok = render_human(&ParsedRuntimeStatus {
            package_digest: PKG_V1.to_owned(),
            authority: ParsedAuthority::Bound {
                active_binds_package: true,
                activations: activations.clone(),
            },
        });
        assert!(bound_ok.find(REV_1).unwrap() < bound_ok.find(REV_2).unwrap());
        assert!(!bound_ok.contains(ACTIVE_MISMATCH_WARNING));

        let bound_mismatch = render_human(&ParsedRuntimeStatus {
            package_digest: PKG_V2.to_owned(),
            authority: ParsedAuthority::Bound {
                active_binds_package: false,
                activations,
            },
        });
        assert!(bound_mismatch.contains(PKG_V2));
        assert!(bound_mismatch.find(REV_1).unwrap() < bound_mismatch.find(REV_2).unwrap());
        assert!(bound_mismatch.contains(ACTIVE_MISMATCH_WARNING));
    }
}
