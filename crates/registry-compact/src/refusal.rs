// SPDX-License-Identifier: Apache-2.0
//! The text each product's own server prints when it refuses to start or
//! stops with an error, and nothing beyond it.

use registry_breg::startup::{map_runtime_config_error, OperationalEvent, StartupError};
use registry_messaging::{activation, runtime::RuntimeError as MessagingError};
use std::path::Path;

/// BReg logs a closed message and code, and adds the reason for the refusals
/// named here. The error's own text can name more, so it is not used.
pub(super) fn breg(error: StartupError, runtime: &Path) -> String {
    let reason = match &error {
        StartupError::RuntimeConfig(cause) => Some(cause.render_human(Some(runtime))),
        StartupError::AuditDestination(reason) | StartupError::EventDestinations(reason) => {
            Some(reason.clone())
        }
        StartupError::StaticKeySet(cause) => Some(cause.to_string()),
        _ => None,
    };
    let error = match error {
        StartupError::RuntimeConfig(cause) => map_runtime_config_error(cause),
        other => other,
    };
    let record = OperationalEvent::StoppedWithError(error).record();
    let mut text = record.error().unwrap_or(record.message()).to_owned();
    if let Some(code) = record.code() {
        text = format!("{code}: {text}");
    }
    with_report(text, reason.as_deref())
}

pub(super) fn casework(error: &registry_casework::RuntimeError) -> String {
    let report = error
        .configuration_report()
        .map(registry_platform_yaml::Report::render_human);
    with_report(error.to_string(), report.as_deref())
}

pub(super) fn messaging(error: MessagingError) -> String {
    match error {
        MessagingError::Activation(activation::ActivationError::PostureMismatch {
            message,
            action,
        }) => format!(
            "{}: {message}\n  next: {action}",
            activation::POSTURE_MISMATCH
        ),
        other => other.to_string(),
    }
}

fn with_report(text: String, report: Option<&str>) -> String {
    match report {
        Some(report) => format!("{text}\n{}", report.trim_end()),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breg_keeps_the_closed_text_of_its_own_log() {
        let error = StartupError::ReviewAuthorityMissing {
            authority: "withheld-authority".to_owned(),
            retained_submissions: 2,
        };
        assert!(error.to_string().contains("withheld-authority"));
        let text = breg(error, Path::new("/runtime.yaml"));
        assert_eq!(text, "the Registry retained review bindings were refused");
    }
}
