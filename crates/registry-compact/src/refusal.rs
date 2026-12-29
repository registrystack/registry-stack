// SPDX-License-Identifier: Apache-2.0
//! The text each product's own server prints when it refuses to start or
//! stops with an error, and nothing beyond it.

use registry_breg::{
    migration::posture_mismatch_action,
    startup::{map_runtime_config_error, OperationalEvent, StartupError},
};
use registry_evidence::{refusal as evidence, runtime::RuntimeInitializationError};
use registry_notifications::{activation, runtime::RuntimeError as NotificationsError};
use std::path::Path;

/// BReg logs a closed message and code, and adds the reason or the next action
/// for the refusals named here. The error's own text can name more, so it is not used.
pub(super) fn breg(error: StartupError, runtime: &Path) -> String {
    let reason = match &error {
        StartupError::RuntimeConfig(cause) => Some(cause.render_human(Some(runtime))),
        StartupError::AuditDestination(reason) | StartupError::EventDestinations(reason) => {
            Some(reason.clone())
        }
        StartupError::StaticKeySet(cause) => Some(cause.to_string()),
        _ => None,
    };
    let action = match &error {
        StartupError::PostureMismatch { recorded, .. } => Some(posture_mismatch_action(*recorded)),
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
    if let Some(action) = action {
        text = format!("{text}\n  next: {action}");
    }
    with_report(text, reason.as_deref())
}

pub(super) fn casework(error: &registry_casework::RuntimeError) -> String {
    let report = error
        .configuration_report()
        .map(registry_platform_yaml::Report::render_human);
    with_report(error.to_string(), report.as_deref())
}

pub(super) fn booking(error: &registry_booking::runtime::RuntimeError) -> String {
    let report = error
        .configuration_report()
        .map(registry_platform_yaml::Report::render_human);
    with_report(error.to_string(), report.as_deref())
}

pub(super) fn notifications(error: NotificationsError) -> String {
    match error {
        NotificationsError::Activation(activation::ActivationError::PostureMismatch {
            message,
            action,
        }) => format!(
            "{}: {message}\n  next: {action}",
            activation::POSTURE_MISMATCH
        ),
        other => other.to_string(),
    }
}

/// A refused runtime file or package, before anything was started.
pub(super) fn evidence_inputs(error: registry_evidence::bundle::BundleError) -> String {
    evidence::deployment_load_error(error).to_string()
}

pub(super) fn evidence_start(error: RuntimeInitializationError, runtime: &Path) -> String {
    let error = evidence::runtime_initialization_error(error);
    let (text, _) = evidence::refused_start(runtime, error);
    text.trim_end().to_owned()
}

pub(super) fn evidence_service(error: &impl ToString) -> String {
    evidence::CommandError::Service(error.to_string()).to_string()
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

    #[test]
    fn evidence_names_the_code_and_the_fix_of_a_refused_start() {
        let text = evidence_start(
            RuntimeInitializationError::Secrets,
            Path::new("/runtime.yaml"),
        );
        assert!(
            text.starts_with("runtime secret initialization failed\n"),
            "{text}"
        );
        assert!(
            text.contains("[evidence.deployment.secret-unavailable]"),
            "{text}"
        );
        assert!(text.contains("\n  next: Provision every secret"), "{text}");
    }

    #[test]
    fn breg_says_what_to_do_about_a_database_of_the_other_posture() {
        use registry_platform_config::Posture;
        for (recorded, declared, action) in [
            (
                Posture::Production,
                Posture::Development,
                "Start it as production.",
            ),
            (
                Posture::Development,
                Posture::Production,
                "Create a fresh database",
            ),
        ] {
            let error = StartupError::PostureMismatch { recorded, declared };
            let text = breg(error, Path::new("/runtime.yaml"));
            assert!(
                text.starts_with("platform.activation.posture-mismatch: "),
                "{text}"
            );
            assert!(text.contains(&format!("\n  next: {action}")), "{text}");
        }
    }
}
