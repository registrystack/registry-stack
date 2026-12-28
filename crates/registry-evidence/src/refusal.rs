//! The operator messages of a failed command, and the diagnostic code and fix
//! of each deployment input or dependency that `evidence check` and a start
//! refuse. A program that serves Evidence from its own process reports a
//! refused start with the same text.

use std::{fmt, path::Path};

use registry_platform_audit::PersistentRootFault;
use registry_platform_crypto::TransitInitializationError;
use registry_platform_yaml::{Report, Severity};

use crate::{
    bundle::{ArtifactFault, BundleError},
    check::OfflineCheck,
    pack_source::SourceBindingError,
    runtime::{
        AuditInitializationFault, CallContextInitializationFault, RuntimeInitializationError,
        SigningInitializationFault, UnavailableDependency,
    },
};

/// The target the operator log names for these records, which is the `evidence`
/// program itself.
const LOG_TARGET: &str = "evidence";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CliError(pub &'static str);

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for CliError {}

/// A command failure: a fixed operator message, or one artifact diagnostic.
///
/// The diagnostic names a bundle-relative artifact, a schema path, and a text
/// location so an operator can find the defect. It carries no document value,
/// which is what keeps a failed `check` safe to paste into a ticket.
///
/// A service failure carries an owned message instead, because the operating
/// system decides both the address and the reason and neither is known when
/// this enum is written. Those two are the whole diagnosis of a failed start,
/// so a fixed string here would cost an operator the port and the cause.
#[derive(Debug, PartialEq, Eq)]
pub enum CommandError {
    Cli(CliError),
    Deployment(&'static str, Box<ArtifactFault>),
    Package(registry_platform_config::PackageError),
    /// One or more governed extract sources cannot answer at check time.
    ///
    /// Only governed profiles are named. Publisher metadata and filesystem
    /// paths stay out of the diagnostic.
    StaleExtract(String),
    FutureExtract(String),
    /// The audit boundary refused, with the value-free cause it reported.
    ///
    /// It separates its causes because an out-of-range destination, a
    /// permission bit, and a second writer holding the destination lock have
    /// nothing in common but the moment they fail.
    Audit(&'static str, AuditInitializationFault),
    /// The signing boundary refused, with the value-free cause it reported.
    ///
    /// A missing Transit socket, a retired key version, and a key that is not
    /// the governed one each need a different fix, so each names itself.
    Signing(SigningInitializationFault),
    CallContext(CallContextInitializationFault),
    /// The configured audit destination was not proven persistent.
    ///
    /// The fault names the side that failed and nothing else. Neither the
    /// configured destination nor the declared root appears, which keeps the
    /// diagnostic to the same value-free shape as the rest of `check`.
    AuditRoot(PersistentRootFault),
    Service(String),
    /// A dependency the deployment check needs is unavailable; it names which.
    Dependency(UnavailableDependency),
    /// A pack source did not compile against its reviewed connection and
    /// runtime binding. It names the source and endpoint ids and the
    /// value-free rule broken, never an origin, secret reference or trust bytes.
    SourceBinding(SourceBindingError),
    /// The shared configuration reader refused a configuration file. Its
    /// diagnostics are printed unchanged after one sentence naming the step.
    Refused(Box<Report>),
}

impl fmt::Display for CommandError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cli(error) => fmt::Display::fmt(error, formatter),
            Self::Deployment(message, fault) => write!(formatter, "{message}: {fault}"),
            Self::Package(error) => fmt::Display::fmt(error, formatter),
            Self::FutureExtract(profile) => write!(
                formatter,
                "extract {profile} exceeds the allowed clock skew of {} minutes",
                registry_adapter_engine::component::sqlite_extract::MAXIMUM_PUBLICATION_SKEW
                    .num_minutes()
            ),
            Self::StaleExtract(profile) => write!(formatter, "extract {profile} is stale"),
            Self::Audit(message, fault) => write!(formatter, "{message}: {fault}"),
            Self::Signing(fault) => {
                write!(formatter, "runtime signing initialization failed: {fault}")
            }
            Self::CallContext(fault) => fmt::Display::fmt(fault, formatter),
            Self::AuditRoot(fault) => write!(formatter, "audit destination check failed: {fault}"),
            Self::Service(reason) => write!(formatter, "service failed: {reason}"),
            Self::Dependency(dependency) => write!(
                formatter,
                "{DEPENDENCY_UNAVAILABLE}: {}",
                dependency_help(dependency).0
            ),
            Self::SourceBinding(error) => write!(
                formatter,
                "source pack or connection binding failed compilation: {error}"
            ),
            Self::Refused(report) => write!(
                formatter,
                "the configuration reader refused the configuration\n{}",
                report.render_human().trim_end()
            ),
        }
    }
}

impl std::error::Error for CommandError {}

impl From<CliError> for CommandError {
    fn from(error: CliError) -> Self {
        Self::Cli(error)
    }
}

pub const AUDIT_ROOT_WITHOUT_FILE: CliError = CliError(
    "--require-audit-under needs a file audit destination; this runtime writes audit to stdout",
);
pub const DEPENDENCY_UNAVAILABLE: &str = "a required runtime dependency is unavailable";
const DEPLOYMENT_UNAVAILABLE: &str = "deployment input is unavailable";
pub const DEPLOYMENT_NOT_IMMUTABLE: &str = "deployment input is not immutable";
const SECRETS_UNAVAILABLE: &str = "runtime secret initialization failed";
const SOURCES_UNAVAILABLE: &str = "runtime source initialization failed";
const RATE_LIMIT_UNAVAILABLE: &str = "runtime rate-limit initialization failed";
const STATUS_DATABASE_UNAVAILABLE: &str = "the credential status database is unavailable";
const STATUS_INITIALIZATION_FAILED: &str = "runtime credential status initialization failed";

/// What is unavailable, and what the operator does about it. The check asks
/// no source for data, so it never sends the operator to a source's address
/// for a fault in this host's own files.
fn dependency_help(dependency: &UnavailableDependency) -> (String, &'static str) {
    match dependency {
        UnavailableDependency::TokenIssuerKeys => (
            "the key set of an access-token issuer could not be fetched".to_owned(),
            "Make the issuer's jwksSource.uri reachable from this host and trusted by its trust profile, then run the check again.",
        ),
        UnavailableDependency::Audit => (
            "the audit destination is not ready".to_owned(),
            "Check the space and permissions of the audit destination, then run the check again.",
        ),
        UnavailableDependency::SubjectBindingKey => (
            "the subject-binding key is not usable".to_owned(),
            "Provision the secret that subjectBinding names, then run the check again.",
        ),
        UnavailableDependency::Signer => (
            "the signer is not ready".to_owned(),
            "Make the signer in the runtime file reachable from this host, then run the check again.",
        ),
        UnavailableDependency::SourceCredential(id) => (
            format!("the credential of source {id} is not usable"),
            "Provision the secret files of the source's connection, readable by this user. If the connection gets its token from a token endpoint, make that endpoint reachable. Then run the check again.",
        ),
        UnavailableDependency::SourceExtract(id) => (
            format!("the data extract of source {id} is not usable"),
            "Provide a current extract at the path the runtime file names, then run the check again.",
        ),
        UnavailableDependency::SourceConnection(id) => (
            format!("the connection of source {id} could not be prepared"),
            "Check the connection's address, trust and secret files on this host, then run the check again.",
        ),
    }
}

/// Report a failure of the target-host proof as one diagnostic about the
/// deployment. A dependency that could not be read or reached makes the check
/// exit 3; a deployment input the runtime refuses makes it exit 1.
pub fn push_dependency_error(check: &mut OfflineCheck, error: CommandError) {
    let unavailable = |check: &mut OfflineCheck, code: &str, message: String, action: &str| {
        check.mark_unavailable();
        check.push_deployment(Severity::Error, code, message, action);
    };
    match error {
        CommandError::Deployment(message, fault) if message == DEPLOYMENT_NOT_IMMUTABLE => check
            .push_artifact_fault(
                "evidence.deployment.not-immutable",
                &fault,
                "Make the file read-only for every user, or mount it on a read-only filesystem.",
            ),
        CommandError::Deployment(message, fault) if message == STATUS_INITIALIZATION_FAILED => check
            .push_artifact_fault(
                "evidence.deployment.invalid-input",
                &fault,
                "Provision the secret the credentialStatus member's reference names, readable by this user and by no other, or correct the member, then run the check again.",
            ),
        CommandError::Deployment(_, fault) => check.push_artifact_fault(
            "evidence.deployment.invalid-input",
            &fault,
            "Correct the deployment input the message names, then run the check again.",
        ),
        CommandError::Refused(report) => check.extend(*report),
        CommandError::Package(error) => check.push_deployment(
            Severity::Error,
            "evidence.deployment.package-refused",
            error.naming_root_as("package.root").to_string(),
            "Deploy the whole package directory `evidencectl package` built, unchanged.",
        ),
        future @ CommandError::FutureExtract(..) => unavailable(
            check,
            "evidence.deployment.future-extract",
            future.to_string(),
            "Check the publisher's clock or the extract's publication time, then republish the extract and restart Evidence.",
        ),
        stale @ CommandError::StaleExtract(_) => unavailable(
            check,
            "evidence.deployment.stale-extract",
            stale.to_string(),
            "Publish a current extract for the named profile or bind one in sourceExtracts.",
        ),
        CommandError::Audit(message, fault) => {
            let action = match &fault {
                AuditInitializationFault::Configuration => {
                    "Correct the audit block in the runtime file."
                }
                AuditInitializationFault::Secret => {
                    "Provision the audit hash key the audit block references, and make it readable by this user."
                }
                AuditInitializationFault::Storage | AuditInitializationFault::File(_) => {
                    "Make the audit destination writable by this user and free of another writer, as the message says."
                }
            };
            // An out-of-range audit block is refused input; a key, a file,
            // or storage this host could not use is an unavailable
            // dependency.
            if fault == AuditInitializationFault::Configuration {
                check.push_deployment(
                    Severity::Error,
                    "evidence.deployment.audit-refused",
                    format!("{message}: {fault}"),
                    action,
                );
            } else {
                unavailable(
                    check,
                    "evidence.deployment.audit-unavailable",
                    format!("{message}: {fault}"),
                    action,
                );
            }
        }
        // A signing key this host could not read, or a provider that did not
        // serve it, is an unavailable dependency. A key that is served but is
        // not the one the bundle governs is refused input.
        CommandError::Signing(fault) => {
            let message = CommandError::Signing(fault).to_string();
            let action = "Provision the signing key the signer block names, as the message says.";
            if signing_dependency_unavailable(fault) {
                unavailable(check, "evidence.deployment.signing-unavailable", message, action);
            } else {
                check.push_deployment(
                    Severity::Error,
                    "evidence.deployment.signing-refused",
                    message,
                    action,
                );
            }
        }
        CommandError::CallContext(fault) => {
            let action = "Check the Session public key set under secretProviders.file.root, then run the check again.";
            match fault {
                CallContextInitializationFault::Unavailable => unavailable(
                    check, "evidence.deployment.unavailable", fault.to_string(), action,
                ),
                CallContextInitializationFault::Invalid => check.push_deployment(
                    Severity::Error, "evidence.deployment.invalid-input", fault.to_string(), action,
                ),
            }
        }
        CommandError::AuditRoot(fault) => check.push_deployment(
            Severity::Error,
            "evidence.deployment.audit-outside-root",
            CommandError::AuditRoot(fault).to_string(),
            "Point audit.path at a file under the directory --require-audit-under names, or mount persistent storage there.",
        ),
        CommandError::Cli(error) if error == AUDIT_ROOT_WITHOUT_FILE => check.push_deployment(
            Severity::Error,
            "evidence.deployment.audit-not-a-file",
            error.to_string(),
            "Set audit.path to a file, or leave out --require-audit-under.",
        ),
        CommandError::Cli(error) => {
            let message = error.to_string();
            match error.0 {
                DEPLOYMENT_UNAVAILABLE => unavailable(
                    check,
                    "evidence.deployment.unavailable",
                    message,
                    "Make the runtime file, the package, and the files they name readable by this user.",
                ),
                SECRETS_UNAVAILABLE => unavailable(
                    check,
                    "evidence.deployment.secret-unavailable",
                    message,
                    "Provision every secret the runtime file references, readable by this user and by no other.",
                ),
                SOURCES_UNAVAILABLE => unavailable(
                    check,
                    "evidence.deployment.source-unavailable",
                    message,
                    "Provision the source credentials and trust the sources need, then run the check again.",
                ),
                RATE_LIMIT_UNAVAILABLE => unavailable(
                    check,
                    "evidence.deployment.rate-limit-unavailable",
                    message,
                    "Correct the rateLimits block, then run the check again.",
                ),
                STATUS_DATABASE_UNAVAILABLE => unavailable(
                    check,
                    "evidence.deployment.credential-status-unavailable",
                    message,
                    "Point credentialStatus.database at a PostgreSQL this host can reach with the configured URLs and trust, then run the check again.",
                ),
                DEPENDENCY_UNAVAILABLE => unavailable(
                    check,
                    "evidence.deployment.dependency-unavailable",
                    message,
                    "Check the source extracts the runtime file names and the sourceAcquisition time limit, then run the check again.",
                ),
                _ => check.push_deployment(
                    Severity::Error,
                    "evidence.deployment.refused",
                    message,
                    "Correct the deployment the message names, then run the check again.",
                ),
            }
        }
        CommandError::Dependency(dependency) => {
            let action = dependency_help(&dependency).1;
            unavailable(
                check,
                "evidence.deployment.dependency-unavailable",
                CommandError::Dependency(dependency).to_string(),
                action,
            );
        }
        CommandError::Service(reason) => unavailable(
            check,
            "evidence.deployment.unavailable",
            reason,
            "Run the check again on the target host.",
        ),
        CommandError::SourceBinding(error) => check.push_deployment(
            Severity::Error,
            "evidence.deployment.refused",
            CommandError::SourceBinding(error).to_string(),
            "Correct the named endpoint's sourceConnections entry in the runtime file, or its reviewed policy in the bundle and rebuild with `evidencectl package`, then run the check again.",
        ),
    }
}

/// Whether a signing fault means the key or its provider could not be reached
/// or read from this host, rather than that what it served is refused.
fn signing_dependency_unavailable(fault: SigningInitializationFault) -> bool {
    matches!(
        fault,
        SigningInitializationFault::LocalKey
            | SigningInitializationFault::Transit(
                TransitInitializationError::Unavailable
                    | TransitInitializationError::Refused
                    | TransitInitializationError::ProviderFailed
                    | TransitInitializationError::InvalidResponse
            )
    )
}

/// Report a startup failure with the artifact diagnostic it carries.
///
/// The failure class stays a fixed operator message. When the loader knew
/// which artifact failed, the value-free diagnostic is appended so that
/// `evidence check` names a file, a schema path, and a text location instead
/// of only a class. Public HTTP problems are unaffected and stay generic.
pub fn deployment_load_error(error: BundleError) -> CommandError {
    let error = match error {
        BundleError::Package(error) => return CommandError::Package(error),
        BundleError::Refused(report) => return CommandError::Refused(report),
        other => other,
    };
    let message = match &error {
        BundleError::Unavailable => DEPLOYMENT_UNAVAILABLE,
        BundleError::NotImmutable(_) => DEPLOYMENT_NOT_IMMUTABLE,
        BundleError::UnsupportedEntry => "deployment contains an unsupported entry",
        BundleError::InvalidPath => "deployment contains an invalid path binding",
        BundleError::UnknownFile(_) => "deployment artifact closure is invalid",
        BundleError::TooLarge => "deployment exceeds a Version 1 size bound",
        BundleError::Config(_) => "deployment configuration is invalid",
        BundleError::InvalidArtifact(_) => "deployment artifact is invalid",
        BundleError::InvalidScript(_) => "deployment script is invalid",
        BundleError::Package(_) | BundleError::Refused(_) => {
            unreachable!("package errors and reader refusals returned above")
        }
    };
    match error.artifact_fault() {
        Some(fault) => CommandError::Deployment(message, Box::new(fault.clone())),
        None => CommandError::Cli(CliError(message)),
    }
}

/// Report a refused start as `check --require-runtime-dependencies` reports
/// the same failure: the class line first, unchanged, then the diagnostic
/// with its code and fix. The second value says whether the failure is of the
/// unavailable class.
pub fn refused_start(runtime_config: &Path, error: CommandError) -> (String, bool) {
    let mut text = format!("{error}\n");
    let mut check = OfflineCheck::new(runtime_config.display().to_string());
    push_dependency_error(&mut check, error);
    text.push_str(&check.report().render_human());
    (text, check.is_unavailable())
}

/// Report why the runtime could not be initialized as its operator message.
pub fn runtime_initialization_error(error: RuntimeInitializationError) -> CommandError {
    match error {
        RuntimeInitializationError::Bundle => {
            CliError("runtime bundle initialization failed").into()
        }
        RuntimeInitializationError::Secrets => CliError(SECRETS_UNAVAILABLE).into(),
        RuntimeInitializationError::Audit(fault) => {
            CommandError::Audit("runtime audit initialization failed", fault)
        }
        RuntimeInitializationError::Signing(fault) => CommandError::Signing(fault),
        RuntimeInitializationError::CallContext(fault) => CommandError::CallContext(fault),
        RuntimeInitializationError::Source(error) => CommandError::SourceBinding(error),
        RuntimeInitializationError::ChannelSource { pointer, cause } => {
            tracing::error!(target: LOG_TARGET, %pointer, cause, "an Evidence source is on the wrong acquisition channel");
            CliError(SOURCES_UNAVAILABLE).into()
        }
        RuntimeInitializationError::RateLimit => CliError(RATE_LIMIT_UNAVAILABLE).into(),
        RuntimeInitializationError::CredentialStatus(fault) => {
            CommandError::Deployment(STATUS_INITIALIZATION_FAILED, Box::new(fault.artifact_fault()))
        }
        RuntimeInitializationError::CredentialStatusUnavailable(cause) => {
            tracing::error!(target: LOG_TARGET, cause, "the credential status database is unavailable");
            CliError(STATUS_DATABASE_UNAVAILABLE).into()
        }
        RuntimeInitializationError::Authentication(error) => {
            tracing::error!(target: LOG_TARGET, %error, "runtime authentication initialization failed");
            CliError("evidence.bundle.invalid-authentication").into()
        }
        RuntimeInitializationError::IssuerTrust => CliError(
            "runtime authentication initialization failed: the access-token issuer TLS trust profile does not resolve to a bound certificate bundle trusted beside the system roots",
        )
        .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The issuer trust refusal covers every way a named profile fails to
    /// resolve, not only a file that holds no certificate.
    #[test]
    fn an_issuer_trust_refusal_names_a_profile_that_does_not_resolve() {
        let CommandError::Cli(CliError(message)) =
            runtime_initialization_error(RuntimeInitializationError::IssuerTrust)
        else {
            panic!("an issuer trust refusal is a plain CLI error");
        };
        assert_eq!(
            message,
            "runtime authentication initialization failed: the access-token issuer TLS trust \
             profile does not resolve to a bound certificate bundle trusted beside the system roots"
        );
    }

    /// `evidence serve` prints this text after its own name and exits with
    /// the class, so both stay what an operator already handles.
    #[test]
    fn a_refused_start_gives_the_class_line_and_then_the_code_and_the_fix() {
        let runtime = Path::new("/etc/evidence/runtime.yaml");
        let (text, unavailable) = refused_start(
            runtime,
            runtime_initialization_error(RuntimeInitializationError::Secrets),
        );
        assert!(unavailable);
        assert!(
            text.starts_with(
                "runtime secret initialization failed\n\
                 error[evidence.deployment.secret-unavailable]"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "\n  next: Provision every secret the runtime file references, readable by \
                 this user and by no other.\n"
            ),
            "{text}"
        );
        assert!(text.ends_with('\n'), "{text}");

        let (text, unavailable) = refused_start(
            runtime,
            runtime_initialization_error(RuntimeInitializationError::Bundle),
        );
        assert!(!unavailable);
        assert!(
            text.starts_with(
                "runtime bundle initialization failed\nerror[evidence.deployment.refused]"
            ),
            "{text}"
        );
    }
}
