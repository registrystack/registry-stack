// SPDX-License-Identifier: Apache-2.0
//! The rules a decoded runtime file must keep, which startup and the offline
//! check both apply. A rule here needs no secret, package or service file.

use super::RuntimeConfig;
use crate::Error;
use registry_platform_config::{
    ConfigBlockError, ConfigBlockErrorKind, DatabaseTransport, DevelopmentWitness, JwksSource,
    RuntimeFileCheck,
};
use registry_platform_yaml::Diagnostic;

/// One broken rule. The message names the member and never repeats its value.
pub(super) struct Problem {
    /// What startup answers.
    pub error: Error,
    pointer: String,
    code: &'static str,
    message: String,
    action: &'static str,
}

impl Problem {
    fn new(
        error: Error,
        pointer: impl Into<String>,
        code: &'static str,
        message: &str,
        action: &'static str,
    ) -> Self {
        Self {
            error,
            pointer: pointer.into(),
            code,
            message: message.to_owned(),
            action,
        }
    }

    fn block(error: &ConfigBlockError) -> Self {
        let (code, action) = match error.kind() {
            ConfigBlockErrorKind::RelativePath => (
                "flow.runtime.relative-path",
                "Write the path as an absolute path without `.` or `..` segments.",
            ),
            ConfigBlockErrorKind::NoSecretProvider => (
                "flow.runtime.no-secret-provider",
                "Enable secretProviders.file, secretProviders.environment, or both.",
            ),
            ConfigBlockErrorKind::InvalidSecretReference => (
                "flow.runtime.invalid-secret-reference",
                "Write the reference as secret:env/NAME or secret:file/name.",
            ),
            ConfigBlockErrorKind::SecretProviderDisabled => (
                "flow.runtime.secret-provider-disabled",
                "Enable the provider the reference names under secretProviders, or reference an enabled one.",
            ),
            ConfigBlockErrorKind::InvalidDigest => (
                "flow.runtime.invalid-digest",
                "Write the approved sha256: digest of the package.",
            ),
            _ => (
                "flow.runtime.invalid-value",
                "Correct the member as the message describes.",
            ),
        };
        Self {
            error: Error::Invalid,
            pointer: format!("/{}", error.field().replace('.', "/")),
            code,
            message: error.to_string(),
            action,
        }
    }
}

fn key(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

/// Every rule `config` breaks, in the order startup meets them.
pub(super) fn problems(
    config: &RuntimeConfig,
    development: Option<&DevelopmentWitness>,
) -> Vec<Problem> {
    let secrets = &config.secret_providers;
    let mut found: Vec<Problem> = [
        secrets.check(),
        config.audit.check(secrets),
        config.package.check(),
        config.authentication.check("authentication"),
    ]
    .into_iter()
    .chain(
        config
            .database
            .references()
            .into_iter()
            .map(|(field, reference)| secrets.check_reference(field, reference)),
    )
    .filter_map(Result::err)
    .map(|error| Problem::block(&error))
    .collect();

    if config.package.expected_digest.is_none() {
        found.push(Problem::new(
            Error::Invalid,
            "/package",
            "flow.runtime.package-not-pinned",
            "package.expectedDigest is required",
            "Write the approved sha256: digest of the package.",
        ));
    }
    match &config.authentication.jwks_source {
        JwksSource::Static { document_ref } => {
            let field = "authentication.jwksSource.documentRef";
            if let Err(error) = secrets.check_reference(field, document_ref) {
                found.push(Problem::block(&error));
            }
        }
        _ => found.push(Problem::new(
            Error::Incompatible,
            "/authentication/jwksSource/type",
            "flow.runtime.key-source-not-static",
            "authentication.jwksSource must be static",
            "Write type: static, and name the key set with documentRef.",
        )),
    }
    // Without a witness the loader has already answered for a transport that
    // only development permits.
    match config.database.declared_transport(development) {
        Ok(DatabaseTransport::PrivateNetworkPlaintext) => found.push(Problem::new(
            Error::Incompatible,
            "/database/transport",
            "flow.runtime.database-transport",
            "database.transport must be loopback-plaintext or verified-tls",
            "Write loopback-plaintext for a database on this machine, or verified-tls.",
        )),
        Ok(DatabaseTransport::LoopbackPlaintext) if config.database.ca_bundle_ref.is_some() => {
            found.push(Problem::new(
                Error::Incompatible,
                "/database/caBundleRef",
                "flow.runtime.unused-ca-bundle",
                "database.caBundleRef has no effect under loopback-plaintext",
                "Remove caBundleRef, or write transport: verified-tls.",
            ));
        }
        _ => {}
    }
    for (pointer, path) in [
        ("/service", &config.service),
        ("/auditFile", &config.audit_file),
    ] {
        if !path.is_absolute() {
            found.push(Problem::new(
                Error::Invalid,
                pointer,
                "flow.runtime.relative-path",
                &format!("{} must be an absolute path", &pointer[1..]),
                "Write the path as an absolute path.",
            ));
        }
    }
    if !config.listener.is_valid() || !config.listener.bind.ip().is_loopback() {
        found.push(Problem::new(
            Error::Invalid,
            "/listener/bind",
            "flow.runtime.listener-not-loopback",
            "listener.bind must be a loopback address that its tlsTermination and networkExposure permit",
            "Bind the listener to a loopback address, such as 127.0.0.1.",
        ));
    }
    if config.maximum_delay_seconds.get() <= config.sweep_seconds.get() {
        found.push(Problem::new(
            Error::Invalid,
            "/maximumDelaySeconds",
            "flow.runtime.delay-within-sweep",
            "maximumDelaySeconds must be more than sweepSeconds",
            "Raise maximumDelaySeconds, or lower sweepSeconds.",
        ));
    }
    if config.clients.is_empty() {
        found.push(Problem::new(
            Error::Invalid,
            "/clients",
            "flow.runtime.no-client",
            "clients must name at least one client",
            "Name each client that may call this runtime.",
        ));
    }
    for (client, grant) in &config.clients {
        if grant.scopes.is_empty() {
            found.push(Problem::new(
                Error::Denied,
                format!("/clients/{}/scopes", key(client.as_str())),
                "flow.runtime.no-scope",
                "a client's scopes must hold at least one scope",
                "Give the client a scope and the permission it carries, or remove the client.",
            ));
        }
    }
    found
}

/// The same rules over a file read offline, each finding at its member. A
/// member whose value the deployment still has to fill is left out.
pub fn check(file: &RuntimeFileCheck<RuntimeConfig>) -> Vec<Diagnostic> {
    let Some(loaded) = &file.loaded else {
        return Vec::new();
    };
    problems(&loaded.config, loaded.development.as_ref())
        .into_iter()
        .filter(|problem| !file.defers(&problem.pointer))
        .map(|problem| {
            file.error_at(
                super::ENVELOPE.kind,
                problem.code,
                &problem.pointer,
                problem.message,
                problem.action,
            )
        })
        .collect()
}
