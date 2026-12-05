// SPDX-License-Identifier: Apache-2.0
//! The generated caller file and the bounded client for its machine door.

use registry_platform_config::{
    AuthoredExpressions, ConfigBlockErrorKind, SecretReference, StrictSecretProvidersConfig,
};
use registry_platform_yaml::{
    ApiVersion, Diagnostic, EnvelopeRule, Expect, ExternalId, FormatSpec, LocalId, Reader, Report,
    Severity,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use url::Url;

pub const FILE: &str = "function-caller.yaml";
pub const API_VERSION: &str = "id.registrystack.org/formats/rstack/function-caller/v1alpha1";
pub const KIND: &str = "RStackFunctionCaller";
pub const FORMAT: FormatSpec<'static> = FormatSpec {
    kind: KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

pub fn audience(service: &LocalId) -> String {
    format!("urn:registry:service:{service}:functions")
}

pub fn scope(function: &LocalId) -> String {
    format!("function:{function}")
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionCaller {
    pub api_version: String,
    pub kind: String,
    pub base_url: registry_platform_yaml::Url,
    pub token_endpoint: registry_platform_yaml::Url,
    /// Exact issuer identifier used as the client assertion audience.
    pub client_assertion_audience: ExternalId,
    pub client_id: LocalId,
    pub audience: String,
    pub signing_key_ref: SecretReference,
    pub secret_providers: StrictSecretProvidersConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
}

pub(crate) fn is_origin(value: &str) -> bool {
    registry_platform_config::identity_facts::issuer_url(value)
        && Url::parse(value).is_ok_and(|url| url.path() == "/")
}

pub fn read(file: &str, bytes: &[u8]) -> Result<FunctionCaller, Report> {
    let mut hook = AuthoredExpressions;
    let document = Reader::new(file)
        .with_hook(&mut hook)
        .read(bytes, &Expect::one(&FORMAT))?;
    let caller: FunctionCaller = document.decode()?;
    let mut report = document.warnings();
    let mut error = |path, message, action| {
        let diagnostic: Diagnostic = document.diagnostic_at_value(
            Severity::Error,
            "rstack.function-caller.invalid-binding",
            path,
            message,
            action,
        );
        report.push(diagnostic);
    };
    if !is_origin(caller.base_url.as_str()) {
        error(
            "/baseUrl",
            "the function base URL must be an origin",
            "Use the service origin with HTTPS, or plain HTTP to numeric loopback.",
        );
    }
    if !registry_platform_config::identity_facts::issuer_url(caller.token_endpoint.as_str()) {
        error(
            "/tokenEndpoint",
            "the token endpoint is not an issuer endpoint",
            "Use the HTTPS token endpoint, or plain HTTP to numeric loopback.",
        );
    }
    if !crate::validate::valid_resource_uri(caller.client_assertion_audience.as_str()) {
        error("/clientAssertionAudience", "the client assertion audience must be an absolute URI without user information or a fragment",
            "Write the issuer identifier exactly as published by the authorization server.");
    }
    if let Err(refusal) = caller.secret_providers.check() {
        if refusal.kind() == ConfigBlockErrorKind::RelativePath {
            error(
                "/secretProviders/file/root",
                "the file provider root is not an absolute path without . or .. segments",
                "Write the absolute path of the directory holding the caller signing key.",
            );
        } else {
            error("/secretProviders", "secretProviders enables no provider",
                "Declare secretProviders.file with an absolute root, secretProviders.environment, or both.");
        }
    } else if caller
        .secret_providers
        .check_reference("signingKeyRef", caller.signing_key_ref.as_str())
        .is_err()
    {
        error(
            "/signingKeyRef",
            "the signing key reference uses a provider that is not enabled",
            "Declare the provider named by signingKeyRef under secretProviders.",
        );
    }
    if caller
        .audience
        .strip_prefix("urn:registry:service:")
        .and_then(|value| value.strip_suffix(":functions"))
        .is_none_or(|service| LocalId::new(service).is_err())
    {
        error(
            "/audience",
            "the functions audience does not name a service",
            "Use urn:registry:service:<serviceId>:functions.",
        );
    }
    if report.has_errors() {
        Err(report)
    } else {
        Ok(caller)
    }
}

#[cfg(feature = "function-call")]
mod outbound;
#[cfg(feature = "function-call")]
pub use outbound::{invoke, Answer, Call, CallError};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_requires_declared_secret_providers() {
        let example = include_str!("../fixtures/identity/function-caller.yaml");
        let without_provider = example
            .lines()
            .take_while(|line| *line != "secretProviders:")
            .collect::<Vec<_>>()
            .join("\n");
        let refusal = |text: &str, path: &str| {
            let report = read(FILE, text.as_bytes())
                .err()
                .expect("unsafe provider must be refused");
            assert!(
                report.diagnostics().iter().any(|d| d.path == path),
                "{}",
                report.render_human()
            );
        };
        let missing = read(FILE, without_provider.as_bytes()).err().unwrap();
        assert!(missing
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "config.missing-key"
                && diagnostic.message.contains("secretProviders")));
        refusal(
            &format!("{without_provider}\nsecretProviders: {{}}"),
            "/secretProviders",
        );
        refusal(
            &format!("{without_provider}\nsecretProviders: {{file: {{root: relative}}}}"),
            "/secretProviders/file/root",
        );
        refusal(
            &format!("{without_provider}\nsecretProviders: {{environment: {{}}}}"),
            "/signingKeyRef",
        );
        refusal(
            &format!(
                "{}\nsecretProviders: {{file: {{root: /run/secrets}}}}",
                without_provider.replace(
                    "secret:file/signing-permits-functions-caller.jwk",
                    "secret:env/CALLER_KEY"
                )
            ),
            "/signingKeyRef",
        );
        refusal(
            &format!("{without_provider}\nsecretProviders: {{file: {{root: '${{KEY_ROOT}}'}}}}"),
            "/secretProviders/file/root",
        );
        let environment = format!(
            "{}\nsecretProviders: {{environment: {{}}}}",
            without_provider.replace(
                "secret:file/signing-permits-functions-caller.jwk",
                "secret:env/CALLER_KEY"
            )
        );
        assert!(read(FILE, environment.as_bytes()).is_ok());
    }
}
