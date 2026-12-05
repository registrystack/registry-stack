// SPDX-License-Identifier: Apache-2.0
//! The generated caller file and the bounded client for its machine door.

use registry_platform_config::SecretReference;
use registry_platform_yaml::{
    ApiVersion, Diagnostic, EnvelopeRule, Expect, FormatSpec, LocalId, Reader, Report, Severity,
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
    pub client_id: LocalId,
    pub audience: String,
    pub signing_key_ref: SecretReference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
}

pub(crate) fn is_origin(value: &str) -> bool {
    registry_platform_config::identity_facts::issuer_url(value)
        && Url::parse(value).is_ok_and(|url| url.path() == "/")
}

pub fn read(file: &str, bytes: &[u8]) -> Result<FunctionCaller, Report> {
    let document = Reader::new(file).read(bytes, &Expect::one(&FORMAT))?;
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
    if !caller
        .audience
        .strip_prefix("urn:registry:service:")
        .and_then(|value| value.strip_suffix(":functions"))
        .is_some_and(|service| LocalId::new(service).is_ok())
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
