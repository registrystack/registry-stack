// SPDX-License-Identifier: Apache-2.0
//! Shared strict configuration loading and deployment policy.

use crate::{CoordinatorError, Result};
use registry_breg_client::BRegRecordOptions;
use registry_platform_config::{
    DeclaredPosture, DevelopmentWitness, PooledDatabaseConfig, Posture, PostureReport,
    PostureSource, RemovedKey, RuntimeConfigLoader, RuntimeEnvelope, RuntimeFileCheck,
    SecretProvider, SecretProvidersConfig, SecretReference, REMOVED_DATABASE_TEST_ONLY_PLAINTEXT,
};
use registry_platform_httputil::{
    valid_resource_uri, valid_scope_token, validate_requested_scopes, ServiceBaseUrl,
};
use registry_platform_yaml::RetiredApiVersion;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use std::{collections::BTreeMap, path::Path};
use url::Url;
use zeroize::Zeroizing;

pub const API_VERSION: &str = "id.registrystack.org/formats/coordinator/runtime/v1";
pub const KIND: &str = "CoordinatorRuntimeConfig";
pub(crate) const RETIRED_API_VERSIONS: &[RetiredApiVersion<'static>] = &[RetiredApiVersion {
    api_version: "id.registrystack.org/formats/coordinator/runtime/v1alpha1",
    replacement: "Set apiVersion to id.registrystack.org/formats/coordinator/runtime/v1.",
}];

pub const DEFAULT_POSTURE: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

const EVENT_KEY_REPLACEMENT: &str = "Move the key under eventSources.<alias>.triggers.<workflow>.<trigger>.hmacSha256KeyRef, one distinct key per trigger.";
const REMOVED_KEYS: &[RemovedKey] = &[
    RemovedKey {
        path: "deployment.authentication.jwksSource.kind",
        replacement: "Write `deployment.authentication.issuers.ISSUER_ID.jwksSource.type` with the same value.",
    },
    RemovedKey {
        path: "deployment.authentication.issuer",
        replacement: "Declare it under deployment.authentication.issuers.ISSUER_ID.issuer.",
    },
    RemovedKey {
        path: "deployment.authentication.audience",
        replacement: "Declare it under deployment.authentication.issuers.ISSUER_ID.audience.",
    },
    RemovedKey {
        path: "deployment.authentication.jwksSource",
        replacement: "Declare it under deployment.authentication.issuers.ISSUER_ID.jwksSource.",
    },
    RemovedKey {
        path: "deployment.authentication.allowInsecureHttp",
        replacement: "Declare it under deployment.authentication.issuers.ISSUER_ID.allowInsecureHttp.",
    },
    RemovedKey {
        path: "deployment.authentication.assertionIssuers",
        replacement: "Declare it under deployment.authentication.issuers.ISSUER_ID.assertionIssuers.",
    },
    RemovedKey {
        path: "deployment.authentication.scopeClaim",
        replacement: "Declare it under deployment.authentication.issuers.ISSUER_ID.scopeClaim.",
    },
    RemovedKey {
        path: "eventSources.*.signingKeyRef",
        replacement: EVENT_KEY_REPLACEMENT,
    },
    RemovedKey {
        path: "eventSources.*.hmacSha256KeyRef",
        replacement: EVENT_KEY_REPLACEMENT,
    },
    RemovedKey {
        path: "eventSources.*.previousHmacSha256KeyRef",
        replacement: EVENT_KEY_REPLACEMENT,
    },
    RemovedKey {
        path: "connections.*.completion.bearerTokenRef",
        replacement: "Replace bearerTokenRef with hmacSha256KeyRef. Casework signs review completions with Standard Webhooks.",
    },
    RemovedKey {
        path: "deployment.authentication.accessProfiles.*.workflows",
        replacement: "Remove it. Name this profile from the workflow instead: deployment.workflows.WORKFLOW_ID.startingProfiles, operatorProfiles or recoveryProfiles.",
    },
    RemovedKey {
        path: "deployment.authentication.accessProfiles.*.actions",
        replacement: "Remove it. start and status move to deployment.workflows.WORKFLOW_ID.startingProfiles; inspect and check-now to its operatorProfiles; retry-same, cancel and reconcile to its recoveryProfiles; doctor to deployment.operatorProfiles; restore-hold, release-restore-hold, release-admission-hold, complete-execution-recovery and retain to deployment.recoveryProfiles. Then set actsAs: requester or actsAs: operator.",
    },
    RemovedKey {
        path: "deployment.authentication.accessProfiles.*.operator",
        replacement: "Remove it. Write actsAs: operator on this profile.",
    },
    RemovedKey {
        path: "deployment.packages",
        replacement: "Write each package as deployment.workflows.WORKFLOW_ID.package with the same root and expectedDigest, keyed by the workflow id the package serves.",
    },
    REMOVED_DATABASE_TEST_ONLY_PLAINTEXT,
];

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Product {
    Breg,
    Casework,
    Messaging,
    Payments,
    Scheduling,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TaskAuthorityConfig {
    #[serde(deserialize_with = "endpoint")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub base_url: Url,
    #[serde(deserialize_with = "external")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    pub issuer: String,
    #[serde(deserialize_with = "external")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    pub subject: String,
    #[serde(deserialize_with = "external")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    pub exchange_audience: String,
    #[serde(deserialize_with = "external")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    pub bootstrap_resource: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizationConfig {
    #[serde(deserialize_with = "endpoint")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub token_endpoint: Url,
    #[serde(deserialize_with = "external")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    pub client_id: String,
    /// The authorization server's issuer identifier, exactly as its metadata
    /// publishes it. The client assertion names it as its only audience
    /// (RFC 10070 section 4).
    #[serde(deserialize_with = "external")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    pub client_assertion_audience: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_authority: Option<TaskAuthorityConfig>,
    pub signing_key_ref: SecretReference,
    #[serde(deserialize_with = "external")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    pub resource: String,
    #[serde(deserialize_with = "unique_strings")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::UniqueList<registry_platform_yaml::ExternalId>",
            length(min = 1, max = 32)
        )
    )]
    pub scopes: Vec<String>,
}

impl AuthorizationConfig {
    pub(crate) fn findings(
        &self,
        field: &str,
        secrets: Option<&SecretProvidersConfig>,
    ) -> Vec<CoordinatorError> {
        let mut errors = Vec::new();
        check_endpoint(&self.token_endpoint).map_err(|_| config_error(&format!("{field}.tokenEndpoint"), "use an HTTPS token endpoint or explicit loopback HTTP IP URL without credentials, query or fragment")).unwrap_or_else(|error| errors.push(error));
        if self.client_id.trim().is_empty() || self.client_id.len() > 256 {
            errors.push(config_error(
                &format!("{field}.clientId"),
                "supply a bounded client identity registered with the configured issuer",
            ));
        }
        if !valid_resource_uri(&self.resource) {
            errors.push(config_error(&format!("{field}.resource"),
                    "declare one bounded absolute resource URI without credentials, whitespace or fragment"));
        }
        if !valid_resource_uri(&self.client_assertion_audience) {
            errors.push(config_error(
                &format!("{field}.clientAssertionAudience"),
                "declare the issuer's bounded absolute client assertion audience URI",
            ));
        }
        for (index, scope) in self.scopes.iter().enumerate() {
            if !valid_scope_token(scope) {
                errors.push(config_error(&format!("{field}.scopes[{index}]"),
                        "declare one OAuth scope token per item, without whitespace or control characters"));
            }
        }
        validate_requested_scopes(&self.scopes)
            .map_err(|error| config_error(&format!("{field}.scopes"), &error.to_string()))
            .unwrap_or_else(|error| errors.push(error));
        if self.signing_key_ref.provider() != SecretProvider::File {
            errors.push(config_error(
                &format!("{field}.signingKeyRef"),
                "use secret:file/name for the client signing key",
            ));
        }
        if let Some(secrets) = secrets {
            errors.extend(self.secret_reference_finding(field, secrets));
        }
        errors
    }

    fn secret_reference_finding(
        &self,
        field: &str,
        secrets: &SecretProvidersConfig,
    ) -> Option<CoordinatorError> {
        secrets
            .check_reference(
                &format!("{field}.signingKeyRef"),
                self.signing_key_ref.as_str(),
            )
            .err()
            .map(|_| {
                config_error(
                    &format!("{field}.signingKeyRef"),
                    "enable secretProviders.file for the client signing key",
                )
            })
    }
}

/// How many steps may call one Registry Stack product at the same time.
pub type ProductCalls = registry_platform_yaml::BoundedU32<1, 7>;
/// How many steps may call one outside service at the same time.
pub type OutsideCalls = registry_platform_yaml::BoundedU32<1, 5>;
pub(crate) const DEFAULT_PRODUCT_CALLS: u32 = 4;
pub(crate) const DEFAULT_OUTSIDE_CALLS: u32 = 2;

/// One logical connection namespace. The discriminator selects its complete
/// deployment contract; a connection cannot borrow another variant's authority.
#[derive(Clone, Deserialize)]
#[serde(remote = "Self", rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum ConnectionConfig {
    Breg(BregConnectionConfig),
    CaseworkReviewProducer(CaseworkConnectionConfig),
    Messaging(MessagingConnectionConfig),
    Payments(PaymentConnectionConfig),
    Scheduling(Box<SchedulingConnectionConfig>),
    ExternalHttp(crate::external_http::ExternalHttpConfig),
    ServiceFunction(crate::external_http::ServiceFunctionConfig),
    Evaluation(crate::decision::DecisionConfig),
    Evidence(Box<crate::evidence::EvidenceConfig>),
}
registry_platform_yaml::tagged_union!(ConnectionConfig);

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BregConnectionConfig {
    #[serde(deserialize_with = "endpoint")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub base_url: Url,
    pub authorization: AuthorizationConfig,
    #[serde(deserialize_with = "external")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    pub profile: String,
    /// Spaces scheduled reads of a followed Proposal. It decides only how a
    /// waiting run is read, so it stays outside the binding digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = DEFAULT_RESULT_CHECK_SECONDS)))]
    pub result_check_seconds: Option<registry_platform_yaml::BoundedU32<60, 86_400>>,
    /// An `https` URL template, or `http` on a loopback address, with exactly
    /// one `{proposalId}` placeholder after the host. Inspection offers it as
    /// "Open the request".
    #[serde(
        default,
        deserialize_with = "request_link",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>", extend("pattern" = "^(https://[^{}]+|http://(127(\\.[0-9]{1,3}){3}|\\[::1\\])(:[0-9]{1,5})?)/[^{}]*\\{proposalId\\}[^{}]*$", "maxLength" = 2048)))]
    pub request_link: Option<String>,
    /// How many steps may call this connection at the same time. It decides only
    /// how work is shared out, so it stays outside the binding digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = DEFAULT_PRODUCT_CALLS)))]
    pub maximum_concurrent_calls: Option<ProductCalls>,
}

const PROPOSAL_ID_PLACEHOLDER: &str = "{proposalId}";
const REQUEST_ID_PLACEHOLDER: &str = "{requestId}";

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MessagingConnectionConfig {
    #[serde(deserialize_with = "endpoint")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub base_url: Url,
    pub authorization: AuthorizationConfig,
    /// How many steps may call this connection at the same time. It decides only
    /// how work is shared out, so it stays outside the binding digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = DEFAULT_PRODUCT_CALLS)))]
    pub maximum_concurrent_calls: Option<ProductCalls>,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PaymentConnectionConfig {
    #[serde(deserialize_with = "endpoint")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub base_url: Url,
    /// The Adapter payment connection selected by this Coordinator binding.
    #[serde(deserialize_with = "local")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub payment_connection: String,
    /// Opt in to owner-only checkout for an active simulator collection.
    #[serde(
        default,
        deserialize_with = "checkout_base_url",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub checkout_base_url: Option<Url>,
    pub authorization: AuthorizationConfig,
    /// Spacing between authoritative payment status observations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = DEFAULT_RESULT_CHECK_SECONDS)))]
    pub result_check_seconds: Option<registry_platform_yaml::BoundedU32<60, 86_400>>,
    /// How many steps may call this connection at the same time. It decides only
    /// how work is shared out, so it stays outside the binding digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = DEFAULT_PRODUCT_CALLS)))]
    pub maximum_concurrent_calls: Option<ProductCalls>,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SchedulingConnectionConfig {
    #[serde(deserialize_with = "endpoint")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub base_url: Url,
    pub authorization: AuthorizationConfig,
    /// Ordinary receipt reads under the original owner, without taskAuthority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_authorization: Option<AuthorizationConfig>,
    /// How many steps may call this connection at the same time. It decides only
    /// how work is shared out, so it stays outside the binding digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = DEFAULT_PRODUCT_CALLS)))]
    pub maximum_concurrent_calls: Option<ProductCalls>,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaseworkConnectionConfig {
    #[serde(deserialize_with = "endpoint")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub base_url: Url,
    pub authorization: AuthorizationConfig,
    #[serde(deserialize_with = "external")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    pub profile: String,
    #[serde(deserialize_with = "local")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub producer: String,
    /// Authenticated minimized wake-ups; omission uses polling only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion: Option<ReviewCompletionConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = DEFAULT_RESULT_CHECK_SECONDS)))]
    pub result_check_seconds: Option<registry_platform_yaml::BoundedU32<60, 86_400>>,
    /// An HTTPS URL template, or HTTP on a loopback IP address, with exactly
    /// one {requestId} placeholder after the authority. Setting it discloses
    /// the request ID to callers allowed to inspect its active review wait.
    #[serde(
        default,
        deserialize_with = "casework_request_link",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>", extend("pattern" = r"^(https://[^/?#{}\\@\s]+|http://(127(\.[0-9]{1,3}){3}|\[::1\]|\[::[fF]{4}:(127(\.[0-9]{1,3}){3}|7[fF][0-9a-fA-F]{2}:[0-9a-fA-F]{1,4})\])(:[0-9]{1,5})?)[/?#][^{}\s]*\{requestId\}[^{}\s]*$", "maxLength" = 2048)))]
    pub request_link: Option<String>,
    /// How many steps may call this connection at the same time. It decides only
    /// how work is shared out, so it stays outside the binding digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = DEFAULT_PRODUCT_CALLS)))]
    pub maximum_concurrent_calls: Option<ProductCalls>,
}

pub const DEFAULT_RESULT_CHECK_SECONDS: u32 = 900;

/// A borrowed adapter view, never a second decoded configuration model.
pub struct ProductBinding<'a> {
    pub product: Product,
    pub base_url: &'a Url,
    pub authorization: &'a AuthorizationConfig,
    pub observation_authorization: Option<&'a AuthorizationConfig>,
    pub profile: Option<&'a String>,
    pub payment_connection: Option<&'a String>,
    pub producer: Option<&'a String>,
    pub completion: Option<&'a ReviewCompletionConfig>,
    pub result_check_seconds: Option<registry_platform_yaml::BoundedU32<60, 86_400>>,
}

impl ConnectionConfig {
    pub fn product_binding(&self) -> Option<ProductBinding<'_>> {
        let (
            product,
            base_url,
            authorization,
            observation_authorization,
            profile,
            payment_connection,
            producer,
            completion,
            result_check_seconds,
        ) = match self {
            Self::Breg(c) => (
                Product::Breg,
                &c.base_url,
                &c.authorization,
                None,
                Some(&c.profile),
                None,
                None,
                None,
                c.result_check_seconds,
            ),
            Self::Messaging(c) => (
                Product::Messaging,
                &c.base_url,
                &c.authorization,
                None,
                None,
                None,
                None,
                None,
                None,
            ),
            Self::Scheduling(c) => (
                Product::Scheduling,
                &c.base_url,
                &c.authorization,
                c.observation_authorization.as_ref(),
                None,
                None,
                None,
                None,
                None,
            ),
            Self::CaseworkReviewProducer(c) => (
                Product::Casework,
                &c.base_url,
                &c.authorization,
                None,
                Some(&c.profile),
                None,
                Some(&c.producer),
                c.completion.as_ref(),
                c.result_check_seconds,
            ),
            Self::Payments(c) => (
                Product::Payments,
                &c.base_url,
                &c.authorization,
                None,
                None,
                Some(&c.payment_connection),
                None,
                None,
                c.result_check_seconds,
            ),
            Self::ExternalHttp(_)
            | Self::ServiceFunction(_)
            | Self::Evaluation(_)
            | Self::Evidence(_) => return None,
        };
        Some(ProductBinding {
            product,
            base_url,
            authorization,
            observation_authorization,
            profile,
            payment_connection,
            producer,
            completion,
            result_check_seconds,
        })
    }

    pub fn external_http(&self) -> Option<&crate::external_http::ExternalHttpConfig> {
        match self {
            Self::ExternalHttp(config) => Some(config),
            _ => None,
        }
    }

    pub fn service_function(&self) -> Option<&crate::external_http::ServiceFunctionConfig> {
        match self {
            Self::ServiceFunction(config) => Some(config),
            _ => None,
        }
    }

    pub fn decision(&self) -> Option<&crate::decision::DecisionConfig> {
        match self {
            Self::Evaluation(config) => Some(config),
            _ => None,
        }
    }

    pub fn authorization(&self) -> Option<&AuthorizationConfig> {
        self.product_binding().map(|b| b.authorization)
    }

    pub fn authorization_mut(&mut self) -> Option<&mut AuthorizationConfig> {
        match self {
            Self::Breg(c) => Some(&mut c.authorization),
            Self::Messaging(c) => Some(&mut c.authorization),
            Self::Payments(c) => Some(&mut c.authorization),
            Self::Scheduling(c) => Some(&mut c.authorization),
            Self::CaseworkReviewProducer(c) => Some(&mut c.authorization),
            Self::ExternalHttp(_)
            | Self::ServiceFunction(_)
            | Self::Evaluation(_)
            | Self::Evidence(_) => None,
        }
    }

    pub fn result_check_seconds(&self) -> u32 {
        self.product_binding()
            .and_then(|b| b.result_check_seconds)
            .map_or(
                DEFAULT_RESULT_CHECK_SECONDS,
                registry_platform_yaml::BoundedU32::get,
            )
    }

    /// The member `maximumConcurrentCalls`, where the operator wrote it.
    pub(crate) fn written_concurrent_calls(&self) -> Option<u32> {
        match self {
            Self::Breg(c) => c.maximum_concurrent_calls.map(ProductCalls::get),
            Self::CaseworkReviewProducer(c) => c.maximum_concurrent_calls.map(ProductCalls::get),
            Self::Messaging(c) => c.maximum_concurrent_calls.map(ProductCalls::get),
            Self::Payments(c) => c.maximum_concurrent_calls.map(ProductCalls::get),
            Self::Scheduling(c) => c.maximum_concurrent_calls.map(ProductCalls::get),
            Self::ExternalHttp(c) => c.maximum_concurrent_calls.map(OutsideCalls::get),
            Self::ServiceFunction(c) => c.maximum_concurrent_calls.map(OutsideCalls::get),
            Self::Evaluation(c) => c.maximum_concurrent_calls.map(OutsideCalls::get),
            Self::Evidence(_) => None,
        }
    }

    /// How long the service recognises the key of a command, when the operator
    /// declared it with `repeatedCommand`.
    pub(crate) fn key_recognized_hours(&self) -> Option<u32> {
        let repeated = match self {
            Self::ExternalHttp(c) => &c.repeated_command,
            Self::ServiceFunction(c) => &c.repeated_command,
            _ => return None,
        };
        let repeated = repeated.as_ref()?.get();
        Some(repeated.key_recognized_hours.get())
    }

    /// The time of one call in milliseconds and the largest answer in bytes,
    /// for an outside service.
    pub(crate) fn call_limits(&self) -> Option<(u64, u64)> {
        match self {
            Self::ExternalHttp(c) => Some((
                c.attempt_timeout_milliseconds.get(),
                c.maximum_response_bytes.get(),
            )),
            Self::ServiceFunction(c) => Some((
                c.attempt_timeout_milliseconds.get(),
                c.maximum_response_bytes.get(),
            )),
            Self::Evaluation(c) => Some((
                c.attempt_timeout_milliseconds.get(),
                c.maximum_response_bytes.get(),
            )),
            _ => None,
        }
    }

    /// How long one attempt of a step that calls this connection may last. Its
    /// lease lasts this long plus the time to record the outcome.
    pub(crate) fn attempt_timeout(&self) -> std::time::Duration {
        match self {
            Self::ExternalHttp(c) => {
                crate::external_http::attempt_timeout(c.attempt_timeout_milliseconds.get())
            }
            Self::ServiceFunction(c) => {
                crate::external_http::attempt_timeout(c.attempt_timeout_milliseconds.get())
            }
            _ => crate::store::ATTEMPT_TIMEOUT,
        }
    }

    /// Whether this connection reaches a service that is no Registry Stack
    /// product. Outside services share a smaller number of lanes, so that a
    /// service that hangs leaves room for the products.
    pub(crate) fn is_outside(&self) -> bool {
        match self {
            Self::ExternalHttp(_) | Self::ServiceFunction(_) | Self::Evaluation(_) => true,
            Self::Breg(_)
            | Self::CaseworkReviewProducer(_)
            | Self::Messaging(_)
            | Self::Payments(_)
            | Self::Scheduling(_)
            | Self::Evidence(_) => false,
        }
    }

    /// The operator's "Open the request" link for one Proposal, when the
    /// BReg connection configures one. The id is opaque and grants nothing.
    pub fn request_link(&self, proposal_id: &str) -> Option<String> {
        match self {
            Self::Breg(c) => c
                .request_link
                .as_deref()
                .map(|template| template.replacen(PROPOSAL_ID_PLACEHOLDER, proposal_id, 1)),
            _ => None,
        }
    }

    fn casework_link_template(&self) -> Option<&str> {
        let Self::CaseworkReviewProducer(config) = self else {
            return None;
        };
        config.request_link.as_deref()
    }

    pub(crate) fn casework_link(&self, request_id: uuid::Uuid) -> Option<String> {
        self.casework_link_template()
            .map(|template| template.replacen(REQUEST_ID_PLACEHOLDER, &request_id.to_string(), 1))
    }

    fn interface(&self) -> &'static str {
        match self {
            Self::Breg(_) => "breg",
            Self::CaseworkReviewProducer(_) => "casework",
            Self::Messaging(_) => "messaging",
            Self::Payments(_) => "payments",
            Self::Scheduling(_) => "scheduling",
            Self::ExternalHttp(_) => "external-http",
            Self::ServiceFunction(_) => "service-function",
            Self::Evaluation(_) => "evaluation",
            Self::Evidence(_) => "evidence",
        }
    }
}

impl Serialize for ConnectionConfig {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let (kind, value) = match self {
            Self::Breg(c) => ("breg", serde_json::to_value(c)),
            Self::CaseworkReviewProducer(c) => {
                ("casework-review-producer", serde_json::to_value(c))
            }
            Self::Messaging(c) => ("messaging", serde_json::to_value(c)),
            Self::Payments(c) => ("payments", serde_json::to_value(c)),
            Self::Scheduling(c) => ("scheduling", serde_json::to_value(c)),
            Self::ExternalHttp(c) => ("external-http", serde_json::to_value(c)),
            Self::ServiceFunction(c) => ("service-function", serde_json::to_value(c)),
            Self::Evaluation(c) => ("evaluation", serde_json::to_value(c)),
            Self::Evidence(c) => ("evidence", serde_json::to_value(c)),
        };
        let mut value = value.map_err(serde::ser::Error::custom)?;
        value["type"] = json!(kind);
        value.serialize(serializer)
    }
}

/// How Casework's completion event for this connection's review requests is
/// authenticated. The event only wakes a waiting run: the run reads the result
/// itself with its own producer authorization.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewCompletionConfig {
    /// The recipientBinding the Casework project names for this producer's
    /// completion destination: 1 to 256 printable ASCII characters without
    /// spaces. Casework sends it in the registry-recipient-binding header.
    #[cfg_attr(
        feature = "schema",
        schemars(extend("pattern" = "^[!-~]{1,256}$", "minLength" = 1, "maxLength" = 256))
    )]
    pub recipient_binding: String,
    /// The exact HMAC-SHA-256 key shared with Casework's completion destination.
    pub hmac_sha256_key_ref: SecretReference,
    /// Optional previous key accepted during rotation.
    #[serde(
        default,
        deserialize_with = "crate::event_trigger::present_hook_key_reference",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "SecretReference"))]
    pub previous_hmac_sha256_key_ref: Option<SecretReference>,
}

/// A completion recipient binding as Casework accepts one.
pub(crate) fn valid_recipient_binding(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// A Casework access profile as the Casework client sends one.
fn valid_casework_profile(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeConfig {
    /// Optional trusted event producers keyed by the logical IDs used in Workflow triggers.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "event_source_keys"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "BTreeMap<registry_platform_yaml::LocalId, crate::event_trigger::EventSourceConfig>", extend("maxProperties" = 16)))]
    pub event_sources: BTreeMap<String, crate::event_trigger::EventSourceConfig>,
    pub secret_providers: SecretProvidersConfig,
    #[serde(serialize_with = "serialize_database")]
    pub database: PooledDatabaseConfig,
    #[cfg_attr(feature="schema", schemars(extend("pattern"="^coordinator_[a-z0-9_]*$", "maxLength"=60)))]
    pub namespace: String,
    /// Stricter deployment spacing for every product completion observation.
    #[serde(default = "minimum_observation_interval")]
    pub minimum_observation_interval_seconds: registry_platform_yaml::BoundedU32<30, 86_400>,
    /// One to sixteen named bindings, each selecting its own typed interface.
    #[serde(deserialize_with = "connection_keys")]
    #[cfg_attr(feature = "schema", schemars(with = "BTreeMap<registry_platform_yaml::LocalId, ConnectionConfig>", extend("minProperties" = 1, "maxProperties" = 16)))]
    pub connections: BTreeMap<String, ConnectionConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<crate::deployment::DeploymentConfig>,
    #[serde(skip)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub posture: Option<PostureReport>,
    #[serde(skip)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub development: Option<DevelopmentWitness>,
}

fn minimum_observation_interval() -> registry_platform_yaml::BoundedU32<30, 86_400> {
    registry_platform_yaml::BoundedU32::new(30).expect("bounded default")
}

/// The service stops no sooner than this, so that requests in flight finish.
pub(crate) const MINIMUM_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(15);

/// The shared reader checks the envelope before directly decoding RuntimeConfig.
impl RuntimeConfig {
    /// How long a stop may take: the longest lease that a worker with this
    /// configuration takes, so that a call that is out can still record its
    /// answer. Whatever supervises the process has to wait longer than this
    /// before it kills it.
    #[must_use]
    pub fn shutdown_grace(&self) -> std::time::Duration {
        self.connections
            .values()
            .map(|connection| {
                connection.attempt_timeout().saturating_add(
                    registry_platform_dispatch::postgres::LEASE_FINALIZATION_ALLOWANCE,
                )
            })
            .max()
            .unwrap_or_default()
            .max(MINIMUM_SHUTDOWN_GRACE)
    }

    pub const fn loader() -> RuntimeConfigLoader {
        Self::loader_with_posture(DEFAULT_POSTURE)
    }

    pub const fn loader_with_posture(declared: DeclaredPosture) -> RuntimeConfigLoader {
        RuntimeConfigLoader::new(
            RuntimeEnvelope {
                api_version: API_VERSION,
                kind: KIND,
            },
            declared,
        )
        .removed_keys(REMOVED_KEYS)
        .retired_api_versions(RETIRED_API_VERSIONS)
        .require_trusted_ownership()
    }

    /// Serialize the complete configuration envelope without resolving credentials.
    pub fn document(&self) -> Result<serde_json::Value> {
        self.validate()?;
        let mut document = serde_json::to_value(self)
            .map_err(|_| config_error("", "correct the runtime document model"))?;
        document["apiVersion"] = json!(API_VERSION);
        document["kind"] = json!(KIND);
        Ok(document)
    }

    pub fn load(path: &Path) -> Result<Self> {
        Self::load_with_posture(path, DEFAULT_POSTURE)
    }

    pub fn posture(&self) -> Posture {
        self.posture
            .as_ref()
            .map_or(Posture::Production, PostureReport::posture)
    }

    pub fn load_with_posture(path: &Path, declared: DeclaredPosture) -> Result<Self> {
        let checked = Self::check_file_in_posture(path, true, declared);
        if checked
            .diagnostics
            .iter()
            .any(|d| d.severity == registry_platform_yaml::Severity::Error)
        {
            return Err(CoordinatorError::from_diagnostics(&checked.diagnostics));
        }
        let loaded = checked
            .loaded
            .ok_or_else(|| config_error("", "correct the runtime document"))?;
        loaded
            .posture
            .decide(path)
            .map_err(|error| CoordinatorError::from_diagnostics(error.diagnostics()))?;
        let mut config = loaded.config;
        config.posture = Some(loaded.posture);
        config.development = loaded.development;
        Ok(config)
    }

    /// Check syntax, references and offline values without reading secret material.
    pub fn check_file(path: &Path, substitute: bool) -> RuntimeFileCheck<Self> {
        Self::check_file_in_posture(path, substitute, DEFAULT_POSTURE)
    }

    fn check_file_in_posture(
        path: &Path,
        substitute: bool,
        declared: DeclaredPosture,
    ) -> RuntimeFileCheck<Self> {
        let (mut checked, diagnostics) =
            Self::collect_file_diagnostics(path, substitute, declared, |_, _| Vec::new());
        checked.diagnostics = checked.report_with(KIND, diagnostics).into_diagnostics();
        checked
    }

    /// Collect product diagnostics before applying the file's report budget.
    /// The callback adds companion-dependent checks after a successful decode.
    pub(crate) fn collect_file_diagnostics(
        path: &Path,
        substitute: bool,
        declared: DeclaredPosture,
        additional: impl FnOnce(
            &RuntimeFileCheck<Self>,
            &Self,
        ) -> Vec<registry_platform_yaml::Diagnostic>,
    ) -> (
        RuntimeFileCheck<Self>,
        Vec<registry_platform_yaml::Diagnostic>,
    ) {
        let checked =
            Self::loader_with_posture(declared).check_offline::<Self>(path, substitute, stand_in);
        let mut diagnostics = checked.loaded.as_ref().map_or_else(Vec::new, |loaded| {
            runtime_id_collision_diagnostics(&checked, &loaded.config)
        });
        if let Some(loaded) = &checked.loaded {
            for error in loaded.config.findings() {
                let pointer = pointer(error.field.as_deref().unwrap_or(""));
                // The metrics bind is judged against its network exposure, so
                // a deferred exposure defers the bind finding.
                let reads_deferred_exposure = pointer == "/deployment/metricsListener/bind"
                    && checked.defers("/deployment/metricsListener/networkExposure");
                if !checked.defers_within(&pointer) && !reads_deferred_exposure {
                    diagnostics.push(
                        checked.error_at(
                            KIND,
                            &error.code,
                            &pointer,
                            error.message,
                            error
                                .suggested_action
                                .unwrap_or_else(|| "Correct the named runtime member.".into()),
                        ),
                    );
                }
            }
            for (pointer, message, repair) in crate::lanes::warnings(&loaded.config) {
                if !checked.defers_within(&pointer) {
                    let mut warning = checked.error_at(
                        KIND,
                        "coordinator.runtime.lanes",
                        &pointer,
                        message,
                        repair,
                    );
                    warning.severity = registry_platform_yaml::Severity::Warning;
                    diagnostics.push(warning);
                }
            }
            // A credential collision also points at the member it matches.
            for (name, binding) in &loaded.config.connections {
                let Some(function) = binding.service_function() else {
                    continue;
                };
                let field = format!("connections.{name}");
                for (member, other, _) in loaded
                    .config
                    .function_credential_collisions(&field, function)
                {
                    let member = pointer(&member);
                    if let Some(diagnostic) = diagnostics
                        .iter_mut()
                        .find(|diagnostic| diagnostic.path == member)
                    {
                        checked.add_related_key(
                            diagnostic,
                            &other,
                            "the member this credential matches",
                        );
                    }
                }
            }
            if let Some(deployment) = &loaded.config.deployment {
                diagnostics.extend(
                    deployment
                        .authentication
                        .issuer_diagnostics(&loaded.config.secret_providers, Some(&checked)),
                );
                diagnostics.extend(deployment.access_diagnostics(Some(&checked)));
            }
            diagnostics.extend(additional(&checked, &loaded.config));
        }
        (checked, diagnostics)
    }

    pub fn validate(&self) -> Result<()> {
        if !registry_platform_yaml::lookalike_local_id_pairs(
            self.connections.keys().map(String::as_str),
        )
        .is_empty()
        {
            return Err(config_error(
                "connections",
                "rename separator-lookalike connection identifiers",
            ));
        }
        if !registry_platform_yaml::lookalike_local_id_pairs(
            self.event_sources.keys().map(String::as_str),
        )
        .is_empty()
        {
            return Err(config_error(
                "eventSources",
                "rename separator-lookalike event source identifiers",
            ));
        }
        if let Some(deployment) = &self.deployment {
            deployment.validate(&self.secret_providers)?;
        }
        match self.findings().into_iter().next() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub(crate) fn database_transport_error(
        &self,
        error: registry_platform_config::DatabaseTransportError,
    ) -> CoordinatorError {
        CoordinatorError::new(error.code(), error.to_string())
            .at("runtime.yaml", error.database_field())
            .suggest(error.suggested_action())
    }

    fn findings(&self) -> Vec<CoordinatorError> {
        let mut errors =
            crate::event_trigger::source_findings(&self.event_sources, &self.secret_providers);
        self.secret_providers
            .check()
            .map_err(|_| config_error("secretProviders", "declare valid shared secret providers"))
            .unwrap_or_else(|error| errors.push(error));
        for (field, reference) in self.database.references() {
            self.secret_providers
                .check_reference(field, reference)
                .map_err(|_| {
                    config_error(
                        field,
                        "enable the provider named by the database secret reference",
                    )
                })
                .unwrap_or_else(|error| errors.push(error));
        }
        if !self.namespace.starts_with("coordinator_")
            || self.namespace.len() > 60
            || !self
                .namespace
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            errors.push(config_error(
                "namespace",
                "use a coordinator_ namespace with lowercase letters, digits or underscores",
            ));
        }
        let connection_count = self.connections.len();
        if connection_count == 0 || connection_count > 16 {
            errors.push(config_error(
                "connections",
                "declare between one and sixteen typed connections",
            ));
        }
        if let Some(deployment) = &self.deployment {
            errors.extend(deployment.findings(&self.secret_providers));
        }
        let mut recipients = std::collections::BTreeSet::new();
        for (name, binding) in &self.connections {
            if name.parse::<registry_platform_yaml::LocalId>().is_err() {
                errors.push(config_error(
                    "connections",
                    "use bounded connection names with letters, digits, hyphens or underscores",
                ));
            }
            let field = format!("connections.{name}");
            if let ConnectionConfig::Payments(payment) = binding {
                if payment
                    .checkout_base_url
                    .as_ref()
                    .is_some_and(|url| !registry_payment_client::valid_checkout_origin(url))
                {
                    errors.push(config_error(&format!("{field}.checkoutBaseUrl"), "use the simulator HTTP origin on numeric loopback without a path, credentials, query or fragment"));
                }
            }
            if let Some(template) = binding.casework_link_template() {
                if let Err(error) =
                    check_casework_request_link(template, &format!("{field}.requestLink"))
                {
                    errors.push(error);
                }
            }
            let Some(binding) = binding.product_binding() else {
                if let Some(binding) = binding.external_http() {
                    errors.extend(binding.findings(&field));
                    if let Some(auth) = &binding.authorization {
                        errors.extend(auth.secret_reference_finding(
                            &format!("{field}.authorization"),
                            &self.secret_providers,
                        ));
                    }
                } else if let Some(function) = binding.service_function() {
                    errors.extend(function.findings(&field));
                    match (&function.authorization, &function.host_key_ref) {
                        (Some(authorization), None) => {
                            errors.extend(authorization.secret_reference_finding(
                                &format!("{field}.authorization"),
                                &self.secret_providers,
                            ));
                        }
                        (None, Some(reference)) => {
                            let member = format!("{field}.hostKeyRef");
                            if self
                                .secret_providers
                                .check_reference(&member, reference.as_str())
                                .is_err()
                            {
                                errors.push(config_error(
                                    &member,
                                    "enable the secret provider named by the function host key reference",
                                ));
                            }
                        }
                        _ => errors.push(config_error(
                            &field,
                            "give the service function connection exactly one credential: authorization for an OAuth client, or hostKeyRef for a key only the function host accepts",
                        )),
                    }
                    errors.extend(
                        self.function_credential_collisions(&field, function)
                            .into_iter()
                            .map(|(_, _, error)| error),
                    );
                } else if let ConnectionConfig::Evidence(config) = binding {
                    if check_endpoint(&config.base_url).is_err()
                        || ServiceBaseUrl::new(config.base_url.clone()).is_err()
                    {
                        errors.push(config_error(&format!("{field}.baseUrl"), "provide an exact Evidence service endpoint without credentials, query or fragment"));
                    }
                    for (name, reference) in config.references() {
                        let member = format!("{field}.{name}");
                        if self
                            .secret_providers
                            .check_reference(&member, reference.as_str())
                            .is_err()
                        {
                            errors.push(config_error(
                                &member,
                                "enable the provider of this protected Evidence reference",
                            ));
                        }
                    }
                } else if let Some(binding) = binding.decision() {
                    errors.extend(binding.findings(&field));
                    if let Some(reference) = binding.token_ref() {
                        let member = format!("{field}.authorization.bearer.tokenRef");
                        if self
                            .secret_providers
                            .check_reference(&member, reference.as_str())
                            .is_err()
                        {
                            errors.push(config_error(&member, "enable the shared secret provider named by the evaluation credential reference"));
                        }
                    }
                }
                continue;
            };
            check_endpoint(binding.base_url).map_err(|_| config_error(&format!("{field}.baseUrl"), "use an HTTPS endpoint or explicit loopback HTTP IP URL without credentials, query or fragment")).map(|_| ()).unwrap_or_else(|error| errors.push(error));
            ServiceBaseUrl::new(binding.base_url.clone())
                .map(|_| ())
                .map_err(|_| {
                    config_error(
                        &format!("{field}.baseUrl"),
                        "use a service base URL without empty interior path segments",
                    )
                })
                .unwrap_or_else(|error| errors.push(error));
            if binding.product == Product::Scheduling
                && binding.authorization.task_authority.is_some()
                && binding.observation_authorization.is_none()
            {
                errors.push(config_error(
                    &format!("{field}.observationAuthorization"),
                    "configure ordinary receipt-read scopes with the primary token endpoint, client assertion audience, client and resource, and no taskAuthority; recovery must remain available after the original grant expires",
                ));
            }
            if let Some(observation) = &binding.observation_authorization {
                if binding.product != Product::Scheduling
                    || binding.authorization.task_authority.is_none()
                {
                    errors.push(config_error(&format!("{field}.observationAuthorization"),
                        "remove observationAuthorization; only task-bound Scheduling receipt recovery consumes this identity"));
                }
                let primary = &binding.authorization;
                if observation.token_endpoint != primary.token_endpoint
                    || observation.client_assertion_audience != primary.client_assertion_audience
                    || observation.client_id != primary.client_id
                    || observation.resource != primary.resource
                    || observation.task_authority.is_some()
                    || observation.signing_key_ref.provider() != SecretProvider::File
                {
                    errors.push(config_error(&format!("{field}.observationAuthorization"),
                        "use the primary endpoint, client assertion audience, client and resource, bounded observation scopes and no taskAuthority"));
                }
                validate_requested_scopes(&observation.scopes)
                    .map_err(|error| {
                        config_error(
                            &format!("{field}.observationAuthorization.scopes"),
                            &error.to_string(),
                        )
                    })
                    .unwrap_or_else(|error| errors.push(error));
                self.secret_providers
                    .check_reference(
                        &format!("{field}.observationAuthorization.signingKeyRef"),
                        observation.signing_key_ref.as_str(),
                    )
                    .map_err(|_| {
                        config_error(
                            &format!("{field}.observationAuthorization.signingKeyRef"),
                            "enable secretProviders.file for the observation client signing key",
                        )
                    })
                    .unwrap_or_else(|error| errors.push(error));
            }
            let auth = &binding.authorization;
            errors.extend(auth.findings(
                &format!("{field}.authorization"),
                Some(&self.secret_providers),
            ));
            if let Some(task) = &auth.task_authority {
                if !matches!(binding.product, Product::Breg | Product::Scheduling) {
                    errors.push(config_error(
                        &format!("{field}.authorization.taskAuthority"),
                        "taskAuthority is supported only for BReg or Scheduling connections",
                    ));
                }
                check_endpoint(&task.base_url)
                    .map_err(|_| {
                        config_error(
                            &format!("{field}.authorization.taskAuthority.baseUrl"),
                            "use an HTTPS Casework endpoint or explicit loopback HTTP IP URL",
                        )
                    })
                    .unwrap_or_else(|error| errors.push(error));
                ServiceBaseUrl::new(task.base_url.clone())
                    .map(|_| ())
                    .map_err(|_| {
                        config_error(
                            &format!("{field}.authorization.taskAuthority.baseUrl"),
                            "use a Casework service base URL without empty interior path segments",
                        )
                    })
                    .unwrap_or_else(|error| errors.push(error));
                for (member, value) in [
                    ("issuer", &task.issuer),
                    ("subject", &task.subject),
                    ("exchangeAudience", &task.exchange_audience),
                    ("bootstrapResource", &task.bootstrap_resource),
                ] {
                    if value.trim().is_empty()
                        || value.len() > 512
                        || value.chars().any(char::is_control)
                        || (member != "subject" && !valid_resource_uri(value))
                    {
                        errors.push(config_error(
                            &format!("{field}.authorization.taskAuthority.{member}"),
                            "declare a bounded Casework identity and exchange setting without control characters",
                        ));
                    }
                }
            }
            match binding.product {
                Product::Breg
                    if binding.profile.as_ref().is_none_or(|p| {
                        BRegRecordOptions::default()
                            .access_profile(p.as_str())
                            .is_err()
                    }) =>
                {
                    errors.push(config_error(
                        &format!("{field}.profile"),
                        "declare a bounded BReg access profile accepted by the BReg client",
                    ));
                }
                Product::Casework => {
                    if binding
                        .profile
                        .is_none_or(|profile| !valid_casework_profile(profile))
                    {
                        errors.push(config_error(
                            &format!("{field}.profile"),
                            "declare the bounded Casework access profile the review producer authenticates with",
                        ));
                    }
                    if binding.producer.is_none() {
                        errors.push(config_error(
                            &format!("{field}.producer"),
                            "declare the review producer id the Casework project lists under reviewProducers",
                        ));
                    }
                    if let Some(completion) = &binding.completion {
                        let member = format!("{field}.completion.recipientBinding");
                        if !valid_recipient_binding(&completion.recipient_binding) {
                            errors.push(config_error(
                                &member,
                                "write the recipientBinding the Casework producer's completion names: 1 to 256 printable ASCII characters without spaces",
                            ));
                        } else if !recipients.insert(completion.recipient_binding.as_str()) {
                            errors.push(config_error(
                                &member,
                                "use a recipientBinding no other Casework connection declares, so every completion event names one connection",
                            ));
                        }
                        crate::event_trigger::check_key_references(
                            &mut errors,
                            &self.secret_providers,
                            &format!("{field}.completion"),
                            &completion.hmac_sha256_key_ref,
                            completion.previous_hmac_sha256_key_ref.as_ref(),
                        );
                    }
                }
                _ => {}
            }
        }
        errors
    }

    /// Offline authoring may check and package the question. A deployment
    /// must also have a supported target before activation or worker startup.
    pub(crate) fn validate_evidence_targets(&self) -> Result<()> {
        for (name, binding) in &self.connections {
            if let ConnectionConfig::Evidence(config) = binding {
                config
                    .check_target(crate::adapters::peer_policy(self.posture()))
                    .map_err(|error| error.at("runtime.yaml", format!("/connections/{name}")))?;
            }
        }
        Ok(())
    }

    pub fn validate_workflow(&self, workflow: &crate::definition::Workflow) -> Result<()> {
        for (id, trigger) in &workflow.event_triggers {
            let key = self.event_sources.get(&trigger.source).and_then(|source| {
                let workflow_id = registry_platform_yaml::LocalId::new(workflow.id.clone()).ok()?;
                let trigger_id = registry_platform_yaml::LocalId::new(id.clone()).ok()?;
                source.triggers.get(&workflow_id)?.0.get(&trigger_id)
            });
            if key.is_none() {
                return Err(config_error(
                    &format!(
                        "eventSources.{}.triggers.{}.{id}.hmacSha256KeyRef",
                        trigger.source, workflow.id
                    ),
                    "Configure a distinct delivery key for this event trigger.",
                ));
            }
        }
        self.validate_workflow_effect_bindings(workflow)
    }

    /// Every key reference this runtime file gives something other than a
    /// service function host, with the JSON pointer of the member that holds
    /// it: product, external and evaluation credentials, review completion
    /// keys, event source keys, and the deployment's own keys.
    pub(crate) fn other_key_references(&self) -> Vec<(String, &SecretReference)> {
        let mut keys = Vec::new();
        for (name, binding) in &self.connections {
            let at = |member: &str| pointer(&format!("connections.{name}.{member}"));
            if let Some(product) = binding.product_binding() {
                keys.push((
                    at("authorization.signingKeyRef"),
                    &product.authorization.signing_key_ref,
                ));
                if let Some(observation) = product.observation_authorization {
                    keys.push((
                        at("observationAuthorization.signingKeyRef"),
                        &observation.signing_key_ref,
                    ));
                }
                if let Some(completion) = product.completion {
                    keys.push((
                        at("completion.hmacSha256KeyRef"),
                        &completion.hmac_sha256_key_ref,
                    ));
                    if let Some(previous) = &completion.previous_hmac_sha256_key_ref {
                        keys.push((at("completion.previousHmacSha256KeyRef"), previous));
                    }
                }
            } else if let Some(external) = binding.external_http() {
                if let Some(authorization) = &external.authorization {
                    keys.push((
                        at("authorization.signingKeyRef"),
                        &authorization.signing_key_ref,
                    ));
                }
            } else if let ConnectionConfig::Evidence(config) = binding {
                keys.extend(
                    config
                        .references()
                        .map(|(name, reference)| (at(name), reference)),
                );
            } else if let Some(reference) = binding.decision().and_then(|d| d.token_ref()) {
                keys.push((at("authorization.bearer.tokenRef"), reference));
            }
        }
        for (source, config) in &self.event_sources {
            for (workflow, triggers) in &config.triggers {
                for (trigger, key) in &triggers.0 {
                    let at = |member: &str| {
                        format!(
                            "/eventSources/{}/triggers/{}/{}/{member}",
                            registry_platform_yaml::escape_pointer_segment(source),
                            registry_platform_yaml::escape_pointer_segment(workflow.as_str()),
                            registry_platform_yaml::escape_pointer_segment(trigger.as_str()),
                        )
                    };
                    keys.push((at("hmacSha256KeyRef"), &key.hmac_sha256_key_ref));
                    if let Some(previous) = &key.previous_hmac_sha256_key_ref {
                        keys.push((at("previousHmacSha256KeyRef"), previous));
                    }
                }
            }
        }
        if let Some(deployment) = &self.deployment {
            keys.push((
                "/deployment/auditKeyRef".to_owned(),
                &deployment.audit_key_ref,
            ));
            for (version, reference) in &deployment.state_keys {
                keys.push((
                    format!(
                        "/deployment/stateKeys/{}/keyRef",
                        registry_platform_yaml::escape_pointer_segment(version)
                    ),
                    reference,
                ));
            }
            keys.push((
                "/deployment/admissionKeyRef".to_owned(),
                &deployment.admission_key_ref,
            ));
        }
        keys
    }

    /// Each member of a service function credential that collides with a
    /// credential, product audience or key this runtime file gives something
    /// else, as the dotted field of the colliding member, the JSON pointer of
    /// the member it matches, and the refusal. A resource is compared after
    /// normalisation against product, external and task authority resources
    /// and the Coordinator's own audience. Startup also compares the resolved
    /// key material. Other service function connections are not compared.
    fn function_credential_collisions(
        &self,
        field: &str,
        function: &crate::external_http::ServiceFunctionConfig,
    ) -> Vec<(String, String, CoordinatorError)> {
        let mut resources: Vec<(String, String)> = Vec::new();
        let mut clients: Vec<(&str, String)> = Vec::new();
        for (name, binding) in &self.connections {
            let mut credentials: Vec<(&str, &AuthorizationConfig)> = Vec::new();
            if let Some(product) = binding.product_binding() {
                credentials.push(("authorization", product.authorization));
                credentials.extend(
                    product
                        .observation_authorization
                        .map(|auth| ("observationAuthorization", auth)),
                );
            } else if let Some(external) = binding.external_http() {
                credentials.extend(
                    external
                        .authorization
                        .as_ref()
                        .map(|auth| ("authorization", auth)),
                );
            }
            for (member, credential) in credentials {
                let at = |rest: &str| pointer(&format!("connections.{name}.{member}.{rest}"));
                resources.push((normalised_resource(&credential.resource), at("resource")));
                if let Some(task) = &credential.task_authority {
                    resources.push((
                        normalised_resource(&task.bootstrap_resource),
                        at("taskAuthority.bootstrapResource"),
                    ));
                    resources.push((
                        normalised_resource(&task.exchange_audience),
                        at("taskAuthority.exchangeAudience"),
                    ));
                }
                clients.push((&credential.client_id, at("clientId")));
            }
        }
        if let Some(deployment) = &self.deployment {
            for (id, issuer) in deployment.authentication.issuers.iter() {
                resources.push((
                    normalised_resource(&issuer.core.provider.audience),
                    format!(
                        "/deployment/authentication/issuers/{}/audience",
                        registry_platform_yaml::escape_pointer_segment(id.as_str())
                    ),
                ));
            }
        }
        let keys = self.other_key_references();
        let refusal = |member: &str, other: &str| {
            let member = format!("{field}.{member}");
            let error = config_error(
                &member,
                &format!("give the service function host its own resource, client and key; the value matches {other}, which would let the function act with that authority"),
            );
            (member, other.to_owned(), error)
        };
        let mut collisions = Vec::new();
        if let Some(own) = &function.authorization {
            let resource = normalised_resource(&own.resource);
            if let Some((_, other)) = resources.iter().find(|(value, _)| *value == resource) {
                collisions.push(refusal("authorization.resource", other));
            }
            if let Some((_, other)) = clients.iter().find(|(value, _)| *value == own.client_id) {
                collisions.push(refusal("authorization.clientId", other));
            }
            if let Some((other, _)) = keys
                .iter()
                .find(|(_, reference)| **reference == own.signing_key_ref)
            {
                collisions.push(refusal("authorization.signingKeyRef", other));
            }
        }
        if let Some(reference) = &function.host_key_ref {
            if let Some((other, _)) = keys.iter().find(|(_, value)| *value == reference) {
                collisions.push(refusal("hostKeyRef", other));
            }
        }
        collisions
    }

    /// Retained Runs require their effect bindings, independently of whether
    /// the event source that admitted them is still enabled for new starts.
    fn validate_interfaces(&self, connections: &BTreeMap<String, String>) -> Result<()> {
        for (name, interface) in connections {
            if self
                .connections
                .get(name)
                .is_none_or(|binding| binding.interface() != interface)
            {
                return Err(CoordinatorError::new("workflow-binding", "the declared workflow connection has no matching interface binding")
                    .at("runtime.yaml", pointer(&format!("connections.{name}")))
                    .suggest("Configure the same logical name and required connection type in runtime.yaml before admission."));
            }
        }
        Ok(())
    }

    fn validate_workflow_effect_bindings(
        &self,
        workflow: &crate::definition::Workflow,
    ) -> Result<()> {
        self.validate_interfaces(&workflow.connections)?;
        for (name, step) in &workflow.steps {
            if let crate::definition::Step::Call { call, .. } = step {
                let authorization = self
                    .connections
                    .get(&call.connection)
                    .and_then(ConnectionConfig::authorization);
                let task_bound = authorization.is_some_and(|auth| auth.task_authority.is_some());
                let task_path = || {
                    format!(
                        "/connections/{}/authorization/taskAuthority",
                        call.connection
                    )
                };
                if task_bound && call.call_as == crate::definition::CallAs::Party {
                    let section = if workflow.references.contains_key("/workflow/procedure") {
                        "bindings"
                    } else {
                        "steps"
                    };
                    return Err(CoordinatorError::new(
                        "coordinator.acting-for.unsupported-operation",
                        "A party call cannot use a task grant.",
                    )
                    .at("workflow.yaml", format!("/workflow/{section}/{name}/as"))
                    .suggest(
                        "Bind the party call to a BReg service connection without taskAuthority.",
                    )
                    .related(
                        "runtime.yaml",
                        &task_path(),
                        "This connection uses a task grant.",
                    ));
                }
                if (call.operation == crate::protocol::Operation::InvokeBregAction
                    || call.operation == crate::protocol::Operation::LookupRecord
                    || call.operation == crate::protocol::Operation::ReadInForce
                    || call.operation.takes_proposal_action())
                    && task_bound
                {
                    return Err(CoordinatorError::new("workflow-binding", "this BReg operation requires an explicitly permitted service profile")
                        .at("runtime.yaml", task_path())
                        .suggest("Use a separately authorized BReg connection without taskAuthority for this operation; task authority cannot fall back to service authority."));
                }
                if call.operation.product() == "scheduling"
                    && call.operation.is_mutating()
                    && authorization.is_some_and(|auth| auth.task_authority.is_none())
                {
                    return Err(CoordinatorError::new(
                        "workflow-binding",
                        "Scheduling commitments require task-bound Scheduling authorization",
                    )
                    .at("runtime.yaml", task_path())
                    .suggest(format!(
                        "Configure connections.{}.authorization.taskAuthority in runtime.yaml before checking or activating this workflow.",
                        call.connection,
                    )));
                }
                if call.operation == crate::protocol::Operation::InvokeServiceFunction {
                    let named = workflow
                        .operations
                        .get(&call.alias)
                        .and_then(|operation| operation.service_function.as_deref());
                    let bound = self
                        .connections
                        .get(&call.connection)
                        .and_then(ConnectionConfig::service_function)
                        .map(|binding| binding.function.as_str());
                    if bound.is_some() && named != bound {
                        return Err(CoordinatorError::new(
                            "workflow-binding",
                            format!(
                                "the connection does not bind the service function {}",
                                named.unwrap_or("the operation names")
                            ),
                        )
                        .at(
                            "workflow.yaml",
                            format!("/operations/{}/serviceFunction", call.alias),
                        )
                        .suggest(format!(
                            "Name the function bound as connections.{}.function in runtime.yaml, or add one service-function connection for this function.",
                            call.connection
                        ))
                        .related(
                            "runtime.yaml",
                            &pointer(&format!("connections.{}.function", call.connection)),
                            "the function the connection binds",
                        ));
                    }
                }
                if call.operation == crate::protocol::Operation::ExternalCommand
                    && self
                        .connections
                        .get(&call.connection)
                        .and_then(ConnectionConfig::external_http)
                        .is_some_and(|binding| binding.command_path.is_none())
                {
                    return Err(CoordinatorError::new(
                        "workflow-binding",
                        "external.command/v1 requires the connection's commandPath; without it the connection is read-only",
                    )
                    .at(
                        "runtime.yaml",
                        pointer(&format!("connections.{}.commandPath", call.connection)),
                    )
                    .suggest("Configure the one exact relative path the provider accepts commands on as commandPath in runtime.yaml."));
                }
            }
        }
        Ok(())
    }

    /// The office profile is a separate grant from technical recovery. Pin
    /// the admitted subjects, clients and required scopes, never the token.
    pub fn late_decision_grant(
        &self,
        workflow: &str,
        policy: &str,
        profile: &str,
        revision: &str,
    ) -> Option<String> {
        let config = crate::deployment::config(self).ok()?;
        let id = |s: &str| registry_platform_yaml::LocalId::new(s).ok();
        let entry = config.workflows.get(&id(workflow)?)?;
        let authorization = entry.late_decision_policies.get(&id(policy)?)?;
        let grant = &authorization.profile;
        if grant.as_str() != profile
            || authorization.workflow_revision.as_str() != revision
            || !entry.operator_profiles.contains(grant)
            || entry.recovery_profiles.contains(grant)
        {
            return None;
        }
        let role = config.authentication.access_profiles.get(grant)?;
        let issuers = config
            .authentication
            .issuers
            .iter()
            .map(|(_, entry)| (&entry.core.provider.issuer, &entry.core.provider.audience))
            .collect::<Vec<_>>();
        let bytes = serde_json::to_vec(&(workflow, policy, authorization, role, issuers)).ok()?;
        Some(registry_platform_config::sha256_uri(&bytes))
    }

    /// Configured semantic identity only. No secret is resolved or endpoint contacted.
    pub fn binding_digest(&self) -> Result<String> {
        self.binding_digest_names(self.connections.keys().map(String::as_str))
    }

    /// Hash this workflow's effect bindings. Ingress removal cannot strand a
    /// retained Run, while active package validation still checks its sources.
    pub fn binding_digest_for(&self, workflow: &crate::definition::Workflow) -> Result<String> {
        self.validate_workflow_effect_bindings(workflow)?;
        self.binding_digest_names(workflow.connections.keys().map(String::as_str))
    }

    /// `binding_digest_for` for a run whose definition cannot be read. Only its
    /// connections are known, by name and interface.
    pub(crate) fn binding_digest_of(
        &self,
        connections: &BTreeMap<String, String>,
    ) -> Result<String> {
        self.validate_interfaces(connections)?;
        self.binding_digest_names(connections.keys().map(String::as_str))
    }

    fn binding_digest_names<'a>(&self, names: impl Iterator<Item = &'a str>) -> Result<String> {
        self.validate()?;
        let mut identities = BTreeMap::new();
        for name in names {
            if let Some(ConnectionConfig::Evidence(config)) = self.connections.get(name) {
                identities.insert(
                    name,
                    json!({"product":"evidence","abi":"coordinator-evidence/v1","binding":config}),
                );
                continue;
            }
            if let Some(binding) = self
                .connections
                .get(name)
                .and_then(ConnectionConfig::decision)
            {
                let mut identity = serde_json::to_value(binding).map_err(|_| {
                    config_error("connections", "correct the evaluation binding model")
                })?;
                if let Some(bearer) = identity["authorization"]
                    .get_mut("bearer")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    bearer.remove("tokenRef");
                }
                if let Some(members) = identity.as_object_mut() {
                    members.remove("maximumConcurrentCalls");
                }
                identity["product"] = json!("decision");
                identity["abi"] = json!("coordinator-decision/v1");
                identities.insert(name, identity);
                continue;
            }
            if let Some(binding) = self
                .connections
                .get(name)
                .and_then(ConnectionConfig::external_http)
            {
                let mut identity = serde_json::to_value(binding).map_err(|_| {
                    config_error("connections", "correct the external binding model")
                })?;
                if let Some(auth) = identity
                    .get_mut("authorization")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    auth.remove("signingKeyRef");
                    if let Some(scopes) = auth
                        .get_mut("scopes")
                        .and_then(serde_json::Value::as_array_mut)
                    {
                        scopes.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                    }
                }
                for member in ["paths", "queryParameters"] {
                    if let Some(values) = identity
                        .get_mut(member)
                        .and_then(serde_json::Value::as_array_mut)
                    {
                        values.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                    }
                }
                crate::external_http::cap_identity_limits(&mut identity);
                identity["product"] = json!("external-http");
                identity["abi"] = json!("coordinator-external-http/v1");
                identities.insert(name, identity);
                continue;
            }
            if let Some(binding) = self
                .connections
                .get(name)
                .and_then(ConnectionConfig::service_function)
            {
                let mut identity = serde_json::to_value(binding).map_err(|_| {
                    config_error("connections", "correct the service function binding model")
                })?;
                if let Some(auth) = identity
                    .get_mut("authorization")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    auth.remove("signingKeyRef");
                    if let Some(scopes) = auth
                        .get_mut("scopes")
                        .and_then(serde_json::Value::as_array_mut)
                    {
                        scopes.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                    }
                }
                // Rotating the host key changes no binding, as rotating a
                // signing key does not.
                if let Some(binding) = identity.as_object_mut() {
                    if binding.remove("hostKeyRef").is_some() {
                        binding.insert("credential".into(), json!("host-key"));
                    }
                }
                crate::external_http::cap_identity_limits(&mut identity);
                identity["product"] = json!("service-function");
                identity["abi"] = json!("coordinator-service-function/v1");
                identities.insert(name, identity);
                continue;
            }
            let binding = self.connections[name]
                .product_binding()
                .expect("validated product binding");
            let auth = &binding.authorization;
            let mut scopes = auth.scopes.clone();
            scopes.sort();
            let mut identity = json!({"product":binding.product,"baseUrl":binding.base_url,
                "clientId":auth.client_id,"tokenEndpoint":auth.token_endpoint,
                "clientAssertionAudience":auth.client_assertion_audience,
                "resource":auth.resource,"scopes":scopes,"profile":binding.profile,"taskAuthority":auth.task_authority,"observationAuthorization":binding.observation_authorization.as_ref().map(|auth| json!({"tokenEndpoint":auth.token_endpoint,"clientId":auth.client_id,"resource":auth.resource,"clientAssertionAudience":auth.client_assertion_audience,"scopes":({let mut s=auth.scopes.clone();s.sort();s})})),"abi":"coordinator-adapters/v1"});
            // Casework binds every submission to its producer. The completion
            // settings only decide how a waiting run is woken, so changing them
            // never strands an admitted run.
            if binding.product == Product::Casework {
                identity["producer"] = json!(binding.producer);
            }
            if binding.product == Product::Payments {
                identity["paymentConnection"] = json!(binding.payment_connection);
                if let ConnectionConfig::Payments(payment) = &self.connections[name] {
                    if let Some(origin) = &payment.checkout_base_url {
                        identity["checkoutBaseUrl"] = json!(origin);
                    }
                }
            }
            identities.insert(name, identity);
        }
        let value = json!({"connections":identities,"minimumObservationIntervalSeconds":self.minimum_observation_interval_seconds});
        let bytes = registry_platform_canonical_json::canonicalize_json(&value)
            .map_err(|_| config_error("connections", "correct the binding model"))?;
        Ok(registry_platform_config::sha256_uri(&bytes))
    }

    pub fn database_url(&self) -> Result<Zeroizing<String>> {
        let value = self
            .secret_providers
            .resolver(self.development.as_ref())
            .map_err(|_| config_error("secretProviders", "correct the secret provider setup"))?
            .resolve(&self.database.runtime_url_ref)
            .map_err(|_| {
                config_error(
                    "database.runtimeUrlRef",
                    "make the referenced local database setting available",
                )
            })?;
        let text = std::str::from_utf8(value.expose_secret()).map_err(|_| {
            config_error(
                "database.runtimeUrlRef",
                "supply a UTF-8 PostgreSQL connection setting",
            )
        })?;
        Ok(Zeroizing::new(text.to_owned()))
    }
}

fn runtime_id_collision_diagnostics(
    checked: &RuntimeFileCheck<RuntimeConfig>,
    config: &RuntimeConfig,
) -> Vec<registry_platform_yaml::Diagnostic> {
    fn collisions<T>(
        checked: &RuntimeFileCheck<RuntimeConfig>,
        code: &str,
        pointer: &str,
        values: &BTreeMap<String, T>,
    ) -> Vec<registry_platform_yaml::Diagnostic> {
        let ids = values.keys().map(String::as_str).collect::<Vec<_>>();
        registry_platform_yaml::lookalike_local_id_pairs(ids.iter().copied())
            .into_iter()
            .map(|(first, second)| {
                let first_pointer = format!(
                    "{pointer}/{}",
                    registry_platform_yaml::escape_pointer_segment(ids[first])
                );
                let second_pointer = format!(
                    "{pointer}/{}",
                    registry_platform_yaml::escape_pointer_segment(ids[second])
                );
                let mut diagnostic = checked.error_at_key(
                    KIND,
                    code,
                    &second_pointer,
                    format!(
                        "local identifiers `{}` and `{}` differ only by `-` versus `_`",
                        ids[first], ids[second]
                    ),
                    "Rename one identifier so the two definitions remain distinct after separator normalization.",
                );
                checked.add_related_key(
                    &mut diagnostic,
                    &first_pointer,
                    format!("the other definition is `{}`", ids[first]),
                );
                diagnostic
            })
            .collect()
    }

    let mut diagnostics = collisions(
        checked,
        "coordinator.runtime.connection-id-collision",
        "/connections",
        &config.connections,
    );
    diagnostics.extend(collisions(
        checked,
        "coordinator.runtime.event-source-id-collision",
        "/eventSources",
        &config.event_sources,
    ));
    diagnostics
}

/// The form a resource indicator is compared in: a URL with its scheme and
/// host in lower case, its default port dropped and one trailing `/` removed
/// from its path, or a URN with its `urn:` scheme and namespace identifier in
/// lower case. Any other identifier is compared exactly.
fn normalised_resource(resource: &str) -> String {
    match Url::parse(resource) {
        Ok(url) if url.has_host() => {
            let text = url.to_string();
            match text.strip_suffix('/') {
                Some(trimmed) if url.query().is_none() && url.fragment().is_none() => {
                    trimmed.to_owned()
                }
                _ => text,
            }
        }
        _ => {
            let mut parts = resource.splitn(3, ':');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(scheme), Some(namespace), Some(rest))
                    if scheme.eq_ignore_ascii_case("urn") =>
                {
                    format!("urn:{}:{rest}", namespace.to_ascii_lowercase())
                }
                _ => resource.to_owned(),
            }
        }
    }
}

fn config_error(field: &str, action: &str) -> CoordinatorError {
    CoordinatorError::new(
        "coordinator.runtime-config.refused",
        "the runtime configuration was refused",
    )
    .at("runtime.yaml", pointer(field))
    .suggest(action)
}
fn check_endpoint(url: &Url) -> Result<()> {
    if crate::outbound::select_endpoint(url).is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(config_error(
            "connections",
            "use HTTPS endpoints or explicit loopback HTTP IP URLs",
        ));
    }
    Ok(())
}

#[cfg(feature = "schema")]
pub fn runtime_schema() -> Result<String> {
    let mut schema = serde_json::to_value(schemars::schema_for!(RuntimeConfig))
        .map_err(|_| config_error("", "restore the runtime schema generator"))?;
    let shared: serde_json::Value = serde_json::from_str(
        &registry_platform_config::schema::shared_blocks_document()
            .map_err(|_| config_error("", "restore the shared schema generator"))?,
    )
    .map_err(|_| config_error("", "restore the shared schema generator"))?;
    let shared_names = shared["$defs"].as_object().unwrap();
    for (key, value) in schema.as_object_mut().unwrap() {
        if key == "$defs" {
            for (name, definition) in value.as_object_mut().unwrap() {
                if !shared_names.contains_key(name) {
                    refuse_null(definition);
                }
            }
        } else {
            refuse_null(value);
        }
    }
    schema["$defs"]["LocalId"] = serde_json::to_value(
        <registry_platform_yaml::LocalId as schemars::JsonSchema>::json_schema(
            &mut schemars::SchemaGenerator::default(),
        ),
    )
    .map_err(|_| config_error("", "restore the identifier schema generator"))?;
    schema["properties"]["connections"] = json!({"type":"object", "minProperties":1, "maxProperties":16,
        "description":"Named deployment bindings with one explicit type per connection.",
        "propertyNames":{"$ref":"#/$defs/LocalId"}, "additionalProperties":{"$ref":"#/$defs/ConnectionConfig"}});
    schema["properties"]["eventSources"] = json!({"type":"object", "maxProperties":16,
        "description":"Optional trusted event producers keyed by the logical IDs used in Workflow triggers.",
        "propertyNames":{"$ref":"#/$defs/LocalId"}, "additionalProperties":{"$ref":"#/$defs/EventSourceConfig"}});
    schema["$defs"]["EventSourceConfig"]["properties"]["triggers"] = json!({
        "type":"object", "maxProperties":16,
        "description":"Keys for event URLs, grouped by workflow ID.",
        "propertyNames":{"$ref":"#/$defs/LocalId"}, "additionalProperties":{"$ref":"#/$defs/WorkflowTriggerKeys"}
    });
    schema["$defs"]["WorkflowTriggerKeys"] = json!({
        "type":"object", "maxProperties":16,
        "propertyNames":{"$ref":"#/$defs/LocalId"}, "additionalProperties":{"$ref":"#/$defs/TriggerKeyConfig"}
    });
    // Distinct roots and digests per workflow, and matching package workflow id,
    // are load-time checks: JSON Schema validates structure and local ids.
    schema["$defs"]["DeploymentConfig"]["properties"]["workflows"] = json!({
        "type":"object", "minProperties":1, "maxProperties":crate::deployment::MAX_WORKFLOWS,
        "description":"Served workflows keyed by workflow id. Each entry pins one package and names the access profiles allowed on that workflow.",
        "propertyNames":{"$ref":"#/$defs/LocalId"},
        "additionalProperties":{"$ref":"#/$defs/WorkflowDeploymentConfig"}
    });
    schema["$defs"]["WorkflowDeploymentConfig"]["properties"]["package"] = json!({
        "description":"The pinned package serving this workflow. Its workflow id must match the map key.",
        "allOf":[
            {"$ref":"#/$defs/PackageConfig"},
            {"required":["expectedDigest"], "properties":{"expectedDigest":{"$ref":"#/$defs/Digest"}}}
        ], "unevaluatedProperties":false
    });
    schema["$defs"]["AuthorizationConfig"]["properties"]["clientId"]["maxLength"] = json!(256);
    schema["$defs"]["AccessConfig"]["properties"]["accessProfiles"]["propertyNames"] =
        json!({"$ref":"#/$defs/LocalId"});
    schema["$defs"]["AccessProfile"]["properties"]["requesterClients"]["items"] =
        json!({"$ref":"#/$defs/ExternalId", "maxLength":128});
    schema["$defs"]["IssuerConfig"]["properties"]["assertionIssuers"] =
        shared["$defs"]["OidcClientsConfig"]["properties"]["assertionIssuers"].clone();
    schema["$id"] =
        json!("https://id.registrystack.org/schemas/coordinator/runtime/runtime.v1.schema.json");
    schema["properties"]["apiVersion"] = json!({"type":"string", "const":API_VERSION});
    schema["properties"]["kind"] = json!({"type":"string", "const":KIND});
    schema["required"]
        .as_array_mut()
        .unwrap()
        .extend([json!("apiVersion"), json!("kind")]);
    // Only task-bound Scheduling consumes an observation identity. Its
    // ordinary receipt read remains available after the original grant expires.
    let scheduling = schema["$defs"]["ConnectionConfig"]["oneOf"]
        .as_array_mut()
        .and_then(|variants| {
            variants
                .iter_mut()
                .find(|variant| variant["properties"]["type"]["const"] == "scheduling")
        })
        .ok_or_else(|| config_error("", "restore the typed connection schema"))?;
    scheduling["allOf"] = json!([{
        "if": {"properties": {"authorization": {
            "required": ["taskAuthority"], "properties": {"taskAuthority": {"type": "object"}}
        }}},
        "then": {"required": ["observationAuthorization"]},
        "else": {"not": {"required": ["observationAuthorization"]}}
    }]);
    let mut text = serde_json::to_string_pretty(&schema)
        .map_err(|_| config_error("/", "restore the runtime schema generator"))?;
    text.push('\n');
    Ok(text)
}

fn checkout_base_url<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Url>, D::Error> {
    endpoint(d).map(Some)
}

pub(crate) fn endpoint<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Url, D::Error> {
    let value = registry_platform_yaml::Url::deserialize(d)?;
    Url::parse(value.as_str()).map_err(serde::de::Error::custom)
}

fn request_link<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    let template = String::deserialize(d)?;
    let url = request_link_url(&template, PROPOSAL_ID_PLACEHOLDER, |rest| {
        rest.find('/').is_some_and(|end| !rest[..end].contains('{'))
    });
    if !url.as_ref().is_some_and(allowed_link_transport) {
        return Err(serde::de::Error::custom(
            "use an https URL, or http on a loopback address, with exactly one {proposalId} placeholder after the host",
        ));
    }
    Ok(Some(template))
}

fn casework_request_link<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    // Refuse explicit null. The runtime findings distinguish transport from template errors.
    String::deserialize(d).map(Some)
}

fn check_casework_request_link(template: &str, field: &str) -> Result<()> {
    let url = request_link_url(template, REQUEST_ID_PLACEHOLDER, |rest| {
        !template.chars().any(char::is_whitespace)
            && rest.find(['/', '?', '#'])
                .is_some_and(|end| end > 0 && !rest[..end].contains(['{', '\\', '@']))
    })
    .ok_or_else(|| {
        CoordinatorError::new("config.invalid-value", "expected a Casework request URL template")
            .at("runtime.yaml", pointer(field))
            .suggest("Use exactly one {requestId} placeholder after the authority, omit URL credentials and encode spaces as %20.")
    })?;
    if !allowed_link_transport(&url) {
        return Err(CoordinatorError::new(
            "coordinator.runtime.insecure-url",
            "the Casework request link uses an insecure transport",
        )
        .at("runtime.yaml", pointer(field))
        .suggest("Use HTTPS or HTTP on a loopback IP address."));
    }
    Ok(())
}

fn allowed_link_transport(url: &Url) -> bool {
    url.scheme() == "https" || (url.scheme() == "http" && crate::outbound::numeric_loopback(url))
}

fn request_link_url(
    template: &str,
    placeholder: &str,
    valid_authority: impl FnOnce(&str) -> bool,
) -> Option<Url> {
    if template.len() > 2_048
        || template.matches(placeholder).count() != 1
        || template.chars().any(char::is_control)
    {
        return None;
    }
    let (_, rest) = template.split_once("://")?;
    if !valid_authority(rest) {
        return None;
    }
    let sample = template.replacen(placeholder, "00000000-0000-4000-8000-000000000000", 1);
    let url = Url::parse(&sample).ok()?;
    (url.host_str().is_some() && !sample.contains(['{', '}'])).then_some(url)
}

pub(crate) fn unique_strings<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<String>, D::Error> {
    registry_platform_yaml::UniqueList::<registry_platform_yaml::ExternalId>::deserialize(d).map(
        |items| {
            items
                .into_vec()
                .into_iter()
                .map(registry_platform_yaml::ExternalId::into_string)
                .collect()
        },
    )
}

fn connection_keys<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, ConnectionConfig>, D::Error> {
    BTreeMap::<registry_platform_yaml::LocalId, ConnectionConfig>::deserialize(d).map(|map| {
        map.into_iter()
            .map(|(key, value)| (key.into_string(), value))
            .collect()
    })
}

fn event_source_keys<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, crate::event_trigger::EventSourceConfig>, D::Error> {
    BTreeMap::<registry_platform_yaml::LocalId,crate::event_trigger::EventSourceConfig>::deserialize(d).map(|map|map.into_iter().map(|(id,source)|(id.into_string(),source)).collect())
}

pub(crate) fn key_version<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<u32, D::Error> {
    registry_platform_yaml::BoundedU32::<1, { u32::MAX }>::deserialize(d)
        .map(registry_platform_yaml::BoundedU32::get)
}

pub(crate) fn pointer(field: &str) -> String {
    if field.starts_with('/') {
        field.into()
    } else if field.is_empty() {
        String::new()
    } else {
        format!("/{}", field.replace(['.', '['], "/").replace(']', ""))
    }
}

fn stand_in(pointer: &str) -> &'static str {
    if pointer.ends_with("/baseUrl")
        || pointer.ends_with("/tokenEndpoint")
        || pointer.ends_with("/issuer")
        || pointer == "/deployment/authentication/callContext/trustDomain"
    {
        "https://stand-in.invalid"
    } else if pointer == "/deployment/authentication/callContext/jwksSource/type" {
        "static"
    } else if pointer.ends_with("/resource")
        || pointer.ends_with("/exchangeAudience")
        || pointer.ends_with("/bootstrapResource")
    {
        "urn:example:stand-in"
    } else if pointer.ends_with("/namespace") {
        "coordinator_stand_in"
    } else if pointer.ends_with("/auditFile") {
        "/stand-in/audit.jsonl"
    } else if pointer.ends_with("/metricsListener/networkExposure") {
        "private-address"
    } else if pointer.ends_with("/actsAs") {
        "requester"
    } else {
        registry_platform_config::DEFAULT_STAND_IN
    }
}

pub(crate) fn external<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    registry_platform_yaml::ExternalId::deserialize(d)
        .map(registry_platform_yaml::ExternalId::into_string)
}
fn local<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    registry_platform_yaml::LocalId::deserialize(d)
        .map(registry_platform_yaml::LocalId::into_string)
}

#[cfg(feature = "schema")]
fn refuse_null(schema: &mut serde_json::Value) {
    use serde_json::Value;
    match schema {
        Value::Object(object) => {
            if object.get("default") == Some(&Value::Null) {
                object.remove("default");
            }
            if let Some(Value::Array(types)) = object.get_mut("type") {
                types.retain(|kind| kind != "null");
                if let [only] = types.as_slice() {
                    let only = only.clone();
                    object.insert("type".into(), only);
                }
            }
            if let Some(Value::Array(branches)) = object.get_mut("anyOf") {
                branches.retain(|branch| branch.get("type") != Some(&Value::from("null")));
                if let [only] = branches.as_slice() {
                    let only = only.clone();
                    object.remove("anyOf");
                    if let Value::Object(only) = only {
                        object.extend(only);
                    }
                }
            }
            object.values_mut().for_each(refuse_null);
        }
        Value::Array(items) => items.iter_mut().for_each(refuse_null),
        _ => {}
    }
}

fn serialize_database<S: serde::Serializer>(
    database: &PooledDatabaseConfig,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut map = serializer.serialize_map(None)?;
    map.serialize_entry("runtimeUrlRef", &database.runtime_url_ref)?;
    map.serialize_entry("migrationUrlRef", &database.migration_url_ref)?;
    if let Some(reference) = &database.ca_bundle_ref {
        map.serialize_entry("caBundleRef", reference)?;
    }
    if let Some(transport) = &database.transport {
        map.serialize_entry("transport", transport)?;
    }
    if let Some(pool) = &database.pool {
        map.serialize_entry("pool", pool)?;
    }
    map.end()
}

#[cfg(test)]
mod loopback_tests {
    use super::*;

    #[test]
    fn call_context_defers_the_origin_and_source_type_without_skipping_the_provider_check() {
        let example =
            include_str!("../../../products/coordinator/examples/single-flow-runtime.yaml");
        let document = example
            .replace("  file:\n    root: /run/registry-coordinator/secrets\n", "")
            .replace(
                "  authentication:\n",
                "  authentication:
    callContext:
      trustDomain: ${SESSION_ORIGIN}
      jwksSource:
        type: ${CONTEXT_SOURCE}
        documentRef: secret:file/session-public.json
",
            );
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("runtime.yaml");
        std::fs::write(&path, document).unwrap();
        let checked = RuntimeConfig::check_file(&path, false);
        assert!(checked.defers("/deployment/authentication/callContext/trustDomain"));
        assert!(checked.defers("/deployment/authentication/callContext/jwksSource/type"));
        assert!(checked.diagnostics.iter().any(|d| {
            d.path == "/deployment/authentication/callContext/jwksSource/documentRef"
                && d.suggested_action.contains("secretProviders.file.root")
        }));
    }

    #[test]
    fn development_loopback_listener_refuses_a_non_loopback_http_issuer() {
        let example =
            include_str!("../../../products/coordinator/examples/single-flow-runtime.yaml");
        let document = example
            .replace(
                "tlsTermination: operator-controlled-upstream",
                "tlsTermination: development-loopback",
            )
            .replace(
                "        issuer: https://issuer.example.org",
                "        issuer: http://10.0.0.5",
            );
        for posture in [Posture::Production, Posture::Development] {
            let declared = DeclaredPosture {
                posture,
                source: PostureSource::Flag,
            };
            let config = RuntimeConfig::loader_with_posture(declared)
                .parse_str::<RuntimeConfig>(&document, |_| None)
                .unwrap()
                .config;
            let error = config.validate().unwrap_err();
            assert_eq!(
                error.field.as_deref(),
                Some("/deployment/authentication/issuers/main/issuer")
            );
        }
    }

    #[test]
    fn runtime_refuses_the_retired_plaintext_key() {
        let example =
            include_str!("../../../products/coordinator/examples/single-flow-runtime.yaml");
        let canary = "SYNTHETIC_PLAINTEXT_CANARY";
        let document = example.replace(
            "database:\n",
            &format!("database:\n  testOnlyPlaintext: {canary}\n"),
        );
        assert_ne!(document, example);
        let error = RuntimeConfig::loader()
            .parse_str::<RuntimeConfig>(&document, |_| None)
            .unwrap_err();
        assert!(
            !format!("{error:?} {error}").contains(canary),
            "canary leaked in rendered error"
        );
        let diagnostic = error
            .diagnostics()
            .iter()
            .find(|finding| finding.path == "/database/testOnlyPlaintext")
            .expect("retired key diagnostic");
        assert_eq!(diagnostic.code, "config.removed-key");
        assert!(
            diagnostic
                .source
                .as_ref()
                .is_some_and(|source| source.line.is_some() && source.column.is_some()),
            "missing source location"
        );
        assert!(
            diagnostic.suggested_action.contains("database.transport"),
            "missing database.transport guidance"
        );
        assert!(
            !diagnostic.message.contains(canary) && !diagnostic.suggested_action.contains(canary),
            "canary leaked in diagnostic"
        );
    }

    #[test]
    fn production_accepts_a_loopback_http_issuer_with_a_development_loopback_listener() {
        let example =
            include_str!("../../../products/coordinator/examples/single-flow-runtime.yaml");
        let document = example
            .replace(
                "tlsTermination: operator-controlled-upstream",
                "tlsTermination: development-loopback",
            )
            .replace(
                "        issuer: https://issuer.example.org",
                "        issuer: http://127.0.0.1:8080",
            );
        let config = RuntimeConfig::loader()
            .parse_str::<RuntimeConfig>(&document, |_| None)
            .unwrap()
            .config;
        config.validate().unwrap();
    }

    #[test]
    fn checkout_is_opt_in_pinned_and_confined_to_the_simulator() {
        let example =
            include_str!("../../../products/coordinator/examples/payment-collections/runtime.yaml");
        let mut config = RuntimeConfig::loader()
            .parse_str::<RuntimeConfig>(example, |_| None)
            .unwrap()
            .config;
        let digest = config.binding_digest().unwrap();
        let ConnectionConfig::Payments(payment) =
            config.connections.get_mut("licence-fees").unwrap()
        else {
            panic!("payment fixture")
        };
        assert!(payment.checkout_base_url.is_none());
        payment.checkout_base_url = Some(Url::parse("http://127.0.0.1:8099").unwrap());
        assert_ne!(config.binding_digest().unwrap(), digest);
        for bad in [
            "https://other.example.test",
            "http://127.0.0.1/redirect",
            "http://127.0.0.1/?url=other",
        ] {
            let ConnectionConfig::Payments(payment) =
                config.connections.get_mut("licence-fees").unwrap()
            else {
                panic!("payment fixture")
            };
            payment.checkout_base_url = Some(Url::parse(bad).unwrap());
            assert!(config.validate().is_err());
        }
    }

    #[test]
    fn production_accepts_a_loopback_payments_connection() {
        let example =
            include_str!("../../../products/coordinator/examples/payment-collections/runtime.yaml");
        let config = RuntimeConfig::loader()
            .parse_str::<RuntimeConfig>(example, |_| None)
            .unwrap()
            .config;
        let connection = config
            .connections
            .values()
            .find_map(|connection| match connection {
                ConnectionConfig::Payments(payments) => Some(payments),
                _ => None,
            })
            .expect("the example binds payments");
        assert_eq!(connection.base_url.scheme(), "http");
        assert!(crate::outbound::numeric_loopback(&connection.base_url));
        config.validate().unwrap();
    }

    #[test]
    fn loopback_endpoints_are_the_shared_numeric_literals_and_never_names() {
        for loopback in [
            "http://127.0.0.1:8080",
            "http://127.9.9.9:8080",
            "http://[::1]:8080",
            "http://[::ffff:127.0.0.1]:8080",
        ] {
            let url = Url::parse(loopback).unwrap();
            assert!(crate::outbound::numeric_loopback(&url), "{loopback}");
            check_endpoint(&url).unwrap_or_else(|error| panic!("{loopback}: {error}"));
        }
        for other in [
            "http://localhost:8080",
            "http://10.0.0.1:8080",
            "http://[::ffff:10.0.0.1]:8080",
            "http://example.test:8080",
        ] {
            let url = Url::parse(other).unwrap();
            assert!(!crate::outbound::numeric_loopback(&url), "{other}");
            assert!(check_endpoint(&url).is_err(), "{other}: cleartext refused");
        }
    }
}
