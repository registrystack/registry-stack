// SPDX-License-Identifier: Apache-2.0

//! Product-neutral authored configuration shared by MCP gateway runtimes.

use std::{hash::Hash, path::PathBuf, sync::Arc, time::Duration};

use registry_platform_audit::{
    AuditDestination, AuditDestinationError, AuditDestinationKind, MAX_AUDIT_RETAIN_DAYS,
    MIN_AUDIT_ROTATE_BYTES,
};
use registry_platform_config::{
    default_access_token_type, default_scope_claim, deserialize_insecure_http,
    deserialize_jwks_source, deserialize_published_issuer, published_http_issuer_setting,
    AccessTokenType, Admitted, AuditKeyConfig, CallerIssuerCore, CallerIssuerEntry, CallerIssuers,
    ClientActorKinds, ClientRule, ConfigBlockError, DevelopmentClass, DevelopmentOnlyRefused,
    DevelopmentSetting, DevelopmentWitness, FoundSetting, Gated, InsecureHttp, IssuerActorKind,
    JwksSource, OidcIssuerConfig, PostureReport, ScopeClaimName, SecretError,
    SecretProvidersConfig, SecretReference, SecretResolver, SettingOrigin, Stated,
    MAX_OIDC_AUDIENCE_CHARACTERS,
};
use registry_platform_httputil::{loopback::loopback_host, valid_resource_uri, valid_scope_token};
use registry_platform_oidc::{
    fetch_discovery_for_issuer, parse_static_jwks, DeclaredKinds, IssuerEntry, IssuerNetworkPolicy,
    JwksFetcher, JwksFetcherConfig, OidcDiscoveryConfig, OidcError, TokenVerifier,
    TokenVerifierConfig,
};
use registry_platform_yaml::{
    escape_pointer_segment, BoundedU32, BoundedU64, ExternalId, Invalid, LocalId, UniqueList, Url,
};
use serde::{de, Deserialize, Deserializer};

pub use crate::AccessTokenAlgorithm;
use crate::{ResourceServerIssuerOptions, ResourceServerOptions, MCP_PATH};

/// The JSON pointer of the resource-server issuer map in MCP runtime files.
pub const RESOURCE_SERVER_ISSUERS_POINTER: &str = "/resourceServer/issuers";

/// The most items a restrictive client, scope, or algorithm list may hold.
const MAXIMUM_LIST_ITEMS: usize = 128;
/// The longest scope token or resource indicator, in bytes.
const MAXIMUM_TOKEN_BYTES: usize = 512;
/// The longest access-token lifetime the gateway accepts: one day.
const MAXIMUM_TOKEN_LIFETIME_SECONDS: u64 = 86_400;
/// The request body ceiling no runtime may raise past: 1 MiB.
const MAXIMUM_REQUEST_BYTES: u64 = 1024 * 1024;
/// The most requests a rate limit may admit per minute or in one burst.
const MAXIMUM_RATE: u32 = 1_000_000;
/// The largest `audit.rotateBytes` the shared audit writer accepts.
const MAXIMUM_AUDIT_ROTATE_BYTES: u64 = u32::MAX as u64;

/// The operational log level. The vocabulary is closed so configuration
/// cannot turn on debug output or dependency logging.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
}

impl LogLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
        }
    }
}

/// One to 128 distinct external client identifiers for an MCP issuer entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundedClientList(Vec<String>);

impl<'de> Deserialize<'de> for BoundedClientList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let clients: UniqueList<ExternalId> = bounded_restricting_list(deserializer)?;
        Ok(Self(
            clients
                .into_iter()
                .map(|client| client.as_str().to_owned())
                .collect(),
        ))
    }
}

impl ClientRule for BoundedClientList {
    fn admitted(&self) -> Admitted<'_> {
        Admitted::Listed(&self.0)
    }
}

/// One issuer this gateway accepts access tokens from: the shared
/// caller-issuer core with list-only clients, plus the entry's asymmetric
/// algorithms and token lifetime ceiling.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "ResourceServerIssuerConfig"))]
struct RawResourceServerIssuerConfig {
    /// The exact issuer accepted in access-token `iss` claims. An https URL
    /// with no query or fragment. Plain HTTP requires development. Beyond
    /// loopback it also requires `allowInsecureHttp`.
    #[serde(deserialize_with = "deserialize_published_issuer")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend("x-registry-development-only" = ["platform.posture.mcp-http-published-issuer"]))
    )]
    issuer: Url,
    /// The audience every accepted access token must carry in `aud`.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 512)))]
    audience: String,
    /// Where the issuer's signing keys come from. Absent reads the issuer's
    /// OpenID Connect discovery document.
    #[serde(default, deserialize_with = "deserialize_jwks_source")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend("x-registry-development-only" = ["platform.posture.test-issuer"]))
    )]
    jwks_source: JwksSource,
    /// Permit plain HTTP beyond loopback to the configured issuer and to a
    /// JWKS URI declared in configuration. Loopback needs no setting. The
    /// value `true` is a development-only setting: the loader records it, and
    /// production refuses it.
    #[serde(default, deserialize_with = "deserialize_insecure_http")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend("x-registry-development-only" = ["platform.posture.insecure-issuer-http"]))
    )]
    allow_insecure_http: bool,
    /// The access-token type the entry admits. Absent reads `at+jwt`.
    #[serde(default = "default_access_token_type")]
    access_token_type: Stated<AccessTokenType>,
    /// The claim that carries scopes. Absent reads `scope`.
    #[serde(default = "default_scope_claim")]
    scope_claim: Stated<ScopeClaimName>,
    /// The clients whose tokens the entry admits.
    allowed_clients: BoundedClientList,
    /// The kind every token from this issuer is treated as. Absent declares
    /// none.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Stated<IssuerActorKind>",
            skip_serializing_if = "Option::is_none"
        )
    )]
    actor_kind: Option<Stated<IssuerActorKind>>,
    /// The kind tokens from each named client are treated as. Absent declares
    /// none. Not combined with `actorKind`.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Stated<ClientActorKinds>",
            skip_serializing_if = "Option::is_none"
        )
    )]
    client_actor_kinds: Option<Stated<ClientActorKinds>>,
    /// The asymmetric signature algorithms an accepted token from this issuer
    /// may use.
    #[serde(deserialize_with = "bounded_restricting_list")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "UniqueList<schema_impls::AccessTokenAlgorithmSchema>",
            length(min = 1, max = 128)
        )
    )]
    algorithms: UniqueList<AccessTokenAlgorithm>,
    /// The longest lifetime an accepted access token from this issuer may
    /// declare, from its `iat` to its `exp`, in seconds.
    #[serde(default = "default_maximum_token_lifetime")]
    maximum_token_lifetime_seconds: BoundedU64<1, MAXIMUM_TOKEN_LIFETIME_SECONDS>,
}

/// One issuer this gateway accepts access tokens from: the shared
/// caller-issuer core with list-only clients, plus the entry's asymmetric
/// algorithms and token lifetime ceiling.
#[derive(Clone, Debug, Deserialize)]
#[serde(from = "RawResourceServerIssuerConfig")]
pub struct ResourceServerIssuerConfig {
    pub core: CallerIssuerCore<BoundedClientList>,
    pub algorithms: UniqueList<AccessTokenAlgorithm>,
    pub maximum_token_lifetime_seconds: BoundedU64<1, MAXIMUM_TOKEN_LIFETIME_SECONDS>,
}

impl From<RawResourceServerIssuerConfig> for ResourceServerIssuerConfig {
    fn from(raw: RawResourceServerIssuerConfig) -> Self {
        Self {
            core: CallerIssuerCore {
                provider: OidcIssuerConfig {
                    issuer: raw.issuer,
                    audience: raw.audience,
                    jwks_source: raw.jwks_source,
                    allow_insecure_http: raw.allow_insecure_http,
                },
                access_token_type: raw.access_token_type,
                scope_claim: raw.scope_claim,
                allowed_clients: raw.allowed_clients,
                actor_kind: raw.actor_kind,
                client_actor_kinds: raw.client_actor_kinds,
            },
            algorithms: raw.algorithms,
            maximum_token_lifetime_seconds: raw.maximum_token_lifetime_seconds,
        }
    }
}

impl CallerIssuerEntry for ResourceServerIssuerConfig {
    type Clients = BoundedClientList;

    fn core(&self) -> &CallerIssuerCore<BoundedClientList> {
        &self.core
    }
}

impl ResourceServerIssuerConfig {
    /// The verifier profile for this issuer entry: its issuer, audience,
    /// token type set, scope claim, listed clients, algorithms, and lifetime.
    #[must_use]
    pub fn verifier_config(&self) -> TokenVerifierConfig {
        let algorithms = self
            .algorithms
            .iter()
            .map(|algorithm| algorithm.to_jsonwebtoken())
            .collect();
        TokenVerifierConfig::for_caller_issuer(&self.core, algorithms, None)
            .expect("a list-only issuer entry resolves without external clients")
            .with_max_token_lifetime(Some(Duration::from_secs(
                self.maximum_token_lifetime_seconds.get(),
            )))
    }
}

/// The inbound half: how a chat host's access token is verified.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceServerConfig {
    /// This gateway's resource identifier: the exact URL of its MCP endpoint.
    /// An https URL whose path is `/mcp`, with no query or fragment; plain
    /// http is accepted when the process declares development.
    #[cfg_attr(feature = "schema", schemars(extend("x-registry-development-only" = ["platform.posture.mcp-http-resource"])))]
    #[cfg_attr(feature = "schema", schemars(with = "Url"))]
    resource: Gated<PublishedResource>,
    /// The issuers this gateway accepts access tokens from, keyed by an issuer
    /// id the operator chooses. A token is verified only by the entry whose
    /// issuer it names.
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuers"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub issuers: CallerIssuers<ResourceServerIssuerConfig>,
    /// Scopes every accepted token must carry. There is no sentinel for
    /// "any scope": a gateway that acts for a citizen always names the
    /// scope that consent was given for.
    #[serde(deserialize_with = "bounded_restricting_list")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
    pub required_scopes: UniqueList<ScopeToken>,
}

static HTTP_RESOURCE: DevelopmentSetting = DevelopmentSetting {
    code: "platform.posture.mcp-http-resource",
    key: "resource",
    summary: "The protected resource identifier is plain http",
    production: "Use an https resource identifier.",
};

#[derive(Clone, Debug, Deserialize)]
#[serde(transparent)]
struct PublishedResource(Url);

impl DevelopmentClass for PublishedResource {
    const SETTINGS: &'static [&'static DevelopmentSetting] = &[&HTTP_RESOURCE];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        (self.0.to_url().scheme() == "http").then_some(&HTTP_RESOURCE)
    }
}

/// Record each of `settings` the report does not already hold. The loader
/// records most of them while it decodes, with their source positions.
pub fn record_development_settings(report: &mut PostureReport, settings: Vec<FoundSetting>) {
    for found in settings {
        let recorded = report.settings().iter().any(|recorded| {
            recorded.setting.code == found.setting.code && recorded.pointer == found.pointer
        });
        if !recorded {
            report.record(found);
        }
    }
}

/// `settings` as a value-free list for a startup refusal: each code and,
/// when it has one, its pointer.
#[must_use]
pub fn describe_development_settings(settings: &[FoundSetting]) -> String {
    settings
        .iter()
        .map(|found| match &found.pointer {
            Some(pointer) => format!("{} at {pointer}", found.setting.code),
            None => found.setting.code.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// One development-only setting at `pointer`, found in the runtime file.
pub(crate) fn found_at(pointer: String, setting: &'static DevelopmentSetting) -> FoundSetting {
    FoundSetting {
        setting,
        pointer: Some(pointer),
        position: None,
        origin: SettingOrigin::RuntimeFile,
    }
}

/// Why [`ResourceServerConfig::options`] could not be derived.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResourceServerOptionsError {
    #[error(transparent)]
    DevelopmentOnly(#[from] DevelopmentOnlyRefused),
    #[error("{field} cannot be combined with actorKind on the same issuer entry")]
    ActorKindTwice { field: String },
}

/// Why an issuer entry's verifier could not be built at startup. No variant
/// carries resolved secret material.
#[derive(Debug)]
pub enum IssuerBuildError {
    DevelopmentOnly {
        field: String,
        error: DevelopmentOnlyRefused,
    },
    NetworkPolicy {
        field: String,
        error: OidcError,
    },
    /// Discovery, or the startup check of a declared key endpoint, failed.
    /// `refusal` is the issuer network policy's text when the policy refused
    /// the endpoint: it names the endpoint and the remedy, never the address.
    /// Any other failure carries no text, because its description may carry
    /// values.
    Discovery {
        field: String,
        refusal: Option<String>,
    },
    Secret {
        field: String,
        reference: String,
        error: SecretError,
    },
    StaticKeySet {
        field: String,
        error: OidcError,
    },
    ActorKindTwice {
        field: String,
    },
}

impl ResourceServerConfig {
    /// Facts about admission at the inbound MCP resource server.
    pub fn identity_facts(
        &self,
        product: &str,
        issuer: Option<&str>,
    ) -> Result<
        registry_platform_config::identity_facts::IdentityFacts,
        registry_platform_config::identity_authoring::FactsError,
    > {
        registry_platform_config::identity_authoring::inbound_facts(
            product,
            "caller",
            &self.issuers,
            issuer,
            self.required_scopes
                .iter()
                .map(|scope| scope.as_str().to_owned())
                .collect(),
            false,
        )
    }

    pub fn resource_url(
        &self,
        development: Option<&DevelopmentWitness>,
    ) -> Result<&Url, DevelopmentOnlyRefused> {
        self.resource.get(development).map(|value| &value.0)
    }

    /// Every `(issuer_id, client_index, client_id)` admitted across all
    /// configured issuer entries.
    pub fn admitted_clients(&self) -> impl Iterator<Item = (&LocalId, usize, &str)> {
        self.issuers.iter().flat_map(|(id, entry)| {
            let clients: &[String] = match entry.core.allowed_clients.admitted() {
                Admitted::Listed(listed) => listed,
                Admitted::Unrestricted | Admitted::FromPackage | Admitted::FromAccessProfiles => {
                    &[]
                }
            };
            clients
                .iter()
                .enumerate()
                .map(move |(index, client)| (id, index, client.as_str()))
        })
    }

    /// Every development-only setting this block holds, each with its
    /// pointer under `/resourceServer`. A runtime lists them with its other
    /// blocks' settings, records the list when it reads the file, and refuses
    /// to build a production gateway while the list is not empty.
    #[must_use]
    pub fn development_settings(&self) -> Vec<FoundSetting> {
        let mut settings = Vec::new();
        if let Some(setting) = self.resource.development_setting() {
            settings.push(found_at("/resourceServer/resource".to_owned(), setting));
        }
        for (id, entry) in self.issuers.iter() {
            let base = format!(
                "{RESOURCE_SERVER_ISSUERS_POINTER}/{}",
                escape_pointer_segment(id.as_str())
            );
            let provider = &entry.core.provider;
            if provider.issuer.to_url().scheme() == "http" {
                settings.push(found_at(
                    format!("{base}/issuer"),
                    published_http_issuer_setting(),
                ));
            }
            if let Some(setting) = provider.jwks_source.development_setting() {
                settings.push(found_at(format!("{base}/jwksSource"), setting));
            }
            if let Some(setting) = InsecureHttp(provider.allow_insecure_http).development_setting()
            {
                settings.push(found_at(format!("{base}/allowInsecureHttp"), setting));
            }
        }
        settings
    }

    /// The runtime options passed to the product-neutral authenticated edge.
    pub fn options(
        &self,
        development: Option<&DevelopmentWitness>,
        resource_name: impl Into<String>,
        principal_audit_namespace: impl Into<String>,
        client_audit_namespace: impl Into<String>,
    ) -> Result<ResourceServerOptions, ResourceServerOptionsError> {
        let resource = self.resource_url(development)?.as_str().to_owned();
        let mut issuers = Vec::with_capacity(self.issuers.len());
        for (id, entry) in self.issuers.iter() {
            let provider = &entry.core.provider;
            if development.is_none() && provider.issuer.to_url().scheme() == "http" {
                return Err(ResourceServerOptionsError::DevelopmentOnly(
                    DevelopmentOnlyRefused {
                        setting: published_http_issuer_setting(),
                    },
                ));
            }
            if development.is_none() {
                if let Some(setting) = provider.jwks_source.development_setting() {
                    return Err(ResourceServerOptionsError::DevelopmentOnly(
                        DevelopmentOnlyRefused { setting },
                    ));
                }
                if let Some(setting) =
                    InsecureHttp(provider.allow_insecure_http).development_setting()
                {
                    return Err(ResourceServerOptionsError::DevelopmentOnly(
                        DevelopmentOnlyRefused { setting },
                    ));
                }
            }
            let allowed_clients = match entry.core.allowed_clients.admitted() {
                Admitted::Listed(listed) => listed.to_vec(),
                Admitted::Unrestricted | Admitted::FromPackage | Admitted::FromAccessProfiles => {
                    Vec::new()
                }
            };
            let declared_kinds = DeclaredKinds::from_core(&entry.core).map_err(|_| {
                ResourceServerOptionsError::ActorKindTwice {
                    field: format!("resourceServer.issuers.{}.clientActorKinds", id.as_str()),
                }
            })?;
            issuers.push(ResourceServerIssuerOptions {
                id: id.as_str().to_owned(),
                issuer: provider.issuer.as_str().to_owned(),
                audience: provider.audience.clone(),
                allow_insecure_http: provider.allow_insecure_http,
                access_token_type: *entry.core.access_token_type.get(),
                algorithms: entry.algorithms.iter().copied().collect(),
                allowed_clients,
                scope_claim: entry.core.scope_claim.get().as_str().to_owned(),
                maximum_token_lifetime: Duration::from_secs(
                    entry.maximum_token_lifetime_seconds.get(),
                ),
                declared_kinds,
            });
        }
        Ok(ResourceServerOptions {
            resource,
            issuers,
            required_scopes: self
                .required_scopes
                .iter()
                .map(|scope| scope.as_str().to_owned())
                .collect(),
            resource_name: resource_name.into(),
            principal_audit_namespace: principal_audit_namespace.into(),
            client_audit_namespace: client_audit_namespace.into(),
        })
    }

    /// Build the [`IssuerEntry`] list for every configured issuer, loading
    /// each entry's key set from discovery, a JWKS URI, or a secret reference.
    pub async fn build_issuer_entries(
        &self,
        secrets: &SecretResolver,
        development: Option<&DevelopmentWitness>,
    ) -> Result<Vec<IssuerEntry>, IssuerBuildError> {
        let mut entries = Vec::with_capacity(self.issuers.len());
        for (id, entry) in self.issuers.iter() {
            let base = format!("resourceServer.issuers.{}", id.as_str());
            let provider = &entry.core.provider;
            if development.is_none() && provider.issuer.to_url().scheme() == "http" {
                return Err(IssuerBuildError::DevelopmentOnly {
                    field: format!("{base}.issuer"),
                    error: DevelopmentOnlyRefused {
                        setting: published_http_issuer_setting(),
                    },
                });
            }
            if development.is_none() {
                if let Some(setting) = provider.jwks_source.development_setting() {
                    return Err(IssuerBuildError::DevelopmentOnly {
                        field: format!("{base}.jwksSource"),
                        error: DevelopmentOnlyRefused { setting },
                    });
                }
                if let Some(setting) =
                    InsecureHttp(provider.allow_insecure_http).development_setting()
                {
                    return Err(IssuerBuildError::DevelopmentOnly {
                        field: format!("{base}.allowInsecureHttp"),
                        error: DevelopmentOnlyRefused { setting },
                    });
                }
            }
            let declared = DeclaredKinds::from_core(&entry.core).map_err(|_| {
                IssuerBuildError::ActorKindTwice {
                    field: format!("{base}.clientActorKinds"),
                }
            })?;
            IssuerNetworkPolicy::new(provider.issuer.as_str(), provider.allow_insecure_http)
                .map_err(|error| IssuerBuildError::NetworkPolicy {
                    field: format!("{base}.issuer"),
                    error,
                })?;
            let fetcher = match &provider.jwks_source {
                source @ (JwksSource::Uri { .. } | JwksSource::Discovery {}) => {
                    // A declared key endpoint is checked against the issuer
                    // network policy now, as a discovered one is.
                    let field = match source.uri() {
                        Some(_) => format!("{base}.jwksSource.uri"),
                        None => format!("{base}.discovery"),
                    };
                    let (discovery, policy) = fetch_discovery_for_issuer(
                        &OidcDiscoveryConfig {
                            issuer: provider.issuer.to_string(),
                            jwks_uri_override: source.uri().map(ToOwned::to_owned),
                            discovery_timeout: Duration::from_secs(5),
                            max_doc_bytes: 1024 * 1024,
                        },
                        provider.allow_insecure_http,
                    )
                    .await
                    .map_err(|error| IssuerBuildError::Discovery {
                        field,
                        refusal: error.policy_refusal(),
                    })?;
                    JwksFetcher::new_with_fetch_url_policy(
                        discovery.jwks_uri,
                        JwksFetcherConfig::defaults(),
                        policy,
                    )
                }
                JwksSource::Static { document_ref } | JwksSource::TestIssuer { document_ref } => {
                    let field = format!("{base}.jwksSource.documentRef");
                    let secret =
                        secrets
                            .resolve_public_document(document_ref)
                            .map_err(|error| IssuerBuildError::Secret {
                                field: field.clone(),
                                reference: document_ref.clone(),
                                error,
                            })?;
                    let keys = parse_static_jwks(secret.expose_secret()).map_err(|error| {
                        IssuerBuildError::StaticKeySet {
                            field: field.clone(),
                            error,
                        }
                    })?;
                    JwksFetcher::new_static(keys, JwksFetcherConfig::defaults())
                }
            };
            let verifier = TokenVerifier::new(entry.verifier_config(), Arc::new(fetcher));
            entries.push(IssuerEntry::new(id.as_str(), verifier, declared));
        }
        Ok(entries)
    }

    /// Validate the authored resource-server boundary shared by every MCP
    /// runtime. Product runtimes retain ownership of diagnostic wording.
    #[must_use]
    pub fn validate(
        &self,
        allow_http_resource: bool,
        secret_providers: &SecretProvidersConfig,
        development: Option<&DevelopmentWitness>,
    ) -> Vec<ResourceServerConfigError> {
        let mut errors = Vec::new();
        if let Ok(resource) = self.resource_url(development) {
            let resource = resource.to_url();
            if !protected_endpoint(&resource, allow_http_resource) {
                errors.push(ResourceServerConfigError::InsecureResource);
            } else if resource.query().is_some() || resource.fragment().is_some() {
                errors.push(ResourceServerConfigError::InvalidResource);
            }
            if resource.path() != MCP_PATH {
                errors.push(ResourceServerConfigError::ResourceNotMcpEndpoint);
            }
        } else if !allow_http_resource {
            errors.push(ResourceServerConfigError::InsecureResource);
        }

        for (id, entry) in self.issuers.iter() {
            let issuer_id = id.as_str().to_owned();
            let base = format!("resourceServer.issuers.{issuer_id}");
            let provider = &entry.core.provider;
            let issuer = provider.issuer.to_url();
            // A plain http issuer without the development witness is the
            // posture report's finding; beyond loopback without allowInsecureHttp
            // is also refused here when in development.
            if development.is_some() || issuer.scheme() != "http" {
                if !issuer_endpoint(&issuer, provider.allow_insecure_http) {
                    errors.push(ResourceServerConfigError::InsecureIssuer {
                        issuer_id: issuer_id.clone(),
                    });
                } else if issuer.query().is_some() || issuer.fragment().is_some() {
                    errors.push(ResourceServerConfigError::InvalidIssuer {
                        issuer_id: issuer_id.clone(),
                    });
                }
            }
            if provider.audience.is_empty()
                || provider.audience.chars().count() > MAX_OIDC_AUDIENCE_CHARACTERS
                || provider.audience.chars().any(char::is_control)
            {
                errors.push(ResourceServerConfigError::InvalidAudience {
                    issuer_id: issuer_id.clone(),
                });
            }
            if development.is_some() || provider.jwks_source.development_setting().is_none() {
                if let Err(error) = provider.jwks_source.check_with_insecure_http(
                    &format!("{base}.jwksSource"),
                    true,
                    provider.allow_insecure_http,
                ) {
                    errors.push(ResourceServerConfigError::JwksSource(error));
                }
                if let Some(document_ref) = provider.jwks_source.document_ref() {
                    if let Err(error) = secret_providers
                        .check_reference(&format!("{base}.jwksSource.documentRef"), document_ref)
                    {
                        errors.push(ResourceServerConfigError::JwksDocumentReference(error));
                    }
                }
            }
        }
        errors
    }
}

/// A product-neutral authored resource-server refusal. Product formats map
/// these variants to their own stable diagnostic codes and paths.
#[derive(Debug)]
pub enum ResourceServerConfigError {
    InvalidResource,
    ResourceNotMcpEndpoint,
    InsecureResource,
    InvalidIssuer { issuer_id: String },
    InsecureIssuer { issuer_id: String },
    InvalidAudience { issuer_id: String },
    JwksSource(ConfigBlockError),
    JwksDocumentReference(ConfigBlockError),
}

fn protected_endpoint(url: &url::Url, allow_http_resource: bool) -> bool {
    url.host().is_some()
        && (url.scheme() == "https" || allow_http_resource && url.scheme() == "http")
}

fn issuer_endpoint(url: &url::Url, allow_insecure_http: bool) -> bool {
    url.host().is_some()
        && (url.scheme() == "https"
            || url.scheme() == "http" && (allow_insecure_http || is_loopback(url)))
}

fn is_loopback(url: &url::Url) -> bool {
    url.host_str()
        .is_some_and(|host| loopback_host(host).is_some())
}

fn default_maximum_token_lifetime() -> BoundedU64<1, MAXIMUM_TOKEN_LIFETIME_SECONDS> {
    BoundedU64::new(3600).expect("the default token lifetime is within its bounds")
}

/// The gateway's own client identity, used only to exchange a verified
/// inbound token for a delegated registry token.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExchangeConfig {
    /// The authorization server's token endpoint. An https URL with no query
    /// or fragment; plain HTTP is accepted on loopback in both postures.
    pub token_endpoint: Url,
    /// The gateway's client identifier at the authorization server. It may
    /// not also be one of any issuer entry's `allowedClients`.
    pub client_id: ExternalId,
    /// Secret reference to the private JWK the gateway signs its client
    /// assertions with, under a declared provider.
    pub private_key_ref: SecretReference,
    /// The authorization server's issuer identifier, exactly as its metadata
    /// publishes it: the client assertion's sole audience. It has no default.
    pub assertion_audience: ExternalId,
}

/// The audit block every Registry Stack product shares: the hash key, then a
/// `file` (the default) or `stdout` destination, with rotation and retention
/// for a file.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/audit-key"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub key: AuditKeyConfig,
    /// Where audit lines go: `file` or `stdout`.
    #[serde(default)]
    pub destination: AuditDestinationKind,
    /// The absolute path of the active audit file. Required for a `file`
    /// destination, and refused with `stdout`.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "PathBuf", skip_serializing_if = "Option::is_none")
    )]
    pub path: Option<PathBuf>,
    /// Size at which the active file rotates, in bytes, for a `file`
    /// destination. Default: 100 MiB.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "BoundedU64<MIN_AUDIT_ROTATE_BYTES, MAXIMUM_AUDIT_ROTATE_BYTES>",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub rotate_bytes: Option<BoundedU64<MIN_AUDIT_ROTATE_BYTES, MAXIMUM_AUDIT_ROTATE_BYTES>>,
    /// Days a rotated file is kept, for a `file` destination. Default: 90.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "BoundedU32<1, MAX_AUDIT_RETAIN_DAYS>",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub retention_days: Option<BoundedU32<1, MAX_AUDIT_RETAIN_DAYS>>,
}

impl AuditConfig {
    /// The destination the shared audit writer opens.
    pub fn destination(&self) -> Result<AuditDestination, AuditDestinationError> {
        AuditDestination::from_settings(
            self.destination,
            self.path.clone(),
            self.rotate_bytes.map(BoundedU64::get),
            self.retention_days.map(BoundedU32::get),
        )
    }

    /// The development-only setting this block holds, with its pointer under
    /// `/audit`: a hash key a development tool generated.
    #[must_use]
    pub fn development_settings(&self) -> Vec<FoundSetting> {
        self.key
            .hash_key_custody
            .development_setting()
            .map(|setting| found_at("/audit/hashKeyCustody".to_owned(), setting))
            .into_iter()
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Requests admitted per minute, on average.
    pub requests_per_minute: BoundedU32<1, MAXIMUM_RATE>,
    /// Requests admitted at once before the average applies.
    pub burst: BoundedU32<1, MAXIMUM_RATE>,
}

#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LimitsConfig {
    /// Largest request body the MCP endpoint reads, in bytes.
    #[serde(default = "default_maximum_request_bytes")]
    pub maximum_request_bytes: BoundedU64<1, MAXIMUM_REQUEST_BYTES>,
}

impl LimitsConfig {
    /// `maximumRequestBytes` as a length. The bound is 1 MiB, which fits
    /// `usize` on every target the workspace builds for.
    #[must_use]
    pub fn request_bytes(&self) -> usize {
        usize::try_from(self.maximum_request_bytes.get()).expect("the request bound fits usize")
    }
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            maximum_request_bytes: default_maximum_request_bytes(),
        }
    }
}

fn default_maximum_request_bytes() -> BoundedU64<1, MAXIMUM_REQUEST_BYTES> {
    BoundedU64::new(64 * 1024).expect("the default request ceiling is within its bounds")
}

macro_rules! checked_text {
    ($(#[$meta:meta])* $name:ident, $valid:expr, $invalid:expr) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(text: impl Into<String>) -> Result<Self, Invalid> {
                let text = text.into();
                let valid: fn(&str) -> bool = $valid;
                if valid(&text) { Ok(Self(text)) } else { Err($invalid) }
            }

            #[must_use]
            pub fn as_str(&self) -> &str { &self.0 }
        }

        impl std::ops::Deref for $name {
            type Target = str;
            fn deref(&self) -> &str { &self.0 }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::new(text).map_err(Invalid::into_error)
            }
        }
    };
}

checked_text!(
    /// An RFC 6749 scope token: 1 to 512 bytes of printable ASCII other than
    /// space, `"`, and `\`, checked with the platform's own scope grammar.
    ScopeToken,
    |text| text.len() <= MAXIMUM_TOKEN_BYTES && valid_scope_token(text),
    Invalid::expected(
        "an RFC 6749 scope token of 1 to 512 printable ASCII characters, without spaces, quotes, or backslashes",
        "Write the scope as one token, exactly as the authorization server issues it."
    )
);

checked_text!(
    /// An RFC 8707 resource indicator of at most 512 bytes: an absolute URI
    /// without a fragment or user information, checked with the platform's
    /// own resource grammar.
    ResourceUri,
    |text| text.len() <= MAXIMUM_TOKEN_BYTES && valid_resource_uri(text),
    Invalid::expected(
        "an absolute URI of at most 512 characters, without a fragment or user information",
        "Write the registry's token audience as an absolute URI, such as a urn: name or an https URL, without a fragment or credentials."
    )
);

/// Deserialize a restrictive set of 1 to 128 unique items.
pub fn bounded_restricting_list<'de, D, T>(deserializer: D) -> Result<UniqueList<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Eq + Hash,
{
    let list = UniqueList::<T>::deserialize(deserializer)?;
    if list.is_empty() || list.len() > MAXIMUM_LIST_ITEMS {
        return Err(de::Error::invalid_length(list.len(), &"1 to 128 items"));
    }
    Ok(list)
}

#[cfg(feature = "schema")]
mod schema_impls {
    use std::borrow::Cow;

    use registry_platform_yaml::{ExternalId, UniqueList};
    use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};

    use super::{
        AccessTokenAlgorithm, BoundedClientList, RawResourceServerIssuerConfig,
        ResourceServerIssuerConfig, ResourceUri, ScopeToken, MAXIMUM_LIST_ITEMS,
    };

    impl JsonSchema for BoundedClientList {
        fn inline_schema() -> bool {
            true
        }

        fn schema_name() -> Cow<'static, str> {
            Cow::Borrowed("BoundedClientList")
        }

        fn json_schema(generator: &mut SchemaGenerator) -> Schema {
            let mut schema = generator.subschema_for::<UniqueList<ExternalId>>();
            schema.insert("minItems".to_owned(), 1.into());
            schema.insert("maxItems".to_owned(), MAXIMUM_LIST_ITEMS.into());
            schema
        }
    }

    impl JsonSchema for ResourceServerIssuerConfig {
        fn schema_name() -> Cow<'static, str> {
            RawResourceServerIssuerConfig::schema_name()
        }

        fn json_schema(generator: &mut SchemaGenerator) -> Schema {
            RawResourceServerIssuerConfig::json_schema(generator)
        }
    }

    /// The published schema of an accepted-token algorithm. The generated
    /// schema keeps its established member order and description.
    pub(super) struct AccessTokenAlgorithmSchema;

    impl JsonSchema for AccessTokenAlgorithmSchema {
        fn schema_name() -> Cow<'static, str> {
            Cow::Borrowed("AccessTokenAlgorithm")
        }

        fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
            let mut schema = AccessTokenAlgorithm::subset_schema(&[
                AccessTokenAlgorithm::RS256,
                AccessTokenAlgorithm::RS384,
                AccessTokenAlgorithm::ES256,
                AccessTokenAlgorithm::ES384,
                AccessTokenAlgorithm::EdDSA,
            ]);
            schema.insert(
                "description".to_owned(),
                "An asymmetric access-token signature algorithm.".into(),
            );
            schema
        }
    }

    impl JsonSchema for ScopeToken {
        fn schema_name() -> Cow<'static, str> {
            Cow::Borrowed("ScopeToken")
        }

        fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
            json_schema!({
                "type": "string", "minLength": 1, "maxLength": 512,
                "pattern": "^[!#-\\[\\]-~]+$",
                "description": "An RFC 6749 scope token: printable ASCII other than space, `\"`, and `\\`."
            })
        }
    }

    impl JsonSchema for ResourceUri {
        fn schema_name() -> Cow<'static, str> {
            Cow::Borrowed("ResourceUri")
        }

        fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
            json_schema!({
                "type": "string", "minLength": 1, "maxLength": 512,
                "pattern": "^[A-Za-z][A-Za-z0-9+.-]*:(?:[A-Za-z0-9._~:/?\\[\\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*$",
                "description": "An RFC 8707 resource indicator: an absolute URI without a fragment. The reader also refuses user information and a URI it cannot parse."
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use registry_platform_config::{
        DeclaredPosture, EnvironmentSecretProviderConfig, Posture, PostureSource,
        RuntimeConfigLoader, RuntimeEnvelope, SecretProvidersConfig,
    };

    use super::*;

    const TEST_API_VERSION: &str = "id.registrystack.org/formats/platform/edge-test/v1alpha1";
    const TEST_ENVELOPE: RuntimeEnvelope = RuntimeEnvelope {
        api_version: TEST_API_VERSION,
        kind: "EdgeTest",
    };

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Wrapper {
        resource_server: ResourceServerConfig,
    }

    fn load_block(yaml_body: &str, posture: Posture) -> (ResourceServerConfig, Vec<FoundSetting>) {
        let text =
            format!("apiVersion: {TEST_API_VERSION}\nkind: EdgeTest\nresourceServer:\n{yaml_body}");
        let loaded = RuntimeConfigLoader::new(
            TEST_ENVELOPE,
            DeclaredPosture {
                posture,
                source: PostureSource::Flag,
            },
        )
        .parse_str::<Wrapper>(&text, |_| None)
        .unwrap_or_else(|error| panic!("loads: {:?}", error.diagnostics()));
        (
            loaded.config.resource_server,
            loaded.posture.settings().to_vec(),
        )
    }

    fn resource_server_with(resource: &str, issuer: &str, extra: &str) -> ResourceServerConfig {
        let yaml = format!(
            "  resource: {resource}\n  requiredScopes: [address-correction:self]\n  issuers:\n    main:\n      issuer: {issuer}\n      audience: {resource}\n      algorithms: [EdDSA]\n      allowedClients: [chat-host]\n{extra}"
        );
        load_block(&yaml, Posture::Development).0
    }

    fn resource_server() -> ResourceServerConfig {
        resource_server_with(
            "https://gateway.example.test/mcp",
            "https://login.example.test",
            "",
        )
    }

    /// The witness a development process holds, from the loader that issues it.
    fn development_witness() -> DevelopmentWitness {
        RuntimeConfigLoader::new(
            TEST_ENVELOPE,
            DeclaredPosture {
                posture: Posture::Development,
                source: PostureSource::Flag,
            },
        )
        .parse_str::<serde_json::Value>(
            &format!("apiVersion: {TEST_API_VERSION}\nkind: EdgeTest\n"),
            |_| None,
        )
        .expect("a development loader reads the envelope")
        .development
        .expect("a development loader issues the witness")
    }

    fn secret_providers() -> SecretProvidersConfig {
        SecretProvidersConfig {
            environment: Some(EnvironmentSecretProviderConfig {}),
            file: None,
        }
    }

    #[test]
    fn resource_options_preserve_the_authored_identity_and_algorithms() {
        let config = resource_server();
        let options = config
            .options(None, "Address correction", "mcp.principal", "mcp.client")
            .unwrap();
        assert_eq!(options.resource, "https://gateway.example.test/mcp");
        assert_eq!(options.issuers.len(), 1);
        assert_eq!(options.issuers[0].id, "main");
        assert_eq!(options.issuers[0].issuer, "https://login.example.test");
        assert_eq!(
            options.issuers[0].audience,
            "https://gateway.example.test/mcp"
        );
        assert_eq!(
            options.issuers[0].algorithms,
            vec![AccessTokenAlgorithm::EdDSA]
        );
        assert_eq!(options.required_scopes, vec!["address-correction:self"]);
        assert_eq!(options.resource_name, "Address correction");
        options.validate().expect("neutral options validate");
    }

    #[tokio::test]
    async fn issuer_build_carries_the_remedy_when_the_policy_refuses_the_issuer_or_declared_keys() {
        for (issuer, jwks_source, field, endpoint) in [
            (
                "https://169.254.169.254",
                "{type: discovery}",
                "resourceServer.issuers.main.discovery",
                "issuer endpoint",
            ),
            (
                "https://login.example.test",
                "{type: uri, uri: https://169.254.169.254/keys}",
                "resourceServer.issuers.main.jwksSource.uri",
                "configured JWKS endpoint",
            ),
        ] {
            let config = resource_server_with(
                "https://gateway.example.test/mcp",
                issuer,
                &format!("      jwksSource: {jwks_source}\n"),
            );
            let error = config
                .build_issuer_entries(&SecretResolver::disabled(), Some(&development_witness()))
                .await
                .expect_err("the issuer network policy refuses the endpoint");
            let IssuerBuildError::Discovery {
                field: refused_field,
                refusal: Some(refusal),
            } = error
            else {
                panic!("expected a policy refusal, got {error:?}");
            };
            assert_eq!(refused_field, field);
            assert!(
                refusal.contains(&format!(
                    "{endpoint} refused by the issuer network policy: cloud metadata addresses \
                     are never fetched"
                )),
                "{refusal}"
            );
            assert!(!refusal.contains("169.254.169.254"), "{refusal}");
        }
    }

    #[test]
    fn resource_options_refuse_both_actor_kind_and_client_actor_kinds() {
        let config = resource_server_with(
            "https://gateway.example.test/mcp",
            "https://login.example.test",
            "      actorKind: human\n      clientActorKinds:\n        chat-host: human\n",
        );
        let error = config
            .options(None, "Address correction", "mcp.principal", "mcp.client")
            .expect_err("combining actorKind and clientActorKinds must be refused");
        assert!(
            error.to_string().contains("clientActorKinds"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn unrestricted_clients_are_refused_in_the_edge_issuer_entry() {
        let text = format!(
            "apiVersion: {TEST_API_VERSION}\nkind: EdgeTest\nresourceServer:\n  resource: https://gateway.example.test/mcp\n  requiredScopes: [address-correction:self]\n  issuers:\n    main:\n      issuer: https://login.example.test\n      audience: https://gateway.example.test/mcp\n      algorithms: [EdDSA]\n      allowedClients: unrestricted\n"
        );
        assert!(RuntimeConfigLoader::new(
            TEST_ENVELOPE,
            DeclaredPosture {
                posture: Posture::Development,
                source: PostureSource::Flag,
            },
        )
        .parse_str::<Wrapper>(&text, |_| None)
        .is_err());
    }

    #[test]
    fn authored_resource_validation_is_shared_and_development_is_explicit() {
        let config = resource_server_with("http://127.0.0.1:8110/mcp", "http://localhost:8111", "");
        assert!(config
            .validate(false, &secret_providers(), None)
            .iter()
            .any(|error| matches!(error, ResourceServerConfigError::InsecureResource)));

        assert!(config
            .validate(true, &secret_providers(), Some(&development_witness()))
            .is_empty());
    }

    #[test]
    fn unsecured_issuer_transport_admits_only_the_loopback_forms() {
        for host in ["127.0.0.2", "[::1]", "LOCALHOST", "[::ffff:127.0.0.1]"] {
            let config = resource_server_with(
                &format!("http://{host}:8110/mcp"),
                &format!("http://{host}:8111"),
                "",
            );
            assert!(
                config
                    .validate(true, &secret_providers(), Some(&development_witness()))
                    .is_empty(),
                "{host}"
            );
        }
        for host in ["localhost.", "app.localhost", "10.0.0.1"] {
            let config = resource_server_with(
                &format!("http://{host}:8110/mcp"),
                &format!("http://{host}:8111"),
                "",
            );
            let errors = config.validate(true, &secret_providers(), Some(&development_witness()));

            assert!(
                errors.iter().any(|error| matches!(
                    error,
                    ResourceServerConfigError::InsecureIssuer { issuer_id } if issuer_id == "main"
                )),
                "{host}"
            );
        }
    }

    #[test]
    fn authored_resource_validation_reports_the_mcp_path_and_static_secret() {
        let config = resource_server_with(
            "https://gateway.example.test/other",
            "https://login.example.test",
            "      jwksSource:\n        type: static\n        documentRef: secret:file/jwks\n",
        );
        let errors = config.validate(false, &secret_providers(), None);
        assert!(errors
            .iter()
            .any(|error| matches!(error, ResourceServerConfigError::ResourceNotMcpEndpoint)));
        assert!(errors
            .iter()
            .any(|error| matches!(error, ResourceServerConfigError::JwksDocumentReference(_))));
    }

    /// A resource-server block with every development-only value, decoded
    /// while the posture collector runs.
    fn development_block() -> (ResourceServerConfig, Vec<FoundSetting>) {
        load_block(
            "  resource: http://127.0.0.1:8110/mcp\n  requiredScopes: [citizen:self]\n  issuers:\n    main:\n      issuer: http://login.example.test\n      audience: http://127.0.0.1:8110/mcp\n      jwksSource:\n        type: test-issuer\n        documentRef: secret:env/JWKS\n      allowInsecureHttp: true\n      algorithms: [EdDSA]\n      allowedClients: [chat-host]\n",
            Posture::Development,
        )
    }

    #[test]
    fn an_http_issuer_is_unreadable_without_the_witness() {
        let (config, found) = development_block();
        assert!(config.options(None, "Name", "p", "c").is_err());
        assert!(found.iter().any(|found| {
            found.setting.code == "platform.posture.mcp-http-published-issuer"
                && found.pointer.as_deref() == Some("/resourceServer/issuers/main/issuer")
        }));
    }

    #[test]
    fn development_settings_list_every_member_the_decoder_records() {
        let (config, found) = development_block();
        let listed: Vec<(&str, Option<String>)> = config
            .development_settings()
            .into_iter()
            .map(|found| (found.setting.code, found.pointer))
            .collect();
        assert_eq!(
            listed,
            [
                (
                    "platform.posture.mcp-http-resource",
                    Some("/resourceServer/resource".to_owned())
                ),
                (
                    "platform.posture.mcp-http-published-issuer",
                    Some("/resourceServer/issuers/main/issuer".to_owned())
                ),
                (
                    "platform.posture.test-issuer",
                    Some("/resourceServer/issuers/main/jwksSource".to_owned())
                ),
                (
                    "platform.posture.insecure-issuer-http",
                    Some("/resourceServer/issuers/main/allowInsecureHttp".to_owned())
                ),
            ]
        );
        let mut decoded: Vec<(&str, Option<String>)> = found
            .iter()
            .map(|found| (found.setting.code, found.pointer.clone()))
            .collect();
        let mut expected = listed;
        decoded.sort();
        expected.sort();
        assert_eq!(expected, decoded);
        assert!(resource_server().development_settings().is_empty());

        let (audit, found) = registry_platform_config::collect_development_settings(|| {
            serde_json::from_value::<AuditConfig>(serde_json::json!({
                "registry-platform-yaml/shared-block/audit-key": {
                    "hashKeyRef": "secret:env/AUDIT",
                    "hashKeyCustody": "development-generated"
                },
                "destination": "stdout"
            }))
        });
        let audit = audit.expect("the audit block decodes");
        assert_eq!(found.len(), 1);
        let listed: Vec<(&str, Option<String>)> = audit
            .development_settings()
            .into_iter()
            .map(|found| (found.setting.code, found.pointer))
            .collect();
        assert_eq!(
            listed,
            [(
                "platform.posture.generated-audit-key",
                Some("/audit/hashKeyCustody".to_owned())
            )]
        );
    }

    #[test]
    fn loopback_http_issuer_is_only_a_development_setting_not_explicit_production() {
        let text = format!(
            "apiVersion: {TEST_API_VERSION}\nkind: EdgeTest\nresourceServer:\n  resource: http://127.0.0.1:8110/mcp\n  requiredScopes: [citizen:self]\n  issuers:\n    main:\n      issuer: http://127.0.0.1:8111\n      audience: http://127.0.0.1:8110/mcp\n      algorithms: [EdDSA]\n      allowedClients: [chat-host]\n"
        );
        let loaded = RuntimeConfigLoader::new(
            TEST_ENVELOPE,
            DeclaredPosture {
                posture: Posture::Development,
                source: PostureSource::Flag,
            },
        )
        .parse_str::<Wrapper>(&text, |_| None)
        .expect("development decodes loopback http issuer");
        assert!(loaded.posture.settings().iter().any(|found| {
            found.setting.code == "platform.posture.mcp-http-published-issuer"
                && found.pointer.as_deref() == Some("/resourceServer/issuers/main/issuer")
        }));
        assert!(
            !loaded
                .posture
                .explicit_settings()
                .iter()
                .any(|found| found.setting.code == "platform.posture.issuer-loopback-plaintext"),
            "unexpected explicit production settings: {:?}",
            loaded.posture.explicit_settings()
        );
    }

    #[test]
    fn env_substituted_http_issuer_records_posture_on_malformed_file() {
        let text = format!(
            "apiVersion: {TEST_API_VERSION}\nkind: EdgeTest\nresourceServer:\n  resource: https://gateway.example.test/mcp\n  requiredScopes: [citizen:self]\n  issuers:\n    main:\n      issuer: ${{ISSUER_URL}}\n      audience: https://gateway.example.test/mcp\n      algorithms: []\n      allowedClients: [chat-host]\n"
        );
        let error = RuntimeConfigLoader::new(
            TEST_ENVELOPE,
            DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Flag,
            },
        )
        .parse_str::<Wrapper>(&text, |name| {
            (name == "ISSUER_URL").then(|| "http://127.0.0.1:8111".to_owned())
        })
        .expect_err("malformed file with substituted http issuer is refused");
        assert!(
            error.diagnostics().iter().any(|diagnostic| {
                diagnostic.code == "platform.posture.mcp-http-published-issuer"
                    && diagnostic.path == "/resourceServer/issuers/main/issuer"
            }),
            "missing http issuer diagnostic: {:?}",
            error.diagnostics()
        );
    }

    #[test]
    fn empty_or_control_character_allowed_clients_are_refused() {
        for client in ["\"\"", "\"bad\\tclient\"", "\"bad\\nclient\""] {
            let text = format!(
                "apiVersion: {TEST_API_VERSION}\nkind: EdgeTest\nresourceServer:\n  resource: https://gateway.example.test/mcp\n  requiredScopes: [address-correction:self]\n  issuers:\n    main:\n      issuer: https://login.example.test\n      audience: https://gateway.example.test/mcp\n      algorithms: [EdDSA]\n      allowedClients: [{client}]\n"
            );
            assert!(
                RuntimeConfigLoader::new(
                    TEST_ENVELOPE,
                    DeclaredPosture {
                        posture: Posture::Production,
                        source: PostureSource::Flag,
                    },
                )
                .parse_str::<Wrapper>(&text, |_| None)
                .is_err(),
                "accepted invalid client {client}"
            );
        }
    }

    #[test]
    fn exchange_credentials_decode_without_a_product_runtime() {
        let exchange: ExchangeConfig = serde_json::from_value(serde_json::json!({
            "tokenEndpoint": "https://login.example.test/token",
            "clientId": "gateway-client",
            "privateKeyRef": "secret:env/GATEWAY_PRIVATE_KEY",
            "assertionAudience": "token-service"
        }))
        .expect("neutral exchange decodes");
        assert_eq!(exchange.client_id.as_str(), "gateway-client");
        assert_eq!(
            exchange.private_key_ref.as_str(),
            "secret:env/GATEWAY_PRIVATE_KEY"
        );
    }

    /// The client assertion audience is the authorization server's issuer
    /// identifier and has no default.
    #[test]
    fn exchange_credentials_without_an_assertion_audience_are_refused() {
        let error = serde_json::from_value::<ExchangeConfig>(serde_json::json!({
            "tokenEndpoint": "https://login.example.test/token",
            "clientId": "gateway-client",
            "privateKeyRef": "secret:env/GATEWAY_PRIVATE_KEY"
        }))
        .expect_err("an exchange without an assertion audience was accepted");
        assert!(error.to_string().contains("`assertionAudience`"), "{error}");
    }
}
