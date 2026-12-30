// SPDX-License-Identifier: Apache-2.0
//! Offline-checked bindings for one independently operated MCP resource server.
use registry_breg_mcp::config::{RegistryConfig, ServiceConfig};
use registry_mcp_edge::config::{
    record_development_settings, AuditConfig, ExchangeConfig, LimitsConfig, LogLevel,
    RateLimitConfig, ResourceServerConfig, ResourceServerConfigError, ResourceUri, ScopeToken,
    RESOURCE_SERVER_ISSUERS_POINTER,
};
use registry_mcp_edge::ResourceServerOptions;
use registry_platform_config::{
    ConfigBlockErrorKind, DeclaredPosture, DevelopmentWitness, FoundSetting, LoadedRuntimeConfig,
    Posture, PostureSource, PrivateListenerConfig, RemovedKey, RuntimeConfigLoader,
    RuntimeEnvelope, SecretProvidersConfig, SecretReference, TlsTermination,
    MAX_OIDC_AUDIENCE_CHARACTERS,
};
use registry_platform_httputil::loopback::loopback_host;
use registry_platform_yaml::{
    escape_pointer_segment, Diagnostic, Digest, LocalId, Report, RetiredApiVersion, UniqueList, Url,
};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

pub const API_VERSION: &str = "id.registrystack.org/formats/platform/mcp-runtime/v1alpha1";
pub const KIND: &str = "PlatformMcpRuntimeConfig";

/// The one remedy for a refused resource-server issuer.
pub const ISSUER_REMEDY: &str = "Write an https issuer URL. For plain http, start with `rstack dev` or declare development with REGISTRY_STACK_POSTURE=development or --posture development; beyond loopback, also set resourceServer.issuers.ISSUER_ID.allowInsecureHttp: true.";

#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeConfig {
    pub api_version: String,
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 256)))]
    pub name: String,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(default))]
    pub log_level: LogLevel,
    pub listener: PrivateListenerConfig,
    pub secret_providers: SecretProvidersConfig,
    pub resource_server: ResourceServerConfig,
    pub audit: AuditConfig,
    pub rate_limits: RateLimits,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(default))]
    pub limits: LimitsConfig,
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 32)))]
    pub bindings: Vec<Binding>,
}
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimits {
    pub per_principal: RateLimitConfig,
    pub per_client: RateLimitConfig,
}
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Binding {
    pub name: LocalId,
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
    pub tools: UniqueList<String>,
    pub provider: ProviderConfig,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum ProviderConfig {
    /// Citizen-facing Base Registry Engine capabilities, delegated per call.
    Breg {
        registry: RegistryConfig,
        exchange: ExchangeConfig,
        service: ServiceConfig,
    },
    /// Assigned-task reads under the backend's explicitly opted-in delegated-reader policy.
    Casework {
        authority: CaseworkAuthority,
        #[serde(rename = "baseUrl")]
        base_url: Url,
        #[serde(rename = "readerPolicy")]
        reader_policy: LocalId,
        #[serde(rename = "sourceProfile")]
        #[serde(default)]
        source_profile: Option<LocalId>,
        #[serde(rename = "pageSize", default = "default_casework_page_size")]
        #[cfg_attr(feature = "schema", schemars(default = "default_casework_page_size"))]
        #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 100)))]
        page_size: usize,
        authorization: DelegationConfig,
    },
    /// Non-personal reads from a separately operated Adapter deployment.
    Adapter {
        #[serde(rename = "baseUrl")]
        base_url: Url,
        #[serde(rename = "contractFile")]
        #[cfg_attr(feature = "schema", schemars(with = "String"))]
        contract_file: PathBuf,
        #[serde(rename = "contractDigest")]
        contract_digest: Digest,
        #[serde(rename = "dataClass")]
        data_class: AdapterDataClass,
        #[cfg_attr(
            feature = "schema",
            schemars(
                length(min = 1, max = 512),
                extend("pattern" = "^[^\\u0000-\\u001F\\u007F-\\u009F]+$")
            )
        )]
        audience: String,
        #[serde(rename = "machineTokenRef")]
        machine_token_ref: SecretReference,
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
        operations: std::collections::BTreeMap<String, crate::adapter::AdapterToolBinding>,
    },
}
registry_platform_yaml::tagged_union!(ProviderConfig);

const fn default_casework_page_size() -> usize {
    25
}

/// This selector declares the intended backend contract; Casework independently
/// admits the trusted gateway and enforces current task and source authority.
#[derive(Clone, Copy, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum CaseworkAuthority {
    DelegatedStaffRead,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum AdapterDataClass {
    NonPersonal,
}
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DelegationConfig {
    pub exchange: ExchangeConfig,
    pub audience: ResourceUri,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub scopes: UniqueList<ScopeToken>,
}

/// The apiVersion of a runtime file written for `breg-mcp`, the program this
/// one replaces, refused with the members the file has to change.
const RETIRED_API_VERSIONS: &[RetiredApiVersion<'static>] = &[RetiredApiVersion {
    api_version: "id.registrystack.org/formats/breg/mcp-runtime/v1alpha1",
    replacement: "Write apiVersion id.registrystack.org/formats/platform/mcp-runtime/v1alpha1 and \
                  kind PlatformMcpRuntimeConfig, add the display name of the gateway as name, move \
                  registry, exchange and service under provider of one entry of bindings, with \
                  the entry's name, its tools and provider.type breg, and rename \
                  rateLimits.perCitizen to rateLimits.perPrincipal.",
}];

const REMOVED_KEYS: &[RemovedKey] = &[
    RemovedKey {
        path: "rateLimits.perCitizen",
        replacement: "Rename rateLimits.perCitizen to rateLimits.perPrincipal.",
    },
    RemovedKey {
        path: "resourceServer.issuer",
        replacement: "Move issuer under resourceServer.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "resourceServer.jwksSource",
        replacement: "Move jwksSource under resourceServer.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "resourceServer.allowInsecureHttp",
        replacement: "Move allowInsecureHttp under resourceServer.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "resourceServer.algorithms",
        replacement: "Move algorithms under resourceServer.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "resourceServer.allowedClients",
        replacement: "Move allowedClients under resourceServer.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "resourceServer.scopeClaim",
        replacement: "Move scopeClaim under resourceServer.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "resourceServer.maximumTokenLifetimeSeconds",
        replacement: "Move maximumTokenLifetimeSeconds under resourceServer.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "resourceServer.issuers.*.maxTokenLifetimeSeconds",
        replacement: "Rename resourceServer.issuers.ISSUER_ID.maxTokenLifetimeSeconds to resourceServer.issuers.ISSUER_ID.maximumTokenLifetimeSeconds.",
    },
    RemovedKey {
        path: "resourceServer.issuers.*.jwksSource.kind",
        replacement: "Rename resourceServer.issuers.ISSUER_ID.jwksSource.kind to resourceServer.issuers.ISSUER_ID.jwksSource.type.",
    },
];

#[derive(Debug)]
pub struct RuntimeLoadError {
    pub message: String,
    pub unavailable: bool,
}

impl RuntimeConfig {
    pub const fn loader(declared: DeclaredPosture) -> RuntimeConfigLoader {
        RuntimeConfigLoader::new(
            RuntimeEnvelope {
                api_version: API_VERSION,
                kind: KIND,
            },
            declared,
        )
        .removed_keys(REMOVED_KEYS)
        .retired_api_versions(RETIRED_API_VERSIONS)
    }
    pub fn load(path: &Path) -> Result<Self, String> {
        Self::load_with_posture(path, default_posture()).map(|loaded| loaded.config)
    }
    pub fn load_with_posture(
        path: &Path,
        declared: DeclaredPosture,
    ) -> Result<LoadedRuntimeConfig<Self>, String> {
        Self::load_reporting(path, path, declared).map_err(|error| error.message)
    }

    /// Load the resolved runtime file and report failures using the supplied path.
    pub fn load_reporting(
        path: &Path,
        given: &Path,
        declared: DeclaredPosture,
    ) -> Result<LoadedRuntimeConfig<Self>, RuntimeLoadError> {
        let (checked, mut report) = read_runtime(path, true, declared);
        if report.has_errors() || checked.loaded.is_none() {
            crate::check::restore_diagnostic_path(report.diagnostics_mut(), path, given);
            return Err(RuntimeLoadError {
                message: report.render_human(),
                unavailable: checked.unavailable,
            });
        }
        let loaded = checked.loaded.expect("the runtime file loaded");
        loaded
            .posture
            .decide(given)
            .map_err(|error| RuntimeLoadError {
                message: error.to_string(),
                unavailable: false,
            })?;
        Ok(loaded)
    }
    pub fn check(path: &Path, environment: bool) -> Report {
        Self::check_status(path, environment).0
    }
    pub fn check_status(path: &Path, environment: bool) -> (Report, bool) {
        Self::check_status_with_posture(path, environment, default_posture())
    }
    pub fn check_status_with_posture(
        path: &Path,
        environment: bool,
        declared: DeclaredPosture,
    ) -> (Report, bool) {
        let (report, unavailable, _) = Self::check_with_settings(path, environment, declared);
        (report, unavailable)
    }

    /// [`Self::check_status_with_posture`], with the explicit production
    /// settings the file states, which `check` reports beside its diagnostics.
    pub fn check_with_settings(
        path: &Path,
        environment: bool,
        declared: DeclaredPosture,
    ) -> (
        Report,
        bool,
        Vec<registry_platform_config::FoundExplicitSetting>,
    ) {
        let (checked, report) = read_runtime(path, environment, declared);
        let settings = checked
            .loaded
            .as_ref()
            .map(|loaded| loaded.posture.explicit_settings().to_vec())
            .unwrap_or_default();
        (report, checked.unavailable, settings)
    }
    pub fn validate(
        &self,
        declared: DeclaredPosture,
        development: Option<&DevelopmentWitness>,
    ) -> Result<(), Report> {
        let findings = self.findings_inner(declared, development, true);
        if findings.is_empty() {
            Ok(())
        } else {
            Err(Report::new(findings))
        }
    }
    pub fn loopback_listener(&self) -> bool {
        matches!(
            self.listener.tls_termination,
            TlsTermination::DevelopmentLoopback | TlsTermination::LoopbackPlaintext
        )
    }
    pub fn resource_options(
        &self,
        development: Option<&DevelopmentWitness>,
    ) -> Result<ResourceServerOptions, registry_mcp_edge::config::ResourceServerOptionsError> {
        self.resource_server
            .options(development, &self.name, "mcp.principal", "mcp.client")
    }
    /// Every development-only setting in the file, each with its pointer.
    /// The reader records them, and a production gateway refuses to build
    /// while the list is not empty.
    #[must_use]
    pub fn development_settings(&self) -> Vec<FoundSetting> {
        let mut settings = self.resource_server.development_settings();
        settings.extend(self.audit.development_settings());
        for (index, binding) in self.bindings.iter().enumerate() {
            if let ProviderConfig::Breg { service, .. } = &binding.provider {
                settings.extend(
                    service.development_settings(&format!("/bindings/{index}/provider/service")),
                );
            }
        }
        settings
    }

    fn findings_inner(
        &self,
        declared: DeclaredPosture,
        development: Option<&DevelopmentWitness>,
        include_issuer_set: bool,
    ) -> Vec<Diagnostic> {
        let mut result = Vec::new();
        if include_issuer_set {
            result.extend(
                self.resource_server
                    .issuers
                    .check(RESOURCE_SERVER_ISSUERS_POINTER),
            );
        }
        let mut reject = |code: &str, location: &str, message: &str, action: &str| {
            result.push(Diagnostic::error(
                format!("platform.mcp-runtime.{code}"),
                location,
                message,
                action,
            ))
        };
        if self.name.trim().is_empty()
            || self.name.chars().count() > 256
            || self.name.chars().any(char::is_control)
        {
            reject(
                "name-invalid",
                "/name",
                "The gateway name is invalid.",
                "Write a non-blank display name of at most 256 characters.",
            );
        }
        if !self.listener.is_valid() {
            reject(
                "listener-invalid",
                "/listener",
                "The listener does not meet its private network boundary.",
                "Bind to an allowed private or development loopback address.",
            );
        }
        if self.secret_providers.check().is_err()
            || self.audit.key.check(&self.secret_providers).is_err()
        {
            reject(
                "audit-invalid",
                "/audit",
                "The declared audit secret providers or hash key reference are invalid.",
                "Declare and enable the hash key's secret provider.",
            );
        }
        if let Err(error) = self.audit.destination() {
            reject(
                "audit-invalid",
                &error.pointer(),
                &error.to_string(),
                error.suggested_action(),
            );
        }
        let resource = self.resource_server.resource_url(development).ok();
        if self
            .resource_options(development)
            .is_ok_and(|options| options.validate_with_posture(Posture::Development).is_err())
        {
            reject(
                "resource-server-invalid",
                "/resourceServer",
                "The resource-server settings are invalid.",
                "Use a valid MCP resource, issuer, asymmetric algorithms, clients and scopes.",
            );
        }
        let resource_errors =
            self.resource_server
                .validate(true, &self.secret_providers, development);
        for error in &resource_errors {
            match error {
                ResourceServerConfigError::InsecureResource => {
                    reject(
                        "insecure-resource-server",
                        "/resourceServer",
                        "Production resource-server URLs must protect credentials.",
                        "Write an https URL without credentials or a plain http loopback URL. For plain http beyond loopback, set resourceServer.issuers.ISSUER_ID.allowInsecureHttp: true and start with rstack dev, or declare development with REGISTRY_STACK_POSTURE=development or --posture development.",
                    );
                }
                ResourceServerConfigError::InvalidIssuer { issuer_id } => {
                    reject(
                        "resource-server-invalid",
                        &format!(
                            "{RESOURCE_SERVER_ISSUERS_POINTER}/{}/issuer",
                            escape_pointer_segment(issuer_id)
                        ),
                        "The issuer URL carries a query or a fragment.",
                        "Remove the query and the fragment from the issuer URL.",
                    );
                }
                ResourceServerConfigError::InsecureIssuer { issuer_id } => {
                    reject(
                        "insecure-resource-server",
                        &format!(
                            "{RESOURCE_SERVER_ISSUERS_POINTER}/{}/issuer",
                            escape_pointer_segment(issuer_id)
                        ),
                        "The issuer uses plain http beyond loopback without allowInsecureHttp.",
                        ISSUER_REMEDY,
                    );
                }
                ResourceServerConfigError::InvalidAudience { issuer_id } => {
                    reject(
                        "resource-server-invalid",
                        &format!(
                            "{RESOURCE_SERVER_ISSUERS_POINTER}/{}/audience",
                            escape_pointer_segment(issuer_id)
                        ),
                        "The issuer audience is invalid.",
                        "Write a non-empty audience of at most 512 characters without control characters.",
                    );
                }
                ResourceServerConfigError::JwksSource(block_error)
                    if block_error.kind() == ConfigBlockErrorKind::InvalidUri =>
                {
                    reject(
                        "jwks-source-invalid",
                        &pointer_of(block_error.field()),
                        &block_error.to_string(),
                        "Write an https URL without credentials or a plain http loopback URL. For plain http beyond loopback, set resourceServer.issuers.ISSUER_ID.allowInsecureHttp: true and start with rstack dev, or declare development with REGISTRY_STACK_POSTURE=development or --posture development.",
                    );
                }
                ResourceServerConfigError::JwksSource(block_error)
                | ResourceServerConfigError::JwksDocumentReference(block_error) => {
                    reject(
                        "jwks-source-invalid",
                        &pointer_of(block_error.field()),
                        "The JWKS source is invalid.",
                        "Use a permitted HTTPS source or a declared static document reference.",
                    );
                }
                ResourceServerConfigError::InvalidResource
                | ResourceServerConfigError::ResourceNotMcpEndpoint => {}
            }
        }
        let protected_endpoint = |url: url::Url| {
            registry_platform_httputil::client::ServiceBaseUrl::new(url.clone()).is_ok()
                && (url.scheme() == "https" || (url.scheme() == "http" && is_loopback(&url)))
        };
        if self
            .bindings
            .iter()
            .any(|binding| matches!(&binding.provider, ProviderConfig::Breg { .. }))
            && self
                .bindings
                .iter()
                .any(|binding| matches!(&binding.provider, ProviderConfig::Casework { .. }))
        {
            reject("mixed-personas", "/bindings", "Citizen and staff providers cannot share one inbound MCP resource.", "Deploy separate citizen and staff configurations with distinct resources, clients, scopes and credentials.");
        }
        let mut names = BTreeSet::new();
        let mut tools = BTreeSet::new();
        if self.bindings.is_empty() || self.bindings.len() > 32 {
            reject(
                "binding-count",
                "/bindings",
                "Configure between one and 32 bindings.",
                "Keep a bounded list of explicit provider bindings.",
            );
        }
        for (index, binding) in self.bindings.iter().enumerate() {
            let pointer = format!("/bindings/{index}");
            if !names.insert(binding.name.as_str())
                || binding.tools.is_empty()
                || binding.tools.len() > 128
                || binding.tools.iter().any(|name| {
                    registry_mcp_edge::ResolvedTool::new(name, "config", "config", "1").is_err()
                })
                || binding
                    .tools
                    .iter()
                    .any(|name| !tools.insert(name.as_str()))
            {
                reject(
                    "tool-ceiling-invalid",
                    &pointer,
                    "Binding names and public tools must be unique and non-empty.",
                    "Remove duplicates and explicitly name every public tool.",
                );
            }
            match &binding.provider {
                ProviderConfig::Breg {
                    registry,
                    exchange,
                    service,
                } => {
                    let provider = format!("{pointer}/provider");
                    if resource
                        .is_some_and(|resource| registry.audience.as_str() == resource.as_str())
                    {
                        reject(
                            "downstream-audience-reused",
                            &format!("{provider}/registry/audience"),
                            "The BReg audience reuses the inbound MCP resource identifier.",
                            "Configure the distinct downstream audience admitted by BReg.",
                        );
                    }
                    if !service.review_base_url_is_origin() {
                        reject(
                            "breg-review-origin-invalid",
                            &format!("{provider}/service/reviewBaseUrl"),
                            "The BReg review origin is invalid.",
                            "Use an HTTPS review origin with no path, query or fragment.",
                        );
                    }
                    if self
                        .resource_server
                        .admitted_clients()
                        .any(|(_, _, client)| client == exchange.client_id.as_str())
                    {
                        reject(
                            "exchange-client-reused",
                            &format!("{provider}/exchange/clientId"),
                            "The BReg exchange client is also admitted as an inbound MCP client.",
                            "Configure a distinct client identity for the downstream token exchange.",
                        );
                    }
                    if !protected_endpoint(exchange.token_endpoint.to_url()) {
                        reject(
                            "exchange-url-invalid",
                            &format!("{provider}/exchange/tokenEndpoint"),
                            "The BReg exchange endpoint is outside the configured network boundary.",
                            "Use HTTPS or a plain HTTP loopback URL.",
                        );
                    }
                    if self
                        .secret_providers
                        .check_reference("privateKeyRef", exchange.private_key_ref.as_str())
                        .is_err()
                    {
                        reject(
                            "exchange-secret-provider-undeclared",
                            &format!("{provider}/exchange/privateKeyRef"),
                            "The BReg exchange-key secret provider is not declared.",
                            "Declare the environment or file provider used by privateKeyRef.",
                        );
                    }
                    if !protected_endpoint(registry.base_url.to_url()) {
                        reject(
                            "provider-url-invalid",
                            &format!("{provider}/registry/baseUrl"),
                            "The BReg service URL is outside the configured network boundary.",
                            "Use HTTPS or a plain HTTP loopback URL.",
                        );
                    }
                    for (tool_index, name) in binding.tools.iter().enumerate() {
                        if !registry_breg_mcp::BREG_TOOL_NAMES.contains(&name.as_str()) {
                            reject(
                                "provider-tool-unsupported",
                                &format!("{pointer}/tools/{tool_index}"),
                                "The BReg provider does not support this public tool.",
                                "Remove the tool or bind it to a provider that implements it.",
                            );
                        }
                    }
                }
                ProviderConfig::Casework {
                    authority: CaseworkAuthority::DelegatedStaffRead,
                    base_url,
                    reader_policy: _,
                    source_profile: _,
                    page_size,
                    authorization,
                } => {
                    let provider = format!("{pointer}/provider");
                    let exchange = &authorization.exchange;
                    if self
                        .resource_server
                        .admitted_clients()
                        .any(|(_, _, client)| client == exchange.client_id.as_str())
                    {
                        reject(
                            "exchange-client-reused",
                            &format!("{provider}/authorization/exchange/clientId"),
                            "The Casework exchange client is also admitted as an inbound MCP client.",
                            "Configure a distinct client identity for the downstream token exchange.",
                        );
                    }
                    if !protected_endpoint(exchange.token_endpoint.to_url()) {
                        reject(
                            "exchange-url-invalid",
                            &format!("{provider}/authorization/exchange/tokenEndpoint"),
                            "The Casework exchange endpoint is outside the configured network boundary.",
                            "Use HTTPS or a plain HTTP loopback URL.",
                        );
                    }
                    if self
                        .secret_providers
                        .check_reference("privateKeyRef", exchange.private_key_ref.as_str())
                        .is_err()
                    {
                        reject(
                            "exchange-secret-provider-undeclared",
                            &format!("{provider}/authorization/exchange/privateKeyRef"),
                            "The Casework exchange-key secret provider is not declared.",
                            "Declare the environment or file provider used by privateKeyRef.",
                        );
                    }
                    if resource.is_some_and(|resource| {
                        authorization.audience.as_str() == resource.as_str()
                    }) {
                        reject(
                            "downstream-audience-reused",
                            &format!("{provider}/authorization/audience"),
                            "The Casework audience reuses the inbound MCP resource identifier.",
                            "Configure the distinct downstream audience admitted by Casework.",
                        );
                    }
                    if authorization.scopes.is_empty() {
                        reject(
                            "downstream-scopes-empty",
                            &format!("{provider}/authorization/scopes"),
                            "The Casework downstream scope set is empty.",
                            "Configure the least-privileged delegated-reader scopes required by Casework.",
                        );
                    }
                    if !protected_endpoint(base_url.to_url()) {
                        reject(
                            "provider-url-invalid",
                            &format!("{provider}/baseUrl"),
                            "The Casework service URL is outside the configured network boundary.",
                            "Use HTTPS or a plain HTTP loopback URL.",
                        );
                    }
                    if !(1..=100).contains(page_size) {
                        reject(
                            "casework-page-size-invalid",
                            &format!("{provider}/pageSize"),
                            "The Casework page size is outside its supported bounds.",
                            "Configure pageSize between 1 and 100.",
                        );
                    }
                    for (tool_index, name) in binding.tools.iter().enumerate() {
                        if !crate::casework::TOOL_NAMES.contains(&name.as_str()) {
                            reject(
                                "provider-tool-unsupported",
                                &format!("{pointer}/tools/{tool_index}"),
                                "The Casework provider does not support this public tool.",
                                "Remove the tool or bind it to a provider that implements it.",
                            );
                        }
                    }
                }
                ProviderConfig::Adapter {
                    base_url,
                    contract_file,
                    contract_digest,
                    machine_token_ref,
                    operations,
                    audience,
                    ..
                } => {
                    let provider = format!("{pointer}/provider");
                    if crate::adapter::adapter_destination(base_url.to_url()).is_err() {
                        reject(
                            "adapter-url-invalid",
                            &format!("{provider}/baseUrl"),
                            "The Adapter base URL is outside the configured network boundary.",
                            "Use HTTPS or a plain HTTP loopback URL.",
                        );
                    }
                    if !contract_file.is_absolute() {
                        reject(
                            "adapter-path-invalid",
                            &format!("{provider}/contractFile"),
                            "The Adapter effective-contract file path is not absolute.",
                            "Write the absolute path of the reviewed effective-contract export.",
                        );
                    }
                    if !valid_digest(contract_digest) {
                        reject(
                            "adapter-digest-invalid", &format!("{provider}/contractDigest"),
                            "The Adapter contract digest is not a SHA-256 digest.",
                            "Write sha256: followed by the 64 lowercase hexadecimal digits from the reviewed export.",
                        );
                    }
                    if self
                        .secret_providers
                        .check_reference("machineTokenRef", machine_token_ref.as_str())
                        .is_err()
                    {
                        reject(
                            "adapter-secret-provider-undeclared",
                            &format!("{provider}/machineTokenRef"),
                            "The Adapter machine-token secret provider is not declared.",
                            "Declare the environment or file provider used by machineTokenRef.",
                        );
                    }
                    if !valid_adapter_audience(audience) {
                        reject(
                            "adapter-audience-invalid", &format!("{provider}/audience"),
                            "The Adapter audience is invalid.",
                            "Use the exact non-empty Adapter OIDC audience of at most 512 characters, without control characters.",
                        );
                    }
                    if resource.is_some_and(|resource| audience.as_str() == resource.as_str()) {
                        reject(
                            "adapter-audience-reused", &format!("{provider}/audience"),
                            "The Adapter audience reuses the inbound MCP resource identifier.",
                            "Configure the distinct audience stated by the Adapter effective contract.",
                        );
                    }
                    if binding
                        .tools
                        .iter()
                        .any(|name| !operations.contains_key(name))
                        || operations.len() != binding.tools.len()
                    {
                        reject(
                            "adapter-tool-ceiling-mismatch", &format!("{provider}/operations"),
                            "The Adapter operation map does not exactly cover the binding's public tools.",
                            "Map each configured public tool exactly once and remove every unlisted mapping.",
                        );
                    }
                    if contract_file.is_absolute() && valid_digest(contract_digest) {
                        match crate::adapter::AdapterContract::load_bound_checked(
                            contract_file, contract_digest,
                            declared,
                            &operations.values().map(|binding| binding.operation.clone()).collect(),
                        ) {
                            Ok(contract)
                                if contract
                                    .validate_binding(operations, audience.as_str())
                                    .is_ok() => {}
                            Ok(_) => reject(
                                "adapter-binding-mismatch", &provider,
                                "The Adapter audience or operation mapping does not match the pinned effective contract.",
                                "Use the audience and served operation identifiers from the exact reviewed export.",
                            ),
                            Err(crate::adapter::AdapterContractLoadError::Unreadable) => reject(
                                "adapter-contract-unreadable", &format!("{provider}/contractFile"),
                                "The Adapter effective-contract file could not be read.",
                                "Check the absolute file path, readability and bounded file size.",
                            ),
                            Err(crate::adapter::AdapterContractLoadError::Malformed) => reject(
                                "adapter-contract-invalid", &format!("{provider}/contractFile"),
                                "The Adapter effective contract or selected operation schema is unsupported.",
                                "Use a compatible producer export and supported configured read operations.",
                            ),
                            Err(crate::adapter::AdapterContractLoadError::DigestMismatch) => reject(
                                "adapter-digest-mismatch", &format!("{provider}/contractDigest"),
                                "The Adapter export does not match the reviewed digest pin.",
                                "Review the producer export and copy its digest member; do not use a file checksum.",
                            ),
                            Err(crate::adapter::AdapterContractLoadError::UnsupportedSelection) => reject(
                                "adapter-operation-not-read", &format!("{provider}/operations"),
                                "A configured Adapter operation is outside the supported read-only contract.",
                                "Select a served GET or explicitly read-only POST operation; external writes are not supported.",
                            ),
                            Err(crate::adapter::AdapterContractLoadError::SelectionMismatch) => reject(
                                "adapter-operation-missing", &format!("{provider}/operations"),
                                "A selected Adapter operation is absent from the pinned effective contract.",
                                "Use only served operation identifiers from the reviewed producer export.",
                            ),
                        }
                    }
                }
            }
        }
        result
    }
}

fn is_loopback(url: &url::Url) -> bool {
    url.host_str()
        .is_some_and(|host| loopback_host(host).is_some())
}

fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn valid_adapter_audience(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_OIDC_AUDIENCE_CHARACTERS
        && !value.chars().any(char::is_control)
}
fn pointer_of(dotted: &str) -> String {
    dotted
        .split('.')
        .map(|segment| format!("/{}", escape_pointer_segment(segment)))
        .collect()
}

fn stand_in(pointer: &str) -> &'static str {
    if let Some(rest) = pointer.strip_prefix("/resourceServer/issuers/") {
        if let Some((_, tail)) = rest.split_once('/') {
            if let Some(index) = tail.strip_prefix("algorithms/") {
                const ALGORITHMS: [&str; 5] = ["RS256", "RS384", "ES256", "ES384", "EdDSA"];
                return ALGORITHMS[index.parse::<usize>().unwrap_or(0) % ALGORITHMS.len()];
            }
            match tail {
                "issuer" | "jwksSource/uri" => return "https://deferred.invalid/",
                "audience" => return "https://deferred.invalid/mcp",
                "accessTokenType" => return "at+jwt",
                "actorKind" => return "human",
                _ if tail.starts_with("clientActorKinds/") => return "human",
                _ => {}
            }
        }
    }
    if pointer == "/listener/bind" {
        "127.0.0.1:8080"
    } else if pointer == "/listener/tlsTermination" {
        "operator-controlled-upstream"
    } else if pointer == "/listener/networkExposure" {
        "private-address"
    } else if pointer == "/logLevel" {
        "info"
    } else if pointer.ends_with("/baseUrl") || pointer.ends_with("/tokenEndpoint") {
        "https://deferred.invalid/"
    } else if pointer.ends_with("/resource") {
        "https://deferred.invalid/mcp"
    } else if pointer.ends_with("/issuer") || pointer.ends_with("/jwksSource/uri") {
        "https://deferred.invalid/"
    } else if pointer.ends_with("/audience") {
        "urn:deferred"
    } else if pointer.ends_with("Ref") {
        "secret:env/DEFERRED"
    } else if pointer.ends_with("/contractFile") {
        "/deferred/effective-contract.json"
    } else if pointer.ends_with("/contractDigest") {
        "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    } else if pointer == "/audit/destination" {
        "file"
    } else if pointer == "/audit/path" {
        "/audit.jsonl"
    } else {
        registry_platform_config::DEFAULT_STAND_IN
    }
}

pub(crate) const fn default_posture() -> DeclaredPosture {
    DeclaredPosture {
        posture: Posture::Production,
        source: PostureSource::Default,
    }
}

fn read_runtime(
    path: &Path,
    environment: bool,
    declared: DeclaredPosture,
) -> (
    registry_platform_config::RuntimeFileCheck<RuntimeConfig>,
    Report,
) {
    let mut check = RuntimeConfig::loader(declared)
        .require_trusted_ownership()
        .check_offline::<RuntimeConfig>(path, environment, stand_in);
    if let Some(loaded) = check.loaded.as_mut() {
        record_development_settings(&mut loaded.posture, loaded.config.development_settings());
        check.diagnostics = loaded.posture.diagnostics(path);
    }
    let report = semantic_report(&check, declared);
    (check, report)
}

fn semantic_report(
    check: &registry_platform_config::RuntimeFileCheck<RuntimeConfig>,
    declared: DeclaredPosture,
) -> Report {
    let diagnostics = check
        .loaded
        .as_ref()
        .map(|loaded| {
            let mut all = loaded.config.resource_server.issuers.check_file(
                RESOURCE_SERVER_ISSUERS_POINTER,
                check,
                KIND,
            );
            all.extend(
                loaded
                    .config
                    .findings_inner(declared, loaded.development.as_ref(), false)
                    .into_iter()
                    .filter(|finding| !check.defers_within(&finding.path))
                    .map(|finding| {
                        check.error_at(
                            KIND,
                            &finding.code,
                            &finding.path,
                            finding.message,
                            finding.suggested_action,
                        )
                    }),
            );
            all
        })
        .unwrap_or_default();
    check.report_with(KIND, diagnostics)
}
