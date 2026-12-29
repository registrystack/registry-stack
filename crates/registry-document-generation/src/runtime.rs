//! The serve runtime: one strict YAML file with everything a deployment
//! owns: listener, verified bundle package, secret providers, caller key,
//! limits, audit. Nothing here can override governed (bundle) behavior.
//!
//! The file is read through the shared Registry Stack runtime configuration
//! loader, so its envelope, size bound, path rules, `${VAR}` substitution,
//! and secret provider declarations match every other runtime.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use registry_platform_audit::{
    AuditDestination, AuditDestinationError, AuditDestinationKind, PersistentRootFault,
    MAX_AUDIT_RETAIN_DAYS, MIN_AUDIT_ROTATE_BYTES,
};
use registry_platform_config::{
    Admitted, AllowedClients, CallContextVerifierConfig, CallerIssuerCore, CallerIssuerEntry,
    CallerIssuers, ClientRule, ConfigBlockError, ConfigBlockErrorKind, DeclaredPosture,
    DevelopmentClass, DevelopmentSetting, DevelopmentWitness, FoundExplicitSetting, FoundSetting,
    Gated, ListenerBind, ListenerNetworkExposure, LoadedRuntimeConfig, MetricsBindError,
    MetricsListenerConfig, OidcClientsConfig, PackageConfig, Posture, PostureReport, PostureSource,
    RemovedKey, RuntimeConfigLoader, RuntimeEnvelope, RuntimeFileCheck, SecretProvider,
    SecretProvidersConfig, SecretReference, SettingOrigin,
};
use registry_platform_yaml::{
    escape_pointer_segment, shape_union, BoundedU32, BoundedU64, Diagnostic, ExternalId, LocalId,
    RetiredApiVersion, Severity, Source, UniqueList, Url,
};
use serde::Deserialize;

use crate::manifest::Manifest;
use crate::problem::{DocumentGenerationProblem, ProblemKind};

pub const RUNTIME_API_VERSION: &str =
    "id.registrystack.org/formats/document-generation/runtime/v1alpha1";
pub const RUNTIME_KIND: &str = "DocumentGenerationRuntimeConfig";

const DOCUMENT_GENERATION_RUNTIME_ENVELOPE: RuntimeEnvelope = RuntimeEnvelope {
    api_version: RUNTIME_API_VERSION,
    kind: RUNTIME_KIND,
};

/// Earlier runtime envelopes, each refused with its own migration instructions.
const RETIRED_RUNTIME_API_VERSIONS: &[RetiredApiVersion<'static>] = &[
    RetiredApiVersion {
        api_version: "id.registrystack.org/formats/render/runtime/v1alpha1",
        replacement: "Use kind DocumentGenerationRuntimeConfig and apiVersion \
                      id.registrystack.org/formats/document-generation/runtime/v1alpha1. \
                      Check the new default scopes document-generation:render and \
                      document-generation:seal with the issuer.",
    },
    RetiredApiVersion {
        api_version: "registry.registrystack.org/render-runtime/v1alpha1",
        replacement: "Use kind DocumentGenerationRuntimeConfig and apiVersion \
                      id.registrystack.org/formats/document-generation/runtime/v1alpha1, then \
                      rename listener.shutdownGraceSeconds to listener.shutdownGraceMilliseconds \
                      (the value times 1000), limits.maxOutputBytes to limits.maximumOutputBytes, \
                      limits.maxRequestBodyBytes to limits.maximumRequestBytes, \
                      limits.maxConcurrency to limits.maximumConcurrentRenders, and \
                      audit.retainDays to audit.retentionDays.",
    },
];

/// Keys an earlier runtime file carried, each refused with its replacement.
const DOCUMENT_GENERATION_REMOVED_KEYS: &[RemovedKey] = &[
    RemovedKey {
        path: "server",
        replacement: "Declare `listener.bind` and `listener.shutdownGraceMilliseconds` instead.",
    },
    RemovedKey {
        path: "bundle",
        replacement: "declare package.root as the absolute path of the package directory",
    },
    RemovedKey {
        path: "auth",
        replacement: "Rename `auth` to `authentication`; its members are unchanged.",
    },
    RemovedKey {
        path: "listener.shutdownGraceSeconds",
        replacement: "Declare `listener.shutdownGraceMilliseconds` instead, the value times 1000.",
    },
    RemovedKey {
        path: "limits.maxOutputBytes",
        replacement: "declare limits.maximumOutputBytes instead",
    },
    RemovedKey {
        path: "limits.maxRequestBodyBytes",
        replacement: "declare limits.maximumRequestBytes instead",
    },
    RemovedKey {
        path: "limits.maxConcurrency",
        replacement: "declare limits.maximumConcurrentRenders instead",
    },
    RemovedKey {
        path: "audit.directory",
        replacement: "declare audit.path as the absolute path of the active audit file instead",
    },
    RemovedKey {
        path: "audit.integrityKeyRef",
        replacement: "remove it; audit entries are not hash-chained, so no integrity key is read",
    },
    RemovedKey {
        path: "audit.maxSegmentBytes",
        replacement: "declare audit.rotateBytes instead",
    },
    RemovedKey {
        path: "audit.retainDays",
        replacement: "declare audit.retentionDays instead",
    },
    RemovedKey {
        path: "authentication.oidc.issuer",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "authentication.oidc.audience",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "authentication.oidc.jwksSource",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "authentication.oidc.allowInsecureHttp",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "authentication.oidc.allowedClients",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
    RemovedKey {
        path: "authentication.oidc.assertionIssuers",
        replacement: "declare it under authentication.oidc.issuers.ISSUER_ID",
    },
];

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DocumentGenerationRuntime {
    pub api_version: String,
    pub kind: String,
    pub listener: ListenerRuntime,
    /// The operator-private listener that serves `/metrics`. Omit it to serve
    /// no metrics. It must be a loopback or private address on a non-zero
    /// port, apart from `listener`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_listener: Option<MetricsListenerConfig>,
    /// The verified bundle package Document Generation serves.
    pub package: PackageConfig,
    /// Providers for secret references. Omit when the authentication mode uses
    /// no secret references.
    #[serde(default)]
    pub secret_providers: SecretProvidersConfig,
    pub authentication: AuthenticationRuntime,
    #[serde(default)]
    pub limits: LimitsRuntime,
    pub audit: AuditRuntime,
    /// Optional document sealing. Omit it and Document Generation loads no signer, makes
    /// no timestamp call, and cannot seal any document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<SigningRuntime>,
    /// Required when `signing` declares a seal. Under development, `local`
    /// signs with a `local-jwk` key file and marks every seal as a test seal.
    /// Under production, `production` signs through `transit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_profile: Option<Gated<AssuranceProfile>>,
}

/// The config path of the exposure key a wildcard metrics refusal names.
pub(crate) const METRICS_NETWORK_EXPOSURE_KEY: &str = "metricsListener.networkExposure";

impl DocumentGenerationRuntime {
    /// Whether `metricsListener`, when declared, binds a loopback or private
    /// address (never link-local, a wildcard only under `container-private`)
    /// on a non-zero port that is not the listener's socket. Sharing that socket would publish the series on the
    /// document API's listener.
    #[must_use]
    pub fn metrics_listener_allowed(&self) -> bool {
        self.check_metrics_listener().is_ok()
    }

    /// The rule `metricsListener` breaks, when declared and refused. See
    /// [`Self::metrics_listener_allowed`].
    ///
    /// # Errors
    ///
    /// The first metrics bind rule the declared block fails.
    pub fn check_metrics_listener(&self) -> Result<(), MetricsBindError> {
        self.metrics_listener_refusal(false, false)
            .map_or(Ok(()), Err)
    }

    /// The rule `metricsListener`, when declared, breaks. The address rules
    /// depend on the metrics bind and its network exposure alone. A deferred
    /// exposure is judged as the most permissive value, so only what both
    /// values refuse is reported. A deferred listener bind leaves out the
    /// comparison with the listener's socket.
    fn metrics_listener_refusal(
        &self,
        exposure_deferred: bool,
        listener_deferred: bool,
    ) -> Option<MetricsBindError> {
        let metrics = self.metrics_listener.as_ref()?;
        let exposure = if exposure_deferred {
            ListenerNetworkExposure::ContainerPrivate
        } else {
            metrics.network_exposure
        };
        let bind = metrics.bind.socket_addr();
        registry_platform_config::check_metrics_bind_address(bind, exposure)
            .and_then(|()| {
                if listener_deferred {
                    return Ok(());
                }
                registry_platform_config::check_metrics_bind_apart(
                    bind,
                    &[("listener", self.listener.bind.socket_addr())],
                )
            })
            .err()
    }

    /// The configured assurance profile, read with the loader's witness.
    pub fn assurance_profile(
        &self,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<Option<AssuranceProfile>, registry_platform_config::DevelopmentOnlyRefused> {
        self.assurance_profile
            .as_ref()
            .map(|profile| profile.get(witness).copied())
            .transpose()
    }

    /// The seal that `seal_id` binds, or `None` when the runtime has no
    /// `signing` block or binds no such seal.
    #[must_use]
    pub fn seal(&self, seal_id: &str) -> Option<&SealRuntime> {
        self.signing
            .as_ref()?
            .seals
            .iter()
            .find_map(|(id, seal)| (id.as_str() == seal_id).then_some(seal))
    }

    /// The seal the document type `document_id` is issued under: the seal id
    /// the bundle manifest declares on the document type, resolved through
    /// `signing.seals`.
    ///
    /// `None` means the document cannot be sealed: the document type is not
    /// in `manifest`, it declares no `seal`, or the runtime has no `signing`
    /// block. A document type that declares a seal the runtime does not bind
    /// is refused before serving starts ([`validate_seal_bindings`] and
    /// `registry-document-generation check`), so on a validated pair `None` never hides a
    /// misconfiguration. The seal route that uses this takes no seal name from
    /// the caller; the bundle alone decides which seal issues which document.
    #[must_use]
    pub fn seal_for(&self, manifest: &Manifest, document_id: &str) -> Option<&SealRuntime> {
        let document = manifest
            .document_types
            .iter()
            .find(|document| document.id == document_id)?;
        self.seal(document.seal.as_deref()?)
    }
}

/// The shortest grace a runtime may declare: zero would drop the renders
/// and seals in flight the moment SIGTERM arrives.
pub const MINIMUM_SHUTDOWN_GRACE_MILLISECONDS: u64 = 1_000;

/// The longest grace a runtime may declare. Shutdown waits the grace for
/// renders and seals in flight and then the same again for connections, so
/// the bound keeps that sum representable as well as operationally sane.
pub const MAXIMUM_SHUTDOWN_GRACE_MILLISECONDS: u64 = 3_600_000;

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ListenerRuntime {
    /// Loopback, private, or link-local address to listen on. A public or
    /// all-interfaces bind is refused when the file is read. TLS is the
    /// proxy's job, not Document Generation's.
    pub bind: ListenerBind,
    #[serde(default)]
    pub network_exposure: ListenerNetworkExposure,
    /// Time allowed for renders and seals in flight to finish at shutdown,
    /// in milliseconds. Open connections get the same again.
    #[serde(default = "default_shutdown_grace")]
    pub shutdown_grace_milliseconds:
        BoundedU64<MINIMUM_SHUTDOWN_GRACE_MILLISECONDS, MAXIMUM_SHUTDOWN_GRACE_MILLISECONDS>,
}

impl ListenerRuntime {
    /// Wildcard container listeners require an explicit private-network declaration.
    pub fn bind_allowed(&self) -> bool {
        let address = self.bind.socket_addr();
        bind_allowed(address)
            || (self.network_exposure == ListenerNetworkExposure::ContainerPrivate
                && address.ip().is_unspecified())
    }

    /// `shutdownGraceMilliseconds` as a duration.
    #[must_use]
    pub fn shutdown_grace(&self) -> Duration {
        Duration::from_millis(self.shutdown_grace_milliseconds.get())
    }
}

/// Whether Document Generation may listen on `addr`: loopback, private, and link-local
/// addresses only.
fn bind_allowed(addr: std::net::SocketAddr) -> bool {
    match addr {
        std::net::SocketAddr::V4(a) => {
            let ip = a.ip();
            ip.is_loopback() || ip.is_private() || ip.is_link_local()
        }
        std::net::SocketAddr::V6(a) => {
            let ip = a.ip();
            ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
        }
    }
}

/// Document Generation never listens on a public address: TLS termination and network
/// position belong to the deployment's proxy. Loopback, private, and
/// link-local addresses pass; unspecified (all interfaces) and public
/// addresses are refused with a named startup problem, an explicit refusal
/// instead of an accidental exposure.
pub fn validate_bind(addr: std::net::SocketAddr) -> Result<(), DocumentGenerationProblem> {
    if bind_allowed(addr) {
        Ok(())
    } else {
        Err(DocumentGenerationProblem::new(
            ProblemKind::RuntimeInvalid,
            format!(
                "listener.bind {addr} is not a loopback or private address; Document Generation never \
                 listens publicly or on all interfaces; terminate TLS and position the \
                 service on a proxy, and bind its private address here"
            ),
        ))
    }
}

fn default_shutdown_grace(
) -> BoundedU64<MINIMUM_SHUTDOWN_GRACE_MILLISECONDS, MAXIMUM_SHUTDOWN_GRACE_MILLISECONDS> {
    BoundedU64::new(30_000).expect("the default grace is within its bounds")
}

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuthenticationRuntime {
    /// Secret reference to the shared API key, under a declared provider.
    /// Requires explicit development posture and a loopback API listener.
    /// Every call shares one bearer credential and one audit fingerprint.
    /// Omit when using OIDC, which is required for production and sealing.
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_config::SecretReference",
            extend("x-registry-development-only" = [DOCUMENT_GENERATION_SHARED_API_KEY.code])
        )
    )]
    #[serde(default, deserialize_with = "present_auth_member")]
    pub api_key_ref: Option<Gated<SharedApiKeyReference>>,
    #[serde(default, deserialize_with = "present_auth_member")]
    #[cfg_attr(feature = "schema", schemars(with = "OidcRuntime"))]
    pub oidc: Option<OidcRuntime>,
    /// Session's trust domain and public key set for verifying signed call
    /// contexts. Requires OIDC and `secretProviders.file`. Omit to ignore `Txn-Token`.
    #[serde(default, deserialize_with = "present_auth_member")]
    #[cfg_attr(feature = "schema", schemars(with = "CallContextVerifierConfig"))]
    pub call_context: Option<CallContextVerifierConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(transparent)]
pub struct SharedApiKeyReference(pub(crate) String);

static DOCUMENT_GENERATION_SHARED_API_KEY: DevelopmentSetting = DevelopmentSetting {
    code: "document-generation.posture.shared-api-key",
    key: "apiKeyRef",
    summary: "Document Generation accepts a shared bearer key for rendering",
    production: "Replace authentication.apiKeyRef with authentication.oidc and configure callers to obtain Document Generation access tokens.",
};

impl DevelopmentClass for SharedApiKeyReference {
    const SETTINGS: &'static [&'static DevelopmentSetting] = &[&DOCUMENT_GENERATION_SHARED_API_KEY];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        Some(&DOCUMENT_GENERATION_SHARED_API_KEY)
    }
}

fn present_auth_member<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// The scope a render or document request requires when `renderScope` is absent.
pub(crate) const DEFAULT_RENDER_SCOPE: &str = "document-generation:render";
/// The scope a seal request requires when `sealScope` is absent.
pub(crate) const DEFAULT_SEAL_SCOPE: &str = "document-generation:seal";

/// A scope name: one token with no whitespace, as it reads in a `scope` claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeName(ExternalId);

impl ScopeName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    fn default_named(name: &str) -> Self {
        Self(ExternalId::new(name).expect("a default scope name is an external identifier"))
    }
}

impl<'de> Deserialize<'de> for ScopeName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = ExternalId::deserialize(deserializer)?;
        if id.as_str().chars().any(char::is_whitespace) {
            return Err(registry_platform_yaml::Invalid::expected(
                "a scope name with no whitespace",
                "Write one scope name, as it appears in the token's scope claim.",
            )
            .into_error());
        }
        Ok(Self(id))
    }
}

fn default_render_scope() -> ScopeName {
    ScopeName::default_named(DEFAULT_RENDER_SCOPE)
}

fn default_seal_scope() -> ScopeName {
    ScopeName::default_named(DEFAULT_SEAL_SCOPE)
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ScopeName {
    fn inline_schema() -> bool {
        false
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "RenderScopeName".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema = <ExternalId as schemars::JsonSchema>::json_schema(generator);
        schema.insert(
            "pattern".to_owned(),
            serde_json::json!("^[^\\s\\u0000-\\u001F\\u007F-\\u009F]+$"),
        );
        schema.insert(
            "description".to_owned(),
            serde_json::json!(
                "One scope name, with no whitespace, as it appears in a token's scope claim."
            ),
        );
        schema
    }
}

/// The schema of a scope member: a scope name that reads `default` when absent.
#[cfg(feature = "schema")]
fn scope_schema(
    generator: &mut schemars::SchemaGenerator,
    default: &'static str,
) -> schemars::Schema {
    let mut schema = generator.subschema_for::<ScopeName>();
    schema.insert("default".to_owned(), serde_json::json!(default));
    schema
}

#[cfg(feature = "schema")]
fn render_scope_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    scope_schema(generator, DEFAULT_RENDER_SCOPE)
}

#[cfg(feature = "schema")]
fn seal_scope_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    scope_schema(generator, DEFAULT_SEAL_SCOPE)
}

/// Serving-adapter OIDC configuration. The pure rendering library never reads it.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OidcRuntime {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuers"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub issuers: CallerIssuers<IssuerRuntime>,
    /// The scope a render or document request requires. Absent reads
    /// `document-generation:render`.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "render_scope_schema"))]
    render_scope: Option<ScopeName>,
    /// The scope a seal request requires. Absent reads `document-generation:seal`. Neither
    /// scope implies the other, so the two names differ: a runtime whose
    /// resolved names are equal is refused.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "seal_scope_schema"))]
    seal_scope: Option<ScopeName>,
}

impl OidcRuntime {
    /// The scope the render and document routes require.
    #[must_use]
    pub fn render_scope(&self) -> ScopeName {
        self.render_scope
            .clone()
            .unwrap_or_else(default_render_scope)
    }

    /// Whether `renderScope` is written in the file.
    #[must_use]
    pub fn render_scope_written(&self) -> bool {
        self.render_scope.is_some()
    }

    /// Whether `sealScope` is written in the file.
    #[must_use]
    pub fn seal_scope_written(&self) -> bool {
        self.seal_scope.is_some()
    }

    /// The scope the seal route requires.
    #[must_use]
    pub fn seal_scope(&self) -> ScopeName {
        self.seal_scope.clone().unwrap_or_else(default_seal_scope)
    }
}

/// One issuer Document Generation accepts credentials from: the shared caller-issuer
/// members, and the assertion authorities each client may exchange from.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IssuerRuntime {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuer-core"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    core: CallerIssuerCore<AllowedClients>,
    /// Assertion authorities each client may exchange a subject token from,
    /// keyed by client identifier. Omitted, a token carrying
    /// `registry_assertion_issuer` is refused. Written, it
    /// lists at least one client, each with at least one authority. Once a
    /// client is listed, a token it exchanged is accepted only for one of that
    /// client's declared authorities, and a client that is not listed may
    /// exchange from no authority.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "registry_platform_config::non_empty_assertion_issuers"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_config::assertion_issuers_schema")
    )]
    pub assertion_issuers: BTreeMap<String, Vec<String>>,
}

impl CallerIssuerEntry for IssuerRuntime {
    type Clients = AllowedClients;

    fn core(&self) -> &CallerIssuerCore<AllowedClients> {
        &self.core
    }
}

/// The longest render a runtime may allow.
pub const MAXIMUM_RENDER_TIMEOUT_SECONDS: u64 = 3_600;
/// The produced PDF never exceeds the renderer's own ceiling.
const MAXIMUM_OUTPUT_BYTES: u64 = crate::render::DEFAULT_MAX_OUTPUT_BYTES as u64;
/// The request body ceiling no runtime may raise past: 64 MiB.
const MAXIMUM_REQUEST_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_CONCURRENT_RENDERS: u64 = 64;

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LimitsRuntime {
    /// Wall-clock budget per render, in seconds; the worker is killed at
    /// this bound.
    #[serde(default = "default_render_timeout")]
    pub render_timeout_seconds: BoundedU64<1, MAXIMUM_RENDER_TIMEOUT_SECONDS>,
    /// Largest PDF a render may produce, in bytes.
    #[serde(default = "default_maximum_output_bytes")]
    pub maximum_output_bytes: BoundedU64<1, MAXIMUM_OUTPUT_BYTES>,
    /// Largest request body (data and base64 assets), in bytes. The httpsec
    /// default is 1 MiB; renders with photos need a conscious, bounded raise.
    #[serde(default = "default_maximum_request_bytes")]
    pub maximum_request_bytes: BoundedU64<1, MAXIMUM_REQUEST_BYTES>,
    /// Most renders in flight at once. Default: the CPU count, at most 8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU64<1, MAXIMUM_CONCURRENT_RENDERS>")
    )]
    pub maximum_concurrent_renders: Option<BoundedU64<1, MAXIMUM_CONCURRENT_RENDERS>>,
}

impl Default for LimitsRuntime {
    fn default() -> Self {
        Self {
            render_timeout_seconds: default_render_timeout(),
            maximum_output_bytes: default_maximum_output_bytes(),
            maximum_request_bytes: default_maximum_request_bytes(),
            maximum_concurrent_renders: None,
        }
    }
}

impl LimitsRuntime {
    /// `renderTimeoutSeconds` as a duration.
    #[must_use]
    pub fn render_timeout(&self) -> Duration {
        Duration::from_secs(self.render_timeout_seconds.get())
    }

    /// `maximumOutputBytes` as a length.
    #[must_use]
    pub fn output_bytes(&self) -> usize {
        to_length(self.maximum_output_bytes.get())
    }

    /// `maximumRequestBytes` as a length.
    #[must_use]
    pub fn request_bytes(&self) -> usize {
        to_length(self.maximum_request_bytes.get())
    }

    /// `maximumConcurrentRenders`, or the CPU count capped at 8 when the
    /// file leaves it out.
    #[must_use]
    pub fn concurrent_renders(&self) -> usize {
        self.maximum_concurrent_renders
            .map_or_else(default_concurrent_renders, |renders| {
                to_length(renders.get())
            })
    }
}

/// Every limit above is at most 64 MiB, which fits `usize` on every target
/// the workspace builds for.
fn to_length(value: u64) -> usize {
    usize::try_from(value).expect("a Document Generation runtime limit fits usize")
}

pub fn default_render_timeout_seconds() -> u64 {
    20
}

fn default_render_timeout() -> BoundedU64<1, MAXIMUM_RENDER_TIMEOUT_SECONDS> {
    BoundedU64::new(default_render_timeout_seconds())
        .expect("the default render timeout is within its bounds")
}

fn default_maximum_output_bytes() -> BoundedU64<1, MAXIMUM_OUTPUT_BYTES> {
    BoundedU64::new(MAXIMUM_OUTPUT_BYTES).expect("the output ceiling is within its bounds")
}

fn default_maximum_request_bytes() -> BoundedU64<1, MAXIMUM_REQUEST_BYTES> {
    BoundedU64::new(8 * 1024 * 1024).expect("the default request ceiling is within its bounds")
}

fn default_concurrent_renders() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(2)
}

/// The shortest attempt a timestamp authority call may be given.
pub const MINIMUM_TIMESTAMP_ATTEMPT_MILLISECONDS: u64 = 1_000;
/// The longest attempt a timestamp authority call may be given.
pub const MAXIMUM_TIMESTAMP_ATTEMPT_MILLISECONDS: u64 = 60_000;
/// The attempt a timestamp authority call is given when the file says nothing.
const DEFAULT_TIMESTAMP_ATTEMPT_MILLISECONDS: u64 = 10_000;

/// Document sealing: the seals this deployment can apply. A seal is a PAdES
/// signature made with the institution's own key. Which document types use
/// which seal is decided in the bundle manifest (`seal` on a document type),
/// never by the caller.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SigningRuntime {
    /// The seals, keyed by the local identifier the bundle manifest's `seal`
    /// names. At least one seal is required: omit `signing` to turn sealing
    /// off.
    pub seals: BTreeMap<LocalId, SealRuntime>,
}

/// One seal: the signer, the certificate chain, the timestamp policy, and
/// the clients allowed to use it.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SealRuntime {
    /// Binds the seal to the private-key transport that produces its
    /// signature. Selects the signer transport for this seal: `local-jwk`
    /// resolves a file-provider secret directly, `transit` calls a
    /// workload-local Transit signing proxy over a Unix socket. Under
    /// `assuranceProfile: production` a seal signs through `transit` only;
    /// under `local` it signs with a `local-jwk` key file only.
    pub signer: SealSignerRuntime,
    /// Absolute path of the PEM certificate chain file, the seal's own
    /// certificate first, then each issuer. It is absolute like Document Generation's
    /// other runtime paths, so a runtime file names deployment locations,
    /// not locations relative to wherever the file was copied.
    #[cfg_attr(feature = "schema", schemars(with = "PathBuf"))]
    pub certificate_chain_file: PathBuf,
    /// The RFC 3161 timestamp authority that timestamps each seal (PAdES
    /// B-T), so the seal keeps validating after its certificate expires.
    /// Exactly one of `timestampAuthority` and `withoutTimestamp` is
    /// required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "TimestampAuthorityRuntime"))]
    pub timestamp_authority: Option<TimestampAuthorityRuntime>,
    /// Seal without a timestamp (PAdES B-B). The only value states the
    /// consequence the operator accepts: a seal without a timestamp stops
    /// validating when its certificate expires, which is usually before the
    /// document stops mattering. Exactly one of `timestampAuthority` and
    /// `withoutTimestamp` is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "WithoutTimestamp"))]
    pub without_timestamp: Option<WithoutTimestamp>,
    /// The OIDC clients allowed to seal with this seal: a list of at least
    /// one client, each also admitted by an issuer under `authentication.oidc.issuers`. There is
    /// no `unrestricted` form and no wildcard: a seal issues documents in the
    /// institution's name, so every seal-capable client is named. Keep these
    /// clients separate from any citizen-facing client.
    #[cfg_attr(feature = "schema", schemars(with = "UniqueList<ExternalId>"))]
    pub allowed_clients: SealClients,
}

impl SealRuntime {
    /// Whether the OIDC client `client_id` may seal with this seal.
    #[must_use]
    pub fn allows_client(&self, client_id: &str) -> bool {
        self.allowed_clients
            .as_slice()
            .iter()
            .any(|allowed| allowed == client_id)
    }
}

/// The private-key transport a seal signs through. The `type` member names
/// the variant.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum SealSignerRuntime {
    /// Resolves a file-provider secret directly; for `assuranceProfile: local`.
    LocalJwk {
        /// Names the file-provider secret holding the local signing private
        /// key material, read only when `signer.type` is `local-jwk`; the
        /// value is a reference, and configuration never carries the key
        /// bytes themselves. The secret is one private JSON Web Key, the
        /// form `registry-document-generation keygen` writes.
        #[cfg_attr(
            feature = "schema",
            schemars(with = "registry_platform_config::SecretReference")
        )]
        private_key_ref: String,
    },
    /// Calls a workload-local Transit signing proxy over a Unix socket. The
    /// key is an ECDSA P-256 Transit key, so the seal signs ES256, and it
    /// never leaves Transit.
    Transit {
        /// Absolute Unix socket path used to reach the workload-local Transit
        /// signing proxy; the runtime supplies no provider token over this
        /// connection, because token custody and renewal stay with the proxy.
        #[cfg_attr(feature = "schema", schemars(with = "PathBuf"))]
        unix_socket_path: PathBuf,
        /// Names the Transit secrets-engine mount this signer calls; it is a
        /// path segment in the local Transit-proxy request URL, not a
        /// filesystem location.
        mount: LocalId,
        /// Names the specific key within `signer.mount` this signer calls;
        /// combined with `signer.mount` and `signer.keyVersion`, it reaches
        /// exactly one pinned Transit key.
        key_name: LocalId,
        /// Pins signing to one exact Transit key version rather than a
        /// `latest` alias, so a provider-side rotation cannot silently
        /// replace the key bytes behind an unchanged seal certificate.
        key_version: BoundedU32<1, { u32::MAX }>,
        /// Bounds how long the runtime waits on each call to the Transit
        /// signing proxy; because a `transit` signer keeps no local fallback
        /// key, a call that exceeds this bound fails the seal request rather
        /// than blocking it indefinitely.
        attempt_timeout_milliseconds: BoundedU64<1, MAXIMUM_TRANSIT_ATTEMPT_MILLISECONDS>,
    },
}

registry_platform_yaml::tagged_union!(SealSignerRuntime);

/// The longest attempt a Transit signing call may be given: the bound the
/// platform Transit signer enforces.
pub const MAXIMUM_TRANSIT_ATTEMPT_MILLISECONDS: u64 = 30_000;

/// The RFC 3161 timestamp authority a seal uses.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TimestampAuthorityRuntime {
    /// Absolute `https` URL of the authority. `http` is accepted only for a
    /// loopback host (`localhost`, `127.0.0.0/8`, `[::1]`), for a test
    /// authority on the same machine.
    pub url: Url,
    /// Time allowed for one request to the authority, in milliseconds.
    #[serde(default = "default_timestamp_attempt")]
    pub attempt_timeout_milliseconds:
        BoundedU64<MINIMUM_TIMESTAMP_ATTEMPT_MILLISECONDS, MAXIMUM_TIMESTAMP_ATTEMPT_MILLISECONDS>,
    /// PEM CA bundle for the authority. Omitted, the platform's trusted
    /// roots verify it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_config::SecretReference")
    )]
    pub ca_bundle_ref: Option<String>,
}

impl TimestampAuthorityRuntime {
    /// `attemptTimeoutMilliseconds` as a duration.
    #[must_use]
    pub fn attempt_timeout(&self) -> Duration {
        Duration::from_millis(self.attempt_timeout_milliseconds.get())
    }
}

fn default_timestamp_attempt(
) -> BoundedU64<MINIMUM_TIMESTAMP_ATTEMPT_MILLISECONDS, MAXIMUM_TIMESTAMP_ATTEMPT_MILLISECONDS> {
    BoundedU64::new(DEFAULT_TIMESTAMP_ATTEMPT_MILLISECONDS)
        .expect("the default attempt is within its bounds")
}

/// The acknowledgement a seal needs to go without a timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum WithoutTimestamp {
    /// The seal carries no timestamp, so it stops validating when its
    /// certificate expires.
    SealStopsValidatingWhenCertificateExpires,
}

/// The assurance boundary the runtime file declares for its seals. The
/// member and the values are Evidence's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum AssuranceProfile {
    /// Seals sign with a `local-jwk` key file and are test seals: documents
    /// print them as test seals (`signing.testOnly` is true).
    Local,
    /// Seals sign through Transit: `signing.testOnly` is false.
    Production,
}

static DOCUMENT_GENERATION_LOCAL_ASSURANCE: DevelopmentSetting = DevelopmentSetting {
    code: "document-generation.posture.local-assurance",
    key: "assuranceProfile",
    summary: "Seals use a local key file and are marked as test seals",
    production: "Configure assuranceProfile: production and sign through Transit.",
};

static DOCUMENT_GENERATION_SEALS_NOT_SERVED: DevelopmentSetting = DevelopmentSetting {
    code: "document-generation.posture.seals-not-served",
    key: "signing",
    summary: "The bundle declares seals, but this runtime has no signing block and renders those document types unsealed",
    production: "Configure signing.seals for the bundle's seals, or deploy a bundle whose documents do not declare seals.",
};

impl DevelopmentClass for AssuranceProfile {
    const SETTINGS: &'static [&'static DevelopmentSetting] =
        &[&DOCUMENT_GENERATION_LOCAL_ASSURANCE];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        match self {
            Self::Local => Some(&DOCUMENT_GENERATION_LOCAL_ASSURANCE),
            Self::Production => None,
        }
    }
}

pub(crate) const DEFAULT_POSTURE: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

/// How `compile --preview-seal` renders the sealed variant: as a test seal
/// or as an official one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[clap(rename_all = "kebab-case")]
pub enum SealTrust {
    /// A test seal: `signing.testOnly` is true.
    TestOnly,
    /// An official seal: `signing.testOnly` is false.
    Production,
}

/// The clients allowed to use a seal, as `allowedClients` writes them. A
/// single value instead of a list is read only so that its refusal can state
/// why a seal is never unrestricted; the runtime check refuses it, so a
/// runtime that loaded holds a non-empty list.
#[derive(Debug, Clone)]
pub struct SealClients {
    clients: Vec<String>,
    written_as_list: bool,
}

impl SealClients {
    /// The listed client identifiers.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.clients
    }
}

/// A value in the position of the list, read only to be refused.
struct NotAList;

impl<'de> Deserialize<'de> for NotAList {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|_| Self)
    }
}

enum SealClientsWire {
    Scalar(NotAList),
    List(UniqueList<ExternalId>),
}

shape_union!(SealClientsWire { scalar => Scalar, list => List });

impl<'de> Deserialize<'de> for SealClients {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match SealClientsWire::deserialize(deserializer)? {
            SealClientsWire::Scalar(NotAList) => Self {
                clients: Vec::new(),
                written_as_list: false,
            },
            SealClientsWire::List(list) => Self {
                clients: list.into_iter().map(String::from).collect(),
                written_as_list: true,
            },
        })
    }
}

/// The largest `audit.rotateBytes` the shared audit writer accepts.
const MAXIMUM_AUDIT_ROTATE_BYTES: u64 = u32::MAX as u64;

/// The audit block every Registry Stack product shares: a `file` (the
/// default) or `stdout` destination, with rotation and retention for a file.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuditRuntime {
    /// Where audit lines go: `file` or `stdout`.
    #[serde(default)]
    pub destination: AuditDestinationKind,
    /// The absolute path of the active audit file, for a `file` destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "PathBuf"))]
    pub path: Option<PathBuf>,
    /// Size at which the active file rotates, in bytes, for a `file`
    /// destination. Default: 100 MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU64<MIN_AUDIT_ROTATE_BYTES, MAXIMUM_AUDIT_ROTATE_BYTES>")
    )]
    pub rotate_bytes: Option<BoundedU64<MIN_AUDIT_ROTATE_BYTES, MAXIMUM_AUDIT_ROTATE_BYTES>>,
    /// Days a rotated file is kept; required for a `file` destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAX_AUDIT_RETAIN_DAYS>")
    )]
    pub retention_days: Option<BoundedU32<1, MAX_AUDIT_RETAIN_DAYS>>,
}

impl AuditRuntime {
    /// The destination the shared audit writer builds from this block.
    fn settings(&self) -> Result<AuditDestination, AuditDestinationError> {
        AuditDestination::from_settings(
            self.destination,
            self.path.clone(),
            self.rotate_bytes.map(BoundedU64::get),
            self.retention_days.map(BoundedU32::get),
        )
    }

    /// The validated destination the audit writer opens.
    pub fn destination(&self) -> Result<AuditDestination, DocumentGenerationProblem> {
        self.settings().map_err(|error| {
            DocumentGenerationProblem::new(
                ProblemKind::RuntimeInvalid,
                audit_finding(&error).message,
            )
        })
    }
}

/// The loader for the Document Generation runtime file, with its removed keys and its
/// retired apiVersion.
#[must_use]
pub const fn runtime_loader(declared: DeclaredPosture) -> RuntimeConfigLoader {
    RuntimeConfigLoader::new(DOCUMENT_GENERATION_RUNTIME_ENVELOPE, declared)
        .removed_keys(DOCUMENT_GENERATION_REMOVED_KEYS)
        .retired_api_versions(RETIRED_RUNTIME_API_VERSIONS)
        .require_trusted_ownership()
}

/// What an offline check of one runtime file found.
#[derive(Debug)]
pub struct RuntimeCheck {
    /// Every finding, each naming the file as `path` was given.
    pub diagnostics: Vec<Diagnostic>,
    /// The file could not be read at all, as opposed to read and refused.
    pub unavailable: bool,
    /// The signature space each seal reserves, by seal id, for every chain
    /// the check read and could size: only with `substitute`, which reads
    /// the chain files.
    /// The file declares seals whose chain files were not read, because the
    /// check ran without `substitute`.
    pub seal_chains_not_read: bool,
    pub seal_capacities: BTreeMap<String, usize>,
    pub(crate) explicit_production_settings: Vec<FoundExplicitSetting>,
}

/// Check the runtime file at the absolute `path` as `registry-document-generation serve`
/// reads it, with no package, secret material, or listener (CFG-CHECK-1).
///
/// With `substitute` set, `${NAME}` expressions are filled from the process
/// environment and every value is checked. Without it, each expression is
/// checked by syntax and position only: the value checks of a member that
/// holds one are skipped, because they need the substituted text.
///
/// With `audit_root`, the check also proves that the audit file resolves
/// under that directory, the one the deployment mounts as persistent
/// storage (the container preflight proof).
#[must_use]
pub fn check_runtime(path: &Path, substitute: bool, audit_root: Option<&Path>) -> RuntimeCheck {
    check_runtime_with_bundle(path, substitute, audit_root, None, DEFAULT_POSTURE)
}

/// [`check_runtime`], and with the `manifest` of the bundle the runtime will
/// serve, the seal bindings of both files together: a document type that
/// names a seal the runtime does not bind is an error, and a runtime seal no
/// document type names is a warning, each placed in the runtime file. With no
/// `signing` block, a manifest that names seals requires development posture.
/// When no manifest is supplied, verify the configured package.
#[must_use]
pub fn check_runtime_with_bundle(
    path: &Path,
    substitute: bool,
    audit_root: Option<&Path>,
    manifest: Option<&Manifest>,
    declared: DeclaredPosture,
) -> RuntimeCheck {
    let package = manifest.map_or(CheckPackage::Configured, |manifest| {
        CheckPackage::Explicit(Some(manifest))
    });
    check_runtime_package(path, substitute, audit_root, package, declared)
}

/// Check the runtime configuration without reading or validating its package.
#[must_use]
pub fn check_runtime_only(
    path: &Path,
    substitute: bool,
    audit_root: Option<&Path>,
    declared: DeclaredPosture,
) -> RuntimeCheck {
    check_runtime_package(
        path,
        substitute,
        audit_root,
        CheckPackage::Explicit(None),
        declared,
    )
}

pub(crate) enum CheckPackage<'a> {
    Configured,
    Explicit(Option<&'a Manifest>),
}

pub(crate) fn check_runtime_package(
    path: &Path,
    substitute: bool,
    audit_root: Option<&Path>,
    package: CheckPackage<'_>,
    declared: DeclaredPosture,
) -> RuntimeCheck {
    read_runtime(path, substitute, audit_root, package, substitute, declared).1
}

/// Load and validate a runtime file through the shared loader, with the
/// process environment, as serve does at startup. Returns the runtime and
/// the `sha256:` digest of its effective configuration; a refusal carries
/// every finding, each positioned in the file and naming its fix.
pub fn load(path: &Path) -> Result<(DocumentGenerationRuntime, String), DocumentGenerationProblem> {
    load_with_positions(path, DEFAULT_POSTURE)
        .map(|(loaded, _)| (loaded.config, loaded.effective_digest))
}

/// [`load`], with the positions of the file's members, for a refusal found
/// after the load (a seal that cannot load) to name its line too.
pub fn load_with_positions(
    path: &Path,
    declared: DeclaredPosture,
) -> Result<
    (
        LoadedRuntimeConfig<DocumentGenerationRuntime>,
        RuntimePositions,
    ),
    DocumentGenerationProblem,
> {
    let (loaded, positions) = load_before_posture_decision(path, declared)?;
    decide_runtime_posture(&loaded.posture, path)?;
    Ok((loaded, positions))
}

pub(crate) fn decide_runtime_posture(
    posture: &PostureReport,
    path: &Path,
) -> Result<(), DocumentGenerationProblem> {
    posture.decide(path).map_err(|error| {
        DocumentGenerationProblem::new(
            ProblemKind::RuntimeInvalid,
            "the runtime configuration was refused",
        )
        .with_diagnostics(error.diagnostics().to_vec())
    })
}

/// Load the runtime's structure before evaluating its posture with its package.
pub(crate) fn load_before_posture_decision(
    path: &Path,
    declared: DeclaredPosture,
) -> Result<
    (
        LoadedRuntimeConfig<DocumentGenerationRuntime>,
        RuntimePositions,
    ),
    DocumentGenerationProblem,
> {
    match read_runtime(
        path,
        true,
        None,
        CheckPackage::Explicit(None),
        false,
        declared,
    ) {
        (Some(loaded), _, positions) => Ok((loaded, positions)),
        (None, check, _) => {
            let detail = if check.unavailable {
                "the runtime configuration could not be read"
            } else {
                "the runtime configuration was refused"
            };
            Err(
                DocumentGenerationProblem::new(ProblemKind::RuntimeInvalid, detail)
                    .with_diagnostics(check.diagnostics),
            )
        }
    }
}

/// Where each member of a loaded runtime file stands in it.
pub struct RuntimePositions(RuntimeFileCheck<DocumentGenerationRuntime>);

impl RuntimePositions {
    /// `problem`, with each of its runtime file diagnostics that has no
    /// position placed at its member's value, naming the file as it was
    /// given, as the load's own findings are.
    #[must_use]
    pub fn place(&self, mut problem: DocumentGenerationProblem) -> DocumentGenerationProblem {
        for diagnostic in &mut problem.diagnostics {
            if diagnostic.source.is_none() && diagnostic.artifact.as_deref() == Some(RUNTIME_KIND) {
                diagnostic.source = self
                    .0
                    .error_at(RUNTIME_KIND, &diagnostic.code, &diagnostic.path, "", "")
                    .source;
            }
        }
        problem
    }
}

/// The file read by the shared loader, then the members the loader cannot
/// judge checked: the bind, the package and secret provider blocks, the
/// caller key reference, and the audit destination, and, with `audit_root`,
/// the audit containment proof. With `seal_chains`, each seal's certificate
/// chain file is read and checked without its key ([`crate::seal::check_chain`]);
/// `check --environment` asks for it, and serve does not, since loading a
/// seal reads the chain and the key together. The configuration is returned
/// only when nothing was found.
fn read_runtime(
    path: &Path,
    substitute: bool,
    audit_root: Option<&Path>,
    package: CheckPackage<'_>,
    seal_chains: bool,
    declared: DeclaredPosture,
) -> (
    Option<LoadedRuntimeConfig<DocumentGenerationRuntime>>,
    RuntimeCheck,
    RuntimePositions,
) {
    let mut check = runtime_loader(declared).check_offline::<DocumentGenerationRuntime>(
        path,
        substitute,
        stand_in_for,
    );
    let mut diagnostics = check.diagnostics.clone();
    // With a decoded file, the shared loader's diagnostics are its posture
    // findings. Keep them in check output and inspect the package so both
    // check and serve can report the runtime and package findings together.
    let runtime_posture_findings = diagnostics.len();
    let mut unavailable = check.unavailable;
    let mut seal_capacities = BTreeMap::new();
    let mut explicit_production_settings = Vec::new();
    if let Some(loaded) = &check.loaded {
        explicit_production_settings.extend(loaded.posture.explicit_settings().iter().cloned());
    }
    if let Some(loaded) = &check.loaded {
        let mut audit_refused = false;
        for finding in findings(
            &loaded.config,
            declared.posture,
            check.defers("/listener/bind"),
            check.defers("/metricsListener/networkExposure"),
            check
                .authored_scalar("/authentication/apiKeyRef")
                .map(|(reference, _)| reference),
        ) {
            let audit_deferred =
                finding.pointer.starts_with("/audit") && check.defers("/audit/destination");
            if !check.defers(&finding.pointer) && !audit_deferred {
                audit_refused |= finding.pointer.starts_with("/audit");
                diagnostics.push(check.error_at(
                    RUNTIME_KIND,
                    finding.code,
                    &finding.pointer,
                    finding.message,
                    finding.action,
                ));
            }
        }
        let configured_bundle = if matches!(package, CheckPackage::Configured)
            && !check.defers("/package/root")
            && !check.defers("/package/expectedDigest")
            && !diagnostics[runtime_posture_findings..]
                .iter()
                .any(|finding| finding.severity == Severity::Error)
        {
            match check_package(&loaded.config) {
                Ok(package) => package,
                Err((message, unreadable)) => {
                    unavailable |= unreadable;
                    diagnostics.push(check.error_at(
                        RUNTIME_KIND,
                        "document-generation.runtime.package-refused",
                        "/package/root",
                        message,
                        "Verify the deployed package and its expected digest, or rebuild it with registry-document-generation package.",
                    ));
                    None
                }
            }
        } else {
            None
        };
        let manifest = match package {
            CheckPackage::Configured => configured_bundle.as_ref().map(|bundle| &bundle.manifest),
            CheckPackage::Explicit(manifest) => manifest,
        };
        if let Some(oidc) = &loaded.config.authentication.oidc {
            diagnostics.extend(oidc.issuers.check_file(
                "/authentication/oidc/issuers",
                &check,
                RUNTIME_KIND,
            ));
        }
        if let Some(oidc) = &loaded.config.authentication.oidc {
            if oidc.render_scope() == oidc.seal_scope() {
                let (pointer, related) = if oidc.seal_scope_written() {
                    (
                        "/authentication/oidc/sealScope",
                        "/authentication/oidc/renderScope",
                    )
                } else {
                    (
                        "/authentication/oidc/renderScope",
                        "/authentication/oidc/sealScope",
                    )
                };
                if !check.defers(pointer) {
                    let mut diagnostic = check.error_at(
                        RUNTIME_KIND,
                        "document-generation.runtime.seal-scope-is-render-scope",
                        pointer,
                        "the seal route requires the scope the render routes require, so every rendering client reaches the seal route",
                        "Name a seal scope that no rendering client holds.",
                    );
                    if oidc.render_scope_written() && oidc.seal_scope_written() {
                        check.add_related_at(
                            &mut diagnostic,
                            related,
                            "the render scope is written here".to_owned(),
                        );
                    }
                    diagnostics.push(diagnostic);
                }
            }
        }
        if let Some(manifest) = manifest {
            let mut posture = PostureReport::new(declared);
            diagnostics.extend(record_seal_binding_posture(
                &loaded.config,
                manifest,
                path,
                &mut posture,
            ));
            for binding in seal_binding_findings(&loaded.config, manifest) {
                let finding = binding.finding;
                let mut diagnostic = if binding.at_key {
                    check.error_at_key(
                        RUNTIME_KIND,
                        finding.code,
                        &finding.pointer,
                        finding.message,
                        finding.action,
                    )
                } else {
                    check.error_at(
                        RUNTIME_KIND,
                        finding.code,
                        &finding.pointer,
                        finding.message,
                        finding.action,
                    )
                };
                diagnostic.severity = binding.severity;
                diagnostics.push(diagnostic);
            }
        }
        if let (true, Some(signing)) = (seal_chains, &loaded.config.signing) {
            let now = time::OffsetDateTime::now_utc();
            for (id, seal) in &signing.seals {
                let pointer = format!("{}/certificateChainFile", seal_pointer(id.as_str()));
                if check.defers(&pointer) {
                    continue;
                }
                let chain = crate::seal::check_chain(id.as_str(), seal, now);
                if let Some(capacity) = chain.contents_capacity {
                    seal_capacities.insert(id.as_str().to_owned(), capacity);
                }
                for finding in chain.findings {
                    let mut diagnostic = check.error_at(
                        RUNTIME_KIND,
                        finding.code,
                        &pointer,
                        finding.message,
                        finding.action.to_owned(),
                    );
                    diagnostic.severity = finding.severity;
                    diagnostics.push(diagnostic);
                }
            }
        }
        if let (Some(root), false) = (audit_root, audit_refused) {
            match prove_audit_under(&check, &loaded.config.audit, root) {
                Proof::Held => {}
                Proof::Refused(finding) => diagnostics.push(check.error_at(
                    RUNTIME_KIND,
                    finding.code,
                    &finding.pointer,
                    finding.message,
                    finding.action,
                )),
                Proof::RootUnreadable => {
                    unavailable = true;
                    let mut diagnostic = Diagnostic::error(
                        "document-generation.check.audit-root-unreadable",
                        "",
                        "the --require-audit-under directory could not be read as a directory",
                        "Check that the directory exists and that this user may read it, then \
                         run the check again.",
                    );
                    diagnostic.source = Some(Source {
                        file: root.display().to_string(),
                        line: None,
                        column: None,
                    });
                    diagnostics.push(diagnostic);
                }
            }
        }
    }
    let seal_chains_not_read = !seal_chains
        && check
            .loaded
            .as_ref()
            .is_some_and(|loaded| loaded.config.signing.is_some());
    // A warning reports a finding but does not refuse the file.
    let loaded = check.loaded.take().filter(|_| {
        diagnostics[runtime_posture_findings..]
            .iter()
            .all(|d| d.severity != Severity::Error)
    });
    (
        loaded,
        RuntimeCheck {
            diagnostics,
            unavailable,
            seal_capacities,
            seal_chains_not_read,
            explicit_production_settings,
        },
        RuntimePositions(check),
    )
}

/// What the audit containment proof found.
enum Proof {
    Held,
    Refused(Finding),
    /// The directory the proof was asked for could not be read.
    RootUnreadable,
}

/// Prove that the audit file resolves under `root` once both are resolved
/// through the filesystem. A destination that holds an unsubstituted
/// expression has no value to prove, and a stdout destination no path.
fn prove_audit_under(
    check: &RuntimeFileCheck<DocumentGenerationRuntime>,
    audit: &AuditRuntime,
    root: &Path,
) -> Proof {
    let deferred = ["/audit/destination", "/audit/path"]
        .into_iter()
        .find(|pointer| check.defers(pointer));
    if let Some(pointer) = deferred {
        return Proof::Refused(Finding {
            code: "document-generation.runtime.audit-proof-needs-environment",
            pointer: pointer.to_owned(),
            message: "the member holds a substitution expression, so the audit containment \
                      proof has no value to prove"
                .to_owned(),
            action: "Run the check with --environment, in the environment the service runs in."
                .to_owned(),
        });
    }
    let file = match audit.settings() {
        Ok(AuditDestination::File(file)) => file,
        Ok(_) => {
            return Proof::Refused(Finding {
                code: "document-generation.runtime.audit-stdout-unprovable",
                pointer: "/audit/destination".to_owned(),
                message: "audit.destination is stdout, which has no path to prove under the \
                          --require-audit-under directory"
                    .to_owned(),
                action: "Write audit to a file under that directory, or run the check without \
                         --require-audit-under."
                    .to_owned(),
            })
        }
        // The audit block's own refusal is already reported.
        Err(_) => return Proof::Held,
    };
    let refused = |code, message: &str, action: &str| {
        Proof::Refused(Finding {
            code,
            pointer: "/audit/path".to_owned(),
            message: message.to_owned(),
            action: action.to_owned(),
        })
    };
    match registry_platform_audit::require_audit_under(file.path(), root) {
        Ok(()) => Proof::Held,
        Err(PersistentRootFault::Root) => Proof::RootUnreadable,
        Err(PersistentRootFault::Destination) => refused(
            "document-generation.runtime.audit-path-unresolved",
            "the audit file could not be resolved through the directories that exist",
            "Make the existing directories above the audit file readable by this user, and \
             replace any broken link among them.",
        ),
        Err(PersistentRootFault::Outside) => refused(
            "document-generation.runtime.audit-outside-root",
            "the audit file resolves outside the --require-audit-under directory",
            "Move audit.path under that directory, or mount the directory that holds the audit \
             file as persistent storage and name it instead.",
        ),
    }
}

/// One refusal of a member the shared loader accepted.
struct Finding {
    code: &'static str,
    pointer: String,
    message: String,
    action: String,
}

/// The findings for a decoded runtime. A deferred listener bind has no value
/// yet, so the metrics socket comparison with it waits for the environment.
fn findings(
    runtime: &DocumentGenerationRuntime,
    posture: Posture,
    listener_deferred: bool,
    metrics_exposure_deferred: bool,
    authored_key_ref: Option<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !runtime.listener.bind_allowed() {
        findings.push(Finding {
            code: "document-generation.runtime.public-bind",
            pointer: "/listener/bind".to_owned(),
            message: "listener.bind is not a loopback, private, or link-local address; Document Generation \
                      never listens publicly or on all interfaces"
                .to_owned(),
            action: "Bind the private address your proxy forwards to; the proxy terminates TLS."
                .to_owned(),
        });
    }
    if let Some(cause) =
        runtime.metrics_listener_refusal(metrics_exposure_deferred, listener_deferred)
    {
        findings.push(Finding {
            code: "document-generation.runtime.invalid-metrics-listener",
            pointer: "/metricsListener/bind".to_owned(),
            message: format!("metricsListener.bind is refused: {cause}"),
            action: cause.remedy(METRICS_NETWORK_EXPOSURE_KEY),
        });
    }
    let blocks = [runtime.package.check()];
    findings.extend(
        blocks
            .iter()
            .filter_map(|result| result.as_ref().err())
            .map(block_finding),
    );
    let needs_secrets = runtime.authentication.oidc.as_ref().is_none_or(|oidc| {
        oidc.issuers.iter().any(|(_, entry)| {
            matches!(
                entry.core().provider.jwks_source,
                registry_platform_config::JwksSource::Static { .. }
                    | registry_platform_config::JwksSource::TestIssuer { .. }
            )
        })
    });
    if needs_secrets
        || runtime.signing.is_some()
        || runtime.secret_providers.file.is_some()
        || runtime.secret_providers.environment.is_some()
    {
        if let Err(error) = runtime.secret_providers.check() {
            findings.push(block_finding(&error));
        }
    }
    match (&runtime.authentication.oidc, &runtime.authentication.api_key_ref) {
        (Some(oidc), None) => {
            if let Some(context) = &runtime.authentication.call_context {
                if let Err(error) = runtime.secret_providers.check_reference(
                    "authentication.callContext.jwksSource.documentRef",
                    context.document_ref().as_str(),
                ) {
                    findings.push(Finding {
                        action: "Declare secretProviders.file with an absolute root containing \
                                 Session's public key set."
                            .to_owned(),
                        ..block_finding(&error)
                    });
                }
            }
            for (id, entry) in oidc.issuers.iter() {
                let field = format!("authentication.oidc.issuers.{}", id.as_str());
                let assertions = OidcClientsConfig {
                    allowed_clients: Vec::new(),
                    assertion_issuers: entry.assertion_issuers.clone(),
                };
                findings.extend(
                    [entry.core().provider.check(&field), assertions.check(&field)]
                        .iter()
                        .filter_map(|result| result.as_ref().err())
                        .map(block_finding),
                );
                if let registry_platform_config::JwksSource::Static { document_ref }
                | registry_platform_config::JwksSource::TestIssuer { document_ref } =
                    &entry.core().provider.jwks_source
                {
                    if let Err(error) = runtime
                        .secret_providers
                        .check_reference(&format!("{field}.jwksSource.documentRef"), document_ref)
                    {
                        findings.push(block_finding(&error));
                    }
                }
            }
        }
        (None, Some(_)) => {
            if runtime.authentication.call_context.is_some() {
                findings.push(Finding {
                    code: "document-generation.runtime.call-context-without-oidc",
                    pointer: "/authentication/callContext".to_owned(),
                    message: "authentication.callContext needs authentication.oidc. The loopback \
                              development key has no audience to bind a call context to."
                        .to_owned(),
                    action: "Remove authentication.callContext, or use authentication.oidc."
                        .to_owned(),
                });
            }
            if !listener_deferred
                && runtime.listener.bind_allowed()
                && !runtime.listener.bind.socket_addr().ip().is_loopback()
            {
                findings.push(Finding {
                    code: "document-generation.runtime.shared-key-requires-loopback",
                    pointer: "/listener/bind".to_owned(),
                    message: "The shared API key requires a loopback listener.".to_owned(),
                    action: "Bind the API listener to 127.0.0.1 or ::1, or configure authentication.oidc.".to_owned(),
                });
            }
            // The authored reference can be checked without unlocking the gated value.
            // Secret references never accept substitutions.
            if let Some(reference) = authored_key_ref {
                if let Err(error) = runtime.secret_providers.check_reference("authentication.apiKeyRef", reference) {
                    findings.push(block_finding(&error));
                }
            }
        }
        _ => findings.push(Finding { code: "document-generation.runtime.authentication", pointer: "/authentication".to_owned(), message: "authentication must configure exactly one of oidc or apiKeyRef".to_owned(), action: "Configure authentication.oidc for the Document Generation resource. For explicit loopback development, you can configure only authentication.apiKeyRef.".to_owned() }),
    }
    if let Err(error) = runtime.audit.settings() {
        findings.push(audit_finding(&error));
    }
    // Classify the declaration for diagnostics even when posture refuses it.
    let profile = runtime.assurance_profile.as_ref().map(|profile| {
        if profile.development_setting().is_some() {
            AssuranceProfile::Local
        } else {
            AssuranceProfile::Production
        }
    });
    if posture == Posture::Development && profile == Some(AssuranceProfile::Production) {
        findings.push(Finding {
            code: "document-generation.posture.assurance-profile-conflict",
            pointer: "/assuranceProfile".to_owned(),
            message: "a development process seals with assuranceProfile: local".to_owned(),
            action: "Write assuranceProfile: local and use a local-jwk key file, or start the deployment as production.".to_owned(),
        });
    }
    if let Some(signing) = &runtime.signing {
        findings.extend(signing_findings(runtime, signing, profile));
    }
    findings
}

/// The pointer of the seal `id` in the runtime file.
fn seal_pointer(id: &str) -> String {
    format!("/signing/seals/{}", escape_pointer_segment(id))
}

/// The findings about one seal's signer: its transport suits the runtime's
/// `assuranceProfile`, a key file is read through the file provider, and a
/// Transit socket path is absolute.
fn signer_findings(
    runtime: &DocumentGenerationRuntime,
    profile: Option<AssuranceProfile>,
    id: &str,
    seal: &SealRuntime,
    findings: &mut Vec<Finding>,
) {
    let base = seal_pointer(id);
    let mismatch = match (profile, &seal.signer) {
        (Some(AssuranceProfile::Local), SealSignerRuntime::Transit { .. }) => {
            Some(("local", "a Transit key"))
        }
        (Some(AssuranceProfile::Production), SealSignerRuntime::LocalJwk { .. }) => {
            Some(("production", "a local-jwk key file"))
        }
        _ => None,
    };
    if let Some((profile, signer)) = mismatch {
        // A key file can be copied off the host unnoticed, so a production
        // key stays in Transit; a local deployment signs with a key file.
        findings.push(Finding {
            code: "document-generation.runtime.signer-assurance-mismatch",
            pointer: format!("{base}/signer/type"),
            message: format!(
                "signing.seals.{id} signs with {signer} but the runtime declares \
                 assuranceProfile: {profile}; local seals sign with a key file and production \
                 seals sign through Transit, so a production key never leaves the key store"
            ),
            action: "Write type: local-jwk under assuranceProfile: local, or type: transit \
                     under assuranceProfile: production."
                .to_owned(),
        });
    }
    match &seal.signer {
        SealSignerRuntime::LocalJwk { private_key_ref } => {
            let names_environment = SecretReference::parse(private_key_ref)
                .is_ok_and(|reference| reference.provider() == SecretProvider::Environment);
            if names_environment {
                // A process environment is readable by more of the host than a
                // mode-0600 file, and a JWK is no shape for one.
                findings.push(Finding {
                    code: "document-generation.runtime.seal-key-requires-file-provider",
                    pointer: format!("{base}/signer/privateKeyRef"),
                    message: format!(
                        "signing.seals.{id}.signer.privateKeyRef names the environment provider; a \
                         seal key is read only through the file provider, as `secret:file/<name>`"
                    ),
                    action: "Write the private JWK to a file under secretProviders.file.root \
                             (`registry-document-generation keygen` writes one, owner-only) and reference it as \
                             `secret:file/<name>`."
                        .to_owned(),
                });
            } else if let Err(error) = runtime.secret_providers.check_reference(
                &format!("signing.seals.{id}.signer.privateKeyRef"),
                private_key_ref,
            ) {
                findings.push(block_finding(&error));
            }
        }
        SealSignerRuntime::Transit {
            unix_socket_path, ..
        } => {
            if !is_plain_absolute(unix_socket_path) {
                findings.push(Finding {
                    code: "document-generation.runtime.relative-path",
                    pointer: format!("{base}/signer/unixSocketPath"),
                    message: format!(
                        "signing.seals.{id}.signer.unixSocketPath must be an absolute path to a \
                         socket, with no `.` or `..` segment"
                    ),
                    action: "Write the absolute path of the Unix socket the Transit signing \
                             proxy listens on."
                        .to_owned(),
                });
            }
        }
    }
}

/// Every refusal of the `signing` block that needs no bundle: OIDC
/// authentication, the signer, the certificate path, the timestamp policy,
/// and the client list.
fn signing_findings(
    runtime: &DocumentGenerationRuntime,
    signing: &SigningRuntime,
    profile: Option<AssuranceProfile>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let finding = |code: &'static str, pointer: String, message: String, action: &str| Finding {
        code,
        pointer,
        message,
        action: action.to_owned(),
    };
    // With the shared key, `authentication` already carries its own refusal when it is
    // neither mode; only the key mode makes sealing impossible.
    if runtime.authentication.oidc.is_none() && runtime.authentication.api_key_ref.is_some() {
        findings.push(finding(
            "document-generation.runtime.signing-requires-oidc",
            "/signing".to_owned(),
            "signing needs OIDC authentication: the shared API key cannot say which client is \
             sealing, so it can never be allowed to seal"
                .to_owned(),
            "Configure authentication.oidc and name the sealing clients in each seal's allowedClients, or \
             remove the signing block.",
        ));
    }
    if runtime.assurance_profile.is_none() && !signing.seals.is_empty() {
        findings.push(finding(
            "config.missing-key",
            String::new(),
            "the required member `assuranceProfile` is missing; signing.seals declares a seal"
                .to_owned(),
            "Add assuranceProfile: local for test seals signed with a key file, or \
             assuranceProfile: production for seals signed through Transit.",
        ));
    }
    if signing.seals.is_empty() {
        findings.push(finding(
            "document-generation.runtime.no-seals",
            "/signing/seals".to_owned(),
            "signing.seals declares no seal".to_owned(),
            "Declare at least one seal, or remove the signing block to leave sealing off.",
        ));
    }
    // The clients some issuer lists. A single issuer that admits every client
    // admits every seal client. With several issuers each seal client is
    // listed by the one issuer that issues its tokens, so `unrestricted`
    // entries admit none.
    let several_issuers = runtime
        .authentication
        .oidc
        .as_ref()
        .is_some_and(|oidc| oidc.issuers.len() > 1);
    let admitted: Option<BTreeSet<&str>> = runtime.authentication.oidc.as_ref().and_then(|oidc| {
        let mut union = BTreeSet::new();
        for (_, entry) in oidc.issuers.iter() {
            match entry.core().allowed_clients.admitted() {
                Admitted::Listed(clients) => union.extend(clients.iter().map(String::as_str)),
                _ if several_issuers => {}
                _ => return None,
            }
        }
        Some(union)
    });
    for (id, seal) in &signing.seals {
        let id = id.as_str();
        let base = seal_pointer(id);
        signer_findings(runtime, profile, id, seal, &mut findings);
        let ca_bundle_ref = seal
            .timestamp_authority
            .as_ref()
            .and_then(|authority| authority.ca_bundle_ref.as_deref());
        if let Some(reference) = ca_bundle_ref {
            if let Err(error) = runtime.secret_providers.check_reference(
                &format!("signing.seals.{id}.timestampAuthority.caBundleRef"),
                reference,
            ) {
                findings.push(block_finding(&error));
            }
        }
        if !is_plain_absolute(&seal.certificate_chain_file) {
            findings.push(finding(
                "document-generation.runtime.relative-path",
                format!("{base}/certificateChainFile"),
                format!(
                    "signing.seals.{id}.certificateChainFile must be an absolute path to a file, \
                     with no `.` or `..` segment"
                ),
                "Write the absolute path of the PEM certificate chain file, the seal's own \
                 certificate first.",
            ));
        }
        match (&seal.timestamp_authority, &seal.without_timestamp) {
            (None, None) => findings.push(finding(
                "document-generation.runtime.seal-timestamp-undecided",
                base.clone(),
                format!(
                    "signing.seals.{id} declares neither timestampAuthority nor withoutTimestamp; \
                     a seal without a timestamp stops validating when its certificate expires"
                ),
                "Declare timestampAuthority with the url of an RFC 3161 authority, or write \
                 withoutTimestamp: seal-stops-validating-when-certificate-expires to accept that \
                 consequence.",
            )),
            (Some(_), Some(_)) => findings.push(finding(
                "document-generation.runtime.seal-timestamp-conflict",
                format!("{base}/withoutTimestamp"),
                format!("signing.seals.{id} declares both timestampAuthority and withoutTimestamp"),
                "Keep timestampAuthority to timestamp the seal, or withoutTimestamp to accept \
                 that the seal stops validating when its certificate expires; remove the other.",
            )),
            _ => {}
        }
        if let Some(authority) = &seal.timestamp_authority {
            // The same selection the seal's timestamp client is built on, so
            // check refuses what serve would refuse at startup.
            let url = authority.url.to_url();
            match registry_platform_httputil::select::select_credential_destination(&url, None, &[])
            {
                Err(_) => findings.push(finding(
                    "document-generation.runtime.insecure-timestamp-url",
                    format!("{base}/timestampAuthority/url"),
                    format!(
                        "signing.seals.{id}.timestampAuthority.url must be an https URL; http is \
                         accepted only for a loopback host"
                    ),
                    "Use the https URL of the timestamp authority; use http only for a test \
                     authority on localhost.",
                )),
                Ok(selected) => {
                    if selected.validate_literal_host().is_err() {
                        findings.push(finding(
                            "document-generation.runtime.timestamp-address-refused",
                            format!("{base}/timestampAuthority/url"),
                            format!(
                                "signing.seals.{id}.timestampAuthority.url names an address \
                                 Document Generation does not dial: link-local, multicast, unspecified or a \
                                 cloud metadata address"
                            ),
                            "Use the URL of the timestamp authority on a routable or private \
                             address.",
                        ));
                    }
                    if authority.ca_bundle_ref.is_some() && url.scheme() != "https" {
                        findings.push(finding(
                            "document-generation.runtime.seal-timestamp-ca-bundle-requires-https",
                            format!("{base}/timestampAuthority/url"),
                            format!(
                                "signing.seals.{id}.timestampAuthority.caBundleRef applies only \
                                 to an https timestampAuthority.url"
                            ),
                            "Use the https URL of the timestamp authority, or remove \
                             caBundleRef.",
                        ));
                    }
                }
            }
        }
        let clients_pointer = format!("{base}/allowedClients");
        if !seal.allowed_clients.written_as_list || seal.allowed_clients.as_slice().is_empty() {
            findings.push(finding(
                "document-generation.runtime.seal-clients-not-listed",
                clients_pointer.clone(),
                format!(
                    "signing.seals.{id}.allowedClients must list at least one client; a seal is \
                     never unrestricted and an empty list is not how a file says so, because a \
                     seal issues documents in the institution's name"
                ),
                "Name each OIDC client allowed to seal, for example [records-service]. Keep \
                 these separate from any citizen-facing client.",
            ));
        }
        for (index, client) in seal.allowed_clients.as_slice().iter().enumerate() {
            let pointer = format!("{clients_pointer}/{index}");
            if client == "unrestricted" || client.contains('*') {
                findings.push(finding(
                    "document-generation.runtime.seal-client-wildcard",
                    pointer,
                    format!(
                        "signing.seals.{id}.allowedClients holds a wildcard or the unrestricted \
                         keyword as a client; a seal-capable client must be named"
                    ),
                    "Replace the item with the exact identifier of each client allowed to seal.",
                ));
            } else if admitted
                .as_ref()
                .is_some_and(|admitted| !admitted.contains(client.as_str()))
            {
                findings.push(finding(
                    "document-generation.runtime.seal-client-not-admitted",
                    pointer,
                    if several_issuers {
                        format!(
                            "signing.seals.{id}.allowedClients names a client that no issuer under \
                             authentication.oidc.issuers lists, and with several issuers each seal \
                             client is listed by the one issuer that issues its tokens"
                        )
                    } else {
                        format!(
                            "signing.seals.{id}.allowedClients names a client that \
                             no issuer under authentication.oidc.issuers admits, so its token never reaches the \
                             seal"
                        )
                    },
                    "Add the client to an issuer's allowedClients under authentication.oidc.issuers, or remove it from the seal.",
                ));
            }
        }
    }
    findings
}

/// An absolute path to a file with no `.` or `..` segment.
fn is_plain_absolute(path: &Path) -> bool {
    use std::path::Component;
    path.is_absolute()
        && path.file_name().is_some()
        && path
            .to_str()
            .is_some_and(|text| !text.ends_with('/') && !text.contains("//"))
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
}

/// A finding of the bundle and runtime read together.
struct BindingFinding {
    severity: Severity,
    /// Placed at the mapping key at the pointer rather than at its value.
    at_key: bool,
    finding: Finding,
}

/// Record a sealed document served by a runtime without signing.
pub(crate) fn record_seal_binding_posture(
    runtime: &DocumentGenerationRuntime,
    manifest: &Manifest,
    path: &Path,
    posture: &mut PostureReport,
) -> Vec<Diagnostic> {
    if runtime.signing.is_some() {
        return Vec::new();
    }
    let documents: Vec<_> = manifest
        .document_types
        .iter()
        .filter(|document| document.seal.is_some())
        .map(|document| document.id.as_str())
        .collect();
    if documents.is_empty() {
        return Vec::new();
    }
    posture.record(FoundSetting {
        setting: &DOCUMENT_GENERATION_SEALS_NOT_SERVED,
        pointer: Some("/signing".to_owned()),
        position: None,
        origin: SettingOrigin::Combination,
    });
    posture
        .diagnostics(path)
        .into_iter()
        .filter(|diagnostic| diagnostic.code == DOCUMENT_GENERATION_SEALS_NOT_SERVED.code)
        .map(|mut diagnostic| {
            diagnostic.message = format!(
                "Bundle document types {}: {}",
                documents.join(", "),
                diagnostic.message
            );
            diagnostic
        })
        .collect()
}

/// Resolve configured bindings. Unbound bundle seals are errors and unused
/// runtime seals are warnings.
fn seal_binding_findings(
    runtime: &DocumentGenerationRuntime,
    manifest: &Manifest,
) -> Vec<BindingFinding> {
    let Some(signing) = &runtime.signing else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let mut unbound: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut used = BTreeSet::new();
    for document in &manifest.document_types {
        let Some(seal) = document.seal.as_deref() else {
            continue;
        };
        used.insert(seal);
        if runtime.seal(seal).is_none() {
            unbound.entry(seal).or_default().push(document.id.as_str());
        }
    }
    for (seal, documents) in unbound {
        findings.push(BindingFinding {
            severity: Severity::Error,
            at_key: false,
            finding: Finding {
                code: "document-generation.runtime.seal-not-bound",
                pointer: "/signing/seals".to_owned(),
                message: format!(
                    "the bundle issues document type {} under seal `{seal}`, which \
                     signing.seals does not bind",
                    documents.join(", ")
                ),
                action: format!(
                    "Declare signing.seals.{seal} in the runtime file, or correct the `seal` \
                     member of the document type in document-generation.yaml."
                ),
            },
        });
    }
    for id in signing.seals.keys() {
        if !used.contains(id.as_str()) {
            findings.push(BindingFinding {
                severity: Severity::Warning,
                at_key: true,
                finding: Finding {
                    code: "document-generation.runtime.seal-unused",
                    pointer: seal_pointer(id.as_str()),
                    message: format!(
                        "signing.seals.{id} is bound to no document type of the bundle"
                    ),
                    action: "Name the seal in the `seal` member of a document type in \
                             document-generation.yaml, or remove it from the runtime file."
                        .to_owned(),
                },
            });
        }
    }
    findings
}

/// Check the verified package's manifest against the runtime's seals before
/// serving: the same resolution `registry-document-generation check` reports, without file
/// positions. An error is a document type whose seal the runtime does not
/// bind, refused as a runtime problem. On success it returns a warning for
/// each configured seal no document type uses. The posture check handles a
/// runtime without a `signing` block.
pub fn validate_seal_bindings(
    runtime: &DocumentGenerationRuntime,
    manifest: &Manifest,
) -> Result<Vec<Diagnostic>, DocumentGenerationProblem> {
    let (mut errors, mut warnings) = (Vec::new(), Vec::new());
    for BindingFinding {
        severity, finding, ..
    } in seal_binding_findings(runtime, manifest)
    {
        let mut diagnostic = Diagnostic::error(
            finding.code,
            finding.pointer,
            finding.message,
            finding.action,
        );
        diagnostic.artifact = Some(RUNTIME_KIND.to_owned());
        diagnostic.severity = severity;
        if severity == Severity::Error {
            errors.push(diagnostic);
        } else {
            warnings.push(diagnostic);
        }
    }
    if errors.is_empty() {
        Ok(warnings)
    } else {
        errors.extend(warnings);
        Err(DocumentGenerationProblem::new(
            ProblemKind::RuntimeInvalid,
            "the runtime configuration does not bind every seal the bundle names",
        )
        .with_diagnostics(errors))
    }
}

/// A value that satisfies the member at `pointer`, so a deferred expression
/// never decides whether its neighbours decode.
fn stand_in_for(pointer: &str) -> &'static str {
    match pointer {
        "/listener/bind" => "127.0.0.1:8080",
        "/metricsListener/bind" => "127.0.0.1:9108",
        "/metricsListener/networkExposure" => "private-address",
        "/authentication/callContext/trustDomain" => "https://stand-in.invalid",
        "/authentication/callContext/jwksSource/type" => "static",
        "/package/root" => "/",
        "/package/expectedDigest" => {
            "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        }
        "/audit/destination" => "file",
        "/audit/path" => "/audit.jsonl",
        _ if pointer.starts_with("/signing/seals/")
            && pointer.ends_with("/timestampAuthority/url") =>
        {
            "https://stand-in.invalid/"
        }
        _ if pointer.starts_with("/signing/seals/")
            && pointer.ends_with("/certificateChainFile") =>
        {
            "/stand-in.pem"
        }
        _ => registry_platform_config::DEFAULT_STAND_IN,
    }
}

fn pointer_of(dotted: &str) -> String {
    dotted
        .split('.')
        .map(|segment| format!("/{}", escape_pointer_segment(segment)))
        .collect()
}

/// The code and fix for a shared package or secret provider refusal.
fn block_finding(error: &ConfigBlockError) -> Finding {
    let (code, action) = match error.kind() {
        ConfigBlockErrorKind::RelativePath => (
            "document-generation.runtime.relative-path",
            "Write the path as an absolute path with no `.` or `..` segment.",
        ),
        ConfigBlockErrorKind::InvalidDigest => (
            "document-generation.runtime.invalid-package-digest",
            "Write package.expectedDigest as the `sha256:` digest `registry-document-generation package` \
             printed, or remove it.",
        ),
        ConfigBlockErrorKind::NoSecretProvider => (
            "document-generation.runtime.no-secret-provider",
            "Declare secretProviders.file with an absolute root, \
             secretProviders.environment: {}, or both.",
        ),
        ConfigBlockErrorKind::InvalidSecretReference => (
            "document-generation.runtime.invalid-secret-reference",
            "Write the reference as secret:file/<name> or secret:env/<NAME>.",
        ),
        ConfigBlockErrorKind::SecretProviderDisabled => (
            "document-generation.runtime.undeclared-secret-provider",
            "Declare the provider the message names under secretProviders, or reference a \
             declared one.",
        ),
        _ => (
            "document-generation.runtime.invalid-block",
            "Correct the member as the message describes.",
        ),
    };
    Finding {
        code,
        pointer: pointer_of(error.field()),
        message: error.to_string(),
        action: action.to_owned(),
    }
}

/// The refusal of the audit block under this file's codes.
fn audit_finding(error: &AuditDestinationError) -> Finding {
    let code = match error {
        AuditDestinationError::MissingPath => "document-generation.runtime.missing-audit-path",
        AuditDestinationError::MissingRetainDays => {
            "document-generation.runtime.missing-audit-retention-days"
        }
        AuditDestinationError::FileOnlyField { .. } => {
            "document-generation.runtime.file-only-audit-member"
        }
        AuditDestinationError::RelativePath
        | AuditDestinationError::InvalidPathComponent
        | AuditDestinationError::NoFileName
        | AuditDestinationError::FileNameTooLong { .. }
        | AuditDestinationError::PathNamesReservedCompanion { .. } => {
            "document-generation.runtime.invalid-audit-path"
        }
        _ => "document-generation.runtime.invalid-audit",
    };
    Finding {
        code,
        pointer: error.pointer(),
        message: error.to_string(),
        action: error.suggested_action().to_owned(),
    }
}

fn check_package(
    runtime: &DocumentGenerationRuntime,
) -> Result<Option<crate::Bundle>, (String, bool)> {
    use registry_platform_config::package::PackageErrorKind;

    match runtime.package.root.try_exists() {
        Ok(false) => return Ok(None),
        Ok(true) => {}
        Err(_) => {
            return Err((
                "the configured package root could not be read".to_owned(),
                true,
            ))
        }
    }
    let verified = runtime
        .package
        .verify_package(&package_limits(), "registry-document-generation package")
        .map_err(|error| {
            (
                error.to_string(),
                matches!(error.kind(), PackageErrorKind::Io { .. }),
            )
        })?;
    crate::Bundle::load_package(&runtime.package.root, &verified)
        .map(Some)
        .map_err(|error| (error.to_string(), false))
}

/// Verify the shared package envelope, apply the optional digest pin, then
/// bind the exact captured product bytes that rendering will consume.
pub fn load_package(
    runtime: &DocumentGenerationRuntime,
) -> Result<crate::Bundle, DocumentGenerationProblem> {
    let verified = runtime
        .package
        .verify_package(&package_limits(), "registry-document-generation package")
        .map_err(package_problem)?;
    crate::Bundle::load_package(&runtime.package.root, &verified)
}

/// Product bounds for authored and deployed Document Generation packages.
pub fn package_limits() -> registry_platform_config::package::PackageLimits {
    registry_platform_config::package::PackageLimits::default()
}

pub(crate) fn package_problem(
    error: registry_platform_config::package::PackageError,
) -> DocumentGenerationProblem {
    use registry_platform_config::package::PackageErrorKind;

    let kind = match error.kind() {
        PackageErrorKind::SumFileMissing => ProblemKind::PackageChecksumsMissing,
        PackageErrorKind::DigestMismatch(_) => ProblemKind::RuntimeInvalid,
        _ => ProblemKind::BundleTampered,
    };
    DocumentGenerationProblem::new(kind, error.to_string())
}

fn invalid(message: impl Into<String>) -> DocumentGenerationProblem {
    DocumentGenerationProblem::new(ProblemKind::RuntimeInvalid, message)
}

/// Resolve a secret reference under the providers the runtime declares.
pub fn resolve_secret(
    runtime: &DocumentGenerationRuntime,
    witness: Option<&DevelopmentWitness>,
    reference: &str,
) -> Result<Vec<u8>, DocumentGenerationProblem> {
    let resolver = runtime
        .secret_providers
        .resolver(witness)
        .map_err(|err| invalid(format!("secretProviders: {err}")))?;
    let secret = resolver
        .resolve(reference)
        .map_err(|err| invalid(format!("{err}")))?;
    Ok(secret.expose_secret().to_vec())
}

/// Resolve a secret reference into a buffer that is erased when dropped,
/// keeping the resolver's value-free reason for a refusal.
pub fn resolve_protected_secret(
    runtime: &DocumentGenerationRuntime,
    witness: Option<&DevelopmentWitness>,
    reference: &str,
) -> Result<registry_platform_config::ProtectedSecret, registry_platform_config::SecretError> {
    runtime
        .secret_providers
        .resolver(witness)?
        .resolve(reference)
}

/// Resolve a public document, such as a static JWKS or a PEM CA bundle, under
/// the providers the runtime declares. Group and other may read the file.
pub fn resolve_public_document(
    runtime: &DocumentGenerationRuntime,
    witness: Option<&DevelopmentWitness>,
    reference: &str,
) -> Result<registry_platform_config::ProtectedSecret, registry_platform_config::SecretError> {
    runtime
        .secret_providers
        .resolver(witness)?
        .resolve_public_document(reference)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    /// A canonical temporary directory: the loader refuses a path through a
    /// symbolic link, and the system temporary directory is one on some
    /// hosts.
    fn home() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("deployment home");
        let path = dir.path().canonicalize().expect("canonical home");
        (dir, path)
    }

    const HEAD: &str = "apiVersion: id.registrystack.org/formats/document-generation/runtime/v1alpha1\nkind: DocumentGenerationRuntimeConfig\n";

    fn minimal(home: &Path) -> String {
        format!(
            "{HEAD}listener:\n  bind: 127.0.0.1:8080\npackage:\n  root: /srv/render/package\nsecretProviders:\n  file:\n    root: {secrets}\nauthentication:\n  apiKeyRef: secret:file/api.key\naudit:\n  path: /var/lib/render/audit/render.jsonl\n  retentionDays: 90\n",
            secrets = home.join("secrets").display(),
        )
    }

    /// The `oidc` authentication block with one issuer entry listing `portal`.
    const OIDC_ONE_ISSUER: &str = "oidc:\n    issuers:\n      main:\n        issuer: https://issuer.example.test\n        audience: https://render.example.test\n        allowedClients: [portal]";
    /// The `oidc` authentication block with one issuer entry listing two clients.
    const OIDC_TWO_CLIENTS: &str = "oidc:\n    issuers:\n      main:\n        issuer: https://issuer.example.test\n        audience: https://render.example.test\n        allowedClients: [portal, records-service]";

    /// An entry of the `issuers` map, for `issuer_entries`.
    fn issuer_entry(id: &str, issuer: &str, clients: &str, extra: &str) -> String {
        format!("      {id}:\n        issuer: {issuer}\n        audience: https://render.example.test\n        allowedClients: {clients}\n{extra}")
    }

    /// The runtime of `minimal` with `oidc` authentication over `entries`, and
    /// `siblings` written beside `issuers`.
    fn with_issuers(home: &Path, entries: &str, siblings: &str) -> String {
        minimal(home).replace(
            "apiKeyRef: secret:file/api.key",
            &format!("oidc:\n{siblings}    issuers:\n{entries}"),
        )
    }

    const DEVELOPMENT_POSTURE: DeclaredPosture = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };

    fn load_development_text(
        home: &Path,
        text: &str,
    ) -> Result<DocumentGenerationRuntime, DocumentGenerationProblem> {
        load_text(home, text, DEVELOPMENT_POSTURE)
    }

    fn load_text(
        home: &Path,
        text: &str,
        declared: DeclaredPosture,
    ) -> Result<DocumentGenerationRuntime, DocumentGenerationProblem> {
        let file = home.join("runtime.yaml");
        std::fs::write(&file, text).expect("runtime file");
        load_with_positions(&file, declared).map(|(loaded, _)| loaded.config)
    }

    /// The code and pointer of every finding of a refused file.
    fn codes(problem: &DocumentGenerationProblem) -> Vec<(&str, &str)> {
        problem
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Error)
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect()
    }

    fn first_error(problem: &DocumentGenerationProblem) -> &Diagnostic {
        problem
            .diagnostics
            .iter()
            .find(|finding| finding.severity == Severity::Error)
            .expect("one refusing diagnostic")
    }

    fn refused(home: &Path, text: &str, declared: DeclaredPosture) -> DocumentGenerationProblem {
        let problem = load_text(home, text, declared).expect_err("the runtime file is refused");
        assert_eq!(problem.kind, ProblemKind::RuntimeInvalid);
        problem
    }

    #[cfg(unix)]
    fn assert_unsafe_runtime(problem: DocumentGenerationProblem) {
        let diagnostic = problem
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "platform.runtime-config.unsafe-file")
            .expect("the ownership refusal is reported");
        assert!(diagnostic.message.contains("is writable by its group"));
        assert!(diagnostic.suggested_action.contains("chmod g-w "));
    }

    #[cfg(unix)]
    #[test]
    fn runtime_loader_ownership_accepts_an_owner_writable_file_in_a_private_directory() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_directory, home) = home();
        let path = home.join("runtime.yaml");
        std::fs::write(&path, minimal(&home)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        load_with_positions(&path, DEVELOPMENT_POSTURE)
            .expect("an owner-writable runtime in a private directory loads");
    }

    #[cfg(unix)]
    #[test]
    fn runtime_loader_ownership_refuses_a_group_writable_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_directory, home) = home();
        let path = home.join("runtime.yaml");
        std::fs::write(&path, minimal(&home)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        let result = load(&path);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        assert_unsafe_runtime(result.expect_err("a group-writable runtime is refused"));
    }

    #[cfg(unix)]
    #[test]
    fn runtime_loader_ownership_refuses_a_group_writable_ancestor() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_directory, home) = home();
        let writable = home.join("writable");
        std::fs::create_dir(&writable).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o770)).unwrap();
        let path = writable.join("runtime.yaml");
        std::fs::write(&path, minimal(&home)).unwrap();
        let result = load(&path);
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_unsafe_runtime(
            result.expect_err("a runtime below a group-writable directory is refused"),
        );
    }

    #[test]
    fn the_runtime_configuration_is_read_through_the_shared_loader() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        std::fs::write(&file, minimal(&home)).expect("runtime file");
        let (loaded, _) =
            load_with_positions(&file, DEVELOPMENT_POSTURE).expect("the minimal runtime loads");
        let (runtime, digest) = (loaded.config, loaded.effective_digest);
        assert_eq!(runtime.listener.bind.socket_addr().port(), 8080);
        assert_eq!(runtime.package.root, PathBuf::from("/srv/render/package"));
        assert!(
            registry_platform_config::is_sha256_label(&digest),
            "{digest}"
        );

        let problem = refused(
            &home,
            &minimal(&home).replace(
                "apiVersion: id.registrystack.org/formats/document-generation/runtime/v1alpha1",
                "apiVersion: render.registrystack.org/v1alpha1",
            ),
            DEFAULT_POSTURE,
        );
        assert_eq!(
            codes(&problem),
            [("config.unsupported-api-version", "/apiVersion")]
        );
    }

    #[test]
    fn retired_runtime_points_to_the_new_kind_version_and_scopes() {
        let (_dir, home) = home();
        let previous = minimal(&home)
            .replace(
                RUNTIME_API_VERSION,
                "id.registrystack.org/formats/render/runtime/v1alpha1",
            )
            .replace(RUNTIME_KIND, "RenderRuntimeConfig");
        let problem = refused(&home, &previous, DEFAULT_POSTURE);
        let action = &first_error(&problem).suggested_action;
        for expected in [
            RUNTIME_KIND,
            RUNTIME_API_VERSION,
            "document-generation:render",
            "document-generation:seal",
        ] {
            assert!(action.contains(expected), "{action}");
        }
    }

    #[test]
    fn cfg_change_2_the_retired_api_version_names_every_rename() {
        let (_dir, home) = home();
        let problem = refused(
            &home,
            &minimal(&home).replace(
                "apiVersion: id.registrystack.org/formats/document-generation/runtime/v1alpha1",
                "apiVersion: registry.registrystack.org/render-runtime/v1alpha1",
            ),
            DEFAULT_POSTURE,
        );
        assert_eq!(
            codes(&problem),
            [("config.retired-api-version", "/apiVersion")]
        );
        let action = &first_error(&problem).suggested_action;
        for rename in [
            "id.registrystack.org/formats/document-generation/runtime/v1alpha1",
            "listener.shutdownGraceMilliseconds",
            "limits.maximumOutputBytes",
            "limits.maximumRequestBytes",
            "limits.maximumConcurrentRenders",
            "audit.retentionDays",
        ] {
            assert!(action.contains(rename), "{rename}: {action}");
        }
    }

    #[test]
    fn the_listener_bind_is_required() {
        let (_dir, home) = home();
        let text = minimal(&home).replace("listener:\n  bind: 127.0.0.1:8080\n", "");
        let problem = refused(&home, &text, DEVELOPMENT_POSTURE);
        assert_eq!(first_error(&problem).code, "config.missing-key");
        assert!(
            first_error(&problem).message.contains("listener"),
            "{:?}",
            problem.diagnostics
        );
    }

    #[test]
    fn cfg_change_2_removed_keys_name_their_replacements() {
        let (_dir, home) = home();
        let audit_path = "  path: /var/lib/render/audit/render.jsonl\n";
        for (text, pointer, replacement) in [
            (
                minimal(&home).replace("listener:\n  bind:", "server:\n  bind:"),
                "/server",
                "listener.bind",
            ),
            (
                minimal(&home).replace("package:\n  root:", "bundle:\n  path:"),
                "/bundle",
                "package.root",
            ),
            (
                minimal(&home).replace(
                    "  bind: 127.0.0.1:8080\n",
                    "  bind: 127.0.0.1:8080\n  shutdownGraceSeconds: 30\n",
                ),
                "/listener/shutdownGraceSeconds",
                "times 1000",
            ),
            (
                format!("{}limits:\n  maxOutputBytes: 1024\n", minimal(&home)),
                "/limits/maxOutputBytes",
                "limits.maximumOutputBytes",
            ),
            (
                format!("{}limits:\n  maxRequestBodyBytes: 1024\n", minimal(&home)),
                "/limits/maxRequestBodyBytes",
                "limits.maximumRequestBytes",
            ),
            (
                format!("{}limits:\n  maxConcurrency: 2\n", minimal(&home)),
                "/limits/maxConcurrency",
                "limits.maximumConcurrentRenders",
            ),
            (
                minimal(&home).replace(
                    "  path: /var/lib/render/audit/render.jsonl\n  retentionDays: 90\n",
                    "  directory: /var/lib/render/audit\n",
                ),
                "/audit/directory",
                "audit.path",
            ),
            (
                minimal(&home).replace(
                    audit_path,
                    &format!("{audit_path}  integrityKeyRef: secret:file/audit.key\n"),
                ),
                "/audit/integrityKeyRef",
                "not hash-chained",
            ),
            (
                minimal(&home).replace(
                    audit_path,
                    &format!("{audit_path}  maxSegmentBytes: 67108864\n"),
                ),
                "/audit/maxSegmentBytes",
                "audit.rotateBytes",
            ),
            (
                minimal(&home).replace(audit_path, &format!("{audit_path}  retainDays: 30\n")),
                "/audit/retainDays",
                "audit.retentionDays",
            ),
            (
                minimal(&home).replace("authentication:\n", "auth:\n"),
                "/auth",
                "Rename `auth` to `authentication`",
            ),
        ] {
            let problem = refused(&home, &text, DEFAULT_POSTURE);
            let removed = problem
                .diagnostics
                .iter()
                .find(|diagnostic| diagnostic.code == "config.removed-key")
                .unwrap_or_else(|| panic!("{pointer}: {:?}", problem.diagnostics));
            assert_eq!(removed.path, pointer);
            assert!(
                removed.suggested_action.contains(replacement),
                "{pointer}: {}",
                removed.suggested_action
            );
        }
    }

    #[test]
    fn package_and_audit_paths_must_be_absolute() {
        let (_dir, home) = home();
        for (text, expected) in [
            (
                minimal(&home).replace("root: /srv/render/package", "root: ../package"),
                ("document-generation.runtime.relative-path", "/package/root"),
            ),
            (
                minimal(&home).replace(
                    "path: /var/lib/render/audit/render.jsonl",
                    "path: audit/render.jsonl",
                ),
                (
                    "document-generation.runtime.invalid-audit-path",
                    "/audit/path",
                ),
            ),
        ] {
            assert_eq!(
                codes(&refused(&home, &text, DEVELOPMENT_POSTURE)),
                [expected]
            );
        }
    }

    /// The runtime schema types `secretProviders.file` and `.environment` as
    /// a bare reference, so a null member is refused as a null.
    #[test]
    fn a_null_secret_provider_is_refused() {
        let (_dir, home) = home();
        for (member, pointer) in [
            ("file", "/secretProviders/file"),
            ("environment", "/secretProviders/environment"),
        ] {
            let text = minimal(&home).replace(
                &format!(
                    "secretProviders:\n  file:\n    root: {}\n",
                    home.join("secrets").display()
                ),
                &format!("secretProviders:\n  {member}:\n"),
            );
            let problem = refused(&home, &text, DEFAULT_POSTURE);
            assert!(
                codes(&problem).contains(&("config.null-value", pointer)),
                "{member}: {:?}",
                codes(&problem)
            );
        }
    }

    #[test]
    fn a_secret_reference_must_name_a_declared_provider() {
        let (_dir, home) = home();
        let text = minimal(&home).replace(
            "apiKeyRef: secret:file/api.key",
            "apiKeyRef: secret:env/DOCUMENT_GENERATION_API_KEY",
        );
        let problem = refused(&home, &text, DEVELOPMENT_POSTURE);
        assert_eq!(
            codes(&problem),
            [(
                "document-generation.runtime.undeclared-secret-provider",
                "/authentication/apiKeyRef"
            )]
        );
        assert!(
            first_error(&problem)
                .message
                .contains("secretProviders.environment"),
            "{}",
            first_error(&problem).message
        );

        let text = text.replace(
            "secretProviders:\n",
            "secretProviders:\n  environment: {}\n",
        );
        load_development_text(&home, &text)
            .expect("the declared environment provider admits the reference");

        let text = minimal(&home).replace(
            &format!(
                "secretProviders:\n  file:\n    root: {}\n",
                home.join("secrets").display()
            ),
            "secretProviders: {}\n",
        );
        let problem = refused(&home, &text, DEVELOPMENT_POSTURE);
        assert_eq!(
            codes(&problem),
            [
                (
                    "document-generation.runtime.no-secret-provider",
                    "/secretProviders"
                ),
                (
                    "document-generation.runtime.undeclared-secret-provider",
                    "/authentication/apiKeyRef"
                ),
            ]
        );
    }

    #[test]
    fn environment_expressions_substitute_values_but_never_secret_references() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        std::fs::write(
            &file,
            minimal(&home).replace(
                "root: /srv/render/package",
                "root: ${DOCUMENT_GENERATION_PACKAGE_ROOT:-/srv/render/default}",
            ),
        )
        .expect("runtime file");
        let (loaded, _) =
            load_with_positions(&file, DEVELOPMENT_POSTURE).expect("a defaulted expression loads");
        let runtime = loaded.config;
        assert_eq!(runtime.package.root, PathBuf::from("/srv/render/default"));

        let text = minimal(&home).replace(
            "apiKeyRef: secret:file/api.key",
            "apiKeyRef: ${DOCUMENT_GENERATION_API_KEY_REF:-secret:file/api.key}",
        );
        let problem = refused(&home, &text, DEFAULT_POSTURE);
        assert_eq!(first_error(&problem).path, "/authentication/apiKeyRef");
    }

    #[test]
    fn secrets_resolve_under_the_declared_file_root_only() {
        let (_dir, home) = home();
        let secrets = home.join("secrets");
        std::fs::create_dir_all(&secrets).expect("secret root");
        write_secret(&secrets.join("api.key"), b"from-the-declared-root");
        // A file beside the runtime file is not a secret root.
        write_secret(&home.join("audit.key"), b"beside-the-runtime-file");
        let file = home.join("runtime.yaml");
        std::fs::write(&file, minimal(&home)).unwrap();
        let (loaded, _) = load_with_positions(&file, DEVELOPMENT_POSTURE).unwrap();
        let runtime = loaded.config;
        assert_eq!(
            resolve_secret(
                &runtime,
                None,
                runtime
                    .authentication
                    .api_key_ref
                    .as_ref()
                    .expect("key mode")
                    .get(loaded.development.as_ref())
                    .map(|reference| reference.0.as_str())
                    .unwrap()
            )
            .expect("declared root"),
            b"from-the-declared-root"
        );
        resolve_secret(&runtime, None, "secret:file/audit.key")
            .expect_err("a file outside the declared root does not resolve");
    }

    fn with_audit(home: &Path, audit: &str) -> String {
        minimal(home).replace(
            "  path: /var/lib/render/audit/render.jsonl\n  retentionDays: 90\n",
            audit,
        )
    }

    #[test]
    fn the_audit_block_takes_the_shared_destination_shape() {
        let (_dir, home) = home();
        let file = load_development_text(
            &home,
            &with_audit(
                &home,
                "  path: /a/render.jsonl\n  rotateBytes: 1048576\n  retentionDays: 30\n",
            ),
        )
        .expect("a file destination with rotation and retention loads");
        match file.audit.destination().expect("destination") {
            AuditDestination::File(file) => {
                assert_eq!(file.path(), Path::new("/a/render.jsonl"));
                assert_eq!(file.rotate_bytes(), 1_048_576);
                assert_eq!(file.retain_days(), 30);
            }
            AuditDestination::Stdout | AuditDestination::Stderr => {
                panic!("file is the default destination")
            }
        }
        let stdout = load_development_text(&home, &with_audit(&home, "  destination: stdout\n"))
            .expect("a stdout destination loads");
        assert_eq!(
            stdout.audit.destination().expect("destination"),
            AuditDestination::Stdout
        );
    }

    #[test]
    fn an_audit_block_outside_the_shared_shape_is_refused() {
        let (_dir, home) = home();
        for (audit, code, pointer) in [
            (
                "  destination: file\n",
                "document-generation.runtime.missing-audit-path",
                "/audit",
            ),
            (
                "  path: /a/render.jsonl\n",
                "document-generation.runtime.missing-audit-retention-days",
                "/audit",
            ),
            (
                "  path: \"\"\n  retentionDays: 90\n",
                "document-generation.runtime.invalid-audit-path",
                "/audit/path",
            ),
            (
                "  destination: stdout\n  path: /a/render.jsonl\n",
                "document-generation.runtime.file-only-audit-member",
                "/audit/path",
            ),
            (
                "  destination: stdout\n  retentionDays: 7\n",
                "document-generation.runtime.file-only-audit-member",
                "/audit/retentionDays",
            ),
            (
                "  path: /a/render.jsonl\n  rotateBytes: 1024\n  retentionDays: 90\n",
                "config.out-of-range",
                "/audit/rotateBytes",
            ),
            (
                "  path: /a/render.jsonl\n  retentionDays: 0\n",
                "config.out-of-range",
                "/audit/retentionDays",
            ),
            (
                "  path: /a/render.jsonl\n  retentionDays: 36501\n",
                "config.out-of-range",
                "/audit/retentionDays",
            ),
            (
                "  path: /a/../render.jsonl\n  retentionDays: 90\n",
                "document-generation.runtime.invalid-audit-path",
                "/audit/path",
            ),
        ] {
            let problem = refused(&home, &with_audit(&home, audit), DEVELOPMENT_POSTURE);
            assert_eq!(codes(&problem), [(code, pointer)], "{audit}");
        }
        // The message names the member as this file spells it.
        let problem = refused(
            &home,
            &with_audit(&home, "  destination: stdout\n  retentionDays: 7\n"),
            DEVELOPMENT_POSTURE,
        );
        assert_eq!(
            first_error(&problem).message,
            "audit.retentionDays applies only when audit.destination is file"
        );
    }

    fn write_secret(path: &Path, bytes: &[u8]) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(path, bytes).expect("secret file");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("secret mode");
    }

    #[test]
    fn container_private_exposure_is_explicit_and_still_refuses_public_addresses() {
        let (_dir, home) = home();
        let text = minimal(&home)
            .replace("apiKeyRef: secret:file/api.key", OIDC_ONE_ISSUER)
            .replace(
                "bind: 127.0.0.1:8080",
                "bind: 0.0.0.0:8080\n  networkExposure: container-private",
            );
        assert!(
            load_text(&home, &text, DEFAULT_POSTURE).is_ok(),
            "container-private wildcard must load"
        );
        let public = text.replace("0.0.0.0:8080", "203.0.113.9:8080");
        assert!(
            load_text(&home, &public, DEFAULT_POSTURE).is_err(),
            "public address stays refused"
        );
    }

    #[test]
    fn oidc_is_an_explicit_alternative_to_the_shared_key() {
        let (_dir, home) = home();
        let oidc = OIDC_ONE_ISSUER;
        let text = minimal(&home).replace("apiKeyRef: secret:file/api.key", oidc);
        assert!(
            load_text(&home, &text, DEFAULT_POSTURE).is_ok(),
            "OIDC runtime loads without caller API key"
        );
        let both = text.replace(
            "authentication:\n",
            "authentication:\n  apiKeyRef: secret:file/api.key\n",
        );
        assert!(
            load_development_text(&home, &both).is_err(),
            "no ambiguous authentication fallback"
        );
        assert!(load_development_text(
            &home,
            &minimal(&home).replace("apiKeyRef: secret:file/api.key", "{}")
        )
        .is_err());
    }

    const AUTHENTICATION_WITH_CALL_CONTEXT: &str = "authentication:
  callContext:
    trustDomain: https://session.example.test
    jwksSource:
      type: static
      documentRef: secret:file/session.json
";

    #[test]
    fn call_context_with_the_development_key_is_refused_at_load() {
        let (_dir, home) = home();
        let text = minimal(&home).replace("authentication:\n", AUTHENTICATION_WITH_CALL_CONTEXT);
        let problem = refused(&home, &text, DEVELOPMENT_POSTURE);
        let diagnostic = first_error(&problem);
        assert_eq!(
            diagnostic.code,
            "document-generation.runtime.call-context-without-oidc"
        );
        assert_eq!(diagnostic.path, "/authentication/callContext");
        assert_eq!(
            diagnostic.message,
            "authentication.callContext needs authentication.oidc. The loopback development key has no audience to bind a call context to."
        );
        assert_eq!(
            diagnostic.suggested_action,
            "Remove authentication.callContext, or use authentication.oidc."
        );
    }

    #[test]
    fn oidc_call_context_refuses_explicit_null() {
        let (_dir, home) = home();
        let text = minimal(&home).replace(
            "apiKeyRef: secret:file/api.key",
            &format!("{OIDC_ONE_ISSUER}\n  callContext: null"),
        );
        let (loaded, checked) = refusals_of_load_and_check(&home, &text);
        let expected = [(
            "config.null-value".to_owned(),
            "/authentication/callContext".to_owned(),
        )];
        assert_eq!(loaded, expected);
        assert_eq!(checked, expected);
    }

    #[test]
    fn oidc_call_context_requires_a_file_provider_even_with_issuer_discovery() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        let file_provider = format!(
            "secretProviders:\n  file:\n    root: {}\n",
            home.join("secrets").display()
        );
        let discovery = minimal(&home)
            .replace("apiKeyRef: secret:file/api.key", OIDC_ONE_ISSUER)
            .replace(&file_provider, "");
        load_text(&home, &discovery, DEFAULT_POSTURE).expect("discovery needs no provider");
        let offline = check_runtime_only(&file, false, None, DEFAULT_POSTURE);
        assert!(offline.diagnostics.is_empty(), "{:?}", offline.diagnostics);

        let context = discovery.replace("authentication:\n", AUTHENTICATION_WITH_CALL_CONTEXT);
        for providers in ["", "secretProviders:\n  environment: {}\n"] {
            let text = format!("{context}{providers}");
            let problem = refused(&home, &text, DEFAULT_POSTURE);
            let offline = check_runtime_only(&file, false, None, DEFAULT_POSTURE);
            for diagnostics in [&problem.diagnostics, &offline.diagnostics] {
                let [diagnostic] = diagnostics.as_slice() else {
                    panic!("expected one provider refusal for {providers:?}: {diagnostics:?}");
                };
                assert_eq!(diagnostic.severity, Severity::Error);
                assert_eq!(
                    diagnostic.code,
                    "document-generation.runtime.undeclared-secret-provider"
                );
                assert_eq!(
                    diagnostic.path,
                    "/authentication/callContext/jwksSource/documentRef"
                );
                assert!(diagnostic.message.contains("secretProviders.file"));
                let action = &diagnostic.suggested_action;
                assert!(action.contains("secretProviders.file"), "{action}");
                assert!(
                    !action.contains("environment") && !action.contains("secret:env"),
                    "{action}"
                );
            }
        }
    }

    #[test]
    fn oidc_call_context_offline_check_needs_no_mounted_document_or_environment() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        let text = minimal(&home)
            .replace("apiKeyRef: secret:file/api.key", OIDC_ONE_ISSUER)
            .replace("authentication:\n", AUTHENTICATION_WITH_CALL_CONTEXT);
        load_text(&home, &text, DEFAULT_POSTURE)
            .expect("a declared file provider admits the reference");
        let offline = check_runtime_only(&file, false, None, DEFAULT_POSTURE);
        assert!(offline.diagnostics.is_empty(), "{:?}", offline.diagnostics);

        let deferred = text.replace("https://session.example.test", "${SESSION_ORIGIN}");
        assert_ne!(deferred, text);
        std::fs::write(&file, deferred).expect("runtime file");
        let offline = check_runtime_only(&file, false, None, DEFAULT_POSTURE);
        assert!(offline.diagnostics.is_empty(), "{:?}", offline.diagnostics);
        assert!(!offline.unavailable);
    }

    #[test]
    fn deferred_call_context_still_checks_the_file_provider() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        let text = minimal(&home)
            .replace("apiKeyRef: secret:file/api.key", OIDC_ONE_ISSUER)
            .replace("authentication:\n", AUTHENTICATION_WITH_CALL_CONTEXT)
            .replace("https://session.example.test", "${SESSION_ORIGIN}")
            .replace("type: static", "type: ${SOURCE_TYPE}");
        assert!(text.contains("${SESSION_ORIGIN}") && text.contains("${SOURCE_TYPE}"));
        let check = |text: &str| {
            std::fs::write(&file, text).expect("runtime file");
            check_runtime_only(&file, false, None, DEFAULT_POSTURE)
        };
        let pointer = "/authentication/callContext/jwksSource/documentRef";
        let disabled = text.replace(
            &format!("  file:\n    root: {}\n", home.join("secrets").display()),
            "  environment: {}\n",
        );
        let refused = check(&disabled);
        let [diagnostic] = refused.diagnostics.as_slice() else {
            panic!("expected one provider refusal: {:?}", refused.diagnostics);
        };
        assert_eq!(diagnostic.severity, Severity::Error);
        assert_eq!(
            diagnostic.code,
            "document-generation.runtime.undeclared-secret-provider"
        );
        assert_eq!(diagnostic.path, pointer);
        assert!(diagnostic.suggested_action.contains("secretProviders.file"));

        let valid = check(&text);
        assert!(valid.diagnostics.is_empty(), "{:?}", valid.diagnostics);

        let substituted = text.replace("secret:file/session.json", "secret:file/${SESSION_JWKS}");
        let refused = check(&substituted);
        let [diagnostic] = refused.diagnostics.as_slice() else {
            panic!("expected one refusal: {:?}", refused.diagnostics);
        };
        assert_eq!(diagnostic.severity, Severity::Error);
        assert_eq!(diagnostic.code, "config.substitution-not-allowed");
        assert_eq!(diagnostic.path, pointer);
    }

    #[test]
    fn an_issuer_set_holds_one_entry_per_issuer_id() {
        let (_dir, home) = home();
        let entries = format!(
            "{}{}",
            issuer_entry(
                "staff",
                "https://id.example.test/realms/staff",
                "[portal]",
                ""
            ),
            issuer_entry(
                "partners",
                "https://login.partner.example/v2.0",
                "[batch]",
                ""
            ),
        );
        let runtime = load_text(&home, &with_issuers(&home, &entries, ""), DEFAULT_POSTURE)
            .expect("two issuers load");
        let oidc = runtime.authentication.oidc.expect("oidc authentication");
        let ids: Vec<&str> = oidc.issuers.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, ["partners", "staff"]);
    }

    #[test]
    fn the_members_of_the_old_issuer_block_are_refused_with_their_replacement() {
        let (_dir, home) = home();
        let old = "oidc:\n    issuer: https://issuer.example.test\n    audience: https://render.example.test\n    allowInsecureHttp: false\n    jwksSource:\n      type: discovery\n    allowedClients: [portal]\n    assertionIssuers:\n      portal: [https://assertion.example.test]";
        let text = minimal(&home).replace("apiKeyRef: secret:file/api.key", old);
        let problem = refused(&home, &text, DEFAULT_POSTURE);
        let mut removed: Vec<&str> = problem
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config.removed-key")
            .map(|diagnostic| {
                assert!(
                    diagnostic
                        .suggested_action
                        .contains("authentication.oidc.issuers.ISSUER_ID"),
                    "{}: {}",
                    diagnostic.path,
                    diagnostic.suggested_action
                );
                diagnostic.path.as_str()
            })
            .collect();
        removed.sort_unstable();
        assert_eq!(
            removed,
            [
                "/authentication/oidc/allowInsecureHttp",
                "/authentication/oidc/allowedClients",
                "/authentication/oidc/assertionIssuers",
                "/authentication/oidc/audience",
                "/authentication/oidc/issuer",
                "/authentication/oidc/jwksSource",
            ]
        );
    }

    /// Each refusal as its code and pointer.
    type Refusals = Vec<(String, String)>;

    /// The refusals of `text` as `load` and as `check` report them, both under
    /// the development posture.
    fn refusals_of_load_and_check(home: &Path, text: &str) -> (Refusals, Refusals) {
        let file = home.join("runtime.yaml");
        std::fs::write(&file, text).expect("runtime file");
        let pairs = |diagnostics: &[Diagnostic]| {
            diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.severity == Severity::Error)
                .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
                .collect::<Vec<_>>()
        };
        let loaded = match load_with_positions(&file, DEVELOPMENT_POSTURE) {
            Ok(_) => Vec::new(),
            Err(problem) => pairs(&problem.diagnostics),
        };
        let checked = check_runtime_with_bundle(&file, false, None, None, DEVELOPMENT_POSTURE);
        (loaded, pairs(&checked.diagnostics))
    }

    /// How many other locations the scope refusal of `text` lists.
    fn refusal_relations(home: &Path, text: &str) -> usize {
        let file = home.join("runtime.yaml");
        std::fs::write(&file, text).expect("runtime file");
        check_runtime_with_bundle(&file, false, None, None, DEVELOPMENT_POSTURE)
            .diagnostics
            .iter()
            .find(|diagnostic| {
                diagnostic.code == "document-generation.runtime.seal-scope-is-render-scope"
            })
            .map(|diagnostic| diagnostic.related.len())
            .expect("the scope refusal is reported")
    }

    #[test]
    fn assertion_issuers_are_read_through_the_shared_rule() {
        let (_dir, home) = home();
        let pointer = "/authentication/oidc/issuers/main/assertionIssuers";
        let too_many = (0..65)
            .map(|index| format!("        client{index}: [https://assertion.example.test]\n"))
            .collect::<String>();
        for (name, writes) in [
            ("an empty map", "        assertionIssuers: {}\n".to_owned()),
            (
                "a client with no authority",
                "        assertionIssuers:\n          portal: []\n".to_owned(),
            ),
            (
                "more clients than the bound",
                format!("        assertionIssuers:\n{too_many}"),
            ),
        ] {
            let text = with_issuers(
                &home,
                &issuer_entry("main", "https://issuer.example.test", "[portal]", &writes),
                "",
            );
            let problem = refused(&home, &text, DEFAULT_POSTURE);
            assert!(
                codes(&problem)
                    .iter()
                    .any(|(_, path)| path.starts_with(pointer)),
                "{name}: {:?}",
                codes(&problem)
            );
        }
        let listed = with_issuers(
            &home,
            &issuer_entry(
                "main",
                "https://issuer.example.test",
                "[portal]",
                "        assertionIssuers:\n          portal: [https://assertion.example.test]\n",
            ),
            "",
        );
        let runtime = load_text(&home, &listed, DEFAULT_POSTURE).expect("a listed authority loads");
        let oidc = runtime.authentication.oidc.expect("oidc");
        let (_, entry) = oidc.issuers.iter().next().expect("one entry");
        assert_eq!(
            entry.assertion_issuers["portal"],
            ["https://assertion.example.test"]
        );
    }

    #[test]
    fn with_several_issuers_every_seal_client_is_listed_by_an_issuer() {
        let (_dir, home) = home();
        let unrestricted = |id: &str, issuer: &str| issuer_entry(id, issuer, "unrestricted", "");
        let two = format!(
            "{}{}",
            unrestricted("ministry", "https://id.example.test"),
            unrestricted("partner", "https://login.partner.example")
        );
        // The seal block goes after `audit`, as `signing_text` writes it.
        let with_seal = |entries: &str| {
            format!(
                "{}assuranceProfile: local\nsigning:\n  seals:\n{SEAL}",
                with_issuers(&home, entries, "")
            )
        };
        let (loaded, checked) = refusals_of_load_and_check(&home, &with_seal(&two));
        let expected = (
            "document-generation.runtime.seal-client-not-admitted".to_owned(),
            "/signing/seals/ministry/allowedClients/0".to_owned(),
        );
        assert!(loaded.contains(&expected), "{loaded:?}");
        assert!(checked.contains(&expected), "{checked:?}");
        // One issuer that admits every client keeps admitting the seal client.
        let one = unrestricted("ministry", "https://id.example.test");
        let (loaded, checked) = refusals_of_load_and_check(&home, &with_seal(&one));
        assert!(loaded.is_empty(), "{loaded:?}");
        assert!(checked.is_empty(), "{checked:?}");
        // Listing the client under one of the two issuers admits it.
        let listed = format!(
            "{}{}",
            issuer_entry(
                "ministry",
                "https://id.example.test",
                "[records-service]",
                ""
            ),
            unrestricted("partner", "https://login.partner.example")
        );
        let (loaded, checked) = refusals_of_load_and_check(&home, &with_seal(&listed));
        assert!(loaded.is_empty(), "{loaded:?}");
        assert!(checked.is_empty(), "{checked:?}");
    }

    #[test]
    fn equal_route_scopes_are_refused_at_the_member_that_makes_them_equal() {
        let (_dir, home) = home();
        let entry = issuer_entry("main", "https://issuer.example.test", "[portal]", "");
        for (siblings, pointer) in [
            (
                "    renderScope: documents:use\n    sealScope: documents:use\n",
                "/authentication/oidc/sealScope",
            ),
            (
                "    renderScope: document-generation:seal\n",
                "/authentication/oidc/renderScope",
            ),
            (
                "    sealScope: document-generation:render\n",
                "/authentication/oidc/sealScope",
            ),
        ] {
            let text = with_issuers(&home, &entry, siblings);
            let (loaded, checked) = refusals_of_load_and_check(&home, &text);
            let related = refusal_relations(&home, &text);
            // The other member is listed when both are written.
            assert_eq!(
                related,
                usize::from(siblings.contains("renderScope") && siblings.contains("sealScope")),
                "{siblings}"
            );
            let expected = (
                "document-generation.runtime.seal-scope-is-render-scope".to_owned(),
                pointer.to_owned(),
            );
            assert!(loaded.contains(&expected), "{siblings}: {loaded:?}");
            assert!(checked.contains(&expected), "{siblings}: {checked:?}");
        }
        let distinct = with_issuers(
            &home,
            &entry,
            "    renderScope: documents:render\n    sealScope: documents:seal\n",
        );
        let (loaded, checked) = refusals_of_load_and_check(&home, &distinct);
        assert!(loaded.is_empty(), "{loaded:?}");
        assert!(checked.is_empty(), "{checked:?}");
    }

    #[test]
    fn development_only_issuer_members_are_refused_in_production_at_the_entry_path() {
        let (_dir, home) = home();
        for (extra, code, member) in [
            (
                "        allowInsecureHttp: true\n",
                "platform.posture.insecure-issuer-http",
                "allowInsecureHttp",
            ),
            (
                "        jwksSource:\n          type: test-issuer\n          documentRef: secret:file/jwks.json\n",
                "platform.posture.test-issuer",
                "jwksSource",
            ),
        ] {
            let text = with_issuers(
                &home,
                &issuer_entry("main", "https://issuer.example.test", "[portal]", extra),
                "",
            );
            let file = home.join("runtime.yaml");
            std::fs::write(&file, &text).expect("runtime file");
            let problem = load_with_positions(&file, DEFAULT_POSTURE)
                .map(|_| ())
                .expect_err("production refuses the development member");
            assert!(
                problem.diagnostics.iter().any(|diagnostic| diagnostic.code == code
                    && diagnostic.path == format!("/authentication/oidc/issuers/main/{member}")),
                "{member}: {:?}",
                codes(&problem)
            );
        }
    }

    #[test]
    fn production_runtime_accepts_a_loopback_http_issuer() {
        let (_dir, home) = home();
        let text = with_issuers(
            &home,
            &issuer_entry("main", "http://127.0.0.1:8082", "[portal]", ""),
            "",
        );
        let file = home.join("runtime.yaml");
        std::fs::write(&file, &text).expect("runtime file");
        let declared = DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        };
        load_with_positions(&file, declared).expect("production loads a loopback HTTP issuer");
    }

    #[test]
    fn unrestricted_clients_are_an_explicit_production_setting_found_by_the_loader_and_the_check() {
        let (_dir, home) = home();
        let listed = with_issuers(
            &home,
            &issuer_entry("staff", "https://id.example.test", "[portal]", ""),
            "",
        );
        let unrestricted = with_issuers(
            &home,
            &issuer_entry("staff", "https://id.example.test", "unrestricted", ""),
            "",
        );
        let file = home.join("runtime.yaml");
        std::fs::write(&file, &listed).expect("runtime file");
        let (loaded, _) = load_with_positions(&file, DEFAULT_POSTURE).expect("a listed set loads");
        assert!(loaded.posture.explicit_settings().is_empty());
        std::fs::write(&file, &unrestricted).expect("runtime file");
        let (loaded, _) =
            load_with_positions(&file, DEFAULT_POSTURE).expect("an unrestricted set loads");
        let found: Vec<_> = loaded
            .posture
            .explicit_settings()
            .iter()
            .map(|found| (found.setting.code, found.pointer.as_deref()))
            .collect();
        assert_eq!(
            found,
            [(
                "platform.posture.unrestricted-clients",
                Some("/authentication/oidc/issuers/staff/allowedClients")
            )]
        );
        let check = check_runtime(&file, true, None);
        let listed_by_check: Vec<_> = check
            .explicit_production_settings
            .iter()
            .map(|found| (found.setting.code, found.pointer.as_deref()))
            .collect();
        assert_eq!(listed_by_check, found);
    }

    #[test]
    fn two_issuers_with_the_same_iss_refuse_at_startup() {
        let (_dir, home) = home();
        let entries = format!(
            "{}{}",
            issuer_entry("alpha", "https://id.example.test", "[portal]", ""),
            issuer_entry("beta", "https://id.example.test", "[batch]", ""),
        );
        let text = with_issuers(&home, &entries, "");
        let problem = refused(&home, &text, DEFAULT_POSTURE);
        let duplicate = problem
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "platform.oidc.duplicate-issuer")
            .unwrap_or_else(|| panic!("{:?}", problem.diagnostics));
        assert_eq!(duplicate.path, "/authentication/oidc/issuers/beta/issuer");
        assert!(duplicate.source.is_some(), "the finding is positioned");
        assert_eq!(duplicate.related.len(), 1, "the first entry is related");
    }

    #[test]
    fn a_client_listed_by_two_issuers_is_refused_at_the_second_listing() {
        let (_dir, home) = home();
        let entries = format!(
            "{}{}",
            issuer_entry("alpha", "https://id.example.test", "[portal]", ""),
            issuer_entry("beta", "https://login.partner.example", "[portal]", ""),
        );
        let problem = refused(&home, &with_issuers(&home, &entries, ""), DEFAULT_POSTURE);
        assert!(
            codes(&problem).contains(&(
                "platform.oidc.client-in-two-issuers",
                "/authentication/oidc/issuers/beta/allowedClients/0"
            )),
            "{:?}",
            codes(&problem)
        );
    }

    #[test]
    fn an_entry_states_the_token_type_and_the_scope_claim_it_admits() {
        let (_dir, home) = home();
        let extra = "        accessTokenType: JWT\n        scopeClaim: scp\n";
        let text = with_issuers(
            &home,
            &issuer_entry("staff", "https://id.example.test", "[portal]", extra),
            "",
        );
        let file = home.join("runtime.yaml");
        std::fs::write(&file, &text).expect("runtime file");
        let (loaded, _) = load_with_positions(&file, DEFAULT_POSTURE).expect("loads");
        let codes: Vec<&str> = loaded
            .posture
            .explicit_settings()
            .iter()
            .map(|found| found.setting.code)
            .collect();
        assert_eq!(
            codes,
            [
                "platform.posture.jwt-access-token",
                "platform.posture.scope-claim"
            ]
        );
    }

    #[test]
    fn absent_scope_settings_read_the_two_defaults() {
        let (_dir, home) = home();
        let runtime =
            load_text(&home, &with_issuers(&home, MAIN_ENTRY, ""), DEFAULT_POSTURE).expect("loads");
        let oidc = runtime.authentication.oidc.expect("oidc authentication");
        assert_eq!(oidc.render_scope().as_str(), "document-generation:render");
        assert_eq!(oidc.seal_scope().as_str(), "document-generation:seal");
    }

    #[test]
    fn configured_scope_names_are_read_beside_the_issuers() {
        let (_dir, home) = home();
        let siblings = "    renderScope: documents:render\n    sealScope: documents:seal\n";
        let runtime = load_text(
            &home,
            &with_issuers(&home, MAIN_ENTRY, siblings),
            DEFAULT_POSTURE,
        )
        .expect("loads");
        let oidc = runtime.authentication.oidc.expect("oidc authentication");
        assert_eq!(oidc.render_scope().as_str(), "documents:render");
        assert_eq!(oidc.seal_scope().as_str(), "documents:seal");
    }

    #[test]
    fn a_scope_name_is_one_token_with_no_whitespace() {
        let (_dir, home) = home();
        for siblings in [
            "    renderScope: render documents\n",
            "    sealScope: \"\"\n",
            "    sealScope: \"seal\\tdocuments\"\n",
        ] {
            let text = with_issuers(&home, MAIN_ENTRY, siblings);
            assert!(
                load_text(&home, &text, DEFAULT_POSTURE).is_err(),
                "{siblings}"
            );
        }
    }

    const MAIN_ENTRY: &str = "      main:\n        issuer: https://issuer.example.test\n        audience: https://render.example.test\n        allowedClients: [portal]\n";

    #[test]
    fn oidc_optional_auth_members_refuse_explicit_null_and_validate_declared_providers() {
        let (_dir, home) = home();
        let oidc = OIDC_ONE_ISSUER;
        let text = minimal(&home).replace("apiKeyRef: secret:file/api.key", oidc);
        assert!(load_text(&home, &text, DEFAULT_POSTURE).is_ok());
        for extra in ["  apiKeyRef: null\n", "  oidc: null\n"] {
            let base = if extra.contains("oidc") {
                minimal(&home)
            } else {
                text.clone()
            };
            assert!(
                load_development_text(
                    &home,
                    &base.replace("authentication:\n", &format!("authentication:\n{extra}"))
                )
                .is_err(),
                "explicit null: {extra}"
            );
        }
        let relative = text.replace(
            &format!("root: {}", home.join("secrets").display()),
            "root: relative-secrets",
        );
        assert_ne!(
            relative, text,
            "fixture must replace the declared file root"
        );
        assert!(
            load_text(&home, &relative, DEFAULT_POSTURE).is_err(),
            "unused declared provider is still validated"
        );
    }

    #[test]
    fn loopback_private_and_link_local_binds_are_allowed() {
        for bind in [
            "127.0.0.1:8080",
            "10.0.0.5:8080",
            "192.168.1.10:8080",
            "172.16.0.1:8080",
            "169.254.7.7:8080",
            "[::1]:8080",
            "[fe80::1]:8080",
            "[fd00::5]:8080",
        ] {
            let addr: SocketAddr = bind.parse().unwrap();
            validate_bind(addr).unwrap_or_else(|err| panic!("{bind} must be allowed: {err}"));
        }
    }

    #[test]
    fn the_metrics_listener_must_be_private_and_apart_from_the_listener() {
        let (_dir, home) = home();
        for bind in [
            "127.0.0.1:8080",
            "0.0.0.0:9090",
            "[::]:9090",
            "203.0.113.4:9090",
            "127.0.0.1:0",
            "[2001:db8::1]:9090",
            "169.254.10.4:9090",
            "[fe80::1]:9090",
        ] {
            let text = format!(
                "{}metricsListener:\n  bind: \"{bind}\"\n",
                with_issuers(&home, MAIN_ENTRY, "")
            );
            let problem = refused(&home, &text, DEFAULT_POSTURE);
            assert_eq!(
                codes(&problem),
                [(
                    "document-generation.runtime.invalid-metrics-listener",
                    "/metricsListener/bind"
                )],
                "{bind}"
            );
            // CFG-SEC-3: the finding names the member, never its value.
            assert!(!first_error(&problem).message.contains(bind), "{bind}");
        }
        let text = format!(
            "{}metricsListener:\n  bind: 127.0.0.1:9108\n",
            with_issuers(&home, MAIN_ENTRY, "")
        );
        let runtime = load_text(&home, &text, DEFAULT_POSTURE)
            .expect("a private metrics listener is accepted");
        assert!(runtime.metrics_listener.is_some());
        let runtime = load_text(&home, &with_issuers(&home, MAIN_ENTRY, ""), DEFAULT_POSTURE)
            .expect("no metrics listener");
        assert!(runtime.metrics_listener.is_none());
    }

    #[test]
    fn a_public_bind_in_the_file_is_refused_at_its_value() {
        let (_dir, home) = home();
        let problem = refused(
            &home,
            &minimal(&home).replace("bind: 127.0.0.1:8080", "bind: 0.0.0.0:8080"),
            DEVELOPMENT_POSTURE,
        );
        assert_eq!(
            codes(&problem),
            [("document-generation.runtime.public-bind", "/listener/bind")]
        );
        let diagnostic = first_error(&problem);
        let source = diagnostic.source.as_ref().expect("positioned");
        assert_eq!((source.line, source.column), (Some(4), Some(9)));
        // CFG-SEC-3: the finding names the member, never its value.
        assert!(
            !diagnostic.message.contains("0.0.0.0"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn cfg_qty_4_shutdown_grace_outside_its_bounds_is_refused() {
        // A grace under a second drops renders in flight on SIGTERM, and a
        // grace past the hour overflows the bounded wait the shutdown path
        // computes.
        let (_dir, home) = home();
        for grace in ["0", "999", "3600001", "10000000000000000000"] {
            let text = minimal(&home).replace(
                "  bind: 127.0.0.1:8080\n",
                &format!("  bind: 127.0.0.1:8080\n  shutdownGraceMilliseconds: {grace}\n"),
            );
            assert_eq!(
                codes(&refused(&home, &text, DEVELOPMENT_POSTURE)),
                [("config.out-of-range", "/listener/shutdownGraceMilliseconds")],
                "grace {grace}"
            );
        }
    }

    #[test]
    fn shutdown_grace_at_the_range_ends_is_accepted() {
        let (_dir, home) = home();
        for grace in [1_000, 3_600_000] {
            let text = minimal(&home).replace(
                "  bind: 127.0.0.1:8080\n",
                &format!("  bind: 127.0.0.1:8080\n  shutdownGraceMilliseconds: {grace}\n"),
            );
            let runtime =
                load_development_text(&home, &text).expect("grace at the range end loads");
            assert_eq!(
                runtime.listener.shutdown_grace(),
                Duration::from_millis(grace)
            );
        }
        let runtime = load_development_text(&home, &minimal(&home)).expect("runtime loads");
        assert_eq!(runtime.listener.shutdown_grace(), Duration::from_secs(30));
    }

    #[test]
    fn cfg_qty_4_every_limit_is_bounded() {
        let (_dir, home) = home();
        for (limit, value) in [
            ("renderTimeoutSeconds", "0"),
            ("renderTimeoutSeconds", "3601"),
            ("maximumOutputBytes", "0"),
            ("maximumOutputBytes", "8388609"),
            ("maximumRequestBytes", "0"),
            ("maximumRequestBytes", "67108865"),
            ("maximumConcurrentRenders", "0"),
            ("maximumConcurrentRenders", "65"),
        ] {
            let text = format!(
                "{}limits:\n  {limit}: {value}\n",
                with_issuers(&home, MAIN_ENTRY, "")
            );
            let pointer = format!("/limits/{limit}");
            assert_eq!(
                codes(&refused(&home, &text, DEFAULT_POSTURE)),
                [("config.out-of-range", pointer.as_str())],
                "{limit} {value}"
            );
        }
        let text = format!(
            "{}limits:\n  renderTimeoutSeconds: 3600\n  maximumOutputBytes: 8388608\n  maximumRequestBytes: 67108864\n  maximumConcurrentRenders: 64\n",
            with_issuers(&home, MAIN_ENTRY, "")
        );
        let limits = load_text(&home, &text, DEFAULT_POSTURE)
            .expect("limits at their maximum load")
            .limits;
        assert_eq!(limits.render_timeout(), Duration::from_secs(3600));
        assert_eq!(limits.output_bytes(), 8 * 1024 * 1024);
        assert_eq!(limits.request_bytes(), 64 * 1024 * 1024);
        assert_eq!(limits.concurrent_renders(), 64);
    }

    #[test]
    fn omitted_limits_take_their_defaults() {
        let (_dir, home) = home();
        let limits = load_text(&home, &with_issuers(&home, MAIN_ENTRY, ""), DEFAULT_POSTURE)
            .expect("runtime loads")
            .limits;
        assert_eq!(limits.render_timeout(), Duration::from_secs(20));
        assert_eq!(
            limits.output_bytes(),
            crate::render::DEFAULT_MAX_OUTPUT_BYTES
        );
        assert_eq!(limits.request_bytes(), 8 * 1024 * 1024);
        assert!((1..=8).contains(&limits.concurrent_renders()));
    }

    #[test]
    fn cfg_diag_5_every_finding_is_reported_in_one_run() {
        let (_dir, home) = home();
        let text = minimal(&home)
            .replace("bind: 127.0.0.1:8080", "bind: 0.0.0.0:8080")
            .replace("root: /srv/render/package", "root: package")
            .replace(
                "apiKeyRef: secret:file/api.key",
                "apiKeyRef: secret:env/KEY",
            )
            .replace(
                "  path: /var/lib/render/audit/render.jsonl\n  retentionDays: 90\n",
                "  destination: file\n",
            );
        let problem = refused(&home, &text, DEVELOPMENT_POSTURE);
        assert_eq!(
            codes(&problem),
            [
                ("document-generation.runtime.public-bind", "/listener/bind"),
                ("document-generation.runtime.relative-path", "/package/root"),
                (
                    "document-generation.runtime.undeclared-secret-provider",
                    "/authentication/apiKeyRef"
                ),
                ("document-generation.runtime.missing-audit-path", "/audit"),
            ]
        );
        // Serve prints the same lines on standard error (CFG-DIAG-2).
        let human = problem.render_human();
        let file = home.join("runtime.yaml");
        assert!(
            human.starts_with(
                "registry-document-generation: runtime-invalid: the runtime configuration was refused\n"
            ),
            "{human}"
        );
        assert!(
            human.contains(&format!(
                "error[document-generation.runtime.public-bind] {}:4:9 /listener/bind\n",
                file.display()
            )),
            "{human}"
        );
        assert!(
            human.ends_with("4 errors, 1 warning in 1 file\n"),
            "{human}"
        );
    }

    #[test]
    fn cfg_check_1_an_expression_is_checked_by_position_without_the_environment() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        std::fs::write(
            &file,
            minimal(&home)
                .replace("apiKeyRef: secret:file/api.key", OIDC_ONE_ISSUER)
                .replace(
                    "127.0.0.1:8080",
                    "\"${DOCUMENT_GENERATION_CHECK_UNSET_BIND}\"",
                )
                .replace(
                    "/var/lib/render/audit/render.jsonl",
                    "${DOCUMENT_GENERATION_CHECK_UNSET_AUDIT}",
                ),
        )
        .expect("runtime file");
        let offline = check_runtime(&file, false, None);
        assert!(offline.diagnostics.is_empty(), "{:?}", offline.diagnostics);
        assert!(!offline.unavailable);

        // Substituting from the environment checks the values, and an unset
        // variable is reported where it is written.
        let substituted = check_runtime(&file, true, None);
        assert_eq!(
            substituted
                .diagnostics
                .first()
                .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str())),
            Some(("config.substitution", "/listener/bind"))
        );
    }

    #[test]
    fn the_metrics_wildcard_needs_container_private_exposure() {
        let (_dir, home) = home();
        let declared = format!(
            "{}metricsListener:\n  bind: 0.0.0.0:9090\n  networkExposure: container-private\n",
            with_issuers(&home, MAIN_ENTRY, "")
        );
        let runtime = load_text(&home, &declared, DEFAULT_POSTURE)
            .expect("container-private permits the wildcard");
        assert!(runtime.metrics_listener_allowed());
        let undeclared = format!(
            "{}metricsListener:\n  bind: 0.0.0.0:9090\n",
            with_issuers(&home, MAIN_ENTRY, "")
        );
        assert_eq!(
            codes(&refused(&home, &undeclared, DEFAULT_POSTURE)),
            [(
                "document-generation.runtime.invalid-metrics-listener",
                "/metricsListener/bind"
            )]
        );
        for bind in ["203.0.113.4:9090", "169.254.10.4:9090", "0.0.0.0:8080"] {
            let text = format!(
                "{}metricsListener:\n  bind: \"{bind}\"\n  networkExposure: container-private\n",
                with_issuers(&home, MAIN_ENTRY, "")
            );
            assert_eq!(
                codes(&refused(&home, &text, DEFAULT_POSTURE)),
                [(
                    "document-generation.runtime.invalid-metrics-listener",
                    "/metricsListener/bind"
                )],
                "{bind}"
            );
        }
    }

    #[test]
    fn a_metrics_refusal_names_its_cause_and_remedy() {
        let (_dir, home) = home();
        let refusal = |bind: &str| {
            let text = format!(
                "{}metricsListener:\n  bind: \"{bind}\"\n",
                with_issuers(&home, MAIN_ENTRY, "")
            );
            let problem = refused(&home, &text, DEFAULT_POSTURE);
            let diagnostic = first_error(&problem).clone();
            (diagnostic.message, diagnostic.suggested_action)
        };
        let (message, action) = refusal("203.0.113.4:9090");
        assert!(message.contains("must be loopback or private"), "{message}");
        assert!(
            action.contains("keep metrics off public addresses"),
            "{action}"
        );
        assert!(!action.contains("container-private"), "{action}");
        let (_, action) = refusal("127.0.0.1:0");
        assert!(action.contains("non-zero port"), "{action}");
        assert!(!action.contains("container-private"), "{action}");
        let (_, action) = refusal("127.0.0.1:8080");
        assert!(action.contains("its own port"), "{action}");
        assert!(!action.contains("container-private"), "{action}");
        let (_, action) = refusal("0.0.0.0:9090");
        assert!(
            action.contains("metricsListener.networkExposure: container-private"),
            "{action}"
        );
        // The serving path states the same cause and remedy.
        let text = format!(
            "{}metricsListener:\n  bind: 127.0.0.1:9090\n",
            with_issuers(&home, MAIN_ENTRY, "")
        );
        let runtime =
            load_text(&home, &text, DEFAULT_POSTURE).expect("a private metrics bind loads");
        assert_eq!(runtime.check_metrics_listener(), Ok(()));
    }

    #[test]
    fn cfg_check_1_a_deferred_exposure_defers_the_wildcard_judgement() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        std::fs::write(
            &file,
            format!(
                "{}metricsListener:\n  bind: 0.0.0.0:9464\n  networkExposure: \"${{DOCUMENT_GENERATION_CHECK_UNSET_EXPOSURE}}\"\n",
                minimal(&home).replace("apiKeyRef: secret:file/api.key", OIDC_ONE_ISSUER)
            ),
        )
        .expect("runtime file");
        let offline = check_runtime(&file, false, None);
        assert!(offline.diagnostics.is_empty(), "{:?}", offline.diagnostics);
    }

    #[test]
    fn cfg_check_1_a_deferred_listener_defers_the_metrics_socket_comparison() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        std::fs::write(
            &file,
            format!(
                "{}metricsListener:\n  bind: 127.0.0.1:8080\n",
                minimal(&home)
                    .replace("apiKeyRef: secret:file/api.key", OIDC_ONE_ISSUER)
                    .replace(
                        "127.0.0.1:8080",
                        "\"${DOCUMENT_GENERATION_CHECK_UNSET_BIND}\""
                    )
            ),
        )
        .expect("runtime file");
        let offline = check_runtime(&file, false, None);
        assert!(offline.diagnostics.is_empty(), "{:?}", offline.diagnostics);
    }

    #[test]
    fn cfg_check_1_a_deferred_listener_still_refuses_a_metrics_address_class() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        for bind in ["169.254.1.1:9464", "203.0.113.4:9464", "0.0.0.0:9464"] {
            std::fs::write(
                &file,
                format!(
                    "{}metricsListener:\n  bind: \"{bind}\"\n",
                    minimal(&home)
                        .replace("apiKeyRef: secret:file/api.key", OIDC_ONE_ISSUER)
                        .replace(
                            "127.0.0.1:8080",
                            "\"${DOCUMENT_GENERATION_CHECK_UNSET_BIND}\""
                        )
                ),
            )
            .expect("runtime file");
            let offline = check_runtime(&file, false, None);
            let found: Vec<_> = offline
                .diagnostics
                .iter()
                .map(|d| (d.code.as_str(), d.path.as_str()))
                .collect();
            assert_eq!(
                found,
                [(
                    "document-generation.runtime.invalid-metrics-listener",
                    "/metricsListener/bind"
                )],
                "{bind}"
            );
        }
    }

    #[test]
    fn cfg_check_1_an_unreadable_file_is_an_operational_failure() {
        let (_dir, home) = home();
        let check = check_runtime(&home.join("missing.yaml"), false, None);
        assert!(check.unavailable);
        assert_eq!(check.diagnostics.len(), 1);

        let problem = load(&home.join("missing.yaml")).expect_err("no file");
        assert_eq!(
            problem.detail,
            "the runtime configuration could not be read"
        );
    }

    const SEAL: &str = "    ministry:\n      signer:\n        type: local-jwk\n        privateKeyRef: secret:file/seal.jwk\n      certificateChainFile: /etc/render/seal/chain.pem\n      timestampAuthority:\n        url: https://tsa.example.test/tsr\n      allowedClients: [records-service]\n";

    /// A seal that signs through a Transit key, as `assuranceProfile: production` requires.
    const TRANSIT_SEAL: &str = "    ministry:\n      signer:\n        type: transit\n        unixSocketPath: /run/render/transit.sock\n        mount: transit\n        keyName: render-seal\n        keyVersion: 3\n        attemptTimeoutMilliseconds: 2000\n      certificateChainFile: /etc/render/seal/chain.pem\n      timestampAuthority:\n        url: https://tsa.example.test/tsr\n      allowedClients: [records-service]\n";

    /// OIDC authentication admitting `portal` and `records-service`, then the
    /// `assuranceProfile` that suits the seals' signers (`production` when a
    /// signer is Transit, else `local`), then a `signing` block holding
    /// `seals` (the indented body under `seals:`).
    fn signing_text(home: &Path, seals: &str) -> String {
        let profile = if seals.contains("type: transit") {
            "production"
        } else {
            "local"
        };
        signing_text_under(home, Some(profile), seals)
    }

    /// As [`signing_text`], under the named `assuranceProfile` (none, when
    /// `None`).
    fn signing_text_under(home: &Path, profile: Option<&str>, seals: &str) -> String {
        let oidc = OIDC_TWO_CLIENTS;
        let profile = profile
            .map(|profile| format!("assuranceProfile: {profile}\n"))
            .unwrap_or_default();
        format!(
            "{}{profile}signing:\n  seals:\n{seals}",
            minimal(home).replace("apiKeyRef: secret:file/api.key", oidc)
        )
    }

    fn signing_manifest(documents: &[(&str, Option<&str>)]) -> Manifest {
        let mut text = String::from(
            "apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1\nkind: DocumentGenerationProject\nproject:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n",
        );
        for (id, seal) in documents {
            text.push_str(&format!(
                "  - id: {id}\n    version: 1\n    entryFile: templates/{id}.typ\n"
            ));
            if let Some(seal) = seal {
                text.push_str(&format!("    seal: {seal}\n"));
            }
        }
        Manifest::parse(text.as_bytes()).expect("the manifest parses")
    }

    #[test]
    fn a_signing_block_loads_with_its_defaults_and_accessors() {
        let (_dir, home) = home();
        let runtime =
            load_development_text(&home, &signing_text(&home, SEAL)).expect("signing loads");
        let seal = runtime.seal("ministry").expect("the seal is bound");
        assert_eq!(
            seal.signer,
            SealSignerRuntime::LocalJwk {
                private_key_ref: "secret:file/seal.jwk".to_owned()
            }
        );
        assert_eq!(
            seal.certificate_chain_file,
            PathBuf::from("/etc/render/seal/chain.pem")
        );
        let authority = seal.timestamp_authority.as_ref().expect("timestamps");
        assert_eq!(authority.attempt_timeout(), Duration::from_secs(10));
        assert!(authority.ca_bundle_ref.is_none());
        assert!(seal.without_timestamp.is_none());
        assert!(seal.allows_client("records-service"));
        assert!(!seal.allows_client("portal"));
        assert!(runtime.assurance_profile(None).is_err());
        assert!(runtime.seal("other").is_none());
    }

    #[test]
    fn a_production_seal_loads_its_transit_signer() {
        let (_dir, home) = home();
        let runtime = load_text(&home, &signing_text(&home, TRANSIT_SEAL), DEFAULT_POSTURE)
            .expect("a transit seal loads");
        let seal = runtime.seal("ministry").expect("the seal is bound");
        assert_eq!(
            runtime.assurance_profile(None).unwrap(),
            Some(AssuranceProfile::Production)
        );
        let SealSignerRuntime::Transit {
            unix_socket_path,
            mount,
            key_name,
            key_version,
            attempt_timeout_milliseconds,
        } = &seal.signer
        else {
            panic!("a transit signer: {:?}", seal.signer);
        };
        assert_eq!(unix_socket_path, Path::new("/run/render/transit.sock"));
        assert_eq!(mount.as_str(), "transit");
        assert_eq!(key_name.as_str(), "render-seal");
        assert_eq!(key_version.get(), 3);
        assert_eq!(attempt_timeout_milliseconds.get(), 2000);
    }

    /// The operate page's "Enable a seal" block, a production seal, loads as
    /// written.
    #[test]
    fn the_documented_production_seal_loads() {
        let page = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/site/src/content/docs/operate/registry-document-generation.mdx"
        ))
        .expect("the operate page reads");
        let (_, section) = page
            .split_once("\n### Enable a seal\n")
            .expect("the operate page has an `Enable a seal` section");
        let block = section
            .split_once("```yaml\n")
            .and_then(|(_, rest)| rest.split_once("```"))
            .map(|(block, _)| block)
            .expect("the section has a yaml block");
        // The block's own authentication member is the docs' to keep current:
        // this test proves the seal part loads beside an issuer that lists the
        // seal's client.
        let (_, seal_part) = block
            .split_once("assuranceProfile:")
            .expect("the block declares assuranceProfile");
        let (_dir, home) = home();
        let issuers = issuer_entry(
            "main",
            "https://issuer.example.test",
            "[portal, records-service]",
            "",
        );
        let text = with_issuers(&home, &issuers, "") + "assuranceProfile:" + seal_part;
        let runtime = load_text(&home, &text, DEFAULT_POSTURE).expect("the documented seal loads");
        let seal = runtime.seal("ministry").expect("the seal is bound");
        assert_eq!(
            runtime.assurance_profile(None).unwrap(),
            Some(AssuranceProfile::Production)
        );
        assert!(
            matches!(seal.signer, SealSignerRuntime::Transit { .. }),
            "{:?}",
            seal.signer
        );
    }

    #[test]
    fn a_production_runtime_never_signs_with_a_key_file() {
        let (_dir, home) = home();
        let text = signing_text_under(&home, Some("production"), SEAL);
        let problem =
            load_text(&home, &text, DEFAULT_POSTURE).expect_err("production refuses a local key");
        assert_eq!(
            codes(&problem),
            [(
                "document-generation.runtime.signer-assurance-mismatch",
                "/signing/seals/ministry/signer/type"
            )]
        );
        let diagnostic = first_error(&problem);
        assert!(
            diagnostic.message.contains("assuranceProfile: production"),
            "{}",
            diagnostic.message
        );
        assert!(
            !diagnostic.message.contains("seal.jwk"),
            "{}",
            diagnostic.message
        );
        let action = &diagnostic.suggested_action;
        assert!(
            action.contains("type: local-jwk under assuranceProfile: local"),
            "{action}"
        );
        assert!(
            action.contains("type: transit under assuranceProfile: production"),
            "{action}"
        );
    }

    #[test]
    fn a_local_runtime_never_signs_through_transit() {
        let (_dir, home) = home();
        let text = signing_text_under(&home, Some("local"), TRANSIT_SEAL);
        let problem = refused(&home, &text, DEVELOPMENT_POSTURE);
        assert_eq!(
            codes(&problem),
            [(
                "document-generation.runtime.signer-assurance-mismatch",
                "/signing/seals/ministry/signer/type"
            )]
        );
        let diagnostic = problem
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.severity == Severity::Error)
            .unwrap();
        assert!(
            diagnostic.message.contains("assuranceProfile: local"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn production_reports_both_local_assurance_and_transit_mismatch() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        std::fs::write(
            &file,
            signing_text_under(&home, Some("local"), TRANSIT_SEAL),
        )
        .unwrap();
        let check = check_runtime(&file, false, None);
        for code in [
            "document-generation.posture.local-assurance",
            "document-generation.runtime.signer-assurance-mismatch",
        ] {
            assert!(
                check
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code == code
                        && diagnostic.severity == Severity::Error),
                "{:?}",
                check.diagnostics
            );
        }
    }

    #[test]
    fn a_mismatch_is_refused_per_seal() {
        let (_dir, home) = home();
        let seals = format!("{SEAL}{}", TRANSIT_SEAL.replace("ministry", "spare"));
        let problem = refused(
            &home,
            &signing_text_under(&home, Some("local"), &seals),
            DEVELOPMENT_POSTURE,
        );
        assert_eq!(
            codes(&problem),
            [(
                "document-generation.runtime.signer-assurance-mismatch",
                "/signing/seals/spare/signer/type"
            )]
        );
    }

    #[test]
    fn seals_need_an_assurance_profile() {
        let (_dir, home) = home();
        for seal in [SEAL, TRANSIT_SEAL] {
            let problem = refused(
                &home,
                &signing_text_under(&home, None, seal),
                DEFAULT_POSTURE,
            );
            assert_eq!(codes(&problem), [("config.missing-key", "")], "{seal}");
            assert!(
                first_error(&problem).message.contains("assuranceProfile"),
                "{}",
                first_error(&problem).message
            );
        }
    }

    #[test]
    fn a_runtime_without_seals_needs_no_assurance_profile() {
        let (_dir, home) = home();
        let runtime =
            load_development_text(&home, &minimal(&home)).expect("a runtime without seals loads");
        assert!(runtime.assurance_profile.is_none());
        assert!(runtime.signing.is_none());
    }

    #[test]
    fn a_per_seal_trust_member_is_refused() {
        let (_dir, home) = home();
        let seal = format!("{SEAL}      trust: test-only\n");
        let problem = refused(&home, &signing_text(&home, &seal), DEVELOPMENT_POSTURE);
        assert_eq!(
            codes(&problem),
            [("config.unknown-key", "/signing/seals/ministry/trust")]
        );
    }

    #[test]
    fn an_assurance_profile_is_local_or_production() {
        let (_dir, home) = home();
        let problem = refused(
            &home,
            &signing_text_under(&home, Some("evidence-grade"), SEAL),
            DEFAULT_POSTURE,
        );
        assert_eq!(
            codes(&problem),
            [("config.unknown-variant", "/assuranceProfile")]
        );
    }

    #[test]
    fn a_seal_key_must_name_the_file_provider_even_with_environment_declared() {
        let (_dir, home) = home();
        let text = signing_text(
            &home,
            &SEAL.replace("secret:file/seal.jwk", "secret:env/SEAL_KEY"),
        )
        .replace(
            "secretProviders:\n",
            "secretProviders:\n  environment: {}\n",
        );
        let problem = refused(&home, &text, DEVELOPMENT_POSTURE);
        assert_eq!(
            codes(&problem),
            [(
                "document-generation.runtime.seal-key-requires-file-provider",
                "/signing/seals/ministry/signer/privateKeyRef"
            )]
        );
        let diagnostic = problem
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.severity == Severity::Error)
            .unwrap();
        assert!(
            diagnostic.message.contains("secret:file/"),
            "{}",
            diagnostic.message
        );
        assert!(
            !diagnostic.message.contains("SEAL_KEY"),
            "{}",
            diagnostic.message
        );
        let action = &diagnostic.suggested_action;
        assert!(action.contains("secretProviders.file.root"), "{action}");
        assert!(
            action.contains("registry-document-generation keygen"),
            "{action}"
        );
    }

    #[test]
    fn a_seal_names_its_key_only_through_a_local_jwk_signer() {
        let (_dir, home) = home();
        let signer =
            "      signer:\n        type: local-jwk\n        privateKeyRef: secret:file/seal.jwk\n";
        let cases = [
            // The key reference sits inside `signer`, never beside it.
            (
                SEAL.replace(signer, "      privateKeyRef: secret:file/seal.jwk\n"),
                "/signing/seals/ministry",
            ),
            (
                SEAL.replace("type: local-jwk", "type: pkcs11"),
                "/signing/seals/ministry/signer/type",
            ),
            (
                SEAL.replace("        type: local-jwk\n", ""),
                "/signing/seals/ministry/signer",
            ),
            (
                SEAL.replace(
                    signer,
                    &format!("{signer}        certificateRef: secret:file/seal.pem\n"),
                ),
                "/signing/seals/ministry/signer",
            ),
        ];
        for (seals, pointer) in cases {
            let problem = refused(&home, &signing_text(&home, &seals), DEVELOPMENT_POSTURE);
            assert!(
                problem
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.path.starts_with(pointer)),
                "{seals}: {:?}",
                codes(&problem)
            );
        }
    }

    #[test]
    fn without_a_signing_block_sealing_is_off() {
        let (_dir, home) = home();
        let runtime = load_development_text(&home, &minimal(&home)).expect("runtime loads");
        assert!(runtime.signing.is_none());
        assert!(runtime.seal("ministry").is_none());
        let manifest = signing_manifest(&[("licence", Some("ministry"))]);
        assert!(runtime.seal_for(&manifest, "licence").is_none());
    }

    #[test]
    fn signing_block_refusals_are_placed_at_the_offending_member() {
        let (_dir, home) = home();
        let ts_url = "        url: https://tsa.example.test/tsr\n";
        let clients = "      allowedClients: [records-service]\n";
        let cases: Vec<(String, &str, &str)> = vec![
            (
                SEAL.replace("secret:file/seal.jwk", "secret:env/SEAL_KEY"),
                "document-generation.runtime.seal-key-requires-file-provider",
                "/signing/seals/ministry/signer/privateKeyRef",
            ),
            (
                SEAL.replace("secret:file/seal.jwk", "secret:file/../seal.jwk"),
                "document-generation.runtime.invalid-secret-reference",
                "/signing/seals/ministry/signer/privateKeyRef",
            ),
            (
                SEAL.replace("secret:file/seal.jwk", "/etc/render/seal.jwk"),
                "document-generation.runtime.invalid-secret-reference",
                "/signing/seals/ministry/signer/privateKeyRef",
            ),
            (
                SEAL.replace(ts_url, &format!("{ts_url}        caBundleRef: secret:env/TSA_CA\n")),
                "document-generation.runtime.undeclared-secret-provider",
                "/signing/seals/ministry/timestampAuthority/caBundleRef",
            ),
            (
                SEAL.replace(ts_url, &format!("{ts_url}        caBundleRef: /etc/render/tsa-ca.pem\n")),
                "document-generation.runtime.invalid-secret-reference",
                "/signing/seals/ministry/timestampAuthority/caBundleRef",
            ),
            (
                SEAL.replace("/etc/render/seal/chain.pem", "chain.pem"),
                "document-generation.runtime.relative-path",
                "/signing/seals/ministry/certificateChainFile",
            ),
            (
                SEAL.replace("/etc/render/seal/chain.pem", "/etc/render/../chain.pem"),
                "document-generation.runtime.relative-path",
                "/signing/seals/ministry/certificateChainFile",
            ),
            (
                SEAL.replace(
                    "      timestampAuthority:\n        url: https://tsa.example.test/tsr\n",
                    "",
                ),
                "document-generation.runtime.seal-timestamp-undecided",
                "/signing/seals/ministry",
            ),
            (
                SEAL.replace(
                    ts_url,
                    &format!("{ts_url}      withoutTimestamp: seal-stops-validating-when-certificate-expires\n"),
                ),
                "document-generation.runtime.seal-timestamp-conflict",
                "/signing/seals/ministry/withoutTimestamp",
            ),
            (
                SEAL.replace("https://tsa", "http://tsa"),
                "document-generation.runtime.insecure-timestamp-url",
                "/signing/seals/ministry/timestampAuthority/url",
            ),
            (
                SEAL.replace("https://tsa.example.test", "https://169.254.169.254"),
                "document-generation.runtime.timestamp-address-refused",
                "/signing/seals/ministry/timestampAuthority/url",
            ),
            (
                SEAL.replace(
                    "        url: https://tsa.example.test/tsr\n",
                    "        url: http://127.0.0.1:8318/tsr\n        caBundleRef: secret:file/tsa-ca.pem\n",
                ),
                "document-generation.runtime.seal-timestamp-ca-bundle-requires-https",
                "/signing/seals/ministry/timestampAuthority/url",
            ),
            (
                SEAL.replace(ts_url, &format!("{ts_url}        attemptTimeoutMilliseconds: 999\n")),
                "config.out-of-range",
                "/signing/seals/ministry/timestampAuthority/attemptTimeoutMilliseconds",
            ),
            (
                SEAL.replace(ts_url, &format!("{ts_url}        attemptTimeoutMilliseconds: 60001\n")),
                "config.out-of-range",
                "/signing/seals/ministry/timestampAuthority/attemptTimeoutMilliseconds",
            ),
            (
                SEAL.replace(clients, "      allowedClients: unrestricted\n"),
                "document-generation.runtime.seal-clients-not-listed",
                "/signing/seals/ministry/allowedClients",
            ),
            (
                SEAL.replace(clients, "      allowedClients: records-service\n"),
                "document-generation.runtime.seal-clients-not-listed",
                "/signing/seals/ministry/allowedClients",
            ),
            (
                SEAL.replace(clients, "      allowedClients: []\n"),
                "document-generation.runtime.seal-clients-not-listed",
                "/signing/seals/ministry/allowedClients",
            ),
            (
                SEAL.replace(clients, "      allowedClients: ['*']\n"),
                "document-generation.runtime.seal-client-wildcard",
                "/signing/seals/ministry/allowedClients/0",
            ),
            (
                SEAL.replace(clients, "      allowedClients: [records-service, unrestricted]\n"),
                "document-generation.runtime.seal-client-wildcard",
                "/signing/seals/ministry/allowedClients/1",
            ),
            (
                SEAL.replace(clients, "      allowedClients: ['records-*']\n"),
                "document-generation.runtime.seal-client-wildcard",
                "/signing/seals/ministry/allowedClients/0",
            ),
            (
                SEAL.replace(clients, "      allowedClients: [records-service, batch-job]\n"),
                "document-generation.runtime.seal-client-not-admitted",
                "/signing/seals/ministry/allowedClients/1",
            ),
            (
                SEAL.replace(clients, "      allowedClients: [records-service, records-service]\n"),
                "config.duplicate-item",
                "/signing/seals/ministry/allowedClients/1",
            ),
            (
                SEAL.replace(clients, ""),
                "config.missing-key",
                "/signing/seals/ministry",
            ),
            (
                SEAL.replace(clients, &format!("{clients}      keyFile: /etc/seal.jwk\n")),
                "config.unknown-key",
                "/signing/seals/ministry/keyFile",
            ),
            (
                TRANSIT_SEAL.replace("/run/render/transit.sock", "transit.sock"),
                "document-generation.runtime.relative-path",
                "/signing/seals/ministry/signer/unixSocketPath",
            ),
            (
                TRANSIT_SEAL.replace("/run/render/transit.sock", "/run/render/../transit.sock"),
                "document-generation.runtime.relative-path",
                "/signing/seals/ministry/signer/unixSocketPath",
            ),
            (
                TRANSIT_SEAL.replace("mount: transit", "mount: transit/render"),
                "config.invalid-value",
                "/signing/seals/ministry/signer/mount",
            ),
            (
                TRANSIT_SEAL.replace("keyName: render-seal", "keyName: Render.Seal"),
                "config.invalid-value",
                "/signing/seals/ministry/signer/keyName",
            ),
            (
                TRANSIT_SEAL.replace("keyVersion: 3", "keyVersion: 0"),
                "config.out-of-range",
                "/signing/seals/ministry/signer/keyVersion",
            ),
            (
                TRANSIT_SEAL.replace("attemptTimeoutMilliseconds: 2000", "attemptTimeoutMilliseconds: 0"),
                "config.out-of-range",
                "/signing/seals/ministry/signer/attemptTimeoutMilliseconds",
            ),
            (
                TRANSIT_SEAL.replace("attemptTimeoutMilliseconds: 2000", "attemptTimeoutMilliseconds: 30001"),
                "config.out-of-range",
                "/signing/seals/ministry/signer/attemptTimeoutMilliseconds",
            ),
            (
                TRANSIT_SEAL.replace("        attemptTimeoutMilliseconds: 2000\n", ""),
                "config.missing-key",
                "/signing/seals/ministry/signer",
            ),
            (
                TRANSIT_SEAL.replace(
                    "        keyVersion: 3\n",
                    "        keyVersion: 3\n        privateKeyRef: secret:file/seal.jwk\n",
                ),
                "config.unknown-key",
                "/signing/seals/ministry/signer/privateKeyRef",
            ),
            (
                SEAL.replace(ts_url, &format!("{ts_url}        retries: 3\n")),
                "config.unknown-key",
                "/signing/seals/ministry/timestampAuthority/retries",
            ),
        ];
        for (seal, code, pointer) in cases {
            let problem = refused(&home, &signing_text(&home, &seal), DEVELOPMENT_POSTURE);
            assert!(
                codes(&problem).contains(&(code, pointer)),
                "{code} {pointer}: {:?}\n{seal}",
                codes(&problem)
            );
        }
    }

    #[test]
    fn loopback_http_is_accepted_for_a_test_timestamp_authority() {
        let (_dir, home) = home();
        for url in [
            "http://localhost:3161/tsr",
            "http://LOCALHOST:3161/tsr",
            "http://127.0.0.1:3161/tsr",
            "http://127.0.0.2:3161/tsr",
            "http://[::1]:3161/tsr",
            // An IPv4-mapped form of 127.0.0.0/8 is loopback by the shared rule.
            "http://[::ffff:127.0.0.1]/tsr",
            "https://tsa.example.test/tsr",
        ] {
            let seal = SEAL.replace("https://tsa.example.test/tsr", url);
            load_development_text(&home, &signing_text(&home, &seal)).unwrap_or_else(|problem| {
                panic!("{url}: {:?}", codes(&problem));
            });
        }
        for url in [
            "http://tsa.example.test/tsr",
            "http://10.0.0.5/tsr",
            "http://localhost.example.test/",
            "http://localhost./tsr",
            "http://[::ffff:10.0.0.5]/tsr",
        ] {
            let seal = SEAL.replace("https://tsa.example.test/tsr", url);
            let problem = refused(&home, &signing_text(&home, &seal), DEVELOPMENT_POSTURE);
            assert_eq!(
                codes(&problem),
                [(
                    "document-generation.runtime.insecure-timestamp-url",
                    "/signing/seals/ministry/timestampAuthority/url"
                )],
                "{url}"
            );
        }
    }

    #[test]
    fn the_timestamp_attempt_is_bounded_and_the_named_value_goes_without_a_timestamp() {
        let (_dir, home) = home();
        for ms in [1_000, 60_000] {
            let seal = SEAL.replace(
                "https://tsa.example.test/tsr\n",
                &format!(
                    "https://tsa.example.test/tsr\n        attemptTimeoutMilliseconds: {ms}\n"
                ),
            );
            let runtime =
                load_development_text(&home, &signing_text(&home, &seal)).expect("bound accepted");
            let authority = runtime
                .seal("ministry")
                .unwrap()
                .timestamp_authority
                .clone()
                .unwrap();
            assert_eq!(authority.attempt_timeout(), Duration::from_millis(ms));
        }
        let without = SEAL.replace(
            "      timestampAuthority:\n        url: https://tsa.example.test/tsr\n",
            "      withoutTimestamp: seal-stops-validating-when-certificate-expires\n",
        );
        let runtime =
            load_development_text(&home, &signing_text(&home, &without)).expect("B-B is allowed");
        let seal = runtime.seal("ministry").unwrap();
        assert!(seal.timestamp_authority.is_none());
        assert_eq!(
            seal.without_timestamp,
            Some(WithoutTimestamp::SealStopsValidatingWhenCertificateExpires)
        );
        // A boolean or any other value is not the named acknowledgement.
        for value in ["true", "without-timestamp", "yes"] {
            let seal = without.replace("seal-stops-validating-when-certificate-expires", value);
            let problem = refused(&home, &signing_text(&home, &seal), DEVELOPMENT_POSTURE);
            assert!(
                problem
                    .diagnostics
                    .iter()
                    .any(|d| d.path == "/signing/seals/ministry/withoutTimestamp"),
                "{value}: {:?}",
                codes(&problem)
            );
        }
    }

    #[test]
    fn the_unrestricted_refusal_states_why_and_never_repeats_a_client() {
        let (_dir, home) = home();
        let seal = SEAL.replace("[records-service]", "[records-service, 'batch-*']");
        let problem = refused(&home, &signing_text(&home, &seal), DEVELOPMENT_POSTURE);
        let diagnostic = problem
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.severity == Severity::Error)
            .unwrap();
        assert_eq!(
            diagnostic.code,
            "document-generation.runtime.seal-client-wildcard"
        );
        assert!(
            diagnostic.message.contains("must be named"),
            "{}",
            diagnostic.message
        );
        assert!(
            !diagnostic.message.contains("batch-"),
            "{}",
            diagnostic.message
        );
        let source = diagnostic.source.as_ref().expect("positioned");
        assert!(source.line.is_some() && source.column.is_some());

        let problem = refused(
            &home,
            &signing_text(&home, &SEAL.replace("[records-service]", "unrestricted")),
            DEVELOPMENT_POSTURE,
        );
        assert!(
            problem
                .diagnostics
                .iter()
                .find(|diagnostic| diagnostic.severity == Severity::Error)
                .unwrap()
                .message
                .contains("never unrestricted"),
            "{}",
            first_error(&problem).message
        );
    }

    #[test]
    fn a_seal_may_use_any_client_when_oidc_admits_every_client() {
        let (_dir, home) = home();
        let text = signing_text(&home, SEAL).replace(
            "allowedClients: [portal, records-service]",
            "allowedClients: unrestricted",
        );
        load_development_text(&home, &text).expect("the seal narrows an unrestricted issuer");
    }

    #[test]
    fn signing_needs_oidc_and_refuses_the_shared_key() {
        let (_dir, home) = home();
        let text = format!("{}signing:\n  seals:\n{SEAL}", minimal(&home));
        let problem = refused(&home, &text, DEVELOPMENT_POSTURE);
        assert_eq!(
            codes(&problem)
                .into_iter()
                .filter(|(code, _)| code.starts_with("document-generation.runtime.signing"))
                .collect::<Vec<_>>(),
            [(
                "document-generation.runtime.signing-requires-oidc",
                "/signing"
            )]
        );
        let action = problem
            .diagnostics
            .iter()
            .find(|d| d.code == "document-generation.runtime.signing-requires-oidc")
            .map(|d| d.suggested_action.as_str())
            .unwrap();
        assert!(action.contains("authentication.oidc"), "{action}");
    }

    #[test]
    fn a_signing_block_with_no_seal_or_a_null_is_refused() {
        let (_dir, home) = home();
        let oidc = OIDC_ONE_ISSUER;
        let base = minimal(&home).replace("apiKeyRef: secret:file/api.key", oidc);
        let problem = refused(
            &home,
            &format!("{base}signing:\n  seals: {{}}\n"),
            DEFAULT_POSTURE,
        );
        assert!(
            codes(&problem).contains(&("document-generation.runtime.no-seals", "/signing/seals"))
        );
        let problem = refused(&home, &format!("{base}signing:\n"), DEFAULT_POSTURE);
        assert!(
            codes(&problem).contains(&("config.null-value", "/signing")),
            "{:?}",
            codes(&problem)
        );
        let problem = refused(
            &home,
            &format!(
                "{base}signing:\n  seals:\n    Ministry:\n{}",
                SEAL.replace("    ministry:\n", "")
            ),
            DEFAULT_POSTURE,
        );
        assert!(!problem.diagnostics.is_empty());
    }

    #[test]
    fn the_timestamp_ca_bundle_reference_uses_the_declared_provider() {
        let (_dir, home) = home();
        let ts_url = "        url: https://tsa.example.test/tsr\n";
        let text = signing_text(
            &home,
            &SEAL.replace(
                ts_url,
                &format!("{ts_url}        caBundleRef: secret:env/TSA_CA\n"),
            ),
        )
        .replace(
            "secretProviders:\n",
            "secretProviders:\n  environment: {}\n",
        );
        load_development_text(&home, &text)
            .expect("a declared environment provider admits the reference");
    }

    #[test]
    fn a_bundle_seal_the_runtime_does_not_bind_is_refused_when_signing_is_configured() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        std::fs::write(&file, signing_text(&home, SEAL)).unwrap();
        let manifest = signing_manifest(&[
            ("licence", Some("ministry")),
            ("permit", Some("regional")),
            ("receipt", Some("regional")),
            ("notice", None),
        ]);
        let check =
            check_runtime_with_bundle(&file, false, None, Some(&manifest), DEVELOPMENT_POSTURE);
        assert!(!check.unavailable);
        assert_eq!(check.diagnostics.len(), 2, "{:?}", check.diagnostics);
        let diagnostic = check
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code != "document-generation.posture.local-assurance")
            .unwrap();
        assert_eq!(
            diagnostic.code,
            "document-generation.runtime.seal-not-bound"
        );
        assert_eq!(diagnostic.path, "/signing/seals");
        assert_eq!(diagnostic.severity, Severity::Error);
        assert!(
            diagnostic.message.contains("permit, receipt"),
            "{}",
            diagnostic.message
        );
        let source = diagnostic.source.as_ref().expect("positioned");
        assert_eq!(source.file, file.display().to_string());
        // The mapping of seals starts at its first seal.
        let text = std::fs::read_to_string(&file).unwrap();
        let first_seal = text.lines().position(|l| l == "    ministry:").unwrap() + 1;
        assert_eq!(source.line, Some(first_seal));

        let runtime = load_development_text(&home, &signing_text(&home, SEAL)).unwrap();
        let problem = validate_seal_bindings(&runtime, &manifest).expect_err("unbound seal");
        assert_eq!(problem.kind, ProblemKind::RuntimeInvalid);
        assert_eq!(
            first_error(&problem).code,
            "document-generation.runtime.seal-not-bound"
        );
    }

    #[test]
    fn a_sealed_package_without_signing_requires_development() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        std::fs::write(
            &file,
            minimal(&home).replace("apiKeyRef: secret:file/api.key", OIDC_ONE_ISSUER),
        )
        .unwrap();
        let manifest = signing_manifest(&[
            ("licence", Some("ministry")),
            ("permit", Some("regional")),
            ("notice", None),
        ]);
        let check = check_runtime_with_bundle(&file, false, None, Some(&manifest), DEFAULT_POSTURE);
        assert_eq!(check.diagnostics.len(), 1, "{:?}", check.diagnostics);
        let warning = &check.diagnostics[0];
        assert_eq!(warning.code, "document-generation.posture.seals-not-served");
        assert_eq!(warning.severity, Severity::Error);
        assert_eq!(warning.path, "/signing");
        assert!(
            warning.message.contains("licence, permit") && warning.message.contains("unsealed"),
            "{}",
            warning.message
        );
        assert!(warning.source.is_some(), "placed in the runtime file");

        let check =
            check_runtime_with_bundle(&file, false, None, Some(&manifest), DEVELOPMENT_POSTURE);
        assert_eq!(check.diagnostics.len(), 1, "{:?}", check.diagnostics);
        assert_eq!(check.diagnostics[0].severity, Severity::Warning);
        assert_eq!(
            check.diagnostics[0].code,
            "document-generation.posture.seals-not-served"
        );

        let unsealed = signing_manifest(&[("notice", None)]);
        let check = check_runtime_with_bundle(&file, false, None, Some(&unsealed), DEFAULT_POSTURE);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
    }

    #[test]
    fn a_runtime_seal_no_document_uses_is_a_warning_that_does_not_refuse() {
        let (_dir, home) = home();
        let file = home.join("runtime.yaml");
        let text = signing_text(
            &home,
            &format!("{SEAL}{}", SEAL.replace("ministry", "spare")),
        );
        std::fs::write(&file, &text).unwrap();
        let manifest = signing_manifest(&[("licence", Some("ministry")), ("notice", None)]);
        let check =
            check_runtime_with_bundle(&file, false, None, Some(&manifest), DEVELOPMENT_POSTURE);
        assert_eq!(check.diagnostics.len(), 2, "{:?}", check.diagnostics);
        let warning = check
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code != "document-generation.posture.local-assurance")
            .unwrap();
        assert_eq!(warning.code, "document-generation.runtime.seal-unused");
        assert_eq!(warning.severity, Severity::Warning);
        assert_eq!(warning.path, "/signing/seals/spare");
        let source = warning.source.as_ref().expect("positioned");
        assert_eq!(source.column, Some(5), "placed at the key of the seal");

        let runtime = load_development_text(&home, &text).unwrap();
        let warnings = validate_seal_bindings(&runtime, &manifest).expect("a warning serves");
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].severity, Severity::Warning);
    }

    #[test]
    fn seal_for_resolves_the_bundle_declaration_through_the_runtime() {
        let (_dir, home) = home();
        let runtime = load_development_text(&home, &signing_text(&home, SEAL)).unwrap();
        let manifest = signing_manifest(&[("licence", Some("ministry")), ("notice", None)]);
        assert!(runtime.seal_for(&manifest, "licence").is_some());
        assert!(runtime.seal_for(&manifest, "notice").is_none());
        assert!(runtime.seal_for(&manifest, "absent").is_none());
        let regional = signing_manifest(&[("permit", Some("regional"))]);
        assert!(runtime.seal_for(&regional, "permit").is_none());
    }

    #[test]
    fn public_and_unspecified_binds_are_refused() {
        for bind in [
            "0.0.0.0:8080",
            "8.8.8.8:8080",
            "203.0.113.9:8080",
            "[::]:8080",
            "[2001:db8::1]:8080",
        ] {
            let addr: SocketAddr = bind.parse().unwrap();
            let problem = validate_bind(addr).expect_err(bind);
            assert_eq!(problem.kind, ProblemKind::RuntimeInvalid, "{bind}");
            assert!(
                problem.detail.contains("listener.bind"),
                "{}",
                problem.detail
            );
        }
    }
}
