// SPDX-License-Identifier: Apache-2.0

//! The operator runtime configuration (`AdapterRuntimeConfig`) and the
//! endpoint bindings (`AdapterEndpointBindings`) every mode shares, the
//! environment bindings of one deployment: endpoint base URLs and TLS, credential
//! secret references, and the private-CIDR allowlist. The facade's
//! configuration carries those bindings beside its own members (secret
//! providers, listener, database, OIDC issuer set, call context, audit,
//! idempotency, cursor custody); a job's runtime document
//! (`AdapterJobRuntimeConfig`) carries
//! the bindings beside its own `sources`, `store`, `destinations`,
//! `secretProviders`, and `hookIngress` members.
//! Authored artifacts carry no environment values; substitution and
//! secrets live here and only here.

use crate::auth::{CredentialPlacement, MtlsIdentity, RuntimeCredential};
use crate::job::MAXIMUM_JOB_RESPONSE_BYTES;
use registry_platform_audit::{
    AuditDestination, AuditDestinationError, AuditDestinationKind, MAX_AUDIT_RETAIN_DAYS,
    MIN_AUDIT_ROTATE_BYTES,
};
use registry_platform_config::{
    AuditKeyConfig, CallContextVerifierConfig, CallerIssuerCore, CallerIssuerEntry, CallerIssuers,
    ClientList, MetricsListenerConfig, PooledDatabaseConfig, PrivateListenerConfig, RemovedKey,
    SecretProvidersConfig, REMOVED_DATABASE_TEST_ONLY_PLAINTEXT,
};
use registry_platform_yaml::{
    BoundedU64, ExternalId, LocalId, SecretReference, UniqueIdList, UniqueList, Url,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::str::FromStr;

/// The operational data-send concurrency retained when a binding does not
/// override it. This preserves the Evidence source default while keeping the
/// bound finite for every product using the shared binding.
pub const DEFAULT_MAXIMUM_ENDPOINT_CONCURRENCY: u64 = 8;

fn default_maximum_endpoint_concurrency() -> BoundedU64<1, 256> {
    BoundedU64::new(DEFAULT_MAXIMUM_ENDPOINT_CONCURRENCY)
        .expect("the endpoint concurrency default is inside its type bound")
}

/// One private network range the egress allowlist admits. A string form
/// `addr/prefix`, parsed once and matched by the platform transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cidr(ipnet::IpNet);

impl Cidr {
    /// Parse a CIDR range in `addr/prefix` form.
    pub fn new(text: &str) -> Result<Self, registry_platform_yaml::Invalid> {
        ipnet::IpNet::from_str(text).map(Self).map_err(|_| {
            registry_platform_yaml::Invalid::expected(
                "a CIDR range in addr/prefix form",
                "Write the private range as an address and prefix, for example 10.0.0.0/8.",
            )
        })
    }

    /// Whether the address falls inside this range.
    #[must_use]
    pub fn contains(&self, address: std::net::IpAddr) -> bool {
        self.0.contains(&address)
    }

    /// The parsed network, as the platform destination policy takes it.
    #[must_use]
    pub fn network(&self) -> ipnet::IpNet {
        self.0
    }
}

impl serde::Serialize for Cidr {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for Cidr {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::new(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Cidr {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("Cidr")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^(?:[0-9.]+/(?:3[0-2]|[12]?[0-9])|[0-9a-fA-F.]*:[0-9a-fA-F.:]*/(?:12[0-8]|1[01][0-9]|[1-9]?[0-9]))$",
            "description": "A private network range in `addr/prefix` form, for example 10.0.0.0/8.",
        })
    }
}

/// The environment binding of one pack endpoint: its base URL, its
/// credentials matching the endpoint's declared kind, and the optional TLS
/// additions.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndpointBinding {
    /// The pack endpoint this binding configures.
    pub endpoint: ExternalId,
    /// The upstream origin; a fixed destination the engine never derives
    /// from a response.
    pub base_url: Url,
    /// The credential; its kind must match the endpoint's declared kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<RuntimeCredential>,
    /// The operator's explicit acknowledgement that a credential-free
    /// source is intentionally served over verified HTTPS. Omission keeps
    /// the credential-free policy closed outside numeric loopback and mTLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anonymous_https: Option<AnonymousHttpsAcknowledgement>,
    /// A finite attempt-timeout override in milliseconds. Evidence may raise
    /// or lower its pack default under the acquisition's remaining deadline;
    /// facade and job admit only a lower value within their ten-second policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_timeout_milliseconds: Option<BoundedU64<1, 300_000>>,
    /// A lower response bound than the pack declares, in bytes (1 to
    /// 16777216, the largest bound a pack endpoint may declare); absent, the
    /// declared one applies. A value above the declared one is refused when
    /// the deployment loads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_response_bytes: Option<BoundedU64<1, MAXIMUM_JOB_RESPONSE_BYTES>>,
    /// The maximum simultaneous physical data operations admitted for this
    /// endpoint. Evidence programs selecting the same named connection share
    /// one permit pool; token acquisition retains its own cache/single-flight
    /// controls.
    #[serde(default = "default_maximum_endpoint_concurrency")]
    pub maximum_concurrency: BoundedU64<1, 256>,
    /// A trust profile under `outboundTls.trustProfiles` whose CA bundle
    /// the endpoint trusts beside the system roots; absent, the endpoint
    /// trusts the system roots alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_trust_profile: Option<LocalId>,
    /// The mTLS client identity, combinable with any authentication kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtls_identity: Option<MtlsIdentity>,
}

/// One reviewed Evidence connection policy from the governed bundle. Runtime
/// bindings supply material and deployment values, but may not select a
/// different destination or trust posture from this policy.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceConnectionPolicy {
    /// The pack endpoint whose reviewed authentication kind applies.
    pub endpoint: LocalId,
    /// The exact reviewed origin and base path.
    pub base_url: Url,
    /// The exact private trust profile selection; `None` means system roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_trust_profile: Option<LocalId>,
    /// Whether the runtime must or must not supply an mTLS identity.
    pub client_identity: EvidenceClientIdentityPolicy,
    /// The reviewed non-secret authentication authority. Credential material
    /// and cache tuning stay in the runtime binding, but an OAuth token
    /// destination or request audience cannot be selected there alone.
    pub authentication: EvidenceAuthenticationPolicy,
}

impl registry_platform_yaml::Identified for EvidenceConnectionPolicy {
    fn id(&self) -> &str {
        self.endpoint.as_str()
    }
}

/// The reviewed client-identity posture of one Evidence connection.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceClientIdentityPolicy {
    Forbidden,
    Required,
}

/// The non-secret authentication authority reviewed with an Evidence source
/// connection. Pack endpoints still own API-intrinsic fields such as an API
/// key header name or authorization scheme; runtime bindings own only secret
/// references and operational cache bounds.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum EvidenceAuthenticationPolicy {
    None {},
    Basic {},
    StaticAuthorization {},
    StaticApiKey {},
    Oauth2ClientCredentials {
        token_endpoint: Url,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audience: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource: Option<String>,
        credential_placement: CredentialPlacement,
    },
    Oauth2PrivateKeyJwt {
        token_endpoint: Url,
        /// The authorization server's issuer identifier, the sole client
        /// assertion audience RFC 10070 section 4 allows.
        client_assertion_audience: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audience: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource: Option<String>,
    },
}

registry_platform_yaml::tagged_union!(EvidenceAuthenticationPolicy, tag = "type");
crate::model::serialize_tagged_union!(EvidenceAuthenticationPolicy, tag = "type");

/// The one named acknowledgement that admits a credential-free HTTPS
/// source. This is a security-sensitive operator decision, not a boolean
/// whose meaning can be lost in a rendered configuration.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnonymousHttpsAcknowledgement {
    /// The operator reviewed and approved this fixed anonymous source.
    OperatorApproved,
}

impl<'de> Deserialize<'de> for AnonymousHttpsAcknowledgement {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "operator-approved" => Ok(Self::OperatorApproved),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["operator-approved"],
            )),
        }
    }
}

impl registry_platform_yaml::Identified for EndpointBinding {
    fn id(&self) -> &str {
        self.endpoint.as_str()
    }
}

/// The private certificate authorities endpoints may trust beside the
/// system roots, in the shape
/// Evidence ships: a named profile is a process-local PEM file. A CA
/// bundle is not a secret, so the profile names a file, never a secret
/// reference.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutboundTls {
    /// The named private CA bundles.
    #[serde(default, deserialize_with = "crate::typed::local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::typed::local_id_map_schema::<TrustProfile>")
    )]
    pub trust_profiles: BTreeMap<String, TrustProfile>,
}

/// One named private CA bundle: the absolute path of the process-local PEM
/// file the runtime reads.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustProfile {
    /// The absolute path of the PEM file holding the bundle's certificates.
    pub ca_bundle_file: String,
}

const REMOVED_ENDPOINT_CA_BUNDLE: RemovedKey = RemovedKey {
    path: "endpoints.*.caBundleRef",
    replacement: "Write tlsTrustProfile on the endpoint binding, naming a \
                  profile declared under outboundTls.trustProfiles whose \
                  caBundleFile is the absolute path of the bundle file.",
};

const REMOVED_STORE_TEST_ONLY_PLAINTEXT: RemovedKey = RemovedKey {
    path: "store.testOnlyPlaintext",
    replacement: "Remove `store.testOnlyPlaintext`. Omit `store.transport` (or set it to \
                  `verified-tls`) for the verified TLS default, or set `store.transport` to \
                  `loopback-plaintext` for loopback or Unix-socket connections.",
};

/// The keys the job runtime configuration no longer accepts, each with what
/// replaced it (CFG-CHANGE-2).
pub const ADAPTER_REMOVED_KEYS: &[RemovedKey] = &[
    REMOVED_ENDPOINT_CA_BUNDLE,
    REMOVED_STORE_TEST_ONLY_PLAINTEXT,
];

/// The keys the facade runtime configuration no longer accepts, each with what
/// replaced it (CFG-CHANGE-2).
pub const ADAPTER_FACADE_REMOVED_KEYS: &[RemovedKey] = &[
    REMOVED_ENDPOINT_CA_BUNDLE,
    REMOVED_DATABASE_TEST_ONLY_PLAINTEXT,
    RemovedKey {
        path: "oidc.issuer",
        replacement: "Declare it under oidc.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "oidc.audience",
        replacement: "Declare it under oidc.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "oidc.jwksSource",
        replacement: "Declare it under oidc.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "oidc.allowInsecureHttp",
        replacement: "Declare it under oidc.issuers.ISSUER_ID.",
    },
    RemovedKey {
        path: "allowedClients",
        replacement: "Declare it under oidc.issuers.ISSUER_ID.allowedClients.",
    },
];

/// The issuer set that authenticates Adapter callers.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterOidc {
    /// Each issuer has its own trust settings and client list.
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuers"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub set: CallerIssuers<AdapterCallerIssuer>,
}

/// The trust and caller rules of one issuer.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterCallerIssuer {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuer-core"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub core: CallerIssuerCore<ClientList>,
}

impl CallerIssuerEntry for AdapterCallerIssuer {
    type Clients = ClientList;

    fn core(&self) -> &CallerIssuerCore<ClientList> {
        &self.core
    }
}

/// Session trust settings separate from the OIDC issuer set.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdapterAuthentication {
    /// Session's trust domain and mounted public key set for signed call context.
    pub call_context: CallContextVerifierConfig,
}

/// The audit journal: where the platform audit writer appends its entries
/// and the key its keyed references use. The members and their meaning are
/// the ones every Registry Stack runtime writes under `audit`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdapterAudit {
    /// The secret keying the audit journal's references, `hashKeyRef`.
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/audit-key"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub key: AuditKeyConfig,
    /// `file` (the default) writes a durable, rotated JSON Lines file at
    /// `path`; `stdout` writes one JSON line per entry to standard output.
    #[serde(default)]
    pub destination: AuditDestinationKind,
    /// Absolute path of the active audit file. Required for, and accepted
    /// only with, the `file` destination; omitted with `stdout`.
    #[serde(default)]
    pub path: Option<std::path::PathBuf>,
    /// Size in bytes at which the active file rotates, accepted only with the
    /// `file` destination. Omitted, the file rotates at 100 MiB.
    #[serde(default)]
    pub rotate_bytes: Option<BoundedU64<{ MIN_AUDIT_ROTATE_BYTES }, { u32::MAX as u64 }>>,
    /// Days a rotated file is retained; required for, and accepted only with,
    /// the `file` destination.
    #[serde(default)]
    pub retention_days: Option<registry_platform_yaml::BoundedU32<1, { MAX_AUDIT_RETAIN_DAYS }>>,
}

impl AdapterAudit {
    /// The destination these settings name, with the shared defaults.
    ///
    /// # Errors
    ///
    /// The shared destination refusals: a `file` destination without an
    /// absolute `path`, or a file-only member beside `stdout`.
    pub fn destination(&self) -> Result<AuditDestination, AuditDestinationError> {
        AuditDestination::from_settings(
            self.destination,
            self.path.clone(),
            self.rotate_bytes.map(|bytes| bytes.get()),
            self.retention_days.map(|days| days.get()),
        )
    }
}

/// Exact write-response custody in the idempotency store.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdempotencyRetention {
    /// Seconds an exact facade response remains available for replay. The
    /// spent-key tombstone remains after its response body is erased.
    pub response_retention_seconds: BoundedU64<1, 31_536_000>,
}

/// The endpoint bindings of one deployment: the runtime members every
/// mode shares.
/// The ingestion job's runtime document (`AdapterJobRuntimeConfig`)
/// states these members beside its own `sources`, `store`,
/// `destinations`, `secretProviders`, and `hookIngress` members; the
/// facade's document states them beside the facade-only members
/// (`secretProviders`, `listener`, `database`, `oidc`, `authentication`,
/// `audit`, `idempotency`, and the cursor custody), which
/// [`AdapterRuntimeConfig::endpoint_bindings`] sets aside.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdapterEndpointBindings {
    /// The deployment this binding configures.
    pub id: LocalId,
    /// One binding per configured endpoint.
    pub endpoints: UniqueIdList<EndpointBinding>,
    /// The private CAs endpoints may trust beside the system roots;
    /// absent, every endpoint trusts the system roots alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_tls: Option<OutboundTls>,
    /// The private ranges egress may reach. Omission is a secure empty
    /// allowlist for a listener-free program with no network endpoints.
    /// The facade's `AdapterRuntimeConfig` retains its nonempty requirement.
    #[serde(default)]
    pub allowed_private_cidrs: UniqueList<Cidr>,
}

/// The operator runtime configuration artifact (`AdapterRuntimeConfig`).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct AdapterRuntimeConfig {
    /// The deployment this config binds.
    pub id: LocalId,
    /// One binding per configured endpoint.
    pub endpoints: UniqueIdList<EndpointBinding>,
    /// The secret providers this facade enables. Omission enables environment
    /// secrets only; file secrets require an explicit
    /// absolute `file.root`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "checked_secret_providers"
    )]
    pub secret_providers: Option<SecretProvidersConfig>,
    /// The private CAs endpoints may trust beside the system roots;
    /// absent, every endpoint trusts the system roots alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_tls: Option<OutboundTls>,
    /// The private ranges egress may reach, at least one and at most the
    /// platform bound (CFG-EMPTY-2).
    #[serde(deserialize_with = "at_least_one_cidr")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "at_least_one_cidr_schema"))]
    pub allowed_private_cidrs: UniqueList<Cidr>,
    /// The listener of the record or payment service, from the platform shared
    /// block. `bind` must fit the declared `tlsTermination` and
    /// `networkExposure`.
    pub listener: PrivateListenerConfig,
    /// The operator-private socket `/metrics` is served on. Absent, no
    /// metrics are served. The address is loopback or private, on a non-zero
    /// port, and never the facade listener's own socket. `networkExposure:
    /// container-private` also permits the wildcard address.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "checked_metrics_listener"
    )]
    pub metrics_listener: Option<MetricsListenerConfig>,
    /// The PostgreSQL connections, from the platform shared block. Required
    /// only when the deployment keeps state: a served write's idempotency
    /// custody, asynchronous and resumable writes, or the payment module. A
    /// project that serves only reads omits it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<PooledDatabaseConfig>,
    /// The OIDC issuer set that authenticates facade and payment callers.
    /// All entries name the audience the effective contract publishes.
    pub oidc: AdapterOidc,
    /// Omit this block when no Session call context verifier is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<AdapterAuthentication>,
    /// The audit journal's destination and key.
    pub audit: AdapterAudit,
    /// Exact write-response custody. A read-only deployment may omit this;
    /// startup refuses a served write without an explicit operator choice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency: Option<IdempotencyRetention>,
    /// The 32-byte secret for pagination cursors and opaque fixed Write
    /// guards, with separate cryptographic domains. Paginated reads and
    /// fixed Write require it; identifier-only reads may omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_key_ref: Option<SecretReference>,
    /// The retiring key, still accepted when opening a cursor or fixed
    /// Write guard so one key rotation does not strand active clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_cursor_key_ref: Option<SecretReference>,
    /// How long a cursor stays valid, in seconds (60 to 86400); absent,
    /// 900.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_ttl_seconds: Option<BoundedU64<60, 86_400>>,
}

/// The derived reader is the inner step; reading the artifact also refuses a
/// metrics bind that would occupy the facade listener's own socket.
impl<'de> Deserialize<'de> for AdapterRuntimeConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let config = Self::deserialize(deserializer)?;
        if let Some(metrics) = &config.metrics_listener {
            if let Some(cause) = metrics_bind_overlap(
                metrics.bind.socket_addr(),
                "facade listener",
                config.listener.bind.socket_addr(),
            ) {
                return Err(serde::de::Error::custom(format!(
                    "expected metricsListener.bind to differ from listener.bind. {}",
                    cause.remedy(METRICS_NETWORK_EXPOSURE_KEY)
                )));
            }
        }
        Ok(config)
    }
}

/// Read an optional `metricsListener` and refuse a bind that is not a
/// loopback or private address on a non-zero port. Public so every document
/// that states the member holds the same rule.
///
/// # Errors
///
/// A bind that is public, unspecified, multicast, or on port zero.
pub fn checked_metrics_listener<'de, D>(
    deserializer: D,
) -> Result<Option<MetricsListenerConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let listener = Option::<MetricsListenerConfig>::deserialize(deserializer)?;
    if let Some(listener) = &listener {
        if let Err(cause) = registry_platform_config::check_metrics_bind_address(
            listener.bind.socket_addr(),
            listener.network_exposure,
        ) {
            return Err(serde::de::Error::custom(format!(
                "metricsListener.bind is refused: {cause}. {}",
                cause.remedy(METRICS_NETWORK_EXPOSURE_KEY)
            )));
        }
    }
    Ok(listener)
}

/// The config path of the exposure key a wildcard metrics refusal names.
pub const METRICS_NETWORK_EXPOSURE_KEY: &str = "metricsListener.networkExposure";

/// The refusal for a metrics bind that would occupy the same socket as
/// `other`, a listener the metrics must stay apart from. `name` is how the
/// refusal names that listener.
#[must_use]
pub fn metrics_bind_overlap(
    metrics: std::net::SocketAddr,
    name: &'static str,
    other: std::net::SocketAddr,
) -> Option<registry_platform_config::MetricsBindError> {
    registry_platform_config::check_metrics_bind_apart(metrics, &[(name, other)]).err()
}

/// Whether a metrics bind would occupy the same socket as `other`, a
/// listener the metrics must stay apart from.
#[must_use]
pub fn metrics_bind_overlaps(metrics: std::net::SocketAddr, other: std::net::SocketAddr) -> bool {
    metrics_bind_overlap(metrics, "other", other).is_some()
}

fn checked_secret_providers<'de, D>(
    deserializer: D,
) -> Result<Option<SecretProvidersConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let providers = Option::<SecretProvidersConfig>::deserialize(deserializer)?;
    if let Some(providers) = &providers {
        providers.check().map_err(serde::de::Error::custom)?;
    }
    Ok(providers)
}

impl AdapterRuntimeConfig {
    /// Refuse a `listener.bind` the declared `tlsTermination` and
    /// `networkExposure` do not allow. An offline check that leaves an
    /// expression in one of the three members unfilled stops at that member,
    /// so this check reads authored or substituted values only.
    #[must_use]
    pub fn check_listener(
        &self,
        file: &registry_platform_config::RuntimeFileCheck<Self>,
    ) -> Option<registry_platform_yaml::Diagnostic> {
        (!self.listener.is_valid()).then(|| {
            file.error_at(
                crate::ADAPTER_RUNTIME_KIND,
                crate::CheckCode::RuntimePublicBind.code(),
                "/listener/bind",
                "listener.bind is not allowed for its tlsTermination and networkExposure",
                "Bind a loopback address for loopback-plaintext or development-loopback, or a \
                 private address behind operator-controlled-upstream. A wildcard address also \
                 needs networkExposure: container-private.",
            )
        })
    }

    /// Check the provider declaration without opening Session's public key set.
    #[must_use]
    pub fn check_call_context_provider(
        &self,
        file: &registry_platform_config::RuntimeFileCheck<Self>,
    ) -> Option<registry_platform_yaml::Diagnostic> {
        let context = &self.authentication.as_ref()?.call_context;
        let default_providers = SecretProvidersConfig {
            environment: Some(registry_platform_config::EnvironmentSecretProviderConfig {}),
            file: None,
        };
        let providers = self.secret_providers.as_ref().unwrap_or(&default_providers);
        let error = providers
            .check_reference(
                "authentication.callContext.jwksSource.documentRef",
                context.document_ref().as_str(),
            )
            .err()?;
        Some(file.error_at(
            crate::ADAPTER_RUNTIME_KIND,
            "config.secret-provider-disabled",
            "/authentication/callContext/jwksSource/documentRef",
            error.to_string(),
            "Set secretProviders.file.root to the absolute directory holding Session's public JWKS. \
             Include environment: {} under secretProviders if you use secret:env/ references.",
        ))
    }

    /// Refuse a `database` secret reference that is malformed or names a
    /// provider the document does not enable. The runtime refuses it when it
    /// connects; the check says so before the deployment starts.
    #[must_use]
    pub fn check_database_references(
        &self,
        file: &registry_platform_config::RuntimeFileCheck<Self>,
    ) -> Vec<registry_platform_yaml::Diagnostic> {
        let default_providers = SecretProvidersConfig {
            environment: Some(registry_platform_config::EnvironmentSecretProviderConfig {}),
            file: None,
        };
        let providers = self.secret_providers.as_ref().unwrap_or(&default_providers);
        self.database
            .iter()
            .flat_map(PooledDatabaseConfig::references)
            .filter_map(|(field, reference)| {
                let error = providers.check_reference(field, reference).err()?;
                let (code, action) = match error.kind() {
                    registry_platform_config::ConfigBlockErrorKind::InvalidSecretReference => (
                        "config.invalid-value",
                        "Write secret:env/NAME or secret:file/name.",
                    ),
                    _ => (
                        "config.secret-provider-disabled",
                        "Declare the provider under secretProviders, or write a reference to a provider it already enables.",
                    ),
                };
                Some(file.error_at(
                    crate::ADAPTER_RUNTIME_KIND,
                    code,
                    &format!("/{}", field.replace('.', "/")),
                    error.to_string(),
                    action,
                ))
            })
            .collect()
    }

    /// The endpoint bindings this facade configuration carries, in the
    /// shape the engine consumes and a job's runtime document states
    /// alone. The facade-only members stay outside it.
    #[must_use]
    pub fn endpoint_bindings(&self) -> AdapterEndpointBindings {
        AdapterEndpointBindings {
            id: self.id.clone(),
            endpoints: self.endpoints.clone(),
            outbound_tls: self.outbound_tls.clone(),
            allowed_private_cidrs: self.allowed_private_cidrs.clone(),
        }
    }
}

/// The allowlist cannot be empty: an egress policy admitting no private
/// range is not a configuration, it is an omission (CFG-EMPTY-2). Public
/// so every document that states the endpoint bindings holds the same
/// rule.
///
/// # Errors
///
/// An empty list, or a member that is not a unique CIDR range.
pub fn at_least_one_cidr<'de, D>(deserializer: D) -> Result<UniqueList<Cidr>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let list = UniqueList::<Cidr>::deserialize(deserializer)?;
    if list.is_empty() {
        return Err(serde::de::Error::custom(
            "allowedPrivateCidrs carries at least one range",
        ));
    }
    Ok(list)
}

#[cfg(feature = "schema")]
fn at_least_one_cidr_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "minItems": 1,
        "uniqueItems": true,
        "items": generator.subschema_for::<Cidr>(),
    })
}

/// Record each explicitly approved credential-free HTTPS endpoint.
pub fn record_endpoint_posture(
    endpoints: &UniqueIdList<EndpointBinding>,
    report: &mut registry_platform_config::PostureReport,
) {
    use registry_platform_config::{
        ExplicitProductionSetting, FoundExplicitSetting, SettingOrigin,
    };
    static ANONYMOUS_HTTPS: ExplicitProductionSetting = ExplicitProductionSetting {
        code: "adapter.posture.anonymous-https",
        key: "anonymousHttps",
        summary: "A fixed HTTPS source is reached without an application credential",
    };
    for (index, endpoint) in endpoints.iter().enumerate() {
        if endpoint.anonymous_https.is_some() {
            report.record_explicit(FoundExplicitSetting {
                setting: &ANONYMOUS_HTTPS,
                pointer: Some(format!("/endpoints/{index}/anonymousHttps")),
                position: None,
                origin: SettingOrigin::RuntimeFile,
            });
        }
    }
}

#[test]
fn removed_key_tables_partition_shared_job_and_facade_keys() {
    let job_paths: Vec<_> = ADAPTER_REMOVED_KEYS.iter().map(|key| key.path).collect();
    let facade_paths: Vec<_> = ADAPTER_FACADE_REMOVED_KEYS
        .iter()
        .map(|key| key.path)
        .collect();
    assert_eq!(
        job_paths,
        ["endpoints.*.caBundleRef", "store.testOnlyPlaintext"]
    );
    assert_eq!(
        facade_paths,
        [
            "endpoints.*.caBundleRef",
            "database.testOnlyPlaintext",
            "oidc.issuer",
            "oidc.audience",
            "oidc.jwksSource",
            "oidc.allowInsecureHttp",
            "allowedClients",
        ]
    );
    assert!(
        ADAPTER_REMOVED_KEYS.contains(&REMOVED_ENDPOINT_CA_BUNDLE)
            && ADAPTER_FACADE_REMOVED_KEYS.contains(&REMOVED_ENDPOINT_CA_BUNDLE),
        "shared endpoints.*.caBundleRef rule must remain in both removed-key tables"
    );
    assert!(
        ADAPTER_FACADE_REMOVED_KEYS.contains(&REMOVED_DATABASE_TEST_ONLY_PLAINTEXT),
        "facade removed keys must reuse the shared database.testOnlyPlaintext rule"
    );
    for (table, path, expected_transport, forbidden_prefix) in [
        (
            ADAPTER_REMOVED_KEYS,
            "store.testOnlyPlaintext",
            "store.transport",
            "database.",
        ),
        (
            ADAPTER_FACADE_REMOVED_KEYS,
            "database.testOnlyPlaintext",
            "database.transport",
            "store.",
        ),
    ] {
        let entry = table
            .iter()
            .find(|key| key.path == path)
            .unwrap_or_else(|| panic!("missing removed key {path}"));
        assert!(
            entry.replacement.contains(expected_transport)
                && !entry.replacement.contains(forbidden_prefix),
            "{path} must name {expected_transport} without mislabeling {forbidden_prefix}"
        );
    }
}

#[cfg(test)]
pub(crate) fn test_audit() -> AdapterAudit {
    serde_json::from_value(serde_json::json!({
        "registry-platform-yaml/shared-block/audit-key": { "hashKeyRef": "secret:env/AUDIT_KEY" },
        "path": "/var/lib/registry-adapter/audit.jsonl",
        "retentionDays": 90,
        "retentionDays": 90
    }))
    .expect("audit")
}

#[cfg(test)]
pub(crate) fn test_oidc(issuer: &str) -> AdapterOidc {
    serde_json::from_value(serde_json::json!({
        "registry-platform-yaml/shared-block/oidc-issuers": {
            "issuers": {
                "primary": {
                    "registry-platform-yaml/shared-block/oidc-issuer-core": {
                        "registry-platform-yaml/shared-block/oidc-issuer": {
                            "issuer": issuer,
                            "audience": "case-api"
                        },
                        "allowedClients": ["case-portal"]
                    }
                }
            }
        }
    }))
    .expect("oidc")
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_yaml::SecretReference;

    #[test]
    fn evidence_authentication_policy_keeps_the_closed_tagged_wire_form() {
        let static_variants = [
            EvidenceAuthenticationPolicy::None {},
            EvidenceAuthenticationPolicy::Basic {},
            EvidenceAuthenticationPolicy::StaticAuthorization {},
            EvidenceAuthenticationPolicy::StaticApiKey {},
        ];
        let expected_types = ["none", "basic", "static-authorization", "static-api-key"];

        for (policy, expected_type) in static_variants.into_iter().zip(expected_types) {
            let value = serde_json::to_value(&policy).expect("policy serializes");
            assert_eq!(value, serde_json::json!({"type": expected_type}));
            assert_eq!(
                serde_json::from_value::<EvidenceAuthenticationPolicy>(value)
                    .expect("the tagged form reads"),
                policy
            );
        }

        assert!(
            serde_json::from_value::<EvidenceAuthenticationPolicy>(serde_json::json!({
                "type": "none",
                "tokenEndpoint": "https://issuer.example.invalid/token"
            }))
            .is_err()
        );
    }

    /// The reviewed policy states the client assertion audience, the
    /// authorization server's issuer identifier RFC 10070 section 4 makes
    /// its sole value, and a policy without it is refused, naming the member.
    #[test]
    fn a_reviewed_private_key_jwt_policy_states_its_assertion_audience() {
        let error = serde_json::from_value::<EvidenceAuthenticationPolicy>(serde_json::json!({
            "type": "oauth2-private-key-jwt",
            "tokenEndpoint": "https://issuer.example.invalid/token"
        }))
        .expect_err("a policy without an assertion audience is refused");
        assert!(
            error.to_string().contains("clientAssertionAudience"),
            "{error}"
        );
    }

    fn binding() -> EndpointBinding {
        EndpointBinding {
            endpoint: ExternalId::new("case-api").expect("id"),
            base_url: Url::new("https://cases.example.invalid").expect("url"),
            credential: Some(RuntimeCredential::Oauth2ClientCredentials {
                token_endpoint: Url::new("https://token.example.invalid/token").expect("url"),
                client_id_ref: SecretReference::new("secret:env/CLIENT_ID").expect("secret"),
                client_secret_ref: SecretReference::new("secret:env/CLIENT_SECRET")
                    .expect("secret"),
                scope: None,
                audience: None,
                resource: None,
                credential_placement: crate::auth::CredentialPlacement::BasicHeader,
                maximum_cache_seconds: registry_platform_yaml::BoundedU64::<0, 86_400>::new(3600)
                    .expect("cache"),
                assumed_lifetime_seconds: None,
            }),
            anonymous_https: None,
            tls_trust_profile: Some(LocalId::new("private-ca").expect("id")),
            mtls_identity: None,
            attempt_timeout_milliseconds: None,
            maximum_response_bytes: None,
            maximum_concurrency: default_maximum_endpoint_concurrency(),
        }
    }

    /// The anonymous HTTPS relaxation is an exact named acknowledgement:
    /// omission stays closed, the one approved spelling parses, and values
    /// of the wrong type or outside the closed vocabulary are refused.
    #[test]
    fn anonymous_https_acknowledgement_is_closed_and_typed() {
        let omitted = serde_json::to_value(binding()).expect("binding json");
        assert!(omitted.get("anonymousHttps").is_none());

        let mut approved = omitted.clone();
        approved["anonymousHttps"] = serde_json::json!("operator-approved");
        let approved: EndpointBinding = serde_json::from_value(approved).expect("approved value");
        assert_eq!(
            approved.anonymous_https,
            Some(AnonymousHttpsAcknowledgement::OperatorApproved)
        );

        for refused in [serde_json::json!(false), serde_json::json!("approved")] {
            let mut value = omitted.clone();
            value["anonymousHttps"] = refused;
            assert!(
                serde_json::from_value::<EndpointBinding>(value).is_err(),
                "anything except the named acknowledgement refuses"
            );
        }
    }

    #[test]
    fn endpoint_concurrency_defaults_to_eight_and_stays_finite() {
        let mut omitted = serde_json::to_value(binding()).expect("binding json");
        omitted
            .as_object_mut()
            .expect("binding object")
            .remove("maximumConcurrency");
        let omitted: EndpointBinding = serde_json::from_value(omitted).expect("defaulted binding");
        assert_eq!(omitted.maximum_concurrency.get(), 8);

        for admitted in [1_u64, 8, 256] {
            let mut value = serde_json::to_value(binding()).expect("binding json");
            value["maximumConcurrency"] = serde_json::json!(admitted);
            let binding: EndpointBinding = serde_json::from_value(value).expect("finite bound");
            assert_eq!(binding.maximum_concurrency.get(), admitted);
        }
        for refused in [0_u64, 257] {
            let mut value = serde_json::to_value(binding()).expect("binding json");
            value["maximumConcurrency"] = serde_json::json!(refused);
            assert!(serde_json::from_value::<EndpointBinding>(value).is_err());
        }
    }

    /// The response-bound override reaches the largest bound a pack
    /// endpoint may declare, so a 16 MiB job endpoint can be lowered to any
    /// value below it; the load check refuses a value above the declared one.
    #[test]
    fn endpoint_response_bound_override_spans_the_pack_endpoint_range() {
        for admitted in [1_u64, 4_194_304, 16_777_216] {
            let mut value = serde_json::to_value(binding()).expect("binding json");
            value["maximumResponseBytes"] = serde_json::json!(admitted);
            let binding: EndpointBinding = serde_json::from_value(value).expect("admitted bound");
            assert_eq!(
                binding.maximum_response_bytes.map(|bound| bound.get()),
                Some(admitted)
            );
        }
        for refused in [0_u64, 16_777_217] {
            let mut value = serde_json::to_value(binding()).expect("binding json");
            value["maximumResponseBytes"] = serde_json::json!(refused);
            assert!(serde_json::from_value::<EndpointBinding>(value).is_err());
        }
    }

    /// The runtime config round-trips with shared blocks and endpoint
    /// bindings.
    #[test]
    fn runtime_config_round_trips() {
        let config = AdapterRuntimeConfig {
            id: LocalId::new("case-deployment").expect("id"),
            endpoints: UniqueIdList::new(vec![binding()]).expect("unique"),
            secret_providers: Some(SecretProvidersConfig {
                file: Some(registry_platform_config::FileSecretProviderConfig::new(
                    "/run/secrets/adapter".into(),
                )),
                environment: None,
            }),
            outbound_tls: Some(OutboundTls {
                trust_profiles: BTreeMap::from([(
                    "private-ca".to_owned(),
                    TrustProfile {
                        ca_bundle_file: "/etc/registry-adapter/trust/private-ca.pem".to_owned(),
                    },
                )]),
            }),
            allowed_private_cidrs: UniqueList::new(vec![
                Cidr::new("10.0.0.0/8").expect("cidr"),
                Cidr::new("192.168.1.0/24").expect("cidr"),
            ])
            .expect("unique"),
            listener: serde_json::from_str(
                r#"{ "bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext" }"#,
            )
            .expect("listener"),
            metrics_listener: None,
            database: serde_json::from_str(
                r#"{
                    "runtimeUrlRef": "secret:env/DB_RUNTIME",
                    "migrationUrlRef": "secret:env/DB_MIGRATION"
                }"#,
            )
            .expect("database"),
            oidc: test_oidc("https://issuer.example.invalid"),
            authentication: None,
            audit: test_audit(),
            idempotency: Some(IdempotencyRetention {
                response_retention_seconds:
                    registry_platform_yaml::BoundedU64::<1, 31_536_000>::new(86_400)
                        .expect("retention"),
            }),
            cursor_key_ref: None,
            previous_cursor_key_ref: None,
            cursor_ttl_seconds: None,
        };
        // The runtime config is read, never written: the round trip goes
        // through the reader only, matching the house pattern (Casework's
        // `RuntimeConfig`).
        let json = format!(
            r#"{{
                "id": "case-deployment",
                "endpoints": [{}],
                "secretProviders": {{
                    "file": {{ "root": "/run/secrets/adapter" }}
                }},
                "outboundTls": {{
                    "trustProfiles": {{
                        "private-ca": {{
                            "caBundleFile": "/etc/registry-adapter/trust/private-ca.pem"
                        }}
                    }}
                }},
                "allowedPrivateCidrs": ["10.0.0.0/8", "192.168.1.0/24"],
                "listener": {{ "bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext" }},
                "database": {{
                    "runtimeUrlRef": "secret:env/DB_RUNTIME",
                    "migrationUrlRef": "secret:env/DB_MIGRATION"
                }},
                "oidc": {{"registry-platform-yaml/shared-block/oidc-issuers": {{"issuers": {{"primary": {{"registry-platform-yaml/shared-block/oidc-issuer-core": {{"registry-platform-yaml/shared-block/oidc-issuer": {{"issuer": "https://issuer.example.invalid", "audience": "case-api"}}, "allowedClients": ["case-portal"]}}}}}}}}}},
                "audit": {{ "registry-platform-yaml/shared-block/audit-key": {{ "hashKeyRef": "secret:env/AUDIT_KEY" }}, "path": "/var/lib/registry-adapter/audit.jsonl", "retentionDays": 90 }},
                "idempotency": {{ "responseRetentionSeconds": 86400 }}
            }}"#,
            serde_json::to_string(&binding()).expect("binding json"),
        );
        let read = serde_json::from_str::<AdapterRuntimeConfig>(&json).expect("read");
        assert_eq!(read.id, config.id);
        assert_eq!(read.secret_providers, config.secret_providers);
        assert_eq!(read.endpoints.into_vec(), vec![binding()]);
        assert_eq!(read.outbound_tls, config.outbound_tls);
        assert_eq!(
            read.allowed_private_cidrs.len(),
            config.allowed_private_cidrs.len()
        );
        assert_eq!(read.audit, config.audit);
        assert_eq!(read.idempotency, config.idempotency);
    }

    #[test]
    fn runtime_call_context_is_optional_and_closed_beside_oidc() {
        use registry_platform_config::{
            DeclaredPosture, Posture, PostureSource, RuntimeConfigLoader, RuntimeEnvelope,
        };

        let loader = RuntimeConfigLoader::new(
            RuntimeEnvelope {
                api_version: crate::ADAPTER_RUNTIME_API_VERSION,
                kind: crate::ADAPTER_RUNTIME_KIND,
            },
            DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Default,
            },
        )
        .removed_keys(ADAPTER_FACADE_REMOVED_KEYS);
        let read = |text: &str| loader.parse_str::<AdapterRuntimeConfig>(text, |_| None);
        let base =
            include_str!("../../../products/adapter/examples/breg-govstack/runtime.example.yaml");
        let omitted = read(base).expect("existing runtime").config;
        assert!(omitted.authentication.is_none());
        let configured = format!(
            "{base}
authentication:
  callContext:
    trustDomain: https://session.example.invalid
    jwksSource:
      type: static
      documentRef: secret:file/context-jwks
"
        );
        let loaded = read(&configured).expect("runtime with call context").config;
        for config in [&omitted, &loaded] {
            let (_, issuer) = config.oidc.set.iter().next().expect("top-level issuer");
            assert_eq!(issuer.core.provider.audience, "registry-adapter-example");
        }
        let context = loaded.authentication.expect("authentication").call_context;
        assert_eq!(
            context.trust_domain.as_str(),
            "https://session.example.invalid"
        );
        assert_eq!(context.document_ref().as_str(), "secret:file/context-jwks");

        for (invalid, code, path) in [
            (
                format!("{base}\nauthentication: {{}}\n"),
                "config.missing-key",
                "/authentication",
            ),
            (
                configured.replace("session.example.invalid", "session.example.invalid/path"),
                "config.invalid-value",
                "/authentication/callContext/trustDomain",
            ),
            (
                configured.replace("secret:file/context-jwks", "secret:env/CONTEXT_JWKS"),
                "config.invalid-value",
                "/authentication/callContext/jwksSource/documentRef",
            ),
            (
                format!("{configured}  oidc: {{}}\n"),
                "config.unknown-key",
                "/authentication/oidc",
            ),
            (
                format!("{configured}    extra: true\n"),
                "config.unknown-key",
                "/authentication/callContext/extra",
            ),
            (
                format!("{configured}      uri: unused\n"),
                "config.unknown-key",
                "/authentication/callContext/jwksSource/uri",
            ),
        ] {
            let error = read(&invalid).expect_err("invalid call context");
            let diagnostic = error.deciding_diagnostic();
            assert_eq!(diagnostic.code, code);
            assert_eq!(diagnostic.path, path);
        }
    }

    #[test]
    fn facade_secret_providers_are_closed_and_require_an_absolute_file_root() {
        let base = serde_json::json!({
            "id": "case-deployment",
            "endpoints": [],
            "allowedPrivateCidrs": ["10.0.0.0/8"],
            "listener": { "bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext" },
            "database": {
                "runtimeUrlRef": "secret:env/DB_RUNTIME",
                "migrationUrlRef": "secret:env/DB_MIGRATION"
            },
            "oidc": {"registry-platform-yaml/shared-block/oidc-issuers": {"issuers": {"primary": {"registry-platform-yaml/shared-block/oidc-issuer-core": {"registry-platform-yaml/shared-block/oidc-issuer": {"issuer": "https://issuer.example.invalid", "audience": "case-api"}, "allowedClients": ["case-portal"]}}}}},
            "audit": { "registry-platform-yaml/shared-block/audit-key": { "hashKeyRef": "secret:env/AUDIT_KEY" }, "path": "/var/lib/registry-adapter/audit.jsonl", "retentionDays": 90 }
        });

        let omitted: AdapterRuntimeConfig =
            serde_json::from_value(base.clone()).expect("legacy environment default");
        assert!(omitted.secret_providers.is_none());

        for refused in [
            serde_json::json!({}),
            serde_json::json!({"file": {"root": "relative/secrets"}}),
            serde_json::json!({"environment": {"unexpected": true}}),
        ] {
            let mut candidate = base.clone();
            candidate["secretProviders"] = refused;
            assert!(serde_json::from_value::<AdapterRuntimeConfig>(candidate).is_err());
        }
    }

    #[test]
    fn idempotency_response_retention_is_optional_and_bounded() {
        let base = r#"{
            "id": "case-deployment",
            "endpoints": [],
            "allowedPrivateCidrs": ["10.0.0.0/8"],
            "listener": { "bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext" },
            "database": {
                "runtimeUrlRef": "secret:env/DB_RUNTIME",
                "migrationUrlRef": "secret:env/DB_MIGRATION"
            },
            "oidc": {"registry-platform-yaml/shared-block/oidc-issuers": {"issuers": {"primary": {"registry-platform-yaml/shared-block/oidc-issuer-core": {"registry-platform-yaml/shared-block/oidc-issuer": {"issuer": "https://issuer.example.invalid", "audience": "case-api"}, "allowedClients": ["case-portal"]}}}}},
            "audit": { "registry-platform-yaml/shared-block/audit-key": { "hashKeyRef": "secret:env/AUDIT_KEY" }, "path": "/var/lib/registry-adapter/audit.jsonl", "retentionDays": 90 }
        }"#;
        let read = serde_json::from_str::<AdapterRuntimeConfig>(base).expect("read-only config");
        assert!(read.idempotency.is_none());

        for seconds in [0_u64, 31_536_001] {
            let with_retention = base.replace(
                r#""audit": { "registry-platform-yaml/shared-block/audit-key": { "hashKeyRef": "secret:env/AUDIT_KEY" }, "path": "/var/lib/registry-adapter/audit.jsonl", "retentionDays": 90 }"#,
                &format!(
                    r#""audit": {{ "registry-platform-yaml/shared-block/audit-key": {{ "hashKeyRef": "secret:env/AUDIT_KEY" }}, "path": "/var/lib/registry-adapter/audit.jsonl", "retentionDays": 90 }}, "idempotency": {{ "responseRetentionSeconds": {seconds} }}"#
                ),
            );
            assert!(serde_json::from_str::<AdapterRuntimeConfig>(&with_retention).is_err());
        }
    }

    #[test]
    fn a_read_only_deployment_omits_the_database_and_names_its_audit_destination() {
        let mut base = serde_json::json!({
            "id": "case-deployment",
            "endpoints": [],
            "allowedPrivateCidrs": ["10.0.0.0/8"],
            "listener": { "bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext" },
            "oidc": {"registry-platform-yaml/shared-block/oidc-issuers": {"issuers": {"primary": {"registry-platform-yaml/shared-block/oidc-issuer-core": {"registry-platform-yaml/shared-block/oidc-issuer": {"issuer": "https://issuer.example.invalid", "audience": "case-api"}, "allowedClients": ["case-portal"]}}}}},
            "audit": {
                "registry-platform-yaml/shared-block/audit-key": { "hashKeyRef": "secret:env/AUDIT_KEY" },
                "path": "/var/lib/registry-adapter/audit.jsonl",
                "retentionDays": 90
            }
        });
        let read: AdapterRuntimeConfig =
            serde_json::from_value(base.clone()).expect("a read-only deployment needs no database");
        assert!(read.database.is_none());
        let AuditDestination::File(file) = read.audit.destination().expect("file destination")
        else {
            panic!("the default destination is a file");
        };
        assert_eq!(
            file.path(),
            std::path::Path::new("/var/lib/registry-adapter/audit.jsonl")
        );
        assert_eq!(file.retain_days(), 90);

        base["audit"] = serde_json::json!({
            "registry-platform-yaml/shared-block/audit-key": { "hashKeyRef": "secret:env/AUDIT_KEY" },
            "destination": "stdout"
        });
        let read: AdapterRuntimeConfig = serde_json::from_value(base.clone()).expect("stdout");
        assert!(matches!(
            read.audit.destination(),
            Ok(AuditDestination::Stdout)
        ));

        // A file-only member beside stdout, a file without a path, and an
        // audit block without its key are each refused.
        base["audit"]["retentionDays"] = serde_json::json!(30);
        let read: AdapterRuntimeConfig = serde_json::from_value(base.clone()).expect("read");
        assert!(read.audit.destination().is_err());
        base["audit"] = serde_json::json!({
            "registry-platform-yaml/shared-block/audit-key": { "hashKeyRef": "secret:env/AUDIT_KEY" }
        });
        let read: AdapterRuntimeConfig = serde_json::from_value(base.clone()).expect("read");
        assert!(read.audit.destination().is_err());
        base["audit"] = serde_json::json!({ "retentionDays": 90 });
        assert!(serde_json::from_value::<AdapterRuntimeConfig>(base).is_err());
    }

    /// A trust profile is keyed by a local identifier: a key outside the
    /// grammar refuses.
    #[test]
    fn a_trust_profile_map_refuses_a_key_that_is_not_a_local_id() {
        let json = r#"{
                "id": "case-deployment",
                "endpoints": [],
                "outboundTls": {
                    "trustProfiles": {
                        "Private CA": { "caBundleFile": "/etc/trust/ca.pem" }
                    }
                },
                "allowedPrivateCidrs": ["10.0.0.0/8"],
                "listener": { "bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext" },
                "database": {
                    "runtimeUrlRef": "secret:env/DB_RUNTIME",
                    "migrationUrlRef": "secret:env/DB_MIGRATION"
                },
                "oidc": {"registry-platform-yaml/shared-block/oidc-issuers": {"issuers": {"primary": {"registry-platform-yaml/shared-block/oidc-issuer-core": {"registry-platform-yaml/shared-block/oidc-issuer": {"issuer": "https://issuer.example.invalid", "audience": "case-api"}, "allowedClients": ["case-portal"]}}}}},
                "audit": { "registry-platform-yaml/shared-block/audit-key": { "hashKeyRef": "secret:env/AUDIT_KEY" }, "path": "/var/lib/registry-adapter/audit.jsonl", "retentionDays": 90 }
            }"#;
        assert!(serde_json::from_str::<AdapterRuntimeConfig>(json).is_err());
    }

    /// A malformed CIDR is refused at the reader.
    #[test]
    fn malformed_cidrs_are_refused() {
        assert!(Cidr::new("10.0.0.0").is_err());
        assert!(Cidr::new("not-a-range/8").is_err());
        assert!(Cidr::new("10.0.0.0/8").is_ok());
    }

    /// The egress allowlist is required and cannot be empty: omission and
    /// an explicit empty list are both refused (CFG-EMPTY-2).
    #[test]
    fn the_private_allowlist_carries_at_least_one_range() {
        let head = r#"{
                "id": "case-deployment",
                "endpoints": [],
                "listener": { "bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext" },
                "database": {
                    "runtimeUrlRef": "secret:env/DB_RUNTIME",
                    "migrationUrlRef": "secret:env/DB_MIGRATION"
                },
                "oidc": {"registry-platform-yaml/shared-block/oidc-issuers": {"issuers": {"primary": {"registry-platform-yaml/shared-block/oidc-issuer-core": {"registry-platform-yaml/shared-block/oidc-issuer": {"issuer": "https://issuer.example.invalid", "audience": "case-api"}, "allowedClients": ["case-portal"]}}}}},
                "audit": { "registry-platform-yaml/shared-block/audit-key": { "hashKeyRef": "secret:env/AUDIT_KEY" }, "path": "/var/lib/registry-adapter/audit.jsonl", "retentionDays": 90 }
            }"#;
        let json = |cidrs: &str| {
            head.replace(
                r#""endpoints": [],"#,
                &format!(r#""endpoints": [], "allowedPrivateCidrs": {cidrs},"#),
            )
        };
        assert!(serde_json::from_str::<AdapterRuntimeConfig>(head).is_err());
        assert!(serde_json::from_str::<AdapterRuntimeConfig>(&json("[]")).is_err());
        let read =
            serde_json::from_str::<AdapterRuntimeConfig>(&json(r#"["10.0.0.0/8"]"#)).expect("read");
        assert_eq!(read.allowed_private_cidrs.len(), 1);
    }

    /// The client list is required and cannot be empty: omission and an
    /// explicit empty list are both refused.
    #[test]
    fn the_allowed_clients_carry_at_least_one_client() {
        let mut oidc = serde_json::to_value(serde_json::json!({"registry-platform-yaml/shared-block/oidc-issuers": {"issuers": {"primary": {"registry-platform-yaml/shared-block/oidc-issuer-core": {"registry-platform-yaml/shared-block/oidc-issuer": {"issuer": "https://issuer.example.invalid", "audience": "case-api"}, "allowedClients": ["case-portal"]}}}}})).expect("issuer map");
        assert!(serde_json::from_value::<AdapterOidc>(oidc.clone()).is_ok());
        let clients = &mut oidc["registry-platform-yaml/shared-block/oidc-issuers"]["issuers"]
            ["primary"]["registry-platform-yaml/shared-block/oidc-issuer-core"]["allowedClients"];
        *clients = serde_json::json!([]);
        assert!(serde_json::from_value::<AdapterOidc>(oidc).is_err());
    }

    /// Duplicate endpoint bindings are refused at the reader (CFG-ID-5).
    #[test]
    fn duplicate_endpoint_bindings_are_refused() {
        assert!(UniqueIdList::new(vec![binding(), binding()]).is_err());
    }

    /// The CIDR membership test answers egress decisions.
    #[test]
    fn cidr_contains_answers_membership() {
        let range = Cidr::new("10.0.0.0/8").expect("cidr");
        assert!(range.contains("10.1.2.3".parse().expect("addr")));
        assert!(!range.contains("203.0.113.5".parse().expect("addr")));
    }

    /// A runtime document with the endpoint bindings alone reads: no
    /// listener, database, OIDC issuer set, audit,
    /// idempotency, or cursor custody is stated.
    #[test]
    fn endpoint_bindings_read_a_document_without_facade_members() {
        let json = format!(
            r#"{{
                "id": "case-deployment",
                "endpoints": [{}],
                "outboundTls": {{
                    "trustProfiles": {{
                        "private-ca": {{
                            "caBundleFile": "/etc/registry-adapter/trust/private-ca.pem"
                        }}
                    }}
                }},
                "allowedPrivateCidrs": ["10.0.0.0/8"]
            }}"#,
            serde_json::to_string(&binding()).expect("binding json"),
        );
        let read = serde_json::from_str::<AdapterEndpointBindings>(&json).expect("bindings");
        assert_eq!(read.id, LocalId::new("case-deployment").expect("id"));
        assert_eq!(read.endpoints.into_vec(), vec![binding()]);
        assert!(read.outbound_tls.is_some());
        assert_eq!(read.allowed_private_cidrs.len(), 1);
    }

    /// The bindings reader refuses every facade member: a document that
    /// states one of them is a facade document, not a binding.
    #[test]
    fn endpoint_bindings_refuse_the_facade_members() {
        let base = r#"{
                "id": "case-deployment",
                "endpoints": [],
                "allowedPrivateCidrs": ["10.0.0.0/8"]
            }"#;
        let members = [
            r#""listener": { "bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext" }"#,
            r#""database": { "runtimeUrlRef": "secret:env/DB_RUNTIME", "migrationUrlRef": "secret:env/DB_MIGRATION" }"#,
            r#""oidc": { "issuer": "https://issuer.example.invalid", "audience": "case-api" }"#,
            r#""allowedClients": ["case-portal"]"#,
            r#""audit": { "registry-platform-yaml/shared-block/audit-key": { "hashKeyRef": "secret:env/AUDIT_KEY" }, "path": "/var/lib/registry-adapter/audit.jsonl", "retentionDays": 90 }"#,
            r#""idempotency": { "responseRetentionSeconds": 86400 }"#,
            r#""cursorKeyRef": "secret:env/CURSOR_KEY""#,
        ];
        for member in members {
            let with_member = base.replace(
                r#""allowedPrivateCidrs": ["10.0.0.0/8"]"#,
                &format!(r#""allowedPrivateCidrs": ["10.0.0.0/8"], {member}"#),
            );
            assert!(
                serde_json::from_str::<AdapterEndpointBindings>(&with_member).is_err(),
                "the bindings reader accepted a facade member: {member}"
            );
        }
        assert!(serde_json::from_str::<AdapterEndpointBindings>(base).is_ok());
    }

    /// The facade configuration's binding view equals the bindings read
    /// from the same members alone.
    #[test]
    fn endpoint_bindings_view_matches_the_standalone_reader() {
        let facade = r#"{
                "id": "case-deployment",
                "endpoints": [],
                "allowedPrivateCidrs": ["10.0.0.0/8"],
                "listener": { "bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext" },
                "database": {
                    "runtimeUrlRef": "secret:env/DB_RUNTIME",
                    "migrationUrlRef": "secret:env/DB_MIGRATION"
                },
                "oidc": {"registry-platform-yaml/shared-block/oidc-issuers": {"issuers": {"primary": {"registry-platform-yaml/shared-block/oidc-issuer-core": {"registry-platform-yaml/shared-block/oidc-issuer": {"issuer": "https://issuer.example.invalid", "audience": "case-api"}, "allowedClients": ["case-portal"]}}}}},
                "audit": { "registry-platform-yaml/shared-block/audit-key": { "hashKeyRef": "secret:env/AUDIT_KEY" }, "path": "/var/lib/registry-adapter/audit.jsonl", "retentionDays": 90 }
            }"#;
        let alone = r#"{
                "id": "case-deployment",
                "endpoints": [],
                "allowedPrivateCidrs": ["10.0.0.0/8"]
            }"#;
        let facade = serde_json::from_str::<AdapterRuntimeConfig>(facade).expect("facade");
        let alone = serde_json::from_str::<AdapterEndpointBindings>(alone).expect("bindings");
        assert_eq!(facade.endpoint_bindings(), alone);
    }

    #[test]
    fn metrics_listener_binds_only_a_private_non_zero_socket() {
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct Holder {
            #[serde(deserialize_with = "checked_metrics_listener")]
            metrics_listener: Option<MetricsListenerConfig>,
        }
        for bind in [
            "127.0.0.1:9464",
            "10.1.2.3:9464",
            "[::1]:9464",
            "192.168.0.5:9464",
        ] {
            let json = format!(r#"{{ "metrics_listener": {{ "bind": "{bind}" }} }}"#);
            serde_json::from_str::<Holder>(&json)
                .unwrap_or_else(|error| panic!("{bind} should be admitted: {error}"));
        }
        // Each refusal names its own cause and remedy. Only the wildcard
        // names `container-private`.
        for (bind, remedy) in [
            (
                "0.0.0.0:9464",
                "metricsListener.networkExposure: container-private",
            ),
            ("203.0.113.7:9464", "keep metrics off public addresses"),
            ("127.0.0.1:0", "non-zero port"),
            (
                "[::]:9464",
                "metricsListener.networkExposure: container-private",
            ),
        ] {
            let json = format!(r#"{{ "metrics_listener": {{ "bind": "{bind}" }} }}"#);
            let error = serde_json::from_str::<Holder>(&json)
                .err()
                .unwrap_or_else(|| panic!("{bind} should be refused"))
                .to_string();
            assert!(
                error.contains("metricsListener.bind is refused:"),
                "{error}"
            );
            assert!(error.contains(remedy), "{bind}: {error}");
            assert_eq!(
                error.contains("container-private"),
                remedy.contains("container-private"),
                "{bind}: {error}"
            );
        }
    }

    #[test]
    fn the_metrics_wildcard_needs_container_private_exposure() {
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct Holder {
            #[serde(deserialize_with = "checked_metrics_listener")]
            metrics_listener: Option<MetricsListenerConfig>,
        }
        let read = |member: &str| {
            serde_json::from_str::<Holder>(&format!(r#"{{ "metrics_listener": {member} }}"#))
        };
        assert!(read(r#"{ "bind": "0.0.0.0:9464" }"#).is_err());
        assert!(
            read(r#"{ "bind": "0.0.0.0:9464", "networkExposure": "private-address" }"#).is_err()
        );
        assert!(
            read(r#"{ "bind": "0.0.0.0:9464", "networkExposure": "container-private" }"#).is_ok()
        );
        assert!(read(r#"{ "bind": "[::]:9464", "networkExposure": "container-private" }"#).is_ok());
        for bind in [
            "203.0.113.7:9464",
            "169.254.1.1:9464",
            "0.0.0.0:0",
            "[::ffff:10.0.0.1]:9464",
        ] {
            let member =
                format!(r#"{{ "bind": "{bind}", "networkExposure": "container-private" }}"#);
            assert!(read(&member).is_err(), "{bind}");
        }
    }

    #[test]
    fn a_metrics_bind_on_the_facade_listener_socket_is_refused_when_read() {
        let runtime = |metrics: &str| {
            format!(
                r#"{{
                    "id": "case-deployment",
                    "endpoints": [],
                    "allowedPrivateCidrs": ["10.0.0.0/8"],
                    "listener": {{ "bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext" }},
                    "metricsListener": {{ "bind": "{metrics}" }},
                    "database": {{
                        "runtimeUrlRef": "secret:env/DB_RUNTIME",
                        "migrationUrlRef": "secret:env/DB_MIGRATION"
                    }},
                    "oidc": {{"registry-platform-yaml/shared-block/oidc-issuers": {{"issuers": {{"primary": {{"registry-platform-yaml/shared-block/oidc-issuer-core": {{"registry-platform-yaml/shared-block/oidc-issuer": {{"issuer": "https://issuer.example.invalid", "audience": "case-api"}}, "allowedClients": ["case-portal"]}}}}}}}}}},
                    "audit": {{ "registry-platform-yaml/shared-block/audit-key": {{ "hashKeyRef": "secret:env/AUDIT_KEY" }}, "path": "/var/lib/registry-adapter/audit.jsonl", "retentionDays": 90 }}
                }}"#
            )
        };
        serde_json::from_str::<AdapterRuntimeConfig>(&runtime("127.0.0.1:9464"))
            .expect("a distinct metrics socket is read");
        let error = serde_json::from_str::<AdapterRuntimeConfig>(&runtime("127.0.0.1:8080"))
            .expect_err("the facade listener's own socket is refused");
        assert!(
            error
                .to_string()
                .contains("metricsListener.bind to differ from listener.bind"),
            "{error}"
        );
        assert!(error.to_string().contains("its own port"), "{error}");
        assert!(!error.to_string().contains("container-private"), "{error}");
    }

    #[test]
    fn an_ipv4_mapped_facade_listener_cannot_hide_a_metrics_overlap() {
        let socket = |text: &str| text.parse::<std::net::SocketAddr>().expect("socket");
        assert!(metrics_bind_overlaps(
            socket("127.0.0.1:8080"),
            socket("[::ffff:127.0.0.1]:8080")
        ));
        assert!(metrics_bind_overlaps(
            socket("10.0.0.1:8080"),
            socket("[::ffff:0.0.0.0]:8080")
        ));
    }

    #[test]
    fn link_local_and_mapped_metrics_binds_are_refused() {
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct Holder {
            #[serde(deserialize_with = "checked_metrics_listener")]
            metrics_listener: Option<MetricsListenerConfig>,
        }
        for bind in [
            "169.254.1.1:9464",
            "[fe80::1]:9464",
            "224.0.0.1:9464",
            "[::ffff:127.0.0.1]:9464",
        ] {
            let json = format!(r#"{{ "metrics_listener": {{ "bind": "{bind}" }} }}"#);
            assert!(serde_json::from_str::<Holder>(&json).is_err(), "{bind}");
        }
    }

    #[test]
    fn metrics_bind_overlap_covers_wildcards_and_the_same_socket() {
        let socket = |text: &str| text.parse::<std::net::SocketAddr>().expect("socket");
        assert!(metrics_bind_overlaps(
            socket("127.0.0.1:8080"),
            socket("127.0.0.1:8080")
        ));
        assert!(metrics_bind_overlaps(
            socket("127.0.0.1:8080"),
            socket("0.0.0.0:8080")
        ));
        assert!(metrics_bind_overlaps(
            socket("127.0.0.1:8080"),
            socket("[::]:8080")
        ));
        assert!(!metrics_bind_overlaps(
            socket("127.0.0.1:9464"),
            socket("127.0.0.1:8080")
        ));
    }
}
