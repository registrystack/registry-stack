// SPDX-License-Identifier: Apache-2.0

//! The operator runtime configuration document.
//!
//! The file is read through the shared Registry Stack runtime configuration
//! loader, so its envelope, size bound, path rules, `${VAR}` substitution, and
//! secret provider declarations match every other runtime. Every credential is
//! a `secret:env/` or `secret:file/` reference, never inline text.
//!
//! Two views are derived from the file and never typed: the audience set of
//! each sign-in kind ([`RuntimeConfig::audience_set`]) and the route a request
//! path belongs to ([`RuntimeConfig::route`]).

use std::{
    collections::BTreeMap,
    fmt,
    hash::Hash,
    path::{Path, PathBuf},
    time::Duration,
};

use registry_platform_audit::{
    AuditDestination, AuditDestinationError, AuditDestinationKind, MAX_AUDIT_RETAIN_DAYS,
    MIN_AUDIT_ROTATE_BYTES,
};
pub use registry_platform_config::describe_secret_failure;
pub use registry_platform_config::session_functions::SESSION_PREFIX;
pub(crate) use registry_platform_config::session_functions::{clean_prefix, prefix_holds};
use registry_platform_config::session_functions::{
    page_gateway_route_name, PageMatch, MAXIMUM_PREFIX_BYTES,
};
pub use registry_platform_config::session_scopes::ScopeToken;
use registry_platform_config::session_scopes::{PersonRole, ProductTokenScopes, ScopeList};
use registry_platform_config::{
    claims, AuditKeyConfig, ConfigBlockError, ConfigBlockErrorKind, DevelopmentSetting,
    FoundSetting, ListenerBind, ListenerNetworkExposure, LoadedRuntimeConfig,
    PrivateListenerConfig, RemovedKey, RuntimeConfigLoader, RuntimeEnvelope, RuntimeFileCheck,
    SecretProvidersConfig, SecretReference, SettingOrigin, TlsTermination,
};
use registry_platform_httputil::loopback::loopback_host;
use registry_platform_posture::DeclaredPosture;
use registry_platform_yaml::{
    escape_pointer_segment, BoundedU32, BoundedU64, Diagnostic, ExternalId, Identified, Invalid,
    LocalId, Report, Severity, UniqueIdList, UniqueList, Url,
};
use serde::{de, Deserialize, Deserializer, Serialize};

/// apiVersion of the session service runtime configuration document.
pub const RUNTIME_API_VERSION: &str =
    "id.registrystack.org/formats/platform/session-runtime/v1alpha1";
/// Kind of the session service runtime configuration document.
pub const RUNTIME_KIND: &str = "PlatformSessionRuntimeConfig";

/// The default host-only session cookie.
pub const SESSION_COOKIE: &str = "__Host-registry-session";
/// The default host-only cookie for a pending sign-in.
pub const FLOW_COOKIE: &str = "__Host-registry-signin";
const DEV_ACTOR_CLAIM: &str = "rstack_dev_actor";

/// The most audiences one sign-in kind may hold. Each further audience is one
/// more top-level token request at sign-in.
pub const MAXIMUM_AUDIENCES_PER_KIND: usize = 4;

/// The word a module writes as its `audience` to use the person audience.
const PERSON_AUDIENCE: &str = "person";

/// The most ID-token claims who-am-I may return.
const MAXIMUM_CLAIMS: usize = 32;
/// The most sessions, or sign-ins in progress, the service may hold.
const MAXIMUM_STORE_ENTRIES: u32 = 1_000_000;
/// The shortest and longest absolute session lifetime: five minutes to a day.
const MINIMUM_SESSION_SECONDS: u64 = 300;
const MAXIMUM_SESSION_SECONDS: u64 = 86_400;
/// The idle lifetime when the file names none.
const DEFAULT_IDLE_SECONDS: u64 = 1800;
/// The shortest and longest span before expiry in which an access token is
/// renewed.
const MINIMUM_RENEW_SECONDS: u64 = 10;
const MAXIMUM_RENEW_SECONDS: u64 = 240;
/// The shortest and longest wait for a started sign-in: one minute to one
/// hour.
const MINIMUM_SIGN_IN_SECONDS: u64 = 60;
const MAXIMUM_SIGN_IN_SECONDS: u64 = 3600;
/// The largest `audit.rotateBytes` the shared audit writer accepts.
const MAXIMUM_AUDIT_ROTATE_BYTES: u64 = u32::MAX as u64;

/// ID-token claims who-am-I returns when the file names none.
const DEFAULT_CLAIMS: [&str; 4] = ["sub", "name", "email", "email_verified"];

/// Session also excludes the ID token's state hash from browser disclosure.
pub(super) const STATE_HASH_CLAIM: &str = "s_hash";

const RUNTIME_ENVELOPE: RuntimeEnvelope = RuntimeEnvelope {
    api_version: RUNTIME_API_VERSION,
    kind: RUNTIME_KIND,
};

const RETIRED_SENDER_KEYS: &[RemovedKey] = &[
    RemovedKey {
        path: "modules.*.sourcePair",
        replacement: "Configure sourceReads on the Casework module.",
    },
    RemovedKey {
        path: "senderListener",
        replacement: "Remove this listener and configure sourceReads with a reviewCheckListener.",
    },
    RemovedKey {
        path: "gateway.service.senderPort",
        replacement:
            "Remove this port and configure sourceReads with gateway.service.reviewCheckPort.",
    },
];

const TLS_TERMINATION_POINTER: &str = "/listener/tlsTermination";
const DEVELOPMENT_LOOPBACK: DevelopmentSetting = DevelopmentSetting {
    code: "platform.posture.session-development-loopback",
    key: "tlsTermination",
    summary: "The session listener admits loopback HTTP in the browser and issuer endpoints",
    production: "Use operator-controlled-upstream TLS termination and HTTPS endpoints.",
};

/// The setting of the Document Store that `check` and startup note.
const DOCUMENT_STORE_NOTE: &str = "people of an external sign-in kind reach a Documents module: set authentication.callContext in the Document Store, which otherwise does not know their provider";

/// The operational log level. The vocabulary is closed so configuration cannot
/// turn on debug output or dependency logging.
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

const fn default_log_level() -> LogLevel {
    LogLevel::Info
}

/// The operator runtime configuration document.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeConfig {
    pub api_version: String,
    pub kind: String,
    /// Operational log level. Defaults to `info`; accepted values are
    /// `error`, `warn`, and `info`.
    #[serde(default = "default_log_level")]
    #[cfg_attr(feature = "schema", schemars(default))]
    pub log_level: LogLevel,
    /// The listener for the service's public routes.
    pub listener: PrivateListenerConfig,
    /// The address the gateway's authorization check calls. It takes the
    /// public listener's `tlsTermination` and `networkExposure` and must
    /// differ from `listener.bind`.
    pub check_listener: ListenerBind,
    /// The loopback address the gateway's internal listener checks a
    /// function's call pass at, in the network namespace the service shares
    /// with the gateway. Required when the file declares a function, refused
    /// otherwise. It differs from every other listener.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ListenerBind", skip_serializing_if = "Option::is_none")
    )]
    pub pass_check_listener: Option<ListenerBind>,
    /// Loopback check for bearer-authenticated function calls.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ListenerBind", skip_serializing_if = "Option::is_none")
    )]
    pub machine_check_listener: Option<ListenerBind>,
    /// Loopback check that verifies each webhook delivery, body included.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ListenerBind", skip_serializing_if = "Option::is_none")
    )]
    pub webhook_check_listener: Option<ListenerBind>,
    /// The gateway's loopback check for Casework source reads.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ListenerBind", skip_serializing_if = "Option::is_none")
    )]
    pub review_check_listener: Option<ListenerBind>,
    /// The browser-facing origin of the gateway, such as
    /// `https://app.example`: an https URL with no path, query, or fragment;
    /// plain http is accepted only on a loopback host under
    /// `development-loopback`.
    pub public_origin: Url,
    /// The run ID for development-loopback browser cookies.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "String",
            regex(pattern = "^[0-9a-f]{32}$"),
            skip_serializing_if = "Option::is_none"
        )
    )]
    cookie_namespace: Option<String>,
    pub secret_providers: SecretProvidersConfig,
    pub issuer: IssuerConfig,
    /// The audience several modules share, written once. A module takes it by
    /// writing `audience: person`.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ResourceUri", skip_serializing_if = "Option::is_none")
    )]
    pub person_audience: Option<ResourceUri>,
    /// The products and host modules a page calls, each under one path prefix.
    pub modules: UniqueIdList<ModuleConfig>,
    /// One verified permission per human role used by pages.
    #[serde(default)]
    pub person_roles: BTreeMap<LocalId, PersonRole>,
    /// The public and signed page routes.
    pub pages: Vec<PageConfig>,
    /// The service functions and the bounds on their call passes. A call to
    /// a function gets a call pass, never a product token.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "SessionFunctionsBlock",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub functions: Option<SessionFunctionsBlock>,
    /// Call-context signing key configuration. Optional when no function admits
    /// a non-public caller; required when any function admits a caller other
    /// than `public`.
    #[serde(default, deserialize_with = "present")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "CallContextConfig", skip_serializing_if = "Option::is_none")
    )]
    pub call_context: Option<CallContextConfig>,
    /// One confidential client per kind of sign-in, keyed by kind.
    #[serde(deserialize_with = "registry_platform_yaml::id_keyed_by_local_id")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<SignInConfig>")
    )]
    pub sign_ins: Vec<SignInConfig>,
    pub session: SessionConfig,
    #[serde(default, rename = "me")]
    pub who_am_i: WhoAmIConfig,
    pub audit: AuditConfig,
    #[serde(default)]
    pub rate_limits: RateLimitsConfig,
    /// How the gateway reaches the service and the host's clusters, read only
    /// by `gateway envoy`. When present, every module and page names its
    /// `upstream`.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "GatewayConfig", skip_serializing_if = "Option::is_none")
    )]
    pub gateway: Option<GatewayConfig>,
}

/// The OpenID Provider the service signs people in with. Every endpoint is
/// written out: there is no discovery.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssuerConfig {
    /// The expected `iss` of every ID token, compared exactly.
    pub id: ExternalId,
    /// The authorization endpoint the browser visits.
    pub authorization: Url,
    /// The end-session endpoint the browser visits.
    pub end_session: Url,
    /// The token endpoint the service calls.
    pub token: Url,
    /// The revocation endpoint the service calls.
    pub revocation: Url,
    /// The signing key set the service calls.
    pub jwks: Url,
    /// How long the service waits for the issuer's token and revocation
    /// endpoints. It must be below `gateway.checkTimeoutMilliseconds`, so a
    /// check whose token is still valid is answered before the gateway gives
    /// up on it. Default: 2000.
    #[serde(
        default = "default_issuer_timeout",
        rename = "attemptTimeoutMilliseconds"
    )]
    pub timeout_milliseconds:
        BoundedU64<MINIMUM_ISSUER_TIMEOUT_MILLISECONDS, MAXIMUM_ISSUER_TIMEOUT_MILLISECONDS>,
}

impl IssuerConfig {
    pub(crate) fn endpoints(&self) -> [(&'static str, &Url); 5] {
        [
            ("/issuer/authorization", &self.authorization),
            ("/issuer/endSession", &self.end_session),
            ("/issuer/token", &self.token),
            ("/issuer/revocation", &self.revocation),
            ("/issuer/jwks", &self.jwks),
        ]
    }
}

/// Where a module's token audience comes from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModuleAudience {
    /// The `personAudience` the file declares.
    Person,
    /// An audience of the module's own.
    Resource(ResourceUri),
}

impl<'de> Deserialize<'de> for ModuleAudience {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text == PERSON_AUDIENCE {
            return Ok(Self::Person);
        }
        ResourceUri::new(text).map(Self::Resource).map_err(|_| {
            Invalid::expected(
                "the word person, or an absolute URI of at most 512 characters without a \
                     fragment or user information",
                "Write person to use the personAudience, or the module's token audience as \
                     an absolute URI.",
            )
            .into_error()
        })
    }
}

/// Maintained products a module can declare, independent of the module's id.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ModuleProduct {
    Adapter,
    Breg,
    Casework,
    Documents,
    Evidence,
    #[serde(rename = "evidence-oid4vp")]
    EvidenceOid4vp,
    Notifications,
    #[serde(rename = "document-generation")]
    DocumentGeneration,
    Booking,
    Flow,
}

impl ModuleProduct {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Adapter => "adapter",
            Self::Breg => "breg",
            Self::Casework => "casework",
            Self::Documents => "documents",
            Self::Evidence => "evidence",
            Self::EvidenceOid4vp => "evidence-oid4vp",
            Self::Notifications => "notifications",
            Self::DocumentGeneration => "document-generation",
            Self::Booking => "booking",
            Self::Flow => "flow",
        }
    }

    /// The product name under which `identity-receipt.json` grants this module
    /// to a `sessionApps` entry.
    ///
    /// `evidence-oid4vp` emits applicant identity facts under `oid4vp-applicant`
    /// (`evidence-oid4vp generate identity-facts --role applicant`), distinct
    /// from its Evidence-facing role.
    pub(crate) const fn receipt_product_name(self) -> &'static str {
        match self {
            Self::EvidenceOid4vp => "oid4vp-applicant",
            Self::Adapter
            | Self::Breg
            | Self::Casework
            | Self::Documents
            | Self::Evidence
            | Self::Notifications
            | Self::DocumentGeneration
            | Self::Booking
            | Self::Flow => self.as_str(),
        }
    }

    /// The callable `service.yaml` product kind for this module product, or
    /// `None` when a service function cannot call it.
    pub(crate) const fn callable_product_kind(
        self,
    ) -> Option<registry_platform_config::service_compiler::ProductKind> {
        use registry_platform_config::service_compiler::ProductKind;
        match self {
            Self::Adapter => Some(ProductKind::Adapter),
            Self::Breg => Some(ProductKind::Breg),
            Self::Casework => Some(ProductKind::Casework),
            Self::Documents => Some(ProductKind::Documents),
            Self::Evidence => Some(ProductKind::Evidence),
            Self::EvidenceOid4vp => None,
            Self::Notifications => Some(ProductKind::Notifications),
            Self::DocumentGeneration => Some(ProductKind::DocumentGeneration),
            Self::Booking => Some(ProductKind::Booking),
            Self::Flow => Some(ProductKind::Flow),
        }
    }

    /// Whether the product takes a token of the signed-in person.
    pub(crate) fn takes_person_token(self) -> bool {
        self.callable_product_kind()
            .is_none_or(|kind| kind.takes_person_token())
    }
}

/// Session's own credential for signed page calls to Flow.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageCalls {
    pub client_id: ExternalId,
    pub signing_key_ref: SecretReference,
    pub scopes: ScopeList,
}

/// A product or host-specific module reached under one path prefix.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModuleConfig {
    /// The module's name in this file, unique among its modules.
    pub id: LocalId,
    /// The maintained product this route reaches. Required for person-audience
    /// members.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ModuleProduct", skip_serializing_if = "Option::is_none")
    )]
    pub product: Option<ModuleProduct>,
    /// The path prefix the module owns: it starts with `/`. Ending with `/`,
    /// it holds the paths below it; without, also that exact path.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema::route_prefix_schema")
    )]
    pub prefix: String,
    /// The audience of the token the service attaches to calls to the module.
    pub audience: ModuleAudience,
    /// The kinds that may call the module. Omitted, every kind may.
    /// An empty list excludes every signed-in person. Only functions that name
    /// the module in asService reach it then.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "UniqueList<LocalId>", skip_serializing_if = "Option::is_none")
    )]
    pub sign_ins: Option<UniqueList<LocalId>>,
    /// Required for direct page calls to Flow. No person token leaves Session.
    #[serde(default, deserialize_with = "present")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "PageCalls", skip_serializing_if = "Option::is_none")
    )]
    pub page_calls: Option<PageCalls>,
    /// Set to false to refuse direct browser calls to this module. The module's
    /// signIns still apply to functions that declare it in asCaller.
    #[serde(default = "default_direct_browser_access")]
    pub direct_browser_access: bool,
    /// The host's cluster the gateway forwards the module's calls to. Required
    /// when the file has a `gateway` block.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "UpstreamConfig", skip_serializing_if = "Option::is_none")
    )]
    pub upstream: Option<UpstreamConfig>,
    /// On a Casework module: server-held credentials for BReg review reads.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "SourceReadsConfig", skip_serializing_if = "Option::is_none")
    )]
    pub source_reads: Option<SourceReadsConfig>,
}

const fn default_direct_browser_access() -> bool {
    true
}

impl Identified for ModuleConfig {
    fn id(&self) -> &str {
        self.id.as_str()
    }
}

impl ModuleConfig {
    /// Whether a person signed in as `kind` may call the module.
    #[must_use]
    pub fn admits(&self, kind: &str) -> bool {
        self.sign_ins
            .as_ref()
            .is_none_or(|kinds| kinds.iter().any(|allowed| allowed.as_str() == kind))
    }

    pub(crate) fn admits_browser(&self, kind: &str) -> bool {
        self.direct_browser_access && self.admits(kind)
    }

    /// The audiences a kind admitted to the module needs: the module's own,
    /// then the source audience of its review configuration.
    pub fn audiences(&self) -> impl Iterator<Item = &ModuleAudience> {
        std::iter::once(&self.audience).chain(
            self.source_reads
                .as_ref()
                .map(|reads| &reads.source_audience),
        )
    }
}

/// A page route: pages under the prefix are public or need a session of one kind.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageConfig {
    /// The path prefix the pages sit under: it starts with `/`. Ending with
    /// `/`, it holds the paths below it; without, also that exact path.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema::page_prefix_schema")
    )]
    pub prefix: String,
    /// Use exact with the root path /. Omit this member for prefix matching.
    #[serde(default, rename = "match")]
    pub match_mode: PageMatch,
    /// The kind of session a signed page needs.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "LocalId", skip_serializing_if = "Option::is_none")
    )]
    pub sign_in: Option<LocalId>,
    /// Serve this page without a session.
    #[serde(default)]
    pub public: bool,
    /// A path prefix strictly below `prefix`, ending with `/`, whose files
    /// carry a hash of their content in their names and so never change. The
    /// gateway lets the browser keep a 200 answer from the host under it
    /// whose content type is present and not HTML
    /// (`private, max-age=31536000, immutable`). A 304 names no cache header,
    /// so the browser keeps the one it stored. Every other answer keeps
    /// `no-cache`: an HTML fallback page, an answer without a content type,
    /// errors, redirects and the gateway's own answers. The host must answer
    /// a missing file under the prefix with 404. Signed-in pages only: the
    /// files must be the same bytes for every person.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "crate::schema::hashed_asset_prefix_schema",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub hashed_asset_prefix: Option<String>,
    /// The host's cluster the gateway forwards the pages to. Required when the
    /// file has a `gateway` block.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "UpstreamConfig", skip_serializing_if = "Option::is_none")
    )]
    pub upstream: Option<UpstreamConfig>,
}

impl PageConfig {
    pub(crate) fn admits(&self, kind: &str) -> bool {
        self.sign_in.as_ref().is_some_and(|id| id.as_str() == kind)
    }
}

/// The gateway's view of the service and of the host it sits in front of.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GatewayConfig {
    /// The `:authority` the browser uses, as `host` or `host:port`. Default:
    /// the host and port of `publicOrigin`. Signed-in routes match only this
    /// authority, so a caller that reaches the host by an internal name never
    /// meets the session routes.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Authority", skip_serializing_if = "Option::is_none")
    )]
    pub authority: Option<Authority>,
    /// How the gateway reaches the service's two listeners.
    pub service: GatewayServiceConfig,
    /// How long the gateway waits for the check. Default: 3000.
    #[serde(default = "default_check_timeout")]
    pub check_timeout_milliseconds:
        BoundedU64<MINIMUM_CHECK_TIMEOUT_MILLISECONDS, MAXIMUM_CHECK_TIMEOUT_MILLISECONDS>,
    /// The host's own HTTP filters, by the name the host's chain gives them.
    /// Every signed-in route switches them off, except where its upstream
    /// keeps one.
    #[serde(default)]
    pub host_filters: UniqueList<FilterName>,
    /// The gateway's internal doors: listeners that only one kind of caller
    /// reaches. Required, with its `functions` door, when the file declares a
    /// function.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "InternalDoorsConfig", skip_serializing_if = "Option::is_none")
    )]
    pub internal_doors: Option<InternalDoorsConfig>,
    /// Where the gateway forwards every function's calls. Required when the
    /// file declares a function, refused otherwise.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "FunctionHostConfig", skip_serializing_if = "Option::is_none")
    )]
    pub function_host: Option<FunctionHostConfig>,
}

/// The service's address as the gateway reaches it.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GatewayServiceConfig {
    /// The service's host name or address.
    pub host: HostName,
    /// The port of the service's public listener.
    pub public_port: BoundedU32<1, 65535>,
    /// The port of the service's check listener.
    pub check_port: BoundedU32<1, 65535>,
    /// The port of the service's pass check listener. Required when the
    /// file declares a function, refused otherwise.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, 65535>", skip_serializing_if = "Option::is_none")
    )]
    pub pass_check_port: Option<BoundedU32<1, 65535>>,
    /// The port of the machine check listener.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, 65535>", skip_serializing_if = "Option::is_none")
    )]
    pub machine_check_port: Option<BoundedU32<1, 65535>>,
    /// The port of the webhook check listener.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, 65535>", skip_serializing_if = "Option::is_none")
    )]
    pub webhook_check_port: Option<BoundedU32<1, 65535>>,
    /// The port of the service's review check listener.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, 65535>", skip_serializing_if = "Option::is_none")
    )]
    pub review_check_port: Option<BoundedU32<1, 65535>>,
}

/// Where the gateway forwards the calls of one module or page route.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpstreamConfig {
    /// The host's cluster name.
    pub cluster: ClusterName,
    /// The prefix the gateway puts in place of the route's own.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "RewritePrefix", skip_serializing_if = "Option::is_none")
    )]
    pub prefix_rewrite: Option<RewritePrefix>,
    /// How long the gateway waits for the upstream's answer. Default: 30.
    #[serde(default = "default_upstream_timeout")]
    pub timeout_seconds: BoundedU32<1, MAXIMUM_UPSTREAM_TIMEOUT_SECONDS>,
    /// Names from `gateway.hostFilters` that stay on for this route.
    #[serde(default)]
    pub keep_host_filters: UniqueList<FilterName>,
}

const MINIMUM_CHECK_TIMEOUT_MILLISECONDS: u64 = 500;
const MAXIMUM_CHECK_TIMEOUT_MILLISECONDS: u64 = 10_000;
const DEFAULT_CHECK_TIMEOUT_MILLISECONDS: u64 = 3000;
const MINIMUM_ISSUER_TIMEOUT_MILLISECONDS: u64 = 100;
const MAXIMUM_ISSUER_TIMEOUT_MILLISECONDS: u64 = 10_000;
const MAXIMUM_UPSTREAM_TIMEOUT_SECONDS: u32 = 3600;

fn default_check_timeout(
) -> BoundedU64<MINIMUM_CHECK_TIMEOUT_MILLISECONDS, MAXIMUM_CHECK_TIMEOUT_MILLISECONDS> {
    BoundedU64::new(DEFAULT_CHECK_TIMEOUT_MILLISECONDS)
        .expect("the default check timeout is within its bounds")
}

fn default_issuer_timeout(
) -> BoundedU64<MINIMUM_ISSUER_TIMEOUT_MILLISECONDS, MAXIMUM_ISSUER_TIMEOUT_MILLISECONDS> {
    BoundedU64::new(2000).expect("the default issuer timeout is within its bounds")
}

fn default_upstream_timeout() -> BoundedU32<1, MAXIMUM_UPSTREAM_TIMEOUT_SECONDS> {
    BoundedU32::new(30).expect("the default upstream timeout is within its bounds")
}

/// One kind of sign-in and the confidential client it uses at the provider.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignInConfig {
    /// The kind's name, the key it is written under.
    pub id: LocalId,
    /// The client identifier at the provider.
    pub client_id: ExternalId,
    /// Secret reference to the client secret, under a declared provider.
    #[serde(default, deserialize_with = "present")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<SecretReference>"))]
    pub client_secret_ref: Option<SecretReference>,
    /// File secret reference to a dedicated private JWK for code redemption.
    #[serde(default, deserialize_with = "present")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<SecretReference>"))]
    pub client_signing_key_ref: Option<SecretReference>,
    /// Scopes requested beside `openid`, which the service always requests.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema::scopes_schema")
    )]
    pub scopes: ScopeList,
    /// Human roles assigned to everyone using this external sign-in by the operator.
    #[serde(default, deserialize_with = "present")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "UniqueList<LocalId>", skip_serializing_if = "Option::is_none")
    )]
    pub roles: Option<UniqueList<LocalId>>,
    /// The external provider, when the kind does not sign in at the product issuer.
    #[serde(default, deserialize_with = "present")]
    pub identity_provider: Option<IdentityProviderConfig>,
    /// The client at the product issuer for external sign-ins.
    #[serde(default, deserialize_with = "present")]
    pub product_tokens: Option<ProductTokensConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityProviderConfig {
    pub id: ExternalId,
    pub authorization: Url,
    pub token: Url,
    pub jwks: Url,
}

#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProductTokensConfig {
    pub client_id: ExternalId,
    pub signing_key_ref: SecretReference,
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema::product_token_scopes_schema")
    )]
    pub scopes: ProductTokenScopes,
}

/// Call-context signing key configuration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallContextConfig {
    /// File secret reference to a dedicated private signing JWK: ES256 on
    /// EC P-256, or ML-DSA-65 on an AKP key as an opt-in.
    pub signing_key_ref: SecretReference,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl SignInConfig {
    pub(crate) fn issuer_id<'a>(&'a self, issuer: &'a IssuerConfig) -> &'a str {
        self.identity_provider
            .as_ref()
            .map_or(issuer.id.as_str(), |provider| provider.id.as_str())
    }
}

impl Identified for SignInConfig {
    fn id(&self) -> &str {
        self.id.as_str()
    }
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
    /// Days a rotated file is kept; required for a `file` destination.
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
}

/// The service's own request limits. It reads neither peer addresses nor
/// forwarded headers, so it cannot tell one browser from another before
/// sign-in: a per-address limit on the sign-in and public routes belongs at
/// the gateway.
#[derive(Clone, Copy, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimitsConfig {
    /// One limit for each signed-in person, shared by all their sessions. It
    /// covers the sign-in that names the person (once, when the first hop
    /// returns), `GET /session/me` and direct calls to Flow. Other module
    /// limits belong to the module and gateway. Default: 120 a minute,
    /// burst 30.
    #[serde(default = "default_per_person")]
    pub per_person: RateLimitConfig,
    /// One limit shared by everyone starting a sign-in. A start is charged
    /// only once its return path is accepted. A callback is never charged,
    /// because it needs the pending sign-in a charged start created. Default:
    /// 900 a minute, burst 300.
    #[serde(default = "default_global_sign_in")]
    pub global_sign_in: RateLimitConfig,
    /// One limit shared by all unsigned visitors across public pages and public
    /// functions. Public pages charge every `GET` or `HEAD` (HTML and assets);
    /// public functions charge every request that passes the method and origin
    /// checks. Independent of `globalSignIn` and ignored when no public routes
    /// are configured. Default: 900 a minute, burst 300.
    #[serde(default = "default_global_public")]
    pub global_public: RateLimitConfig,
}

impl Default for RateLimitsConfig {
    fn default() -> Self {
        Self {
            per_person: default_per_person(),
            global_sign_in: default_global_sign_in(),
            global_public: default_global_public(),
        }
    }
}

fn rate(requests_per_minute: u32, burst: u32) -> RateLimitConfig {
    RateLimitConfig {
        requests_per_minute: BoundedU32::new(requests_per_minute)
            .expect("a default rate is within its bounds"),
        burst: BoundedU32::new(burst).expect("a default burst is within its bounds"),
    }
}

fn default_per_person() -> RateLimitConfig {
    rate(120, 30)
}

fn default_global_sign_in() -> RateLimitConfig {
    rate(900, 300)
}

fn default_global_public() -> RateLimitConfig {
    rate(900, 300)
}

#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionConfig {
    /// Where sessions and sign-ins in progress are kept, sealed, so a
    /// restart keeps them.
    pub store: StoreConfig,
    /// The most signed-in sessions the service holds at once. Default: 10000.
    #[serde(default = "default_store_entries")]
    pub maximum_sessions: BoundedU32<1, MAXIMUM_STORE_ENTRIES>,
    /// The most sign-ins in progress the service holds at once. It must hold
    /// every sign-in `rateLimits.globalSignIn` admits within
    /// `signInLifetimeSeconds`. Default: 10000.
    #[serde(default = "default_store_entries")]
    pub maximum_pending_sign_ins: BoundedU32<1, MAXIMUM_STORE_ENTRIES>,
    /// The longest a session lasts, whatever renewals it makes. Default:
    /// 28800.
    #[serde(default = "default_absolute_lifetime")]
    pub absolute_lifetime_seconds: BoundedU64<MINIMUM_SESSION_SECONDS, MAXIMUM_SESSION_SECONDS>,
    /// How long before an access token expires a call renews it. Default: 60.
    #[serde(default = "default_renew_before")]
    pub renew_before_seconds: BoundedU64<MINIMUM_RENEW_SECONDS, MAXIMUM_RENEW_SECONDS>,
    /// How long a started sign-in may take to return from the provider.
    /// Default: 600.
    #[serde(default = "default_sign_in_lifetime")]
    pub sign_in_lifetime_seconds: BoundedU64<MINIMUM_SIGN_IN_SECONDS, MAXIMUM_SIGN_IN_SECONDS>,
    /// How long a session may go without a request that presents it before it
    /// ends, between 300 and `absoluteLifetimeSeconds`. When the store is
    /// full, sessions past this are the first to make room. Default: 1800, or
    /// `absoluteLifetimeSeconds` when that is shorter.
    #[serde(default, rename = "idleLifetimeSeconds")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "BoundedU64<MINIMUM_SESSION_SECONDS, MAXIMUM_SESSION_SECONDS>",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub idle_lifetime: Option<BoundedU64<MINIMUM_SESSION_SECONDS, MAXIMUM_SESSION_SECONDS>>,
}

impl SessionConfig {
    /// The idle lifetime in force.
    #[must_use]
    pub fn idle_lifetime_seconds(&self) -> u64 {
        self.idle_lifetime.map_or_else(
            || DEFAULT_IDLE_SECONDS.min(self.absolute_lifetime_seconds.get()),
            BoundedU64::get,
        )
    }

    /// `maximumSessions` as a count. The bound fits `usize` on every target
    /// the workspace builds for.
    #[must_use]
    pub fn sessions(&self) -> usize {
        usize::try_from(self.maximum_sessions.get()).expect("the session bound fits usize")
    }

    /// `maximumPendingSignIns` as a count.
    #[must_use]
    pub fn pending_sign_ins(&self) -> usize {
        usize::try_from(self.maximum_pending_sign_ins.get())
            .expect("the pending sign-in bound fits usize")
    }
}

fn default_store_entries() -> BoundedU32<1, MAXIMUM_STORE_ENTRIES> {
    BoundedU32::new(10_000).expect("the default store size is within its bounds")
}

fn default_absolute_lifetime() -> BoundedU64<MINIMUM_SESSION_SECONDS, MAXIMUM_SESSION_SECONDS> {
    BoundedU64::new(28_800).expect("the default session lifetime is within its bounds")
}

fn default_renew_before() -> BoundedU64<MINIMUM_RENEW_SECONDS, MAXIMUM_RENEW_SECONDS> {
    BoundedU64::new(60).expect("the default renewal span is within its bounds")
}

fn default_sign_in_lifetime() -> BoundedU64<MINIMUM_SIGN_IN_SECONDS, MAXIMUM_SIGN_IN_SECONDS> {
    BoundedU64::new(600).expect("the default sign-in lifetime is within its bounds")
}

/// What who-am-I returns.
#[derive(Clone, Debug, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WhoAmIConfig {
    /// The ID-token claims who-am-I returns, a closed list. Default: `sub`,
    /// `name`, `email`, `email_verified`.
    #[serde(default, deserialize_with = "optional_claim_list")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "UniqueList<ClaimName>",
            skip_serializing_if = "Option::is_none",
            length(max = 32)
        )
    )]
    pub claims: Option<UniqueList<ClaimName>>,
}

impl WhoAmIConfig {
    /// The claim names who-am-I returns.
    #[must_use]
    pub fn claim_names(&self) -> Vec<String> {
        match &self.claims {
            Some(claims) => claims
                .iter()
                .map(|claim| claim.as_str().to_owned())
                .collect(),
            None => DEFAULT_CLAIMS
                .iter()
                .map(|claim| (*claim).to_owned())
                .collect(),
        }
    }
}

/// Text checked by one rule, refused with one [`Invalid`] that names the rule
/// and never the value.
macro_rules! checked_text {
    ($(#[$meta:meta])* $name:ident, $valid:expr, $invalid:expr) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(text: impl Into<String>) -> Result<Self, Invalid> {
                let text = text.into();
                let valid: fn(&str) -> bool = $valid;
                if valid(&text) {
                    Ok(Self(text))
                } else {
                    Err($invalid)
                }
            }

            /// The value as written.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl std::ops::Deref for $name {
            type Target = str;

            fn deref(&self) -> &str {
                &self.0
            }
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
    /// An ID-token claim name: 1 to 64 ASCII letters, digits, `_`, `-`, `.`
    /// or `:`.
    ClaimName,
    |text| {
        (1..=64).contains(&text.len())
            && text.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')
            })
    },
    Invalid::expected(
        "a claim name of 1 to 64 ASCII letters, digits, underscores, hyphens, dots, or colons",
        "Write the claim name exactly as it appears in the ID token."
    )
);

checked_text!(
    /// A host name or address: 1 to 253 ASCII letters, digits, `.`, `-` or
    /// `_`.
    HostName,
    |text| {
        (1..=253).contains(&text.len())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    },
    Invalid::expected(
        "a host name or address of 1 to 253 ASCII letters, digits, dots, hyphens, or \
         underscores",
        "Write the host name or address the gateway reaches the service at."
    )
);

checked_text!(
    /// An `:authority` value: a host with an optional port, 1 to 260 ASCII
    /// lower-case letters, digits, `.`, `-`, `_`, `:`, `[` or `]`.
    Authority,
    |text| {
        (1..=260).contains(&text.len())
            && text.bytes().all(|byte| {
                (byte.is_ascii_alphanumeric() && !byte.is_ascii_uppercase())
                    || matches!(byte, b'.' | b'-' | b'_' | b':' | b'[' | b']')
            })
    },
    Invalid::expected(
        "a lower-case host with an optional port, such as app.example or 127.0.0.1:8120",
        "Write the authority as the browser sends it, in lower case and without the scheme."
    )
);

checked_text!(
    /// An Envoy cluster name: 1 to 128 ASCII letters, digits, `.`, `-`, `_`
    /// or `:`.
    ClusterName,
    |text| (1..=128).contains(&text.len()) && text.bytes().all(name_byte),
    Invalid::expected(
        "a cluster name of 1 to 128 ASCII letters, digits, dots, hyphens, underscores, or colons",
        "Write the cluster name exactly as the host's gateway configuration spells it."
    )
);

checked_text!(
    /// An Envoy HTTP filter name: 1 to 128 ASCII letters, digits, `.`, `-`,
    /// `_` or `:`.
    FilterName,
    |text| (1..=128).contains(&text.len()) && text.bytes().all(name_byte),
    Invalid::expected(
        "a filter name of 1 to 128 ASCII letters, digits, dots, hyphens, underscores, or colons",
        "Write the filter name exactly as the host's HTTP filter chain spells it."
    )
);

checked_text!(
    /// The path an upstream route rewrites its prefix to: it starts with `/`
    /// and holds only visible ASCII without a percent sign, backslash, query,
    /// or fragment.
    RewritePrefix,
    |text| {
        text.len() <= MAXIMUM_PREFIX_BYTES
            && text.starts_with('/')
            && text.bytes().all(|byte| byte.is_ascii_graphic())
            && !text.contains(['%', '\\', '?', '#'])
    },
    Invalid::expected(
        "a path that starts with / and holds no percent sign, backslash, query, or fragment",
        "Write the prefix the upstream expects, such as / or /v1/."
    )
);

checked_text!(
    /// A source access profile identifier, as Casework reads it from
    /// `Registry-Source-Profile`: 1 to 128 ASCII letters, digits, `-`, `_`,
    /// `.` or `:`.
    SourceProfile,
    |text| {
        (1..=128).contains(&text.len())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    },
    Invalid::expected(
        "a source access profile of 1 to 128 ASCII letters, digits, hyphens, underscores, dots, \
         or colons",
        "Write the source access profile exactly as the source declares it."
    )
);

mod address;
mod functions;
mod source_reads;
mod store;
pub(crate) use address::door_sockets_overlap;
pub use address::{AddressForm, GatewayAddress};
#[cfg(test)]
pub(crate) use functions::tests as functions_tests;
pub use functions::{FunctionHostConfig, InternalDoorsConfig, RELEASE_PATH};
pub use registry_platform_config::session_functions::{
    FunctionCallers as FunctionCallersConfig, PageCaller as PageCallerConfig,
    PassCaps as PassesConfig, ProductModule, ResourceUri, ServiceCallsPerPerson as RateLimitConfig,
    SessionFunction as FunctionConfig, SessionFunctionsBlock, FUNCTIONS_PREFIX,
};
pub(crate) use registry_platform_config::session_functions::{
    MACHINE_FUNCTIONS_PREFIX, WEBHOOK_FUNCTIONS_PREFIX,
};
pub use source_reads::SourceReadsConfig;
pub use store::{SealingKeyConfig, SealingKeysConfig, StoreConfig};

fn name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':')
}

/// A set of 0 to 32 claim names, or none written.
fn optional_claim_list<'de, D>(deserializer: D) -> Result<Option<UniqueList<ClaimName>>, D::Error>
where
    D: Deserializer<'de>,
{
    bounded(deserializer, MAXIMUM_CLAIMS, &"0 to 32 items").map(Some)
}

fn bounded<'de, D, T>(
    deserializer: D,
    maximum: usize,
    expected: &dyn de::Expected,
) -> Result<UniqueList<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Eq + Hash,
{
    let list = UniqueList::<T>::deserialize(deserializer)?;
    if list.len() > maximum {
        return Err(de::Error::invalid_length(list.len(), expected));
    }
    Ok(list)
}

/// Why the runtime configuration was refused: every finding, each positioned
/// in the file and naming its fix, never a value from it.
#[derive(Debug)]
pub struct RuntimeConfigError {
    pub diagnostics: Vec<Diagnostic>,
    /// The file could not be read at all, as opposed to read and refused.
    pub unavailable: bool,
}

impl RuntimeConfigError {
    /// The findings in the shared human shape (CFG-DIAG-2).
    #[must_use]
    pub fn render_human(&self) -> String {
        Report::new(self.diagnostics.clone()).render_human()
    }
}

impl fmt::Display for RuntimeConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headline = if self.unavailable {
            "the runtime configuration could not be read"
        } else {
            "the runtime configuration was refused"
        };
        write!(formatter, "{headline}\n{}", self.render_human())
    }
}

impl std::error::Error for RuntimeConfigError {}

/// What an offline check of one runtime file found.
#[derive(Debug)]
pub struct RuntimeCheck {
    /// Every finding, each naming the file as `path` was given.
    pub diagnostics: Vec<Diagnostic>,
    /// The file could not be read at all, as opposed to read and refused.
    pub unavailable: bool,
    /// Whether a member that decides a kind's audiences holds an expression
    /// the check did not substitute, so the audiences it derived are stand-ins.
    pub deferred_audiences: bool,
    /// The explicit production settings the file states, which `check`
    /// reports beside its diagnostics.
    pub explicit_settings: Vec<registry_platform_config::FoundExplicitSetting>,
    /// What the Document Store's own file must state, which `check` reports
    /// beside its diagnostics.
    pub document_store_note: Option<&'static str>,
}

/// The route a request path belongs to.
#[derive(Clone, Copy, Debug)]
pub enum Route<'a> {
    /// A call to a product: the service attaches a bearer token.
    Module(&'a ModuleConfig),
    /// A page: the service only requires a session of the page's kind.
    Page(&'a PageConfig),
    /// A service function: the service attaches a call pass, never a token.
    Function(&'a FunctionConfig),
}

/// The generated gateway route name, shared by validation and generation.
pub(crate) fn gateway_route_name(route: Route<'_>) -> String {
    match route {
        Route::Module(module) => format!("module-{}", module.id.as_str()),
        Route::Page(page) => page_gateway_route_name(&page.prefix),
        Route::Function(function) => format!("function-{}", function.id.as_str()),
    }
}

impl RuntimeConfig {
    /// Load and validate the operator document through the shared loader,
    /// with the process environment, as `serve` does at startup.
    pub fn load(
        path: impl AsRef<Path>,
        posture: DeclaredPosture,
    ) -> Result<LoadedRuntimeConfig<Self>, RuntimeConfigError> {
        match read_runtime(path.as_ref(), true, posture) {
            (Some(loaded), _) => Ok(loaded),
            (None, check) => Err(RuntimeConfigError {
                diagnostics: check.diagnostics,
                unavailable: check.unavailable,
            }),
        }
    }

    /// Load and validate the document without substituting `${NAME}`
    /// expressions: a member that holds one decodes as a stand-in. The second
    /// value is whether a member that decides the audiences holds one, so a
    /// caller that compares audiences knows they are not the written ones.
    /// This reads no environment variable and no secret.
    pub fn load_without_substitution(
        path: impl AsRef<Path>,
        posture: DeclaredPosture,
    ) -> Result<(LoadedRuntimeConfig<Self>, bool), RuntimeConfigError> {
        match read_runtime(path.as_ref(), false, posture) {
            (Some(loaded), check) => Ok((loaded, check.deferred_audiences)),
            (None, check) => Err(RuntimeConfigError {
                diagnostics: check.diagnostics,
                unavailable: check.unavailable,
            }),
        }
    }

    /// The loader for the session service runtime file.
    #[must_use]
    pub const fn loader(posture: DeclaredPosture) -> RuntimeConfigLoader {
        RuntimeConfigLoader::new(RUNTIME_ENVELOPE, posture)
            .removed_keys(RETIRED_SENDER_KEYS)
            .require_trusted_ownership()
    }

    /// Whether the document declares the loopback-only development mode.
    #[must_use]
    pub fn development(&self) -> bool {
        self.listener.tls_termination == TlsTermination::DevelopmentLoopback
    }

    /// Whether people who sign in at an outside provider reach a module that
    /// declares the Document Store.
    fn outside_person_reaches_documents(&self) -> bool {
        self.sign_ins
            .iter()
            .filter(|kind| kind.identity_provider.is_some())
            .any(|kind| {
                self.modules.iter().any(|module| {
                    module.product == Some(ModuleProduct::Documents)
                        && module.admits(kind.id.as_str())
                })
            })
    }

    /// What the Document Store's own file must state for the people of this
    /// one. Session does not see that file, so it can only say it.
    pub(crate) fn document_store_note(&self) -> Option<&'static str> {
        self.outside_person_reaches_documents()
            .then_some(DOCUMENT_STORE_NOTE)
    }

    pub(crate) fn cookie_namespace(&self) -> Option<&str> {
        self.cookie_namespace
            .as_deref()
            .filter(|_| self.development())
    }

    pub(crate) fn preview_root(&self) -> bool {
        self.cookie_namespace().is_some()
    }

    fn preview_fallback(&self, pointer: &str, prefix: &str) -> bool {
        prefix == "/" && pointer.starts_with("/pages/") && self.preview_root()
    }

    /// The `:authority` the gateway matches signed-in routes on: the
    /// configured one, else the host and port of `publicOrigin`. `None` when
    /// the file has no `gateway` block.
    #[must_use]
    pub fn gateway_authority(&self) -> Option<String> {
        let gateway = self.gateway.as_ref()?;
        if let Some(authority) = &gateway.authority {
            return Some(authority.as_str().to_owned());
        }
        let url = self.public_origin.to_url();
        let host = url.host_str()?;
        Some(
            url.port()
                .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}")),
        )
    }

    /// The browser-facing origin, without a trailing slash.
    #[must_use]
    pub fn origin(&self) -> String {
        self.public_origin.as_str().trim_end_matches('/').to_owned()
    }

    /// The configuration of the sign-in kind `kind`.
    #[must_use]
    pub fn sign_in(&self, kind: &str) -> Option<&SignInConfig> {
        self.sign_ins
            .iter()
            .find(|sign_in| sign_in.id.as_str() == kind)
    }

    /// The audience a module's token is issued for: its own URI, or the
    /// person audience. `None` only for a document the loader refuses.
    #[must_use]
    pub fn module_audience<'a>(&'a self, module: &'a ModuleConfig) -> Option<&'a str> {
        self.audience_of(&module.audience)
    }

    pub(crate) fn check_timeout(&self) -> Duration {
        Duration::from_millis(
            self.gateway
                .as_ref()
                .map_or(DEFAULT_CHECK_TIMEOUT_MILLISECONDS, |gateway| {
                    gateway.check_timeout_milliseconds.get()
                }),
        )
    }

    /// The audience `audience` names: its own URI, or the person audience.
    /// `None` only for a document the loader refuses.
    #[must_use]
    pub fn audience_of<'a>(&'a self, audience: &'a ModuleAudience) -> Option<&'a str> {
        match audience {
            ModuleAudience::Person => self.person_audience.as_ref().map(ResourceUri::as_str),
            ModuleAudience::Resource(resource) => Some(resource.as_str()),
        }
    }

    /// The distinct audiences of the modules `kind` may call, with the source
    /// audience of a module's `sourceReads` right after the module's own: the
    /// person audience first when any of them uses it, then the others in
    /// module order.
    #[must_use]
    pub fn audience_set(&self, kind: &str) -> Vec<&str> {
        let Some(sign_in) = self.sign_in(kind) else {
            return Vec::new();
        };
        let reached: Vec<&ModuleConfig> = self
            .modules
            .iter()
            .filter(|module| module.admits(kind))
            .filter(|module| {
                module.product != Some(ModuleProduct::Flow)
                    || (sign_in.identity_provider.is_none()
                        && self.person_roles.values().any(|binding| {
                            Some(binding.audience.as_str()) == self.module_audience(module)
                        }))
            })
            .collect();
        let mut audiences = Vec::new();
        if reached.iter().any(|module| {
            module
                .audiences()
                .any(|audience| *audience == ModuleAudience::Person)
        }) {
            audiences.extend(self.person_audience.as_ref().map(ResourceUri::as_str));
        }
        for module in reached {
            for audience in module
                .audiences()
                .filter_map(|audience| self.audience_of(audience))
            {
                if !audiences.contains(&audience) {
                    audiences.push(audience);
                }
            }
        }
        audiences
    }

    /// Resolve a function's path first, then the longest matching module or
    /// page. An exact root page holds only /. `path` carries no query.
    #[must_use]
    pub fn route(&self, path: &str) -> Option<Route<'_>> {
        // No module or page may sit under the functions' prefix, so a
        // function's own path is never anyone else's.
        if let Some(function) = self
            .functions()
            .iter()
            .find(|function| prefix_holds(&function.prefix(), path))
        {
            return Some(Route::Function(function));
        }
        if self.preview_root()
            && [
                SESSION_PREFIX.trim_end_matches('/'),
                FUNCTIONS_PREFIX.trim_end_matches('/'),
                MACHINE_FUNCTIONS_PREFIX.trim_end_matches('/'),
                WEBHOOK_FUNCTIONS_PREFIX.trim_end_matches('/'),
                RELEASE_PATH,
            ]
            .iter()
            .any(|prefix| prefix_holds(prefix, path))
        {
            return None;
        }
        let module = self
            .modules
            .iter()
            .filter(|module| prefix_holds(&module.prefix, path))
            .max_by_key(|module| module.prefix.len());
        let page = self
            .pages
            .iter()
            .filter(|page| page.match_mode.holds(&page.prefix, path))
            .max_by_key(|page| page.prefix.len());
        match (module, page) {
            (Some(module), Some(page)) if page.prefix.len() > module.prefix.len() => {
                Some(Route::Page(page))
            }
            (Some(module), _) => Some(Route::Module(module)),
            (None, Some(page)) => Some(Route::Page(page)),
            (None, None) => None,
        }
    }
}

/// Check the runtime file at the absolute `path` as the service reads it, with
/// no secret material, network, or listener (CFG-CHECK-1).
///
/// With `substitute` set, `${NAME}` expressions are filled from the process
/// environment and every value is checked. Without it, each expression is
/// checked by syntax and position only: the value checks of a member that holds
/// one are skipped, because they need the substituted text.
#[must_use]
pub fn check_runtime(path: &Path, substitute: bool, posture: DeclaredPosture) -> RuntimeCheck {
    read_runtime(path, substitute, posture).1
}

/// The file read by the shared loader, then the members the loader cannot
/// judge checked. The configuration is returned only when nothing was found.
fn read_runtime(
    path: &Path,
    substitute: bool,
    posture: DeclaredPosture,
) -> (Option<LoadedRuntimeConfig<RuntimeConfig>>, RuntimeCheck) {
    let (mut file, check) = read_runtime_file(path, substitute, posture);
    (file.loaded.take(), check)
}

/// Keep the normalized file positions beside the same validated configuration.
pub(crate) fn read_runtime_file(
    path: &Path,
    substitute: bool,
    posture: DeclaredPosture,
) -> (RuntimeFileCheck<RuntimeConfig>, RuntimeCheck) {
    let mut check = RuntimeConfig::loader(posture).check_offline::<RuntimeConfig>(
        path,
        substitute,
        stand_in_for,
    );
    let termination_position = check
        .authored_scalar(TLS_TERMINATION_POINTER)
        .map(|(_, position)| position);
    let termination_deferred = check.defers(TLS_TERMINATION_POINTER);
    if let Some(loaded) = check
        .loaded
        .as_mut()
        .filter(|loaded| loaded.config.development() && !termination_deferred)
    {
        loaded.posture.record(FoundSetting {
            setting: &DEVELOPMENT_LOOPBACK,
            pointer: Some(TLS_TERMINATION_POINTER.to_owned()),
            position: termination_position,
            origin: SettingOrigin::RuntimeFile,
        });
        check.diagnostics = loaded.posture.diagnostics(path);
    }
    let mut diagnostics = check.diagnostics.clone();
    for diagnostic in &mut diagnostics {
        if diagnostic.code == "config.missing-key"
            && diagnostic.path.starts_with("/functions/entries/")
            && diagnostic.path.ends_with("/callers/page")
            && !check.authored_keys(&diagnostic.path).contains(&"roles")
        {
            diagnostic.suggested_action =
                "Generate the functions block again with rstack service session-functions."
                    .to_owned();
        }
    }
    let authored_module_count = (0..)
        .take_while(|index| !check.authored_keys(&format!("/modules/{index}")).is_empty())
        .count();
    let effective_modules = check.loaded.as_ref().map(|loaded| &loaded.config.modules);
    let module_count =
        authored_module_count.max(effective_modules.map_or(0, |modules| modules.len()));
    for index in 0..module_count {
        let pointer = format!("/modules/{index}/product");
        if check
            .authored_scalar(&pointer)
            .is_some_and(|(value, _)| value.contains("${"))
        {
            diagnostics.retain(|diagnostic| diagnostic.path != pointer);
            diagnostics.push(check.error_at(
                RUNTIME_KIND,
                "config.substitution-not-allowed",
                &pointer,
                "the product declaration must be written literally",
                "Write the product name directly in the file.",
            ));
        }
    }
    if let Some(loaded) = &check.loaded {
        let defers = |pointer: &str| check.defers_within(pointer);
        for finding in findings(&loaded.config, &defers) {
            let audit_deferred =
                finding.pointer.starts_with("/audit") && check.defers("/audit/destination");
            if !check.defers(&finding.pointer) && !audit_deferred {
                let mut diagnostic = check.error_at(
                    RUNTIME_KIND,
                    finding.code,
                    &finding.pointer,
                    finding.message,
                    finding.action,
                );
                if let Some(earlier) = finding.earlier_prefix {
                    check.add_related_at(
                        &mut diagnostic,
                        &earlier,
                        "The first route with this prefix is here.",
                    );
                }
                if finding.warning {
                    diagnostic.severity = Severity::Warning;
                }
                diagnostics.push(diagnostic);
            }
        }
    }
    let unavailable = check.unavailable;
    let refused = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == Severity::Error);
    let deferred_audiences = check.loaded.as_ref().is_some_and(|loaded| {
        deferred_audience_inputs(&loaded.config, &|pointer| check.defers(pointer))
    });
    let explicit_settings = check
        .loaded
        .as_ref()
        .map(|loaded| loaded.posture.explicit_settings().to_vec())
        .unwrap_or_default();
    if refused {
        check.loaded = None;
    }
    let document_store_note = check
        .loaded
        .as_ref()
        .and_then(|loaded| loaded.config.document_store_note());
    (
        check,
        RuntimeCheck {
            diagnostics,
            unavailable,
            deferred_audiences,
            explicit_settings,
            document_store_note,
        },
    )
}

/// Whether a member that decides which audiences a kind reaches holds an
/// expression the check did not substitute.
fn deferred_audience_inputs(config: &RuntimeConfig, defers: &dyn Fn(&str) -> bool) -> bool {
    deferred_module_audiences(config, defers)
        || config.sign_ins.iter().any(|sign_in| {
            defers(&format!(
                "/signIns/{}",
                escape_pointer_segment(sign_in.id.as_str())
            ))
        })
}

fn deferred_module_audiences(config: &RuntimeConfig, defers: &dyn Fn(&str) -> bool) -> bool {
    defers("/personAudience")
        || (0..config.modules.len()).any(|index| {
            [
                "id",
                "audience",
                "signIns",
                "product",
                "sourceReads/sourceAudience",
            ]
            .iter()
            .any(|member| defers(&format!("/modules/{index}/{member}")))
        })
}

/// One refusal of a member the shared loader accepted, or a warning about a
/// setting that is accepted but leaves an obligation with the operator.
struct Finding {
    code: &'static str,
    pointer: String,
    message: String,
    action: String,
    earlier_prefix: Option<String>,
    warning: bool,
}

impl Finding {
    fn new(code: &'static str, pointer: &str, message: &str, action: &str) -> Self {
        Self {
            code,
            pointer: pointer.to_owned(),
            message: message.to_owned(),
            action: action.to_owned(),
            earlier_prefix: None,
            warning: false,
        }
    }

    fn warning(code: &'static str, pointer: &str, message: &str, action: &str) -> Self {
        Self {
            warning: true,
            ..Self::new(code, pointer, message, action)
        }
    }
}

fn sign_in_authentication_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    use registry_platform_config::SecretProvider;

    let service_identities = config
        .functions
        .iter()
        .flat_map(|block| &block.service_identities);
    let mut key_references: std::collections::HashSet<_> = service_identities
        .clone()
        .flat_map(|identity| {
            std::iter::once(&identity.signing_key_ref).chain(
                identity
                    .product_signing_keys
                    .values()
                    .map(|key| &key.signing_key_ref),
            )
        })
        .cloned()
        .collect();
    let mut product_clients: std::collections::HashSet<_> = service_identities
        .map(|identity| identity.client_id.as_str())
        .chain(
            config
                .sign_ins
                .iter()
                .filter(|kind| kind.identity_provider.is_none())
                .map(|kind| kind.client_id.as_str()),
        )
        .collect();
    let mut providers = std::collections::HashSet::new();
    if !defers("/issuer/id") {
        providers.insert(config.issuer.id.as_str());
    }
    for sign_in in &config.sign_ins {
        let kind = sign_in.id.as_str();
        let pointer = format!("/signIns/{kind}");
        if let Some(roles) = &sign_in.roles {
            if sign_in.identity_provider.is_none() {
                findings.push(Finding::new(
                    "platform.session-runtime.native-sign-in-roles",
                    &format!("{pointer}/roles"),
                    "Only an external sign-in can give the same roles to everyone.",
                    "Remove roles here. A native sign-in proves each person's roles by permission.",
                ));
            }
            for (index, role) in roles.iter().enumerate() {
                if config
                    .functions
                    .as_ref()
                    .is_some_and(|block| block.service_identities.iter().any(|id| &id.role == role))
                {
                    findings.push(Finding::new(
                        "platform.session-runtime.service-role-on-sign-in",
                        &format!("{pointer}/roles/{index}"),
                        "A service role cannot belong to a person.",
                        "Name a human role from service.yaml.",
                    ));
                }
            }
        }
        if let Some(provider) = &sign_in.identity_provider {
            let provider_pointer = format!("{pointer}/identityProvider/id");
            if !defers(&provider_pointer) && !providers.insert(provider.id.as_str()) {
                findings.push(Finding::new(
                    "platform.session-runtime.reused-identity-provider",
                    &provider_pointer,
                    "the identity provider must differ from the product issuer and every other kind's provider",
                    "Configure a distinct provider issuer identifier.",
                ));
            }
        }
        if sign_in.client_signing_key_ref.is_some()
            && sign_in.identity_provider.is_none()
            && sign_in.product_tokens.is_none()
        {
            findings.push(Finding::new(
                "platform.session-runtime.sign-in-key-requires-external-provider",
                &format!("{pointer}/clientSigningKeyRef"),
                "a sign-in signing key is supported only for an external identity provider",
                "Use clientSecretRef for the native issuer, or configure both identityProvider and productTokens for an external provider.",
            ));
        }
        let missing = match (&sign_in.identity_provider, &sign_in.product_tokens) {
            (Some(_), None) => Some("productTokens"),
            (None, Some(_)) => Some("identityProvider"),
            _ => None,
        };
        if let Some(missing) = missing {
            findings.push(Finding::new(
                "platform.session-runtime.external-sign-in-pair",
                &format!("{pointer}/{missing}"),
                "an external sign-in requires both identityProvider and productTokens",
                "Configure both blocks for a kind that uses an external provider.",
            ));
        }
        let mut check_reference = |member: &str, reference: &SecretReference, signing: bool| {
            let key_pointer = format!("{pointer}/{}", member.replace('.', "/"));
            if signing && reference.provider() != SecretProvider::File {
                findings.push(Finding::new(
                    "platform.session-runtime.sign-in-key-file-required",
                    &key_pointer,
                    "the sign-in signing key must be a file secret",
                    "Use a secret:file/ reference to a dedicated private signing JWK.",
                ));
            } else if signing && !key_references.insert(reference.clone()) {
                findings.push(Finding::new(
                    "platform.session-runtime.reused-sign-in-key-reference",
                    &key_pointer,
                    "another client uses this signing key reference",
                    "Use a dedicated private signing JWK for this client.",
                ));
            }
            if let Err(error) = config
                .secret_providers
                .check_reference(&format!("signIns.{kind}.{member}"), reference.as_str())
            {
                findings.push(block_finding(&error));
            }
        };
        if let Some(product_tokens) = &sign_in.product_tokens {
            check_reference(
                "productTokens.signingKeyRef",
                &product_tokens.signing_key_ref,
                true,
            );
        }
        match (&sign_in.client_secret_ref, &sign_in.client_signing_key_ref) {
            (Some(reference), None) => check_reference("clientSecretRef", reference, false),
            (None, Some(reference)) => check_reference("clientSigningKeyRef", reference, true),
            _ => findings.push(Finding::new(
                "platform.session-runtime.sign-in-client-authentication",
                &pointer,
                "the sign-in kind requires exactly one client credential",
                "Set either clientSecretRef or clientSigningKeyRef.",
            )),
        }
        if let Some(product_tokens) = &sign_in.product_tokens {
            if !product_clients.insert(product_tokens.client_id.as_str()) {
                findings.push(Finding::new(
                    "platform.session-runtime.reused-product-token-client",
                    &format!("{pointer}/productTokens/clientId"),
                    "another client at the product issuer uses this identifier",
                    "Configure a dedicated exchange client identifier.",
                ));
            }
        }
    }
    for (index, module) in config.modules.iter().enumerate() {
        let Some(pages) = &module.page_calls else {
            continue;
        };
        let base = format!("/modules/{index}/pageCalls");
        if module.product != Some(ModuleProduct::Flow)
            || !module.direct_browser_access
            || module
                .sign_ins
                .as_ref()
                .is_none_or(|kinds| kinds.is_empty())
        {
            findings.push(Finding::new(
                "platform.session-runtime.flow-page-calls",
                &base,
                "pageCalls requires a Flow module that admits a page",
                "Declare product flow and list the sign-in kinds under signIns.",
            ));
        }
        if config.call_context.is_none() {
            findings.push(Finding::new(
                "platform.session-runtime.flow-page-context",
                "/callContext",
                "Session needs a signing key to tell Flow who called",
                "Set callContext.signingKeyRef to a dedicated file key.",
            ));
        }
        if !product_clients.insert(pages.client_id.as_str()) {
            findings.push(Finding::new(
                "platform.session-runtime.reused-product-token-client",
                &format!("{base}/clientId"),
                "another client at the product issuer uses this identifier",
                "Use a dedicated client for page calls to Flow.",
            ));
        }
        let reference = &pages.signing_key_ref;
        if reference.provider() != SecretProvider::File || !key_references.insert(reference.clone())
        {
            findings.push(Finding::new(
                "platform.session-runtime.flow-page-key",
                &format!("{base}/signingKeyRef"),
                "a Flow page client needs its own signing key",
                "Use a dedicated secret:file/ reference for this client.",
            ));
        }
        if let Err(error) = config.secret_providers.check_reference(
            &format!("modules.{index}.pageCalls.signingKeyRef"),
            reference.as_str(),
        ) {
            findings.push(block_finding(&error));
        }
    }
    if let Some(call_context) = &config.call_context {
        let reference = &call_context.signing_key_ref;
        const POINTER: &str = "/callContext/signingKeyRef";
        if reference.provider() != SecretProvider::File {
            findings.push(Finding::new(
                "platform.session-runtime.call-context-key-file-required",
                POINTER,
                "the call context signing key must be a file secret",
                "Use a secret:file/ reference to a dedicated private signing JWK.",
            ));
        } else if !key_references.insert(reference.clone()) {
            findings.push(Finding::new(
                "platform.session-runtime.reused-sign-in-key-reference",
                POINTER,
                "another signer uses this signing key reference",
                "Use a dedicated private signing JWK for call context signing.",
            ));
        }
        if let Err(error) = config
            .secret_providers
            .check_reference("callContext.signingKeyRef", reference.as_str())
        {
            findings.push(block_finding(&error));
        }
    }
}

/// The refusals of `session.store`: references the providers cannot resolve,
/// a sealing key outside a secret file, and two keys of one version.
fn store_findings(config: &RuntimeConfig, findings: &mut Vec<Finding>) {
    let store = &config.session.store;
    findings.extend(
        store
            .check_references(&config.secret_providers)
            .iter()
            .map(block_finding),
    );
    for field in store.sealing_keys.references_outside_files() {
        findings.push(Finding::new(
            "platform.session-runtime.sealing-key-file-required",
            &pointer_of(field),
            "a sealing key must be a file secret",
            "Use a secret:file/ reference to a file holding 32 random bytes.",
        ));
    }
    if !store.sealing_keys.versions_are_distinct() {
        findings.push(Finding::new(
            "platform.session-runtime.sealing-key-versions-repeat",
            "/session/store/sealingKeys/previous/version",
            "the previous sealing key has the version of the current one",
            "Give each sealing key its own version.",
        ));
    }
}

fn product_token_scope_findings(config: &RuntimeConfig, findings: &mut Vec<Finding>) {
    for sign_in in &config.sign_ins {
        let Some(tokens) = &sign_in.product_tokens else {
            continue;
        };
        let kind = sign_in.id.as_str();
        let pointer = format!(
            "/signIns/{}/productTokens/scopes",
            escape_pointer_segment(kind)
        );
        for mismatch in tokens
            .scopes
            .audience_mismatches(&config.audience_set(kind))
        {
            let (code, message, action) = mismatch.diagnostic_details();
            findings.push(Finding::new(code, &pointer, &message, action));
        }
    }
}

/// Every refusal of a decoded file.
fn findings(config: &RuntimeConfig, defers: &dyn Fn(&str) -> bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    listener_findings(config, defers, &mut findings);
    if let Some(namespace) = config.cookie_namespace.as_deref() {
        if !config.development() && !defers(TLS_TERMINATION_POINTER) {
            findings.push(Finding::new(
                "platform.session-runtime.cookie-namespace-requires-loopback",
                "/cookieNamespace",
                "the cookie namespace requires development-loopback TLS termination",
                "Remove cookieNamespace or use a development-loopback listener in development posture.",
            ));
        }
        if namespace.len() != 32
            || !namespace
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            findings.push(Finding::new(
                "platform.session-runtime.invalid-cookie-namespace",
                "/cookieNamespace",
                "the cookie namespace is not a development run ID",
                "Use the run ID, written as 32 lower-case hexadecimal digits.",
            ));
        }
    }
    if !config.development() && !defers(TLS_TERMINATION_POINTER) {
        if let Some(index) = config
            .who_am_i
            .claim_names()
            .iter()
            .position(|name| *name == DEV_ACTOR_CLAIM)
        {
            findings.push(Finding::new(
                "platform.session-runtime.dev-actor-claim-requires-loopback",
                &format!("/me/claims/{index}"),
                "the run actor claim requires development-loopback TLS termination",
                "Remove rstack_dev_actor from the list of claims.",
            ));
        }
    }
    let blocks = [
        config.secret_providers.check(),
        config.audit.key.check(&config.secret_providers),
    ];
    findings.extend(
        blocks
            .iter()
            .filter_map(|result| result.as_ref().err())
            .map(block_finding),
    );
    store_findings(config, &mut findings);
    sign_in_authentication_findings(config, defers, &mut findings);
    if !deferred_module_audiences(config, defers) {
        product_token_scope_findings(config, &mut findings);
    }
    endpoint_findings(config, defers, &mut findings);
    for sign_in in &config.sign_ins {
        for (index, scope) in sign_in.scopes.as_slice().iter().enumerate() {
            if scope.as_str() == "openid" {
                findings.push(Finding::new(
                    "platform.session-runtime.openid-scope",
                    &format!(
                        "/signIns/{}/scopes/{index}",
                        escape_pointer_segment(sign_in.id.as_str())
                    ),
                    "a sign-in kind names the openid scope, which the service requests on every \
                     sign-in",
                    "Remove openid from the kind's scopes and keep the scopes the products \
                     require.",
                ));
            }
        }
    }
    route_findings(config, defers, &mut findings);
    module_findings(config, defers, &mut findings);
    outside_person_findings(config, &mut findings);
    source_reads::findings(config, defers, &mut findings);
    functions::function_findings(config, defers, &mut findings);
    kind_findings(config, &mut findings);
    person_role_findings(config, &mut findings);
    let check_timeout = config
        .gateway
        .as_ref()
        .map_or(DEFAULT_CHECK_TIMEOUT_MILLISECONDS, |gateway| {
            gateway.check_timeout_milliseconds.get()
        });
    if config.issuer.timeout_milliseconds.get() >= check_timeout {
        findings.push(Finding::new(
            "platform.session-runtime.issuer-timeout-not-below-check-timeout",
            "/issuer/attemptTimeoutMilliseconds",
            "issuer.attemptTimeoutMilliseconds is not below the gateway's check timeout, so a check \
             could be cut off by the gateway while it waits for the issuer",
            "Lower issuer.attemptTimeoutMilliseconds, or raise gateway.checkTimeoutMilliseconds (3000 \
             when the file has no gateway block).",
        ));
    }
    if config
        .session
        .idle_lifetime
        .is_some_and(|idle| idle.get() > config.session.absolute_lifetime_seconds.get())
    {
        findings.push(Finding::new(
            "platform.session-runtime.idle-lifetime-exceeds-absolute",
            "/session/idleLifetimeSeconds",
            "session.idleLifetimeSeconds is longer than session.absoluteLifetimeSeconds",
            "Write an idle lifetime no longer than the absolute lifetime.",
        ));
    }
    gateway_findings(config, &mut findings);
    for (index, claim) in config
        .who_am_i
        .claims
        .iter()
        .flat_map(|claims| claims.iter())
        .enumerate()
    {
        let name = claim.as_str();
        if name == STATE_HASH_CLAIM
            || (name != "sub"
                && (claims::is_protocol_claim(name) || claims::is_issuer_owned_claim(name)))
        {
            findings.push(Finding::new(
                "platform.session-runtime.token-claim",
                &format!("/me/claims/{index}"),
                "me.claims names a protocol or issuer-owned claim",
                "Use sub for the subject and list only dedicated person attributes.",
            ));
        }
    }
    // Every sign-in the global limit admits stays pending for up to its
    // lifetime, so the store must hold them all. A store the limit could
    // fill would keep refusing sign-ins long after the limit refilled.
    let global = config.rate_limits.global_sign_in;
    let admitted = u64::from(global.burst.get())
        + (u64::from(global.requests_per_minute.get())
            * config.session.sign_in_lifetime_seconds.get())
        .div_ceil(60);
    if u64::from(config.session.maximum_pending_sign_ins.get()) < admitted {
        findings.push(Finding::new(
            "platform.session-runtime.pending-sign-ins-fillable",
            "/session/maximumPendingSignIns",
            "session.maximumPendingSignIns cannot hold every sign-in rateLimits.globalSignIn \
             admits within session.signInLifetimeSeconds",
            "Raise session.maximumPendingSignIns to at least rateLimits.globalSignIn.burst plus \
             requestsPerMinute times session.signInLifetimeSeconds divided by 60, or lower the \
             sign-in limit.",
        ));
    }
    if let Err(error) = config.audit.destination() {
        findings.push(audit_finding(&error));
    }
    findings
}

/// The public listener and the check listener: both on addresses their
/// declared exposure allows, and not the same address.
fn listener_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    if !config.listener.is_valid() {
        findings.push(Finding::new(
            "platform.session-runtime.public-bind",
            "/listener/bind",
            "listener.bind is not a loopback or private address its tlsTermination and \
             networkExposure allow",
            "Bind a loopback address, or a private address behind the proxy that terminates TLS \
             with tlsTermination operator-controlled-upstream.",
        ));
    }
    let check = PrivateListenerConfig {
        bind: config.check_listener,
        ..config.listener
    };
    if !check.is_valid() {
        findings.push(Finding::new(
            "platform.session-runtime.check-public-bind",
            "/checkListener",
            "checkListener is not a loopback or private address the listener's tlsTermination \
             and networkExposure allow",
            "Bind a loopback address, or a private address only the gateway can reach.",
        ));
    }
    if config.listener.network_exposure == ListenerNetworkExposure::ContainerPrivate
        && config.check_listener.ip().is_unspecified()
    {
        findings.push(Finding::warning(
            "platform.session-runtime.check-listener-unspecified",
            "/checkListener",
            "checkListener binds the unspecified address in a container network, so every peer \
             on that network can reach the check, which hands out bearer tokens to anyone \
             holding a session cookie",
            "Bind the address only the gateway reaches, or restrict the check port to the \
             gateway with a network policy.",
        ));
    }
    if config.check_listener == config.listener.bind && !defers("/listener/bind") {
        findings.push(Finding::new(
            "platform.session-runtime.check-listener-not-distinct",
            "/checkListener",
            "checkListener is the same address as listener.bind, which would serve the check on \
             the public listener",
            "Give the check its own address, reachable only by the gateway.",
        ));
    }
}

/// Every endpoint the service serves or calls is https with no query or
/// fragment, or plain http on a loopback host under `development-loopback`.
/// The public origin also has no path.
fn endpoint_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let termination_known = !defers(TLS_TERMINATION_POINTER);
    let development = config.development();
    let mut endpoints = vec![("/publicOrigin".to_owned(), &config.public_origin)];
    endpoints.extend(
        config
            .issuer
            .endpoints()
            .map(|(path, url)| (path.to_owned(), url)),
    );
    for sign_in in &config.sign_ins {
        if let Some(provider) = &sign_in.identity_provider {
            let prefix = format!("/signIns/{}/identityProvider", sign_in.id.as_str());
            endpoints.extend([
                (format!("{prefix}/authorization"), &provider.authorization),
                (format!("{prefix}/token"), &provider.token),
                (format!("{prefix}/jwks"), &provider.jwks),
            ]);
        }
    }
    for (pointer, endpoint) in endpoints {
        let url = endpoint.to_url();
        let secure = url.scheme() == "https" || (development && is_loopback(&url));
        if termination_known && !secure {
            findings.push(Finding::new(
                "platform.session-runtime.plain-http-endpoint",
                &pointer,
                "the endpoint uses plain http, which is accepted only on a loopback host under \
                 listener.tlsTermination development-loopback",
                "Write an https URL, or run on loopback with listener.tlsTermination \
                 development-loopback.",
            ));
        } else if url.query().is_some() || url.fragment().is_some() {
            findings.push(Finding::new(
                "platform.session-runtime.endpoint-query-or-fragment",
                &pointer,
                "the endpoint carries a query or a fragment",
                "Remove the query and the fragment from the URL.",
            ));
        }
    }
    let origin = config.public_origin.to_url();
    if termination_known
        && development
        && !loopback_origin(&origin)
        && !(config.preview_root() && origin.scheme() == "https")
    {
        findings.push(Finding::new(
            "platform.session-runtime.development-origin-not-loopback",
            "/publicOrigin",
            "development-loopback requires a loopback HTTP origin or a namespaced HTTPS origin",
            "Use the browser's loopback HTTP origin, or configure an HTTPS publicOrigin with \
             cookieNamespace for a development preview behind a TLS proxy.",
        ));
    }
    // The service serves its routes at the root of the gateway's origin.
    if origin.path() == "/" {
        let canonical = origin.origin().ascii_serialization();
        if origin.origin().is_tuple() && config.public_origin.as_str() != canonical {
            findings.push(Finding::new(
                "platform.session-runtime.public-origin-not-canonical",
                "/publicOrigin",
                &format!(
                    "publicOrigin is not written as a browser sends it in the Origin header, \
                     which is {canonical}"
                ),
                &format!(
                    "Write {canonical}: lower-case scheme and host, no default port, no path, \
                     no trailing slash."
                ),
            ));
        }
    } else {
        findings.push(Finding::new(
            "platform.session-runtime.public-origin-not-origin",
            "/publicOrigin",
            "publicOrigin has a path, but the service is reached at the root of the gateway's \
             origin",
            "Write the scheme, host, and port the browser reaches the gateway at, with no path.",
        ));
    }
}

/// Prefix rules for modules and pages: clean, outside the service's own
/// routes, and not shared. A module that takes the person audience needs
/// one declared.
fn route_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let prefixes = config
        .modules
        .iter()
        .enumerate()
        .map(|(index, module)| {
            (
                format!("/modules/{index}"),
                module.prefix.as_str(),
                PageMatch::Prefix,
            )
        })
        .chain(config.pages.iter().enumerate().map(|(index, page)| {
            (
                format!("/pages/{index}"),
                page.prefix.as_str(),
                page.match_mode,
            )
        }));
    let mut seen = BTreeMap::new();
    for (base, prefix, match_mode) in prefixes {
        let pointer = format!("{base}/prefix");
        let preview_fallback = config.preview_fallback(&pointer, prefix);
        if !clean_prefix(prefix) {
            findings.push(Finding::new(
                "platform.session-runtime.invalid-prefix",
                &pointer,
                "the prefix is not a path that starts with / and holds no empty or dot \
                 segment, percent sign, backslash, query, or fragment",
                "Write the prefix as an exact path such as /api/registry/ or /api/renew.",
            ));
        } else if !match_mode.valid_for_prefix(prefix) && !defers(&pointer) {
            findings.push(Finding::new(
                "platform.session-runtime.exact-page-requires-root",
                &format!("{base}/match"),
                "an exact page match requires the root path /",
                "Set prefix to / for this page, or omit match to use prefix matching.",
            ));
        } else if match_mode.overlaps_namespace(prefix, SESSION_PREFIX) && !preview_fallback {
            let remedy = if prefix == "/" && base.starts_with("/pages/") {
                "Set match: exact to serve only /, or choose a prefix outside /session/."
            } else {
                "Choose a prefix outside /session/ that does not contain it."
            };
            findings.push(Finding::new(
                "platform.session-runtime.prefix-under-session",
                &pointer,
                "the prefix is /session/, under it, or a parent of it, such as /, and the \
                 service keeps /session/ for its own routes",
                remedy,
            ));
        }
        // `/a/b` and `/a/b/` both hold `/a/b/c`, so they count as one prefix.
        let bare = prefix.trim_end_matches('/');
        if let Some(earlier) = seen.get(bare) {
            let mut finding = Finding::new(
                "platform.session-runtime.duplicate-prefix",
                &pointer,
                "another module or page has the same prefix, with or without the closing /",
                "Give each module and page its own prefix.",
            );
            finding.earlier_prefix = Some(String::clone(earlier));
            findings.push(finding);
        } else {
            seen.insert(bare, pointer);
        }
    }
    rewrite_findings(config, defers, findings);
    for (index, module) in config.modules.iter().enumerate() {
        if module.audience == ModuleAudience::Person && config.person_audience.is_none() {
            findings.push(Finding::new(
                "platform.session-runtime.person-audience-missing",
                &format!("/modules/{index}/audience"),
                "the module takes the person audience, but personAudience is not declared",
                "Declare personAudience, or write the module's own audience as an absolute URI.",
            ));
        }
    }
    // Module names use ids whose uniqueness is checked during decoding. Page names
    // also need uniqueness after their path separators become hyphens.
    let mut names: Vec<(String, &str)> = Vec::new();
    for (index, page) in config.pages.iter().enumerate() {
        let name = gateway_route_name(Route::Page(page));
        if let Some((_, earlier)) = names.iter().find(|(seen, _)| *seen == name) {
            // Equal prefixes, with or without the closing slash, already
            // carry the duplicate-prefix finding.
            if earlier.trim_end_matches('/') != page.prefix.trim_end_matches('/') {
                findings.push(Finding::new(
                    "platform.session-runtime.route-name-collision",
                    &format!("/pages/{index}/prefix"),
                    &format!(
                        "the prefixes {earlier:?} and {:?} would give two routes the name {name:?}",
                        page.prefix
                    ),
                    "Change one prefix so the generated gateway route names differ.",
                ));
            }
        }
        names.push((name, &page.prefix));
    }
    hashed_asset_findings(config, defers, findings);
}

/// A page's hashed asset prefix sits strictly below the page, so the long
/// browser cache never covers the page itself, and only on a signed-in page,
/// whose answers a public route would otherwise keep from every cache. Its
/// route forwards to the page's host, so the check must resolve the prefix to
/// the page: no module, other page, function or Session namespace may hold it
/// between the page and the prefix.
fn hashed_asset_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let mut names: Vec<(String, &str)> = Vec::new();
    for (index, page) in config.pages.iter().enumerate() {
        let Some(assets) = &page.hashed_asset_prefix else {
            continue;
        };
        let pointer = format!("/pages/{index}/hashedAssetPrefix");
        if defers(&pointer) || defers(&format!("/pages/{index}/prefix")) {
            continue;
        }
        if page.public {
            findings.push(Finding::new(
                "platform.session-runtime.hashed-assets-on-public-page",
                &pointer,
                "a public page answers no-store, so hashed assets are declared on signed-in pages only",
                "Remove hashedAssetPrefix from the public page.",
            ));
        } else if page.match_mode == PageMatch::Exact
            || !clean_prefix(assets)
            || !assets.ends_with('/')
            || !prefix_holds(&page.prefix, assets)
            || assets.trim_end_matches('/') == page.prefix.trim_end_matches('/')
        {
            findings.push(Finding::new(
                "platform.session-runtime.hashed-assets-outside-page",
                &pointer,
                "the hashed asset prefix is not a path strictly below the page's prefix that ends \
                 with /, so the browser could keep the page itself",
                &format!(
                    "Write a prefix below {}, such as {}/assets/, on a page that matches by prefix.",
                    page.prefix,
                    page.prefix.trim_end_matches('/')
                ),
            ));
        } else if [
            SESSION_PREFIX,
            FUNCTIONS_PREFIX,
            MACHINE_FUNCTIONS_PREFIX,
            WEBHOOK_FUNCTIONS_PREFIX,
        ]
        .iter()
        .any(|namespace| PageMatch::Prefix.overlaps_namespace(assets, namespace))
            || !matches!(config.route(assets), Some(Route::Page(owner)) if std::ptr::eq(owner, page))
        {
            findings.push(Finding::new(
                "platform.session-runtime.hashed-assets-take-another-route",
                &pointer,
                "a module, another page, a function or a Session route serves paths at or above \
                 the hashed asset prefix, below the page, and the asset route would send them \
                 to the page's host",
                "Choose a hashed asset prefix that only this page serves.",
            ));
        } else {
            let name = hashed_asset_route_name(assets);
            if let Some((_, earlier)) = names.iter().find(|(seen, _)| *seen == name) {
                findings.push(Finding::new(
                    "platform.session-runtime.route-name-collision",
                    &pointer,
                    &format!(
                        "the hashed asset prefixes {earlier:?} and {assets:?} would give two routes \
                         the name {name:?}"
                    ),
                    "Change one prefix so the generated gateway route names differ.",
                ));
            }
            names.push((name, assets));
        }
    }
}

/// The generated gateway route name of a page's hashed asset prefix.
pub(crate) fn hashed_asset_route_name(prefix: &str) -> String {
    format!(
        "hashed-assets-{}",
        prefix.trim_matches('/').replace('/', "-")
    )
}

fn module_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let mut dedicated = BTreeMap::new();
    let person_deferred = defers("/personAudience");
    direct_browser_alias_findings(config, defers, findings);
    for (index, module) in config.modules.iter().enumerate() {
        let base = format!("/modules/{index}");
        let audience_pointer = format!("{base}/audience");
        let same_as_person = !person_deferred
            && config
                .person_audience
                .as_ref()
                .is_some_and(|person| config.module_audience(module) == Some(person.as_str()));
        if !defers(&audience_pointer) {
            match module.product {
                Some(ModuleProduct::Casework)
                    if module.audience == ModuleAudience::Person || same_as_person =>
                {
                    findings.push(Finding::new(
                        "platform.session-runtime.casework-dedicated-audience",
                        &audience_pointer,
                        "a Casework route requires its own audience, distinct from personAudience",
                        "Write the dedicated Casework audience as an absolute URI.",
                    ));
                }
                Some(ModuleProduct::Breg | ModuleProduct::Documents) => {}
                _ if module.audience == ModuleAudience::Person || same_as_person => {
                    findings.push(Finding::new(
                        "platform.session-runtime.person-product-required",
                        &format!("{base}/product"),
                        "only a declared BReg or Documents module may use the person audience",
                        "Declare the person-audience member product, or give the route its own audience.",
                    ));
                }
                _ => {}
            }
            if let ModuleAudience::Resource(resource) = &module.audience {
                if !same_as_person {
                    let prior = dedicated.entry(resource.as_str()).or_insert(module.product);
                    let potential_person_members = person_deferred
                        && matches!(prior, Some(ModuleProduct::Breg | ModuleProduct::Documents))
                        && matches!(
                            module.product,
                            Some(ModuleProduct::Breg | ModuleProduct::Documents)
                        );
                    if *prior != module.product && !potential_person_members {
                        findings.push(Finding::new(
                            "platform.session-runtime.dedicated-audience-shared",
                            &audience_pointer,
                            "a dedicated audience is already used by a different product or host route",
                            "Use a dedicated audience for each declared product or unclassified host grouping.",
                        ));
                    }
                }
            }
        }
    }
}

/// Only the signed call context says at which provider a person signed in, and
/// the Document Store asks for it. A function that needs the key as well has
/// its own finding.
fn outside_person_findings(config: &RuntimeConfig, findings: &mut Vec<Finding>) {
    if config.outside_person_reaches_documents()
        && config.call_context.is_none()
        && !functions::requires_call_context_signing_key(config)
    {
        findings.push(Finding::new(
            "platform.session-runtime.call-context-key-missing",
            "/callContext/signingKeyRef",
            "people of an external sign-in kind reach a Documents module, which requires callContext.signingKeyRef",
            "Configure callContext.signingKeyRef with a secret:file/ reference to a dedicated private signing JWK. The Session guide describes it under \"Configure call context signing\".",
        ));
    }
}

/// Check overlapping aliases visible in the runtime file. Distinct clusters
/// may still lead to the same service, which only the operator can verify.
fn direct_browser_alias_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    if config
        .modules
        .iter()
        .all(|module| module.direct_browser_access)
    {
        return;
    }
    let targets = config
        .modules
        .iter()
        .enumerate()
        .filter_map(|(index, module)| {
            let upstream = module.upstream.as_ref()?;
            let base = format!("/modules/{index}");
            let (prefix, field) = match &upstream.prefix_rewrite {
                Some(rewrite) => (rewrite.as_str(), "upstream/prefixRewrite"),
                None => (module.prefix.as_str(), "prefix"),
            };
            if defers(&format!("{base}/upstream/cluster")) || defers(&format!("{base}/{field}")) {
                return None;
            }
            Some((
                index,
                module,
                (&upstream.cluster, prefix.trim_end_matches('/')),
            ))
        })
        .collect::<Vec<_>>();
    for &(index, direct, target) in &targets {
        if direct.direct_browser_access
            && targets.iter().any(|(_, restricted, other)| {
                !restricted.direct_browser_access
                    && upstream_namespaces_overlap(*other, target)
                    && config.sign_ins.iter().any(|kind| {
                        direct.admits(kind.id.as_str()) && restricted.admits(kind.id.as_str())
                    })
            })
        {
            findings.push(Finding::new(
                "platform.session-runtime.direct-browser-alias",
                &format!("/modules/{index}/upstream"),
                "this browser route reaches an overlapping path namespace on the same upstream cluster as a restricted module for the same sign-in kind",
                "Set directBrowserAccess to false here too, separate the sign-in kinds, or route to a different target.",
            ));
        }
    }
}

fn upstream_namespaces_overlap(left: (&ClusterName, &str), right: (&ClusterName, &str)) -> bool {
    left.0 == right.0 && (prefix_holds(left.1, right.1) || prefix_holds(right.1, left.1))
}

/// A prefix and its rewrite both end with `/`, or neither does: the gateway
/// swaps one for the other, so `/a/b` with `/v1/` turns `/a/b/x` into
/// `/v1//x`, and `/a/b/` with `/v1` turns it into `/v1x`. A rewrite of `/`
/// therefore needs a prefix that ends with `/`.
fn rewrite_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let routes = config
        .modules
        .iter()
        .enumerate()
        .map(|(index, module)| {
            (
                format!("/modules/{index}"),
                &module.prefix,
                &module.upstream,
            )
        })
        .chain(
            config
                .pages
                .iter()
                .enumerate()
                .map(|(index, page)| (format!("/pages/{index}"), &page.prefix, &page.upstream)),
        );
    for (pointer, prefix, upstream) in routes {
        let Some(rewrite) = upstream
            .as_ref()
            .and_then(|upstream| upstream.prefix_rewrite.as_ref())
        else {
            continue;
        };
        // A value still to come from the environment is compared once it does.
        if defers(&format!("{pointer}/prefix"))
            || defers(&format!("{pointer}/upstream/prefixRewrite"))
        {
            continue;
        }
        if prefix.ends_with('/') != rewrite.as_str().ends_with('/') {
            findings.push(Finding::new(
                "platform.session-runtime.prefix-rewrite-slash-mismatch",
                &format!("{pointer}/upstream/prefixRewrite"),
                "the prefix and its prefixRewrite disagree on the closing /, so the gateway \
                 would write paths such as //x or /v1x",
                "End both with /, or neither; a rewrite of / needs a prefix that ends with /.",
            ));
        }
    }
}

fn person_role_findings(config: &RuntimeConfig, findings: &mut Vec<Finding>) {
    let mut scopes = BTreeMap::new();
    for (name, role) in &config.person_roles {
        let audience = role.audience.as_str();
        let scope = role.scope.as_str();
        let path = format!("/personRoles/{name}");
        if !config
            .modules
            .iter()
            .any(|module| config.module_audience(module) == Some(audience))
        {
            findings.push(Finding::new(
                "platform.session-runtime.role-audience",
                &format!("{path}/audience"),
                "no module has this role's audience",
                "Name the audience that grants the permission.",
            ));
        }
        if PersonRole::standard_scope(scope) {
            findings.push(Finding::new(
                "platform.session-runtime.role-standard-scope",
                &format!("{path}/scope"),
                "a standard sign-in scope cannot prove a role",
                "Use a permission granted only to holders of this role.",
            ));
        }
        if let Some(other) = scopes.insert((audience, scope), name) {
            findings.push(Finding::new(
                "identity.deployment.role-scope-shared",
                &format!("{path}/scope"),
                &format!("The roles {other} and {name} share the scope {scope}."),
                "Give each role its own.",
            ));
        }
    }
}

/// Sign-in kinds: every kind a module or page names is declared, every
/// declared kind reaches a module or a page, and no kind holds more
/// audiences than one sign-in may request.
fn kind_findings(config: &RuntimeConfig, findings: &mut Vec<Finding>) {
    let declared = |kind: &LocalId| config.sign_in(kind.as_str()).is_some();
    for (index, module) in config.modules.iter().enumerate() {
        let closed = module
            .sign_ins
            .as_ref()
            .is_some_and(|kinds| kinds.is_empty());
        if !closed
            && module.page_calls.is_none()
            && module
                .product
                .is_some_and(|product| !product.takes_person_token())
        {
            findings.push(Finding::new(
                "platform.session-runtime.module-takes-no-person",
                &format!("/modules/{index}/signIns"),
                "a Flow module that admits a sign-in needs a dedicated page client",
                "Generate pageCalls or set signIns to [] for service-only access.",
            ));
        }
        if closed {
            let used_by_service = config.functions().iter().any(|entry| {
                entry.as_service.as_ref().is_some_and(|authority| {
                    authority
                        .products
                        .iter()
                        .any(|pair| pair.module == module.id)
                })
            });
            let used_by_caller = config
                .functions()
                .iter()
                .any(|entry| entry.as_caller.iter().any(|pair| pair.module == module.id));
            if !used_by_service || used_by_caller {
                findings.push(Finding::new(
                    "platform.session-runtime.empty-module-sign-ins",
                    &format!("/modules/{index}/signIns"),
                    "an empty module signIns list requires service-only function access",
                    "List the sign-in kinds the module admits, or name it in the asService.products of a function and keep it out of asCaller.",
                ));
            }
        }
        for (position, kind) in module
            .sign_ins
            .iter()
            .flat_map(|kinds| kinds.iter())
            .enumerate()
        {
            if !declared(kind) {
                findings.push(Finding::new(
                    "platform.session-runtime.undeclared-sign-in-kind",
                    &format!("/modules/{index}/signIns/{position}"),
                    "the module names a sign-in kind that signIns does not declare",
                    "Declare the kind under signIns, or name a declared kind.",
                ));
            }
        }
    }
    for (index, page) in config.pages.iter().enumerate() {
        if page.public == page.sign_in.is_some() {
            findings.push(Finding::new(
                "platform.session-runtime.page-mode",
                &format!("/pages/{index}"),
                "a page requires exactly one mode",
                "Declare signIn or set public to true.",
            ));
        }
        if page.sign_in.as_ref().is_some_and(|kind| !declared(kind)) {
            findings.push(Finding::new(
                "platform.session-runtime.undeclared-sign-in-kind",
                &format!("/pages/{index}/signIn"),
                "the page names a sign-in kind that signIns does not declare",
                "Declare the kind under signIns, or name a declared kind.",
            ));
        }
    }
    for sign_in in &config.sign_ins {
        let kind = sign_in.id.as_str();
        let pointer = format!("/signIns/{}", escape_pointer_segment(kind));
        let reaches = config
            .modules
            .iter()
            .any(|module| module.admits_browser(kind))
            || config.pages.iter().any(|page| page.admits(kind))
            || config
                .functions()
                .iter()
                .any(|function| function.admits_page(kind));
        if !reaches {
            findings.push(Finding::new(
                "platform.session-runtime.unreachable-sign-in-kind",
                &pointer,
                "no module, page or function uses the sign-in kind",
                "Name the kind in a browser module's signIns, a page's signIn or a function's \
                 page caller, or remove it.",
            ));
        }
        let audiences = config.audience_set(kind);
        if sign_in.identity_provider.is_some()
            && audiences.is_empty()
            && !config
                .modules
                .iter()
                .any(|module| module.page_calls.is_some() && module.admits_browser(kind))
        {
            findings.push(Finding::new(
                "platform.session-runtime.external-sign-in-without-audience",
                &pointer,
                "the external sign-in kind reaches no product audience",
                "Admit the kind on a module with a product audience.",
            ));
        }
        if audiences.len() > MAXIMUM_AUDIENCES_PER_KIND {
            findings.push(Finding::new(
                "platform.session-runtime.too-many-audiences",
                &pointer,
                "the modules the kind may call use more than 4 distinct audiences, and each \
                 audience is one more token request at sign-in",
                "Move modules into the person audience, or limit which kinds may call them.",
            ));
        }
    }
}

/// The gateway block: the two ports differ, every module and page names its
/// upstream, and every filter an upstream keeps is a host filter the block
/// declares. Without the block no upstream is accepted.
fn gateway_findings(config: &RuntimeConfig, findings: &mut Vec<Finding>) {
    let Some(gateway) = &config.gateway else {
        let upstreams = config
            .modules
            .iter()
            .enumerate()
            .map(|(index, module)| (format!("/modules/{index}/upstream"), &module.upstream))
            .chain(
                config
                    .pages
                    .iter()
                    .enumerate()
                    .map(|(index, page)| (format!("/pages/{index}/upstream"), &page.upstream)),
            );
        for (pointer, upstream) in upstreams {
            if upstream.is_some() {
                findings.push(Finding::new(
                    "platform.session-runtime.upstream-without-gateway",
                    &pointer,
                    "the route names an upstream, but the file has no gateway block",
                    "Add the gateway block, or remove the upstream.",
                ));
            }
        }
        return;
    };
    if gateway.service.public_port.get() == gateway.service.check_port.get() {
        findings.push(Finding::new(
            "platform.session-runtime.gateway-ports-equal",
            "/gateway/service/checkPort",
            "gateway.service.checkPort is the same port as publicPort, which would serve the \
             check on the public listener",
            "Give the check its own port, the one checkListener binds.",
        ));
    }
    for (position, name) in gateway.host_filters.iter().enumerate() {
        if name.as_str().starts_with("registry-session.")
            || name.as_str() == "envoy.filters.http.router"
        {
            findings.push(Finding::new(
                "platform.session-runtime.reserved-host-filter",
                &format!("/gateway/hostFilters/{position}"),
                "hostFilters names a filter the service adds itself, or the router, and \
                 switching one off on a signed-in route would remove the check or the cookie strip",
                "List only the host's own filters, by the names its HTTP filter chain gives them.",
            ));
        }
    }
    let routes = config
        .modules
        .iter()
        .enumerate()
        .map(|(index, module)| (format!("/modules/{index}"), &module.upstream))
        .chain(
            config
                .pages
                .iter()
                .enumerate()
                .map(|(index, page)| (format!("/pages/{index}"), &page.upstream)),
        );
    for (pointer, upstream) in routes {
        let Some(upstream) = upstream else {
            findings.push(Finding::new(
                "platform.session-runtime.upstream-missing",
                &pointer,
                "the route has no upstream, which the gateway block needs to forward it",
                "Name the host's cluster under upstream.cluster.",
            ));
            continue;
        };
        for (position, kept) in upstream.keep_host_filters.iter().enumerate() {
            if !gateway.host_filters.iter().any(|filter| filter == kept) {
                findings.push(Finding::new(
                    "platform.session-runtime.unknown-host-filter",
                    &format!("{pointer}/upstream/keepHostFilters/{position}"),
                    "the upstream keeps a host filter that gateway.hostFilters does not list",
                    "List the filter under gateway.hostFilters, or remove it here.",
                ));
            }
        }
    }
}

/// Whether `url` is plain http on exactly `127.0.0.1`, `[::1]` or `localhost`.
fn loopback_origin(url: &url::Url) -> bool {
    url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))
}

fn is_loopback(url: &url::Url) -> bool {
    url.scheme() == "http"
        && url
            .host_str()
            .is_some_and(|host| loopback_host(host).is_some())
}

/// A value that satisfies the member at `pointer`, so a deferred expression
/// never decides whether its neighbours decode.
fn stand_in_for(pointer: &str) -> &'static str {
    match pointer {
        "/listener/bind" => "127.0.0.1:8080",
        "/checkListener" => "127.0.0.1:8081",
        "/passCheckListener" => "127.0.0.1:8083",
        "/machineCheckListener" => "127.0.0.1:8086",
        "/webhookCheckListener" => "127.0.0.1:8088",
        "/reviewCheckListener" => "127.0.0.1:8087",
        "/functions/machineAudience" => "urn:deferred:machine",
        "/gateway/internalDoors/functions" => "127.0.0.1:8084",
        "/gateway/functionHost/address" => "127.0.0.1:8085",
        TLS_TERMINATION_POINTER => "operator-controlled-upstream",
        "/listener/networkExposure" => "private-address",
        "/publicOrigin" => "https://deferred.invalid",
        "/personAudience" => "urn:deferred",
        "/audit/destination" => "file",
        "/audit/path" => "/audit.jsonl",
        other
            if (other.starts_with("/issuer/") && other != "/issuer/id")
                || (other.starts_with("/signIns/")
                    && [
                        "/identityProvider/authorization",
                        "/identityProvider/token",
                        "/identityProvider/jwks",
                    ]
                    .iter()
                    .any(|suffix| other.ends_with(suffix))) =>
        {
            "https://deferred.invalid"
        }
        other if other.starts_with("/modules/") && other.ends_with("/audience") => "person",
        other
            if other.starts_with("/modules/") && other.ends_with("/sourceReads/sourceAudience") =>
        {
            "urn:deferred"
        }
        other if other.starts_with("/modules/") && other.ends_with("/product") => "breg",
        other if other.starts_with("/modules/") && other.ends_with("/prefix") => "/deferred/",
        other
            if (other.starts_with("/modules/") || other.starts_with("/pages/"))
                && other.ends_with("/upstream/prefixRewrite") =>
        {
            "/"
        }
        other if other.starts_with("/pages/") && other.ends_with("/prefix") => "/deferred/",
        _ => registry_platform_config::DEFAULT_STAND_IN,
    }
}

fn pointer_of(dotted: &str) -> String {
    dotted
        .split('.')
        .map(|segment| format!("/{}", escape_pointer_segment(segment)))
        .collect()
}

/// The code and fix for a shared block refusal.
fn block_finding(error: &ConfigBlockError) -> Finding {
    let (code, action) = match error.kind() {
        ConfigBlockErrorKind::RelativePath => (
            "platform.session-runtime.relative-path",
            "Write the path as an absolute path with no `.` or `..` segment.",
        ),
        ConfigBlockErrorKind::NoSecretProvider => (
            "platform.session-runtime.no-secret-provider",
            "Declare secretProviders.file with an absolute root, \
             secretProviders.environment: {}, or both.",
        ),
        ConfigBlockErrorKind::InvalidSecretReference => (
            "platform.session-runtime.invalid-secret-reference",
            "Write the reference as secret:file/<name> or secret:env/<NAME>.",
        ),
        ConfigBlockErrorKind::SecretProviderDisabled => (
            "platform.session-runtime.undeclared-secret-provider",
            "Declare the provider the message names under secretProviders, or reference a \
             declared one.",
        ),
        _ => (
            "platform.session-runtime.invalid-block",
            "Correct the member as the message describes.",
        ),
    };
    Finding::new(code, &pointer_of(error.field()), &error.to_string(), action)
}

/// The refusal of the audit block under this file's codes.
fn audit_finding(error: &AuditDestinationError) -> Finding {
    let code = match error {
        AuditDestinationError::MissingPath => "platform.session-runtime.missing-audit-path",
        AuditDestinationError::MissingRetainDays => {
            "platform.session-runtime.missing-audit-retention-days"
        }
        AuditDestinationError::FileOnlyField { .. } => {
            "platform.session-runtime.file-only-audit-member"
        }
        AuditDestinationError::RelativePath
        | AuditDestinationError::InvalidPathComponent
        | AuditDestinationError::NoFileName
        | AuditDestinationError::FileNameTooLong { .. }
        | AuditDestinationError::PathNamesReservedCompanion { .. } => {
            "platform.session-runtime.invalid-audit-path"
        }
        _ => "platform.session-runtime.invalid-audit",
    };
    Finding::new(
        code,
        &error.pointer(),
        &error.to_string(),
        error.suggested_action(),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs;

    use registry_platform_posture::{Posture, PostureSource};

    use super::*;

    pub(crate) const TEST_PRODUCTION: DeclaredPosture = DeclaredPosture {
        posture: Posture::Production,
        source: PostureSource::Default,
    };
    pub(crate) const TEST_DEVELOPMENT: DeclaredPosture = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };

    pub(crate) fn document() -> String {
        r"apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
listener:
  bind: 10.0.0.5:8120
  tlsTermination: operator-controlled-upstream
checkListener: 10.0.0.5:8121
publicOrigin: https://app.example
secretProviders:
  file:
    root: /run/secrets
  environment: {}
issuer:
  id: https://id.example
  authorization: https://id.example/oauth2/authorize
  endSession: https://id.example/oauth2/logout
  token: https://id.example/oauth2/token
  revocation: https://id.example/oauth2/revoke
  jwks: https://id.example/oauth2/jwks
personAudience: https://api.example/person
modules:
  - id: breg
    product: breg
    prefix: /api/registry/
    audience: person
  - id: documents
    product: documents
    prefix: /api/documents/
    audience: person
  - id: casework
    product: casework
    prefix: /api/casework/
    audience: https://casework.example/api
    signIns: [staff]
pages:
  - prefix: /apply/
    signIn: citizen
  - prefix: /staff/
    signIn: staff
signIns:
  citizen:
    clientId: citizen-app
    clientSecretRef: secret:file/citizen-secret
    scopes: [registry:read]
  staff:
    clientId: staff-app
    clientSecretRef: secret:file/staff-secret
    scopes: [registry:read, casework:work]
session:
  store:
    database:
      runtimeUrlRef: secret:file/session-store-runtime-url
      migrationUrlRef: secret:file/session-store-migration-url
    sealingKeys:
      current:
        version: 1
        keyRef: secret:file/session-sealing-key
audit:
  hashKeyRef: secret:env/SESSION_AUDIT_KEY
  path: /var/lib/session/audit.jsonl
  retentionDays: 90
"
        .to_owned()
    }

    /// `text` with `members` added to its `session` block.
    pub(crate) fn with_session(text: &str, members: &str) -> String {
        assert!(
            text.contains("\nsession:\n"),
            "the document has a session block"
        );
        text.replacen("\nsession:\n", &format!("\nsession:\n{members}"), 1)
    }

    /// The development variant of [`document`]: loopback endpoints under
    /// `development-loopback`.
    pub(crate) fn development() -> String {
        document()
            .replace("10.0.0.5:8120", "127.0.0.1:8120")
            .replace("10.0.0.5:8121", "127.0.0.1:8121")
            .replace("operator-controlled-upstream", "development-loopback")
            .replace("https://app.example", "http://127.0.0.1:8120")
            .replace("https://id.example", "http://127.0.0.1:9000")
    }

    pub(crate) fn document_with_unknown_module_member() -> String {
        document().replace(
            "product: casework\n",
            "product: casework\n    sourceModule: registry-api\n",
        )
    }

    #[test]
    fn source_module_is_an_unknown_key_in_both_load_modes_and_postures() {
        let (_directory, path) = written(&document_with_unknown_module_member());
        for posture in [TEST_PRODUCTION, TEST_DEVELOPMENT] {
            for substitute in [false, true] {
                assert!(check_runtime(&path, substitute, posture)
                    .diagnostics
                    .iter()
                    .any(|finding| {
                        finding.path == "/modules/2/sourceModule"
                            && finding.code == "config.unknown-key"
                            && finding.source.as_ref().is_some_and(|source| {
                                source.line.is_some() && source.column.is_some()
                            })
                            && !format!("{finding:?}").contains("registry-api")
                    }));
            }
            assert!(RuntimeConfig::load(&path, posture).is_err());
            assert!(RuntimeConfig::load_without_substitution(&path, posture).is_err());
        }
        assert!(load(&document()).is_ok());
    }

    #[test]
    fn a_direct_route_cannot_overlap_a_restricted_target_for_the_same_sign_in() {
        let runtime = include_str!("../tests/gateway/runtime.yaml")
            .replace(
                "product: breg",
                "product: breg\n    directBrowserAccess: false\n    signIns: [staff]",
            )
            .replace("cluster: documents", "cluster: registry");
        for overlap in [
            runtime.clone(),
            runtime.replacen("prefixRewrite: /\n", "prefixRewrite: /registry/\n", 1),
            runtime.replace(
                "cluster: registry\n      prefixRewrite: /\n      timeoutSeconds: 120",
                "cluster: registry\n      prefixRewrite: /documents/\n      timeoutSeconds: 120",
            ),
        ] {
            refused(
                &overlap,
                &code("direct-browser-alias"),
                "/modules/1/upstream",
            );
        }
        let separated = runtime
            .replacen("prefixRewrite: /\n", "prefixRewrite: /registry/\n", 1)
            .replace(
                "cluster: registry\n      prefixRewrite: /\n      timeoutSeconds: 120",
                "cluster: registry\n      prefixRewrite: /documents/\n      timeoutSeconds: 120",
            );
        let segment_boundary = separated.replace(
            "prefixRewrite: /documents/",
            "prefixRewrite: /registry-archive/",
        );
        for alternative in [
            runtime.replace(
                "product: documents",
                "product: documents\n    signIns: [citizen]",
            ),
            runtime.replace(
                "product: documents",
                "product: documents\n    directBrowserAccess: false",
            ),
            separated,
            segment_boundary,
        ] {
            assert!(load(&alternative).is_ok());
        }
    }

    #[test]
    fn isolation_refuses_cross_product_audiences() {
        let gateway = include_str!("../tests/gateway/runtime.yaml");
        let dedicated_source = gateway.replacen(
            "audience: person",
            "audience: https://registry.example/api",
            1,
        );
        for (text, code, pointer) in [
            (
                gateway.replace("https://data.example/api", "https://casework.example/api"),
                "dedicated-audience-shared",
                "/modules/5/audience",
            ),
            (
                dedicated_source.replace(
                    "    audience: https://data.example/api",
                    "    product: adapter\n    audience: https://registry.example/api",
                ),
                "dedicated-audience-shared",
                "/modules/5/audience",
            ),
        ] {
            let (_directory, path) = written(&text);
            for diagnostic in [
                check_runtime(&path, false, TEST_PRODUCTION).diagnostics,
                RuntimeConfig::load(&path, TEST_PRODUCTION)
                    .expect_err("startup refuses")
                    .diagnostics,
            ] {
                assert!(
                    diagnostic.iter().any(|finding| {
                        finding.path == pointer
                            && finding.code == format!("platform.session-runtime.{code}")
                    }),
                    "{code} at {pointer}: {diagnostic:?}"
                );
            }
        }
        assert!(
            load(gateway).is_ok(),
            "same-class functions and page routes can share"
        );
    }

    #[test]
    fn evidence_oid4vp_product_serializes_with_hyphen_and_requires_dedicated_audience() {
        assert_eq!(ModuleProduct::EvidenceOid4vp.as_str(), "evidence-oid4vp");
        assert_eq!(
            ModuleProduct::EvidenceOid4vp.receipt_product_name(),
            "oid4vp-applicant"
        );
        assert_eq!(ModuleProduct::Casework.receipt_product_name(), "casework");
        assert_eq!(
            serde_json::to_string(&ModuleProduct::EvidenceOid4vp).expect("serializes"),
            "\"evidence-oid4vp\""
        );
        let valid = document().replace(
            "pages:\n",
            "  - id: verifier\n    product: evidence-oid4vp\n    prefix: /api/verifier/\n    audience: https://verifier.example/api\n    signIns: [citizen]\npages:\n",
        );
        let loaded = load(&valid).expect("evidence-oid4vp with dedicated audience loads");
        let verifier = loaded
            .modules
            .iter()
            .find(|module| module.id.as_str() == "verifier")
            .expect("verifier module");
        assert_eq!(verifier.product, Some(ModuleProduct::EvidenceOid4vp));

        for (audience, code, pointer) in [
            (
                "person",
                "platform.session-runtime.person-product-required",
                "/modules/3/product",
            ),
            (
                "https://api.example/person",
                "platform.session-runtime.person-product-required",
                "/modules/3/product",
            ),
            (
                "https://casework.example/api",
                "platform.session-runtime.dedicated-audience-shared",
                "/modules/3/audience",
            ),
        ] {
            let text = valid.replace("https://verifier.example/api", audience);
            let findings = findings_of(&text);
            assert!(
                findings
                    .iter()
                    .any(|(found_code, found_path)| found_code == code && found_path == pointer),
                "audience {audience}: expected {code} at {pointer}, got {findings:?}"
            );
        }

        // A public function cannot target an evidence-oid4vp module through asService.
        let public_verifier = super::functions::tests::with_public_function()
            .replace(
                "functions:\n",
                "  - id: verifier\n    product: evidence-oid4vp\n    prefix: /api/verifier/\n    audience: https://verifier.example/api\n    signIns: []\nfunctions:\n",
            )
            .replace("{permits: [records:lookup]}", "{verifier: [oid4vp:session]}")
            .replace(
                "[{product: permits, module: breg}]",
                "[{product: verifier, module: verifier}]",
            );
        let public_findings = findings_of(&public_verifier);
        assert!(
            public_findings.iter().any(|(found_code, found_path)| {
                found_code == "platform.session-runtime.function-public-product"
                    && found_path == "/functions/entries/renew/asService/products/0"
            }),
            "expected function-public-product for evidence-oid4vp, got {public_findings:?}"
        );
    }

    #[test]
    fn invalid_module_details_remain_positioned() {
        let valid = document();
        assert!(load(&valid).is_ok(), "{:?}", findings_of(&valid));
        for (text, pointer) in [
            (
                valid.replace("product: casework", "product: custom"),
                "/modules/2/product",
            ),
            (
                valid.replace("signIns: [staff]", "signIns: []"),
                "/modules/2/signIns",
            ),
            (
                valid.replacen(
                    "audience: person\n",
                    "audience: person\n    signIns: [unknown]\n",
                    1,
                ),
                "/modules/0/signIns/0",
            ),
            (
                valid.replace("https://casework.example/api", "https://api.example/person"),
                "/modules/2/audience",
            ),
            (
                valid.replace("https://casework.example/api", "person"),
                "/modules/2/audience",
            ),
        ] {
            let (_directory, path) = written(&text);
            for substitute in [false, true] {
                let report = check_runtime(&path, substitute, TEST_PRODUCTION);
                assert!(
                    report
                        .diagnostics
                        .iter()
                        .any(|finding| finding.path == pointer),
                    "{pointer}: {:?}",
                    report.diagnostics
                );
            }
            assert!(RuntimeConfig::load(&path, TEST_PRODUCTION).is_err());
        }
    }

    #[test]
    fn product_is_literal_in_both_check_modes() {
        let text = document().replace("product: casework", "product: '${SESSION_TEST_ROUTE}'");
        let (_directory, path) = written(&text);
        for substitute in [false, true] {
            let report = check_runtime(&path, substitute, TEST_PRODUCTION);
            assert!(
                report.diagnostics.iter().any(|finding| {
                    finding.code == "config.substitution-not-allowed"
                        && finding.path == "/modules/2/product"
                }),
                "{:?}",
                report.diagnostics
            );
        }
    }

    /// Write `text` as a runtime file in a fresh directory the loader
    /// accepts: absolute, and with no symbolic link on its path.
    pub(crate) fn written(text: &str) -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory
            .path()
            .canonicalize()
            .expect("canonical directory")
            .join("runtime.yaml");
        fs::write(&path, text).expect("runtime file is written");
        (directory, path)
    }

    pub(crate) fn load(text: &str) -> Result<RuntimeConfig, RuntimeConfigError> {
        let (_directory, path) = written(text);
        RuntimeConfig::load(&path, TEST_DEVELOPMENT).map(|loaded| loaded.config)
    }

    /// The codes and paths of every finding other than the declaration of
    /// development loopback, in report order.
    pub(crate) fn findings_of(text: &str) -> Vec<(String, String)> {
        let (_directory, path) = written(text);
        check_runtime(&path, true, TEST_DEVELOPMENT)
            .diagnostics
            .into_iter()
            .filter(|diagnostic| diagnostic.code != DEVELOPMENT_LOOPBACK.code)
            .map(|diagnostic| (diagnostic.code, diagnostic.path))
            .collect()
    }

    pub(crate) fn refused(text: &str, code: &str, path: &str) {
        let found = findings_of(text);
        assert_eq!(
            found,
            [(code.to_owned(), path.to_owned())],
            "expected exactly {code} at {path}"
        );
    }

    pub(crate) fn found(text: &str, code: &str, path: &str) {
        let found = findings_of(text);
        assert!(
            found.contains(&(code.to_owned(), path.to_owned())),
            "expected {code} at {path}: {found:?}"
        );
    }

    pub(crate) fn code(name: &str) -> String {
        format!("platform.session-runtime.{name}")
    }

    #[test]
    fn retired_sender_keys_point_to_source_reads() {
        let runtime = include_str!("../tests/gateway/runtime-review.yaml");
        for (from, to, pointer) in [
            (
                "reviewCheckListener:",
                "senderListener: 127.0.0.1:8122\nreviewCheckListener:",
                "/senderListener",
            ),
            (
                "    reviewCheckPort:",
                "    senderPort: 8122\n    reviewCheckPort:",
                "/gateway/service/senderPort",
            ),
            (
                "    sourceReads:",
                "    sourcePair: {}\n    sourceReads:",
                "/modules/4/sourcePair",
            ),
        ] {
            assert!(runtime.contains(from), "missing fixture member {from}");
            let text = runtime.replacen(from, to, 1);
            let (_dir, path) = written(&text);
            for substitute in [false, true] {
                let report = check_runtime(&path, substitute, TEST_PRODUCTION);
                let rejection = report
                    .diagnostics
                    .iter()
                    .find(|diagnostic| {
                        diagnostic.path == pointer && diagnostic.code == "config.removed-key"
                    })
                    .unwrap_or_else(|| {
                        panic!(
                            "expected a removed key at {pointer}: {:?}",
                            report.diagnostics
                        )
                    });
                assert!(rejection.suggested_action.contains("sourceReads"));
            }
        }
    }

    pub(crate) fn functions_with_signing_identity() -> String {
        include_str!("../tests/gateway/runtime-functions.yaml").replace(
            "  serviceId: permits\n",
            "  serviceId: permits\n  serviceIdentities:\n    - {role: lookup, clientId: permits-functions-lookup, signingKeyRef: secret:file/service-key}\n",
        )
    }

    #[test]
    fn native_sign_in_requires_a_shared_secret() {
        assert!(load(&document()).is_ok());
        let signed = document().replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/citizen-key",
        );
        let expected = code("sign-in-key-requires-external-provider");
        let pointer = "/signIns/citizen/clientSigningKeyRef";
        let (_directory, path) = written(&signed);
        let mut results = Vec::new();
        for substitute in [false, true] {
            results.push(check_runtime(&path, substitute, TEST_PRODUCTION).diagnostics);
        }
        for loaded in [
            RuntimeConfig::load(&path, TEST_PRODUCTION).err(),
            RuntimeConfig::load_without_substitution(&path, TEST_PRODUCTION).err(),
        ] {
            results.push(loaded.map(|error| error.diagnostics).unwrap_or_default());
        }
        for diagnostics in results {
            assert!(diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == expected && diagnostic.path == pointer));
        }
    }

    /// `runtime` with an outside provider for one sign-in kind. The people of
    /// that kind reach the Documents module, so the call context key is there.
    pub(crate) fn external_sign_in(runtime: &str, kind: &str, provider: &str) -> String {
        let credential = format!("    clientSecretRef: secret:file/{kind}-secret\n");
        assert!(
            runtime.contains(&credential),
            "missing sign-in kind fixture"
        );
        let key = if runtime.contains(CALL_CONTEXT_BLOCK) {
            ""
        } else {
            CALL_CONTEXT_BLOCK
        };
        let external = runtime.replacen(
            &credential,
            &format!(
                "{credential}    identityProvider:\n      id: {provider}\n      authorization: {provider}/authorize\n      token: {provider}/token\n      jwks: {provider}/jwks\n    productTokens:\n      clientId: {kind}-exchange\n      signingKeyRef: secret:file/{kind}-exchange-key\n      scopes: []\n"
            ),
            1,
        );
        format!("{external}{key}")
    }

    #[test]
    fn people_of_an_outside_provider_reach_documents_only_with_a_context_key() {
        let outside = external_sign_in(&document(), "citizen", "https://identity.example");
        let without_key = without_call_context(&outside);
        assert_production_accepted("with the key", &outside);
        assert_production_refused(
            "without the key",
            &without_key,
            &code("call-context-key-missing"),
            "/callContext/signingKeyRef",
        );

        // Each of the two alone needs no key.
        assert_production_accepted("Documents without an outside provider", &document());
        let documents = "  - id: documents\n    product: documents\n    prefix: /api/documents/\n    audience: person\n";
        assert!(without_key.contains(documents));
        assert_production_accepted(
            "an outside provider without Documents",
            &without_key.replace(documents, ""),
        );
        assert_production_accepted(
            "a Documents module for people from home only",
            &without_key.replace(documents, &format!("{documents}    signIns: [staff]\n")),
        );
    }

    #[test]
    fn the_document_store_note_is_for_people_of_an_outside_provider_alone() {
        let note = |text: &str| {
            let (_directory, path) = written(text);
            let check = check_runtime(&path, false, TEST_PRODUCTION);
            assert!(check.diagnostics.is_empty(), "the note is no diagnostic");
            check.document_store_note
        };
        let outside = external_sign_in(&document(), "citizen", "https://identity.example");
        assert!(note(&outside).is_some_and(|note| note.contains("authentication.callContext")));
        assert_eq!(note(&document()), None);
    }

    #[test]
    fn a_function_and_an_outside_person_name_the_missing_context_key_once() {
        let outside = external_sign_in(
            &functions_with_signing_identity(),
            "citizen",
            "https://identity.example",
        );
        assert_production_refused(
            "function and outside person",
            &without_call_context(&outside),
            &code("call-context-key-missing"),
            "/callContext/signingKeyRef",
        );
    }

    #[test]
    fn signed_sign_in_key_references_belong_to_one_client() {
        let signed = external_sign_in(&document(), "citizen", "https://identity.example").replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/shared-key",
        );
        assert!(load(&signed).is_ok());
        refused(
            &external_sign_in(&signed, "staff", "https://staff-identity.example").replace(
                "clientSecretRef: secret:file/staff-secret",
                "clientSigningKeyRef: secret:file/shared-key",
            ),
            &code("reused-sign-in-key-reference"),
            "/signIns/staff/clientSigningKeyRef",
        );

        let shared = external_sign_in(
            &functions_with_signing_identity(),
            "citizen",
            "https://identity.example",
        )
        .replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/service-key",
        );
        refused(
            &shared,
            &code("reused-sign-in-key-reference"),
            "/signIns/citizen/clientSigningKeyRef",
        );
    }

    #[test]
    fn a_production_document_loads_with_its_defaults() {
        let (_directory, path) = written(&document());
        let loaded = RuntimeConfig::load(&path, TEST_PRODUCTION).expect("valid document");
        assert!(loaded.development.is_none());
        let config = loaded.config;
        assert_eq!(config.log_level.as_str(), "info");
        assert!(!config.development());
        assert_eq!(config.origin(), "https://app.example");
        assert_eq!(config.session.sessions(), 10_000);
        assert_eq!(config.session.pending_sign_ins(), 10_000);
        assert_eq!(config.session.absolute_lifetime_seconds.get(), 28_800);
        assert_eq!(config.session.renew_before_seconds.get(), 60);
        assert_eq!(config.session.sign_in_lifetime_seconds.get(), 600);
        assert_eq!(config.rate_limits.per_person.requests_per_minute.get(), 120);
        assert_eq!(config.rate_limits.global_sign_in.burst.get(), 300);
        assert_eq!(
            config.rate_limits.global_sign_in.requests_per_minute.get(),
            900
        );
        assert_eq!(config.rate_limits.global_public.burst.get(), 300);
        assert_eq!(
            config.rate_limits.global_public.requests_per_minute.get(),
            900
        );
        assert_eq!(
            config.who_am_i.claim_names(),
            ["sub", "name", "email", "email_verified"]
        );
        assert_eq!(config.sign_ins.len(), 2);
        assert_eq!(
            config.sign_in("staff").expect("staff").client_id.as_str(),
            "staff-app"
        );
        assert!(config.sign_in("ghost").is_none());
    }

    #[test]
    fn the_development_document_loads() {
        let (_directory, path) = written(&development());
        let error = RuntimeConfig::load(&path, TEST_PRODUCTION).expect_err("production refuses");
        assert_eq!(error.diagnostics[0].code, DEVELOPMENT_LOOPBACK.code);
        let loaded = RuntimeConfig::load(&path, TEST_DEVELOPMENT).expect("development");
        assert!(loaded.development.is_some());
        assert!(loaded.config.development());
    }

    #[test]
    fn cookie_namespace_requires_a_development_loopback_listener() {
        let namespace = "cookieNamespace: \"00000000000040008000000000000123\"";
        let text = format!("{}\n{namespace}\n", document());
        let (_directory, path) = written(&text);
        for posture in [TEST_PRODUCTION, TEST_DEVELOPMENT] {
            let error = RuntimeConfig::load(&path, posture).expect_err("TLS listener refuses");
            assert!(error.diagnostics.iter().any(|finding| {
                finding.code == "platform.session-runtime.cookie-namespace-requires-loopback"
                    && finding.path == "/cookieNamespace"
            }));
        }
        let text = format!("{}\n{namespace}\n", development());
        let (_directory, path) = written(&text);
        RuntimeConfig::load(&path, TEST_DEVELOPMENT).expect("loopback cookie namespace");
        let error = RuntimeConfig::load(&path, TEST_PRODUCTION).expect_err("production refuses");
        assert!(error.diagnostics.iter().any(|finding| {
            finding.code == DEVELOPMENT_LOOPBACK.code && finding.path == TLS_TERMINATION_POINTER
        }));
    }

    #[test]
    fn the_development_actor_claim_requires_a_loopback_listener() {
        let me = "me: {claims: [sub, rstack_dev_actor]}";
        let production = format!("{}\n{me}\n", document());
        let (_directory, path) = written(&production);
        for posture in [TEST_PRODUCTION, TEST_DEVELOPMENT] {
            let error = RuntimeConfig::load(&path, posture).expect_err("TLS listener refuses");
            assert!(error.diagnostics.iter().any(|finding| {
                finding.code == "platform.session-runtime.dev-actor-claim-requires-loopback"
                    && finding.path == "/me/claims/1"
            }));
        }
        let development = format!("{}\n{me}\n", development());
        let config = load(&development).expect("loopback accepts the run actor claim");
        assert_eq!(config.who_am_i.claim_names(), ["sub", "rstack_dev_actor"]);
    }

    #[test]
    fn a_hosted_root_page_is_exact_and_keeps_the_other_routes() {
        let text = include_str!("../tests/gateway/runtime-machine.yaml")
            .replace("prefix: /apply/\n", "prefix: /\n    match: exact\n");
        let (_directory, path) = written(&text);
        let config = RuntimeConfig::load(&path, TEST_PRODUCTION)
            .expect("an exact root page can be hosted beside functions")
            .config;
        assert!(matches!(config.route("/"), Some(Route::Page(page)) if page.admits("citizen")));
        assert!(matches!(config.route("/staff/"), Some(Route::Page(page)) if page.admits("staff")));
        assert!(matches!(
            config.route("/api/registry/v1/registry"),
            Some(Route::Module(_))
        ));
        assert!(matches!(
            config.route("/api/functions/renew"),
            Some(Route::Function(_))
        ));
        for path in [
            "/assets/page.js",
            "/session",
            "/session/me",
            "/api/functions/unknown",
            "/api/machine/functions/preview",
            "/registry-call-pass",
            "/products/permits/v1/registry",
        ] {
            assert!(config.route(path).is_none(), "{path}");
        }
        assert!(
            !config.preview_root(),
            "root routing adds no preview authority"
        );
        let loopback_door = text.replace(
            "functions: unix:/run/registry/doors/functions.sock",
            "functions: 127.0.0.1:8130",
        );
        refused(
            &loopback_door,
            &code("internal-door-loopback"),
            "/gateway/internalDoors/functions",
        );
    }

    #[test]
    fn exact_root_pages_refuse_misplaced_and_conflicting_matches() {
        for prefix in [
            "/staff/",
            "/session/me",
            "/api/functions/renew",
            "/api/registry/",
        ] {
            let text = document().replace(
                "prefix: /apply/",
                &format!("prefix: {prefix}\n    match: exact"),
            );
            found(&text, &code("exact-page-requires-root"), "/pages/0/match");
        }
        let root = document().replace("prefix: /apply/", "prefix: /\n    match: exact");
        refused(
            &root.replace("prefix: /staff/", "prefix: /\n    match: exact"),
            &code("duplicate-prefix"),
            "/pages/1/prefix",
        );
        found(
            &root.replace("prefix: /api/registry/", "prefix: /"),
            &code("duplicate-prefix"),
            "/pages/0/prefix",
        );
    }

    #[test]
    fn a_development_preview_root_page_cannot_cover_session_routes() {
        let text = format!(
            "{}\ncookieNamespace: \"00000000000040008000000000000123\"\n",
            development().replace("prefix: /apply/", "prefix: /"),
        );
        let config = load(&text).expect("preview can serve its root page");
        for path in ["/", "/assets/page.js"] {
            assert!(matches!(config.route(path), Some(Route::Page(page)) if page.prefix == "/"));
        }
        assert!(matches!(
            config.route("/api/registry/records"),
            Some(Route::Module(_))
        ));
        for path in [
            "/session",
            "/session/me",
            "/api/functions/unknown",
            "/api/machine/functions/unknown",
            "/registry-call-pass",
        ] {
            assert!(config.route(path).is_none(), "{path}");
        }
    }

    #[test]
    fn a_development_preview_root_keeps_service_routes_with_a_review_gateway() {
        let text = include_str!("../tests/gateway/runtime-review.yaml")
            .replace("10.0.0.5:8120", "127.0.0.1:8120")
            .replace("10.0.0.5:8121", "127.0.0.1:8121")
            .replace(
                "operator-controlled-upstream",
                "development-loopback",
            )
            .replace("https://app.example", "http://127.0.0.1:8120")
            .replace(
                "publicOrigin: http://127.0.0.1:8120",
                "publicOrigin: http://127.0.0.1:8120\ncookieNamespace: \"00000000000040008000000000000123\"",
            )
            .replace("prefix: /apply/", "prefix: /");
        let config = load(&text).expect("review preview can serve its root page");
        assert!(
            matches!(config.route("/assets/page.js"), Some(Route::Page(page)) if page.prefix == "/")
        );
        for path in [
            "/session/me",
            "/api/functions/unknown",
            "/api/machine/functions/unknown",
            "/registry-call-pass",
        ] {
            assert!(config.route(path).is_none(), "{path}");
        }
    }

    #[test]
    fn the_loader_reports_every_development_only_setting_in_both_postures() {
        let text = development().replace(
            "audit:\n",
            "audit:\n  hashKeyCustody: development-generated\n",
        );
        let (_directory, path) = written(&text);
        for (posture, severity) in [
            (TEST_PRODUCTION, Severity::Error),
            (TEST_DEVELOPMENT, Severity::Warning),
        ] {
            let checked = check_runtime(&path, false, posture);
            assert_eq!(checked.diagnostics.len(), 2, "{:?}", checked.diagnostics);
            for (code, path) in [
                (DEVELOPMENT_LOOPBACK.code, TLS_TERMINATION_POINTER),
                (
                    "platform.posture.generated-audit-key",
                    "/audit/hashKeyCustody",
                ),
            ] {
                assert!(
                    checked.diagnostics.iter().any(|diagnostic| {
                        diagnostic.code == code
                            && diagnostic.path == path
                            && diagnostic.severity == severity
                    }),
                    "{:?}",
                    checked.diagnostics
                );
            }
        }
    }

    #[test]
    fn log_level_accepts_only_the_closed_vocabulary() {
        let with = |level: &str| {
            document().replacen(
                "kind: PlatformSessionRuntimeConfig\n",
                &format!("kind: PlatformSessionRuntimeConfig\nlogLevel: {level}\n"),
                1,
            )
        };
        for accepted in ["error", "warn", "info"] {
            assert_eq!(
                load(&with(accepted))
                    .expect("level loads")
                    .log_level
                    .as_str(),
                accepted
            );
        }
        for refused_value in ["debug", "trace", "off", "Info"] {
            refused(&with(refused_value), "config.unknown-variant", "/logLevel");
        }
    }

    #[test]
    fn a_relative_configuration_path_is_refused() {
        let error = RuntimeConfig::load("runtime.yaml", TEST_PRODUCTION)
            .expect_err("a relative path is refused");
        let codes: Vec<&str> = error
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect();
        assert_eq!(codes, ["platform.runtime-config.path"]);
    }

    #[test]
    fn unknown_keys_are_all_reported_where_they_are_written() {
        let text = document()
            .replace(
                "  tlsTermination: operator-controlled-upstream\n",
                "  tlsTermination: operator-controlled-upstream\n  listenerTypo: x\n",
            )
            .replace(
                "  jwks: https://id.example/oauth2/jwks\n",
                "  jwks: https://id.example/oauth2/jwks\n  discovery: x\n",
            )
            .replace(
                "    clientId: staff-app\n",
                "    clientId: staff-app\n    secret: x\n",
            );
        for path in [
            "/listener/listenerTypo",
            "/issuer/discovery",
            "/signIns/staff/secret",
        ] {
            found(&text, "config.unknown-key", path);
        }
    }

    #[test]
    fn an_inline_credential_is_refused_without_echoing_it() {
        const CANARY: &str = "inline-canary-value";
        for (reference, path) in [
            (
                "clientSecretRef: secret:file/staff-secret",
                "/signIns/staff/clientSecretRef",
            ),
            (
                "hashKeyRef: secret:env/SESSION_AUDIT_KEY",
                "/audit/hashKeyRef",
            ),
        ] {
            let key = reference.split(':').next().expect("key");
            let text = document().replace(reference, &format!("{key}: '{CANARY}'"));
            let error = load(&text).expect_err("an inline credential is refused");
            assert_eq!(error.diagnostics[0].code, "config.invalid-value");
            assert_eq!(error.diagnostics[0].path, path);
            assert!(!error.to_string().contains(CANARY), "{error}");
        }
    }

    #[test]
    fn runtime_loader_refuses_environment_expressions_in_secret_references() {
        for (reference, path) in [
            ("secret:file/staff-secret", "/signIns/staff/clientSecretRef"),
            ("secret:env/SESSION_AUDIT_KEY", "/audit/hashKeyRef"),
        ] {
            refused(
                &document().replace(reference, "'${SECRET_REF}'"),
                "config.substitution-not-allowed",
                path,
            );
        }
        refused(
            &document().replace(
                "clientSecretRef: secret:file/citizen-secret",
                "clientSigningKeyRef: '${SECRET_REF}'",
            ),
            "config.substitution-not-allowed",
            "/signIns/citizen/clientSigningKeyRef",
        );
    }

    #[test]
    fn an_undeclared_secret_provider_is_refused() {
        refused(
            &document().replace("  environment: {}\n", ""),
            &code("undeclared-secret-provider"),
            "/audit/hashKeyRef",
        );
        assert_eq!(
            findings_of(&document().replace("  file:\n    root: /run/secrets\n", "")),
            [
                (
                    code("undeclared-secret-provider"),
                    "/session/store/database/runtimeUrlRef".to_owned()
                ),
                (
                    code("undeclared-secret-provider"),
                    "/session/store/database/migrationUrlRef".to_owned()
                ),
                (
                    code("undeclared-secret-provider"),
                    "/session/store/sealingKeys/current/keyRef".to_owned()
                ),
                (
                    code("undeclared-secret-provider"),
                    "/signIns/citizen/clientSecretRef".to_owned()
                ),
                (
                    code("undeclared-secret-provider"),
                    "/signIns/staff/clientSecretRef".to_owned()
                ),
            ]
        );
    }

    /// A source audience still to come from the environment loads offline
    /// and is checked once it resolves.
    #[test]
    fn a_deferred_source_audience_skips_its_value_checks() {
        let text = include_str!("../tests/gateway/runtime-review.yaml").replace(
            "      sourceAudience: person\n",
            "      sourceAudience: ${SESSION_TEST_UNSET_SOURCE_AUDIENCE}\n",
        );
        assert_ne!(text, include_str!("../tests/gateway/runtime-review.yaml"));
        let (_directory, path) = written(&text);
        let check = check_runtime(&path, false, TEST_PRODUCTION);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
    }

    #[test]
    fn a_deferred_expression_skips_its_value_checks() {
        let text = document()
            .replace(
                "publicOrigin: https://app.example",
                "publicOrigin: ${SESSION_TEST_UNSET_ORIGIN}",
            )
            .replace(
                "checkListener: 10.0.0.5:8121",
                "checkListener: ${SESSION_TEST_UNSET_CHECK}",
            )
            .replace(
                "prefix: /api/documents/",
                "prefix: ${SESSION_TEST_UNSET_PREFIX}",
            )
            .replace(
                "token: https://id.example/oauth2/token",
                "token: ${SESSION_TEST_UNSET_TOKEN}",
            );
        let (_directory, path) = written(&text);
        let check = check_runtime(&path, false, TEST_PRODUCTION);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
    }

    /// The function members still to come from the environment load
    /// offline too.
    #[test]
    fn deferred_function_members_skip_their_value_checks() {
        let text = include_str!("../tests/gateway/runtime-functions.yaml")
            .replace(
                "passCheckListener: 127.0.0.1:8124",
                "passCheckListener: ${SESSION_TEST_UNSET_PASS}",
            )
            .replace(
                "functions: unix:/run/registry/doors/functions.sock",
                "functions: ${SESSION_TEST_UNSET_INTERNAL}",
            )
            .replace(
                "address: unix:/run/registry/functions/host.sock",
                "address: ${SESSION_TEST_UNSET_HOST}",
            );
        assert_eq!(text.matches("SESSION_TEST_UNSET").count(), 3);
        let (_directory, path) = written(&text);
        let check = check_runtime(&path, false, TEST_PRODUCTION);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
    }

    #[test]
    fn every_integer_is_bounded() {
        for (extra, path) in [
            (
                "rateLimits:\n  perPerson: { requestsPerMinute: 0, burst: 1 }\n",
                "/rateLimits/perPerson/requestsPerMinute",
            ),
            (
                "rateLimits:\n  globalPublic: { requestsPerMinute: 0, burst: 1 }\n",
                "/rateLimits/globalPublic/requestsPerMinute",
            ),
            (
                "rateLimits:\n  globalPublic: { requestsPerMinute: 1, burst: 0 }\n",
                "/rateLimits/globalPublic/burst",
            ),
            (
                "rateLimits:\n  globalPublic: { requestsPerMinute: 1000001, burst: 1 }\n",
                "/rateLimits/globalPublic/requestsPerMinute",
            ),
            (
                "rateLimits:\n  globalPublic: { requestsPerMinute: 1, burst: 1000001 }\n",
                "/rateLimits/globalPublic/burst",
            ),
            (
                "session:\n  maximumSessions: 0\n",
                "/session/maximumSessions",
            ),
            (
                "session:\n  absoluteLifetimeSeconds: 299\n",
                "/session/absoluteLifetimeSeconds",
            ),
            (
                "session:\n  absoluteLifetimeSeconds: 86401\n",
                "/session/absoluteLifetimeSeconds",
            ),
            (
                "session:\n  renewBeforeSeconds: 9\n",
                "/session/renewBeforeSeconds",
            ),
            (
                "session:\n  renewBeforeSeconds: 241\n",
                "/session/renewBeforeSeconds",
            ),
            (
                "session:\n  signInLifetimeSeconds: 3601\n",
                "/session/signInLifetimeSeconds",
            ),
        ] {
            let text = match extra.strip_prefix("session:\n") {
                Some(members) => with_session(&document(), members),
                None => format!("{}{extra}", document()),
            };
            refused(&text, "config.out-of-range", path);
        }
        let bounds = with_session(
            &document(),
            "  absoluteLifetimeSeconds: 300\n  renewBeforeSeconds: 240\n",
        );
        load(&bounds).expect("the bounds themselves are accepted");
    }

    #[test]
    fn the_session_store_is_required() {
        let store = "  store:\n    database:\n      runtimeUrlRef: secret:file/session-store-runtime-url\n      migrationUrlRef: secret:file/session-store-migration-url\n    sealingKeys:\n      current:\n        version: 1\n        keyRef: secret:file/session-sealing-key\n";
        assert!(document().contains(&format!("\nsession:\n{store}audit:")));
        // A missing key is reported at the mapping that lacks it.
        refused(
            &document().replace(&format!("session:\n{store}"), ""),
            "config.missing-key",
            "",
        );
        let without_store = document().replace(store, "  idleLifetimeSeconds: 900\n");
        refused(&without_store, "config.missing-key", "/session");
        let error = load(&without_store).expect_err("a session block without a store");
        assert!(error.to_string().contains("store"), "{error}");
    }

    #[test]
    fn a_sealing_key_must_be_a_file_secret_of_its_own_version() {
        refused(
            &document().replace(
                "keyRef: secret:file/session-sealing-key",
                "keyRef: secret:env/SESSION_SEALING_KEY",
            ),
            &code("sealing-key-file-required"),
            "/session/store/sealingKeys/current/keyRef",
        );
        let previous = |version: u32| {
            document().replace(
                "        keyRef: secret:file/session-sealing-key\n",
                &format!("        keyRef: secret:file/session-sealing-key\n      previous:\n        version: {version}\n        keyRef: secret:file/session-sealing-key-old\n"),
            )
        };
        refused(
            &previous(1),
            &code("sealing-key-versions-repeat"),
            "/session/store/sealingKeys/previous/version",
        );
        load(&previous(0)).expect("two keys of different versions");
        let error = load(&document().replace(
            "runtimeUrlRef: secret:file/session-store-runtime-url",
            "runtimeUrlRef: secret:vault/session-store-runtime-url",
        ))
        .expect_err("a reference to a provider that is not declared");
        assert!(
            !error.to_string().contains("session-store-runtime-url"),
            "{error}"
        );
    }

    #[test]
    fn the_global_sign_in_cap_cannot_fill_the_pending_store() {
        let with = |pending: u32| {
            format!(
                "{}rateLimits:\n  globalSignIn: {{ requestsPerMinute: 600, burst: 120 }}\n",
                with_session(
                    &document(),
                    &format!("  maximumPendingSignIns: {pending}\n  signInLifetimeSeconds: 600\n")
                )
            )
        };
        refused(
            &with(6119),
            &code("pending-sign-ins-fillable"),
            "/session/maximumPendingSignIns",
        );
        let error = load(&with(6119)).expect_err("a store the cap can fill");
        assert!(!error.to_string().contains("6119"), "{error}");
        load(&with(6120)).expect("a store the cap cannot fill");
    }

    #[test]
    fn global_public_does_not_constrain_pending_sign_ins_and_is_accepted_without_public_routes() {
        let high_public = format!(
            "{}rateLimits:\n  globalPublic: {{ requestsPerMinute: 600000, burst: 100000 }}\n",
            document()
        );
        let loaded = load(&high_public).expect("globalPublic does not fill pending sign-ins");
        assert_eq!(
            loaded.rate_limits.global_public.requests_per_minute.get(),
            600_000
        );
        assert_eq!(loaded.rate_limits.global_public.burst.get(), 100_000);
        assert_eq!(
            loaded.rate_limits.global_sign_in.requests_per_minute.get(),
            900
        );
        assert_eq!(loaded.rate_limits.global_sign_in.burst.get(), 300);

        let low_sign_in = format!(
            "{}rateLimits:\n  globalSignIn: {{ requestsPerMinute: 60, burst: 10 }}\n",
            document()
        );
        let loaded = load(&low_sign_in).expect("globalPublic default does not copy globalSignIn");
        assert_eq!(
            loaded.rate_limits.global_public.requests_per_minute.get(),
            900
        );
        assert_eq!(loaded.rate_limits.global_public.burst.get(), 300);
    }

    #[test]
    fn plaintext_endpoints_are_development_loopback_only() {
        for (from, to, path) in [
            (
                "publicOrigin: https://app.example",
                "publicOrigin: http://app.example",
                "/publicOrigin",
            ),
            (
                "authorization: https://id.example",
                "authorization: http://id.example",
                "/issuer/authorization",
            ),
            (
                "endSession: https://id.example",
                "endSession: http://id.example",
                "/issuer/endSession",
            ),
            (
                "token: https://id.example",
                "token: http://id.example",
                "/issuer/token",
            ),
            (
                "revocation: https://id.example",
                "revocation: http://id.example",
                "/issuer/revocation",
            ),
            (
                "jwks: https://id.example",
                "jwks: http://id.example",
                "/issuer/jwks",
            ),
        ] {
            refused(
                &document().replace(from, to),
                &code("plain-http-endpoint"),
                path,
            );
        }
        refused(
            &development().replace("http://127.0.0.1:9000/oauth2/token", "http://id.example/t"),
            &code("plain-http-endpoint"),
            "/issuer/token",
        );
        refused(
            &development().replace("bind: 127.0.0.1:8120", "bind: 0.0.0.0:8120"),
            &code("public-bind"),
            "/listener/bind",
        );
    }

    #[test]
    fn an_endpoint_with_a_query_or_fragment_is_refused() {
        for suffix in ["?a=1", "#frag"] {
            refused(
                &document().replace(
                    "token: https://id.example/oauth2/token",
                    &format!("token: https://id.example/oauth2/token{suffix}"),
                ),
                &code("endpoint-query-or-fragment"),
                "/issuer/token",
            );
        }
    }

    #[test]
    fn the_public_origin_is_an_origin_only() {
        refused(
            &document().replace(
                "publicOrigin: https://app.example",
                "publicOrigin: https://app.example/path",
            ),
            &code("public-origin-not-origin"),
            "/publicOrigin",
        );
    }

    #[test]
    fn the_check_listener_must_differ_from_the_public_listener() {
        refused(
            &document().replace(
                "checkListener: 10.0.0.5:8121",
                "checkListener: 10.0.0.5:8120",
            ),
            &code("check-listener-not-distinct"),
            "/checkListener",
        );
    }

    #[test]
    fn the_check_listener_follows_the_listener_exposure_rules() {
        refused(
            &document().replace(
                "checkListener: 10.0.0.5:8121",
                "checkListener: 8.8.8.8:8121",
            ),
            &code("check-public-bind"),
            "/checkListener",
        );
        refused(
            &development().replace(
                "checkListener: 127.0.0.1:8121",
                "checkListener: 10.0.0.5:8121",
            ),
            &code("check-public-bind"),
            "/checkListener",
        );
        let missing = document().replace("checkListener: 10.0.0.5:8121\n", "");
        found(&missing, "config.missing-key", "");
    }

    #[test]
    fn a_prefix_must_be_a_clean_path_prefix() {
        for bad in [
            "api/registry/",
            "/api//registry/",
            "/api//registry",
            "/api/..",
            "/api/.",
            "/api/./registry/",
            "/api/../registry/",
            "/api/%2e/",
            "/api/a%2Fb/",
            "/api/a%25/",
            "/api\\registry/",
            "/api/a?b=1/",
            "/api/a#b/",
            "",
        ] {
            let text = document().replace("prefix: /api/registry/", &format!("prefix: '{bad}'"));
            refused(&text, &code("invalid-prefix"), "/modules/0/prefix");
            let text = document().replace("prefix: /apply/", &format!("prefix: '{bad}'"));
            refused(&text, &code("invalid-prefix"), "/pages/0/prefix");
        }
        for fine in ["/api/.hidden/", "/api/v1.2/", "/api/registry", "/api/v1.2"] {
            let text = document().replace("/api/registry/", fine);
            assert_eq!(findings_of(&text), []);
        }
    }

    #[test]
    fn a_prefix_under_the_session_routes_is_refused() {
        for bad in ["/session/", "/session/x/", "/", "/session", "/session/x"] {
            refused(
                &document().replace("/api/registry/", bad),
                &code("prefix-under-session"),
                "/modules/0/prefix",
            );
            refused(
                &document().replace("/apply/", bad),
                &code("prefix-under-session"),
                "/pages/0/prefix",
            );
        }
        for fine in ["/sessions/", "/sessions", "/sess"] {
            assert_eq!(findings_of(&document().replace("/apply/", fine)), []);
        }
    }

    #[test]
    fn a_namespaced_development_preview_accepts_an_https_browser_origin() {
        let text = development().replace("http://127.0.0.1:8120", "https://preview.example.test");
        let text = format!("{text}\ncookieNamespace: \"00000000000040008000000000000123\"\n");
        assert_eq!(findings_of(&text), []);
        let (_directory, path) = written(&text);
        let config = RuntimeConfig::load(&path, TEST_DEVELOPMENT).unwrap().config;
        for kind in [
            crate::cookies::BrowserCookie::Session,
            crate::cookies::BrowserCookie::SignIn,
        ] {
            let cookie = kind.set(&config, "opaque", 60);
            let cookie = cookie.to_str().unwrap();
            assert!(cookie.ends_with("; HttpOnly; SameSite=Lax; Secure"));
            assert!(!cookie.contains("Domain="));
        }
    }

    #[test]
    fn a_namespaced_development_preview_refuses_non_loopback_http() {
        let text = development().replace("http://127.0.0.1:8120", "http://preview.example.test");
        let text = format!("{text}\ncookieNamespace: \"00000000000040008000000000000123\"\n");
        found(
            &text,
            &code("development-origin-not-loopback"),
            "/publicOrigin",
        );
    }

    #[test]
    fn development_loopback_needs_a_loopback_public_origin() {
        found(
            &development().replace("http://127.0.0.1:8120", "https://app.example"),
            &code("development-origin-not-loopback"),
            "/publicOrigin",
        );
        for loopback in [
            "http://127.0.0.1:8120",
            "http://127.0.0.1",
            "http://[::1]:8120",
            "http://localhost:8120",
        ] {
            let text = development().replace("http://127.0.0.1:8120", loopback);
            assert_eq!(findings_of(&text), [], "{loopback}");
        }
        for elsewhere in ["http://10.0.0.5:8120", "http://app.example"] {
            found(
                &development().replace("http://127.0.0.1:8120", elsewhere),
                &code("development-origin-not-loopback"),
                "/publicOrigin",
            );
        }
    }

    #[test]
    fn the_public_origin_must_be_written_as_a_browser_sends_it() {
        for spelling in [
            "https://app.example:443",
            "https://App.example",
            "HTTPS://app.example",
            "https://app.example/",
        ] {
            let text = document().replace(
                "publicOrigin: https://app.example",
                &format!("publicOrigin: {spelling}"),
            );
            refused(&text, &code("public-origin-not-canonical"), "/publicOrigin");
            let (_directory, path) = written(&text);
            let message = check_runtime(&path, true, TEST_PRODUCTION).diagnostics[0]
                .message
                .clone();
            assert!(message.contains("https://app.example"), "{message}");
        }
        for canonical in ["https://app.example", "https://app.example:8443"] {
            let text = document().replace(
                "publicOrigin: https://app.example",
                &format!("publicOrigin: {canonical}"),
            );
            assert_eq!(findings_of(&text), [], "{canonical}");
        }
    }

    fn with_issuer_timeout(text: &str, milliseconds: u32) -> String {
        text.replace(
            "  jwks: https://id.example/oauth2/jwks\n",
            &format!(
                "  jwks: https://id.example/oauth2/jwks\n  attemptTimeoutMilliseconds: {milliseconds}\n"
            ),
        )
    }

    #[test]
    fn the_issuer_timeout_is_bounded_and_below_the_gateways_check_timeout() {
        let config = load(&document()).expect("valid document");
        assert_eq!(config.issuer.timeout_milliseconds.get(), 2000);
        // Without a gateway block the check timeout is the default, 3000.
        refused(
            &with_issuer_timeout(&document(), 3000),
            &code("issuer-timeout-not-below-check-timeout"),
            "/issuer/attemptTimeoutMilliseconds",
        );
        load(&with_issuer_timeout(&document(), 2999)).expect("below the default check timeout");
        for bad in [99, 10_001] {
            refused(
                &with_issuer_timeout(&document(), bad),
                "config.out-of-range",
                "/issuer/attemptTimeoutMilliseconds",
            );
        }
        let fixture = include_str!("../tests/gateway/runtime.yaml");
        let gateway = |check: u32, issuer: u32| {
            with_issuer_timeout(
                &fixture.replace(
                    "gateway:\n",
                    &format!("gateway:\n  checkTimeoutMilliseconds: {check}\n"),
                ),
                issuer,
            )
        };
        found(
            &gateway(1500, 2000),
            &code("issuer-timeout-not-below-check-timeout"),
            "/issuer/attemptTimeoutMilliseconds",
        );
        found(
            &gateway(1500, 1500),
            &code("issuer-timeout-not-below-check-timeout"),
            "/issuer/attemptTimeoutMilliseconds",
        );
        assert_eq!(findings_of(&gateway(1500, 1499)), []);
    }

    #[test]
    fn the_idle_lifetime_has_a_default_and_stays_within_the_absolute_lifetime() {
        let config = load(&document()).expect("valid document");
        assert_eq!(config.session.idle_lifetime_seconds(), 1800);
        let short = with_session(&document(), "  absoluteLifetimeSeconds: 600\n");
        assert_eq!(
            load(&short).expect("valid").session.idle_lifetime_seconds(),
            600
        );
        let explicit = with_session(&document(), "  idleLifetimeSeconds: 900\n");
        assert_eq!(
            load(&explicit)
                .expect("valid")
                .session
                .idle_lifetime_seconds(),
            900
        );
        refused(
            &with_session(&document(), "  idleLifetimeSeconds: 299\n"),
            "config.out-of-range",
            "/session/idleLifetimeSeconds",
        );
        refused(
            &with_session(
                &document(),
                "  absoluteLifetimeSeconds: 3600\n  idleLifetimeSeconds: 7200\n",
            ),
            &code("idle-lifetime-exceeds-absolute"),
            "/session/idleLifetimeSeconds",
        );
    }

    #[test]
    fn an_unspecified_check_listener_in_a_container_network_is_a_warning() {
        let text = document()
            .replace("bind: 10.0.0.5:8120", "bind: 0.0.0.0:8120")
            .replace(
                "  tlsTermination: operator-controlled-upstream\n",
                "  tlsTermination: operator-controlled-upstream\n  networkExposure: container-private\n",
            )
            .replace(
                "checkListener: 10.0.0.5:8121",
                "checkListener: 0.0.0.0:8121",
            );
        let (_directory, path) = written(&text);
        let check = check_runtime(&path, true, TEST_PRODUCTION);
        assert_eq!(check.diagnostics.len(), 1, "{:?}", check.diagnostics);
        let warning = &check.diagnostics[0];
        assert_eq!(warning.severity, registry_platform_yaml::Severity::Warning);
        assert_eq!(warning.code, code("check-listener-unspecified"));
        assert_eq!(warning.path, "/checkListener");
        load(&text).expect("a warning does not refuse the file");
        // A specific private address raises nothing.
        assert_eq!(
            findings_of(&text.replace(
                "checkListener: 0.0.0.0:8121",
                "checkListener: 10.0.0.5:8121"
            )),
            []
        );
    }

    #[test]
    fn public_mode_pages_require_exactly_one_mode() {
        let public = document().replace(
            "  - prefix: /staff/\n",
            "  - prefix: /directory/\n    public: true\n  - prefix: /staff/\n",
        );
        let config = load(&public).expect("a public page may sit beside signed pages");
        assert!(matches!(config.route("/directory/"), Some(Route::Page(_))));
        for mode in [
            "",
            "    public: false\n",
            "    public: true\n    signIn: citizen\n",
        ] {
            let invalid = public.replace("    public: true\n", mode);
            refused(&invalid, &code("page-mode"), "/pages/1");
        }
    }

    #[test]
    fn two_equal_prefixes_are_refused_across_modules_and_pages() {
        refused(
            &document().replace("/api/documents/", "/api/registry/"),
            &code("duplicate-prefix"),
            "/modules/1/prefix",
        );
        refused(
            &document().replace("/apply/", "/api/casework/"),
            &code("duplicate-prefix"),
            "/pages/0/prefix",
        );
        refused(
            &document().replace("/staff/", "/apply/"),
            &code("duplicate-prefix"),
            "/pages/1/prefix",
        );
    }

    #[test]
    fn two_page_prefixes_with_the_same_gateway_name_are_refused_at_load() {
        let text = document()
            .replace("prefix: /apply/", "prefix: /a/b/")
            .replace("prefix: /staff/", "prefix: /a-b/");
        refused(&text, &code("route-name-collision"), "/pages/1/prefix");
        let error = load(&text).expect_err("colliding page route names are refused");
        assert_eq!(error.diagnostics.len(), 1);
        let finding = &error.diagnostics[0];
        assert_eq!(finding.code, code("route-name-collision"));
        assert_eq!(finding.path, "/pages/1/prefix");
        assert!(
            finding.message.contains("/a/b/") && finding.message.contains("/a-b/"),
            "{}",
            finding.message
        );
    }

    #[test]
    fn a_hashed_asset_prefix_sits_strictly_below_its_page() {
        let fixture = include_str!("../tests/gateway/runtime.yaml");
        let page = "  - prefix: /apply/\n    signIn: citizen\n";
        let declare = |assets: &str| {
            fixture.replacen(page, &format!("{page}    hashedAssetPrefix: {assets}\n"), 1)
        };
        assert_eq!(findings_of(&declare("/apply/assets/")), []);
        assert_eq!(findings_of(&declare("/apply/static/js/")), []);
        // The page itself, a parent, a sibling, another page's path, a path
        // without its closing / and one the service would not accept.
        for assets in [
            "/apply/",
            "/",
            "/applyx/",
            "/staff/assets/",
            "/apply/assets",
            "/apply/../staff/",
        ] {
            refused(
                &declare(assets),
                &code("hashed-assets-outside-page"),
                "/pages/0/hashedAssetPrefix",
            );
        }
        // An exact page serves only /, so nothing sits below it.
        refused(
            &fixture.replacen(
                page,
                "  - prefix: /\n    match: exact\n    signIn: citizen\n    hashedAssetPrefix: /assets/\n",
                1,
            ),
            &code("hashed-assets-outside-page"),
            "/pages/0/hashedAssetPrefix",
        );
    }

    /// The asset route forwards to the page's host, so every path it takes
    /// must be one the check resolves to the page: otherwise a module call
    /// and its product token, or another page's paths, would reach this
    /// page's host.
    #[test]
    fn a_hashed_asset_prefix_takes_no_path_another_route_owns() {
        let fixture = include_str!("../tests/gateway/runtime.yaml");
        let page = "  - prefix: /apply/\n    signIn: citizen\n";
        let wide = |assets: &str| {
            fixture.replacen(
                page,
                &format!(
                    "  - prefix: /api/\n    signIn: citizen\n    hashedAssetPrefix: {assets}\n"
                ),
                1,
            )
        };
        assert_eq!(findings_of(&wide("/api/assets/")), []);
        for assets in [
            // At or below a module, whose calls carry a product token.
            "/api/registry/",
            "/api/registry/v1/",
            "/api/extension/renew/",
            // Session's own namespaces.
            "/api/functions/",
            "/api/functions/find/",
            "/api/machine/",
            "/api/webhooks/functions/",
        ] {
            refused(
                &wide(assets),
                &code("hashed-assets-take-another-route"),
                "/pages/0/hashedAssetPrefix",
            );
        }
        // At or below another page, which may admit another sign-in kind.
        let nested = fixture
            .replacen(
                page,
                &format!("{page}    hashedAssetPrefix: /apply/staff/js/\n"),
                1,
            )
            .replacen("  - prefix: /staff/\n", "  - prefix: /apply/staff/\n", 1);
        refused(
            &nested,
            &code("hashed-assets-take-another-route"),
            "/pages/0/hashedAssetPrefix",
        );
        // A route below the asset prefix keeps its own paths, as it would
        // below the page: its longer prefix wins in the gateway and the check.
        assert_eq!(
            findings_of(
                &fixture
                    .replacen(
                        page,
                        &format!("{page}    hashedAssetPrefix: /apply/static/\n"),
                        1,
                    )
                    .replacen(
                        "  - prefix: /staff/\n",
                        "  - prefix: /apply/static/staff/\n",
                        1
                    )
            ),
            []
        );
        // Two asset routes whose names would be the same.
        let colliding = fixture
            .replacen(
                page,
                &format!("{page}    hashedAssetPrefix: /apply/a-b/\n"),
                1,
            )
            .replacen(
                "  - prefix: /staff/\n    signIn: staff\n",
                "  - prefix: /apply/a/\n    signIn: staff\n    hashedAssetPrefix: /apply/a/b/\n",
                1,
            );
        refused(
            &colliding,
            &code("route-name-collision"),
            "/pages/1/hashedAssetPrefix",
        );
    }

    #[test]
    fn a_prefix_and_its_rewrite_that_disagree_on_the_closing_slash_are_refused() {
        let fixture = include_str!("../tests/gateway/runtime.yaml");
        // A bare prefix with a rewrite that ends in `/` turns /a/b/x into //x.
        refused(
            &fixture.replace(
                "prefixRewrite: /functions/v1/renew\n",
                "prefixRewrite: /functions/v1/renew/\n",
            ),
            &code("prefix-rewrite-slash-mismatch"),
            "/modules/3/upstream/prefixRewrite",
        );
        // A prefix that ends in `/` with a bare rewrite turns /a/b/x into /a/bx.
        refused(
            &fixture.replace(
                "prefixRewrite: /functions/v1/\n",
                "prefixRewrite: /functions/v1\n",
            ),
            &code("prefix-rewrite-slash-mismatch"),
            "/modules/2/upstream/prefixRewrite",
        );
        refused(
            &fixture.replacen(
                "      cluster: pages\n",
                "      cluster: pages\n      prefixRewrite: /app\n",
                1,
            ),
            &code("prefix-rewrite-slash-mismatch"),
            "/pages/0/upstream/prefixRewrite",
        );
    }

    #[test]
    fn a_prefix_and_its_rewrite_that_agree_on_the_closing_slash_are_accepted() {
        let fixture = include_str!("../tests/gateway/runtime.yaml");
        assert_eq!(findings_of(fixture), []);
        for (from, to) in [
            ("prefixRewrite: /functions/v1/\n", "prefixRewrite: /v2/\n"),
            (
                "prefixRewrite: /functions/v1/renew\n",
                "prefixRewrite: /v2/renew\n",
            ),
            (
                "      cluster: pages\n",
                "      cluster: pages\n      prefixRewrite: /app/\n",
            ),
        ] {
            let text = fixture.replacen(from, to, 1);
            assert_ne!(text.as_str(), fixture, "{to}");
            assert_eq!(findings_of(&text), [], "{to}");
        }
    }

    #[test]
    fn a_rewrite_to_the_root_needs_a_prefix_that_ends_with_a_slash() {
        let fixture = include_str!("../tests/gateway/runtime.yaml");
        assert_eq!(
            findings_of(&fixture.replace("prefixRewrite: /functions/v1/\n", "prefixRewrite: /\n")),
            []
        );
        // /api/extension/renew/x would become //x.
        refused(
            &fixture.replace("prefixRewrite: /functions/v1/renew\n", "prefixRewrite: /\n"),
            &code("prefix-rewrite-slash-mismatch"),
            "/modules/3/upstream/prefixRewrite",
        );
    }

    #[test]
    fn a_prefix_and_the_same_path_with_a_slash_are_refused_as_one_prefix() {
        refused(
            &document().replace("/api/documents/", "/api/registry"),
            &code("duplicate-prefix"),
            "/modules/1/prefix",
        );
        refused(
            &document().replace("/apply/", "/api/casework"),
            &code("duplicate-prefix"),
            "/pages/0/prefix",
        );
        assert_eq!(
            findings_of(&document().replace("/api/documents/", "/api/registry/documents")),
            []
        );
    }

    #[test]
    fn two_modules_cannot_share_an_id() {
        for prefix in ["/api/registry/", "/api/documents/"] {
            let text = document().replace(
                "id: documents\n    product: documents\n    prefix: /api/documents/",
                &format!("id: breg\n    product: documents\n    prefix: {prefix}"),
            );
            refused(&text, "config.duplicate-id", "/modules/1/id");
        }
    }

    #[test]
    fn the_person_audience_must_be_declared_to_be_used() {
        let text = document().replace("personAudience: https://api.example/person\n", "");
        let found = findings_of(&text);
        assert_eq!(
            found,
            [
                (
                    code("person-audience-missing"),
                    "/modules/0/audience".to_owned()
                ),
                (
                    code("person-audience-missing"),
                    "/modules/1/audience".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn the_person_audience_and_module_audiences_are_resource_uris() {
        for bad in [
            "registry",
            "https://x.example/#frag",
            "https://user@x.example/",
        ] {
            refused(
                &document().replace(
                    "personAudience: https://api.example/person",
                    &format!("personAudience: '{bad}'"),
                ),
                "config.invalid-value",
                "/personAudience",
            );
            refused(
                &document().replace(
                    "audience: https://casework.example/api",
                    &format!("audience: '{bad}'"),
                ),
                "config.invalid-value",
                "/modules/2/audience",
            );
        }
    }

    #[test]
    fn a_kind_named_but_not_declared_is_refused() {
        refused(
            &document().replace("signIns: [staff]", "signIns: [staff, ghost]"),
            &code("undeclared-sign-in-kind"),
            "/modules/2/signIns/1",
        );
        refused(
            &document().replace("signIn: citizen", "signIn: ghost"),
            &code("undeclared-sign-in-kind"),
            "/pages/0/signIn",
        );
    }

    #[test]
    fn a_kind_that_reaches_nothing_is_refused() {
        let text = document()
            .replace(
                "audience: person\n",
                "audience: person\n    signIns: [citizen, staff]\n",
            )
            .replace(
                "\nsession:\n",
                "\n  orphan:\n    clientId: orphan-app\n    clientSecretRef: secret:file/orphan-secret\n    \
                 scopes: []\nsession:\n",
            );
        refused(&text, &code("unreachable-sign-in-kind"), "/signIns/orphan");
        let restricted = text.replacen(
            "signIns: [citizen, staff]",
            "signIns: [citizen, staff, orphan]\n    directBrowserAccess: false",
            1,
        );
        refused(
            &restricted,
            &code("unreachable-sign-in-kind"),
            "/signIns/orphan",
        );
        // A page of its own kind is enough to reach.
        let reached = text.replace(
            "  - prefix: /staff/\n    signIn: staff\n",
            "  - prefix: /staff/\n    signIn: staff\n  - prefix: /orphans/\n    signIn: orphan\n",
        );
        assert_eq!(findings_of(&reached), []);
    }

    #[test]
    fn more_than_four_audiences_in_one_kind_are_refused() {
        let extra = |count: usize| {
            let modules: String = (0..count)
                .map(|index| {
                    format!(
                        "  - id: extra{index}\n    prefix: /api/extra{index}/\n    audience: \
                         https://extra{index}.example/api\n"
                    )
                })
                .collect();
            document().replace("pages:\n", &format!("{modules}pages:\n"))
        };
        // Citizen: person plus three is four. Staff: person, casework and three is five.
        refused(&extra(3), &code("too-many-audiences"), "/signIns/staff");
        // Staff at four audiences: person, casework and two others.
        assert_eq!(findings_of(&extra(2)), []);
        found(&extra(4), &code("too-many-audiences"), "/signIns/citizen");
        found(&extra(4), &code("too-many-audiences"), "/signIns/staff");
    }

    #[test]
    fn audience_sets_follow_the_modules_a_kind_may_call() {
        let config = load(&document()).expect("valid document");
        assert_eq!(
            config.audience_set("citizen"),
            ["https://api.example/person"]
        );
        assert_eq!(
            config.audience_set("staff"),
            ["https://api.example/person", "https://casework.example/api"]
        );
        assert!(config.audience_set("ghost").is_empty());
    }

    #[test]
    fn the_person_audience_is_first_even_when_a_module_of_another_audience_comes_first() {
        let text = document().replace(
            "modules:\n  - id: breg\n    product: breg\n    prefix: /api/registry/\n    audience: person\n",
            "modules:\n  - id: other\n    prefix: /api/other/\n    audience: https://other.example/api\n  - \
             id: breg\n    product: breg\n    prefix: /api/registry/\n    audience: person\n",
        );
        let config = load(&text).expect("valid document");
        assert_eq!(
            config.audience_set("staff"),
            [
                "https://api.example/person",
                "https://other.example/api",
                "https://casework.example/api"
            ]
        );
    }

    #[test]
    fn moving_a_module_out_of_the_person_audience_adds_it_to_every_kind_that_calls_it() {
        let text = document().replace(
            "    prefix: /api/documents/\n    audience: person\n",
            "    prefix: /api/documents/\n    audience: https://documents.example/api\n",
        );
        let config = load(&text).expect("valid document");
        assert_eq!(
            config.audience_set("citizen"),
            [
                "https://api.example/person",
                "https://documents.example/api"
            ]
        );
        assert_eq!(
            config.audience_set("staff"),
            [
                "https://api.example/person",
                "https://documents.example/api",
                "https://casework.example/api"
            ]
        );
    }

    #[test]
    fn a_kind_that_reaches_only_its_own_audiences_has_no_person_audience() {
        let text = document()
            .replace(
                "    prefix: /api/registry/\n    audience: person\n",
                "    prefix: /api/registry/\n    audience: person\n    signIns: [citizen]\n",
            )
            .replace(
                "    prefix: /api/documents/\n    audience: person\n",
                "    prefix: /api/documents/\n    audience: person\n    signIns: [citizen]\n",
            );
        let config = load(&text).expect("valid document");
        assert_eq!(
            config.audience_set("staff"),
            ["https://casework.example/api"]
        );
    }

    #[test]
    fn routes_take_the_longest_prefix_across_modules_and_pages() {
        let text = document().replace(
            "pages:\n",
            "pages:\n  - prefix: /api/casework/docs/\n    signIn: staff\n",
        );
        let config = load(&text).expect("valid document");
        let module = |path: &str| match config.route(path) {
            Some(Route::Module(module)) => module.id.as_str().to_owned(),
            other => panic!("{path}: {other:?}"),
        };
        assert_eq!(module("/api/registry/records/1"), "breg");
        assert_eq!(module("/api/casework/tasks"), "casework");
        assert!(matches!(
            config.route("/api/casework/docs/a.html"),
            Some(Route::Page(page)) if page.admits("staff")
        ));
        assert!(matches!(config.route("/apply/form"), Some(Route::Page(_))));
        assert!(config.route("/api/registry").is_none());
        assert!(config.route("/api/unknown/").is_none());
        assert!(config.route("/session/sign-in").is_none());
    }

    #[test]
    fn a_prefix_without_a_slash_holds_its_path_and_the_paths_below_it() {
        let text = document()
            .replace("/api/documents/", "/api/extension/renew")
            .replace("/apply/", "/api/extension/renew/form");
        let config = load(&text).expect("valid document");
        let module = |path: &str| match config.route(path) {
            Some(Route::Module(module)) => module.id.as_str().to_owned(),
            other => panic!("{path}: {other:?}"),
        };
        assert_eq!(module("/api/extension/renew"), "documents");
        assert_eq!(module("/api/extension/renew/"), "documents");
        assert_eq!(module("/api/extension/renew/x"), "documents");
        assert!(matches!(
            config.route("/api/extension/renew/form"),
            Some(Route::Page(_))
        ));
        assert!(matches!(
            config.route("/api/extension/renew/form/step"),
            Some(Route::Page(_))
        ));
        assert_eq!(module("/api/extension/renew/formal"), "documents");
        assert!(config.route("/api/extension/renewal").is_none());
        assert!(config.route("/api/extension/rene").is_none());
        assert!(config.route("/api/extension/").is_none());
        assert_eq!(module("/api/registry/x"), "breg");
        assert!(config.route("/api/registry").is_none());
        assert!(config.route("/api/registryx/").is_none());
    }

    #[test]
    fn who_am_i_claims_are_a_closed_list_without_token_claims() {
        let with = |claims: &str| format!("{}me:\n  claims: {claims}\n", document());
        assert_eq!(
            load(&with("[sub, preferred_username]"))
                .expect("claims")
                .who_am_i
                .claim_names(),
            ["sub", "preferred_username"]
        );
        assert!(load(&with("[]"))
            .expect("none")
            .who_am_i
            .claim_names()
            .is_empty());
        for token_claim in [
            "at_hash",
            "nonce",
            "iss",
            "aud",
            "exp",
            "c_hash",
            "sid",
            "s_hash",
            "scope",
            "client_id",
            "registry_approver",
            "registry_grant_id",
            "identity",
        ] {
            refused(
                &with(&format!("[sub, {token_claim}]")),
                &code("token-claim"),
                "/me/claims/1",
            );
        }
        refused(&with("[sub, sub]"), "config.duplicate-item", "/me/claims/1");
        refused(&with("['a b']"), "config.invalid-value", "/me/claims/0");
    }

    #[test]
    fn scopes_are_unique_bounded_and_exclude_openid() {
        let scopes =
            |list: &str| document().replace("scopes: [registry:read]", &format!("scopes: {list}"));
        load(&scopes("[]")).expect("a kind may request no further scope");
        let seventeen = (0..17)
            .map(|index| format!("s{index}"))
            .collect::<Vec<_>>()
            .join(", ");
        refused(
            &scopes(&format!("[{seventeen}]")),
            "config.invalid-length",
            "/signIns/citizen/scopes",
        );
        refused(
            &scopes("[a, a]"),
            "config.duplicate-item",
            "/signIns/citizen/scopes/1",
        );
        refused(
            &scopes("[\"a b\"]"),
            "config.invalid-value",
            "/signIns/citizen/scopes/0",
        );
        refused(
            &scopes("[a, openid]"),
            &code("openid-scope"),
            "/signIns/citizen/scopes/1",
        );
    }

    #[test]
    fn product_token_scope_maps_name_the_unexpected_and_missing_audiences() {
        let external = external_sign_in(&document(), "staff", "https://staff-identity.example");
        let text = external.replace(
            "      scopes: []",
            "      scopes:\n        https://api.example/person: []\n        https://unknown.example/api: []",
        );
        let pointer = "/signIns/staff/productTokens/scopes";
        let deferred_provider = text.replace(
            "token: https://staff-identity.example/token",
            "token: ${SESSION_TEST_UNSET_TOKEN}",
        );
        assert_ne!(text, deferred_provider);
        for text in [text, deferred_provider] {
            let (_directory, path) = written(&text);
            let findings = check_runtime(&path, false, TEST_DEVELOPMENT).diagnostics;
            for (code, audience) in [
                (
                    "unknown-product-scope-audience",
                    "https://unknown.example/api",
                ),
                (
                    "missing-product-scope-audience",
                    "https://casework.example/api",
                ),
            ] {
                assert!(
                    findings.iter().any(|finding| {
                        finding.code == self::code(code)
                            && finding.path == pointer
                            && finding.message.contains(audience)
                            && finding
                                .source
                                .as_ref()
                                .is_some_and(|source| source.line.is_some())
                    }),
                    "{findings:?}"
                );
            }
        }
    }

    #[test]
    fn product_token_scope_map_errors_keep_the_scope_item_position() {
        let external = external_sign_in(&document(), "staff", "https://staff-identity.example");
        refused(
            &external.replace(
                "      scopes: []",
                "      scopes:\n        https://api.example/person: [first, \"not a scope\"]\n        https://casework.example/api: []",
            ),
            "config.invalid-value",
            "/signIns/staff/productTokens/scopes/https:~1~1api.example~1person/1",
        );
    }

    #[test]
    fn external_sign_in_requires_a_distinct_provider_and_dedicated_exchange_key() {
        let provider = "    identityProvider:\n      id: https://identity.example\n      authorization: https://identity.example/authorize\n      token: https://identity.example/token\n      jwks: https://identity.example/jwks\n";
        let exchange = "    productTokens:\n      clientId: portal-exchange\n      signingKeyRef: secret:file/exchange-key\n      scopes: []\n";
        let external = |provider: &str, exchange: &str| {
            document().replace(
                "    scopes: [registry:read]\n",
                &format!("    scopes: []\n{provider}{exchange}"),
            ) + CALL_CONTEXT_BLOCK
        };
        assert!(load(&external(provider, exchange)).is_ok());
        refused(
            &external(provider, exchange).replace(
                "    audience: person\n",
                "    audience: person\n    signIns: [staff]\n",
            ),
            &code("external-sign-in-without-audience"),
            "/signIns/citizen",
        );
        refused(
            &external(provider, ""),
            &code("external-sign-in-pair"),
            "/signIns/citizen/productTokens",
        );
        refused(
            &external("", exchange),
            &code("external-sign-in-pair"),
            "/signIns/citizen/identityProvider",
        );
        refused(
            &external(
                &provider.replace("id: https://identity.example", "id: https://id.example"),
                exchange,
            ),
            &code("reused-identity-provider"),
            "/signIns/citizen/identityProvider/id",
        );
        refused(
            &external(
                &provider.replace(
                    "https://identity.example/token",
                    "http://identity.example/token",
                ),
                exchange,
            ),
            &code("plain-http-endpoint"),
            "/signIns/citizen/identityProvider/token",
        );
        assert!(load(&external(
            &provider.replace("      jwks: https://identity.example/jwks\n", ""),
            exchange
        ))
        .is_err());
        let duplicate = external(provider, exchange).replace(
            "    scopes: [registry:read, casework:work]\n",
            &format!(
                "    scopes: []\n{provider}{}",
                exchange
                    .replace("portal-exchange", "staff-exchange")
                    .replace("exchange-key", "staff-key")
            ),
        );
        refused(
            &duplicate,
            &code("reused-identity-provider"),
            "/signIns/staff/identityProvider/id",
        );
        refused(
            &external(
                provider,
                &exchange.replace("secret:file/exchange-key", "secret:env/EXCHANGE_KEY"),
            ),
            &code("sign-in-key-file-required"),
            "/signIns/citizen/productTokens/signingKeyRef",
        );
        let reused = external_sign_in(
            &external(provider, exchange),
            "staff",
            "https://staff-identity.example",
        )
        .replace(
            "clientSecretRef: secret:file/staff-secret",
            "clientSigningKeyRef: secret:file/exchange-key",
        );
        refused(
            &reused,
            &code("reused-sign-in-key-reference"),
            "/signIns/staff/clientSigningKeyRef",
        );
    }

    #[test]
    fn sign_in_kinds_are_local_identifiers() {
        refused(
            &document().replace("  citizen:\n", "  Citizen:\n"),
            "config.invalid-value",
            "/signIns/Citizen",
        );
    }

    #[test]
    fn stdout_refuses_file_only_audit_settings() {
        refused(
            &document().replace(
                "  path: /var/lib/session/audit.jsonl\n  retentionDays: 90\n",
                "  path: /var/lib/session/audit.jsonl\n  destination: stdout\n",
            ),
            &code("file-only-audit-member"),
            "/audit/path",
        );
    }

    #[test]
    fn public_pages_projection_matches_runtime_route_resolution() {
        use registry_platform_config::session_functions::{SessionView, SESSION_RUNTIME_FORMAT};
        use registry_platform_yaml::{Expect, Reader};

        let base = document();
        let yaml = base
            .replace(
                "modules:\n  - id: breg\n    product: breg\n    prefix: /api/registry/\n    audience: person\n",
                "modules:\n  - id: breg\n    product: breg\n    prefix: /api/registry/\n    audience: person\n  - id: portal-api\n    product: breg\n    prefix: /portal/api/\n    audience: person\n  - id: pub-api\n    product: breg\n    prefix: /pub/api\n    audience: person\n",
            )
            .replace(
                "pages:\n  - prefix: /apply/\n    signIn: citizen\n",
                "pages:\n  - prefix: /\n    match: exact\n    public: true\n  - prefix: /apply/\n    signIn: citizen\n    hashedAssetPrefix: /apply/assets/\n  - prefix: /apply/public/\n    public: true\n  - prefix: /portal/\n    public: true\n  - prefix: /portal/staff/\n    signIn: citizen\n  - prefix: /portal/staff/help/\n    public: true\n  - prefix: /portal/docs/\n    public: true\n  - prefix: /pub\n    public: true\n  - prefix: /pub/staff\n    signIn: citizen\n  - prefix: /public-only/\n    signIn: citizen\n",
            );
        assert!(yaml.contains("portal-api") && yaml.contains("/portal/staff/help/"));
        assert!(yaml.contains("hashedAssetPrefix: /apply/assets/"));
        let config = load(&yaml).expect("valid Session RuntimeConfig");
        let view: SessionView = Reader::new("session.yaml")
            .read(yaml.as_bytes(), &Expect::one(&SESSION_RUNTIME_FORMAT))
            .expect("valid SessionView")
            .decode()
            .expect("decodes SessionView");
        let public_pages = view.public_pages();
        assert_eq!(public_pages.len(), 6);

        let probes = [
            "/",
            "/index.html",
            "/apply/",
            "/apply/form",
            "/apply/assets/app-0123abcd.js",
            "/apply/public/",
            "/apply/public/search",
            "/portal/",
            "/portal/index.html",
            "/portal/api/",
            "/portal/api/records",
            "/portal/staff/",
            "/portal/staff/dashboard",
            "/portal/staff/help/",
            "/portal/staff/help/faq",
            "/portal/docs/",
            "/portal/docs/guide",
            "/pub",
            "/pub/",
            "/pub/index.html",
            "/pub/api",
            "/pub/api/v1",
            "/pub/staff",
            "/pub/staff/view",
            "/public-only/",
            "/public-only/page",
            "/api/registry/records",
        ];

        let mut public_hits = 0usize;
        let mut non_public_hits = 0usize;
        for path in probes {
            let runtime_public =
                matches!(config.route(path), Some(Route::Page(page)) if page.public);
            if runtime_public {
                public_hits += 1;
            } else {
                non_public_hits += 1;
            }
            // Resolve longest matching public page and longest matching shadow
            // reported in publicPages[], matching the documented consumer rule.
            let best_public = public_pages
                .iter()
                .filter(|page| page.match_mode.holds(&page.prefix, path))
                .max_by_key(|page| page.prefix.len());
            let best_shadow = public_pages
                .iter()
                .flat_map(|page| page.shadowed_by.iter())
                .filter(|shadow| prefix_holds(shadow.prefix(), path))
                .max_by_key(|shadow| shadow.prefix().len());
            let projected_public = match (best_public, best_shadow) {
                (Some(page), Some(shadow)) => page.prefix.len() > shadow.prefix().len(),
                (Some(_), None) => true,
                (None, _) => false,
            };
            assert_eq!(
                projected_public, runtime_public,
                "mismatch on {path}: runtime_public={runtime_public}, best_public={best_public:?}, best_shadow={best_shadow:?}"
            );
        }
        assert!(public_hits > 0 && non_public_hits > 0);
    }

    pub(crate) fn flow_pages() -> String {
        format!("{}{CALL_CONTEXT_BLOCK}", document().replace(
            "pages:\n",
            "  - id: flow\n    product: flow\n    prefix: /api/flow/\n    audience: urn:example:flow\n    signIns: [citizen, staff]\n    pageCalls:\n      clientId: flow-pages\n      signingKeyRef: secret:file/flow-pages-key\n      scopes: [flow:start, flow:read-own, flow:read-result]\npages:\n",
        ))
    }

    pub(crate) fn officer_pages() -> String {
        let pages = flow_pages().replace(
            "scopes: [registry:read",
            "scopes: [flow:role:officer, registry:read",
        );
        format!("{pages}personRoles:\n  officer: {{audience: urn:example:flow, scope: flow:role:officer}}\n")
    }

    #[test]
    fn only_a_local_sign_in_with_flow_roles_requests_a_person_token_at_flow() {
        let pages = load(&flow_pages()).expect("open to anyone who signs in");
        let roles = load(&officer_pages()).expect("one named role");
        let outside = load(&external_sign_in(
            &officer_pages(),
            "citizen",
            "https://outside.example",
        ))
        .expect("an outside provider proves no roles");
        for kind in ["staff", "citizen"] {
            assert!(!pages.audience_set(kind).contains(&"urn:example:flow"));
            assert!(roles.audience_set(kind).contains(&"urn:example:flow"));
        }
        assert!(!outside
            .audience_set("citizen")
            .contains(&"urn:example:flow"));
        assert!(outside.audience_set("staff").contains(&"urn:example:flow"));
    }

    #[test]
    fn flow_page_credentials_and_the_scope_that_proves_a_role_are_dedicated() {
        let pages = officer_pages();
        for bad in [
            pages.replace(CALL_CONTEXT_BLOCK, ""),
            pages.replace("flow-pages-key", "call-context-key"),
            pages.replace("clientId: flow-pages", "clientId: staff-app"),
            pages.replace("product: flow", "product: documents"),
            format!(
                "{pages}  reviewer: {{audience: urn:example:flow, scope: flow:role:officer}}\n"
            ),
            pages.replace("scope: flow:role:officer", "scope: openid"),
        ] {
            assert!(load(&bad).is_err());
        }
    }

    pub(crate) const CALL_CONTEXT_BLOCK: &str =
        "callContext:\n  signingKeyRef: secret:file/call-context-key\n";

    pub(crate) fn with_call_context(runtime: &str, body: &str) -> String {
        format!("{runtime}callContext:\n{body}")
    }

    pub(crate) fn without_call_context(runtime: &str) -> String {
        let stripped = runtime.replace(CALL_CONTEXT_BLOCK, "");
        assert_ne!(
            stripped, runtime,
            "fixture must contain the callContext block"
        );
        stripped
    }

    pub(crate) fn offline_findings_of(text: &str) -> Vec<(String, String)> {
        let (_directory, path) = written(text);
        check_runtime(&path, false, TEST_PRODUCTION)
            .diagnostics
            .into_iter()
            .map(|diagnostic| (diagnostic.code, diagnostic.path))
            .collect()
    }

    pub(crate) fn assert_production_accepted(label: &str, text: &str) {
        assert_eq!(
            findings_of(text),
            Vec::<(String, String)>::new(),
            "{label}: dev findings"
        );
        assert_eq!(
            offline_findings_of(text),
            Vec::<(String, String)>::new(),
            "{label}: offline findings"
        );
        let (_directory, path) = written(text);
        assert!(
            RuntimeConfig::load(&path, TEST_PRODUCTION).is_ok(),
            "{label}: production load"
        );
        assert!(
            RuntimeConfig::load_without_substitution(&path, TEST_PRODUCTION).is_ok(),
            "{label}: load without substitution"
        );
    }

    pub(crate) fn assert_production_refused(
        label: &str,
        text: &str,
        expected_code: &str,
        expected_path: &str,
    ) {
        let expected = [(expected_code.to_owned(), expected_path.to_owned())];
        assert_eq!(findings_of(text), expected, "{label}: dev findings");
        assert_eq!(
            offline_findings_of(text),
            expected,
            "{label}: offline findings"
        );
        let (_directory, path) = written(text);
        assert!(
            RuntimeConfig::load(&path, TEST_PRODUCTION).is_err(),
            "{label}: production load"
        );
    }

    #[test]
    fn call_context_is_optional_without_functions() {
        assert_production_accepted("no functions and no callContext", &document());
    }

    #[test]
    fn call_context_is_allowed_without_functions() {
        let base = document();
        assert_eq!(offline_findings_of(&base), Vec::<(String, String)>::new());
        let text = with_call_context(&base, "  signingKeyRef: secret:file/call-context-key\n");
        assert_production_accepted("callContext without functions", &text);
    }

    #[test]
    fn call_context_signing_key_requires_a_file_secret_provider() {
        let base = document();
        assert_eq!(offline_findings_of(&base), Vec::<(String, String)>::new());

        let env_ref = with_call_context(&base, "  signingKeyRef: secret:env/CALL_CONTEXT_KEY\n");
        assert_production_refused(
            "env secret ref",
            &env_ref,
            &code("call-context-key-file-required"),
            "/callContext/signingKeyRef",
        );

        // The sealing key is always a file secret, so without the file
        // provider it is refused too, and the context key beside it.
        let env_only_base = base
            .replace("  file:\n    root: /run/secrets\n", "")
            .replace("secret:file/citizen-secret", "secret:env/CITIZEN_SECRET")
            .replace("secret:file/staff-secret", "secret:env/STAFF_SECRET")
            .replace(
                "secret:file/session-store-runtime-url",
                "secret:env/SESSION_STORE_RUNTIME_URL",
            )
            .replace(
                "secret:file/session-store-migration-url",
                "secret:env/SESSION_STORE_MIGRATION_URL",
            );
        let sealing_key = (
            code("undeclared-secret-provider"),
            "/session/store/sealingKeys/current/keyRef".to_owned(),
        );
        assert_eq!(
            offline_findings_of(&env_only_base),
            std::slice::from_ref(&sealing_key)
        );
        let undeclared_file = with_call_context(
            &env_only_base,
            "  signingKeyRef: secret:file/call-context-key\n",
        );
        let expected = [
            sealing_key,
            (
                code("undeclared-secret-provider"),
                "/callContext/signingKeyRef".to_owned(),
            ),
        ];
        assert_eq!(findings_of(&undeclared_file), expected);
        assert_eq!(offline_findings_of(&undeclared_file), expected);
        let (_directory, path) = written(&undeclared_file);
        assert!(RuntimeConfig::load(&path, TEST_PRODUCTION).is_err());
    }

    #[test]
    fn call_context_signing_key_refuses_reused_signer_references() {
        let product_tokens_base = without_call_context(&external_sign_in(
            &document(),
            "citizen",
            "https://identity.example",
        ));
        let sign_in_base = product_tokens_base.replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/citizen-sign-in-key",
        );
        let service_base = without_call_context(&functions_with_signing_identity());
        let preview_product_base =
            without_call_context(&super::functions::tests::development_service_keys());

        let expected = code("reused-sign-in-key-reference");
        for (label, base, reused_ref, production) in [
            (
                "service-identity",
                &service_base,
                "secret:file/service-key",
                true,
            ),
            (
                "sign-in-client",
                &sign_in_base,
                "secret:file/citizen-sign-in-key",
                true,
            ),
            (
                "product-tokens",
                &product_tokens_base,
                "secret:file/citizen-exchange-key",
                true,
            ),
            (
                "preview-product-signing",
                &preview_product_base,
                "secret:file/review-key",
                false,
            ),
        ] {
            let reused = with_call_context(base, &format!("  signingKeyRef: {reused_ref}\n"));
            assert_eq!(
                findings_of(&reused),
                [(expected.clone(), "/callContext/signingKeyRef".to_owned())],
                "{label}: dev findings for reused ref"
            );
            assert!(load(&reused).is_err(), "{label}: dev load for reused ref");
            if production {
                assert_production_refused(label, &reused, &expected, "/callContext/signingKeyRef");
            }

            let distinct = format!("{base}{CALL_CONTEXT_BLOCK}");
            assert_eq!(
                findings_of(&distinct),
                Vec::<(String, String)>::new(),
                "{label}: dedicated callContext key must pass"
            );
            assert!(
                load(&distinct).is_ok(),
                "{label}: startup load with dedicated callContext key"
            );
        }
    }

    #[test]
    fn call_context_refuses_missing_key_and_unknown_member() {
        let base = document();
        assert_eq!(offline_findings_of(&base), Vec::<(String, String)>::new());

        for (label, text, expected_code, expected_path) in [
            (
                "empty object",
                format!("{base}callContext: {{}}\n"),
                "config.missing-key",
                "/callContext",
            ),
            (
                "unknown member",
                with_call_context(
                    &base,
                    "  signingKeyRef: secret:file/call-context-key\n  extraMember: true\n",
                ),
                "config.unknown-key",
                "/callContext/extraMember",
            ),
        ] {
            assert_production_refused(label, &text, expected_code, expected_path);
        }
    }

    #[test]
    fn call_context_refuses_null_substitution_and_inline_values() {
        let base = document();
        assert_eq!(offline_findings_of(&base), Vec::<(String, String)>::new());

        for (label, text, expected_code, expected_path) in [
            (
                "null object",
                format!("{base}callContext: null\n"),
                "config.null-value",
                "/callContext",
            ),
            (
                "empty value",
                format!("{base}callContext:\n"),
                "config.null-value",
                "/callContext",
            ),
            (
                "null signingKeyRef",
                with_call_context(&base, "  signingKeyRef: null\n"),
                "config.null-value",
                "/callContext/signingKeyRef",
            ),
            (
                "env substitution in signingKeyRef",
                with_call_context(&base, "  signingKeyRef: '${SECRET_REF}'\n"),
                "config.substitution-not-allowed",
                "/callContext/signingKeyRef",
            ),
        ] {
            assert_production_refused(label, &text, expected_code, expected_path);
        }

        const CANARY: &str = "inline-call-context-canary";
        let inline = with_call_context(&base, &format!("  signingKeyRef: '{CANARY}'\n"));
        assert_production_refused(
            "inline secret value",
            &inline,
            "config.invalid-value",
            "/callContext/signingKeyRef",
        );
        let error = load(&inline).expect_err("inline secret must fail");
        assert!(!error.to_string().contains(CANARY));
    }
}
