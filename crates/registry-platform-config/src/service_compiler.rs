// SPDX-License-Identifier: Apache-2.0

//! Offline inventory and development-plan projection for authored services.

#[cfg(feature = "schema")]
use crate::service_roles::ServiceRole;
pub use crate::service_roles::{API_VERSION as SERVICE_API_VERSION, FORMAT as SERVICE_FORMAT};
use crate::{
    identity_facts::ActorKind,
    service_roles::{known_role_product, roles_from_document, ServiceRoles},
    AuthoredExpressions,
};
use registry_platform_yaml::{
    ApiVersion, BoundedU32, Decoded, Diagnostic, Digest, Document, EnvelopeRule, Expect,
    ExternalId, FormatSpec, LocalId, Reader, Related, RemovedKey, Report, Severity, Source,
    UniqueList, Url, MAXIMUM_DOCUMENT_BYTES,
};
use serde::{de::IgnoredAny, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

#[cfg(any(feature = "service-authoring", test))]
pub mod access_report;
mod deployment;

/// Version of the JSON returned by `rstack service plan`.
pub const SERVICE_PLAN_VERSION: &str = "v1alpha1";

/// The timeout of a function that declares no `limits`.
pub const DEFAULT_FUNCTION_TIMEOUT_SECONDS: u32 = 10;
const MAXIMUM_FUNCTION_TIMEOUT_SECONDS: u32 = 900;

/// The longest timeout a function with a page caller may declare.
pub const MAXIMUM_PAGE_FUNCTION_TIMEOUT_SECONDS: u32 = 60;

const DEFAULT_STREAM_IDLE_SECONDS: u32 = 30;
const DEFAULT_STREAM_MAXIMUM_SECONDS: u32 = 60;

/// The largest request body a function takes when it declares no `bodyBytes`.
pub const DEFAULT_FUNCTION_BODY_BYTES: u32 = 1_048_576;
const MAXIMUM_FUNCTION_BODY_BYTES: u32 = 8_388_608;
/// Session buffers a webhook body whole to verify it.
const MAXIMUM_WEBHOOK_BODY_BYTES: u32 = 1_048_576;

/// The calls one caller may have running at once when a function declares no
/// `concurrency.perCaller`.
pub const DEFAULT_FUNCTION_CONCURRENCY_PER_CALLER: u32 = 8;
const MAXIMUM_FUNCTION_CONCURRENCY_PER_CALLER: u32 = 64;

/// The calls a function may have running at once when it declares no
/// `concurrency.total`.
pub const DEFAULT_FUNCTION_CONCURRENCY_TOTAL: u32 = 32;
const MAXIMUM_FUNCTION_CONCURRENCY_TOTAL: u32 = 256;

#[cfg(feature = "schema")]
const HOST_NAME_PATTERN: &str =
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$";

pub(crate) const DEV_FORMAT: FormatSpec = FormatSpec {
    kind: "RStackDev",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/rstack/dev/v1alpha1",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[
        RemovedKey {
            pointer: "/products/scheduling",
            replacement: "Use products.booking and the booking.yaml project file.",
        },
        RemovedKey {
            pointer: "/products/messaging",
            replacement: "Use products.notifications and the notifications.yaml project file.",
        },
        RemovedKey {
            pointer: "/products/render",
            replacement:
                "Use products.documentGeneration and the document-generation.yaml project file.",
        },
    ],
};

const CONNECTION_NAME_MAXIMUM: usize = 30;

// Client fields reserved by generate-service.ts that can be derived from a LocalId.
const RESERVED_CLIENT_MEMBERS: &[&str] = &[
    "adapter",
    "booking",
    "casework",
    "constructor",
    "documentGeneration",
    "documents",
    "evidence",
    "flow",
    "hasOwnProperty",
    "isPrototypeOf",
    "notifications",
    "oid4vci",
    "propertyIsEnumerable",
    "then",
    "toLocaleString",
    "toString",
    "valueOf",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct ServiceFile {
    /// Publication manifest and the public service it describes.
    service: Option<ManifestReference>,
    /// Native product projects assembled by this service.
    products: Option<ProductReferences>,
    /// Frontend project and its build output directory.
    ui: Option<UiReference>,
    /// Functions keyed by function ID, each with what it reaches and who may call it. A function named `renew` points to `functions/renew/index.ts`.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_index::<FunctionDeclaration>")
    )]
    functions: BTreeMap<LocalId, FunctionDeclaration>,
    /// Private connections by name. The deployment supplies locations and credentials.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "connections_schema"))]
    connections: BTreeMap<LocalId, ConnectionDeclaration>,
    /// The service's one store and its named collections, shared by the functions that list them.
    store: Option<StoreDeclaration>,
    /// Path to the Session configuration, relative to this service file.
    session: Option<PathBuf>,
    /// Service role declarations shared with the identity deployment checker.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "roles_schema"))]
    roles: Option<Value>,
}

/// One service function: who may call it, the products it reaches, and what it holds.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct FunctionDeclaration {
    /// Service product IDs from this file that the function reaches as the person who called it. Declaring a product never widens what that person may do. Omit when the function reaches no product as the person.
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1)))]
    as_caller: Option<UniqueList<LocalId>>,
    /// The function's own service identity and the products it reaches under it. Omit when the function acts only as the person who called it.
    as_service: Option<ServiceIdentityDeclaration>,
    /// Names of the secrets this function receives, each 1 to 63 lower-case letters, digits and hyphens, starting with a letter. The connection- prefix is reserved for connection credentials. The deployment supplies their values, and the function receives no other secret. Omit when it needs none.
    #[cfg_attr(
        feature = "schema",
        schemars(extend(
            "minItems" = 1,
            "items" = {
                "type": "string",
                "pattern": "^[a-z][a-z0-9-]{0,62}$",
                "not": {"pattern": "^connection-"}
            }
        ))
    )]
    secrets: Option<UniqueList<String>>,
    /// Names from the service's connections map that the function receives.
    #[cfg_attr(
        feature = "schema",
        schemars(extend("minItems" = 1))
    )]
    connections: Option<UniqueList<LocalId>>,
    /// Host names the function calls outside the service, such as `api.example.org`, without scheme, port or path. Documentation only in this release: nothing enforces it. Omit when the function calls no outside host.
    #[cfg_attr(
        feature = "schema",
        schemars(extend(
            "minItems" = 1,
            "items" = {
                "type": "string",
                "maxLength": 253,
                "pattern": HOST_NAME_PATTERN
            }
        ))
    )]
    outbound: Option<UniqueList<String>>,
    /// Who may invoke the function. Omitted, any signed-in person may call it from a page of this service. A function with `asService` must name its callers.
    #[cfg_attr(feature = "schema", schemars(extend("default" = {"page": {}})))]
    callers: Option<CallersDeclaration>,
    /// Bounds on the function's calls. Omit for a 10-second timeout, a 1048576-byte request body, and 8 calls at once per caller and 32 in all.
    limits: Option<LimitsDeclaration>,
    /// Reserved for declared schedules.
    #[cfg_attr(feature = "schema", schemars(skip))]
    schedule: Option<IgnoredAny>,
    /// Names from the service's store collections that the function receives.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "collection_names_schema"))]
    store: Option<UniqueList<LocalId>>,
}

/// The service's store: the collections its functions may list.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct StoreDeclaration {
    /// Collection names, each following the connection name rule.
    #[cfg_attr(feature = "schema", schemars(schema_with = "collection_names_schema"))]
    collections: UniqueList<LocalId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(extend(
        "if" = {"required": ["migrations"]},
        "then" = {"properties": {"kind": {"const": "postgres"}}}
    ))
)]
struct ConnectionDeclaration {
    kind: ConnectionKind,
    /// Directory of ordered SQL migration files for a `postgres` connection, relative to this service file. Files must match `^[0-9]{4}_[a-z0-9_-]+\.sql$` with unique four-digit prefixes. Omit when the service manages no migrations for this connection.
    #[cfg_attr(feature = "schema", schemars(extend("minLength" = 1)))]
    migrations: Option<PathBuf>,
}

/// The private connection protocols a service can declare.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ConnectionKind {
    Postgres,
    Tcp,
}

/// A declaration projected into the plan and the bundle's manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledConnection {
    pub kind: ConnectionKind,
    /// Validated ordered SQL migrations for a `postgres` connection, omitted when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrations: Option<CompiledMigrations>,
}

/// Validated SQL migration folder and ordered files for a `postgres` connection.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledMigrations {
    /// Canonicalized migration directory inside the workspace.
    pub directory: PathBuf,
    /// Validated SQL migration file names (`^[0-9]{4}_[a-z0-9_-]+\.sql$`) in ascending version order.
    pub files: Vec<String>,
}

/// A function's connection in the bundle manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ManifestConnection {
    pub name: LocalId,
    pub kind: ConnectionKind,
}

/// Who may invoke a function. Declare at least one caller.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(extend(
        "minProperties" = 1,
        "if" = {"required": ["public"]},
        "then" = {"maxProperties": 1}
    ))
)]
struct CallersDeclaration {
    /// A signed-in person on a page of this service.
    page: Option<PageCallersDeclaration>,
    /// Anyone, without sign-in. Write `{}` for search-only BReg lists or Booking availability, or `{browse: owner-approved}` when the registry owner approves copying reached BReg lists in full. Use a dedicated service role.
    public: Option<PublicCallersDeclaration>,
    /// Machine clients of this service. With no roles, only the service's generated caller client may call. With roles, only clients holding one of those roles may call.
    machine: Option<MachineCallersDeclaration>,
    /// A webhook sender. Session verifies each delivery before the function runs.
    webhook: Option<WebhookDeclaration>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct WebhookDeclaration {
    /// How Session verifies a delivery: `standard-webhooks` for a signed one, or `path-token` for a sender that signs nothing.
    scheme: WebhookScheme,
    /// The deployment secret Session verifies deliveries with, named like the entries of `secrets`. Only Session receives it, never the function.
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = "^[a-z][a-z0-9-]{0,62}$")))]
    secret: String,
    /// Write `inline`: the function runs during the sender's request and its answer goes to the sender.
    #[cfg_attr(feature = "schema", schemars(required))]
    delivery: Option<WebhookDelivery>,
}

/// How Session verifies a webhook delivery.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WebhookScheme {
    StandardWebhooks,
    PathToken,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
enum WebhookDelivery {
    Inline,
    /// Reserved for queued delivery.
    #[cfg_attr(feature = "schema", schemars(skip))]
    Queued,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct PublicCallersDeclaration {
    /// Write `owner-approved` once the registry owner approves copying every row admitted by a reached BReg list grant with no `requiredFilters`. Omit when every reached BReg list requires search criteria or when no BReg browse list is reached.
    browse: Option<PublicBrowseApproval>,
}

/// Owner approval for public BReg browse lists.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PublicBrowseApproval {
    OwnerApproved,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct PageCallersDeclaration {
    /// Human roles from this file whose people may call the function. Omit to admit any signed-in person of this service.
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1)))]
    roles: Option<UniqueList<LocalId>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct MachineCallersDeclaration {
    /// Service roles allowed to call the function. When this list is present, only clients holding one of these roles may call. Omit roles to admit only the service's generated caller client.
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1)))]
    roles: Option<UniqueList<LocalId>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct ServiceIdentityDeclaration {
    /// A service role from this file. Each product admits the function under that role's access profile for the product's kind, which bounds what the function can do as the service.
    role: LocalId,
    /// Service product IDs from this file that the function reaches as the service. The role needs an access profile for each product's kind.
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1)))]
    products: UniqueList<LocalId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct LimitsDeclaration {
    /// Seconds until the whole answer, or until its first byte when `stream` is declared. From 1 to 900, at most 60 for a page or public caller. Omit for 10.
    #[cfg_attr(
        feature = "schema",
        schemars(extend("default" = DEFAULT_FUNCTION_TIMEOUT_SECONDS))
    )]
    timeout_seconds: Option<BoundedU32<1, MAXIMUM_FUNCTION_TIMEOUT_SECONDS>>,
    /// The largest request body one call may send, in bytes, from 1 to 8388608. Omit for 1048576.
    #[cfg_attr(
        feature = "schema",
        schemars(extend("default" = DEFAULT_FUNCTION_BODY_BYTES))
    )]
    body_bytes: Option<BoundedU32<1, MAXIMUM_FUNCTION_BODY_BYTES>>,
    /// How many calls may run at once. Omit for 8 per caller and 32 in all.
    concurrency: Option<ConcurrencyDeclaration>,
    /// Declare `stream: {}` for a streamed answer with default limits. Omit to apply `timeoutSeconds` to the whole answer.
    stream: Option<StreamDeclaration>,
    /// Reserved for long jobs run in rounds.
    #[cfg_attr(feature = "schema", schemars(skip))]
    rounds: Option<IgnoredAny>,
    /// Reserved for a per-function limit on calls made as the service.
    #[cfg_attr(feature = "schema", schemars(skip))]
    service_calls_per_minute: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct StreamDeclaration {
    /// Seconds allowed between chunks, from 1 to 900. Omit for 30.
    #[cfg_attr(feature = "schema", schemars(extend("default" = DEFAULT_STREAM_IDLE_SECONDS)))]
    idle_seconds: Option<BoundedU32<1, MAXIMUM_FUNCTION_TIMEOUT_SECONDS>>,
    /// Seconds for the whole answer, from `timeoutSeconds` to 900, at most 60 for a public function. Omit for 60.
    #[cfg_attr(feature = "schema", schemars(extend("default" = DEFAULT_STREAM_MAXIMUM_SECONDS)))]
    maximum_seconds: Option<BoundedU32<1, MAXIMUM_FUNCTION_TIMEOUT_SECONDS>>,
    /// Allow product calls until `maximumSeconds`. If false or omitted, the pass expires at `timeoutSeconds`.
    #[serde(default)]
    product_calls: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct ConcurrencyDeclaration {
    /// Calls one caller may have running at once, from 1 to 64, and not above `total`. Omit for 8.
    #[cfg_attr(
        feature = "schema",
        schemars(extend("default" = DEFAULT_FUNCTION_CONCURRENCY_PER_CALLER))
    )]
    per_caller: Option<BoundedU32<1, MAXIMUM_FUNCTION_CONCURRENCY_PER_CALLER>>,
    /// Calls the function may have running at once, from 1 to 256. Omit for 32.
    #[cfg_attr(
        feature = "schema",
        schemars(extend("default" = DEFAULT_FUNCTION_CONCURRENCY_TOTAL))
    )]
    total: Option<BoundedU32<1, MAXIMUM_FUNCTION_CONCURRENCY_TOTAL>>,
}

/// One function of a service, compiled from its declaration and resolved
/// against the service's products and roles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledFunction {
    pub id: LocalId,
    /// `functions/<id>/index.ts`, relative to the service file.
    pub entry: PathBuf,
    /// The products the function reaches as the person who called it.
    pub as_caller: Vec<ProductRef>,
    /// The function's own service identity, if it has one.
    pub as_service: Option<CompiledServiceIdentity>,
    /// Names of the secrets it receives.
    pub secrets: Vec<LocalId>,
    /// Declared service connections that this function receives.
    pub connections: Vec<LocalId>,
    /// Declared store collections that this function receives.
    pub store: Vec<LocalId>,
    /// Host names it calls outside the service. Documentation only.
    pub outbound: Vec<String>,
    pub callers: CompiledCallers,
    pub limits: CompiledLimits,
}

/// A product of the service, as a function names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductRef {
    /// What the author wrote: a BReg project ID, `evidence` or `casework`
    /// for the one project of that kind, the project ID when the service
    /// has several, or the kind of any other product.
    pub name: LocalId,
    pub kind: ProductKind,
    /// The project ID, for BReg, Evidence, Flow and one of several Casework
    /// projects.
    pub project: Option<LocalId>,
    /// The member of the generated client that reaches the product.
    pub member: String,
    role_key: LocalId,
}

impl ProductRef {
    /// The key of a role's access profiles for this product: the project ID
    /// when the service has several projects of the kind, or else the kind.
    pub fn role_key(&self) -> &str {
        self.role_key.as_str()
    }
}

/// A product a function may reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProductKind {
    Adapter,
    Breg,
    Casework,
    Documents,
    Evidence,
    Notifications,
    DocumentGeneration,
    Booking,
    Flow,
}

impl ProductKind {
    /// The product ID used in function references and role access profiles.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Adapter => "adapter",
            Self::Breg => "breg",
            Self::Casework => "casework",
            Self::Documents => "documents",
            Self::Evidence => "evidence",
            Self::Notifications => "notifications",
            Self::DocumentGeneration => "document-generation",
            Self::Booking => "booking",
            Self::Flow => "flow",
        }
    }

    /// Whether the product takes a token of the signed-in person. Flow takes
    /// only the token of a service, and learns the person from its context.
    pub const fn takes_person_token(self) -> bool {
        !matches!(self, Self::Flow)
    }

    /// The kind a function may reach, or `None` for one it cannot call.
    fn callable(product: &str) -> Option<Self> {
        Some(match product {
            "adapter" => Self::Adapter,
            "breg" => Self::Breg,
            "casework" => Self::Casework,
            "documents" => Self::Documents,
            "evidence" => Self::Evidence,
            "notifications" => Self::Notifications,
            "document-generation" => Self::DocumentGeneration,
            "booking" => Self::Booking,
            "flow" => Self::Flow,
            _ => return None,
        })
    }
}

/// A function's own service identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledServiceIdentity {
    pub role: LocalId,
    pub products: Vec<ProductRef>,
}

/// Who may call a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledCallers {
    /// `None` when no page may call it.
    pub page: Option<PageCallers>,
    pub public: bool,
    /// Whether `callers.public.browse: owner-approved` was declared.
    pub public_browse: bool,
    pub machine: Option<MachineCallers>,
    /// `None` when no webhook sender may call it. Delivery is inline.
    pub webhook: Option<WebhookCaller>,
}

/// The webhook sender that may call a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookCaller {
    pub scheme: WebhookScheme,
    /// The deployment secret only Session receives.
    pub secret: LocalId,
}

/// The people who may call a function from a page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageCallers {
    /// Human roles; empty admits any signed-in person of the service.
    pub roles: Vec<LocalId>,
}

/// The machine clients that may call a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineCallers {
    /// Service roles whose clients are admitted. The default caller is
    /// admitted when the list is empty.
    pub roles: Vec<LocalId>,
}

/// Bounds on a function's calls.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledLimits {
    #[serde(deserialize_with = "read_function_limit::<_, MAXIMUM_FUNCTION_TIMEOUT_SECONDS>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAXIMUM_FUNCTION_TIMEOUT_SECONDS>")
    )]
    pub timeout_seconds: u32,
    /// The largest request body of one call.
    #[serde(deserialize_with = "read_function_limit::<_, MAXIMUM_FUNCTION_BODY_BYTES>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAXIMUM_FUNCTION_BODY_BYTES>")
    )]
    pub body_bytes: u32,
    /// Calls one caller may have running at once.
    #[serde(
        deserialize_with = "read_function_limit::<_, MAXIMUM_FUNCTION_CONCURRENCY_PER_CALLER>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAXIMUM_FUNCTION_CONCURRENCY_PER_CALLER>")
    )]
    pub per_caller: u32,
    /// Calls the function may have running at once.
    #[serde(deserialize_with = "read_function_limit::<_, MAXIMUM_FUNCTION_CONCURRENCY_TOTAL>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAXIMUM_FUNCTION_CONCURRENCY_TOTAL>")
    )]
    pub total: u32,
    /// When present, the timeout covers only the wait for the first byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<CompiledStream>,
}

/// Effective limits for a declared streaming answer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledStream {
    /// Seconds allowed between chunks.
    #[serde(deserialize_with = "read_function_limit::<_, MAXIMUM_FUNCTION_TIMEOUT_SECONDS>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAXIMUM_FUNCTION_TIMEOUT_SECONDS>")
    )]
    pub idle_seconds: u32,
    /// Seconds allowed for the whole answer.
    #[serde(deserialize_with = "read_function_limit::<_, MAXIMUM_FUNCTION_TIMEOUT_SECONDS>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAXIMUM_FUNCTION_TIMEOUT_SECONDS>")
    )]
    pub maximum_seconds: u32,
    /// Whether product calls remain available for the whole stream.
    pub product_calls: bool,
}

fn read_function_limit<'de, D: serde::Deserializer<'de>, const MAX: u32>(
    deserializer: D,
) -> Result<u32, D::Error> {
    BoundedU32::<1, MAX>::deserialize(deserializer).map(BoundedU32::get)
}

/// The SHA-256 of declaration bytes as 64 lower-case hex digits. The live
/// preview uses the exact checked service file bytes.
pub fn declaration_digest(service_file: &[u8]) -> String {
    Sha256::digest(service_file)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct ManifestReference {
    /// Path to the publication manifest, relative to this service file.
    manifest: PathBuf,
    /// Identifier of the public service in the manifest.
    public_service: LocalId,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(extend("minProperties" = 1)))]
struct ProductReferences {
    adapter: Option<ProjectReference>,
    breg: Option<NamedProjects>,
    casework: Option<CaseworkProjects>,
    discovery: Option<ProjectReference>,
    documents: Option<ProjectReference>,
    evidence: Option<NamedProjects>,
    /// Named Flow project directories. Each contains its own flow.yaml.
    flow: Option<NamedProjects>,
    notifications: Option<ProjectReference>,
    #[serde(rename = "documentGeneration")]
    document_generation: Option<ProjectReference>,
    booking: Option<ProjectReference>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct NamedProjects {
    /// Projects keyed by project ID. In a service, BReg IDs form the generated client member names.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_index::<ProjectReference>", extend("minProperties" = 1))
    )]
    projects: BTreeMap<LocalId, ProjectReference>,
}

/// The one Casework project of a service, or several by name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseworkProjects {
    path: Option<PathBuf>,
    projects: Option<BTreeMap<LocalId, ProjectReference>>,
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for CaseworkProjects {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "CaseworkProjects".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "One project by path, or several by project ID. With several, each role names the project ID in accessProfiles.",
            "oneOf": [
                generator.subschema_for::<ProjectReference>(),
                generator.subschema_for::<NamedProjects>(),
            ],
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct ProjectReference {
    /// Directory containing the product's native project file, relative to the file that declares it.
    path: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UiReference {
    /// Directory containing the frontend project, relative to this service file.
    pub project: PathBuf,
    /// Build output directory relative to the frontend project, such as `dist`.
    pub output: PathBuf,
    /// Optional executable and arguments for building the UI in its project directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub build: Option<Vec<String>>,
    /// An optional development-only frontend server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev: Option<UiDev>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UiDev {
    /// Executable followed by its arguments, run from the UI project.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub command: Vec<String>,
    /// HTTP URL on loopback without credentials, a query or a fragment. A port, if specified, must be nonzero. Its path may name the frontend's base path.
    pub url: Url,
}

fn valid_ui_command(command: &[String]) -> bool {
    command
        .first()
        .is_some_and(|program| !program.trim().is_empty())
        && command.iter().all(|argument| !argument.contains('\0'))
}

impl UiDev {
    pub fn loopback_url(&self) -> Option<url::Url> {
        if self.url.as_str().contains(['?', '#', '@']) {
            return None;
        }
        let url = self.url.to_url();
        let local = match url.host()? {
            url::Host::Domain(host) => host == "localhost",
            url::Host::Ipv4(address) => address.is_loopback(),
            url::Host::Ipv6(address) => address.is_loopback(),
        };
        (url.scheme() == "http" && local && url.port() != Some(0)).then_some(url)
    }
}

#[cfg(feature = "schema")]
pub fn service_schema() -> schemars::Schema {
    schemars::schema_for!(ServiceFile)
}

/// The product inventory mapping shared by `service.yaml` and `dev.yaml`.
#[cfg(feature = "schema")]
pub fn product_inventory_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    generator.subschema_for::<ProductReferences>()
}

#[cfg(feature = "schema")]
fn roles_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut roles = local_index::<ServiceRole>(generator);
    roles.insert("minProperties".to_owned(), 1.into());
    roles
}

#[cfg(feature = "schema")]
pub(crate) fn connection_name_schema(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    let mut name = generator.subschema_for::<LocalId>();
    name.insert(
        "pattern".to_owned(),
        format!(
            "^[a-z](?:[a-z0-9-]{{0,{}}}[a-z0-9])?$",
            CONNECTION_NAME_MAXIMUM - 2
        )
        .into(),
    );
    name
}

#[cfg(feature = "schema")]
fn connections_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": connection_name_schema(generator),
        "additionalProperties": generator.subschema_for::<ConnectionDeclaration>(),
    })
}

#[cfg(feature = "schema")]
fn collection_names_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "items": connection_name_schema(generator),
        "minItems": 1,
        "uniqueItems": true,
    })
}

/// Returns whether `name` satisfies the connection DNS-label grammar
/// (`^[a-z](?:[a-z0-9-]{0,28}[a-z0-9])?$`).
pub fn valid_connection_name(name: &LocalId) -> bool {
    let name = name.as_str();
    name.len() <= CONNECTION_NAME_MAXIMUM && !name.contains('_') && !name.ends_with('-')
}

/// Stable PostgreSQL database and role names (`db_<p>_<h>`, `rw_<p>_<h>`)
/// derived from `<serviceId>/<connection>`.
///
/// The prefix takes the first 43 bytes of the pair with any non-ASCII
/// alphanumeric byte replaced by `_`, followed by `_` and the first 16
/// lower-case hex digits of the full pair's SHA-256 digest so truncated or
/// normalised prefixes stay distinct within PostgreSQL's 63-byte limit.
pub fn postgres_names(service: &str, connection: &str) -> (String, String) {
    let qualified = format!("{service}/{connection}");
    let digest = crate::sha256_uri(qualified.as_bytes());
    let prefix: String = qualified
        .bytes()
        .take(43)
        .map(|byte| {
            if byte.is_ascii_alphanumeric() {
                char::from(byte)
            } else {
                '_'
            }
        })
        .collect();
    let stem = format!("{prefix}_{}", &digest["sha256:".len()..][..16]);
    (format!("db_{stem}"), format!("rw_{stem}"))
}

#[cfg(feature = "schema")]
fn local_index<T: schemars::JsonSchema>(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<LocalId>(),
        "additionalProperties": generator.subschema_for::<T>(),
    })
}

#[derive(Clone, Serialize)]
pub struct Product {
    pub id: LocalId,
    pub product: &'static str,
    pub project: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(skip)]
    source: String,
}

impl Product {
    pub fn source_pointer(&self) -> &str {
        &self.source
    }
}

/// Authoring references needed to connect one native BReg review handoff.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewWiring {
    pub breg_project: LocalId,
    pub casework_project: LocalId,
    pub authority: LocalId,
    pub action: LocalId,
    pub policy: LocalId,
    pub context_provider: LocalId,
    pub source_namespace: ExternalId,
    pub context_contract: ReviewContextContract,
    /// Logical key the Casework package expects in its runtime binding map.
    pub deployment_ref: ExternalId,
    /// Admitted producers and their exact issuers, used only to check a local connector.
    #[serde(skip)]
    pub admitted_producer_issuers: BTreeMap<LocalId, Url>,
    /// Producer IDs included in the Casework policy digest when the Action pins it.
    #[serde(skip)]
    pub strict_policy_producers: BTreeSet<LocalId>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewContextContract {
    pub id: ExternalId,
    pub revision: Digest,
    pub schema_digest: Digest,
}

pub type ReviewInspector<'a> =
    dyn Fn(&Document, &[Product]) -> Result<Vec<ReviewWiring>, Report> + 'a;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServicePlan {
    pub file: PathBuf,
    pub workspace_root: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<ManifestReference>,
    pub products: Vec<Product>,
    /// The review pair of a service that has exactly one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_wiring: Option<ReviewWiring>,
    /// Every review pair of a service that has several.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub review_wirings: Vec<ReviewWiring>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui: Option<UiReference>,
    pub functions: BTreeMap<LocalId, PathBuf>,
    /// All declared private connections, including unused ones.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub connections: BTreeMap<LocalId, CompiledConnection>,
    /// The store's declared collections, including unused ones. Empty when
    /// the service declares no store.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub store: Vec<LocalId>,
    /// What each function receives from this service.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    function_access: BTreeMap<LocalId, Value>,
    /// Each function compiled from its declaration, sorted by ID.
    #[serde(skip)]
    pub compiled_functions: Vec<CompiledFunction>,
    /// Findings that never refuse the service, such as a page function any
    /// signed-in person may call.
    #[serde(skip)]
    pub warnings: Vec<Diagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<PathBuf>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    roles: ServiceRoles,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_arguments: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dev_root: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dev_plan: Option<Value>,
    #[serde(skip)]
    document: Document,
    #[serde(skip)]
    declaration_digest: String,
    /// SHA-256 of the checked declaration with only `ui.dev` omitted.
    deployment_declaration_digest: String,
}

impl ServicePlan {
    /// Every review pair of the service.
    pub fn reviews(&self) -> impl Iterator<Item = &ReviewWiring> {
        self.review_wiring.iter().chain(&self.review_wirings)
    }

    /// The service file as read, for diagnostics located in it.
    pub fn document(&self) -> &Document {
        &self.document
    }

    /// The digest of the exact bytes the compiler checked.
    pub fn declaration_digest(&self) -> &str {
        &self.declaration_digest
    }

    /// The digest of the authored deployment declaration, with only `ui.dev` omitted.
    pub fn deployment_declaration_digest(&self) -> &str {
        &self.deployment_declaration_digest
    }

    /// The service ID, `service.publicService`, when the file names one. A
    /// service with functions always does.
    pub fn service_id(&self) -> Option<&LocalId> {
        self.service.as_ref().map(|service| &service.public_service)
    }

    /// Project validated names to the descriptors the function host reads.
    pub fn manifest_connections(&self, function: &CompiledFunction) -> Vec<ManifestConnection> {
        manifest_connections(&self.connections, function)
    }
}

fn manifest_connections(
    connections: &BTreeMap<LocalId, CompiledConnection>,
    function: &CompiledFunction,
) -> Vec<ManifestConnection> {
    function
        .connections
        .iter()
        .map(|name| ManifestConnection {
            name: name.clone(),
            kind: connections[name].kind,
        })
        .collect()
}

#[derive(Default)]
pub struct Options<'a> {
    pub workspace_root: Option<&'a Path>,
    pub dev_config: Option<&'a Path>,
    pub checked_routes: Option<&'a Path>,
    pub route_selections: &'a [String],
    pub for_client: bool,
    pub inspect_review: Option<&'a ReviewInspector<'a>>,
}

fn resolve_ui(
    doc: &Document,
    directory: &Path,
    workspace: &Path,
    mut ui: UiReference,
) -> Result<UiReference, Report> {
    ui.project = resolve(doc, directory, workspace, &ui.project, "/ui/project", true)?;
    ui.output = build_path(&ui.project, &ui.output)
        .ok_or_else(|| path_error(doc, "/ui/output", "directory inside the UI project"))?;
    if ui
        .build
        .as_ref()
        .is_some_and(|command| !valid_ui_command(command))
    {
        return Err(problem(
            doc,
            "config.invalid-value",
            "/ui/build",
            "The UI build needs a command argument list starting with an executable.",
            "Set ui.build to an executable followed by any arguments.",
        ));
    }
    if let Some(dev) = &ui.dev {
        if !valid_ui_command(&dev.command) {
            return Err(problem(
                doc,
                "config.invalid-value",
                "/ui/dev/command",
                "The development UI needs a command argument list starting with an executable.",
                "Set ui.dev.command to an executable followed by any arguments.",
            ));
        }
        if dev.loopback_url().is_none() {
            return Err(problem(doc, "config.invalid-value", "/ui/dev/url",
                "The development UI URL must use HTTP on loopback without credentials, a query or a fragment.",
                "Set ui.dev.url to the local server URL, with its port and optional base path."));
        }
    }
    Ok(ui)
}

fn deployment_digest(bytes: &[u8], doc: &Document, exact_digest: &str) -> Result<String, Report> {
    if doc.span_of("/ui/dev").is_some() {
        Ok(declaration_digest(&deployment::declaration(bytes, doc)?))
    } else {
        Ok(exact_digest.to_owned())
    }
}

/// Resolve the opted-in frontend without compiling unrelated service function wiring.
pub fn development_ui(
    root: &Path,
    application_paths: &[&str],
) -> Result<Option<(UiReference, String)>, Report> {
    let file = root.join("service.yaml");
    if !file.exists() {
        return Ok(None);
    }
    let service = read_service(&file, Some(root))?;
    let Some(ui) = service.decoded.value.ui.filter(|ui| ui.dev.is_some()) else {
        return Ok(None);
    };
    let doc = &service.decoded.document;
    let ui = resolve_ui(doc, root, &service.workspace, ui)?;
    let dev = ui.dev.as_ref().expect("declared development UI");
    let url = dev.loopback_url().expect("validated development UI");
    let written_path = dev
        .url
        .as_str()
        .split_once("://")
        .and_then(|(_, host_and_path)| host_and_path.split_once('/'))
        .map(|(_, path)| path);
    let base = url.path().strip_suffix('/').unwrap_or(url.path());
    let under = |path: &str, prefix: &str| {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|suffix| suffix.starts_with('/'))
    };
    let canonical = base.strip_prefix('/').is_some_and(|path| {
        path.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte))
        })
    });
    if !canonical
        || written_path != url.path().strip_prefix('/')
        || ["/api", "/registry", "/_rstack", "/session"]
            .into_iter()
            .chain(application_paths.iter().copied())
            .any(|path| under(base, path) || under(path, base))
    {
        return Err(problem(doc, "config.invalid-value", "/ui/dev/url",
            "The application development UI needs a separate page path.",
            "Use a dedicated non-root path such as /staff/ outside the application's reserved paths, callback and health routes."));
    }
    Ok(Some((ui, service.declaration_digest)))
}

pub fn plan(file: &Path, options: Options<'_>) -> Result<ServicePlan, Report> {
    let ServiceDocument {
        file,
        workspace,
        decoded,
        roles,
        declaration_digest,
        bytes,
    } = read_service(file, options.workspace_root)?;
    let directory = file
        .parent()
        .expect("a readable service file has a directory");
    let doc = &decoded.document;
    let deployment_declaration_digest = deployment_digest(&bytes, doc, &declaration_digest)?;
    let input = decoded.value;
    let service = input
        .service
        .map(|mut service| {
            service.manifest = resolve(
                doc,
                directory,
                &workspace,
                &service.manifest,
                "/service/manifest",
                false,
            )?;
            Ok::<_, Report>(service)
        })
        .transpose()?;
    let products = input
        .products
        .map(|references| products(references, doc, directory, &workspace))
        .transpose()?
        .unwrap_or_default();
    let ui = input
        .ui
        .map(|ui| resolve_ui(doc, directory, &workspace, ui))
        .transpose()?;
    let mut functions = BTreeMap::new();
    for id in input.functions.keys() {
        let entry = Path::new("functions").join(id.as_str()).join("index.ts");
        let pointer = format!("/functions/{}", id.as_str());
        let entry = resolve(doc, directory, &workspace, &entry, &pointer, false).map_err(|_| {
            problem(
                doc,
                "rstack.service.function-file-missing",
                &pointer,
                &format!(
                    "functions/{}/index.ts does not exist inside the workspace.",
                    id.as_str()
                ),
                "Create the function's index.ts in its functions/<id> directory, or remove the function.",
            )
        })?;
        functions.insert(id.clone(), entry);
    }
    let connections = resolve_connections(doc, input.connections, Some((directory, &workspace)))?;
    let (compiled_functions, warnings) = resolve_functions(
        doc,
        input.functions,
        service.is_some(),
        &products,
        &roles,
        &connections,
        input.store.as_ref(),
    )?;
    let store = input
        .store
        .map(|store| store.collections.into_vec())
        .unwrap_or_default();
    let function_access = compiled_functions
        .iter()
        .map(|function| {
            let names = |products: &[ProductRef]| {
                products
                    .iter()
                    .map(|product| product.name.clone())
                    .collect::<Vec<_>>()
            };
            let mut access = json!({
                "asCaller": names(&function.as_caller),
                "secrets": function.secrets,
                "connections": function.connections,
            });
            if !function.store.is_empty() {
                access["store"] = json!(function.store);
            }
            if let Some(identity) = &function.as_service {
                access["asService"] =
                    json!({"role": identity.role, "products": names(&identity.products)});
            }
            (function.id.clone(), access)
        })
        .collect();
    let session = input
        .session
        .map(|path| resolve(doc, directory, &workspace, &path, "/session", false))
        .transpose()?;
    let can_generate_client = products.iter().any(|product| product.product == "breg")
        && products
            .iter()
            .all(|product| matches!(product.product, "breg" | "casework"));
    let client_arguments = if !can_generate_client {
        if options.for_client || options.checked_routes.is_some() {
            return Err(problem(
                doc,
                "rstack.service.client-products",
                "/products",
                "The service client requires BReg and currently supports Casework alongside it.",
                "Generate a client for an individual project or use its product client package.",
            ));
        }
        None
    } else if options.for_client && (session.is_some() || options.checked_routes.is_some()) {
        return Err(problem(
            doc,
            "rstack.service.checked-routes",
            "/session",
            "Checked Session route generation is unavailable.",
            "Generate with --register and --route-prefix MEMBER=/PREFIX using the public path from the Session runtime configuration.",
        ));
    } else if session.is_some() && options.checked_routes.is_none() {
        None
    } else {
        Some(client_arguments(
            &products,
            options.checked_routes,
            options.route_selections,
        )?)
    };
    let (mut reviews, dev_root, dev_plan) = match options.dev_config {
        Some(path) => {
            let path = path.canonicalize().map_err(|_| unreadable(path))?;
            let root = path.parent().ok_or_else(|| unreadable(&path))?;
            let settings = Reader::new(path.display().to_string())
                .with_hook(&mut AuthoredExpressions)
                .read(&read(&path)?, &Expect::one(&DEV_FORMAT))?;
            let (review, projection) = if settings.span_of("/products").is_none() {
                let review = inspect_dev_review(&settings, doc, &products, options.inspect_review)?;
                let projection = project_dev(root, &settings, &products, doc, &review)?;
                (review, projection)
            } else if products.is_empty() {
                let entries = dev_inventory(root, &settings)?;
                (
                    Vec::new(),
                    project_dev(root, &settings, &entries, &settings, &[])?,
                )
            } else {
                return Err(two_inventories(&settings, doc));
            };
            (review, Some(root.to_owned()), Some(projection.native))
        }
        None => (
            options
                .inspect_review
                .map(|inspect| inspect(doc, &products))
                .transpose()?
                .unwrap_or_default(),
            None,
            None,
        ),
    };
    let review_wiring = if reviews.len() == 1 {
        reviews.pop()
    } else {
        None
    };
    Ok(ServicePlan {
        file,
        workspace_root: workspace,
        service,
        products,
        review_wiring,
        review_wirings: reviews,
        ui,
        functions,
        connections,
        store,
        function_access,
        compiled_functions,
        warnings,
        session,
        roles,
        client_arguments,
        dev_root,
        dev_plan,
        document: decoded.document,
        declaration_digest,
        deployment_declaration_digest,
    })
}

/// Findings about one service file's functions, each at a member of the
/// function being resolved.
struct FunctionFindings<'a> {
    doc: &'a Document,
    function: String,
    found: Vec<Diagnostic>,
}

impl FunctionFindings<'_> {
    fn add(&mut self, member: &str, code: &str, message: &str, next: &str) {
        self.push(Severity::Error, member, code, message, next);
    }

    /// A finding that never refuses the service.
    fn warn(&mut self, member: &str, code: &str, message: &str, next: &str) {
        self.push(Severity::Warning, member, code, message, next);
    }

    fn push(&mut self, severity: Severity, member: &str, code: &str, message: &str, next: &str) {
        let pointer = format!("{}{member}", self.function);
        self.found.push(
            self.doc
                .diagnostic_at_value(severity, code, &pointer, message, next),
        );
    }

    /// A list member's items. An empty list is refused: omit an optional
    /// member instead.
    fn list<T>(
        &mut self,
        member: &str,
        items: Option<UniqueList<T>>,
        next: &str,
    ) -> Option<Vec<T>> {
        let items = items.map(UniqueList::into_vec);
        if items.as_ref().is_some_and(Vec::is_empty) {
            let key = member.trim_start_matches('/').replace('/', ".");
            self.add(
                member,
                "rstack.service.function-empty-list",
                &format!("{key} is empty."),
                next,
            );
        }
        items
    }

    /// A key kept free for a later release.
    fn reserved(&mut self, member: &str, present: bool) {
        if present {
            let key = member.trim_start_matches('/').replace('/', ".");
            self.add(
                member,
                "rstack.service.function-not-available",
                &format!("{key} is not available in this release."),
                &format!("Remove {key}. It is reserved for a later release."),
            );
        }
    }

    fn stream(
        &mut self,
        declaration: &StreamDeclaration,
        callers: &CompiledCallers,
        timeout_seconds: u32,
    ) -> CompiledStream {
        let maximum_seconds = declaration
            .maximum_seconds
            .map_or(DEFAULT_STREAM_MAXIMUM_SECONDS, BoundedU32::get);
        if callers.webhook.is_some() {
            self.add(
                "/limits/stream",
                "rstack.service.function-stream-caller",
                "A streaming function cannot have a webhook caller.",
                "Remove callers.webhook, or remove limits.stream. A webhook sender reads one whole answer.",
            );
        }
        if maximum_seconds < timeout_seconds {
            self.add(
                "/limits/stream/maximumSeconds",
                "rstack.service.function-limit-range",
                "stream.maximumSeconds must not be below timeoutSeconds.",
                "Raise stream.maximumSeconds, or lower timeoutSeconds. They default to 60 and 10.",
            );
        }
        if callers.public && maximum_seconds > MAXIMUM_PAGE_FUNCTION_TIMEOUT_SECONDS {
            self.add(
                "/limits/stream/maximumSeconds",
                "rstack.service.function-limit-range",
                "stream.maximumSeconds must be between 1 and 60 for a public function.",
                "Lower stream.maximumSeconds to 60 or less, or use a page or machine caller.",
            );
        }
        CompiledStream {
            idle_seconds: declaration
                .idle_seconds
                .map_or(DEFAULT_STREAM_IDLE_SECONDS, BoundedU32::get),
            maximum_seconds,
            product_calls: declaration.product_calls,
        }
    }

    /// The products a list names, each resolved against the service's.
    fn products(
        &mut self,
        member: &str,
        names: &[LocalId],
        products: &[Product],
    ) -> Vec<(usize, ProductRef)> {
        let mut spellings = BTreeMap::<String, Vec<&Product>>::new();
        for product in products {
            spellings
                .entry(product_spelling(product, products))
                .or_default()
                .push(product);
        }
        let mut resolved = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let member = format!("{member}/{index}");
            if spellings
                .get(name.as_str())
                .is_some_and(|named| named.len() > 1)
            {
                self.add(
                    &member,
                    "rstack.service.function-product-spelling",
                    &format!("{} names two products of this service.", name.as_str()),
                    &format!("Rename the project called {}.", name.as_str()),
                );
                continue;
            }
            let Some(&[product]) = spellings.get(name.as_str()).map(Vec::as_slice) else {
                let projects = products
                    .iter()
                    .filter(|product| product.product == name.as_str())
                    .map(|product| product.id.as_str())
                    .collect::<Vec<_>>();
                match projects.as_slice() {
                    [] => self.add(
                        &member,
                        "rstack.service.function-unknown-product",
                        &format!("{} is not a product of this service.", name.as_str()),
                        &format!(
                            "Use one of: {}.",
                            spellings.keys().cloned().collect::<Vec<_>>().join(", ")
                        ),
                    ),
                    [project] => self.add(
                        &member,
                        "rstack.service.function-product-spelling",
                        &format!(
                            "{} is a product kind. This service calls it {project}.",
                            name.as_str()
                        ),
                        &format!("Write {project}."),
                    ),
                    [first @ .., last] => self.add(
                        &member,
                        "rstack.service.function-product-spelling",
                        &format!(
                            "{} is a product kind. This service calls them {} and {last}.",
                            name.as_str(),
                            first.join(", ")
                        ),
                        "Write the project ID of the one this function reaches.",
                    ),
                }
                continue;
            };
            let Some(kind) = ProductKind::callable(product.product) else {
                self.add(
                    &member,
                    "rstack.service.function-product-not-callable",
                    &format!(
                        "{} cannot be called from a function in this release.",
                        name.as_str()
                    ),
                    "Remove it from this list.",
                );
                continue;
            };
            let named = matches!(
                kind,
                ProductKind::Breg | ProductKind::Evidence | ProductKind::Flow
            ) || (kind == ProductKind::Casework && product.member.is_some());
            let client_member = match (&product.member, kind) {
                (Some(member), _) => member.clone(),
                (None, ProductKind::Evidence | ProductKind::Flow)
                    if name.as_str() != product.product =>
                {
                    camel_case(name.as_str())
                }
                (None, kind) => camel_case(kind.as_str()),
            };
            resolved.push((
                index,
                ProductRef {
                    name: name.clone(),
                    kind,
                    project: named.then(|| product.id.clone()),
                    member: client_member,
                    role_key: LocalId::new(role_key(product, products))
                        .expect("project IDs and product kinds are local identifiers"),
                },
            ));
        }
        resolved
    }

    fn role(&mut self, member: &str, name: &LocalId, roles: &ServiceRoles, kind: ActorKind) {
        match roles.get(name.as_str()) {
            None => self.add(
                member,
                "rstack.service.function-unknown-role",
                &format!("{} is not a role of this service.", name.as_str()),
                "Use a role from roles in service.yaml.",
            ),
            Some(role) if role.actor_kind != kind => self.add(
                member,
                "rstack.service.function-role-kind",
                &format!(
                    "{} has actorKind {}. This field needs actorKind {}.",
                    name.as_str(),
                    role.actor_kind.as_str(),
                    kind.as_str()
                ),
                &format!("Use a role whose actorKind is {}.", kind.as_str()),
            ),
            Some(_) => {}
        }
    }
}

/// Resolve each function's products and roles and check its members. Every
/// finding in the functions section is reported in one run, warnings
/// included. On success the warnings come back beside the functions.
fn resolve_functions(
    doc: &Document,
    declarations: BTreeMap<LocalId, FunctionDeclaration>,
    has_service: bool,
    products: &[Product],
    roles: &ServiceRoles,
    connections: &BTreeMap<LocalId, CompiledConnection>,
    store: Option<&StoreDeclaration>,
) -> Result<(Vec<CompiledFunction>, Vec<Diagnostic>), Report> {
    let mut findings = FunctionFindings {
        doc,
        function: String::new(),
        found: Vec::new(),
    };
    let collections = store
        .and_then(|store| {
            findings.list(
                "/store/collections",
                Some(store.collections.clone()),
                "Leave store out, or list the collections its functions use.",
            )
        })
        .unwrap_or_default();
    for (index, name) in collections.iter().enumerate() {
        if !valid_connection_name(name) {
            findings.add(
                &format!("/store/collections/{index}"),
                "rstack.service.collection-name",
                "A collection name must be a DNS label.",
                "Use 1 to 30 lower-case letters, digits and hyphens, starting with a letter and ending with a letter or digit.",
            );
        }
    }
    if !declarations.is_empty() && !has_service {
        findings.add(
            "/service",
            "rstack.service.function-service-id",
            "A service with functions needs service.publicService. It names the service to Session and the identity provider.",
            "Add service with its manifest and publicService.",
        );
    }
    // Only Session receives a webhook secret, so no function may list it.
    let webhook_secrets: BTreeSet<_> = declarations
        .values()
        .filter_map(|declaration| declaration.callers.as_ref()?.webhook.as_ref())
        .map(|webhook| webhook.secret.clone())
        .collect();
    let mut compiled = Vec::new();
    let mut used_connections = BTreeSet::new();
    let mut used_collections = BTreeSet::new();
    for (id, declaration) in declarations {
        findings.function = format!("/functions/{}", id.as_str());
        findings.reserved("/schedule", declaration.schedule.is_some());
        let function_store = findings
            .list(
                "/store",
                declaration.store,
                "Leave store out, or list the store collections the function receives.",
            )
            .unwrap_or_default();
        for (index, name) in function_store.iter().enumerate() {
            if collections.contains(name) {
                used_collections.insert(name.clone());
            } else {
                findings.add(
                    &format!("/store/{index}"),
                    "rstack.service.function-unknown-collection",
                    &format!("{name} is not a store collection of this service."),
                    "Use a name declared under store.collections in service.yaml.",
                );
            }
        }
        let function_connections = findings
            .list(
                "/connections",
                declaration.connections,
                "Leave connections out, or list the connection names the function receives.",
            )
            .unwrap_or_default();
        for (index, name) in function_connections.iter().enumerate() {
            if connections.contains_key(name) {
                used_connections.insert(name.clone());
            } else {
                findings.add(
                    &format!("/connections/{index}"),
                    "rstack.service.function-unknown-connection",
                    &format!("{name} is not a connection of this service."),
                    "Use a name declared under connections in service.yaml.",
                );
            }
        }
        let as_caller = findings
            .list(
                "/asCaller",
                declaration.as_caller,
                "Leave asCaller out, or list the products the function reaches as the person.",
            )
            .unwrap_or_default();
        let secrets = findings
            .list(
                "/secrets",
                declaration.secrets,
                "Leave secrets out, or list the secret names the function receives.",
            )
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .filter_map(|(index, name)| {
                if name.starts_with("connection-") {
                    findings.add(
                        &format!("/secrets/{index}"),
                        "rstack.service.function-secret-reserved",
                        "The connection- prefix is reserved for connection credentials in the function secrets directory.",
                        "Use a secret name that starts with another prefix.",
                    );
                    return None;
                }
                if store.is_some() && name == "service-store" {
                    findings.add(
                        &format!("/secrets/{index}"),
                        "rstack.service.function-secret-reserved",
                        "The name service-store is reserved for the service store's credential in the function secrets directory.",
                        "Use another secret name.",
                    );
                    return None;
                }
                if webhook_secrets.contains(&name) {
                    findings.add(
                        &format!("/secrets/{index}"),
                        "rstack.service.function-secret-reserved",
                        "This name is a webhook secret, which only Session receives.",
                        "Use another secret name.",
                    );
                    return None;
                }
                let valid = secret_name(&name);
                if valid.is_none() {
                    findings.add(
                        &format!("/secrets/{index}"),
                        "rstack.service.function-secret-name",
                        "This is not a valid secret name.",
                        "Use 1 to 63 lower-case letters, digits and hyphens, starting with a letter.",
                    );
                }
                valid
            })
            .collect();
        let outbound = findings
            .list(
                "/outbound",
                declaration.outbound,
                "Leave outbound out, or list the host names the function calls.",
            )
            .unwrap_or_default();
        for (index, host) in outbound.iter().enumerate() {
            if !host_name(host) {
                findings.add(
                    &format!("/outbound/{index}"),
                    "rstack.service.function-outbound-host",
                    "An outbound entry must be a host name, without scheme, port or path.",
                    "Write the lower-case host name alone, such as api.example.org.",
                );
            }
        }
        let callers = match declaration.callers {
            None => {
                if declaration.as_service.is_some() {
                    findings.add(
                        "",
                        "rstack.service.function-callers-required",
                        "A function that acts as a service must name its callers.",
                        "Declare callers for this function. Without callers, any signed-in person could call it from a page.",
                    );
                } else {
                    any_signed_in_person(&mut findings, "");
                }
                CompiledCallers {
                    page: Some(PageCallers { roles: Vec::new() }),
                    public: false,
                    public_browse: false,
                    machine: None,
                    webhook: None,
                }
            }
            Some(callers) => {
                if callers.page.is_none()
                    && callers.public.is_none()
                    && callers.machine.is_none()
                    && callers.webhook.is_none()
                {
                    findings.add(
                        "/callers",
                        "rstack.service.function-callers-required",
                        "callers names no caller.",
                        "Declare public, page, machine or webhook under callers, or remove callers to let any signed-in person call it from a page.",
                    );
                }
                if callers.public.is_some() {
                    if callers.page.is_some()
                        || callers.machine.is_some()
                        || callers.webhook.is_some()
                    {
                        findings.add(
                            "/callers/public",
                            "rstack.service.function-public-caller",
                            "A public function cannot declare another caller kind.",
                            "Keep only public under callers.",
                        );
                    }
                    if declaration.as_service.is_none() {
                        findings.add(
                            "/callers/public",
                            "rstack.service.function-public-service-required",
                            "A public function requires its own service authority.",
                            "Declare asService with a role used only by public functions.",
                        );
                    }
                }
                let webhook = callers.webhook.and_then(|webhook| {
                    match webhook.delivery {
                        None => findings.add(
                            "/callers/webhook",
                            "config.missing-key",
                            "callers.webhook.delivery is missing.",
                            "Write delivery: inline.",
                        ),
                        Some(WebhookDelivery::Queued) => findings.add(
                            "/callers/webhook/delivery",
                            "rstack.service.function-not-available",
                            "delivery: queued is not available in this release.",
                            "Write delivery: inline.",
                        ),
                        Some(WebhookDelivery::Inline) => {}
                    }
                    let secret = secret_name(&webhook.secret);
                    if secret.is_none() {
                        findings.add(
                            "/callers/webhook/secret",
                            "rstack.service.function-secret-name",
                            "This is not a valid secret name.",
                            "Use 1 to 63 lower-case letters, digits and hyphens, starting with a letter.",
                        );
                    }
                    Some(WebhookCaller {
                        scheme: webhook.scheme,
                        secret: secret?,
                    })
                });
                CompiledCallers {
                    page: callers.page.map(|page| {
                        if page.roles.is_none() {
                            any_signed_in_person(&mut findings, "/callers/page");
                        }
                        PageCallers {
                            roles: findings
                                .list(
                                    "/callers/page/roles",
                                    page.roles,
                                    "Leave roles out to admit any signed-in person, or list the human roles that may call the function.",
                                )
                                .unwrap_or_default(),
                        }
                    }),
                    machine: callers.machine.map(|machine| MachineCallers {
                        roles: findings
                            .list(
                                "/callers/machine/roles",
                                machine.roles,
                                "Leave roles out to admit only the service's default caller client, or list service roles to admit only clients holding one of them. Listing roles excludes the default caller client.",
                            )
                            .unwrap_or_default(),
                    }),
                    public: callers.public.is_some(),
                    public_browse: callers
                        .public
                        .is_some_and(|public| public.browse == Some(PublicBrowseApproval::OwnerApproved)),
                    webhook,
                }
            }
        };
        let limits = declaration.limits;
        if let Some(limits) = &limits {
            findings.reserved("/limits/rounds", limits.rounds.is_some());
            findings.reserved(
                "/limits/serviceCallsPerMinute",
                limits.service_calls_per_minute.is_some(),
            );
        }
        let timeout_seconds = limits
            .as_ref()
            .and_then(|limits| limits.timeout_seconds)
            .map_or(DEFAULT_FUNCTION_TIMEOUT_SECONDS, BoundedU32::get);
        let body_bytes = limits
            .as_ref()
            .and_then(|limits| limits.body_bytes)
            .map_or(DEFAULT_FUNCTION_BODY_BYTES, BoundedU32::get);
        let stream = limits
            .as_ref()
            .and_then(|limits| limits.stream.as_ref())
            .map(|stream| findings.stream(stream, &callers, timeout_seconds));
        let concurrency = limits.and_then(|limits| limits.concurrency);
        let per_caller = concurrency
            .as_ref()
            .and_then(|concurrency| concurrency.per_caller);
        let total = concurrency.and_then(|concurrency| concurrency.total);
        let declared_per_caller = per_caller.is_some();
        let per_caller =
            per_caller.map_or(DEFAULT_FUNCTION_CONCURRENCY_PER_CALLER, BoundedU32::get);
        let total = total.map_or(DEFAULT_FUNCTION_CONCURRENCY_TOTAL, BoundedU32::get);
        if per_caller > total {
            findings.add(
                if declared_per_caller {
                    "/limits/concurrency/perCaller"
                } else {
                    "/limits/concurrency/total"
                },
                "rstack.service.function-limit-range",
                "concurrency.perCaller must not be above concurrency.total.",
                "Keep perCaller at or below total. They default to 8 and 32.",
            );
        }
        if (callers.page.is_some() || callers.public)
            && timeout_seconds > MAXIMUM_PAGE_FUNCTION_TIMEOUT_SECONDS
        {
            findings.add(
                "/limits/timeoutSeconds",
                "rstack.service.function-limit-range",
                if callers.public {
                    "timeoutSeconds must be between 1 and 60 for a public function."
                } else {
                    "timeoutSeconds must be between 1 and 60 when a page may call the function."
                },
                "Lower timeoutSeconds to 60 or less, or use a machine caller.",
            );
        }

        if callers.webhook.is_some() && body_bytes > MAXIMUM_WEBHOOK_BODY_BYTES {
            findings.add(
                "/limits/bodyBytes",
                "rstack.service.function-limit-range",
                "bodyBytes must be between 1 and 1048576 for a webhook caller.",
                "Lower bodyBytes to 1048576 or less. Session holds the whole webhook body to check its signature.",
            );
        }

        // A function acts as its caller only for a person.
        if (callers.public
            || (callers.page.is_none() && (callers.machine.is_some() || callers.webhook.is_some())))
            && !as_caller.is_empty()
        {
            findings.add(
                "/asCaller",
                "rstack.service.function-as-caller-without-person",
                "No caller of this function is a person, so asCaller has nobody to act as.",
                "Remove asCaller, or reach those products as the service with asService.",
            );
        }
        let as_caller = findings
            .products("/asCaller", &as_caller, products)
            .into_iter()
            .map(|(index, product)| {
                if !product.kind.takes_person_token() {
                    findings.add(
                        &format!("/asCaller/{index}"),
                        "rstack.service.function-as-caller-product",
                        "Flow takes no token of a person, so a function cannot reach it as its caller.",
                        "List it under asService. Flow still learns which signed-in person called the function.",
                    );
                }
                product
            })
            .collect();
        if let Some(page) = &callers.page {
            for (index, name) in page.roles.iter().enumerate() {
                findings.role(
                    &format!("/callers/page/roles/{index}"),
                    name,
                    roles,
                    ActorKind::Human,
                );
            }
        }
        if let Some(machine) = &callers.machine {
            for (index, name) in machine.roles.iter().enumerate() {
                findings.role(
                    &format!("/callers/machine/roles/{index}"),
                    name,
                    roles,
                    ActorKind::Service,
                );
            }
        }
        let as_service = declaration.as_service.map(|identity| {
            let names = findings
                .list(
                    "/asService/products",
                    Some(identity.products),
                    "List at least one product the function reaches as the service.",
                )
                .unwrap_or_default();
            findings.role("/asService/role", &identity.role, roles, ActorKind::Service);
            let role = roles
                .get(identity.role.as_str())
                .filter(|role| role.actor_kind == ActorKind::Service);
            let mut products_as_service = Vec::new();
            for (index, product) in findings.products("/asService/products", &names, products) {
                if callers.public
                    && !matches!(product.kind, ProductKind::Breg | ProductKind::Booking)
                {
                    findings.add(
                        &format!("/asService/products/{index}"),
                        "rstack.service.function-public-product",
                        "Only BReg and Booking support public reads.",
                        "Remove the product from the public function's authority.",
                    );
                }
                if let Some(role) = role {
                    if !role.access_profiles.contains_key(product.role_key()) {
                        findings.add(
                            &format!("/asService/products/{index}"),
                            "rstack.service.function-role-no-access-profile",
                            &format!(
                                "The role {} has no access profile for {}.",
                                identity.role.as_str(),
                                product.role_key()
                            ),
                            "Give the role one under accessProfiles, or remove the product.",
                        );
                    }
                }
                products_as_service.push(product);
            }
            CompiledServiceIdentity {
                role: identity.role,
                products: products_as_service,
            }
        });
        compiled.push(CompiledFunction {
            entry: Path::new("functions").join(id.as_str()).join("index.ts"),
            id,
            as_caller,
            as_service,
            secrets,
            connections: function_connections,
            store: function_store,
            outbound,
            callers,
            limits: CompiledLimits {
                timeout_seconds,
                body_bytes,
                per_caller,
                total,
                stream,
            },
        });
    }
    let non_public_roles: BTreeSet<_> = compiled
        .iter()
        .filter(|function| !function.callers.public)
        .flat_map(|function| {
            function
                .as_service
                .iter()
                .map(|identity| &identity.role)
                .chain(
                    function
                        .callers
                        .machine
                        .iter()
                        .flat_map(|machine| machine.roles.iter()),
                )
        })
        .collect();
    for function in compiled.iter().filter(|function| function.callers.public) {
        if function
            .as_service
            .as_ref()
            .is_some_and(|identity| non_public_roles.contains(&identity.role))
        {
            findings.function = format!("/functions/{}", function.id);
            findings.add(
                "/asService/role",
                "rstack.service.function-public-role-shared",
                "A role used by a public function may only be used by public functions.",
                "Create a dedicated role for public functions.",
            );
        }
    }
    findings.function.clear();
    for name in connections
        .keys()
        .filter(|name| !used_connections.contains(*name))
    {
        findings.warn(
            &format!("/connections/{name}"),
            "rstack.service.connection-unused",
            &format!("No function lists the connection {name}."),
            "Remove the unused connection or list it in a function that uses it.",
        );
    }
    for (index, name) in collections.iter().enumerate() {
        if !used_collections.contains(name) {
            findings.warn(
                &format!("/store/collections/{index}"),
                "rstack.service.collection-unused",
                &format!("No function lists the collection {name}."),
                "Remove the unused collection or list it in a function that uses it.",
            );
        }
    }
    if findings
        .found
        .iter()
        .any(|finding| finding.severity == Severity::Error)
    {
        Err(doc.report_with(findings.found))
    } else {
        Ok((compiled, findings.found))
    }
}

fn resolve_connections(
    doc: &Document,
    declarations: BTreeMap<LocalId, ConnectionDeclaration>,
    workspace_paths: Option<(&Path, &Path)>,
) -> Result<BTreeMap<LocalId, CompiledConnection>, Report> {
    let mut findings = FunctionFindings {
        doc,
        function: String::new(),
        found: Vec::new(),
    };
    let mut compiled = BTreeMap::new();
    for (name, declaration) in declarations {
        let at = format!("/connections/{name}");
        if !valid_connection_name(&name) {
            findings.add(
                &at,
                "rstack.service.connection-name",
                "A connection name must be a DNS label.",
                "Use 1 to 30 lower-case letters, digits and hyphens, starting with a letter and ending with a letter or digit.",
            );
        }
        let migrations = match declaration.migrations {
            None => None,
            Some(path) => {
                let pointer = format!("{at}/migrations");
                if declaration.kind != ConnectionKind::Postgres {
                    findings.add(
                        &pointer,
                        "rstack.service.connection-migrations-kind",
                        "Only postgres connections support migrations.",
                        "Remove migrations from this tcp connection, or change kind to postgres.",
                    );
                    None
                } else if let Some((directory, workspace)) = workspace_paths {
                    resolve_migrations(doc, directory, workspace, &path, &pointer, &mut findings)
                } else if path.as_os_str().is_empty() || path.is_absolute() {
                    findings.found.extend(
                        path_error(doc, &pointer, "directory inside the workspace")
                            .into_diagnostics(),
                    );
                    None
                } else {
                    Some(CompiledMigrations {
                        directory: path,
                        files: Vec::new(),
                    })
                }
            }
        };
        compiled.insert(
            name,
            CompiledConnection {
                kind: declaration.kind,
                migrations,
            },
        );
    }
    if findings.found.is_empty() {
        Ok(compiled)
    } else {
        Err(doc.report_with(findings.found))
    }
}

fn resolve_migrations(
    doc: &Document,
    directory: &Path,
    workspace: &Path,
    path: &Path,
    pointer: &str,
    findings: &mut FunctionFindings<'_>,
) -> Option<CompiledMigrations> {
    let resolved = match resolve(doc, directory, workspace, path, pointer, true) {
        Ok(resolved) => resolved,
        Err(report) => {
            findings.found.extend(report.into_diagnostics());
            return None;
        }
    };
    let read_dir = match fs::read_dir(&resolved) {
        Ok(read_dir) => read_dir,
        Err(_) => {
            findings.add(
                pointer,
                "rstack.service.connection-migrations-read",
                "The migrations directory could not be read.",
                "Make the migrations directory readable inside the workspace.",
            );
            return None;
        }
    };
    let mut entries = Vec::new();
    for entry in read_dir {
        match entry {
            Ok(entry) => entries.push(entry),
            Err(_) => {
                findings.add(
                    pointer,
                    "rstack.service.connection-migrations-read",
                    "An entry in the migrations directory could not be read.",
                    "Check permissions on the migrations directory and its files.",
                );
                return None;
            }
        }
    }
    entries.sort_by_key(|entry| entry.file_name());
    let mut ordered = BTreeMap::<u16, (String, PathBuf)>::new();
    let before = findings.found.len();
    for entry in entries {
        let file_name = entry.file_name();
        let entry_path = resolved.join(&file_name);
        let Ok(file_type) = entry.file_type() else {
            let mut diagnostic = doc.diagnostic_at_value(
                Severity::Error,
                "rstack.service.connection-migrations-read",
                pointer,
                "An entry in the migrations directory could not be inspected.",
                "Check permissions on the migrations directory and its files.",
            );
            diagnostic.related.push(Related {
                file: entry_path.display().to_string(),
                line: None,
                column: None,
                path: String::new(),
                message: "could not inspect this entry".into(),
            });
            findings.found.push(diagnostic);
            continue;
        };
        if !file_type.is_file() {
            let mut diagnostic = doc.diagnostic_at_value(
                Severity::Error,
                "rstack.service.connection-migration-file",
                pointer,
                "The migrations folder must contain only regular SQL files.",
                "Remove subdirectories, symbolic links, or other non-regular entries from the migrations folder.",
            );
            diagnostic.related.push(Related {
                file: entry_path.display().to_string(),
                line: None,
                column: None,
                path: String::new(),
                message: "not a regular file".into(),
            });
            findings.found.push(diagnostic);
            continue;
        }
        let Some(name) = file_name.to_str() else {
            let mut diagnostic = doc.diagnostic_at_value(
                Severity::Error,
                "rstack.service.connection-migration-file",
                pointer,
                "A file in the migrations folder does not match NNNN_name.sql.",
                "Rename the file to match ^[0-9]{4}_[a-z0-9_-]+\\.sql$ (for example, 0001_init.sql) or remove it from the migrations folder.",
            );
            diagnostic.related.push(Related {
                file: entry_path.display().to_string(),
                line: None,
                column: None,
                path: String::new(),
                message: "file name is not valid UTF-8".into(),
            });
            findings.found.push(diagnostic);
            continue;
        };
        let Some(version) = migration_version(name) else {
            let mut diagnostic = doc.diagnostic_at_value(
                Severity::Error,
                "rstack.service.connection-migration-file",
                pointer,
                "A file in the migrations folder does not match NNNN_name.sql.",
                "Rename the file to match ^[0-9]{4}_[a-z0-9_-]+\\.sql$ (for example, 0001_init.sql) or remove it from the migrations folder.",
            );
            diagnostic.related.push(Related {
                file: entry_path.display().to_string(),
                line: None,
                column: None,
                path: String::new(),
                message: "expected a file matching ^[0-9]{4}_[a-z0-9_-]+\\.sql$".into(),
            });
            findings.found.push(diagnostic);
            continue;
        };
        if let Some((first_name, first_path)) = ordered.get(&version) {
            let mut diagnostic = doc.diagnostic_at_value(
                Severity::Error,
                "rstack.service.connection-migration-duplicate",
                pointer,
                &format!("Migration number {version:04} is repeated by {first_name} and {name}."),
                &format!(
                    "Give {name} a distinct four-digit prefix or combine it with {first_name}."
                ),
            );
            diagnostic.related.push(Related {
                file: first_path.display().to_string(),
                line: None,
                column: None,
                path: String::new(),
                message: format!("first migration with number {version:04}"),
            });
            diagnostic.related.push(Related {
                file: entry_path.display().to_string(),
                line: None,
                column: None,
                path: String::new(),
                message: format!("duplicate migration with number {version:04}"),
            });
            findings.found.push(diagnostic);
            continue;
        }
        ordered.insert(version, (name.to_owned(), entry_path));
    }
    if findings.found.len() != before {
        return None;
    }
    Some(CompiledMigrations {
        directory: resolved,
        files: ordered.into_values().map(|(name, _)| name).collect(),
    })
}

/// Parse the 4-digit version prefix from a migration file matching
/// `^[0-9]{4}_[a-z0-9_-]+\.sql$`.
pub fn migration_version(name: &str) -> Option<u16> {
    let stem = name.strip_suffix(".sql")?;
    let bytes = stem.as_bytes();
    if bytes.len() < 6 || bytes[4] != b'_' {
        return None;
    }
    if !bytes[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if !bytes[5..].iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
    }) {
        return None;
    }
    stem[..4].parse().ok()
}

/// The warning for a page caller with no roles.
fn any_signed_in_person(findings: &mut FunctionFindings<'_>, member: &str) {
    findings.warn(
        member,
        "rstack.service.function-any-signed-in-person",
        "Any signed-in person may call this function from a page.",
        "List the human roles that may call it under callers.page.roles.",
    );
}

/// How a function names one of the service's products: a BReg project by
/// its ID, the one Evidence or Flow project by its kind and each of
/// several by its ID, and any other product by its kind.
fn product_spelling(product: &Product, products: &[Product]) -> String {
    match product.product {
        "breg" => product.id.as_str().to_owned(),
        _ => role_key(product, products).to_owned(),
    }
}

/// The key under which a role lists its access profiles for this project. A
/// service with several projects of one kind names each by its ID, so that a
/// profile for one never opens another.
pub(crate) fn role_key<'a>(product: &'a Product, products: &[Product]) -> &'a str {
    let several = products
        .iter()
        .filter(|other| other.product == product.product)
        .nth(1)
        .is_some();
    if several {
        product.id.as_str()
    } else {
        product.product
    }
}

/// A secret name: 1 to 63 lower-case letters, digits and hyphens, starting
/// with a letter. Every such name is also a local identifier.
fn secret_name(name: &str) -> Option<LocalId> {
    let mut characters = name.chars();
    let valid = name.len() <= 63
        && characters
            .next()
            .is_some_and(|first| first.is_ascii_lowercase())
        && characters.all(|next| next.is_ascii_lowercase() || next.is_ascii_digit() || next == '-');
    if valid {
        LocalId::new(name).ok()
    } else {
        None
    }
}

/// A lower-case DNS name, without scheme, port or path.
fn host_name(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

/// `civil-register` as `civilRegister`.
fn camel_case(id: &str) -> String {
    let mut parts = id.split('-');
    let mut member = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let mut chars = part.chars();
        if let Some(letter) = chars.next() {
            member.push(letter.to_ascii_uppercase());
            member.push_str(chars.as_str());
        }
    }
    member
}

struct ServiceDocument {
    file: PathBuf,
    workspace: PathBuf,
    decoded: Decoded<ServiceFile>,
    roles: ServiceRoles,
    declaration_digest: String,
    bytes: Vec<u8>,
}

fn read_service(file: &Path, workspace: Option<&Path>) -> Result<ServiceDocument, Report> {
    // Refusals name the path as written, never where a link resolves.
    let authored = file;
    let file = file.canonicalize().map_err(|_| unreadable(authored))?;
    let directory = file.parent().ok_or_else(|| unreadable(&file))?;
    let workspace = match workspace {
        Some(root) => root.canonicalize().map_err(|_| unreadable(root))?,
        None => directory.to_owned(),
    };
    if !file.starts_with(&workspace) || !workspace.is_dir() {
        return Err(unreadable(authored));
    }
    let bytes = read(&file)?;
    let (decoded, roles) = decode_service(&file.display().to_string(), &bytes)?;
    Ok(ServiceDocument {
        file,
        workspace,
        decoded,
        roles,
        declaration_digest: declaration_digest(&bytes),
        bytes,
    })
}

fn decode_service(
    source: &str,
    bytes: &[u8],
) -> Result<(Decoded<ServiceFile>, ServiceRoles), Report> {
    let reader = || Reader::new(source);
    let decoded = reader()
        .with_hook(&mut AuthoredExpressions)
        .decode::<ServiceFile>(bytes, &Expect::one(&SERVICE_FORMAT))
        .map_err(|report| {
            // The retired list of function IDs is named with the mapping
            // that replaces it.
            let Ok(document) = reader()
                .with_hook(&mut AuthoredExpressions)
                .read(bytes, &Expect::one(&SERVICE_FORMAT))
            else {
                return report;
            };
            let value = document.to_json_value();
            let Some(items) = value.get("functions").and_then(Value::as_array) else {
                return report;
            };
            // The IDs are repeated only when each is a function ID.
            let ids = items
                .iter()
                .map(|item| {
                    item.as_str()
                        .filter(|id| LocalId::new(*id).is_ok())
                        .map(|id| format!("{id}: {{}}"))
                })
                .collect::<Option<Vec<_>>>()
                .filter(|ids| !ids.is_empty());
            let example = match ids {
                Some(ids) => format!("Write the same IDs as a map: functions: {{{}}}.", ids.join(", ")),
                None => "Write each function ID as a key with its declaration, such as functions: {renew: {}}.".to_owned(),
            };
            problem(
                &document,
                "rstack.service.function-list-form",
                "/functions",
                "functions is a map since v0.53.0.",
                &format!("{example} Without callers, any signed-in person may call a function from a page."),
            )
        })?;
    let roles = if decoded.value.roles.is_some() {
        roles_from_document(&decoded.document)?
    } else {
        ServiceRoles::new()
    };
    Ok((decoded, roles))
}

/// The one product inventory of a development directory: the `products` of
/// its `dev.yaml`, or else those of a sibling `service.yaml`. Returns the
/// document that declares the inventory and its entries.
/// The products a development run starts and the document that declares them.
pub fn development_inventory(
    root: &Path,
    settings: &Document,
) -> Result<(Document, Vec<Product>), Report> {
    let service_file = root.join("service.yaml");
    let service = service_file
        .exists()
        .then(|| read_service(&service_file, Some(root)))
        .transpose()?;
    if settings.span_of("/products").is_some() {
        if let Some(service) = service
            .as_ref()
            .filter(|service| service.decoded.value.products.is_some())
        {
            return Err(two_inventories(settings, &service.decoded.document));
        }
        return Ok((settings.clone(), dev_inventory(root, settings)?));
    }
    let Some(ServiceDocument {
        file,
        workspace,
        decoded,
        ..
    }) = service
    else {
        return Err(problem(
            settings,
            "rstack.service.projects",
            "/products",
            "The development plan needs product projects.",
            "Declare the native products to start under products in service.yaml and set their audiences in dev.yaml.",
        ));
    };
    let directory = file
        .parent()
        .expect("a readable service file has a directory");
    let references = decoded.value.products.ok_or_else(|| {
        problem(
            &decoded.document,
            "rstack.service.projects",
            "/products",
            "The development plan needs product projects.",
            "Declare the native products to start in dev.yaml or service.yaml.",
        )
    })?;
    let entries = products(references, &decoded.document, directory, &workspace)?;
    Ok((decoded.document, entries))
}

/// The products declared in development settings, resolved against their
/// directory.
fn dev_inventory(root: &Path, settings: &Document) -> Result<Vec<Product>, Report> {
    if settings
        .to_json_value()
        .pointer("/products")
        .is_some_and(Value::is_array)
    {
        return Err(problem(
            settings,
            "rstack.dev.products-list",
            "/products",
            "The development products are a mapping of product kinds, not a list.",
            "Write each product as products.<kind>.projects.<member>.path for breg, evidence and flow, or products.<kind>.path for every other kind, and move its audience to audiences.<member>.",
        ));
    }
    let workspace = root.canonicalize().map_err(|_| unreadable(root))?;
    let references = settings.decode_at::<ProductReferences>("/products")?;
    products(references, settings, &workspace, &workspace)
}

fn two_inventories(settings: &Document, service: &Document) -> Report {
    let mut report = problem(
        settings,
        "rstack.service.dev-products",
        "/products",
        "The service file already declares the development products.",
        "Declare the products in one file: remove them from these development settings, or from service.yaml.",
    );
    if let Some(diagnostic) = report.diagnostics_mut().first_mut() {
        service.add_related_value(diagnostic, "/products", "the service file's products");
    }
    report
}

fn read_settings(root: &Path) -> Result<Document, Report> {
    let file = root.join("dev.yaml");
    Reader::new(file.display().to_string())
        .with_hook(&mut AuthoredExpressions)
        .read(&read(&file)?, &Expect::one(&DEV_FORMAT))
}

/// The native component kinds the launcher needs to select a development host.
pub fn development_product_kinds(root: &Path) -> Result<Vec<&'static str>, Report> {
    let (_, entries) = development_inventory(root, &read_settings(root)?)?;
    Ok(entries.into_iter().map(|entry| entry.product).collect())
}

/// Apply the directory's product inventory to dev.yaml while leaving native
/// dev validation to its runner.
pub fn development_plan(root: &Path, settings: &Document) -> Result<DevelopmentPlan, Report> {
    development_plan_with_review(root, settings, None)
}

pub fn development_plan_with_review(
    root: &Path,
    settings: &Document,
    inspect_review: Option<&ReviewInspector<'_>>,
) -> Result<DevelopmentPlan, Report> {
    let (inventory, entries) = development_inventory(root, settings)?;
    let review = inspect_dev_review(settings, &inventory, &entries, inspect_review)?;
    project_dev(root, settings, &entries, &inventory, &review)
}

fn inspect_dev_review(
    settings: &Document,
    inventory: &Document,
    entries: &[Product],
    inspect_review: Option<&ReviewInspector<'_>>,
) -> Result<Vec<ReviewWiring>, Report> {
    match inspect_review {
        Some(inspect)
            if settings.span_of("/products").is_none() && needs_review_wiring(settings) =>
        {
            inspect(inventory, entries)
        }
        _ => Ok(Vec::new()),
    }
}

const REVIEW_AUTHORITY: &str = "/bindings/bregReviewAuthority";
const CONTEXT_PROVIDER: &str = "/bindings/caseworkContextProvider";
const REVIEW_AUTHORITIES: &str = "/bindings/bregReviewAuthorities";
const CONTEXT_PROVIDERS: &str = "/bindings/caseworkContextProviders";

fn needs_review_wiring(settings: &Document) -> bool {
    names_every_review_pair(settings)
        || [
            (REVIEW_AUTHORITY, &["id"][..]),
            (CONTEXT_PROVIDER, &["id", "action"][..]),
        ]
        .into_iter()
        .any(|(pointer, fields)| {
            settings.root().pointer(pointer).is_some_and(|binding| {
                matches!(binding.value, registry_platform_yaml::NodeValue::Mapping(_))
                    && fields.iter().any(|field| binding.get(field).is_none())
            })
        })
}

/// Whether the settings use the maps that name every review pair.
fn names_every_review_pair(settings: &Document) -> bool {
    [REVIEW_AUTHORITIES, CONTEXT_PROVIDERS]
        .into_iter()
        .any(|pointer| settings.span_of(pointer).is_some())
}

/// Resolve the Session file with the same workspace boundary as a service plan.
#[cfg(any(feature = "service-authoring", test))]
pub fn declared_session(doc: &Document) -> Result<Option<PathBuf>, Report> {
    if doc.root().pointer("/session").is_none() {
        return Ok(None);
    }
    let file = Path::new(doc.file());
    let root = file.parent().ok_or_else(|| unreadable(file))?;
    let path: PathBuf = doc.decode_at("/session")?;
    resolve(doc, root, root, &path, "/session", false).map(Some)
}

/// Identity generation needs only the Flow projects. A deployment can
/// carry facts for other products without copying their project directories.
#[cfg(any(feature = "service-authoring", test))]
pub(crate) fn flow_projects(doc: &Document) -> Result<Vec<Product>, Report> {
    if doc.root().pointer("/products/flow").is_none() {
        return Ok(Vec::new());
    }
    let file = Path::new(doc.file());
    let root = file.parent().ok_or_else(|| unreadable(file))?;
    let references = ProductReferences {
        flow: Some(doc.decode_at("/products/flow")?),
        ..Default::default()
    };
    products(references, doc, root, root)
}

fn products(
    references: ProductReferences,
    doc: &Document,
    directory: &Path,
    workspace: &Path,
) -> Result<Vec<Product>, Report> {
    compile_products(references, doc, |path, pointer, manifest| {
        product_path(doc, directory, workspace, path, pointer, manifest)
    })
}

fn compile_products(
    references: ProductReferences,
    doc: &Document,
    resolve_project: impl Fn(&Path, &str, &str) -> Result<PathBuf, Report>,
) -> Result<Vec<Product>, Report> {
    let mut entries = Vec::new();
    let mut members = BTreeMap::new();
    let (casework, casework_projects) = match references.casework {
        Some(CaseworkProjects {
            path: Some(path),
            projects: None,
        }) => (Some(ProjectReference { path }), None),
        Some(CaseworkProjects {
            path: None,
            projects: Some(projects),
        }) => (None, Some(NamedProjects { projects })),
        Some(_) => {
            return Err(problem(
                doc,
                "rstack.service.projects",
                "/products/casework",
                "Casework takes either one path or named projects.",
                "Write casework.path for one project, or casework.projects.<id>.path for each of several.",
            ))
        }
        None => (None, None),
    };
    for (kind, label, manifest, named) in [
        ("breg", "BReg", "registry.yaml", references.breg),
        ("evidence", "Evidence", "evidence.yaml", references.evidence),
        ("flow", "Flow", "flow.yaml", references.flow),
        ("casework", "Casework", "casework.yaml", casework_projects),
    ] {
        if let Some(named) = named {
            let pointer = format!("/products/{kind}/projects");
            // One Casework project keeps the product's own client member.
            // Each of several has one of its own.
            let has_member = kind == "breg" || (kind == "casework" && named.projects.len() > 1);
            if named.projects.is_empty() {
                return Err(problem(
                    doc,
                    "rstack.service.projects",
                    &pointer,
                    "Declare at least one project for this product.",
                    "Add a named project with a path to its native project directory.",
                ));
            }
            for (id, reference) in named.projects {
                let pointer = format!("{pointer}/{}", id.as_str());
                let member = if has_member || id.as_str() != kind {
                    let member = client_member(&id, label, doc, &pointer, &mut members)?;
                    has_member.then_some(member)
                } else {
                    None
                };
                let source = format!("{pointer}/path");
                let project = resolve_project(&reference.path, &source, manifest)?;
                entries.push(Product {
                    id,
                    product: kind,
                    project,
                    member,
                    source,
                });
            }
        }
    }
    for (kind, manifest, reference) in [
        ("adapter", "project.yaml", references.adapter),
        ("casework", "casework.yaml", casework),
        ("discovery", "origins.yaml", references.discovery),
        ("documents", "documents.yaml", references.documents),
        (
            "notifications",
            "notifications.yaml",
            references.notifications,
        ),
        (
            "document-generation",
            "document-generation.yaml",
            references.document_generation,
        ),
        ("booking", "booking.yaml", references.booking),
    ] {
        if let Some(reference) = reference {
            let source = format!("/products/{}/path", camel_case(kind));
            let project = resolve_project(&reference.path, &source, manifest)?;
            entries.push(Product {
                id: LocalId::new(kind).expect("product kind is a local identifier"),
                product: kind,
                project,
                member: None,
                source,
            });
        }
    }
    if entries.is_empty() {
        return Err(problem(
            doc,
            "rstack.service.projects",
            "/products",
            "Declare at least one product project.",
            "Add a product and its native project directory.",
        ));
    }
    let mut ids = BTreeSet::new();
    for entry in &entries {
        if !ids.insert(&entry.id) {
            return Err(problem(
                doc,
                "rstack.service.product-id",
                &entry.source,
                "Each service product needs a distinct project ID.",
                "Choose a project ID unused by any other service product.",
            ));
        }
        if entry.id.as_str() != entry.product && known_role_product(entry.id.as_str()) {
            return Err(problem(
                doc,
                "rstack.service.product-id",
                &entry.source,
                &format!("This project has the name of another product, {}. A role or function that names it could mean either.", entry.id.as_str()),
                "Choose a project ID that is not the name of a product.",
            ));
        }
    }
    Ok(entries)
}

fn client_member(
    id: &LocalId,
    label: &str,
    doc: &Document,
    pointer: &str,
    members: &mut BTreeMap<String, LocalId>,
) -> Result<String, Report> {
    let member = camel_case(id.as_str());
    if RESERVED_CLIENT_MEMBERS.contains(&member.as_str()) {
        return Err(problem(
            doc,
            "rstack.service.client-member",
            pointer,
            &format!("This {label} project name conflicts with the reserved TypeScript client member '{member}'."),
            "Choose a distinct local project ID and update its references in the service.",
        ));
    }
    // The inventory reports repeated IDs at the project path. Here we
    // catch distinct IDs that become the same client member.
    if members
        .insert(member.clone(), id.clone())
        .is_some_and(|previous| &previous != id)
    {
        return Err(problem(
            doc,
            "rstack.service.client-member",
            pointer,
            &format!(
                "This {label} project name produces the same client member as another project."
            ),
            "Choose distinct project names after converting hyphens to camel case.",
        ));
    }
    Ok(member)
}

fn product_path(
    doc: &Document,
    directory: &Path,
    workspace: &Path,
    path: &Path,
    pointer: &str,
    manifest: &str,
) -> Result<PathBuf, Report> {
    let project = resolve(doc, directory, workspace, path, pointer, true)?;
    resolve(doc, &project, &project, Path::new(manifest), pointer, false)?;
    Ok(project)
}

fn client_arguments(
    products: &[Product],
    checked_routes: Option<&Path>,
    selections: &[String],
) -> Result<Vec<String>, Report> {
    let mut arguments = Vec::new();
    for product in products {
        match (product.product, &product.member) {
            ("casework", None) => arguments.extend(["--products".into(), "casework".into()]),
            ("casework", Some(member)) => {
                arguments.extend(["--casework-project".into(), member.clone()]);
            }
            (_, Some(member)) => {
                arguments.push("--register".into());
                arguments.push(format!("{member}={}", product.project.display()));
            }
            (_, None) => {}
        }
    }
    if let Some(file) = checked_routes {
        let file = file.canonicalize().map_err(|_| unreadable(file))?;
        if !file.is_file() {
            return Err(unreadable(&file));
        }
        arguments.extend(["--session-routes".into(), file.display().to_string()]);
        let mut overrides = BTreeMap::new();
        for selection in selections {
            let Some((id, route)) = selection.split_once('=') else {
                return Err(route_selection_error());
            };
            if LocalId::new(route).is_err() || overrides.insert(id, route).is_some() {
                return Err(route_selection_error());
            }
        }
        for product in products {
            let id = product.id.as_str();
            let route = overrides.remove(id).unwrap_or(id);
            let member = product.member.as_deref().unwrap_or(product.product);
            arguments.extend(["--session-route".into(), format!("{member}={route}")]);
        }
        if !overrides.is_empty() {
            return Err(route_selection_error());
        }
    }
    Ok(arguments)
}

fn route_selection_error() -> Report {
    Report::new(vec![Diagnostic::error(
        "rstack.service.route-selection",
        "",
        "A --session-route override is invalid, repeated or names an unknown product.",
        "Use --session-route PRODUCT-ID=ROUTE-ID once for each product whose route ID differs.",
    )])
}

pub struct DevelopmentPlan {
    pub native: Value,
    pub sources: DevelopmentSources,
    /// The shorthand bindings were resolved from the service's review pair.
    pub automatic_review: bool,
    /// The Flow projects to check for development hosting.
    pub flows: DevelopmentFlows,
}

/// Flow projects and the document that names them.
pub struct DevelopmentFlows {
    pub inventory: Document,
    pub projects: Vec<Product>,
}

impl DevelopmentFlows {
    /// Whether a role names one of these projects under `key`.
    pub fn names(&self, key: &str) -> bool {
        key == "flow"
            || self
                .projects
                .iter()
                .any(|project| project.id.as_str() == key)
    }
}

pub struct DevelopmentSources {
    inventory: Document,
    products: Vec<ProductSource>,
}

struct ProductSource {
    project: String,
    audience: String,
}

impl DevelopmentSources {
    /// Locate a native plan field in the settings or the inventory document.
    pub fn locate<'a>(&'a self, settings: &'a Document, path: &'a str) -> (&'a Document, &'a str) {
        if path == "/products" {
            return (&self.inventory, path);
        }
        if let Some(rest) = path.strip_prefix("/products/") {
            let (index, field) = rest.split_once('/').unwrap_or((rest, ""));
            if let Some(source) = index
                .parse::<usize>()
                .ok()
                .and_then(|i| self.products.get(i))
            {
                return if field == "audience" {
                    (settings, &source.audience)
                } else {
                    (&self.inventory, &source.project)
                };
            }
        }
        (settings, path)
    }
}

fn project_dev(
    root: &Path,
    doc: &Document,
    products: &[Product],
    inventory: &Document,
    reviews: &[ReviewWiring],
) -> Result<DevelopmentPlan, Report> {
    if products.is_empty() {
        return Err(problem(
            inventory,
            "rstack.service.projects",
            "/products",
            "The development plan needs product projects.",
            "Declare the native products to start in dev.yaml or service.yaml.",
        ));
    }
    let (flows, products): (Vec<_>, Vec<_>) = products
        .iter()
        .partition(|product| product.product == "flow");
    let flows = DevelopmentFlows {
        inventory: inventory.clone(),
        projects: flows.into_iter().cloned().collect(),
    };
    let mut audiences = doc.decode_at::<BTreeMap<LocalId, ExternalId>>("/audiences")?;
    let mut kinds = BTreeMap::new();
    for product in &products {
        *kinds.entry(product.product).or_insert(0) += 1;
    }
    let mut native_products = Vec::new();
    let mut sources = Vec::new();
    for &product in &products {
        let repeated = kinds[product.product] > 1;
        if repeated && !matches!(product.product, "breg" | "evidence") {
            return Err(problem(
                inventory,
                "rstack.service.dev-product",
                &product.source,
                &format!(
                    "The development runner starts one project of this kind. The service names {}.",
                    products
                        .iter()
                        .filter(|entry| entry.product == product.product)
                        .map(|entry| entry.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                "Use multiple projects only for BReg or Evidence. To try one of these, name it alone in the service file of a development directory.",
            ));
        }
        let relative = product.project.strip_prefix(root).map_err(|_| {
            problem(
                inventory,
                "rstack.service.dev-root",
                &product.source,
                "The development runner requires project paths inside the development directory.",
                "Put the development settings next to or above the product projects.",
            )
        })?;
        let project = if relative == Path::new("") {
            Path::new(".")
        } else {
            relative
        };
        let Some(audience) = audiences.remove(&product.id) else {
            return Err(problem(
                doc,
                "rstack.service.dev-audience",
                "/audiences",
                "A development product needs an audience.",
                "Set audiences for all declared product IDs.",
            ));
        };
        let mut native =
            json!({"product": product.product, "project": project, "audience": audience});
        if repeated {
            native["id"] = json!(product.id);
        }
        native_products.push(native);
        sources.push(ProductSource {
            project: product.source.clone(),
            audience: format!("/audiences/{}", product.id.as_str()),
        });
    }
    if let Some((extra, _)) = audiences.first_key_value() {
        let (message, action) = if flows.projects.iter().any(|flow| &flow.id == extra) {
            (
                "A development audience names a Flow project. The run assigns its own Flow audience.",
                "Remove this audience. The run checks the Flow project without it.",
            )
        } else {
            (
                "A development audience names an unknown product.",
                "Remove the audience or add its product to the inventory.",
            )
        };
        return Err(problem(
            doc,
            "rstack.service.dev-audience",
            &format!("/audiences/{}", extra.as_str()),
            message,
            action,
        ));
    }
    let mut dev = doc.to_json_value();
    // Resolve authored owner IDs before the projection drops singleton IDs.
    // Repeated projects retain their IDs as native keys.
    if let Some(bindings) = dev
        .pointer_mut("/bindings/flow")
        .and_then(Value::as_object_mut)
    {
        for (id, binding) in bindings {
            if !flows.projects.iter().any(|flow| flow.id.as_str() == id) {
                return Err(problem(
                    doc,
                    "rstack.service.dev-product",
                    &format!("/bindings/flow/{id}"),
                    "This binding names an undeclared Flow project.",
                    "Use the project ID from products.flow.projects or remove the binding.",
                ));
            }
            if let Some(providers) = binding.get_mut("providers").and_then(Value::as_object_mut) {
                for (alias, provider) in providers {
                    let Some(owner) = provider.get("owner").and_then(Value::as_str) else {
                        continue;
                    };
                    if let Some(entry) = products.iter().find(|p| p.id.as_str() == owner) {
                        if kinds[entry.product] == 1 {
                            provider["owner"] = json!(entry.product);
                        }
                    } else if kinds.contains_key(owner) {
                        return Err(problem(
                            doc,
                            "rstack.service.dev-product",
                            &format!("/bindings/flow/{id}/providers/{alias}/owner"),
                            "The owner must name its declared project ID.",
                            "Use the owner project ID from products.",
                        ));
                    }
                }
            }
        }
    }
    let automatic_review = connect_review(doc, &mut dev, reviews)?;
    let dev_mapping = dev
        .as_object_mut()
        .expect("the reader checked the envelope");
    dev_mapping.remove("audiences");
    dev_mapping.insert("products".to_owned(), Value::Array(native_products));
    Ok(DevelopmentPlan {
        native: dev,
        automatic_review,
        sources: DevelopmentSources {
            inventory: inventory.clone(),
            products: sources,
        },
        flows,
    })
}

/// A review binding that the development plan cannot connect.
fn binding_refusal(settings: &Document, pointer: &str, message: &str, next: &str) -> Report {
    problem(
        settings,
        "rstack.service.review-binding",
        pointer,
        message,
        next,
    )
}

/// Fill the review bindings from the service's review pairs. Returns whether
/// the pairs came from the service rather than from complete settings.
fn connect_review(
    settings: &Document,
    dev: &mut Value,
    reviews: &[ReviewWiring],
) -> Result<bool, Report> {
    const DEPLOYMENT_REF: &str = "/bindings/caseworkContextProvider/deploymentRef";
    if settings.span_of(DEPLOYMENT_REF).is_some() {
        return Err(binding_refusal(
            settings,
            DEPLOYMENT_REF,
            "The provider's deployment binding key is declared in the Casework project.",
            "Remove deploymentRef from dev.yaml.",
        ));
    }
    const ONE_AUTHORITY: &str = "/bindings/caseworkContextProvider/reviewAuthority";
    if settings.span_of(ONE_AUTHORITY).is_some() {
        return Err(binding_refusal(
            settings,
            ONE_AUTHORITY,
            "The review authority of an Action is declared in the BReg project.",
            "Remove reviewAuthority from dev.yaml.",
        ));
    }
    if !needs_review_wiring(settings) {
        return Ok(false);
    }
    if reviews.is_empty() {
        return Err(binding_refusal(
            settings,
            "/bindings",
            "The abbreviated review bindings require one exact authored review pair in service.yaml.",
            "Resolve the service review wiring or supply the complete explicit bindings.",
        ));
    }
    const EXTERNAL_JWKS: &str = "/externalJwksUri";
    if settings.span_of(EXTERNAL_JWKS).is_some() {
        return Err(binding_refusal(
            settings,
            EXTERNAL_JWKS,
            "The abbreviated review bindings need the run's own key set, so they cannot use externalJwksUri.",
            "Remove externalJwksUri and use a runner-managed issuer, or supply the complete explicit bindings.",
        ));
    }
    if names_every_review_pair(settings) {
        connect_every_review(settings, dev, reviews)?;
        return Ok(true);
    }
    let [review] = reviews else {
        let actions = reviews
            .iter()
            .map(|review| review.action.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(binding_refusal(
            settings,
            "/bindings",
            &format!("These bindings connect one review pair. The service has a pair for each of the BReg Actions {actions}."),
            "Name every pair under bregReviewAuthorities and caseworkContextProviders, each with its own identity.",
        ));
    };
    for (binding, field, expected) in [
        (REVIEW_AUTHORITY, "id", &review.authority),
        (CONTEXT_PROVIDER, "id", &review.context_provider),
        (CONTEXT_PROVIDER, "action", &review.action),
    ] {
        let value = dev
            .pointer_mut(binding)
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                binding_refusal(
                    settings,
                    "/bindings",
                    "The local review connector requires both machine bindings.",
                    "Supply bregReviewAuthority and caseworkContextProvider with their local identities.",
                )
            })?;
        if let Some(authored) = value.get(field) {
            if authored.as_str() != Some(expected.as_str()) {
                return Err(binding_refusal(
                    settings,
                    &format!("{binding}/{field}"),
                    "This explicit binding value conflicts with the authored review pair.",
                    "Remove this value to use the service review wiring, or supply complete explicit bindings.",
                ));
            }
        } else {
            value.insert(field.into(), json!(expected));
        }
    }
    check_local_producer(settings, dev, REVIEW_AUTHORITY, review)?;
    if review.deployment_ref.as_str() != review.context_provider.as_str() {
        dev.pointer_mut(CONTEXT_PROVIDER)
            .and_then(Value::as_object_mut)
            .expect("the connector checked the mapping")
            .insert("deploymentRef".into(), json!(review.deployment_ref));
    }
    Ok(true)
}

/// Connect the maps that name every review pair. Their keys must be exactly
/// the authorities and providers of the service's pairs, so that no pair runs
/// unconnected and no entry reaches a project the service did not select.
fn connect_every_review(
    settings: &Document,
    dev: &mut Value,
    reviews: &[ReviewWiring],
) -> Result<(), Report> {
    for single in [REVIEW_AUTHORITY, CONTEXT_PROVIDER] {
        if settings.span_of(single).is_some() {
            return Err(binding_refusal(
                settings,
                single,
                "The review bindings name one pair and also a map of pairs.",
                "Move this binding into the map under the ID of its authority or provider.",
            ));
        }
    }
    for (map, derived, expected) in [
        (
            REVIEW_AUTHORITIES,
            &["id"][..],
            reviews
                .iter()
                .map(|review| review.authority.as_str())
                .collect::<BTreeSet<_>>(),
        ),
        (
            CONTEXT_PROVIDERS,
            &["id", "action", "deploymentRef", "reviewAuthority"][..],
            reviews
                .iter()
                .map(|review| review.context_provider.as_str())
                .collect(),
        ),
    ] {
        let entries = settings
            .root()
            .pointer(map)
            .and_then(|entries| match &entries.value {
                registry_platform_yaml::NodeValue::Mapping(entries) => Some(entries),
                _ => None,
            });
        let named = entries
            .into_iter()
            .flatten()
            .map(|entry| entry.key.as_str())
            .collect::<BTreeSet<_>>();
        if let Some(unknown) = named.difference(&expected).next() {
            return Err(binding_refusal(
                settings,
                &format!(
                    "{map}/{}",
                    registry_platform_yaml::escape_pointer_segment(unknown)
                ),
                "This entry names no review pair of the service.",
                &format!(
                    "Use the IDs {}.",
                    expected.iter().copied().collect::<Vec<_>>().join(", ")
                ),
            ));
        }
        if let Some(missing) = expected.difference(&named).next() {
            return Err(binding_refusal(
                settings,
                if entries.is_some() { map } else { "/bindings" },
                &format!("The review pair of {missing} has no binding, so its reviews could not be completed."),
                &format!("Add {missing} with its own identity to {}.", map.trim_start_matches("/bindings/")),
            ));
        }
        for name in named {
            for member in derived {
                let pointer = format!("{map}/{name}/{member}");
                if settings.span_of(&pointer).is_some() {
                    return Err(binding_refusal(
                        settings,
                        &pointer,
                        "The service's review pairs supply this value.",
                        "Remove this value.",
                    ));
                }
            }
        }
    }
    for review in reviews {
        let authority = format!("{REVIEW_AUTHORITIES}/{}", review.authority);
        check_local_producer(settings, dev, &authority, review)?;
        let producer = dev
            .pointer(&format!("{authority}/producer"))
            .and_then(Value::as_str)
            .and_then(|producer| LocalId::new(producer).ok())
            .expect("the producer was checked");
        if reviews.iter().any(|other| {
            other.authority != review.authority
                && other.admitted_producer_issuers.contains_key(&producer)
        }) {
            return Err(binding_refusal(
                settings,
                &format!("{authority}/producer"),
                "Casework also trusts this producer for the reviews of another authority.",
                "Give each review authority a producer that is trusted for its own policies only.",
            ));
        }
        dev.pointer_mut(&authority)
            .and_then(Value::as_object_mut)
            .expect("the producer was read from the mapping")
            .insert("id".into(), json!(review.authority));
        // A provider pins the contract of one Action, so no other pair has it.
        let pointer = format!("{CONTEXT_PROVIDERS}/{}", review.context_provider);
        let provider = dev
            .pointer_mut(&pointer)
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                binding_refusal(
                    settings,
                    &pointer,
                    "A context provider binding needs its machine identity.",
                    "Set identity to a person with the provider's BReg status role.",
                )
            })?;
        provider.insert("id".into(), json!(review.context_provider));
        provider.insert("action".into(), json!(review.action));
        provider.insert("reviewAuthority".into(), json!(review.authority));
        if review.deployment_ref.as_str() != review.context_provider.as_str() {
            provider.insert("deploymentRef".into(), json!(review.deployment_ref));
        }
    }
    Ok(())
}

/// Check that the producer of the authority binding at `binding` is trusted
/// for this pair, with an issuer the run can use.
fn check_local_producer(
    settings: &Document,
    dev: &Value,
    binding: &str,
    review: &ReviewWiring,
) -> Result<(), Report> {
    let field = format!("{binding}/producer");
    let guard_field = format!("{binding}/runIssuerBinding");
    let producer = dev.pointer(&field).and_then(Value::as_str);
    let Some(admitted_issuer) = producer
        .and_then(|producer| LocalId::new(producer).ok())
        .and_then(|producer| review.admitted_producer_issuers.get(&producer))
    else {
        return Err(binding_refusal(
            settings,
            if settings.span_of(&field).is_some() {
                &field
            } else {
                binding
            },
            "The local producer must be trusted for the authored policy and source namespace.",
            "Set producer to an existing trustedProducers entry that admits this policy and source.",
        ));
    };
    let guarded = dev.pointer(&guard_field).is_some_and(Value::is_object);
    if guarded
        && producer.is_some_and(|producer| {
            review
                .strict_policy_producers
                .iter()
                .any(|id| id.as_str() == producer)
        })
    {
        return Err(binding_refusal(
            settings,
            &guard_field,
            "This run issuer binding would change the digest of the Casework policy pinned by the BReg Action.",
            "Use a fixed issuer without rewriting the pinned policy's producers, or select the policy by ID alone in the BReg Action.",
        ));
    }
    match dev["issuer"].as_str() {
        Some("run") if !guarded => Err(binding_refusal(
            settings,
            if settings.span_of(&guard_field).is_some() {
                &guard_field
            } else {
                binding
            },
            "The selected BReg review producer needs its own runIssuerBinding to accept tokens from the run issuer.",
            "Supply the exact run issuer guards on this review authority, or use the fixed issuer of the selected Casework producer.",
        )),
        Some(issuer) if issuer != "run" && issuer != admitted_issuer.as_str() => {
            Err(binding_refusal(
                settings,
                "/issuer",
                "The fixed development issuer must match the selected Casework producer's issuer.",
                "Set issuer to the issuer pinned by the selected trustedProducers entry.",
            ))
        }
        _ => Ok(()),
    }
}

fn resolve(
    doc: &Document,
    directory: &Path,
    workspace: &Path,
    path: &Path,
    pointer: &str,
    is_directory: bool,
) -> Result<PathBuf, Report> {
    let expected = if is_directory {
        "directory inside the workspace"
    } else {
        "file inside the workspace"
    };
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(path_error(doc, pointer, expected));
    }
    directory
        .join(path)
        .canonicalize()
        .ok()
        .filter(|resolved| resolved.starts_with(workspace))
        .filter(|resolved| {
            if is_directory {
                resolved.is_dir()
            } else {
                resolved.is_file()
            }
        })
        .ok_or_else(|| path_error(doc, pointer, expected))
}

fn build_path(root: &Path, relative: &Path) -> Option<PathBuf> {
    let relative = relative.strip_prefix(".").unwrap_or(relative);
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return None;
    }
    let output = root.join(relative);
    for ancestor in output.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => {
                let existing = ancestor.canonicalize().ok()?;
                return (existing.is_dir() && existing.starts_with(root)).then_some(output);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    None
}

fn read(file: &Path) -> Result<Vec<u8>, Report> {
    if !file.is_file() {
        return Err(unreadable(file));
    }
    let mut bytes = Vec::new();
    File::open(file)
        .and_then(|file| {
            file.take(MAXIMUM_DOCUMENT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|_| unreadable(file))?;
    Ok(bytes)
}

fn unreadable(file: &Path) -> Report {
    let mut diagnostic = Diagnostic::error(
        "rstack.service.read",
        "",
        "The configuration path could not be opened.",
        "Choose a readable configuration file inside the workspace.",
    );
    diagnostic.source = Some(Source {
        file: file.display().to_string(),
        line: None,
        column: None,
    });
    Report::new(vec![diagnostic])
}

fn path_error(doc: &Document, pointer: &str, expected: &str) -> Report {
    problem(
        doc,
        "rstack.service.path",
        pointer,
        &format!("This path must resolve to a {expected}."),
        "Use a relative path and check the referenced project's layout.",
    )
}

fn problem(doc: &Document, code: &str, pointer: &str, message: &str, next: &str) -> Report {
    let mut diagnostic = Diagnostic::error(code, pointer, message, next);
    let position = doc.span_of(pointer).map(|span| span.start);
    diagnostic.source = Some(Source {
        file: doc.file().to_owned(),
        line: position.map(|position| position.line),
        column: position.map(|position| position.column),
    });
    doc.report_with([diagnostic])
}

/// One word of a command that a person copies into a shell.
#[cfg(any(feature = "service-authoring", test))]
pub(crate) fn shell_word(value: &str) -> String {
    let literal = !value.is_empty()
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || ['_', '.', '/', ':', '-'].contains(&character)
        });
    if literal {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests;
