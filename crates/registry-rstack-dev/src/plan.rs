// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use registry_platform_config::claims::{is_issuer_owned_claim, is_protocol_claim};
use registry_platform_config::contains_environment_expression;
use registry_platform_config::service_authoring::{
    inspect_review, review_policies_elsewhere, review_tool_failure, run_review_tool,
    ReviewToolFailure, ReviewToolOutput,
};
use registry_platform_config::service_compiler::{
    self as service, access_report::AccessReport, development_inventory,
    development_plan_with_review, DevelopmentFlows, DevelopmentSources,
};
use registry_platform_config::service_projects::{check_run_flows, test_flows, UnstartedFlow};
use registry_platform_httputil::{valid_resource_uri, valid_scope_token};
use registry_platform_yaml::{
    escape_pointer_segment, ApiVersion, BoundedU32, Document, EnvelopeRule, Expect, FormatSpec,
    Identified, LocalId, Reader, Refusal, RemovedKey, Report, ScalarHook, ScalarSite,
    SecretProvider, SecretReference, Severity, UniqueIdList, UniqueList,
};
#[cfg(feature = "schema")]
use registry_platform_yaml::{ExternalId, Url as PlatformUrl};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    io::Read,
    net::Ipv4Addr,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use super::refusal_steps::{self, UnrefusedRule};

/// Refuses every `${...}` substitution expression in a development file: the
/// plan and the journeys are read as written (CFG-SEC-2). Text that is not an
/// expression, such as a lone `${`, is accepted.
struct LiteralText {
    /// What to write instead, the refusal's suggested action.
    remedy: &'static str,
}

/// The remedy for a file whose values are written as they are meant.
const WRITE_THE_VALUE: &str = "Write the value in the file directly.";

impl LiteralText {
    fn check(&self, text: &str) -> std::result::Result<(), Refusal> {
        if contains_environment_expression(text) {
            return Err(Refusal {
                code: "config.substitution-not-allowed".to_owned(),
                message: "a `${...}` expression is written in a file BReg reads as written; \
                          substitution applies to runtime.yaml only"
                    .to_owned(),
                suggested_action: self.remedy.to_owned(),
            });
        }
        Ok(())
    }
}

impl ScalarHook for LiteralText {
    fn key(&mut self, site: &ScalarSite<'_>) -> std::result::Result<(), Refusal> {
        self.check(site.text)
    }

    fn value(&mut self, site: &ScalarSite<'_>) -> std::result::Result<Option<String>, Refusal> {
        self.check(site.text).map(|()| None)
    }
}
use url::Url as ParsedUrl;

pub(crate) const API_VERSION: &str = "id.registrystack.org/formats/rstack/dev/v1alpha1";
pub(crate) const KIND: &str = "RStackDev";
pub(crate) const JOURNEYS_API_VERSION: &str =
    "id.registrystack.org/formats/rstack/journeys/v1alpha1";
pub(crate) const JOURNEYS_KIND: &str = "RStackJourneys";

pub(crate) const FORMAT: FormatSpec<'static> = FormatSpec {
    kind: KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[
        RemovedKey {
            pointer: "/people/*/grants",
            replacement: "Assign roles under people.<id>.roles and declare those roles in service.yaml.",
        },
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
            replacement: "Use products.documentGeneration and the document-generation.yaml project file.",
        },
        RemovedKey {
            pointer: "/externalScheduling",
            replacement: "Use externalBooking and the matching Booking task grant.",
        },
        RemovedKey {
            pointer: "/journey",
            replacement: "Move the inline journey steps into a journeys file (for example dev-journeys.yaml, under `journeys`) and set `journeyFile` to its project-relative path.",
        },
        RemovedKey {
            pointer: "/preview/functions",
            replacement: "Remove `preview.functions`. Declare who may call each function under `functions.<id>.callers` in `service.yaml`. The preview serves every function with a page or machine caller.",
        },
        RemovedKey {
            pointer: "/preview/coordinatorFunctions",
            replacement: "Coordinator is retired. Keep existing cases on their original installation.",
        },
        RemovedKey {
            pointer: "/bindings/coordinatorReviewProducer",
            replacement: "Coordinator is retired. Keep existing cases on their original installation.",
        },
        RemovedKey {
            pointer: "/bindings/coordinatorBregClient",
            replacement: "Coordinator is retired. Keep existing cases on their original installation.",
        },
        RemovedKey {
            pointer: "/people/*/caseworkContext",
            replacement: "Remove `caseworkContext` and assign roles with separate BReg and Casework profiles in `service.yaml`. `rstack dev` issues one-audience tokens for each product and sends the BReg token in `Registry-Source-Authorization` when calling Casework.",
        },
    ],
};

pub(crate) const JOURNEYS_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: JOURNEYS_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(JOURNEYS_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

#[cfg(feature = "schema")]
pub(crate) fn schema() -> schemars::Schema {
    let mut generator = schemars::SchemaGenerator::default();
    let mut audiences = keyed_schema::<LocalId, ExternalId>(&mut generator);
    audiences.insert(
        "description".to_owned(),
        "Token audiences keyed by project ID: the member name under projects, or the product kind for a single path. Use an empty map for Flow alone.".into(),
    );
    let mut products =
        registry_platform_config::service_compiler::product_inventory_schema(&mut generator);
    products.insert(
        "description".to_owned(),
        "The products to start, as in service.yaml. Leave it out when a sibling service.yaml declares products.".into(),
    );
    let mut schema = generator.into_root_schema_for::<Plan<super::roles::AuthoredPerson>>();
    // The composed reader projects products and audiences into the native
    // product list before decoding Plan.
    let properties = schema
        .get_mut("properties")
        .and_then(Value::as_object_mut)
        .expect("Plan has a properties mapping");
    properties.insert("products".to_owned(), products.to_value());
    properties.insert("audiences".to_owned(), audiences.to_value());
    // The local connector may leave these structural members to the service
    // projection. Native plans and retained snapshots always carry the IDs.
    let definitions = schema
        .get_mut("$defs")
        .and_then(Value::as_object_mut)
        .expect("Plan has definitions");
    for (name, members) in [
        ("BregReviewAuthority", &["id"][..]),
        ("CaseworkContextProvider", &["id", "action"][..]),
    ] {
        definitions
            .get_mut(name)
            .and_then(|binding| binding.get_mut("required"))
            .and_then(Value::as_array_mut)
            .expect("a native review binding requires its IDs")
            .retain(|value| !value.as_str().is_some_and(|field| members.contains(&field)));
    }
    // In the maps for several review pairs the key is the ID, and the Action
    // comes from the service projection.
    let bindings = definitions
        .get_mut("Bindings")
        .and_then(|bindings| bindings.get_mut("properties"))
        .expect("Bindings has properties");
    for (map, members) in [
        ("bregReviewAuthorities", &["id"][..]),
        ("caseworkContextProviders", &["id", "action"][..]),
    ] {
        let entry = bindings[map]
            .get_mut("additionalProperties")
            .and_then(Value::as_object_mut)
            .expect("a review binding map describes its entries");
        let derived = members
            .iter()
            .map(|member| serde_json::json!({"required": [member]}))
            .collect::<Vec<_>>();
        entry.insert("not".to_owned(), serde_json::json!({"anyOf": derived}));
    }
    super::products::flow::projection_schemas(definitions);
    // The native product list item is internal once products is the mapping.
    definitions.remove("ProductPlan");
    let required = schema
        .get_mut("required")
        .and_then(Value::as_array_mut)
        .expect("Plan has required properties");
    required.retain(|property| property != "products");
    required.push("audiences".into());
    schema.insert(
        "allOf".to_owned(),
        serde_json::json!([{
            "if": {"properties":{"audiences":{"maxProperties":0}}},
            "then": {"properties":{
                "people":{"maxProperties":0},
                "products":{"required":["flow"],"maxProperties":1}
            }}
        }, {
            "if": {"required": ["preview"]},
            "then": {
                "properties": {"issuer": {"const": "run"}},
                "not": {"anyOf": [{"required": ["application"]}, {"required": ["products"]}]}
            }
        }]),
    );
    schema
}

#[cfg(feature = "schema")]
pub(crate) fn journeys_schema() -> schemars::Schema {
    schemars::schema_for!(JourneyFile)
}

#[cfg(feature = "schema")]
pub(super) fn keyed_schema<K: schemars::JsonSchema, V: schemars::JsonSchema>(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<K>(),
        "additionalProperties": generator.subschema_for::<V>(),
    })
}

#[cfg(feature = "schema")]
struct DerivedId;

#[cfg(feature = "schema")]
impl schemars::JsonSchema for DerivedId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "DerivedId".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "maxLength": 64,
            "pattern": "^[a-z][a-z0-9_-]{0,63}(\\.[a-z][a-z0-9_-]{0,63})+$",
            "description": "A dotted development journey step identifier whose segments are local identifiers.",
        })
    }
}

#[cfg(feature = "schema")]
fn step_id_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "anyOf": [
            generator.subschema_for::<LocalId>(),
            generator.subschema_for::<DerivedId>(),
        ],
    })
}

#[cfg(feature = "schema")]
fn capture_map_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let names = schemars::json_schema!({
        "allOf": [
            generator.subschema_for::<ExternalId>(),
            {
                "type": "string",
                "maxLength": 64,
                "pattern": "^[A-Za-z][A-Za-z0-9-]{0,63}$",
            },
        ],
    });
    schemars::json_schema!({
        "type": "object",
        "propertyNames": names,
        "additionalProperties": generator.subschema_for::<Capture>(),
    })
}

#[cfg(feature = "schema")]
fn schema_test_people_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let steps = schemars::json_schema!({
        "type": "object",
        "propertyNames": step_id_schema(generator),
        "additionalProperties": generator.subschema_for::<LocalId>(),
    });
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<LocalId>(),
        "additionalProperties": steps,
    })
}

#[cfg(feature = "schema")]
pub(super) fn display_name_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "allOf": [generator.subschema_for::<registry_platform_yaml::DisplayText>()],
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
    })
}

#[cfg(feature = "schema")]
pub(super) fn claims_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<ExternalId>(),
        "additionalProperties": true,
        "x-registry-passthrough": "Claim values are written into the development token as given.",
    })
}

#[cfg(feature = "schema")]
pub(super) fn scopes_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "items": generator.subschema_for::<ExternalId>(),
        "maxItems": 32,
        "uniqueItems": true,
    })
}

#[cfg(feature = "schema")]
fn expected_json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<ExternalId>(),
        "additionalProperties": true,
        "x-registry-passthrough": "Expected values are compared with the product response at the named JSON pointers.",
    })
}

#[cfg(feature = "schema")]
fn issuer_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "anyOf": [generator.subschema_for::<PlatformUrl>(), {"const": "run"}],
    })
}

/// An absolute ASCII URI of at most 256 characters. User information is left to
/// the reader.
#[cfg(feature = "schema")]
fn person_audience_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "format": "uri",
        "minLength": 1,
        "maxLength": 256,
        "pattern": "^[A-Za-z][A-Za-z0-9+.-]*:[A-Za-z0-9._~:/?\\[\\]@!$&'()*+,;=%-]+$",
    })
}

/// A product the development run can start.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub(super) enum Product {
    Breg,
    Casework,
    Evidence,
    Notifications,
    Booking,
    Documents,
    Adapter,
    DocumentGeneration,
    Discovery,
}

impl Product {
    pub(super) fn from_name(name: &str) -> Option<Self> {
        serde_json::from_value(Value::String(name.to_owned())).ok()
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Breg => "breg",
            Self::Casework => "casework",
            Self::Evidence => "evidence",
            Self::Notifications => "notifications",
            Self::Booking => "booking",
            Self::Documents => "documents",
            Self::Adapter => "adapter",
            Self::DocumentGeneration => "document-generation",
            Self::Discovery => "discovery",
        }
    }

    /// Fixed fields in product inventories and grant maps use camel case.
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::DocumentGeneration => "documentGeneration",
            _ => self.name(),
        }
    }

    pub(super) fn runtime_api_version(self) -> String {
        let version = match self {
            Self::Breg | Self::Casework | Self::Evidence | Self::Discovery => "v1",
            Self::Notifications
            | Self::Booking
            | Self::Documents
            | Self::Adapter
            | Self::DocumentGeneration => "v1alpha1",
        };
        format!(
            "id.registrystack.org/formats/{}/runtime/{version}",
            self.name()
        )
    }

    pub(super) fn manifest(self) -> &'static str {
        match self {
            Self::Breg => "registry.yaml",
            Self::Casework => "casework.yaml",
            Self::Evidence => "evidence.yaml",
            Self::Notifications => "notifications.yaml",
            Self::Booking => "booking.yaml",
            Self::Documents => "documents.yaml",
            Self::Adapter => "project.yaml",
            Self::DocumentGeneration => "document-generation.yaml",
            Self::Discovery => "origins.yaml",
        }
    }

    pub(super) fn needs_database(self) -> bool {
        !matches!(
            self,
            Self::Evidence | Self::DocumentGeneration | Self::Discovery
        )
    }

    pub(super) fn verifies_tokens(self) -> bool {
        self != Self::Discovery
    }
}

/// The most test people one plan defines: enough for a load test to give each
/// synthetic caller its own principal and per-principal rate limit.
const MAXIMUM_PEOPLE: usize = 256;

/// The development plan: the products to start, the test people who call them, and the journeys to run.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(
    feature = "schema",
    schemars(bound = "Person: schemars::JsonSchema", rename = "Plan")
)]
pub(super) struct Plan<Person = TestPerson> {
    /// The issuer name written into every test token. Set `run` for `preview`, `application`, or a paired BReg and Casework `runIssuerBinding`. Evidence also supports the run issuer. Use a configured issuer for the other plans.
    #[cfg_attr(feature = "schema", schemars(schema_with = "issuer_schema"))]
    pub issuer: String,
    /// JWKS endpoint for an externally managed issuer. When set, the runner
    /// delegates authentication to that issuer and does not mint person tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<PlatformUrl>"))]
    pub external_jwks_uri: Option<String>,
    /// Explicit connections from a development BReg to external fixture services.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_breg: Option<super::external_breg::ExternalBreg>,
    /// One external task grant and its live status provider for a Booking fixture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_booking: Option<ExternalBooking>,
    /// The products to start, each with its project directory and token audience. List each product at most once.
    pub products: Vec<ProductPlan>,
    /// The audience that products a person calls from a page will share: an absolute URI of at most 256 characters, with no fragment or user information. Only BReg can be a member, by setting its `audience` to the same value, whether or not it checks task grants. Casework keeps its own audience, Notifications takes no person token, and Evidence cannot join yet. Declaring `personAudience` alone changes nothing at run time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "person_audience_schema"))]
    pub person_audience: Option<String>,
    /// The test people, keyed by a lowercase local identifier. Define up to 256 and assign roles for each started product that verifies tokens.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "keyed_schema::<LocalId, Person>")
    )]
    pub people: BTreeMap<String, Person>,
    /// Checked private service identities projected from function declarations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub function_identities: BTreeMap<String, TestPerson>,
    /// Addresses for the service's declared TCP connections when running a preview.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "super::connections::tcp_addresses_schema")
    )]
    pub connections: BTreeMap<LocalId, super::connections::TcpAddress>,
    /// Source mocks keyed by connection in the sole Evidence project's local-target.yaml. Omit to use the project's own sources.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "keyed_schema::<LocalId, SourceMock>")
    )]
    pub source_mocks: BTreeMap<LocalId, SourceMock>,
    /// Question to ask the sole Evidence project once the run is ready. Omit to skip the question.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_on_start: Option<AskOnStart>,
    /// Project-relative path to the authored Stack journeys file. Required: a development run exists to run journeys.
    pub journey_file: PathBuf,
    /// Run-local connections between products, including Flow owner bindings. Leave empty when the products do not call each other. A `runIssuerBinding` replaces the producer's fixed issuer with the run's own, so it requires `issuer: run`.
    #[serde(default)]
    pub bindings: super::bindings::Bindings,
    /// Set by the service projection and used during authored-plan inspection.
    #[serde(skip)]
    pub automatic_review: bool,
    /// Chooses the test person for a BReg fixture step in tests/journeys.yaml, keyed by journey identifier and then step identifier. Needed only when several people could run the step; every named person needs a BReg grant.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "schema_test_people_schema")
    )]
    pub schema_test_people: BTreeMap<String, BTreeMap<String, String>>,
    /// A built local application this run prepares, starts, checks and stops. Its artifact root is supplied to `rstack dev start`.
    #[serde(default)]
    pub application: Option<ApplicationPlan>,
    /// Local browser preview for a composed service and one synthetic actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<super::preview::Preview>,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SourceMock {
    /// Mock configuration inside the Evidence project, relative to dev.yaml.
    pub config_file: PathBuf,
}

impl SourceMock {
    /// Path to use from the root of the run's Evidence project copy.
    pub(super) fn project_config(&self, project: &Path) -> Option<&Path> {
        let file = self
            .config_file
            .strip_prefix(".")
            .unwrap_or(&self.config_file);
        if file.to_string_lossy().contains('\\')
            || !file
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
        {
            return None;
        }
        if project == Path::new(".") {
            Some(file)
        } else {
            file.strip_prefix(project).ok()
        }
    }
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct AskOnStart {
    /// Assertion definition in the Evidence project.
    pub definition: LocalId,
    /// Test subject passed to Evidence.
    pub subject: String,
    /// Test person declared in people.
    #[serde(rename = "as")]
    pub person: LocalId,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ExternalBooking {
    pub task_grant: super::external_breg::TaskGrant,
}

/// A generic Node application and its configuration command. All artifact paths are relative to the supplied built root.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ApplicationPlan {
    /// Explicit existing served roles opting into separate same-human source credentials.
    /// The application's checked configuration command validates their BReg mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "application_source_roles_schema")
    )]
    pub casework_source_credential_roles: Option<Vec<String>>,
    /// Confidential browser client identifier admitted by the selected product profiles.
    pub client: String,
    /// Exact loopback callback path registered with the run issuer.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 256)))]
    pub callback_path: String,
    /// Local readiness path served by the application.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 256)))]
    pub health_path: String,
    /// Built application entry, relative to the supplied artifact root.
    pub entry: PathBuf,
    /// Built configuration command, invoked with --deployment, --run and --out.
    pub prepare: PathBuf,
    /// Built configuration checker, invoked with the generated config path.
    pub checker: PathBuf,
    /// Configuration source file, relative to the development project.
    pub deployment: PathBuf,
    /// Closed run-input schema name understood by the declared configuration command.
    pub config_schema: String,
    /// Environment variable naming the generated host configuration for the child.
    pub config_environment: String,
    /// Exact one-line response of the configuration command's --version flag.
    pub prepare_version: String,
}

/// One product to start and where its project lives.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct ProductPlan {
    /// Project reference projected from service.yaml for a repeated kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub id: Option<LocalId>,
    /// Which product to start.
    pub product: Product,
    /// Relative path from the plan's directory to the product project, or `.` for the plan's own directory. It must contain the product’s project manifest.
    pub project: PathBuf,
    /// Token audience this product accepts: 1 to 256 characters without whitespace or control characters, distinct from the other products' audiences. BReg may instead equal `personAudience`.
    #[cfg_attr(feature = "schema", schemars(with = "ExternalId"))]
    pub audience: String,
}

impl ProductPlan {
    pub(super) fn key(&self) -> &str {
        self.id
            .as_ref()
            .map_or_else(|| self.product.name(), LocalId::as_str)
    }

    pub(super) fn resource_name(&self) -> String {
        self.id.as_ref().map_or_else(
            || self.product.name().to_owned(),
            |id| format!("project-{id}"),
        )
    }

    pub(super) fn database_label(&self, rehearsal: bool) -> String {
        let Some(id) = &self.id else {
            return if rehearsal {
                "breg_test"
            } else {
                self.product.name()
            }
            .to_owned();
        };
        // Fit PostgreSQL's identifier limit without truncating the run ID.
        // The plan refuses any collision between derived labels.
        let digest = registry_platform_config::sha256_uri(id.as_str().as_bytes());
        let prefix = match (self.product, rehearsal) {
            (Product::Breg, true) => 't',
            _ => 'p',
        };
        format!("{prefix}{}", &digest[7..19])
    }
}

/// A named test identity that signs in to the started products.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct TestPerson {
    /// Subject claim of this person's tokens: 1 to 256 characters without whitespace or control characters.
    #[cfg_attr(feature = "schema", schemars(with = "ExternalId"))]
    pub subject: String,
    /// Name shown in the synthetic browser sign-in picker; it grants no authority.
    #[serde(
        default,
        rename = "displayName",
        deserialize_with = "registry_platform_yaml::optional_display_text"
    )]
    #[cfg_attr(feature = "schema", schemars(schema_with = "display_name_schema"))]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub email_verified: Option<bool>,
    /// Client identifier of this person's tokens: 1 to 256 characters without whitespace or control characters.
    #[cfg_attr(feature = "schema", schemars(with = "ExternalId"))]
    pub client: String,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub client_credentials: bool,
    /// The authority this person holds in each product, keyed by its product identifier. An Evidence grant's profile is the requester tag the token carries. Give at least one grant, only for products listed in `products`.
    #[serde(
        deserialize_with = "deserialize_grants",
        serialize_with = "serialize_grants"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "GrantsDocument"))]
    pub grants: BTreeMap<Product, Grant>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub project_grants: BTreeMap<LocalId, Grant>,
}

impl TestPerson {
    pub(super) fn grant_for(&self, entry: &ProductPlan) -> Option<&Grant> {
        match &entry.id {
            Some(id) => self.project_grants.get(id),
            None => self.grants.get(&entry.product),
        }
    }

    pub(super) fn checks_mandates(&self) -> bool {
        self.grants
            .values()
            .chain(self.project_grants.values())
            .filter_map(|grant| grant.breg_role.as_ref())
            .any(|role| role.mandate_register.is_some())
    }
}

/// The authority a test person holds in one product.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    /// Local identifier of the product access profile or a local label for a product without profiles.
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub profile: String,
    /// Other profiles resolved for this product in a role-authored run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_profiles: Vec<String>,

    /// BReg role authority before narrowing token fixtures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub breg_role: Option<BregRole>,
    /// Distinct scopes written into the token, at most 32, each an OAuth scope-token of 1 to 256 bytes: printable ASCII without spaces, double quotes or backslashes.
    #[serde(deserialize_with = "deserialize_scopes")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "scopes_schema"))]
    pub scopes: Vec<String>,
    /// Additional token claims, keyed by claim name. Names must not be reserved token claims such as `iss`, `aud`, `sub`, `scope` or any `registry_grant_` claim.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "claims_schema"))]
    pub claims: Map<String, Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BregRole {
    pub kind: registry_platform_config::identity_facts::ActorKind,
    #[serde(serialize_with = "serialize_scope_free_profiles")]
    pub scope_free_profiles: UniqueList<String>,
    /// The authored register ID on the one grant selected for Documents.
    /// A singleton BReg project keeps only its native key in the plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mandate_register: Option<LocalId>,
}

fn serialize_scope_free_profiles<S: serde::Serializer>(
    profiles: &UniqueList<String>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let mut ordered: Vec<_> = profiles.iter().collect();
    ordered.sort_unstable();
    ordered.serialize(serializer)
}

impl Grant {
    pub fn holds(&self, profile: &str) -> bool {
        self.profiles().any(|id| id == profile)
    }

    pub fn profiles(&self) -> impl Iterator<Item = &str> {
        [&self.profile]
            .into_iter()
            .chain(&self.additional_profiles)
            .map(String::as_str)
    }
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct GrantsDocument {
    breg: Option<Grant>,
    casework: Option<Grant>,
    evidence: Option<Grant>,
    notifications: Option<Grant>,
    booking: Option<Grant>,
    documents: Option<Grant>,
    adapter: Option<Grant>,
    #[serde(rename = "documentGeneration")]
    document_generation: Option<Grant>,
}

fn serialize_grants<S: serde::Serializer>(
    grants: &BTreeMap<Product, Grant>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.collect_map(grants.iter().map(|(kind, grant)| (kind.key(), grant)))
}

fn deserialize_grants<'de, D>(
    deserializer: D,
) -> std::result::Result<BTreeMap<Product, Grant>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let grants = GrantsDocument::deserialize(deserializer)?;
    Ok([
        grants.breg.map(|grant| (Product::Breg, grant)),
        grants.casework.map(|grant| (Product::Casework, grant)),
        grants.evidence.map(|grant| (Product::Evidence, grant)),
        grants
            .notifications
            .map(|grant| (Product::Notifications, grant)),
        grants.booking.map(|grant| (Product::Booking, grant)),
        grants.documents.map(|grant| (Product::Documents, grant)),
        grants.adapter.map(|grant| (Product::Adapter, grant)),
        grants
            .document_generation
            .map(|grant| (Product::DocumentGeneration, grant)),
    ]
    .into_iter()
    .flatten()
    .collect())
}

fn deserialize_scopes<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    UniqueList::<String>::deserialize(deserializer).map(UniqueList::into_vec)
}

fn deserialize_steps<'de, D>(deserializer: D) -> std::result::Result<Vec<Step>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    UniqueIdList::<Step>::deserialize(deserializer).map(UniqueIdList::into_vec)
}

/// An ordered list of requests the run sends and checks.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct Journey {
    /// Local identifier naming this journey.
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    /// The steps, run in order. Include 1 to 32 with distinct identifiers. A step may refer to captures from earlier steps only.
    #[serde(deserialize_with = "deserialize_steps")]
    pub steps: Vec<Step>,
}

impl Identified for Journey {
    fn id(&self) -> &str {
        &self.id
    }
}

fn deserialize_journeys<'de, D>(deserializer: D) -> std::result::Result<Vec<Journey>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    UniqueIdList::<Journey>::deserialize(deserializer).map(UniqueIdList::into_vec)
}

/// Authored HTTP journeys shared by standalone rstack dev and Studio.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct JourneyFile {
    /// Ordered journeys. Each uses the development runner's Journey, Step, Expected and Capture contract.
    #[serde(deserialize_with = "deserialize_journeys")]
    journeys: Vec<Journey>,
}

/// One HTTP request, what to expect back, and what to remember from the response.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct Step {
    /// Unique step identifier: a local identifier, or a dotted sequence of local identifiers, at most 64 characters.
    #[cfg_attr(feature = "schema", schemars(schema_with = "step_id_schema"))]
    pub id: String,
    /// The product that receives the request.
    pub product: Product,
    /// The test person who sends the request. Omit for a public Discovery request.
    #[serde(rename = "as")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<LocalId>"))]
    pub person: Option<String>,
    /// The HTTP method.
    pub method: Method,
    /// Request path, starting with `/v1/` or using the Adapter effective-contract path, at most 2048 characters, without whitespace, control characters, backslashes or fragments. It may contain `{{name}}` references to earlier captures.
    pub path: String,
    /// JSON request body, at most 1 MiB once encoded. String values may contain `{{name}}` references to earlier captures. Do not combine with `raw`.
    pub body: Option<Value>,
    /// Non-JSON request body. Allowed only for methods other than GET. Do not combine with `body`.
    pub raw: Option<RawBody>,
    /// Extra request headers, keyed by header name. Only `If-Match`, `Idempotency-Key` and `Registry-Source-Profile` are supported. Values may contain `{{name}}` references to earlier captures.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "keyed_schema::<ExternalId, String>")
    )]
    pub headers: BTreeMap<String, String>,
    /// What the response must look like for the step to pass.
    pub expect: Expected,
    /// Values to remember from the response, keyed by a capture name. Later steps refer to a capture as `{{name}}` in paths, headers, bodies and expectations. Names are unique across the journey.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "capture_map_schema"))]
    pub capture: BTreeMap<String, Capture>,
    /// Repeat a GET request until it passes or the wait runs out. Allowed only for GET.
    pub poll: Option<Poll>,
}

impl Identified for Step {
    fn id(&self) -> &str {
        &self.id
    }
}

/// An HTTP request method.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "UPPERCASE")]
pub(super) enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl From<&Method> for reqwest::Method {
    fn from(method: &Method) -> Self {
        match method {
            Method::Get => Self::GET,
            Method::Post => Self::POST,
            Method::Put => Self::PUT,
            Method::Patch => Self::PATCH,
            Method::Delete => Self::DELETE,
        }
    }
}

/// What a run needs before it can book.
pub(super) const BOOKING_NEEDS_GRANTS: &str = "To book, use an issuer and a task authority that you run: set externalBooking.taskGrant in dev.yaml and `journeys: []` in the journey file, as in https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/#use-an-issuer-you-run";

/// The conditions a response must meet.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct Expected {
    /// Accepted HTTP status: one status, or a list of 1 to 16 distinct statuses, each from 200 to 599.
    pub status: ExpectedStatus,
    /// Exact values the response body must hold, keyed by JSON pointer (empty for the whole body, otherwise starting with `/`). String values may contain `{{name}}` references to earlier captures.
    #[serde(default, deserialize_with = "expected_json_values")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "expected_json_schema"))]
    pub json: BTreeMap<String, Value>,
    /// Further assertions about the response body, at most 32. Each one tests a single JSON pointer.
    #[serde(default)]
    pub checks: Vec<Check>,
    /// Problem code the error response must carry, 1 to 256 characters without whitespace or control characters. It may contain `{{name}}` references to earlier captures.
    pub code: Option<String>,
}

impl Expected {
    /// Whether every accepted status is a success, so the step cannot be
    /// wrong on purpose.
    pub(super) fn success(&self) -> bool {
        self.status.values().iter().all(|status| *status < 400)
    }
}

// Only each asserted JSON value is foreign data; the pointer map and the
// surrounding journey remain ordinary, strictly decoded configuration.
fn expected_json_values<'de, D>(deserializer: D) -> Result<BTreeMap<String, Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    BTreeMap::<String, registry_platform_yaml::ForeignValue>::deserialize(deserializer).map(
        |values| {
            values
                .into_iter()
                .map(|(pointer, value)| (pointer, value.into_value()))
                .collect()
        },
    )
}

/// One accepted HTTP status or a list of them.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
#[cfg_attr(feature = "schema", schemars(untagged))]
pub(super) enum ExpectedStatus {
    /// A single accepted status from 200 to 599.
    One(BoundedU32<200, 599>),
    /// Several accepted statuses, each from 200 to 599; the response may carry any one of them.
    Many(Vec<BoundedU32<200, 599>>),
}

registry_platform_yaml::shape_union!(ExpectedStatus {
    scalar => One,
    list => Many,
});

impl ExpectedStatus {
    pub(super) fn first(&self) -> u16 {
        match self {
            Self::One(status) => status.get() as u16,
            Self::Many(statuses) => statuses[0].get() as u16,
        }
    }

    pub(super) fn contains(&self, status: u16) -> bool {
        match self {
            Self::One(expected) => expected.get() == u32::from(status),
            Self::Many(expected) => expected
                .iter()
                .any(|expected| expected.get() == u32::from(status)),
        }
    }

    /// Every accepted status is a refusal of the request.
    pub(super) fn refuses(&self) -> bool {
        self.values()
            .iter()
            .all(|status| (400..500).contains(status))
    }

    pub(super) fn values(&self) -> Vec<u16> {
        match self {
            Self::One(status) => vec![status.get() as u16],
            Self::Many(statuses) => statuses.iter().map(|status| status.get() as u16).collect(),
        }
    }
}

/// An assertion about one value in the response body. Set exactly one of `equals`, `length` or `contains`.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct Check {
    /// JSON pointer to the value to test: empty for the whole body, otherwise starting with `/`.
    pub pointer: String,
    /// The value at the pointer must equal this. String values may contain `{{name}}` references to earlier captures.
    pub equals: Option<Value>,
    /// The array, object or string at the pointer must have this many items, entries or characters, at most 1048576.
    #[cfg_attr(feature = "schema", schemars(range(min = 0, max = 1_048_576)))]
    pub length: Option<usize>,
    /// The array at the pointer must hold this item, the string must contain this text, or the object must have this key. String values may contain `{{name}}` references to earlier captures.
    pub contains: Option<Value>,
}

/// A value remembered from a response, selected by `type`.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(remote = "Self", rename_all = "kebab-case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub(super) enum Capture {
    /// Remember the value at a JSON pointer in the response body.
    Pointer {
        /// JSON pointer into the response body: empty for the whole body, otherwise starting with `/`.
        pointer: String,
    },
    /// Remember a response header.
    Header {
        /// The response header to remember.
        header: CapturedHeader,
    },
    /// Remember a value from the one array item that matches a condition. The step fails if no item or more than one item matches.
    Find {
        /// JSON pointer to the array in the response body to search.
        find: String,
        /// The condition an item must meet.
        r#where: FindWhere,
        /// JSON pointer, relative to the matching item, of the value to remember.
        pointer: String,
    },
    /// Remember the value at a JSON pointer, optionally reading one query parameter from a URL found there.
    Value {
        /// JSON pointer into the response body: empty for the whole body, otherwise starting with `/`.
        pointer: String,
        /// Name of a query parameter. When set, the value at the pointer must be a URL or relative reference, and the parameter's value is remembered instead. At most 256 characters without whitespace or control characters.
        query: Option<String>,
    },
}

registry_platform_yaml::tagged_union!(Capture);

impl Serialize for Capture {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::Error as _;
        let external =
            Capture::serialize(self, serde_json::value::Serializer).map_err(S::Error::custom)?;
        let Value::Object(external) = external else {
            return Err(S::Error::custom("a capture must serialize as a mapping"));
        };
        let mut variants = external.into_iter();
        let (Some((name, Value::Object(members))), None) = (variants.next(), variants.next())
        else {
            return Err(S::Error::custom("a capture must contain one variant"));
        };
        let mut tagged = Map::new();
        tagged.insert("type".to_owned(), Value::String(name));
        tagged.extend(members);
        Value::Object(tagged).serialize(serializer)
    }
}

/// A response header a capture can remember.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub(super) enum CapturedHeader {
    /// The entity tag, usable as an `If-Match` value in a later step.
    Etag,
}

/// The condition a `find` capture uses to pick an array item.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct FindWhere {
    /// JSON pointer, relative to each array item, of the value to compare.
    pub pointer: String,
    /// The value an item must hold at the pointer to match. String values may contain `{{name}}` references to earlier captures.
    pub equals: Value,
}

/// How long and how often to repeat a GET request. The wait divided by the interval, rounded up, must be below 250 attempts.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Poll {
    /// Longest total wait in milliseconds, from 1 to 60000.
    #[serde(rename = "maximumWaitMilliseconds")]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 60_000)))]
    pub timeout_ms: u64,
    /// Pause between attempts in milliseconds, from 50 to 5000 and not above the maximum wait.
    #[serde(rename = "pollIntervalMilliseconds")]
    #[cfg_attr(feature = "schema", schemars(range(min = 50, max = 5_000)))]
    pub interval_ms: u64,
}

/// A request body sent as given, without JSON encoding.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RawBody {
    /// HTTP media type for the Content-Type header, containing a slash, 1 to 256 ASCII characters.
    pub content_type: String,
    /// The body as standard base64, at most 1 MiB once decoded.
    pub base64: String,
}

#[cfg(feature = "schema")]
fn application_source_roles_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let item = generator.subschema_for::<LocalId>();
    schemars::json_schema!({"anyOf": [{"type":"null"}, {"type":"array","items":item,"minItems":1,"maxItems":32,"uniqueItems":true}]})
}

fn valid_application_source_roles(roles: &[String]) -> bool {
    !roles.is_empty()
        && roles.len() <= 32
        && roles.iter().all(|role| identifier(role))
        && roles.iter().collect::<BTreeSet<_>>().len() == roles.len()
}

pub(super) fn identifier(value: &str) -> bool {
    LocalId::new(value).is_ok()
}

fn bounded_atom(value: &str) -> bool {
    (1..=256).contains(&value.len()) && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// The one issuer-owned claim a plan may give a person, as a first-party
/// assertion carries it.
const PERSON_IDENTITY_CLAIM: &str = "identity";

/// The shared protocol and issuer-owned claims, and `registry_principal`,
/// which the development issuer mints itself. The string literals in this
/// body are the plan's own reserved names: the identity surface page lists
/// them.
pub(super) fn reserved_claim(claim: &str) -> bool {
    is_protocol_claim(claim)
        || (is_issuer_owned_claim(claim) && claim != PERSON_IDENTITY_CLAIM)
        || claim == "registry_principal"
}

fn browser_host_claim(claim: &str) -> bool {
    matches!(claim, "name" | "registry_scopes")
}

pub(super) fn validate_application_authority(
    plan: &Plan,
    inspection: &super::products::ProductInspection,
) -> SemanticResult<()> {
    if plan.application.is_none() {
        return Ok(());
    }
    if let Some(authority) = &inspection.breg_authority {
        if browser_host_claim(&authority.principal) {
            let index = plan
                .products
                .iter()
                .position(|entry| entry.product == Product::Breg)
                .expect("an application plan has a BReg product");
            return refuse(
                &format!("/products/{index}/project"),
                "The BReg project selects a principal claim reserved by the browser host.",
                "Choose `sub`, `registry_principal`, or another principal claim that is neither `name` nor `registry_scopes`.",
            );
        }
    }
    for (name, person) in &plan.people {
        let Some(grant) = person.grants.get(&Product::Casework) else {
            continue;
        };
        if inspection
            .casework_principals
            .get(&grant.profile)
            .is_some_and(|principal| browser_host_claim(principal))
        {
            return refuse(
                &format!(
                    "/people/{}/roles",
                    registry_platform_yaml::escape_pointer_segment(name)
                ),
                "The Casework profile selects a principal claim reserved by the browser host.",
                "Choose a profile whose principal claim is `sub`, `registry_principal`, or another claim that is neither `name` nor `registry_scopes`.",
            );
        }
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[error("dev.yaml {field}: {reason} Next: {remedy}")]
pub(super) struct SemanticRefusal {
    code: &'static str,
    field: String,
    reason: String,
    remedy: String,
}

impl SemanticRefusal {
    pub(super) fn new(
        field: impl Into<String>,
        reason: impl Into<String>,
        remedy: impl Into<String>,
    ) -> Self {
        Self {
            code: "rstack.dev.invalid-plan",
            field: field.into(),
            reason: reason.into(),
            remedy: remedy.into(),
        }
    }
}

pub(super) type SemanticResult<T> = std::result::Result<T, SemanticRefusal>;

pub(super) fn require(
    condition: bool,
    field: &str,
    reason: impl Into<String>,
    remedy: impl Into<String>,
) -> SemanticResult<()> {
    if !condition {
        return Err(SemanticRefusal::new(field, reason, remedy));
    }
    Ok(())
}

pub(super) fn refuse<T>(field: &str, reason: &str, remedy: &str) -> SemanticResult<T> {
    Err(SemanticRefusal::new(field, reason, remedy))
}

#[derive(Debug, thiserror::Error)]
#[error("capture reference must name an earlier capture")]
struct EarlierCapture;

#[derive(Debug, thiserror::Error)]
#[error("malformed sign-in subject reference")]
struct MalformedSignInSubjectReference;

#[derive(Debug, thiserror::Error)]
#[error("sign-in subject person is not a browser actor")]
struct UnknownSignInSubjectPerson(String);

#[derive(Debug, thiserror::Error)]
#[error("sign-in subject kind is not an external sign-in kind")]
struct UnavailableSignInSubjectKind(String);

fn validate_expansion<T>(result: Result<T>, field: &str) -> SemanticResult<T> {
    match result {
        Ok(value) => Ok(value),
        Err(error) if error.downcast_ref::<EarlierCapture>().is_some() => refuse(
            field,
            "The capture reference must name an earlier capture.",
            "Move the referenced capture to an earlier step or correct the capture name.",
        ),
        Err(_) => refuse(
            field,
            "The field has an unclosed capture reference.",
            "Close the capture reference with `}}`.",
        ),
    }
}

fn validate_body_expansion<T>(result: Result<T>, field: &str) -> SemanticResult<T> {
    match result {
        Err(error) if error.downcast_ref::<MalformedSignInSubjectReference>().is_some() => refuse(
            field,
            "The sign-in subject reference is malformed.",
            "Use `{{run.signInSubject.<kind>.<person>}}` with a local sign-in kind and person alias.",
        ),
        Err(error) => match error.downcast::<UnknownSignInSubjectPerson>() {
            Ok(unknown) => refuse(
                field,
                &format!(
                    "The sign-in subject reference names {}, who is not a browser actor in this preview.",
                    unknown.0
                ),
                "Use a browser-eligible person selected by preview.actor or preview.actors.",
            ),
            Err(error) => match error.downcast::<UnavailableSignInSubjectKind>() {
                Ok(unavailable) => refuse(
                    field,
                    &format!(
                        "The sign-in subject reference names {}, which is not an available external sign-in kind in this preview.",
                        unavailable.0
                    ),
                    "Use an external sign-in kind declared by the checked Session file.",
                ),
                Err(error) => validate_expansion(Err(error), field),
            },
        },
        Ok(value) => Ok(value),
    }
}

fn validate_body_value(
    value: &Value,
    field: &str,
    lookup: impl Fn(&str) -> Result<String> + Copy,
) -> SemanticResult<()> {
    match value {
        Value::String(value) => validate_body_expansion(expand(value, lookup), field).map(drop),
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                validate_body_value(value, &format!("{field}/{index}"), lookup)?;
            }
            Ok(())
        }
        Value::Object(values) => {
            for (name, value) in values {
                validate_body_value(
                    value,
                    &format!(
                        "{field}/{}",
                        registry_platform_yaml::escape_pointer_segment(name)
                    ),
                    lookup,
                )?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub(super) fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() as u64 <= limit, "file exceeds the size limit");
    Ok(bytes)
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct AuthoredDigests {
    pub dev: String,
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_native: Option<super::preview::NativeDigest>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preview_projects: BTreeMap<LocalId, super::preview::NativeDigest>,
}

impl AuthoredDigests {
    pub(super) fn verify_preview_native(&self, source: &Path) -> Result<()> {
        super::preview::verify_native_source(
            source,
            self.preview_native
                .context("Missing checked BReg source for preview.")?,
        )
    }
    pub(super) fn verify_preview_projects(
        &self,
        preview: &super::preview::BuildPlan,
    ) -> Result<()> {
        if preview.product.kind() == Product::Breg {
            self.verify_preview_native(&preview.product.project)?;
        }
        for register in &preview.registers {
            let expected = self
                .preview_projects
                .get(&register.id)
                .context("Missing checked BReg project source for preview.")?;
            super::preview::verify_native_source(&register.project, *expected)?;
        }
        Ok(())
    }
}

struct AuthoredPlan<Person = TestPerson> {
    value: Plan<Person>,
    document: Document,
    sources: Option<DevelopmentSources>,
    /// The Flow projects named in the service inventory.
    flows: Option<DevelopmentFlows>,
}

pub(super) struct MandateCheck {
    pub product_index: usize,
    pub sources: BTreeSet<String>,
}

/// Read only the cross-project references. Documents owns policy validation.
fn mandate_checks(
    root: &Path,
    authored: &AuthoredPlan<super::roles::AuthoredPerson>,
) -> Result<BTreeMap<LocalId, MandateCheck>> {
    use registry_platform_yaml::{Diagnostic, NodeValue, Source};

    let mut checks = BTreeMap::new();
    let products = &authored.value.products;
    let Some(documents) = products.iter().find(|p| p.product == Product::Documents) else {
        return Ok(checks);
    };
    let path = root
        .join(&documents.project)
        .join(Product::Documents.manifest());
    let bytes = read(
        &path,
        registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64 + 1,
    )?;
    let project = Reader::new(path.display().to_string()).scan(&bytes)?;
    let Some(NodeValue::Mapping(policies)) = project
        .as_ref()
        .and_then(|node| node.pointer("/documentPolicies"))
        .map(|node| &node.value)
    else {
        return Ok(checks);
    };
    // A singleton keeps the native key "breg". Its source still names
    // the authored project, just as it does for repeated BReg projects.
    let sources = authored.sources.as_ref().expect("projected plan");
    let mut registers = BTreeMap::new();
    for (index, product) in products.iter().enumerate() {
        if product.product == Product::Breg {
            let field = format!("/products/{index}/project");
            let (_, source) = sources.locate(&authored.document, &field);
            registers.insert(source.to_owned(), index);
        }
    }
    let mut errors = Vec::new();
    for policy in policies {
        let Some(node) = policy.value.pointer("/representation/register") else {
            continue;
        };
        let NodeValue::String(register) = &node.value else {
            continue;
        };
        let Ok(register) = LocalId::new(register.text.as_str()) else {
            continue;
        };
        if !identifier(&policy.key) {
            continue;
        }
        let project_path = format!("/products/breg/projects/{register}/path");
        let Some(&product_index) = registers.get(&project_path) else {
            let mut error = Diagnostic::error(
                "rstack.dev.mandate-register-not-in-run",
                format!("/documentPolicies/{}/representation/register", policy.key),
                format!("Document policy {} checks mandates at register {register}, and no BReg project in this run has that ID.", policy.key),
                "Name the register after the BReg project under products, or add that project to this run.",
            );
            error.artifact = Some("DocumentsProject".to_owned());
            error.source = Some(Source {
                file: path.display().to_string(),
                line: Some(node.span.start.line),
                column: Some(node.span.start.column),
            });
            errors.push(error);
            continue;
        };
        let Some(NodeValue::Sequence(items)) = policy
            .value
            .pointer("/representation/mandateSources")
            .map(|node| &node.value)
        else {
            continue;
        };
        let check = checks.entry(register).or_insert_with(|| MandateCheck {
            product_index,
            sources: BTreeSet::new(),
        });
        check
            .sources
            .extend(items.iter().filter_map(|item| match &item.value {
                NodeValue::String(id) if identifier(&id.text) => Some(id.text.clone()),
                _ => None,
            }));
    }
    if !errors.is_empty() {
        return Err(Report::new(errors).into());
    }
    Ok(checks)
}

fn read_plan(
    root: &Path,
    offline_check: bool,
    terminate: &AtomicBool,
) -> Result<(AuthoredPlan, AuthoredDigests, Option<Value>)> {
    let (authored, dev) = decode_authored_plan(root, terminate)?;
    authored
        .value
        .validate_structure(root)
        .map_err(|refusal| refusal_report(&authored, &refusal))?;
    let checks = mandate_checks(root, &authored)?;
    authored
        .value
        .validate_run_issuer(
            authored
                .value
                .people
                .values()
                .any(|person| person.client_credentials),
            !checks.is_empty(),
        )
        .map_err(|refusal| refusal_report(&authored, &refusal))?;
    super::products::preflight_schema_file(root, &authored.value)
        .map_err(|refusal| refusal_report(&authored, &refusal))?;
    // Resolve all native authority against bytes bracketed by this digest
    // and the digest after product inspection in check/start.
    let native_source = authored.value.preview.as_ref().and_then(|_| {
        authored
            .value
            .products
            .iter()
            .find(|entry| entry.product == Product::Breg)
            .map(|entry| root.join(&entry.project))
    });
    let preview_native = native_source
        .as_deref()
        .map(super::preview::native_source_digest)
        .transpose()
        .context("Cannot fingerprint the native BReg source for preview.")?;
    let mut preview_projects = BTreeMap::new();
    if authored.value.preview.is_some() {
        for entry in authored
            .value
            .products
            .iter()
            .filter(|entry| entry.product == Product::Breg)
        {
            if let Some(id) = &entry.id {
                let source = root.join(&entry.project);
                let digest = super::preview::native_source_digest(&source)
                    .context("Cannot fingerprint a named BReg source for preview.")?;
                preview_projects.insert(id.clone(), digest);
            }
        }
    }
    let AuthoredPlan {
        value,
        document,
        sources,
        flows,
    } = authored;
    let resolved = super::roles::resolve(
        root,
        &document,
        value,
        flows.as_ref(),
        offline_check,
        &checks,
    );
    if resolved.is_err() {
        if let Some((source, expected)) = native_source.as_deref().zip(preview_native) {
            super::preview::verify_native_source(source, expected)?;
        }
    }
    let (value, service, review_access) =
        resolved.map_err(|error| authored_error(&document, sources.as_ref(), error))?;
    value
        .validate_structure(root)
        .and_then(|()| value.validate_people())
        .map_err(|refusal| source_refusal_report(&document, sources.as_ref(), &refusal))?;
    Ok((
        AuthoredPlan {
            value,
            document,
            sources,
            flows,
        },
        AuthoredDigests {
            dev,
            service,
            preview_native,
            preview_projects,
        },
        review_access,
    ))
}

fn decode_authored_plan(
    root: &Path,
    terminate: &AtomicBool,
) -> Result<(AuthoredPlan<super::roles::AuthoredPerson>, String)> {
    let file = root.join("dev.yaml");
    let bytes = read(
        &file,
        registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64 + 1,
    )
    .context("cannot read dev.yaml")?;
    let digest = registry_platform_config::sha256_uri(&bytes);
    let name = file.display().to_string();
    let document = Reader::new(&name)
        .with_hook(&mut LiteralText {
            remedy: WRITE_THE_VALUE,
        })
        .read(&bytes, &Expect::one(&FORMAT))?;
    let projection = development_plan_with_review(
        root,
        &document,
        Some(&|service, products| {
            inspect_review(service, products, |product, args| {
                run_owner_tool(product, args, terminate)
            })
        }),
    )
    .map_err(owner_tool_error)?;
    if document.span_of("/products").is_some() {
        if let Some((index, _)) = projection.native["products"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
            .find(|(_, entry)| entry.get("id").is_some())
        {
            let field = format!("/products/{index}/id");
            return Err(document.report_with([document.diagnostic_at_key(
                Severity::Error, "rstack.service.dev-product", &field,
                "A named development project must come from service.yaml.",
                "Declare the project under products in service.yaml and its audience under audiences in dev.yaml.",
            )]).into());
        }
    }
    if document.span_of("/functionIdentities").is_some() {
        return Err(document
            .report_with([document.diagnostic_at_key(
                Severity::Error,
                "rstack.dev.invalid-role-assignment",
                "/functionIdentities",
                "Function service identities come from service.yaml.",
                "Declare the function's service role and products under asService.",
            )])
            .into());
    }
    let bytes = serde_json::to_vec(&projection.native)?;
    let mut decoded = Reader::new(&name)
        .decode::<Plan<super::roles::AuthoredPerson>>(&bytes, &Expect::one(&FORMAT))
        .map_err(|mut report| {
            // The reader positioned these diagnostics in the projected JSON.
            // Keep its choice of key, value or whole file, and place each one
            // and its related notes in the authored file.
            let projected = Reader::new(&name).read(&bytes, &Expect::one(&FORMAT)).ok();
            for diagnostic in report.diagnostics_mut() {
                let original = diagnostic
                    .source
                    .as_ref()
                    .map(|source| (source.line, source.column));
                let at_key = projected
                    .as_ref()
                    .and_then(|json| json.key_span_of(&diagnostic.path))
                    .is_some_and(|span| {
                        original == Some((Some(span.start.line), Some(span.start.column)))
                    });
                let (source, path) = projection.sources.locate(&document, &diagnostic.path);
                let place = if at_key {
                    Document::diagnostic_at_key
                } else {
                    Document::diagnostic_at_value
                };
                let mut authored = place(
                    source,
                    diagnostic.severity,
                    &diagnostic.code,
                    path,
                    &diagnostic.message,
                    &diagnostic.suggested_action,
                );
                if original.is_some_and(|(line, _)| line.is_none()) {
                    if let Some(authored) = authored.source.as_mut() {
                        authored.line = None;
                        authored.column = None;
                    }
                }
                diagnostic.path = authored.path;
                diagnostic.source = authored.source;
                diagnostic.artifact = authored.artifact;
                for related in &mut diagnostic.related {
                    let (source, path) = projection.sources.locate(&document, &related.path);
                    let position = source.span_of(path).map(|span| span.start);
                    related.file = source.file().to_owned();
                    related.line = position.map(|position| position.line);
                    related.column = position.map(|position| position.column);
                    related.path = path.to_owned();
                }
            }
            report
        })?;
    decoded.value.automatic_review = projection.automatic_review;
    Ok((
        AuthoredPlan {
            value: decoded.value,
            document,
            sources: Some(projection.sources),
            flows: Some(projection.flows),
        },
        digest,
    ))
}

/// Run the authoring tool of a product for an inspection of this plan.
fn run_owner_tool(
    product: &str,
    args: &[&OsStr],
    terminate: &AtomicBool,
) -> std::result::Result<ReviewToolOutput, ReviewToolFailure> {
    if terminate.load(Ordering::Relaxed) {
        return Err(ReviewToolFailure::Interrupted);
    }
    let variable = match product {
        "breg" => super::product_tool_info(Product::Breg).1,
        "casework" => super::product_tool_info(Product::Casework).1,
        "flow" => "RSTACK_FLOW_BIN",
        _ => return Err(ReviewToolFailure::Unavailable),
    };
    let tool = super::component_binary(product, variable)
        .map_err(|_tool_is_missing| ReviewToolFailure::not_found(variable))?;
    run_review_tool(&tool, args, terminate)
}

/// A report about a tool that did not answer becomes an unavailable check.
/// Any other report is a refusal of the plan.
fn owner_tool_error(report: Report) -> anyhow::Error {
    let Some(item) = review_tool_failure(&report) else {
        return report.into();
    };
    let mut failure = super::products::InspectionUnavailable::new(
        &item.path,
        &item.message,
        &item.suggested_action,
    );
    if let Some(location) = item.source.clone() {
        failure = failure.at(&item.path, location);
    }
    failure.into()
}

/// What `flow check` says about the projects that a started run leaves out.
pub(super) fn unstarted_flows(
    flows: Option<&DevelopmentFlows>,
    terminate: &AtomicBool,
) -> Result<Vec<UnstartedFlow>> {
    let Some(flows) = flows else {
        return Ok(Vec::new());
    };
    check_run_flows(flows, &|product, args| {
        run_owner_tool(product, args, terminate)
    })
    .map_err(owner_tool_error)
}

fn refusal_report<Person>(decoded: &AuthoredPlan<Person>, refusal: &SemanticRefusal) -> Report {
    source_refusal_report(&decoded.document, decoded.sources.as_ref(), refusal)
}

/// A plan refusal, or an unavailable product helper, at the authored location
/// of its native plan field. Other errors pass through unchanged.
fn authored_error(
    document: &Document,
    sources: Option<&DevelopmentSources>,
    error: anyhow::Error,
) -> anyhow::Error {
    let error = match error.downcast::<SemanticRefusal>() {
        Ok(refusal) => return source_refusal_report(document, sources, &refusal).into(),
        Err(error) => error,
    };
    match error.downcast::<super::products::InspectionUnavailable>() {
        Ok(unavailable) => {
            let (source, field) = sources.map_or((document, unavailable.field()), |sources| {
                sources.locate(document, unavailable.field())
            });
            let position = source.span_of(field).map(|span| span.start);
            let located = registry_platform_yaml::Source {
                file: source.file().to_owned(),
                line: position.map(|position| position.line),
                column: position.map(|position| position.column),
            };
            let field = field.to_owned();
            unavailable.at(&field, located).into()
        }
        Err(error) => error,
    }
}

fn source_refusal_report(
    document: &Document,
    sources: Option<&DevelopmentSources>,
    refusal: &SemanticRefusal,
) -> Report {
    let (source, path) = sources
        .map(|sources| sources.locate(document, &refusal.field))
        .unwrap_or((document, &refusal.field));
    let diagnostic = source.diagnostic_at_value(
        Severity::Error,
        refusal.code,
        path,
        &refusal.reason,
        &refusal.remedy,
    );
    document.report_with([diagnostic])
}

#[cfg(test)]
fn validate_plan(root: &Path, decoded: &AuthoredPlan) -> Result<()> {
    decoded
        .value
        .validate(root)
        .map_err(|refusal| refusal_report(decoded, &refusal).into())
}

fn read_journeys(
    root: &Path,
    plan: &Plan,
    external_sign_ins: Option<&BTreeSet<String>>,
) -> Result<AuthoredJourneys> {
    let file = root.join(&plan.journey_file);
    let bytes = read(
        &file,
        registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64 + 1,
    )
    .context("cannot read the authored journey file")?;
    let mut decoded = Reader::new(file.display().to_string())
        .with_hook(&mut LiteralText {
            remedy: WRITE_THE_VALUE,
        })
        .decode::<JourneyFile>(&bytes, &Expect::one(&JOURNEYS_FORMAT))?;
    if let Err(refusal) = decoded.value.validate(plan, external_sign_ins) {
        return Err(journey_refusal_report(&decoded.document, &refusal).into());
    }
    let revision = format!(
        "sha256:{}",
        Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    Ok(AuthoredJourneys {
        journeys: std::mem::take(&mut decoded.value.journeys),
        revision,
        document: decoded.document,
    })
}

struct AuthoredJourneys {
    journeys: Vec<Journey>,
    revision: String,
    document: Document,
}

fn journey_refusal_report(document: &Document, refusal: &SemanticRefusal) -> Report {
    let diagnostic = document.diagnostic_at_value(
        Severity::Error,
        "rstack.dev.invalid-scenarios",
        &refusal.field,
        &refusal.reason,
        &refusal.remedy,
    );
    document.report_with([diagnostic])
}

/// Refuses a step that asks for an access profile its product does not declare,
/// that expects success from a request the BReg project does not accept, or
/// that expects a booking without a task grant.
pub(super) fn check_steps(
    plan: &Plan,
    journeys: &[Journey],
    inspection: &super::products::ProductInspection,
) -> SemanticResult<()> {
    refusal_steps::undeclared_profile(plan, journeys, &inspection.rules)
        .or_else(|| {
            let contract = inspection.breg_contract.as_ref()?;
            super::breg_contract::refused_step(journeys, contract)
        })
        .or_else(|| ungranted_booking_step(plan, journeys))
        .map_or(Ok(()), Err)
}

/// The first step that expects Booking to hold, book or change an appointment
/// although no caller of the run can carry the task grant it needs.
fn ungranted_booking_step(plan: &Plan, journeys: &[Journey]) -> Option<SemanticRefusal> {
    if !plan.runs_booking_without_grants() {
        return None;
    }
    journeys.iter().enumerate().find_map(|(journey, authored)| {
        let (index, step) = authored.steps.iter().enumerate().find(|(_, step)| {
            step.product == Product::Booking
                && !matches!(step.method, Method::Get)
                && super::breg_contract::plain_path(&step.path).is_some_and(|path| {
                    (path.starts_with("/v1/holds") || path.starts_with("/v1/appointments"))
                        && !path.starts_with("/v1/appointments/receipt")
                })
                && step.expect.success()
        })?;
        Some(SemanticRefusal::new(
            format!("/journeys/{journey}/steps/{index}/path"),
            format!(
                "Step `{}` expects success, but it needs a task grant and nothing in this project issues one.",
                step.id
            ),
            format!("{BOOKING_NEEDS_GRANTS}. Otherwise remove the step, or send a complete request and expect status 403 with code operation.not-authorized to test the refusal."),
        ))
    })
}

pub(super) struct LoadedPlan {
    pub plan: Plan,
    pub scenarios: Vec<Journey>,
    pub scenario_digest: String,
    pub authored_digests: AuthoredDigests,
    pub preview: Option<super::preview::BuildPlan>,
    pub review_access: Option<Value>,
    pub flows: Option<DevelopmentFlows>,
}

#[derive(Default)]
pub(super) struct CheckedService {
    /// Browser mode and project identifiers come from the validated projection.
    pub(super) preview_mode: Option<&'static str>,
    pub(super) products: Vec<Value>,
    pub(super) sign_in_people: Vec<Value>,
    pub(super) review_source: Option<super::products::PreviewReviewSource>,
    pub(super) access_report: Option<AccessReport>,
    /// The rules no journey step expects to be refused. Absent when the check
    /// refused the plan before it read them.
    pub(super) rules_without_refusal_step: Option<Vec<UnrefusedRule>>,
    /// The Flow projects that a run of this plan does not start.
    pub(super) unstarted_flows: Vec<LocalId>,
    /// Whether the plan runs Booking with nothing that issues a task grant.
    pub(super) booking_without_grants: bool,
}

pub(crate) fn check(root: &Path, terminate: &AtomicBool) -> Result<(Report, CheckedService)> {
    let (decoded, authored_digests, review_access) = read_plan(root, true, terminate)?;
    let preview = preview_plan(root, &decoded, &authored_digests)?;
    let external_sign_ins = check_preview_session(&decoded, preview.as_ref(), Some(true))?;
    let journeys = read_journeys(root, &decoded.value, external_sign_ins.as_ref())?;
    application_ui(root, &decoded.value, &authored_digests)?;
    super::products::require_canonical_review_pair(root, &decoded.value)?;
    if let Err(refusal) = super::products::schema_people(root, &decoded.value) {
        return Err(refusal_report(&decoded, &refusal).into());
    }
    let inspection = super::products::inspect(
        root,
        &decoded.value,
        preview.as_ref(),
        review_access.as_ref(),
        terminate,
    );
    if let Some(preview) = &preview {
        authored_digests.verify_preview_projects(preview)?;
    }
    let inspection = match inspection {
        Ok(inspection) => inspection,
        Err(error) => {
            return Err(authored_error(
                &decoded.document,
                decoded.sources.as_ref(),
                error,
            ))
        }
    };
    if let Some(preview) = &preview {
        preview
            .check_authored_review_source(inspection.preview_review_source.is_some())
            .map_err(|error| authored_error(&decoded.document, decoded.sources.as_ref(), error))?;
    }
    validate_application_authority(&decoded.value, &inspection)
        .map_err(|refusal| refusal_report(&decoded, &refusal))?;
    check_steps(&decoded.value, &journeys.journeys, &inspection)
        .map_err(|refusal| journey_refusal_report(&journeys.document, &refusal))?;
    let rules_without_refusal_step =
        refusal_steps::unrefused(&decoded.value, &journeys.journeys, &inspection.rules)?;
    let mut report = decoded.document.warnings();
    report.extend(reviews_decided_elsewhere(
        root,
        &decoded.document,
        terminate,
    )?);
    let preview_mode = match &preview {
        Some(build) if build.authored_session.is_some() => "local",
        Some(_) => "browser",
        None if decoded.value.application.is_some() => "application",
        None => "none",
    };
    let mut products: Vec<_> = decoded
        .value
        .products
        .iter()
        .map(|entry| serde_json::json!({"kind":entry.product.name(),"key":entry.key()}))
        .collect();
    let mut sign_in_people = Vec::new();
    if let Some(preview) = &decoded.value.preview {
        let roles = person_roles(&decoded.document.to_json_value());
        for alias in preview.browser_actors(&decoded.value) {
            let person = &decoded.value.people[alias];
            sign_in_people.push(serde_json::json!({
                "id":alias, "name":person.display_name.as_deref().unwrap_or(alias),
                "roles":roles.get(alias),
            }));
        }
    }
    let access_report = if let Some(preview) = preview {
        let mut service_report = Report::new(preview.warnings);
        service_report.set_files_checked(1);
        report.extend(service_report);
        preview.access_report
    } else {
        checked_development_access(root, &authored_digests)?
    };
    let mut unstarted_flows = Vec::new();
    if let Some(flows) = &decoded.flows {
        products.extend(
            flows
                .projects
                .iter()
                .map(|flow| serde_json::json!({"kind":"flow","key":flow.id})),
        );
        let findings = test_flows(flows, &|product, args| {
            run_owner_tool(product, args, terminate)
        })
        .map_err(owner_tool_error)?;
        if review_tool_failure(&findings).is_some() {
            return Err(owner_tool_error(findings));
        }
        report.extend(findings);
        unstarted_flows.extend(
            flows
                .projects
                .iter()
                .filter(|flow| {
                    super::products::flow::eligible(&flow.id, &flow.project, &decoded.value)
                        .and_then(|()| {
                            super::products::flow::check_hook(
                                &flow.id,
                                root,
                                &decoded.value,
                                terminate,
                            )
                        })
                        .is_err()
                })
                .map(|flow| flow.id.clone()),
        );
    }
    Ok((
        report,
        CheckedService {
            preview_mode: Some(preview_mode),
            products,
            sign_in_people,
            review_source: inspection.preview_review_source,
            access_report,
            rules_without_refusal_step: Some(rules_without_refusal_step),
            unstarted_flows,
            booking_without_grants: decoded.value.runs_booking_without_grants(),
        },
    ))
}

/// Name the reviewed Actions that no Casework project of `service.yaml` decides.
fn reviews_decided_elsewhere(
    root: &Path,
    settings: &Document,
    terminate: &AtomicBool,
) -> Result<Report> {
    // Products that dev.yaml declares itself belong to no service.
    if settings.span_of("/products").is_some() {
        return Ok(Report::default());
    }
    let (service, products) = development_inventory(root, settings)?;
    let findings = review_policies_elsewhere(&service, &products, &|product, args| {
        run_owner_tool(product, args, terminate)
    })
    .map_err(owner_tool_error)?;
    Ok(Report::new(findings))
}

fn checked_development_access(
    root: &Path,
    digests: &AuthoredDigests,
) -> Result<Option<AccessReport>> {
    let file = root.join("service.yaml");
    match fs::symlink_metadata(&file) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && digests.service.is_none() => {
            return Ok(None);
        }
        Err(error) => return Err(error).context("cannot inspect service.yaml"),
    }
    let file = resolve_file_inside(
        root,
        Path::new("service.yaml"),
        "/functions",
        "sibling service.yaml",
    )?;
    let bytes = read(
        &file,
        registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64 + 1,
    )?;
    let digest = registry_platform_config::sha256_uri(&bytes);
    anyhow::ensure!(
        digests
            .service
            .as_ref()
            .is_none_or(|expected| expected == &digest),
        "The service declaration changed while checking the development plan. Start again."
    );
    let document = Reader::new(file.to_string_lossy())
        .with_hook(&mut registry_platform_config::AuthoredExpressions)
        .read(&bytes, &Expect::one(&service::SERVICE_FORMAT))?;
    if document.span_of("/functions").is_none() {
        return Ok(None);
    }
    let plan = service::plan(
        &file,
        service::Options {
            workspace_root: Some(root),
            ..Default::default()
        },
    )?;
    anyhow::ensure!(
        digest.strip_prefix("sha256:") == Some(plan.declaration_digest()),
        "The service declaration changed while checking function access. Start again."
    );
    Ok(Some(AccessReport::from(&plan)))
}

pub(super) fn application_ui(
    root: &Path,
    plan: &Plan,
    digests: &AuthoredDigests,
) -> Result<Option<registry_platform_config::service_compiler::UiReference>> {
    let Some(app) = &plan.application else {
        return Ok(None);
    };
    let Some((ui, checked)) = registry_platform_config::service_compiler::development_ui(
        root,
        &[&app.callback_path, &app.health_path],
    )?
    else {
        return Ok(None);
    };
    anyhow::ensure!(
        digests.service.as_deref() == Some(format!("sha256:{checked}").as_str()),
        "The service declaration changed while checking ui.dev. Start again."
    );
    Ok(Some(ui))
}

fn load_with_mode(
    root: &Path,
    terminate: &AtomicBool,
    use_dev_ui: Option<bool>,
) -> Result<LoadedPlan> {
    let (decoded, authored_digests, review_access) = read_plan(root, false, terminate)?;
    let preview = preview_plan(root, &decoded, &authored_digests)?;
    let external_sign_ins = check_preview_session(&decoded, preview.as_ref(), use_dev_ui)?;
    let journeys = read_journeys(root, &decoded.value, external_sign_ins.as_ref())?;
    if let Some(preview) = &preview {
        for warning in &preview.warnings {
            eprint!("{}", warning.render_human());
        }
    }
    Ok(LoadedPlan {
        preview,
        review_access,
        plan: decoded.value,
        scenarios: journeys.journeys,
        scenario_digest: journeys.revision,
        authored_digests,
        flows: decoded.flows,
    })
}

pub(super) fn load_with_signals(root: &Path, terminate: &AtomicBool) -> Result<LoadedPlan> {
    load_with_mode(root, terminate, None)
}

pub(super) fn load_for_start(
    root: &Path,
    terminate: &AtomicBool,
    strict: bool,
) -> Result<LoadedPlan> {
    load_with_mode(root, terminate, Some(!strict))
}

#[cfg(test)]
pub(super) fn load(root: &Path) -> Result<LoadedPlan> {
    load_with_signals(root, &AtomicBool::new(false))
}

fn check_preview_session(
    decoded: &AuthoredPlan,
    preview: Option<&super::preview::BuildPlan>,
    use_dev_ui: Option<bool>,
) -> Result<Option<BTreeSet<String>>> {
    let Some(preview) = preview else {
        return Ok(None);
    };
    if let Some(use_dev_ui) = use_dev_ui {
        preview
            .check_authored_session(&decoded.value, use_dev_ui)
            .map_err(|error| authored_error(&decoded.document, decoded.sources.as_ref(), error))?;
    }
    let external = preview
        .authored_session
        .as_ref()
        .map(super::esignet_run::external_sign_in_kinds)
        .transpose()?;
    if external.as_ref().is_some_and(|kinds| !kinds.is_empty()) {
        // Each external sign-in kind offers every eligible preview actor.
        for (name, person) in &decoded.value.people {
            require(
                person.email_verified.is_none(),
                &format!("/people/{name}/emailVerified"),
                "An eSignet sign-in gets person claims from the provider.",
                "Remove emailVerified from this person.",
            )
            .map_err(|refusal| refusal_report(decoded, &refusal))?;
        }
    }
    Ok(external)
}

/// The service roles each authored person holds.
pub(super) fn person_roles(authored: &Value) -> BTreeMap<String, BTreeSet<String>> {
    let Some(people) = authored.get("people").and_then(Value::as_object) else {
        return BTreeMap::new();
    };
    people
        .iter()
        .map(|(name, person)| {
            let roles = person
                .get("roles")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            (name.clone(), roles)
        })
        .collect()
}

fn preview_plan(
    root: &Path,
    decoded: &AuthoredPlan,
    digests: &AuthoredDigests,
) -> Result<Option<super::preview::BuildPlan>> {
    let Some(preview) = &decoded.value.preview else {
        return Ok(None);
    };
    if decoded.document.span_of("/products").is_some() {
        let refusal = SemanticRefusal::new(
            "/products",
            "A browser preview takes its products from the sibling service.yaml.",
            "Declare the project under products in service.yaml and keep only audiences in dev.yaml.",
        );
        return Err(refusal_report(decoded, &refusal).into());
    }
    let build = preview.build_plan(
        root,
        &decoded.value,
        &person_roles(&decoded.document.to_json_value()),
    );
    match build {
        Ok(build) => {
            anyhow::ensure!(
                digests
                    .service
                    .as_deref()
                    .and_then(|digest| digest.strip_prefix("sha256:"))
                    == Some(build.declaration_digest.as_str()),
                "The service declaration changed while resolving preview roles. Start again."
            );
            Ok(Some(build))
        }
        Err(error) => match error.downcast::<SemanticRefusal>() {
            Ok(refusal) => Err(refusal_report(decoded, &refusal).into()),
            Err(error) => Err(error),
        },
    }
}

impl Plan {
    pub(super) fn browser_eligible(&self, alias: &str, person: &TestPerson) -> bool {
        !person.client_credentials && !self.bindings.names_identity(alias)
    }

    pub(super) fn marked_clients(&self) -> impl Iterator<Item = (&String, &TestPerson)> {
        self.people
            .iter()
            .filter(|(_, person)| person.client_credentials)
    }

    pub(super) fn has_marked_clients(&self) -> bool {
        self.marked_clients().next().is_some()
    }
}

impl<Person> Plan<Person> {
    pub(super) fn paired_run_binding(&self) -> bool {
        let has = |product| self.products.iter().any(|p| p.product == product);
        self.bindings.binds_run_issuer() && has(Product::Casework) && has(Product::Breg)
    }

    pub(super) fn runs_evidence(&self) -> bool {
        self.products
            .iter()
            .any(|entry| entry.product == Product::Evidence)
    }

    /// Whether the run serves Booking and no caller can carry a task grant.
    /// The development issuer signs none. An issuer the adopter runs may.
    pub(super) fn runs_booking_without_grants(&self) -> bool {
        self.jwks_uri().is_none()
            && self
                .products
                .iter()
                .any(|entry| entry.product == Product::Booking)
    }

    /// Puts the products in the order a run starts them: BReg before Casework,
    /// which pairs with the BReg package. The author may list them either way.
    pub(super) fn order_products_for_start(&mut self) {
        self.products.sort_by_key(|entry| entry.product);
    }

    pub(super) fn has_named_projects(&self) -> bool {
        self.products.iter().any(|entry| entry.id.is_some())
    }

    pub(super) fn entry(&self, key: &str) -> Option<&ProductPlan> {
        self.products.iter().find(|entry| entry.key() == key)
    }

    pub(super) fn product(&self, product: Product) -> &ProductPlan {
        self.products
            .iter()
            .find(|entry| entry.product == product)
            .expect("validated product")
    }

    pub(super) fn jwks_uri(&self) -> Option<&str> {
        self.external_jwks_uri.as_deref()
    }

    fn validate_evidence_start(&self, root: &Path) -> SemanticResult<()> {
        if self.source_mocks.is_empty() && self.ask_on_start.is_none() {
            return Ok(());
        }
        let mut projects = self
            .products
            .iter()
            .filter(|entry| entry.product == Product::Evidence);
        let (Some(entry), None) = (projects.next(), projects.next()) else {
            return refuse(
                if self.source_mocks.is_empty() {
                    "/askOnStart"
                } else {
                    "/sourceMocks"
                },
                "A source mock or a question at startup requires exactly one Evidence project.",
                "Declare one Evidence project or remove sourceMocks and askOnStart from dev.yaml.",
            );
        };
        if let Some(ask) = &self.ask_on_start {
            require(
                self.people.contains_key(ask.person.as_str()),
                "/askOnStart/as",
                "The person named in askOnStart is not declared in people.",
                "Set as to a person listed under people in dev.yaml.",
            )?;
        }
        if self.source_mocks.is_empty() {
            return Ok(());
        }

        let project = root.join(&entry.project);
        let path = resolve_file_inside(
            &project,
            Path::new("local-target.yaml"),
            "/sourceMocks",
            "Evidence project's local-target.yaml",
        )?;
        let target = super::read_generated_yaml(
            &path,
            registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64,
        )
        .map_err(|_| {
            SemanticRefusal::new(
                "/sourceMocks",
                "Cannot read the Evidence project's local-target.yaml.",
                "Check that local-target.yaml is readable and contains valid YAML.",
            )
        })?;
        for (connection, mock) in &self.source_mocks {
            let field = format!("/sourceMocks/{connection}");
            let config_field = format!("{field}/configFile");
            let relative = mock.project_config(&entry.project).ok_or_else(|| {
                SemanticRefusal::new(
                    &config_field,
                    "The source mock configuration must be inside the Evidence project.",
                    "Set configFile to a file in that project, relative to dev.yaml.",
                )
            })?;
            require_file_inside(
                &project,
                relative,
                &config_field,
                "source mock configuration",
            )?;
            require(
                self.bindings
                    .evidence_source
                    .as_ref()
                    .is_none_or(|binding| binding.connection != connection.as_str()),
                &field,
                "This connection is already wired by bindings.evidenceSource.",
                "Remove the connection from sourceMocks or remove bindings.evidenceSource.",
            )?;
            validate_mock_connection(&target, connection, &field)?;
        }
        Ok(())
    }

    pub(super) fn validate_run_issuer(
        &self,
        has_marked_clients: bool,
        has_mandate_checks: bool,
    ) -> SemanticResult<()> {
        if self.issuer != "run" {
            return require(
                self.application.is_none() && !self.bindings.binds_run_issuer() && !has_mandate_checks,
                "/issuer",
                "Applications, run issuer bindings and document policies with representation require the run issuer.",
                "Set issuer to `run` in dev.yaml.",
            );
        }
        require(
            self.products.is_empty()
                || self.application.is_some()
                || self.preview.is_some()
                || self.paired_run_binding()
                || self.runs_evidence()
                || has_marked_clients
                || has_mandate_checks,
            "/issuer",
            "The run issuer requires a preview, an application, a BReg review producer explicitly paired with Casework, Evidence, a document policy with representation, or an opted-in service identity.",
            "Use a configured issuer for other plans, or declare the run issuer binding in this plan.",
        )
    }

    fn validate_structure(&self, root: &Path) -> SemanticResult<()> {
        if let Some(binding) = &self.bindings.evidence_source {
            binding.validate_products(self)?;
        }
        require(
            self.connections.is_empty() || self.preview.is_some(),
            "/connections",
            "Development TCP connections require a browser preview.",
            "Declare preview in dev.yaml, or remove connections.",
        )?;
        let path = &self.journey_file;
        require(
            !path.as_os_str().is_empty()
                && !path.to_string_lossy().contains('\\')
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_))),
            "/journeyFile",
            "The journey file path must be relative to the project without `.`, `..`, or backslashes.",
            "Use normal relative path components inside the development project.",
        )?;
        require_file_inside(root, path, "/journeyFile", "authored journey file")?;
        require(
            self.issuer == "run"
                || if self.jwks_uri().is_some() {
                    crate::products::is_loopback_run_issuer(&self.issuer)
                } else {
                    issuer_url(&self.issuer)
                },
            "/issuer",
            "An issuer with externalJwksUri must use a numeric loopback HTTP origin. Other issuers must be `run` or HTTPS without credentials, query, or fragment.",
            "Set issuer to the exact numeric loopback HTTP origin for an external key endpoint, or use `run` or a fixed HTTPS issuer for runner-managed keys.",
        )?;
        if let Some(bindings) = &self.external_breg {
            let hook_only = !bindings.hooks.is_empty()
                && bindings.review_authority.is_none()
                && bindings.task_grant.is_none()
                && bindings.schema_test_headers.is_empty();
            require(
                (self.jwks_uri().is_some() || hook_only)
                    && self.products.iter().any(|p| p.product == Product::Breg),
                "/externalBreg",
                "External BReg connections require BReg. A binding other than a hook also requires an external issuer.",
                "Add BReg to the plan, and add externalJwksUri for any bindings other than hooks.",
            )?;
            bindings.validate(root)?;
        }
        if let Some(uri) = self.jwks_uri() {
            require(
                self.issuer != "run" && numeric_loopback_endpoint(uri),
                "/externalJwksUri",
                "An external key endpoint needs a fixed issuer and a numeric loopback HTTP URL.",
                "Set issuer to the exact external issuer and externalJwksUri to its key endpoint.",
            )?;
        }
        if let Some(binding) = &self.external_booking {
            let booking = self
                .products
                .iter()
                .find(|entry| entry.product == Product::Booking);
            require(
                self.jwks_uri().is_some() && booking.is_some(),
                "/externalBooking",
                "An external Booking task grant needs Booking and an external issuer.",
                "Select Booking and set issuer and externalJwksUri to the fixture issuer and its key endpoint.",
            )?;
            binding.task_grant.validate_for_booking(
                root,
                self,
                &booking.expect("validated Booking product").audience,
            )?;
            if let Some(breg_grant) = self
                .external_breg
                .as_ref()
                .and_then(|breg| breg.task_grant.as_ref())
            {
                binding
                    .task_grant
                    .require_distinct_status(breg_grant, root)?;
            }
        }
        require(
            !self.runs_evidence()
                || (self.issuer == "run" && self.application.is_none())
                || self.jwks_uri().is_some(),
            "/issuer",
            "An Evidence target needs the run's loopback issuer or an external key endpoint.",
            "Set issuer to `run` and remove the application, or configure externalJwksUri.",
        )?;
        if let Some(application) = &self.application {
            if let Some(roles) = &application.casework_source_credential_roles {
                require(
                    valid_application_source_roles(roles)
                        && self.products.iter().any(|product| product.product == Product::Breg)
                        && self.products.iter().any(|product| product.product == Product::Casework)
                        && self.bindings.has_context_provider(),
                    "/application/caseworkSourceCredentialRoles",
                    "Separate source credentials require 1 through 32 distinct existing role identifiers and a paired BReg/Casework context binding.",
                    "Declare the exact served roles and both product bindings, or omit caseworkSourceCredentialRoles.",
                )?;
            }
            require(
                bounded_atom(&application.client),
                "/application/client",
                "The browser client must be bounded text without whitespace or control characters.",
                "Set client to the application's declared OIDC client identifier.",
            )?;
            for (field, path) in [
                ("callbackPath", &application.callback_path),
                ("healthPath", &application.health_path),
            ] {
                require(
                    path.len() <= 256 && super::products::valid_health_path(path),
                    &format!("/application/{field}"),
                    "The path must be a bounded local absolute path without a query or fragment.",
                    "Use a single-slash path of at most 256 bytes on the application origin.",
                )?;
            }
            for (field, path) in [
                ("entry", &application.entry),
                ("prepare", &application.prepare),
                ("checker", &application.checker),
                ("deployment", &application.deployment),
            ] {
                require(
                    !path.as_os_str().is_empty()
                        && path
                            .components()
                            .all(|part| matches!(part, Component::Normal(_))),
                    &format!("/application/{field}"),
                    "The path must be relative and stay inside its declared root.",
                    "Use normal relative path components without `.` or `..`.",
                )?;
            }
            require_file_inside(
                root,
                &application.deployment,
                "/application/deployment",
                "deployment file",
            )?;
            require(
                bounded_atom(&application.config_schema),
                "/application/configSchema",
                "The configuration input schema name must be bounded text.",
                "Set configSchema to the configuration command's schema name.",
            )?;
            require(
                !application.config_environment.is_empty()
                    && application.config_environment.len() <= 128
                    && application.config_environment.bytes().all(|byte| {
                        byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'
                    })
                    && !application.config_environment.starts_with("RSTACK_")
                    && !application.config_environment.as_bytes()[0].is_ascii_digit(),
                "/application/configEnvironment",
                "The configuration environment name must be uppercase and cannot use the runner namespace.",
                "Set configEnvironment to the application's uppercase configuration-file variable.",
            )?;
            require(
                (1..=128).contains(&application.prepare_version.len())
                    && !application.prepare_version.chars().any(char::is_control),
                "/application/prepareVersion",
                "The configuration command version line must be bounded visible text.",
                "Set prepareVersion to the exact one-line --version output.",
            )?;
        }
        // project_dev requires a nonempty inventory before separating Flow
        // projects from the native product list.
        if let Some(person_audience) = &self.person_audience {
            require(
                person_audience.len() <= 256 && valid_resource_uri(person_audience),
                "/personAudience",
                "The person audience must be an absolute ASCII URI (RFC 3986) of at most 256 characters, without whitespace, user information, or a fragment.",
                "Set personAudience to an absolute URI such as `urn:example:people`, or remove it.",
            )?;
        }
        if self.has_named_projects() {
            let bindings = &self.bindings;
            require(
                self.application.is_none()
                    && self.person_audience.is_none()
                    && self.external_breg.is_none()
                    && self.schema_test_people.is_empty()
                    && !bindings.has_review_authority()
                    && !bindings.has_context_provider(),
                "/products",
                "Named projects cannot use kind-based application, authority, fixture, or connection bindings.",
                "Use independent project audiences and roles, or keep one project per kind for those bindings.",
            )?;
        }
        let mut products = BTreeSet::new();
        let mut audiences = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut database_labels = BTreeSet::new();
        for (index, entry) in self.products.iter().enumerate() {
            let field = format!("/products/{index}");
            let first = products.insert(entry.product);
            let repeatable = matches!(entry.product, Product::Breg | Product::Evidence);
            require(
                keys.insert(entry.key())
                    && (first
                        || (repeatable
                            && self
                                .products
                                .iter()
                                .filter(|candidate| candidate.product == entry.product)
                                .all(|candidate| candidate.id.is_some()))),
                &format!("{field}/product"),
                "The product is repeated without distinct project references.",
                "Declare repeated BReg or Evidence projects by ID in service.yaml.",
            )?;
            if entry.product.needs_database() {
                require(
                    database_labels.insert(entry.database_label(false))
                        && (entry.product != Product::Breg
                            || database_labels.insert(entry.database_label(true))),
                    &format!("{field}/product"),
                    "Two projects have the same development database label.",
                    "Rename one project in service.yaml.",
                )?;
            }
            let member = self.person_audience.as_deref() == Some(entry.audience.as_str());
            if member {
                let (refusal, remedy) = match entry.product {
                    Product::Breg => (None, ""),
                    Product::Casework => (
                        Some("Casework keeps its own audience and cannot be a person audience member."),
                        "Give Casework an audience other than personAudience.",
                    ),
                    Product::Notifications => (
                        Some("Notifications takes no person token, so it cannot be a person audience member."),
                        "Give Notifications an audience other than personAudience.",
                    ),
                    Product::Evidence => (
                        Some("Evidence cannot join the person audience yet: its applicant routes have no client rule."),
                        "Give Evidence an audience other than personAudience.",
                    ),
                    _ => (
                        Some("Only BReg can be a person audience member."),
                        "Give this product an audience other than personAudience.",
                    ),
                };
                if let Some(message) = refusal {
                    require(false, &format!("{field}/audience"), message, remedy)?;
                }
            }
            require(
                bounded_atom(&entry.audience) && (member || audiences.insert(&entry.audience)),
                &format!("{field}/audience"),
                "The audience must be distinct, bounded text without whitespace or control characters.",
                "Set audience to a distinct identifier of at most 256 characters without whitespace or control characters.",
            )?;
            require(
                entry.project == Path::new(".")
                    || (!entry.project.as_os_str().is_empty()
                        && entry
                            .project
                            .components()
                            .all(|part| matches!(part, Component::Normal(_)))),
                &format!("{field}/project"),
                "The product project must be a relative path inside the development project directory.",
                "Set project to `.` or a relative path made only of normal path components.",
            )?;
            let declared = root.join(&entry.project);
            if let Ok(resolved) = declared.canonicalize() {
                require(
                    root.canonicalize()
                        .is_ok_and(|base| resolved.starts_with(base)),
                    &format!("{field}/project"),
                    "The product project resolves outside the development project.",
                    "Point the product at a directory inside the development project.",
                )?;
            }
            let manifest = entry.product.manifest();
            require_file_inside(
                root,
                &entry.project.join(manifest),
                &format!("{field}/project"),
                &format!("{manifest} of the product project"),
            )?;
        }
        self.validate_evidence_start(root)?;
        if self.application.is_some() {
            require(
                products.contains(&Product::Breg),
                "/application",
                "The declared application needs a BReg product.",
                "Add the BReg product or remove application.",
            )?;
        }
        require(
            self.people.len() <= MAXIMUM_PEOPLE,
            "/people",
            "The plan may define at most 256 test people.",
            "Remove test people until people contains at most 256 entries.",
        )?;
        require(
            !self.people.is_empty() || products.iter().all(|product| !product.verifies_tokens()),
            "/people",
            "The plan must define test people for products that verify tokens.",
            "Add a test person with a grant for each product that verifies tokens.",
        )?;
        Ok(())
    }
}

impl Plan {
    #[cfg(test)]
    fn validate(&self, root: &Path) -> SemanticResult<()> {
        self.validate_structure(root)?;
        self.validate_run_issuer(
            self.has_marked_clients(),
            self.people.values().any(TestPerson::checks_mandates),
        )?;
        self.validate_people()
    }

    fn validate_people(&self) -> SemanticResult<()> {
        for (name, person) in &self.people {
            require(
                identifier(name),
                "/people",
                "A test person name is not a local identifier.",
                "Rename the test person with a lowercase local identifier of at most 64 characters.",
            )?;
            let field = format!("/people/{name}");
            if person.email_verified.is_some() {
                require(
                    self.preview.as_ref().is_some_and(|preview| {
                        preview.browser_actors(self).any(|actor| actor == name)
                    }),
                    &format!("{field}/emailVerified"),
                    "Only a native preview actor can declare emailVerified.",
                    "Select this person with preview.actor or preview.actors, or remove emailVerified.",
                )?;
            }
            require(
                bounded_atom(&person.subject),
                &format!("{field}/subject"),
                "The test person's subject must be bounded text without whitespace or control characters.",
                "Set subject to at most 256 characters without whitespace or control characters.",
            )?;
            if let Some(name) = &person.display_name {
                require(
                    !name.is_empty()
                        && name.chars().count() <= 128
                        && !name.chars().any(char::is_control),
                    &format!("{field}/displayName"),
                    "The test person's display name must be 1 to 128 visible characters.",
                    "Set displayName to short text without control characters.",
                )?;
            }
            require(
                bounded_atom(&person.client),
                &format!("{field}/client"),
                "The test person's client must be a bounded client identifier.",
                "Set client to at most 256 characters without whitespace or control characters.",
            )?;
            let roles_field = format!("{field}/roles");
            require(
                !(person.grants.is_empty() && person.project_grants.is_empty()),
                &roles_field,
                "The test person must have a role with an access profile for a started product.",
                "Assign a role with an access profile for a started product that verifies tokens.",
            )?;
            let grants = person
                .grants
                .iter()
                .map(|(kind, grant)| (kind.name(), false, grant))
                .chain(
                    person
                        .project_grants
                        .iter()
                        .map(|(id, grant)| (id.as_str(), true, grant)),
                );
            for (key, named, grant) in grants {
                let entry = self.entry(key);
                require(
                    entry.is_some_and(|entry| {
                        entry.product.verifies_tokens() && entry.id.is_some() == named
                    }),
                    &roles_field,
                    "The grant names a product that is not started.",
                    "Start the product or change the person's role assignment.",
                )?;
                require(
                    identifier(&grant.profile),
                    &roles_field,
                    "The grant profile must be a local identifier.",
                    "Use a profile reference with a lowercase local identifier of at most 64 characters.",
                )?;
                require(
                    grant.scopes.len() <= 32
                        && grant
                            .scopes
                            .iter()
                            .all(|scope| scope.len() <= 256 && valid_scope_token(scope)),
                    &roles_field,
                    "The grant must contain at most 32 scopes, each an OAuth scope-token.",
                    "Check the assigned roles and their profiles for excess scopes or scope tokens longer than 256 bytes or containing invalid characters.",
                )?;
                let claims_field = format!("{field}/claims/{key}");
                for claim in grant.claims.keys() {
                    if self.application.is_some() && browser_host_claim(claim) {
                        return refuse(
                            &claims_field,
                            "The person supplies a claim reserved by the browser host.",
                            "Remove `name` and `registry_scopes`; the browser issuer supplies them from the selected identity and narrowed scopes.",
                        );
                    }
                    require(
                        bounded_atom(claim) && !reserved_claim(claim),
                        &claims_field,
                        "The person supplies a reserved or invalid additional claim name.",
                        "Remove the claim or rename it to bounded text that is not reserved by the token contract.",
                    )?;
                }
            }
        }
        for (journey, steps) in &self.schema_test_people {
            for (step, person) in steps {
                let field = format!(
                    "/schemaTestPeople/{}/{}",
                    escape_pointer_segment(journey),
                    escape_pointer_segment(step)
                );
                require(
                    self.people
                        .get(person)
                        .is_some_and(|person| person.grants.contains_key(&Product::Breg)),
                    &field,
                    "The schema test assignment must name a person with a BReg grant.",
                    "Set this assignment to a test person that has a BReg grant.",
                )?;
            }
        }
        for entry in self
            .products
            .iter()
            .filter(|entry| entry.product.verifies_tokens())
        {
            require(
                self.people
                    .values()
                    .chain(self.function_identities.values())
                    .any(|person| person.grant_for(entry).is_some()),
                "/people",
                format!(
                    "The plan must define at least one grant for {}.",
                    entry.key()
                ),
                format!(
                    "Grant {} to a test person or a preview function's service role.",
                    entry.key()
                ),
            )?;
        }
        if let Some(binding) = &self.external_booking {
            binding.task_grant.validate_booking_caller(self)?;
        }
        self.bindings.validate(self)?;
        Ok(())
    }
}

impl Journey {
    fn validate(
        &self,
        plan: &Plan,
        base: &str,
        external_sign_ins: Option<&BTreeSet<String>>,
    ) -> SemanticResult<()> {
        require(
            identifier(&self.id),
            &format!("{base}/id"),
            "The journey ID must be a local identifier.",
            "Set id to a lowercase local identifier of at most 64 characters.",
        )?;
        require(
            (1..=32).contains(&self.steps.len()),
            &format!("{base}/steps"),
            "The journey must contain 1 to 32 steps.",
            "Add or remove steps until the journey contains between 1 and 32 steps.",
        )?;
        let mut captures = BTreeSet::new();
        let browser_actors = plan
            .preview
            .iter()
            .flat_map(|preview| preview.browser_actors(plan))
            .collect::<BTreeSet<_>>();
        let check_origin = ParsedUrl::parse(&format!("http://{}/", Ipv4Addr::LOCALHOST))
            .expect("valid check origin");
        for (index, step) in self.steps.iter().enumerate() {
            let field = format!("{base}/steps/{index}");
            require(
                step_identifier(&step.id),
                &format!("{field}/id"),
                "The step ID must be a local or dotted derived identifier.",
                "Set id to a lowercase local identifier or dotted sequence of local identifiers.",
            )?;
            if plan
                .products
                .iter()
                .any(|entry| entry.product == step.product && entry.id.is_some())
            {
                return refuse(
                    &format!("{field}/product"),
                    "A Stack journey step selects only a single project of its product kind.",
                    "Use a singleton product in this step or call the named projects from a preview function.",
                );
            }
            require(
                if step.product.verifies_tokens() {
                    step.person
                        .as_ref()
                        .and_then(|name| plan.people.get(name))
                        .is_some_and(|person| person.grants.contains_key(&step.product))
                } else {
                    step.person.is_none() && plan.products.iter().any(|p| p.product == step.product)
                },
                &format!("{field}/as"),
                "The step must name a test person with a grant for its product.",
                "Set as to a test person that has a grant for this step's product.",
            )?;
            require(
                plan.bindings
                    .evidence_source
                    .as_ref()
                    .is_none_or(|binding| {
                        step.person.as_deref() != Some(binding.identity.as_str())
                    }),
                &format!("{field}/as"),
                "A journey step cannot act as the dedicated Evidence source identity.",
                "Set as to another test person.",
            )?;
            require(
                valid_path(&step.path) && (step.path != ADAPTER_CONTRACT_PATH || step.product == Product::Adapter),
                &format!("{field}/path"),
                "The request path must be a relative product API path starting with /v1/.",
                "Set path to a bounded /v1/ path without whitespace, control characters, backslashes, or fragments.",
            )?;
            let url = check_origin.join(&step.path).map_err(|_| {
                SemanticRefusal::new(
                    format!("{field}/path"),
                    "The request path could not be parsed as a URL.",
                    "Set path to a relative product API path starting with /v1/.",
                )
            })?;
            // A path capture can change the normalized BReg route. Use the
            // expanded URL at execution time to decide which profile rule applies.
            let authored_route = step.path.split('?').next().unwrap_or_default();
            let route_depends_on_capture =
                step.product == Product::Breg && authored_route.contains("{{");
            if !route_depends_on_capture && uses_query_access_profile(step.product, &url) {
                let person = step.person.as_ref().expect("validated authenticated step");
                let grant = &plan.people[person].grants[&step.product];
                let named = query_access_profile(&url);
                let held = grant.profiles().collect::<Vec<_>>().join("`, `");
                require(
                    grant.additional_profiles.is_empty() || named.is_some(),
                    &format!("{field}/path"),
                    format!("Person `{person}` holds several access profiles (`{held}`) and step `{}` does not say which one it uses.", step.id),
                    format!(
                        "Add the one this step uses to the path, for example {}accessProfile={}.",
                        if step.path.contains('?') { '&' } else { '?' },
                        grant.profile
                    ),
                )?;
                if let Some(named) = named {
                    // The path is free text until here, so only a local
                    // identifier may be repeated (CFG-SEC-3).
                    let (selected, next) = if identifier(&named) {
                        (
                            format!("`{named}`"),
                            "Select one of the person's own profiles. To test that this person cannot use the other profile, keep it and expect 403, or 404 on an existing Proposal.",
                        )
                    } else {
                        (
                            "an accessProfile that is not a local identifier".to_owned(),
                            "Set accessProfile in the path to one of the person's own profiles.",
                        )
                    };
                    require(
                        grant.holds(&named) || named.contains("{{") || step.expect.status.refuses(),
                        &format!("{field}/path"),
                        format!("Step `{}` selects {selected}, which is outside the roles of person `{person}` (`{held}`), and expects a status other than a refusal.", step.id),
                        next,
                    )?;
                }
            }
            let statuses = step.expect.status.values();
            require(
                (1..=16).contains(&statuses.len())
                    && statuses.iter().collect::<BTreeSet<_>>().len() == statuses.len(),
                &format!("{field}/expect/status"),
                "Expected status must contain 1 to 16 distinct HTTP statuses.",
                "List between 1 and 16 distinct HTTP status numbers.",
            )?;
            require(
                step.body.is_none() || step.raw.is_none(),
                &field,
                "A journey step must not contain both body and raw.",
                "Remove body or raw so the step declares only one request body form.",
            )?;
            require(
                step.raw.is_none() || !matches!(step.method, Method::Get),
                &format!("{field}/raw"),
                "A raw request body is supported only for non-GET requests.",
                "Remove raw or change method to a non-GET request method.",
            )?;
            if let Some(body) = &step.body {
                require(
                    serde_json::to_vec(body).is_ok_and(|bytes| bytes.len() <= 1024 * 1024),
                    &format!("{field}/body"),
                    "The JSON request body must encode to at most 1 MiB.",
                    "Reduce body until its encoded JSON is at most 1 MiB.",
                )?;
            }
            if let Some(raw) = &step.raw {
                require(
                    (1..=256).contains(&raw.content_type.len())
                        && raw.content_type.contains('/')
                        && raw
                            .content_type
                            .bytes()
                            .all(|byte| byte.is_ascii() && byte != b'\r' && byte != b'\n'),
                    &format!("{field}/raw/contentType"),
                    "The raw content type must be a bounded ASCII HTTP media type.",
                    "Set contentType to an ASCII media type with a slash and at most 256 characters.",
                )?;
                require(
                    raw.base64.len() <= 1_398_104
                        && BASE64
                            .decode(&raw.base64)
                            .is_ok_and(|bytes| bytes.len() <= 1024 * 1024),
                    &format!("{field}/raw/base64"),
                    "The raw body must be valid base64 encoding of at most 1 MiB.",
                    "Encode at most 1 MiB of raw request data as base64.",
                )?;
            }
            if let Some(poll) = &step.poll {
                require(
                    matches!(step.method, Method::Get),
                    &format!("{field}/poll"),
                    "Polling is supported only for GET requests.",
                    "Remove poll or change method to GET.",
                )?;
                require(
                    (1..=60_000).contains(&poll.timeout_ms)
                        && (50..=5_000).contains(&poll.interval_ms)
                        && poll.timeout_ms.div_ceil(poll.interval_ms) < 250,
                    &format!("{field}/poll"),
                    "Polling must use a 1 to 60000 ms maximum wait, a 50 to 5000 ms interval, and at most 250 attempts.",
                    "Set maximumWaitMilliseconds and pollIntervalMilliseconds within those bounds and limit the resulting attempts to at most 250.",
                )?;
                require(
                    poll.interval_ms <= poll.timeout_ms,
                    &format!("{field}/poll/pollIntervalMilliseconds"),
                    "The poll interval must not exceed the maximum wait.",
                    "Set pollIntervalMilliseconds to no more than maximumWaitMilliseconds.",
                )?;
            }
            for header in step.headers.keys() {
                require(
                    matches!(
                        header.as_str(),
                        "If-Match" | "Idempotency-Key" | "Registry-Source-Profile"
                    ),
                    &format!("{field}/headers"),
                    "The request contains a header outside the supported list.",
                    "Remove the header or use only If-Match, Idempotency-Key, or Registry-Source-Profile.",
                )?;
            }
            let verify_reference = |value: &str| {
                (value == "run.issuer" || captures.contains(value))
                    .then(|| value.to_owned())
                    .ok_or_else(|| EarlierCapture.into())
            };
            validate_expansion(
                expand(&step.path, verify_reference),
                &format!("{field}/path"),
            )?;
            for value in step.headers.values() {
                validate_expansion(expand(value, verify_reference), &format!("{field}/headers"))?;
            }
            if let Some(body) = &step.body {
                let verify_body_reference = |value: &str| -> Result<String> {
                    if value.starts_with("run.signInSubject") {
                        let (kind, person) = sign_in_subject_reference(value)
                            .ok_or(MalformedSignInSubjectReference)?;
                        if !external_sign_ins.is_some_and(|kinds| kinds.contains(kind)) {
                            return Err(UnavailableSignInSubjectKind(kind.to_owned()).into());
                        }
                        if !browser_actors.contains(person) {
                            return Err(UnknownSignInSubjectPerson(person.to_owned()).into());
                        }
                        Ok(value.to_owned())
                    } else {
                        verify_reference(value)
                    }
                };
                validate_body_value(body, &format!("{field}/body"), verify_body_reference)?;
            }
            require(
                step.expect.json.keys().all(|value| pointer(value)),
                &format!("{field}/expect/json"),
                "Expected JSON keys must be JSON pointers.",
                "Replace each expected JSON key with an empty pointer or one starting with `/`.",
            )?;
            for value in step.expect.json.values() {
                validate_expansion(
                    expand_json(value, verify_reference),
                    &format!("{field}/expect/json"),
                )?;
            }
            require(
                step.expect.checks.len() <= 32,
                &format!("{field}/expect/checks"),
                "Expected checks must contain at most 32 entries.",
                "Remove checks until at most 32 remain.",
            )?;
            for check in &step.expect.checks {
                require(
                    pointer(&check.pointer),
                    &format!("{field}/expect/checks"),
                    "Each expected check must use a JSON pointer.",
                    "Set each check pointer to an empty pointer or one starting with `/`.",
                )?;
                require(
                    usize::from(check.equals.is_some())
                        + usize::from(check.length.is_some())
                        + usize::from(check.contains.is_some())
                        == 1,
                    &format!("{field}/expect/checks"),
                    "Each expected check must contain exactly one of equals, length, or contains.",
                    "Keep exactly one assertion member in each expected check.",
                )?;
                require(
                    check.length.is_none_or(|length| length <= 1024 * 1024),
                    &format!("{field}/expect/checks"),
                    "An expected length exceeds 1 MiB.",
                    "Set length to at most 1048576.",
                )?;
                for value in check.equals.iter().chain(&check.contains) {
                    validate_expansion(
                        expand_json(value, verify_reference),
                        &format!("{field}/expect/checks"),
                    )?;
                }
            }
            if let Some(code) = &step.expect.code {
                require(
                    bounded_atom(code),
                    &format!("{field}/expect/code"),
                    "The expected problem code must be bounded text without whitespace or control characters.",
                    "Set code to at most 256 characters without whitespace or control characters.",
                )?;
                validate_expansion(
                    expand(code, verify_reference),
                    &format!("{field}/expect/code"),
                )?;
            }
            for (name, capture) in &step.capture {
                require(
                    capture_identifier(name) && !captures.contains(name.as_str()),
                    &format!("{field}/capture"),
                    "Capture names must be unique bounded ASCII identifiers.",
                    "Rename the capture with a unique identifier of at most 64 ASCII letters, digits, or hyphens, starting with a letter.",
                )?;
                match capture {
                    Capture::Pointer {
                        pointer: pointer_value,
                    } => require(
                        pointer(pointer_value),
                        &format!("{field}/capture/{name}"),
                        "The capture must use a JSON pointer.",
                        "Set pointer to an empty pointer or one starting with `/`.",
                    )?,
                    Capture::Header { .. } => {}
                    Capture::Value { pointer, query } => {
                        require(
                            self::pointer(pointer),
                            &format!("{field}/capture/{name}/pointer"),
                            "The value capture pointer must be a JSON pointer.",
                            "Set pointer to an empty pointer or one starting with `/`.",
                        )?;
                        if let Some(query) = query {
                            require(
                                bounded_atom(query),
                                &format!("{field}/capture/{name}/query"),
                                "The value capture query must name a bounded query parameter.",
                                "Set query to at most 256 characters without whitespace or control characters.",
                            )?;
                        }
                    }
                    Capture::Find {
                        find,
                        r#where,
                        pointer: selected,
                    } => {
                        require(
                            pointer(find) && pointer(&r#where.pointer) && pointer(selected),
                            &format!("{field}/capture/{name}"),
                            "The find capture must use JSON pointers.",
                            "Set find, where.pointer, and pointer to empty pointers or pointers starting with `/`.",
                        )?;
                        validate_expansion(
                            expand_json(&r#where.equals, |value| {
                                (value == "run.issuer" || captures.contains(value))
                                    .then(|| value.to_owned())
                                    .ok_or_else(|| EarlierCapture.into())
                            }),
                            &format!("{field}/capture/{name}/find"),
                        )?;
                    }
                }
            }
            // A step's captures are all read from its own response, so they
            // become available only to later steps.
            captures.extend(step.capture.keys().cloned());
        }
        Ok(())
    }
}

impl JourneyFile {
    fn validate(
        &self,
        plan: &Plan,
        external_sign_ins: Option<&BTreeSet<String>>,
    ) -> SemanticResult<()> {
        if plan.jwks_uri().is_some() {
            return require(
                self.journeys.is_empty(),
                "/journeys",
                "An external issuer run cannot mint tokens for authored journeys.",
                "Set journeys to an empty list and run the journey using externally acquired tokens.",
            );
        }
        if self.journeys.is_empty() && (plan.products.is_empty() || plan.has_named_projects()) {
            return Ok(());
        }
        require(
            (1..=16).contains(&self.journeys.len()),
            "/journeys",
            "The authored file must contain 1 to 16 journeys.",
            "Add a journey or reduce the pack to at most 16 journeys.",
        )?;
        require(
            self.journeys
                .iter()
                .map(|journey| journey.steps.len())
                .sum::<usize>()
                <= 64,
            "/journeys",
            "The authored journeys contain more than 64 steps in total.",
            "Reduce the total to at most 64 steps.",
        )?;
        for (index, journey) in self.journeys.iter().enumerate() {
            journey.validate(plan, &format!("/journeys/{index}"), external_sign_ins)?;
        }
        Ok(())
    }
}

pub(super) fn issuer_url(value: &str) -> bool {
    // The parser drops surrounding spaces and turns `\` into `/`; the issuer
    // is compared as written, so the shared type refuses those texts first.
    value.len() <= 512
        && registry_platform_yaml::Url::new(value).is_ok()
        && ParsedUrl::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
}

/// One mock serves every endpoint of the connection with one optional token.
pub(super) fn validate_mock_connection(
    target: &Value,
    connection: &LocalId,
    field: &str,
) -> SemanticResult<Option<SecretReference>> {
    let Some(endpoints) = target["connections"][connection.as_str()]["endpoints"]
        .as_object()
        .filter(|endpoints| !endpoints.is_empty())
    else {
        return refuse(
            field,
            "The Evidence target has no HTTP endpoints for this connection.",
            "Name a connection with HTTP endpoints in the Evidence project's local-target.yaml.",
        );
    };
    let mut shared_token = None;
    for (index, endpoint) in endpoints.values().enumerate() {
        if !endpoint["origin"].as_str().is_some_and(source_mock_origin) {
            return Err(SemanticRefusal {
                code: "rstack.dev.source-mock-target",
                field: field.to_owned(),
                reason: format!(
                    "dev.yaml serves a source mock for connection {connection}, but \
                     local-target.yaml points it away from this computer. To use the mock, \
                     set the origin back to a loopback address such as http://127.0.0.1:8081. \
                     To use that register, first review the requests this run sends on its own \
                     (askOnStart and the journeys in journeyFile), because they would go to the \
                     register, then delete {connection} under sourceMocks in dev.yaml."
                ),
                remedy: "Choose the register or the source mock for this connection.".into(),
            });
        }
        let auth = &endpoint["authentication"];
        let token = if auth["type"] == "static-authorization" {
            auth["tokenRef"]
                .as_str()
                .and_then(|token| SecretReference::parse(token).ok())
                .filter(|reference| reference.provider() == SecretProvider::File)
        } else {
            None
        };
        require(
            auth["type"] == "none" || token.is_some(),
            field,
            "A source mock requires static-authorization with a file token or no authentication.",
            "In local-target.yaml use static-authorization with a secret:file/ tokenRef or type none for each endpoint.",
        )?;
        if index == 0 {
            shared_token = token;
        } else if token != shared_token {
            return Err(SemanticRefusal {
                code: "rstack.dev.source-mock-authentication",
                field: field.to_owned(),
                reason: format!(
                    "dev.yaml serves a source mock for connection {connection}, but its \
                     endpoints in local-target.yaml do not share one authentication. Give every \
                     endpoint of {connection} the same tokenRef, or no authentication."
                ),
                remedy: "Set the same tokenRef or type none on every endpoint.".into(),
            });
        }
    }
    Ok(shared_token)
}

fn source_mock_origin(value: &str) -> bool {
    let Ok(url) = ParsedUrl::parse(value) else {
        return false;
    };
    let host = match url.host() {
        Some(url::Host::Ipv4(ip)) if ip.is_loopback() => ip.to_string(),
        Some(url::Host::Ipv6(ip)) if ip.is_loopback() => format!("[{ip}]"),
        _ => return false,
    };
    // Compare the authored origin too: URL parsing normalizes aliases such as 127.1.
    let origin = value.strip_suffix('/').unwrap_or(value);
    let port = url.port().unwrap_or(80);
    origin == format!("http://{host}") || (port != 0 && origin == format!("http://{host}:{port}"))
}

pub(super) fn numeric_loopback_endpoint(value: &str) -> bool {
    value.len() <= 512
        && !value.contains(['\\', '?', '#'])
        && !value.chars().any(char::is_whitespace)
        && value.strip_prefix("http://").is_some_and(|rest| {
            let authority = rest.split('/').next().unwrap_or_default();
            crate::products::is_loopback_run_issuer(&format!("http://{authority}"))
        })
}

fn step_identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && (identifier(value) || (value.contains('.') && value.split('.').all(identifier)))
}

fn capture_identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphabetic()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn pointer(value: &str) -> bool {
    value.is_empty() || value.starts_with('/')
}

/// BReg GIS authorizes the requested collection from its ID and the bearer.
pub(super) fn uses_query_access_profile(product: Product, url: &ParsedUrl) -> bool {
    match product {
        Product::Breg => url.path() != "/v1/gis" && !url.path().starts_with("/v1/gis/"),
        Product::Casework => true,
        _ => false,
    }
}

/// The `accessProfile` query value a step path names itself, if any.
pub(super) fn query_access_profile(url: &ParsedUrl) -> Option<String> {
    url.query_pairs()
        .find(|(name, _)| name == "accessProfile")
        .map(|(_, value)| value.into_owned())
}

/// Refuses unless `relative` under `root` resolves, symlinks included, to a
/// regular file still inside the resolved `root`. Both sides are resolved so a
/// project reached through a symlinked parent is accepted while a link leading
/// outside it is refused. A path that does not exist or is not a regular file is
/// refused as not found, apart from one that resolves outside the project.
pub(super) fn require_file_inside(
    root: &Path,
    relative: &Path,
    field: &str,
    subject: &str,
) -> SemanticResult<()> {
    resolve_file_inside(root, relative, field, subject).map(drop)
}

pub(super) fn resolve_file_inside(
    root: &Path,
    relative: &Path,
    field: &str,
    subject: &str,
) -> SemanticResult<PathBuf> {
    let resolved = root
        .canonicalize()
        .ok()
        .and_then(|root| Some((root.join(relative).canonicalize().ok()?, root)));
    match resolved {
        Some((file, root)) if !file.starts_with(&root) => refuse(
            field,
            &format!("The {subject} resolves outside the development project."),
            "Point the path at a file inside the development project, and remove any symlink that leads outside it.",
        ),
        Some((file, _)) if file.is_file() => Ok(file),
        _ => refuse(
            field,
            &format!("The {subject} was not found or is not a regular file."),
            "Create the file at the declared path inside the development project.",
        ),
    }
}

pub(super) const ADAPTER_CONTRACT_PATH: &str = "/.well-known/registry-adapter/effective-contract";

pub(super) fn valid_path(value: &str) -> bool {
    value.len() <= 2048
        && (value.starts_with("/v1/") || value == ADAPTER_CONTRACT_PATH)
        && !value.contains(['\\', '#'])
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

pub(super) fn sign_in_subject_reference(reference: &str) -> Option<(&str, &str)> {
    let reference = reference.strip_prefix("run.signInSubject.")?;
    let mut parts = reference.split('.');
    let kind = parts.next()?;
    let person = parts.next()?;
    (parts.next().is_none() && identifier(kind) && identifier(person)).then_some((kind, person))
}

pub(super) fn expand(value: &str, lookup: impl Fn(&str) -> Result<String>) -> Result<String> {
    let mut result = String::new();
    let mut remainder = value;
    while let Some((prefix, after)) = remainder.split_once("{{") {
        result.push_str(prefix);
        let (name, tail) = after
            .split_once("}}")
            .context("has an unclosed capture reference")?;
        result.push_str(&lookup(name)?);
        remainder = tail;
    }
    result.push_str(remainder);
    Ok(result)
}

pub(super) fn expand_json(
    value: &Value,
    lookup: impl Fn(&str) -> Result<String> + Copy,
) -> Result<Value> {
    match value {
        Value::String(value) => Ok(Value::String(expand(value, lookup)?)),
        Value::Array(values) => values
            .iter()
            .map(|item| expand_json(item, lookup))
            .collect(),
        Value::Object(values) => values
            .iter()
            .map(|(key, item)| Ok((key.clone(), expand_json(item, lookup)?)))
            .collect(),
        value => Ok(value.clone()),
    }
}

#[cfg(test)]
pub(super) fn legacy_test_plan(bytes: &[u8]) -> Plan {
    let mut format = FORMAT;
    format.removed_keys = &[];
    Reader::new("legacy captured plan")
        .decode::<Plan>(bytes, &Expect::one(&format))
        .unwrap()
        .value
}

#[cfg(test)]
pub(super) fn paired_test_plan() -> Plan {
    legacy_test_plan(include_bytes!("../tests/fixtures/legacy-paired-run.txt"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_issuer_the_url_parser_would_rewrite_is_refused() {
        assert!(issuer_url("https://issuer.example.test"));
        for value in [
            " https://issuer.example.test",
            "https://issuer.example.test ",
            "https://issuer.example.test\\",
        ] {
            assert!(!issuer_url(value), "{value:?}");
        }
    }

    #[test]
    fn scope_free_profiles_reject_duplicates_and_serialize_in_order() {
        let decode = |profiles: &str| {
            let source = format!(
                "apiVersion: {API_VERSION}\nkind: RStackDev\nrole:\n  kind: human\n  scope_free_profiles: {profiles}\n"
            );
            Reader::new("dev.yaml")
                .read(source.as_bytes(), &Expect::one(&FORMAT))
                .unwrap()
                .decode_at::<BregRole>("/role")
        };
        let role = decode("[second, first]")
            .unwrap_or_else(|report| panic!("distinct profiles should decode: {report}"));
        assert_eq!(
            serde_json::to_value(&role).unwrap(),
            json!({"kind": "human", "scope_free_profiles": ["first", "second"]})
        );
        let duplicate = decode("[second, first, second]")
            .err()
            .expect("the reader refuses a repeated scope-free profile");
        let [diagnostic] = duplicate.diagnostics() else {
            panic!("expected one duplicate-item diagnostic: {duplicate}");
        };
        assert_eq!(diagnostic.code, "config.duplicate-item");
        assert_eq!(diagnostic.path, "/role/scope_free_profiles/2");
        assert!(serde_json::from_value::<BregRole>(json!({
            "kind": "human", "scope_free_profiles": ["first", "first"]
        }))
        .is_err());
    }

    #[test]
    fn private_breg_role_snapshot_refuses_an_unrecognized_member() {
        let saved = json!({"kind": "human", "scope_free_profiles": ["operator"]});
        let decoded: BregRole = serde_json::from_value(saved.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), saved);
        let mut malformed = saved;
        malformed["requiredScopes"] = json!(["unexpected"]);
        let refusal = serde_json::from_value::<BregRole>(malformed).err().unwrap();
        assert!(refusal
            .to_string()
            .contains("unknown field `requiredScopes`"));
    }

    fn read_snapshot_fixture_plan(root: &Path) -> Result<AuthoredPlan> {
        let path = root.join("dev.yaml");
        let bytes = fs::read(&path)?;
        let mut format = FORMAT;
        format.removed_keys = &FORMAT.removed_keys[1..];
        let decoded = Reader::new(path.display().to_string())
            .with_hook(&mut LiteralText {
                remedy: WRITE_THE_VALUE,
            })
            .decode::<Plan>(&bytes, &Expect::one(&format))?;
        Ok(AuthoredPlan {
            value: decoded.value,
            document: decoded.document,
            sources: None,
            flows: None,
        })
    }

    #[test]
    fn interrupted_dev_decode_skips_review_tool_resolution() {
        use registry_platform_config::service_compiler::{SERVICE_API_VERSION, SERVICE_FORMAT};

        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("registry.yaml"), "reviewAuthorities: {}\n").unwrap();
        fs::write(root.path().join("casework.yaml"), "{}\n").unwrap();
        fs::write(
            root.path().join("service.yaml"),
            format!(
                "apiVersion: {SERVICE_API_VERSION}\nkind: {}\n\
                 products: {{breg: {{projects: {{breg: {{path: .}}}}}}, casework: {{path: .}}}}\n",
                SERVICE_FORMAT.kind
            ),
        )
        .unwrap();
        fs::write(
            root.path().join("dev.yaml"),
            format!(
                "apiVersion: {API_VERSION}\nkind: {KIND}\nbindings: {{bregReviewAuthority: {{}}}}\n"
            ),
        )
        .unwrap();

        let error = decode_authored_plan(root.path(), &AtomicBool::new(true))
            .err()
            .expect("review inspection was interrupted");
        let failure = error
            .downcast_ref::<super::super::products::InspectionUnavailable>()
            .expect("an interrupted owner inspection is operational");
        assert_eq!(failure.field(), "/products/breg/projects/breg/path");
        assert_eq!(failure.reason(), "Review inspection was interrupted.");
    }

    #[test]
    fn authored_grants_name_roles_and_service_yaml_before_other_inputs_are_read() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("dev.yaml"),
            format!(
                "apiVersion: {API_VERSION}\nkind: {KIND}\npeople: {{reader: {{grants: {{}}}}}}\n"
            ),
        )
        .unwrap();
        let error = decode_authored_plan(root.path(), &AtomicBool::new(false))
            .err()
            .unwrap();
        let report = error.downcast_ref::<Report>().unwrap();
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|item| item.code == "config.removed-key")
            .unwrap();
        assert_eq!(diagnostic.path, "/people/reader/grants");
        assert!(diagnostic.suggested_action.contains("roles"));
        assert!(diagnostic.suggested_action.contains("service.yaml"));
    }

    #[test]
    fn preview_function_selections_are_removed_in_favour_of_service_yaml_callers() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("dev.yaml"),
            format!(
                "apiVersion: {API_VERSION}\nkind: {KIND}\npreview: {{page: /, functions: [renew], coordinatorFunctions: [remind]}}\n"
            ),
        )
        .unwrap();
        let error = decode_authored_plan(root.path(), &AtomicBool::new(false))
            .err()
            .unwrap();
        let report = error.downcast_ref::<Report>().unwrap();
        let removed = |path: &str| {
            report
                .diagnostics()
                .iter()
                .find(|item| item.code == "config.removed-key" && item.path == path)
                .unwrap_or_else(|| panic!("no removed-key finding at {path}"))
                .suggested_action
                .clone()
        };
        let functions = removed("/preview/functions");
        assert!(
            functions.contains("`functions.<id>.callers` in `service.yaml`"),
            "{functions}"
        );
        let coordinator = removed("/preview/coordinatorFunctions");
        assert!(
            coordinator.contains("Coordinator is retired"),
            "{coordinator}"
        );
    }

    #[test]
    fn preview_plan_reports_unrestricted_page_callers_in_service_yaml() {
        use registry_platform_config::service_compiler::{SERVICE_API_VERSION, SERVICE_FORMAT};

        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        for file in [
            "registry.yaml",
            "manifest.yaml",
            "web/src/page.ts",
            "functions/renew/index.ts",
        ] {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "").unwrap();
        }
        fs::create_dir(root.join("web/public")).unwrap();
        let dev = format!(
            "apiVersion: {API_VERSION}\nkind: {KIND}\npeople: {{operator: {{roles: [operator]}}}}\n"
        );
        let decoded = AuthoredPlan {
            document: Reader::new("dev.yaml")
                .read(dev.as_bytes(), &Expect::one(&FORMAT))
                .unwrap(),
            value: serde_json::from_value(json!({
                "issuer": "run",
                "products": [{"product": "breg", "project": ".", "audience": "registry"}],
                "people": {"operator": {
                    "subject": "operator", "client": "operator-client",
                    "grants": {"breg": {"profile": "operator", "scopes": ["read"]}}
                }},
                "journeyFile": "dev-journeys.yaml",
                "preview": {"actor": "operator", "page": "/", "breg": {"get": ["/v1/records"]}}
            }))
            .unwrap(),
            sources: None,
            flows: None,
        };
        let service_file = root.join("service.yaml");
        for (function, warning_path) in [
            ("{}", Some("/functions/renew")),
            (
                "{callers: {page: {}}}",
                Some("/functions/renew/callers/page"),
            ),
            ("{callers: {page: {roles: [operator]}}}", None),
        ] {
            let service = format!(
                "apiVersion: {SERVICE_API_VERSION}\nkind: {}\n\
                 service: {{manifest: manifest.yaml, publicService: demo}}\n\
                 products: {{breg: {{projects: {{demo: {{path: .}}}}}}}}\n\
                 roles: {{operator: {{actorKind: human, accessProfiles: {{breg: [operator]}}}}}}\n\
                 ui: {{project: web, output: dist}}\n\
                 functions: {{renew: {function}}}\n",
                SERVICE_FORMAT.kind,
            );
            fs::write(&service_file, &service).unwrap();
            let digests = AuthoredDigests {
                dev: registry_platform_config::sha256_uri(dev.as_bytes()),
                service: Some(registry_platform_config::sha256_uri(service.as_bytes())),
                preview_native: None,
                preview_projects: Default::default(),
            };
            let build = preview_plan(&root, &decoded, &digests).unwrap().unwrap();
            assert_eq!(
                build.warnings.len(),
                usize::from(warning_path.is_some()),
                "{function}"
            );
            if let Some(path) = warning_path {
                let warning = &build.warnings[0];
                assert_eq!(warning.severity, Severity::Warning);
                assert_eq!(warning.code, "rstack.service.function-any-signed-in-person");
                assert_eq!(warning.path, path);
                assert_eq!(
                    warning.source.as_ref().unwrap().file,
                    service_file.to_str().unwrap()
                );
            }
            assert!(serde_json::to_value(&build)
                .unwrap()
                .get("warnings")
                .is_none());
        }
    }

    #[test]
    fn authored_role_and_fixture_errors_point_to_the_offending_item_or_key() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("registry.yaml"), "fixture").unwrap();
        for (person, code, path) in [
            (
                "roles: [reader, reader]",
                "config.duplicate-item",
                "/people/reader/roles/1",
            ),
            (
                "roles: [reader], tokenFixtures: {unknown: {}}",
                "config.unknown-key",
                "/people/reader/tokenFixtures/unknown",
            ),
        ] {
            fs::write(
                root.path().join("dev.yaml"),
                format!(
                    "apiVersion: {API_VERSION}\nkind: {KIND}\nissuer: run\nproducts: {{breg: {{projects: {{breg: {{path: .}}}}}}}}\naudiences: {{breg: urn:test:breg}}\npeople: {{reader: {{subject: reader, client: reader, {person}}}}}\njourneyFile: dev-journeys.yaml\n"
                ),
            )
            .unwrap();
            let error = decode_authored_plan(root.path(), &AtomicBool::new(false))
                .err()
                .unwrap();
            let report = error.downcast_ref::<Report>().unwrap();
            let [diagnostic] = report.diagnostics() else {
                panic!("expected exactly one diagnostic: {report}");
            };
            assert_eq!(diagnostic.code, code);
            assert_eq!(diagnostic.path, path);
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_service_link_outside_the_project_before_loading_facts() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::os::unix::fs::symlink(outside.path(), project.path().join("service.yaml")).unwrap();
        fs::write(project.path().join("registry.yaml"), "fixture").unwrap();
        fs::write(project.path().join("dev-journeys.yaml"), "fixture").unwrap();
        fs::write(project.path().join("dev.yaml"), format!(
            "apiVersion: {API_VERSION}\nkind: {KIND}\nissuer: https://issuer.example.test\nproducts: {{breg: {{projects: {{breg: {{path: .}}}}}}}}\naudiences: {{breg: urn:test:breg}}\njourneyFile: dev-journeys.yaml\npeople: {{reader: {{subject: reader, client: reader, roles: [reader]}}}}\n"
        )).unwrap();
        // The inventory reader opens service.yaml first and refuses the link.
        let error = load(project.path()).err().unwrap().to_string();
        assert!(error.contains("rstack.service.read"), "{error}");
        assert!(
            !error.contains(&outside.path().display().to_string()),
            "{error}"
        );
    }

    fn plan(step: Value) -> (tempfile::TempDir, Plan) {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("registry.yaml"), "fixture").unwrap();
        let plan = serde_json::from_value(json!({
            "issuer": "https://issuer.example.invalid",
            "products": [{
                "product": "breg", "project": ".", "audience": "registry"
            }],
            "people": {"operator": {
                "subject": "operator", "client": "operator-client",
                "grants": {"breg": {"profile": "operator", "scopes": []}}
            }},
            "journeyFile": "dev-journeys.yaml"
        }))
        .unwrap();
        write_journeys(root.path(), json!({"id": "smoke", "steps": [step]}));
        (root, plan)
    }

    #[test]
    fn retired_bindings_refuse_the_plan_before_loading_a_product() {
        let root = tempfile::tempdir().unwrap();
        for key in ["coordinatorBregClient", "coordinatorReviewProducer"] {
            fs::write(
                root.path().join("dev.yaml"),
                format!("apiVersion: {API_VERSION}\nkind: {KIND}\nbindings:\n  {key}: {{}}\n"),
            )
            .unwrap();
            let error = decode_authored_plan(root.path(), &AtomicBool::new(false))
                .err()
                .unwrap();
            let report = error.downcast_ref::<Report>().unwrap();
            assert!(report
                .diagnostics()
                .iter()
                .any(|item| item.code == "config.removed-key"
                    && item.path == format!("/bindings/{key}")
                    && item.suggested_action.contains("Coordinator is retired")));
        }
    }

    #[test]
    fn an_external_issuer_accepts_loopback_keys_and_requires_an_empty_journey_pack() {
        let (root, mut plan) = plan(json!({"id": "read", "product": "breg",
            "as": "operator", "method": "GET", "path": "/v1/records", "expect": {"status": 200}}));
        plan.issuer = "http://127.0.0.1:41000".to_owned();
        assert!(plan.validate(root.path()).is_err());
        plan.external_jwks_uri = Some(format!("{}/keys", plan.issuer));
        plan.validate(root.path()).unwrap();
        assert!(journey_file(root.path(), &plan)
            .validate(&plan, None)
            .is_err());
        let empty = JourneyFile {
            journeys: Vec::new(),
        };
        empty.validate(&plan, None).unwrap();

        for uri in [
            "http://identity.example.test/keys",
            "https://user@127.0.0.1/keys",
        ] {
            plan.external_jwks_uri = Some(uri.to_owned());
            assert!(plan.validate(root.path()).is_err());
        }
    }

    #[test]
    fn external_authentication_urls_require_numeric_loopback_http() {
        let (root, mut plan) = plan(json!({"id": "read", "product": "breg",
            "as": "operator", "method": "GET", "path": "/v1/records", "expect": {"status": 200}}));
        for invalid in [
            "https://127.0.0.1:41000",
            "http://localhost:41000",
            "http://192.0.2.1:41000",
        ] {
            plan.issuer = invalid.to_owned();
            plan.external_jwks_uri = Some("http://127.0.0.1:41000/keys".to_owned());
            let error = plan.validate(root.path()).unwrap_err();
            assert_eq!(error.field, "/issuer");
            assert!(error.reason.contains("numeric loopback HTTP"));

            plan.issuer = "http://[::1]:41000".to_owned();
            plan.external_jwks_uri = Some(format!("{invalid}/keys"));
            let error = plan.validate(root.path()).unwrap_err();
            assert_eq!(error.field, "/externalJwksUri");
            assert!(error.reason.contains("numeric loopback HTTP"));
        }
    }

    #[test]
    fn managed_booking_requires_the_exact_external_grant_binding() {
        let (root, mut plan) = plan(json!({"id": "read", "product": "breg",
            "as": "operator", "method": "GET", "path": "/v1/records", "expect": {"status": 200}}));
        fs::write(root.path().join("booking.yaml"), "{}").unwrap();
        fs::create_dir(root.path().join("fixture")).unwrap();
        crate::write_private(
            &root.path().join("fixture/status-key"),
            b"synthetic fixture credential",
        )
        .unwrap();
        plan.products = serde_json::from_value(json!([{
            "product": "booking", "project": ".", "audience": "urn:example:journey:booking"
        }]))
        .unwrap();
        plan.people = serde_json::from_value(json!({"booker": {
            "subject": "booker", "client": "task-agent",
            "grants": {"booking": {"profile": "booker", "scopes": ["booking:write"]}}
        }}))
        .unwrap();
        plan.issuer = "http://127.0.0.1:41000".to_owned();
        plan.external_jwks_uri = Some("http://127.0.0.1:41000/oauth2/jwks".to_owned());
        let binding = json!({"taskGrant": {
            "sourceIssuer": "https://casework.journey.example",
            "assertionClient": "task-agent",
            "statusUrl": "http://127.0.0.1:41001",
            "tokenEndpoint": "http://127.0.0.1:41000/oauth2/token",
            "statusClient": "booking-status",
            "statusKeyRef": "secret:file/status-key",
            "statusResource": "urn:example:journey:casework"
        }});
        plan.external_booking = Some(serde_json::from_value(binding.clone()).unwrap());
        plan.validate(root.path())
            .expect("fixed external Booking grant");
        let mut runtime = json!({"authentication": {"oidc": {"issuers": {"main": {
            "allowedClients": ["task-agent"], "issuer": plan.issuer
        }}}}});
        plan.external_booking
            .as_ref()
            .unwrap()
            .task_grant
            .configure(
                |_| Ok("secret:file/run-task-status-key".to_owned()),
                &root.path().canonicalize().unwrap(),
                &plan.issuer,
                &mut runtime,
            )
            .unwrap();
        assert_eq!(
            runtime["authentication"]["oidc"]["issuers"]["main"]["assertionIssuers"],
            json!({"task-agent": ["https://casework.journey.example"]})
        );
        assert_eq!(
            runtime["taskGrantStatus"],
            json!([{
                "sourceIssuer": "https://casework.journey.example",
                "baseUrl": "http://127.0.0.1:41001",
                "tokenEndpoint": "http://127.0.0.1:41000/oauth2/token",
                "clientAssertionAudience": "http://127.0.0.1:41000",
                "clientId": "booking-status",
                "privateKeyRef": "secret:file/run-task-status-key",
                "statusResource": "urn:example:journey:casework"
            }])
        );

        for (field, value) in [
            ("sourceIssuer", "http://127.0.0.1:41001"),
            ("assertionClient", "another-agent"),
            ("statusUrl", "http://127.0.0.1:41001/arbitrary"),
            ("tokenEndpoint", "http://127.0.0.1:41002/oauth2/token"),
            ("statusClient", "task-agent"),
            ("statusKeyRef", "secret:file/missing"),
            ("statusResource", "urn:example:journey:booking"),
        ] {
            let mut mutated = binding.clone();
            mutated["taskGrant"][field] = json!(value);
            plan.external_booking = Some(serde_json::from_value(mutated).unwrap());
            assert_eq!(
                plan.validate(root.path()).unwrap_err().field,
                format!("/externalBooking/taskGrant/{field}")
            );
        }
        plan.external_booking = Some(serde_json::from_value(binding).unwrap());
        plan.external_jwks_uri = Some("http://127.0.0.1:41002/oauth2/jwks".to_owned());
        assert_eq!(
            plan.validate(root.path()).unwrap_err().field,
            "/externalJwksUri"
        );
    }

    #[test]
    fn a_step_cannot_expect_a_booking_that_no_task_grant_allows() {
        let step = |method: &str, path: &str, status: u16| {
            json!({"id": "the-step", "product": "booking", "as": "operator", "method": method,
                "path": path, "expect": {"status": status}})
        };
        let refusal = |external: bool, authored: Value| {
            let (_root, mut plan) = plan(json!(null));
            plan.products.push(ProductPlan {
                id: None,
                product: Product::Booking,
                project: "schedule".into(),
                audience: "urn:example:booking".to_owned(),
            });
            if external {
                plan.external_jwks_uri = Some("http://127.0.0.1:41000/oauth2/jwks".to_owned());
            }
            let journeys: Vec<Journey> =
                serde_json::from_value(json!([{"id": "journey", "steps": [authored]}])).unwrap();
            ungranted_booking_step(&plan, &journeys).map(|refusal| refusal.to_string())
        };
        for (method, path) in [
            ("POST", "/v1/holds"),
            ("DELETE", "/v1/holds/{{hold}}"),
            ("POST", "/v1/appointments"),
            ("PUT", "/v1/appointments/{{appointment}}/attendance"),
        ] {
            let refusal = refusal(false, step(method, path, 200)).unwrap();
            assert!(
                refusal.starts_with("dev.yaml /journeys/0/steps/0/path: Step `the-step` expects success, but it needs a task grant and nothing in this project issues one."),
                "{refusal}"
            );
            assert!(refusal.contains("externalBooking.taskGrant"), "{refusal}");
        }
        for (external, authored) in [
            (true, step("POST", "/v1/holds", 201)),
            (false, step("POST", "/v1/holds", 403)),
            (false, step("GET", "/v1/appointments", 200)),
            (false, step("POST", "/v1/appointments/receipt", 200)),
            (false, step("POST", "/v1/availability/preview", 200)),
        ] {
            assert_eq!(refusal(external, authored.clone()), None, "{authored}");
        }
    }

    #[test]
    fn plan_refuses_cross_product_task_status_credential_reuse() {
        let (root, mut plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator", "method": "GET",
            "path": "/v1/records", "expect": {"status": 200}
        }));
        fs::create_dir(root.path().join("schedule")).unwrap();
        fs::write(root.path().join("schedule/booking.yaml"), "{}").unwrap();
        fs::create_dir(root.path().join("fixture")).unwrap();
        for file in ["breg-status", "booking-status"] {
            let key = registry_platform_crypto::generate_private_jwk(
                registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
            )
            .unwrap();
            let bytes = crate::bindings::encode_private_jwk(&key).unwrap();
            crate::write_private(&root.path().join("fixture").join(file), &bytes).unwrap();
        }
        plan.products.push(
            serde_json::from_value(json!({
                "product": "booking", "project": "schedule",
                "audience": "urn:example:journey:booking"
            }))
            .unwrap(),
        );
        plan.people.insert(
            "booker".to_owned(),
            serde_json::from_value(json!({
                "subject": "booker", "client": "task-agent",
                "grants": {"booking": {"profile": "booker", "scopes": ["booking:write"]}}
            }))
            .unwrap(),
        );
        plan.issuer = "http://127.0.0.1:41000".to_owned();
        plan.external_jwks_uri = Some("http://127.0.0.1:41000/oauth2/jwks".to_owned());
        let task_grant = |issuer, client, key| {
            json!({"taskGrant": {
                "sourceIssuer": issuer, "assertionClient": "task-agent",
                "statusUrl": "http://127.0.0.1:41001",
                "tokenEndpoint": "http://127.0.0.1:41000/oauth2/token",
                "statusClient": client, "statusKeyRef": format!("secret:file/{key}"),
                "statusResource": "urn:example:journey:casework"
            }})
        };
        plan.external_breg = Some(
            serde_json::from_value(task_grant(
                "https://casework.journey.example",
                "breg-status",
                "breg-status",
            ))
            .unwrap(),
        );
        for (client, key, refused_field) in [
            ("booking-status", "booking-status", None),
            ("breg-status", "booking-status", Some("statusClient")),
            ("booking-status", "breg-status", Some("statusKeyRef")),
        ] {
            plan.external_booking = Some(
                serde_json::from_value(task_grant("https://casework.journey.example", client, key))
                    .unwrap(),
            );
            let validation = plan.validate(root.path());
            if let Some(field) = refused_field {
                assert_eq!(
                    validation.unwrap_err().field,
                    format!("/externalBooking/taskGrant/{field}")
                );
            } else {
                validation.expect("separate task-status identities");
            }
        }
    }

    #[test]
    fn a_fixed_external_hook_may_use_the_managed_development_issuer() {
        let (root, mut plan) = plan(json!({"id": "read", "product": "breg",
            "as": "operator", "method": "GET", "path": "/v1/records", "expect": {"status": 200}}));
        fs::create_dir(root.path().join("fixture")).unwrap();
        crate::write_private(&root.path().join("fixture/key"), b"synthetic fixture").unwrap();
        let mut external = json!({"hooks": {"events": {
            "origin": "http://127.0.0.1:41000",
            "path": "/events",
            "keyRef": "secret:file/key",
        }}});
        plan.external_breg = Some(serde_json::from_value(external.clone()).unwrap());
        plan.validate(root.path()).expect("hook-only attachment");

        external["schemaTestHeaders"] = json!({"operator": "secret:file/key"});
        plan.external_breg = Some(serde_json::from_value(external).unwrap());
        let error = plan.validate(root.path()).unwrap_err();
        assert_eq!(error.field, "/externalBreg");
        assert!(error.reason.contains("external issuer"));
    }

    #[test]
    fn external_breg_peers_require_numeric_loopback_http() {
        for pointer in [
            "/reviewAuthority/endpoint",
            "/reviewAuthority/tokenEndpoint",
            "/taskGrant/statusUrl",
            "/taskGrant/tokenEndpoint",
        ] {
            for invalid in [
                "https://127.0.0.1:41000",
                "http://localhost:41000",
                "http://192.0.2.1:41000",
            ] {
                let url = "http://127.0.0.1:41000";
                let root = tempfile::tempdir().unwrap();
                fs::create_dir(root.path().join("fixture")).unwrap();
                crate::write_private(&root.path().join("fixture/key"), b"synthetic").unwrap();
                let mut input = json!({
                    "reviewAuthority": {
                        "id": "review", "endpoint": url, "profile": "review",
                        "producerId": "producer", "recoveryDays": 1, "tokenEndpoint": url,
                        "clientId": "client", "assertionKeyRef": "secret:file/key",
                        "resource": "casework", "scopes": []
                    },
                    "taskGrant": {
                        "sourceIssuer": "https://casework.journey.example",
                        "assertionClient": "assertion", "statusUrl": url,
                        "tokenEndpoint": url, "statusClient": "status",
                        "statusKeyRef": "secret:file/key", "statusResource": "casework"
                    }
                });
                *input.pointer_mut(pointer).unwrap() = json!(invalid);
                let peers: crate::external_breg::ExternalBreg =
                    serde_json::from_value(input).unwrap();
                let error = peers.validate(root.path()).unwrap_err();
                assert_eq!(error.field, format!("/externalBreg{pointer}"));
                assert!(error.reason.contains("numeric loopback HTTP"));
            }
        }
    }

    /// The forms are the ones `task_grant_source_issuers_are_lowercase_https_identifiers`
    /// compiles in `crates/registry-breg/tests/standing_agent_ceiling.rs`.
    #[test]
    fn external_breg_source_issuer_takes_the_identifiers_breg_compiles() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("fixture")).unwrap();
        crate::write_private(&root.path().join("fixture/key"), b"synthetic").unwrap();
        let validate = |issuer: &str| {
            serde_json::from_value::<crate::external_breg::ExternalBreg>(json!({"taskGrant": {
                "sourceIssuer": issuer, "assertionClient": "assertion",
                "statusUrl": "http://127.0.0.1:41001",
                "tokenEndpoint": "http://127.0.0.1:41000/oauth2/token",
                "statusClient": "status", "statusKeyRef": "secret:file/key",
                "statusResource": "casework"
            }}))
            .map(|external| external.validate(root.path()))
        };
        for accepted in [
            "https://casework.example",
            "https://casework.example/",
            "https://casework.example:8443/authority",
            "https://casework.example/?tenant=a",
            "https://127.0.0.1:41001",
        ] {
            validate(accepted)
                .unwrap()
                .unwrap_or_else(|refusal| panic!("{accepted}: {refusal}"));
        }
        for refused in [
            "http://127.0.0.1:41001",
            "http://casework.example",
            "HTTPS://casework.example",
        ] {
            let refusal = validate(refused).unwrap().unwrap_err();
            assert_eq!(refusal.field, "/externalBreg/taskGrant/sourceIssuer");
            assert!(refusal.reason.contains("https://"), "{refused}: {refusal}");
        }
        for unreadable in ["urn:casework:issuer", "https://casework.example/a b"] {
            assert!(validate(unreadable).is_err(), "{unreadable}");
        }
    }

    #[test]
    fn a_plan_takes_up_to_256_test_people() {
        let step = json!({"id": "list", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}});
        let (root, mut plan) = plan(step);
        let person = serde_json::to_value(&plan.people["operator"]).unwrap();
        let copy = || serde_json::from_value::<TestPerson>(person.clone()).unwrap();
        for index in 1..256 {
            plan.people.insert(format!("person-{index}"), copy());
        }
        assert_eq!(plan.people.len(), 256);
        plan.validate(root.path()).unwrap();

        plan.people.insert("person-256".to_owned(), copy());
        let refusal = plan.validate(root.path()).unwrap_err().to_string();
        assert!(refusal.contains("/people"), "{refusal}");
        assert!(refusal.contains("at most 256 test people"), "{refusal}");
    }

    /// Writes `dev-journeys.yaml` holding one journey.
    fn write_journeys(root: &Path, journey: Value) {
        fs::write(
            root.join("dev-journeys.yaml"),
            format!(
                "apiVersion: {JOURNEYS_API_VERSION}\nkind: {JOURNEYS_KIND}\njourneys:\n  - {journey}\n"
            ),
        )
        .unwrap();
    }

    fn journey_file(root: &Path, plan: &Plan) -> JourneyFile {
        let bytes = fs::read(root.join(&plan.journey_file)).unwrap();
        Reader::new("journeys")
            .with_hook(&mut LiteralText {
                remedy: WRITE_THE_VALUE,
            })
            .decode::<JourneyFile>(&bytes, &Expect::one(&JOURNEYS_FORMAT))
            .unwrap()
            .value
    }

    /// Validates the plan and then its journeys file, as `check` does.
    fn validate_all(root: &Path, plan: &Plan) -> SemanticResult<()> {
        plan.validate(root)?;
        journey_file(root, plan).validate(plan, Some(&BTreeSet::from(["esignet".to_owned()])))
    }

    // Exercise the production file readers, not serde_json's independent decoder.
    fn read_expected_json(expected: &str) -> Result<Expected> {
        let root = tempfile::tempdir()?;
        fs::write(root.path().join("registry.yaml"), "fixture")?;
        let base = format!(
            "apiVersion: {API_VERSION}\nkind: {KIND}\nissuer: https://issuer.example.invalid\nproducts:\n  - {{product: breg, project: ., audience: registry}}\npeople:\n  operator:\n    subject: operator\n    client: operator-client\n    grants:\n      breg: {{profile: operator, scopes: []}}\n"
        );
        let journey = format!(
            r#"{{"id":"smoke","steps":[{{"id":"read","product":"breg","as":"operator","method":"GET","path":"/v1/records/widgets/00000000-0000-4000-8000-000000000001","expect":{expected}}}]}}"#
        );
        fs::write(
            root.path().join("dev-journeys.yaml"),
            format!(
                "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\nkind: RStackJourneys\njourneys:\n  - {journey}\n"
            ),
        )?;
        fs::write(
            root.path().join("dev.yaml"),
            format!("{base}journeyFile: dev-journeys.yaml\n"),
        )?;
        let decoded = read_snapshot_fixture_plan(root.path())?;
        validate_plan(root.path(), &decoded)?;
        let mut journeys = read_journeys(root.path(), &decoded.value, None)?.journeys;
        Ok(journeys.remove(0).steps.remove(0).expect)
    }

    #[test]
    fn expected_json_reader_accepts_direct_null_values() {
        let expected =
            read_expected_json(r#"{"status":200,"json":{"/data/domainData":null}}"#).unwrap();
        assert_eq!(expected.json["/data/domainData"], Value::Null);
    }

    #[test]
    fn authored_plan_refuses_scenario_file_as_an_unknown_key() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("dev.yaml"),
            "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1
kind: RStackDev
issuer: https://issuer.example.invalid
products: [{product: breg, project: ., audience: registry}]
people:
  operator:
    subject: operator
    client: operator-client
    grants:
      breg: {profile: operator, scopes: []}
scenarioFile: tests/scenarios.yaml
",
        )
        .unwrap();
        let error = read_snapshot_fixture_plan(root.path())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("config.unknown-key"), "{error}");
        assert!(error.contains("scenarioFile"), "{error}");
    }

    #[test]
    fn authored_journeys_refuse_the_old_kind_version_and_list_key_independently() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("registry.yaml"), "fixture").unwrap();
        fs::write(
            root.path().join("dev.yaml"),
            "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1
kind: RStackDev
issuer: https://issuer.example.invalid
products: [{product: breg, project: ., audience: registry}]
people:
  operator:
    subject: operator
    client: operator-client
    grants:
      breg: {profile: operator, scopes: []}
journeyFile: dev-journeys.yaml
",
        )
        .unwrap();
        let authored = "apiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1
kind: RStackJourneys
journeys: []
";
        for (member, old, code) in [
            (
                "kind: RStackJourneys",
                "kind: RStackScenarios",
                "config.wrong-kind",
            ),
            (
                "/rstack/journeys/",
                "/rstack/scenarios/",
                "config.unsupported-api-version",
            ),
            ("journeys:", "scenarios:", "config.unknown-key"),
        ] {
            fs::write(
                root.path().join("dev-journeys.yaml"),
                authored.replace(member, old),
            )
            .unwrap();
            let plan = read_snapshot_fixture_plan(root.path()).unwrap().value;
            let error = read_journeys(root.path(), &plan, None)
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains(code), "{old}: {error}");
        }
    }

    #[test]
    fn expected_json_reader_accepts_inline_null_values() {
        let expected = read_expected_json(
            r#"{"status":200,"json":{"/data/domainData":{"optionalText":null}}}"#,
        )
        .unwrap();
        assert_eq!(
            expected.json["/data/domainData"],
            json!({"optionalText": null})
        );
    }

    #[test]
    fn expected_json_reader_preserves_null_as_distinct_from_missing_and_text() {
        let expected =
            read_expected_json(r#"{"status":200,"json":{"/data":{"optionalText":null}}}"#).unwrap();
        let asserted = &expected.json["/data"];
        assert_eq!(asserted.pointer("/optionalText"), Some(&Value::Null));
        assert_eq!(asserted.pointer("/absent"), None);
        assert_ne!(asserted, &json!({}));
        assert_ne!(asserted, &json!({"optionalText": "null"}));
        assert_ne!(asserted, &json!({"optionalText": null, "extra": true}));
    }

    #[test]
    fn expected_json_reader_accepts_nested_null_and_preserves_exact_typed_values() {
        let value = json!({"optionalText": null, "nested": [null, {"text": "null", "flag": false, "integer": 7, "fraction": 1.5}], "empty": {}});
        let source = format!(r#"{{"status":200,"json":{{"/data/domainData":{value}}}}}"#);
        let expected = read_expected_json(&source).unwrap();
        assert_eq!(expected.json["/data/domainData"], value);
        assert_eq!(
            serde_json::to_value(&expected).unwrap()["json"]["/data/domainData"],
            value
        );
        let expanded = expand_json(&expected.json["/data/domainData"], |_| unreachable!()).unwrap();
        assert_eq!(expanded, value);
        assert_ne!(expanded, json!({"optionalText": null}));
        assert_ne!(
            expanded,
            json!({"optionalText": "null", "nested": value["nested"], "empty": {}})
        );
    }

    #[test]
    fn expected_json_reader_keeps_null_scoped_to_each_expected_value() {
        for expected in [
            r#"{"status":200,"json":null}"#,
            r#"{"json":{"/data":null},"status":null}"#,
            r#"{"status":200,"json":{"/data":null},"code":null}"#,
        ] {
            let error = read_expected_json(expected).err().unwrap();
            assert!(error.to_string().contains("config.null-value"), "{error}");
        }
        assert!(read_expected_json(r#"{"status":200,"json":[]}"#).is_err());
        for expected in [r#"{"status":200}"#, r#"{"status":200,"json":{}}"#] {
            assert!(read_expected_json(expected).unwrap().json.is_empty());
        }
    }

    #[test]
    fn expected_json_reader_retains_unknown_key_and_yaml_syntax_guards() {
        for (expected, code) in [
            (
                r#"{"status":200,"json":{"/data":null},"unexpected":true}"#,
                "config.unknown-key",
            ),
            (
                r#"{"status":200,"json":{"/data":null,"/data":{}}}"#,
                "yaml.duplicate-key",
            ),
            (
                r#"{"status":200,"json":{"/data":{"optionalText":null,"optionalText":"text"}}}"#,
                "yaml.duplicate-key",
            ),
            (
                r#"{"status":200,"json":{"/data":{optionalText: &item null}}}"#,
                "yaml.anchor",
            ),
            (
                r#"{"status":200,"json":{"/data":{optionalText: *item}}}"#,
                "yaml.alias",
            ),
            (
                r#"{"status":200,"json":{"/data":{optionalText: !!str null}}}"#,
                "yaml.tag",
            ),
        ] {
            let error = read_expected_json(expected).err().unwrap();
            assert!(error.to_string().contains(code), "{code}: {error}");
        }
    }

    #[test]
    fn expected_json_reader_retains_document_size_and_depth_bounds() {
        let deep = format!("{}null{}", "[".repeat(129), "]".repeat(129));
        let large = format!(
            "\"{}\"",
            "x".repeat(registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES)
        );
        let expected = format!(r#"{{"status":200,"json":{{"/data":{deep}}}}}"#);
        let error = read_expected_json(&expected).err().unwrap();
        assert!(error.to_string().contains("yaml.too-deep"), "{error}");
        let expected = format!(r#"{{"status":200,"json":{{"/data":{large}}}}}"#);
        let error = read_expected_json(&expected).err().unwrap();
        let detail = format!("{error:#}");
        assert!(
            detail.contains("size limit") || detail.contains("yaml.too-large"),
            "{detail}"
        );
    }

    #[cfg(feature = "schema")]
    #[test]
    fn expected_json_reader_matches_the_existing_exact_json_schema() {
        let document = serde_json::to_value(schemars::schema_for!(Expected)).unwrap();
        let schema = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&document)
            .unwrap();
        for value in [
            Value::Null,
            json!({"optionalText": null}),
            json!([null, true, 1, "null"]),
        ] {
            let expected = json!({"status": 200, "json": {"/data/domainData": value}});
            assert!(schema.is_valid(&expected), "{expected}");
        }
        assert!(!schema.is_valid(&json!({"status": 200, "json": null})));
        assert!(!schema.is_valid(&json!({"status": null, "json": {}})));
    }

    fn canonical(root: &tempfile::TempDir) -> PathBuf {
        root.path().canonicalize().unwrap()
    }

    #[test]
    fn application_source_role_list_is_explicit_bounded_and_unique() {
        assert!(valid_application_source_roles(&[
            "reviewer".into(),
            "supervisor".into()
        ]));
        for roles in [
            vec![],
            vec!["reviewer".into(), "reviewer".into()],
            vec!["invalid role".into()],
            (0..33).map(|n| format!("role-{n}")).collect(),
        ] {
            assert!(!valid_application_source_roles(&roles));
        }
        let (root, plan) = application_plan();
        let mut value = serde_json::to_value(plan).unwrap();
        value["application"]["caseworkSourceCredentialRoles"] = json!(["reviewer"]);
        let plan: Plan = serde_json::from_value(value).unwrap();
        let refusal = validate_all(&canonical(&root), &plan).unwrap_err();
        assert_eq!(refusal.field, "/application/caseworkSourceCredentialRoles");
    }

    fn application_plan() -> (tempfile::TempDir, Plan) {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        fs::write(root.path().join("deployment.json"), "{}").unwrap();
        let mut value = serde_json::to_value(plan).unwrap();
        value["issuer"] = json!("run");
        value["application"] = json!({
            "client": "browser-client", "callbackPath": "/callback", "healthPath": "/health",
            "entry": "dist/main.js", "prepare": "dist/prepare.js",
            "checker": "dist/check.js", "deployment": "deployment.json",
            "configSchema": "example/host-run/v1", "configEnvironment": "HOST_CONFIG",
            "prepareVersion": "example-prepare 1.0"
        });
        (root, serde_json::from_value(value).unwrap())
    }

    #[test]
    fn display_name_is_presentation_only_and_bounded() {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        let mut value = serde_json::to_value(plan).unwrap();
        value["people"]["operator"]["displayName"] = json!("A person");
        let valid: Plan = serde_json::from_value(value.clone()).unwrap();
        assert!(validate_all(&canonical(&root), &valid).is_ok());
        value["people"]["operator"]["displayName"] = json!("control\ncharacter");
        let invalid: Plan = serde_json::from_value(value).unwrap();
        assert!(validate_all(&canonical(&root), &invalid)
            .unwrap_err()
            .to_string()
            .contains("displayName"));
    }

    #[test]
    fn display_name_refuses_bidi_override_and_isolate_controls() {
        let (_, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        let valid = serde_json::to_value(plan).unwrap();
        for display_name in ["unsafe\u{202e}name", "unsafe\u{2066}name"] {
            let mut value = valid.clone();
            value["people"]["operator"]["displayName"] = json!(display_name);
            assert!(
                serde_json::from_value::<Plan>(value).is_err(),
                "display name {display_name:?}"
            );
        }
    }

    #[cfg(feature = "schema")]
    #[test]
    fn display_name_schema_matches_display_text_and_length_bounds() {
        let document = serde_json::to_value(schema()).unwrap();
        let schema = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&document)
            .unwrap();
        let valid = json!({
            "issuer": "https://issuer.example.invalid",
            "products": {"breg": {"projects": {"breg": {"path": "."}}}},
            "audiences": {"breg": "registry"},
            "people": {"operator": {
                "subject": "operator", "client": "operator-client",
                "roles": ["operator"]
            }},
            "journeyFile": "dev-journeys.yaml"
        });
        for display_name in [
            "unsafe\u{202e}name".to_owned(),
            "unsafe\u{2066}name".to_owned(),
            String::new(),
            "x".repeat(129),
        ] {
            let mut value = valid.clone();
            value["people"]["operator"]["displayName"] = json!(display_name);
            assert!(!schema.is_valid(&value), "display name {display_name:?}");
        }
        for display_name in ["Visible name".to_owned(), "é".repeat(128)] {
            let mut value = valid.clone();
            value["people"]["operator"]["displayName"] = json!(display_name);
            assert!(schema.is_valid(&value), "display name {display_name:?}");
        }
    }

    /// A valid plan value starting BReg plus one more product, for person-audience rules.
    fn person_audience_plan(
        product: &str,
        manifest: &str,
        grant: Value,
    ) -> (tempfile::TempDir, Value) {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        fs::create_dir(root.path().join("other")).unwrap();
        fs::write(root.path().join("other").join(manifest), "fixture").unwrap();
        let mut value = serde_json::to_value(plan).unwrap();
        value["products"]
            .as_array_mut()
            .unwrap()
            .push(json!({"product": product, "project": "other", "audience": "urn:test:other"}));
        value["people"]["operator"]["grants"][product] = grant;
        (root, value)
    }

    fn refusal_of(root: &tempfile::TempDir, value: Value) -> String {
        let plan: Plan = serde_json::from_value(value).unwrap();
        plan.validate(&canonical(root)).unwrap_err().to_string()
    }

    #[test]
    fn a_person_audience_must_be_a_bounded_absolute_uri() {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        let value = serde_json::to_value(plan).unwrap();
        let at_limit = format!("urn:test:{}", "p".repeat(256 - "urn:test:".len()));
        let over_limit = format!("{at_limit}p");
        for audience in [
            "people".to_owned(),
            String::new(),
            "urn:test:people#fragment".to_owned(),
            "https://user@people.example.test".to_owned(),
            "https://:secret@people.example.test".to_owned(),
            "https://:secret@host/".to_owned(),
            "urn:test:with space".to_owned(),
            "urn:test:p\u{e9}ople".to_owned(),
            "https:\\people.example.test".to_owned(),
            "urn:test:%zz".to_owned(),
            "urn:test:a|b".to_owned(),
            "urn:test:<people>".to_owned(),
            "urn:test:\"people\"".to_owned(),
            over_limit,
        ] {
            let mut refused = value.clone();
            refused["personAudience"] = json!(audience);
            let message = refusal_of(&root, refused);
            assert!(message.contains("/personAudience"), "{audience}: {message}");
            assert!(
                message.contains("The person audience must be an absolute ASCII URI"),
                "{audience}: {message}"
            );
        }
        {
            let mut accepted = value.clone();
            accepted["personAudience"] = json!(at_limit);
            let plan: Plan = serde_json::from_value(accepted).unwrap();
            plan.validate(&canonical(&root)).unwrap();
        }
        for audience in ["urn:test:people", "https://people.example.test/audience"] {
            let mut accepted = value.clone();
            accepted["personAudience"] = json!(audience);
            let plan: Plan = serde_json::from_value(accepted).unwrap();
            plan.validate(&canonical(&root)).unwrap();
        }
    }

    #[test]
    fn breg_may_be_a_person_audience_member() {
        let (root, mut value) = person_audience_plan(
            "casework",
            "casework.yaml",
            json!({"profile": "requester", "scopes": []}),
        );
        value["personAudience"] = json!("urn:test:people");
        value["products"][0]["audience"] = json!("urn:test:people");
        let plan: Plan = serde_json::from_value(value.clone()).unwrap();
        validate_all(&canonical(&root), &plan).unwrap();
        // The member shares the audience with nobody else: a second product on
        // it is refused as a member of its own kind.
        value["products"][1]["audience"] = json!("urn:test:people");
        let message = refusal_of(&root, value);
        assert!(message.contains("/products/1/audience"), "{message}");
        assert!(
            message.contains("Casework keeps its own audience"),
            "{message}"
        );
    }

    #[test]
    fn casework_notifications_and_evidence_are_refused_as_person_audience_members() {
        for (product, manifest, grant, expected) in [
            (
                "casework",
                "casework.yaml",
                json!({"profile": "requester", "scopes": []}),
                "Casework keeps its own audience",
            ),
            (
                "notifications",
                "notifications.yaml",
                json!({"profile": "sender", "scopes": []}),
                "Notifications takes no person token",
            ),
            (
                "evidence",
                "evidence.yaml",
                json!({"profile": "caller", "scopes": []}),
                "Evidence cannot join the person audience yet",
            ),
        ] {
            let (root, mut value) = person_audience_plan(product, manifest, grant);
            value["personAudience"] = json!("urn:test:people");
            value["products"][1]["audience"] = json!("urn:test:people");
            if product == "evidence" {
                value["issuer"] = json!("run");
            }
            let message = refusal_of(&root, value);
            assert!(
                message.contains("/products/1/audience"),
                "{product}: {message}"
            );
            assert!(message.contains(expected), "{product}: {message}");
        }
    }

    #[test]
    fn non_member_products_still_need_distinct_audiences() {
        let (root, mut value) = person_audience_plan(
            "casework",
            "casework.yaml",
            json!({"profile": "requester", "scopes": []}),
        );
        value["products"][1]["audience"] = json!("registry");
        let message = refusal_of(&root, value.clone());
        assert!(message.contains("/products/1/audience"), "{message}");
        assert!(
            message.contains("The audience must be distinct"),
            "{message}"
        );
        value["personAudience"] = json!("urn:test:people");
        let message = refusal_of(&root, value);
        assert!(
            message.contains("The audience must be distinct"),
            "{message}"
        );
    }

    mod mandate_checks {
        use super::*;
        use registry_platform_yaml::Diagnostic;

        fn example(path: &str) -> Value {
            let file = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products")
                .join(path);
            Reader::new(path)
                .scan(&fs::read(file).unwrap())
                .unwrap()
                .unwrap()
                .to_json_value()
        }

        fn project(
            edit: impl FnOnce(&mut Value, &mut Value, &mut Value, &mut Value),
        ) -> Result<tempfile::TempDir> {
            let scratch = tempfile::tempdir()?;
            let root = canonical(&scratch);
            let mut registry = example("breg/examples/guardian-for-child/registry.yaml");
            registry["accessProfiles"]["checker"] = json!({
                "actorKind": "service", "principalClaim": "sub",
                "requesterClients": ["first-client", "second-client"],
                "requiredScopes": ["mandates:verify"],
                "permissions": {"mandateChecks": ["guardianship"]}
            });
            let mut documents = example("documents/examples/starter/documents.yaml");
            documents["documentPolicies"]["citizen-delivery"]["representation"] = json!({
                "register": "civil-register", "mandateSources": ["guardianship"],
                "representativeProfiles": ["citizen"]
            });
            // The project ID, its audience and the native registry ID are distinct.
            let mut dev = json!({
                "apiVersion": API_VERSION, "kind": KIND, "issuer": "run",
                "audiences": {"civil-register": "other-register", "documents": "urn:test:documents"},
                "people": {
                    "reader": {"subject": "reader", "client": "civil-registry-app", "roles": ["custodian"]},
                    "first": {"subject": "first", "client": "first-client", "roles": ["checker"]}
                },
                "journeyFile": "dev-journeys.yaml"
            });
            let mut service = json!({
                "apiVersion": service::SERVICE_API_VERSION, "kind": service::SERVICE_FORMAT.kind,
                "products": {
                    "breg": {"projects": {"civil-register": {"path": "registry"}}},
                    "documents": {"path": "documents"}
                },
                "roles": {
                    "checker": {"actorKind": "service", "accessProfiles": {"breg": ["checker"]}},
                    "custodian": {"actorKind": "service", "accessProfiles": {"documents": ["custodian-app"]}}
                }
            });
            edit(&mut dev, &mut service, &mut registry, &mut documents);
            fs::write(root.join("service.yaml"), crate::generated_yaml(&service)?)?;
            fs::create_dir(root.join("registry"))?;
            fs::create_dir(root.join("documents"))?;
            fs::write(
                root.join("registry/registry.yaml"),
                crate::generated_yaml(&registry)?,
            )?;
            fs::create_dir(root.join("registry/tests"))?;
            fs::write(
                root.join("registry/tests/journeys.yaml"),
                "apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys\njourneys: []\n",
            )?;
            fs::write(
                root.join("documents/documents.yaml"),
                crate::generated_yaml(&documents)?,
            )?;
            fs::write(root.join("dev.yaml"), crate::generated_yaml(&dev)?)?;
            fs::write(
                root.join("dev-journeys.yaml"),
                include_bytes!(
                    "../../../products/documents/examples/development-starter/dev-journeys.yaml"
                ),
            )?;
            Ok(scratch)
        }

        fn check_policies(
            edit: impl FnOnce(&mut Value, &mut Value, &mut Value, &mut Value),
        ) -> Result<()> {
            let scratch = project(edit)?;
            check(&canonical(&scratch), &AtomicBool::new(false)).map(|_| ())
        }

        fn check_binding(
            edit: impl FnOnce(&mut Value, &mut Value, &mut Value, &mut Value),
        ) -> Result<()> {
            check_policies(|dev, service, registry, documents| {
                // The unrelated custodian qualifies the run issuer independently,
                // so its validation cannot mask a missing mandate binding check.
                dev["people"]["reader"]["clientCredentials"] = json!(true);
                edit(dev, service, registry, documents);
            })
        }

        fn refusal(result: Result<()>, file: &str, path: &str) -> Diagnostic {
            let report = result.unwrap_err().downcast::<Report>().unwrap();
            let [item] = report.diagnostics() else {
                panic!("expected one plan refusal: {report}");
            };
            assert_eq!(item.severity, Severity::Error);
            assert_eq!(item.path, path, "{report}");
            assert!(
                Path::new(&item.source.as_ref().unwrap().file).ends_with(file),
                "{report}"
            );
            item.clone()
        }

        fn identity_refusal(result: Result<()>, sources: &str, count: usize) {
            let item = refusal(result, "dev.yaml", "/people");
            assert_eq!(item.code, "rstack.dev.mandate-check-identity");
            assert_eq!(item.message, format!(
                "Register civil-register needs exactly one service identity in people whose BReg access profile allows mandateChecks for {sources}, with one scope and no other use in this run. Found {count}."
            ));
            assert_eq!(
                item.suggested_action,
                "Add one service identity with that role to people, or remove the extra one."
            );
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn a_register_outside_the_run_is_refused_at_plan_check() {
            let result = check_binding(|_, _, _, documents| {
                // Matching the audience alone must not select the register.
                documents["documentPolicies"]["citizen-delivery"]["representation"]["register"] =
                    json!("other-register");
            });
            let item = refusal(
                result,
                "documents/documents.yaml",
                "/documentPolicies/citizen-delivery/representation/register",
            );
            assert_eq!(item.code, "rstack.dev.mandate-register-not-in-run");
            assert_eq!(item.message, "Document policy citizen-delivery checks mandates at register other-register, and no BReg project in this run has that ID.");
            assert_eq!(item.suggested_action, "Name the register after the BReg project under products, or add that project to this run.");
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn no_qualifying_service_identity_is_refused_at_plan_check() {
            let result = check_binding(|dev, service, registry, documents| {
                // Each policy has a checker, but neither identity covers both sources.
                let types = &mut registry["recordTypes"];
                types["wardship"] = types["guardianship"].clone();
                types["wardship"]["route"] = json!("wardships");
                let profiles = &mut registry["accessProfiles"];
                profiles["checker"]["requesterClients"] = json!(["first-client"]);
                profiles["ward-checker"] = profiles["checker"].clone();
                profiles["ward-checker"]["requesterClients"] = json!(["second-client"]);
                profiles["ward-checker"]["permissions"]["mandateChecks"] = json!(["wardship"]);
                service["roles"]["ward-checker"] = json!({
                    "actorKind": "service", "accessProfiles": {"breg": ["ward-checker"]}
                });
                dev["people"]["second"] = json!({
                    "subject": "second", "client": "second-client", "roles": ["ward-checker"]
                });
                documents["documentPolicies"]["named-share"]["representation"] = json!({
                    "register": "civil-register", "mandateSources": ["wardship"],
                    "representativeProfiles": ["citizen"]
                });
            });
            identity_refusal(result, "guardianship, wardship", 0);
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn two_qualifying_service_identities_are_refused_at_plan_check() {
            let result = check_binding(|dev, _, _, _| {
                dev["people"]["second"] = json!({
                    "subject": "second", "client": "second-client", "roles": ["checker"]
                });
            });
            identity_refusal(result, "guardianship", 2);
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn a_grant_with_two_scopes_does_not_qualify() {
            let result = check_binding(|_, service, registry, _| {
                // Each profile needs one scope. The resolved grant carries both.
                let profiles = &mut registry["accessProfiles"];
                profiles["alternate"] = profiles["checker"].clone();
                profiles["alternate"]["requiredScopes"] = json!(["mandates:read"]);
                service["roles"]["checker"]["accessProfiles"]["breg"] =
                    json!(["checker", "alternate"]);
            });
            identity_refusal(result, "guardianship", 0);
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn a_scope_free_grant_does_not_qualify() {
            let result = check_binding(|_, _, registry, _| {
                registry["accessProfiles"]["checker"]["requiredScopes"] = json!("unrestricted");
            });
            identity_refusal(result, "guardianship", 0);
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn a_narrowed_grant_must_still_reach_the_mandate_profile() {
            let result = check_binding(|dev, _, registry, _| {
                registry["accessProfiles"]["checker"]["requiredScopes"] =
                    json!(["mandates:read", "mandates:verify"]);
                dev["people"]["first"]["tokenFixtures"]["breg"]["scopes"] =
                    json!(["mandates:read"]);
            });
            identity_refusal(result, "guardianship", 0);
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn a_grant_without_its_service_claim_does_not_qualify() {
            let result = check_binding(|dev, _, _, _| {
                dev["people"]["first"]["tokenFixtures"]["breg"]["omitClaims"] =
                    json!(["registry_actor_kind"]);
            });
            identity_refusal(result, "guardianship", 0);
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn a_published_credential_does_not_qualify() {
            let result = check_binding(|dev, _, _, _| {
                dev["people"]["first"]["clientCredentials"] = json!(true);
            });
            identity_refusal(result, "guardianship", 0);
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn a_preview_actor_does_not_qualify() {
            let result = check_binding(|dev, _, _, _| {
                dev["preview"] =
                    json!({"actor": "first", "page": "home", "breg": {"get": ["/v1/records"]}});
            });
            identity_refusal(result, "guardianship", 0);
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn a_bound_identity_does_not_qualify() {
            let result = check_binding(|dev, _, _, _| {
                dev["bindings"]["caseworkContextProvider"] =
                    json!({"id": "registry", "action": "check", "identity": "first"});
            });
            identity_refusal(result, "guardianship", 0);
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn repeated_registers_report_separate_counts_in_id_order() {
            let result = check_binding(|dev, service, _, documents| {
                service["products"]["breg"]["projects"]["births"] = json!({"path": "registry"});
                dev["audiences"]["births"] = json!("urn:test:births");
                service["roles"]["checker"]["accessProfiles"] =
                    json!({"civil-register": ["checker"]});
                dev["people"]["second"] = json!({
                    "subject": "second", "client": "second-client", "roles": ["checker"]
                });
                let policies = &mut documents["documentPolicies"];
                policies["named-share"]["representation"] =
                    policies["citizen-delivery"]["representation"].clone();
                policies["named-share"]["representation"]["register"] = json!("births");
            });
            let report = result.unwrap_err().downcast::<Report>().unwrap();
            let [births, civil] = report.diagnostics() else {
                panic!("expected both register refusals: {report}");
            };
            for (item, id, count) in [(births, "births", 0), (civil, "civil-register", 2)] {
                assert_eq!(item.code, "rstack.dev.mandate-check-identity");
                assert_eq!(item.path, "/people");
                assert!(
                    item.message.starts_with(&format!("Register {id} ")),
                    "{report}"
                );
                assert!(
                    item.message.ends_with(&format!("Found {count}.")),
                    "{report}"
                );
            }
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn a_represented_policy_alone_allows_the_run_issuer() {
            let scratch = project(|_, _, _, _| {}).unwrap();
            let root = canonical(&scratch);
            let signals = AtomicBool::new(false);
            check(&root, &signals).unwrap();
            let mut plan = load_for_start(&root, &signals, false).unwrap().plan;
            plan.order_products_for_start();
            let input: crate::RunInput = serde_json::from_value(json!({
                "run_id": "test", "project": root, "ttl_seconds": 60,
                "plan": plan, "schema_people": [], "casework_principals": {}, "binaries": {}
            }))
            .unwrap();
            fs::write(
                root.join("input.json"),
                crate::capture_input(&input).unwrap(),
            )
            .unwrap();
            let mut restored = crate::read_run_input(&root).unwrap().plan;
            assert!(restored.preview.is_none());
            assert!(!restored.has_marked_clients());
            let listener = crate::reserve_project_issuer(&mut restored, None, false)
                .unwrap()
                .unwrap();
            assert_eq!(
                restored.issuer,
                format!("http://{}", listener.local_addr().unwrap())
            );
            let project = restored.product(Product::Breg);
            assert_eq!(project.audience, "other-register");
            let grant = restored.people["first"].grant_for(project).unwrap();
            assert_eq!(grant.scopes, ["mandates:verify"]);
            let role = grant.breg_role.as_ref().unwrap();
            assert_eq!(
                role.mandate_register.as_ref().unwrap().as_str(),
                "civil-register"
            );
            let error = crate::reserve_project_issuer(&mut restored, None, false).unwrap_err();
            assert_eq!(
                error.to_string(),
                "captured run issuer was already resolved"
            );
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn a_checker_without_a_represented_policy_cannot_reserve_the_run_issuer() {
            let scratch = project(|dev, _, _, documents| {
                dev["issuer"] = json!("https://issuer.example.test");
                documents["documentPolicies"]["citizen-delivery"]
                    .as_object_mut()
                    .unwrap()
                    .remove("representation");
            })
            .unwrap();
            let mut plan = load_for_start(&canonical(&scratch), &AtomicBool::new(false), false)
                .unwrap()
                .plan;
            plan.issuer = "run".to_owned();
            let error = crate::reserve_project_issuer(&mut plan, None, false).unwrap_err();
            assert!(error.to_string().contains("run issuer requires"), "{error}");
        }

        #[test]
        #[ignore = "requires matching RSTACK_BREGCTL_BIN and RSTACK_DOCUMENTSCTL_BIN"]
        fn a_represented_policy_refuses_a_configured_issuer() {
            let result = check_policies(|dev, _, _, _| {
                dev["issuer"] = json!("https://issuer.example.test");
            });
            let item = refusal(result, "dev.yaml", "/issuer");
            assert_eq!(item.code, "rstack.dev.invalid-plan");
            assert!(item.message.contains("represent"), "{}", item.message);
            assert!(
                item.suggested_action.contains("run"),
                "{}",
                item.suggested_action
            );
        }
    }

    #[test]
    fn product_only_run_issuer_requires_the_exact_explicit_paired_binding() {
        let (root, plan) = plan(
            json!({"id":"read","product":"breg","as":"operator","method":"GET","path":"/v1/records","expect":{"status":200}}),
        );
        fs::create_dir(root.path().join("casework")).unwrap();
        fs::write(root.path().join("casework/casework.yaml"), "fixture").unwrap();
        let mut value = serde_json::to_value(plan).unwrap();
        value["issuer"] = json!("run");
        value["products"]
            .as_array_mut()
            .unwrap()
            .push(json!({"product":"casework","project":"casework","audience":"urn:test:review"}));
        value["people"]["operator"]["grants"]["casework"] =
            json!({"profile":"requester","scopes":["casework:request"]});
        value["bindings"] = json!({"bregReviewAuthority":{"id":"casework","producer":"registry","identity":"operator","runIssuerBinding":{"producer":{"expectedIssuer":"https://issuer.example.test","expectedProfile":"requester","expectedSubject":"operator"}}}});
        let valid: Plan = serde_json::from_value(value.clone()).unwrap();
        validate_all(&canonical(&root), &valid).unwrap();
        assert!(valid.application.is_none());
        for mode in [
            "no-binding",
            "breg-only",
            "fixed-https",
            "fixed-http",
            "missing-grant",
        ] {
            let mut refused = value.clone();
            match mode {
                "no-binding" => {
                    refused["bindings"] = json!({});
                }
                "breg-only" => {
                    refused["products"].as_array_mut().unwrap().pop();
                }
                "fixed-https" => {
                    refused["issuer"] = json!("https://issuer.example.test");
                }
                "fixed-http" => {
                    refused["issuer"] = json!("http://127.0.0.1:8191");
                }
                _ => {
                    refused["people"]["operator"]["grants"]["casework"] = Value::Null;
                }
            }
            let result = serde_json::from_value::<Plan>(refused);
            assert!(
                result.map_or(true, |plan| validate_all(&canonical(&root), &plan).is_err()),
                "{mode}"
            );
        }
    }

    #[test]
    fn run_issuer_requires_a_bounded_declared_application() {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        fs::write(root.path().join("deployment.json"), "{}").unwrap();
        let mut value = serde_json::to_value(plan).unwrap();
        value["issuer"] = json!("run");
        let without_application: Plan = serde_json::from_value(value.clone()).unwrap();
        assert!(validate_all(&canonical(&root), &without_application).is_err());
        value["application"] = json!({
            "client": "browser-client", "callbackPath": "/callback", "healthPath": "/health",
            "entry": "dist/main.js", "prepare": "dist/prepare.js",
            "checker": "dist/check.js", "deployment": "deployment.json",
            "configSchema": "example/host-run/v1", "configEnvironment": "HOST_CONFIG",
            "prepareVersion": "example-prepare 1.0"
        });
        let valid: Plan = serde_json::from_value(value.clone()).unwrap();
        assert!(validate_all(&canonical(&root), &valid).is_ok());
        let mut conflicting = value.clone();
        conflicting["people"]["operator"]["grants"]["breg"]["claims"]["registry_scopes"] =
            json!("unreviewed:scope");
        let conflicting: Plan = serde_json::from_value(conflicting).unwrap();
        assert!(validate_all(&canonical(&root), &conflicting)
            .unwrap_err()
            .to_string()
            .contains("reserved"));
        value["application"]["callbackPath"] = json!("//other-host/callback");
        let invalid: Plan = serde_json::from_value(value).unwrap();
        assert!(validate_all(&canonical(&root), &invalid)
            .unwrap_err()
            .to_string()
            .contains("callbackPath"));
    }

    #[test]
    fn application_grants_cannot_author_browser_host_claims() {
        for claim in ["name", "registry_scopes"] {
            let (root, plan) = application_plan();
            let mut value = serde_json::to_value(plan).unwrap();
            value["people"]["operator"]["grants"]["breg"]["claims"][claim] =
                json!("authority-value");
            let plan: Plan = serde_json::from_value(value).unwrap();

            let refusal = validate_all(&canonical(&root), &plan).unwrap_err();
            assert_eq!(refusal.field, "/people/operator/claims/breg");
            assert!(refusal.reason.contains("browser host"));
        }
    }

    #[test]
    fn application_products_cannot_select_browser_host_principal_claims() {
        for principal in ["name", "registry_scopes"] {
            let (_, plan) = application_plan();
            let inspection = super::super::products::ProductInspection {
                preview_review_source: None,
                breg_projects: Default::default(),
                breg_contract: None,
                breg_authority: Some(super::super::BregAuthority {
                    principal: principal.to_owned(),
                    purpose: false,
                    requires_postgis: false,
                    encrypts_fields: false,
                    named_clients: BTreeSet::new(),
                    access_profiles: BTreeSet::new(),
                }),
                casework_principals: BTreeMap::new(),
                rules: Default::default(),
            };

            let refusal = validate_application_authority(&plan, &inspection).unwrap_err();
            assert_eq!(refusal.field, "/products/0/project");
            assert!(refusal.reason.contains("BReg"));
        }

        for principal in ["name", "registry_scopes"] {
            let (_, plan) = application_plan();
            let mut value = serde_json::to_value(plan).unwrap();
            value["products"].as_array_mut().unwrap().push(json!({
                "product": "casework", "project": "casework", "audience": "casework-service"
            }));
            value["people"]["operator"]["grants"]["casework"] = json!({
                "profile": "reviewer", "scopes": ["casework.read"]
            });
            let plan: Plan = serde_json::from_value(value).unwrap();
            let inspection = super::super::products::ProductInspection {
                preview_review_source: None,
                breg_projects: Default::default(),
                breg_contract: None,
                breg_authority: Some(super::super::BregAuthority {
                    principal: "registry_principal".to_owned(),
                    purpose: false,
                    requires_postgis: false,
                    encrypts_fields: false,
                    named_clients: BTreeSet::new(),
                    access_profiles: BTreeSet::new(),
                }),
                casework_principals: BTreeMap::from([(
                    "reviewer".to_owned(),
                    principal.to_owned(),
                )]),
                rules: Default::default(),
            };

            let refusal = validate_application_authority(&plan, &inspection).unwrap_err();
            assert_eq!(refusal.field, "/people/operator/roles");
            assert!(refusal.reason.contains("Casework"));
        }
    }

    #[test]
    fn studio_journey_wire_variants_deserialize() {
        let (root, plan) = plan(json!({
            "id": "create.v1", "product": "breg", "as": "operator",
            "method": "POST", "path": "/v1/records",
            "raw": {"contentType": "application/octet-stream", "base64": "YQ=="},
            "expect": {
                "status": [200, 201], "code": "request.accepted",
                "checks": [
                    {"pointer": "/items", "length": 1},
                    {"pointer": "/state", "equals": "ready"},
                    {"pointer": "/tags", "contains": "open"}
                ]
            },
            "capture": {
                "requestId": {"type": "value", "pointer": "/requestId", "query": "id"},
                "etag": {"type": "header", "header": "etag"},
                "selected-item": {
                    "type": "find",
                    "find": "/items", "where": {"pointer": "/id", "equals": "one"},
                    "pointer": "/value"
                }
            }
        }));
        let journeys = journey_file(root.path(), &plan).journeys;
        let step = &journeys[0].steps[0];
        assert_eq!(step.expect.status.first(), 200);
        assert!(step.expect.status.contains(201));
        assert!(matches!(step.capture["etag"], Capture::Header { .. }));
    }

    #[test]
    fn validation_accepts_dotted_steps_and_camel_case_captures() {
        let (root, plan) = plan(json!({
            "id": "read.v1", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records",
            "expect": {"status": [200, 202]},
            "capture": {"draftEtag": {"type": "pointer", "pointer": "/recordId"}},
            "poll": {"maximumWaitMilliseconds": 500, "pollIntervalMilliseconds": 50}
        }));
        let mut value = serde_json::to_value(&plan).unwrap();
        let person = value["people"]
            .as_object_mut()
            .unwrap()
            .remove("operator")
            .unwrap();
        value["people"]["date_of_birth"] = person;
        value["people"]["date_of_birth"]["grants"]["breg"]["profile"] = json!("date_of_birth");
        let journey = json!({"id": "review_flow", "steps": [
            {
                "id": "read.v1", "product": "breg", "as": "date_of_birth",
                "method": "GET", "path": "/v1/records",
                "expect": {"status": [200, 202]},
                "capture": {"draftEtag": {"type": "pointer", "pointer": "/recordId"}},
                "poll": {"maximumWaitMilliseconds": 500, "pollIntervalMilliseconds": 50}
            },
            {
                "id": "use.v1", "product": "breg", "as": "date_of_birth",
                "method": "GET", "path": "/v1/records/{{draftEtag}}",
                "expect": {"status": 200}
            }
        ]});
        write_journeys(root.path(), journey);
        value["schemaTestPeople"] = json!({
            "review_flow": {"read.v1": "date_of_birth"}
        });
        let plan: Plan = serde_json::from_value(value).unwrap();

        validate_all(&canonical(&root), &plan).unwrap();
    }

    #[test]
    fn a_project_reached_through_a_symlinked_parent_is_accepted() {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        let links = tempfile::tempdir().unwrap();
        let link = links.path().join("parent-link");
        std::os::unix::fs::symlink(root.path(), &link).unwrap();

        plan.validate(&link).unwrap();
    }

    #[test]
    fn a_journey_file_symlinked_outside_the_project_is_refused() {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        let outside = tempfile::tempdir().unwrap();
        fs::copy(
            root.path().join("dev-journeys.yaml"),
            outside.path().join("dev-journeys.yaml"),
        )
        .unwrap();
        fs::remove_file(root.path().join("dev-journeys.yaml")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("dev-journeys.yaml"),
            root.path().join("dev-journeys.yaml"),
        )
        .unwrap();

        let refusal = plan.validate(root.path()).unwrap_err().to_string();

        assert!(refusal.contains("/journeyFile"), "{refusal}");
        assert!(
            refusal.contains("resolves outside the development project"),
            "{refusal}"
        );
        assert!(!refusal.contains("not found"), "{refusal}");
    }

    #[test]
    fn products_start_in_the_order_breg_then_casework_whatever_the_author_wrote() {
        let (_root, mut plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        plan.products.insert(
            0,
            serde_json::from_value(
                json!({"product": "casework", "project": "casework", "audience": "review"}),
            )
            .unwrap(),
        );
        plan.order_products_for_start();
        let order: Vec<_> = plan.products.iter().map(|entry| entry.product).collect();
        assert_eq!(order, [Product::Breg, Product::Casework]);
    }

    #[test]
    fn a_missing_journey_file_is_reported_as_not_found() {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        fs::remove_file(root.path().join("dev-journeys.yaml")).unwrap();

        let refusal = plan.validate(root.path()).unwrap_err().to_string();

        assert!(refusal.contains("/journeyFile"), "{refusal}");
        assert!(
            refusal.contains("not found or is not a regular file"),
            "{refusal}"
        );
        assert!(!refusal.contains("resolves outside"), "{refusal}");
    }

    #[test]
    fn identifier_grammars_refuse_values_the_schema_refuses() {
        for accepted in ["date-of-birth", "date_of_birth"] {
            assert!(identifier(accepted), "local identifier: {accepted}");
        }
        for refused in ["-person", "1person", "Person", "person.name"] {
            assert!(!identifier(refused), "local identifier: {refused}");
        }

        for accepted in ["read", "read_v1", "read.v1", "read_record.v1_beta"] {
            assert!(step_identifier(accepted), "step identifier: {accepted}");
        }
        for refused in [
            "-read", "1read", ".read", "read.", "read..v1", "read.-v1", "Read.v1",
        ] {
            assert!(!step_identifier(refused), "step identifier: {refused}");
        }

        for accepted in ["draftEtag", "DraftEtag", "draft-etag"] {
            assert!(
                capture_identifier(accepted),
                "capture identifier: {accepted}"
            );
        }
        for refused in ["1draft", "draft_etag", "draft.etag"] {
            assert!(
                !capture_identifier(refused),
                "capture identifier: {refused}"
            );
        }
    }

    #[test]
    fn validation_refuses_a_product_project_outside_the_development_project() {
        let (root, mut plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        plan.products[0].project = PathBuf::from("../outside");

        let error = validate_all(&canonical(&root), &plan)
            .unwrap_err()
            .to_string();

        assert!(error.contains("/products/0/project"), "{error}");
    }

    #[test]
    fn validation_refuses_a_product_project_link_outside_the_development_project() {
        let (root, mut plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("registry.yaml"), "fixture").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("registry")).unwrap();
        plan.products[0].project = PathBuf::from("registry");

        let error = validate_all(&canonical(&root), &plan)
            .unwrap_err()
            .to_string();

        assert!(error.contains("/products/0/project"), "{error}");
    }

    #[test]
    fn validation_refuses_polling_a_mutation() {
        let (root, plan) = plan(json!({
            "id": "create", "product": "breg", "as": "operator",
            "method": "POST", "path": "/v1/records", "body": {},
            "expect": {"status": 201},
            "poll": {"maximumWaitMilliseconds": 500, "pollIntervalMilliseconds": 50}
        }));
        let error = validate_all(&canonical(&root), &plan)
            .unwrap_err()
            .to_string();
        assert!(error.contains("supported only for GET"), "{error}");
    }

    #[test]
    fn validation_refuses_forward_capture_references() {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records/{{later}}",
            "expect": {"status": 200},
            "capture": {"later": {"type": "pointer", "pointer": "/recordId"}}
        }));
        let error = format!("{:#}", validate_all(&canonical(&root), &plan).unwrap_err());
        assert!(error.contains("earlier capture"), "{error}");
    }

    fn subject_preview_fixture(step: Value) -> (tempfile::TempDir, Plan) {
        let (root, mut plan) = plan(step);
        plan.issuer = "run".to_owned();
        plan.preview = Some(
            serde_json::from_value(json!({
                "page": "index.html",
                "actors": {"operator": {"breg": {"get": ["/v1/records"]}}}
            }))
            .unwrap(),
        );
        plan.people.insert(
            "observer".to_owned(),
            serde_json::from_value(json!({
                "subject": "observer", "client": "observer-client",
                "grants": {"breg": {"profile": "observer", "scopes": []}}
            }))
            .unwrap(),
        );
        (root, plan)
    }

    #[test]
    fn sign_in_subject_reference_requires_exact_local_kind_and_person() {
        assert_eq!(
            sign_in_subject_reference("run.signInSubject.esignet.operator"),
            Some(("esignet", "operator"))
        );
        for reference in [
            "run.signInSubject.esignet",
            "run.signInSubject.esignet.operator.extra",
            "run.signInSubject.ESIGNET.operator",
            "run.signInSubject.esignet.bad/person",
            "run.signinsubject.esignet.operator",
        ] {
            assert_eq!(sign_in_subject_reference(reference), None, "{reference}");
        }
    }

    #[test]
    fn validation_accepts_preview_sign_in_subject_only_in_json_body() {
        let (root, plan) = subject_preview_fixture(json!({
            "id": "seed", "product": "breg", "as": "operator",
            "method": "POST", "path": "/v1/records",
            "body": {"subject": "{{run.signInSubject.esignet.operator}}"},
            "expect": {"status": 200}
        }));

        validate_all(&canonical(&root), &plan).unwrap();

        let (root, plan) = subject_preview_fixture(json!({
            "id": "seed", "product": "breg", "as": "operator",
            "method": "GET",
            "path": "/v1/records/{{run.signInSubject.esignet.operator}}",
            "expect": {"status": 200}
        }));
        let error = validate_all(&canonical(&root), &plan)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("/path") && error.contains("earlier capture"),
            "{error}"
        );
    }

    #[test]
    fn validation_refuses_malformed_or_non_preview_sign_in_subject_people() {
        for (reference, expected) in [
            ("run.signInSubject.esignet", "malformed"),
            ("run.signInSubject.esignet.observer", "not a browser actor"),
        ] {
            let (root, plan) = subject_preview_fixture(json!({
                "id": "seed", "product": "breg", "as": "operator",
                "method": "POST", "path": "/v1/records",
                "body": {"subject": format!("{{{{{reference}}}}}")},
                "expect": {"status": 200}
            }));
            let error = validate_all(&canonical(&root), &plan)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("/body") && error.contains(expected),
                "{error}"
            );
        }

        let (root, plan) = plan(json!({
            "id": "seed", "product": "breg", "as": "operator",
            "method": "POST", "path": "/v1/records",
            "body": {"subject": "{{run.signInSubject.esignet.operator}}"},
            "expect": {"status": 200}
        }));
        let error = validate_all(&canonical(&root), &plan)
            .unwrap_err()
            .to_string();
        assert!(error.contains("not a browser actor"), "{error}");
    }

    #[test]
    fn validation_refuses_a_subject_for_an_undeclared_preview_actor() {
        let (root, mut plan) = subject_preview_fixture(json!({
            "id": "seed", "product": "breg", "as": "operator",
            "method": "POST", "path": "/v1/records",
            "body": {"subject": "{{run.signInSubject.esignet.missing}}"},
            "expect": {"status": 200}
        }));
        plan.preview = Some(
            serde_json::from_value(json!({
                "page": "/", "actors": {"missing": {"breg": {"get": ["/v1/records"]}}}
            }))
            .unwrap(),
        );
        let error = validate_all(&canonical(&root), &plan)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("missing") && error.contains("not a browser actor"),
            "{error}"
        );
    }

    #[test]
    fn validation_refuses_a_sign_in_subject_without_an_external_session_kind() {
        let (root, plan) = subject_preview_fixture(json!({
            "id": "seed", "product": "breg", "as": "operator",
            "method": "POST", "path": "/v1/records",
            "body": {"owner": {"subject": "{{run.signInSubject.esignet.operator}}"}},
            "expect": {"status": 200}
        }));
        plan.validate(&canonical(&root)).unwrap();
        let error = journey_file(&canonical(&root), &plan)
            .validate(&plan, None)
            .expect_err("a run without a checked external kind must refuse the reference")
            .to_string();
        assert!(
            error.contains("/body/owner/subject")
                && error.contains("esignet")
                && error.contains("external sign-in"),
            "{error}"
        );
    }

    #[test]
    fn validation_refuses_native_and_missing_sign_in_subject_kinds() {
        for kind in ["native", "missing"] {
            let (root, plan) = subject_preview_fixture(json!({
                "id": "seed", "product": "breg", "as": "operator",
                "method": "POST", "path": "/v1/records",
                "body": {"owner": {"subject": format!("{{{{run.signInSubject.{kind}.operator}}}}")}},
                "expect": {"status": 200}
            }));
            plan.validate(&canonical(&root)).unwrap();
            let error = journey_file(&canonical(&root), &plan)
                .validate(&plan, Some(&BTreeSet::from(["external".to_owned()])))
                .expect_err("only a checked external kind has a pairwise subject")
                .to_string();
            assert!(
                error.contains("/body/owner/subject")
                    && error.contains(kind)
                    && error.contains("external sign-in"),
                "{error}"
            );
        }
    }

    #[test]
    fn validation_refuses_a_find_capture_that_refers_to_its_own_step() {
        let (root, plan) = plan(json!({
            "id": "list", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records",
            "expect": {"status": 200},
            "capture": {
                "first": {"type": "pointer", "pointer": "/items/0/recordId"},
                "second": {
                    "type": "find", "find": "/items",
                    "where": {"pointer": "/recordId", "equals": "{{first}}"},
                    "pointer": "/status"
                }
            }
        }));
        let error = format!("{:#}", validate_all(&canonical(&root), &plan).unwrap_err());
        assert!(error.contains("earlier capture"), "{error}");
        assert!(error.contains("/capture/second/find"), "{error}");
    }

    #[test]
    fn validation_refuses_unbounded_poll_attempts() {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records",
            "expect": {"status": 200},
            "poll": {"maximumWaitMilliseconds": 30000, "pollIntervalMilliseconds": 50}
        }));
        let error = validate_all(&canonical(&root), &plan)
            .unwrap_err()
            .to_string();
        assert!(error.contains("at most 250 attempts"), "{error}");
    }

    #[test]
    fn validation_accepts_the_studio_review_poll() {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200},
            "poll": {"maximumWaitMilliseconds": 60000, "pollIntervalMilliseconds": 250}
        }));
        validate_all(&canonical(&root), &plan).unwrap();
    }

    #[test]
    fn validation_accepts_a_step_naming_its_grant_profile() {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records?accessProfile=operator",
            "expect": {"status": 200}
        }));
        validate_all(&canonical(&root), &plan).unwrap();
    }

    #[test]
    fn query_profile_selection_distinguishes_breg_gis_from_other_routes() {
        for (product, path, expected) in [
            (Product::Breg, "/v1/gis", false),
            (Product::Breg, "/v1/gis/", false),
            (Product::Breg, "/v1/gisx", true),
            (Product::Casework, "/v1/gis", true),
        ] {
            let url = ParsedUrl::parse(&format!("http://{}{path}", Ipv4Addr::LOCALHOST)).unwrap();
            assert_eq!(
                uses_query_access_profile(product, &url),
                expected,
                "{} {path}",
                product.name()
            );
        }
    }

    #[test]
    fn breg_gis_plan_accepts_a_collection_for_a_person_with_several_profiles() {
        for path in [
            "/v1/gis/collections/area.reader/items",
            "/v1/./gis/collections/area.reader/items?limit=10",
            "/v1/%2E/gis/collections/area.reader/items?limit=10",
        ] {
            let (root, mut plan) = plan(json!({
                "id": "map", "product": "breg", "as": "operator",
                "method": "GET", "path": path, "expect": {"status": 200}
            }));
            plan.people
                .get_mut("operator")
                .unwrap()
                .grants
                .get_mut(&Product::Breg)
                .unwrap()
                .additional_profiles
                .push("reader".to_owned());

            validate_all(&canonical(&root), &plan)
                .unwrap_or_else(|error| panic!("{path}: {error}"));
        }
    }

    #[test]
    fn breg_gis_plan_defers_profile_selection_until_a_route_capture_is_expanded() {
        let source = json!({
            "id": "source", "product": "breg", "as": "operator", "method": "GET",
            "path": "/v1/gis", "expect": {"status": 200},
            "capture": {"route": {"type": "pointer", "pointer": "/route"}}
        });
        let (root, mut plan) = plan(source.clone());
        plan.people
            .get_mut("operator")
            .unwrap()
            .grants
            .get_mut(&Product::Breg)
            .unwrap()
            .additional_profiles
            .push("reader".to_owned());
        write_journeys(
            root.path(),
            json!({"id": "map", "steps": [source, {
                "id": "read", "product": "breg", "as": "operator", "method": "GET",
                "path": "/v1/{{route}}/collections/area.reader/items", "expect": {"status": 200}
            }]}),
        );

        validate_all(&canonical(&root), &plan).unwrap();
    }

    #[test]
    fn breg_gis_plan_requires_a_query_profile_when_the_path_normalizes_to_records() {
        let (root, mut plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator", "method": "GET",
            "path": "/v1/gis/../records", "expect": {"status": 200}
        }));
        plan.people
            .get_mut("operator")
            .unwrap()
            .grants
            .get_mut(&Product::Breg)
            .unwrap()
            .additional_profiles
            .push("reader".to_owned());

        let error = validate_all(&canonical(&root), &plan)
            .unwrap_err()
            .to_string();
        for part in [
            "Person `operator`",
            "`operator`, `reader`",
            "step `read`",
            "?accessProfile=operator",
        ] {
            assert!(error.contains(part), "{part}: {error}");
        }
    }

    #[test]
    fn validation_refuses_a_step_naming_another_access_profile() {
        let (root, plan) = plan(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records?accessProfile=applicant",
            "expect": {"status": 200}
        }));
        let error = validate_all(&canonical(&root), &plan)
            .unwrap_err()
            .to_string();
        for part in ["`read`", "`applicant`", "`operator`", "roles", "expect 403"] {
            assert!(error.contains(part), "{part}: {error}");
        }
    }

    #[test]
    fn a_refused_access_profile_is_named_only_when_it_is_a_local_identifier() {
        for written in [
            "Bearer%20SECRET-1",
            "SECRET-1",
            "secret-1.SECRET",
            "",
            "%60secret-1%60",
        ] {
            let (root, plan) = plan(json!({
                "id": "read", "product": "breg", "as": "operator",
                "method": "GET", "path": format!("/v1/records?accessProfile={written}"),
                "expect": {"status": 200}
            }));
            let error = validate_all(&canonical(&root), &plan)
                .unwrap_err()
                .to_string();
            assert!(!error.to_lowercase().contains("secret"), "{error}");
            for part in ["/path", "`read`", "not a local identifier", "`operator`"] {
                assert!(error.contains(part), "{part}: {error}");
            }
        }
    }

    #[test]
    fn a_step_that_expects_only_refusals_may_name_a_profile_its_person_does_not_hold() {
        for (status, accepted) in [
            (json!(403), true),
            (json!([403, 404]), true),
            (json!([200, 403]), false),
            (json!([403, 500]), false),
        ] {
            let (root, plan) = plan(json!({
                "id": "read", "product": "breg", "as": "operator",
                "method": "GET", "path": "/v1/records?accessProfile=applicant",
                "expect": {"status": status}
            }));
            assert_eq!(
                validate_all(&canonical(&root), &plan).is_ok(),
                accepted,
                "{status}"
            );
        }
    }

    #[test]
    fn a_plan_with_an_inline_journey_is_told_to_use_a_journeys_file() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("registry.yaml"), "fixture").unwrap();
        fs::write(
            root.path().join("dev.yaml"),
            format!(
                "apiVersion: {API_VERSION}\nkind: {KIND}\nissuer: https://issuer.example.invalid\nproducts:\n  - {{product: breg, project: ., audience: registry}}\npeople:\n  operator:\n    subject: operator\n    client: operator-client\n    grants:\n      breg: {{profile: operator, scopes: []}}\njourney: {{id: smoke, steps: []}}\n"
            ),
        )
        .unwrap();
        let error = read_snapshot_fixture_plan(root.path())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("journey"), "{error}");
        assert!(error.contains("journeyFile"), "{error}");
    }

    fn evidence_dev_plan(root: &Path) -> Value {
        fs::create_dir_all(root.join("age-check/mocks")).unwrap();
        fs::write(root.join("age-check/evidence.yaml"), "fixture").unwrap();
        fs::write(root.join("age-check/mocks/source.yaml"), "fixture").unwrap();
        fs::write(root.join("dev-journeys.yaml"), "fixture").unwrap();
        json!({
            "apiVersion": API_VERSION, "kind": KIND, "issuer": "run",
            "products": {"evidence": {"projects": {"evidence": {"path": "age-check"}}}},
            "audiences": {"evidence": "urn:test:evidence"},
            "people": {"caller": {"subject": "caller", "client": "caller-client", "roles": ["reader"]}},
            "journeyFile": "dev-journeys.yaml"
        })
    }

    fn source_mocks() -> Value {
        json!({"synthetic-register": {"configFile": "age-check/mocks/source.yaml"}})
    }

    fn ask_on_start() -> Value {
        json!({"definition": "adult-status", "subject": "adult", "as": "caller"})
    }

    fn write_mock_target(root: &Path, endpoints: &Value) {
        let target = json!({
            "apiVersion": "id.registrystack.org/formats/evidence/target/v1alpha1",
            "kind": "EvidenceTarget",
            "connections": {"synthetic-register": {"endpoints": endpoints}}
        });
        fs::write(root.join("age-check/local-target.yaml"), target.to_string()).unwrap();
    }

    // Exercise the same checks as read_plan up to the point where it needs product tools.
    fn accept_dev_structure(root: &Path, dev: &Value) {
        fs::write(root.join("dev.yaml"), dev.to_string()).unwrap();
        let (decoded, _) = decode_authored_plan(root, &AtomicBool::new(false)).unwrap();
        decoded.value.validate_structure(root).unwrap();
        decoded.value.validate_run_issuer(false, false).unwrap();
    }

    #[track_caller]
    fn check_dev_refusal(
        root: &Path,
        dev: &Value,
        field: &str,
    ) -> registry_platform_yaml::Diagnostic {
        fs::write(root.join("dev.yaml"), dev.to_string()).unwrap();
        let report = check(root, &AtomicBool::new(false))
            .err()
            .expect("invalid development plan was accepted")
            .downcast::<Report>()
            .unwrap();
        let [diagnostic] = report.diagnostics() else {
            panic!("expected one plan refusal: {report}");
        };
        assert!(diagnostic.code.starts_with("rstack.dev."), "{report}");
        assert!(diagnostic.path.starts_with(field), "{report}");
        diagnostic.clone()
    }

    #[test]
    fn source_mocks_must_name_a_connection_in_local_target() {
        let project = tempfile::tempdir().unwrap();
        let root = &canonical(&project);
        let mut dev = evidence_dev_plan(root);
        dev["sourceMocks"] = source_mocks();
        check_dev_refusal(root, &dev, "/sourceMocks");

        let mut endpoints = json!({"register": {"origin": "http://127.0.0.1:8081"}});
        for authentication in [
            json!({"type": "static-authorization", "tokenRef": "secret:file/source-token"}),
            json!({"type": "none"}),
        ] {
            endpoints["register"]["authentication"] = authentication;
            write_mock_target(root, &endpoints);
            accept_dev_structure(root, &dev);
        }

        let mut unknown = dev.clone();
        unknown["sourceMocks"] = json!({"other": {"configFile": "age-check/mocks/source.yaml"}});
        check_dev_refusal(root, &unknown, "/sourceMocks");

        // A file beside the Evidence project is still inside the development directory.
        fs::write(root.join("source.yaml"), "fixture").unwrap();
        let mut outside = dev.clone();
        outside["sourceMocks"]["synthetic-register"]["configFile"] = json!("source.yaml");
        check_dev_refusal(root, &outside, "/sourceMocks");

        fs::write(root.join("registry.yaml"), "fixture").unwrap();
        let mut bound = dev.clone();
        bound["products"]["breg"] = json!({"projects": {"breg": {"path": "."}}});
        bound["audiences"]["breg"] = json!("urn:test:breg");
        bound["people"]["lookup"] =
            json!({"subject": "lookup", "client": "lookup", "roles": ["lookup"]});
        bound["bindings"] =
            json!({"evidenceSource": {"connection": "registry", "identity": "lookup"}});
        accept_dev_structure(root, &bound);
        bound["bindings"]["evidenceSource"]["connection"] = json!("synthetic-register");
        check_dev_refusal(root, &bound, "/sourceMocks");

        for authentication in [
            json!({"type": "static-authorization", "tokenRef": "secret:env/SOURCE_TOKEN"}),
            json!({"type": "static-authorization", "tokenRef": "secret:file/../outside"}),
            json!({"type": "static-authorization"}),
            json!({"type": "static-api-key", "valueRef": "secret:file/source-token"}),
        ] {
            endpoints["second"] =
                json!({"origin": "http://127.0.0.1:8081", "authentication": authentication});
            write_mock_target(root, &endpoints);
            check_dev_refusal(root, &dev, "/sourceMocks");
        }
    }

    #[test]
    fn source_mocks_and_ask_on_start_round_trip_for_the_plan_directory() {
        let project = tempfile::tempdir().unwrap();
        let root = &canonical(&project);
        fs::write(root.join("evidence.yaml"), "fixture").unwrap();
        fs::write(root.join("dev-journeys.yaml"), "fixture").unwrap();
        fs::create_dir(root.join("mocks")).unwrap();
        fs::write(root.join("mocks/source.yaml"), "fixture").unwrap();
        fs::write(
            root.join("local-target.yaml"),
            include_bytes!("../../../products/evidence/examples/standalone/local-target.yaml"),
        )
        .unwrap();
        let mut snapshot = json!({
            "issuer": "run",
            "products": [{"product": "evidence", "project": ".", "audience": "urn:test:evidence"}],
            "people": {"caller": {"subject": "caller", "client": "caller-client",
                "grants": {"evidence": {"profile": "reader", "scopes": ["evidence:request"]}}}},
            "journeyFile": "dev-journeys.yaml"
        });
        let plan: Plan = serde_json::from_value(snapshot.clone()).unwrap();
        let omitted = serde_json::to_value(plan).unwrap();
        assert!(omitted.get("sourceMocks").is_none());
        assert!(omitted.get("askOnStart").is_none());

        snapshot["sourceMocks"] =
            json!({"synthetic-register": {"configFile": "mocks/source.yaml"}});
        snapshot["askOnStart"] = ask_on_start();
        let plan: Plan = serde_json::from_value(snapshot.clone()).unwrap();
        plan.validate(root).unwrap();
        let captured = serde_json::to_value(plan).unwrap();
        assert_eq!(captured["sourceMocks"], snapshot["sourceMocks"]);
        assert_eq!(captured["askOnStart"], snapshot["askOnStart"]);
    }

    #[test]
    fn source_mocks_require_a_relative_file_inside_the_evidence_project() {
        let project = tempfile::tempdir().unwrap();
        let root = &canonical(&project);
        let mut dev = evidence_dev_plan(root);
        dev["sourceMocks"] = source_mocks();
        write_mock_target(
            root,
            &json!({"register": {"origin": "http://127.0.0.1:8081", "authentication": {"type": "none"}}}),
        );
        std::os::unix::fs::symlink(
            root.join("dev-journeys.yaml"),
            root.join("age-check/mocks/link.yaml"),
        )
        .unwrap();
        for path in [
            root.join("age-check/mocks/source.yaml"),
            PathBuf::from("age-check/mocks/link.yaml"),
            PathBuf::from("age-check/../dev-journeys.yaml"),
            PathBuf::from("age-check/mocks"),
            PathBuf::from("age-check/mocks/missing.yaml"),
        ] {
            dev["sourceMocks"]["synthetic-register"]["configFile"] = json!(path);
            check_dev_refusal(root, &dev, "/sourceMocks/synthetic-register/configFile");
        }
    }

    #[test]
    fn source_mocks_only_check_declared_connections() {
        let project = tempfile::tempdir().unwrap();
        let root = &canonical(&project);
        let mut dev = evidence_dev_plan(root);
        write_mock_target(root, &json!({}));
        accept_dev_structure(root, &dev);
        dev["askOnStart"] = ask_on_start();
        accept_dev_structure(root, &dev);
        dev["sourceMocks"] = source_mocks();
        check_dev_refusal(root, &dev, "/sourceMocks/synthetic-register");

        let target = json!({
            "apiVersion": "id.registrystack.org/formats/evidence/target/v1alpha1",
            "kind": "EvidenceTarget",
            "connections": {
                "synthetic-register": {"endpoints": {"register": {
                    "origin": "http://127.0.0.2:8081", "authentication": {"type": "none"}
                }}},
                "other": {"endpoints": {"register": {
                    "origin": "https://register.example.invalid", "authentication": {"type": "none"}
                }}}
            }
        });
        fs::write(root.join("age-check/local-target.yaml"), target.to_string()).unwrap();
        accept_dev_structure(root, &dev);
        dev["sourceMocks"]["other"] = dev["sourceMocks"]["synthetic-register"].clone();
        let diagnostic = check_dev_refusal(root, &dev, "/sourceMocks/other");
        assert_eq!(diagnostic.code, "rstack.dev.source-mock-target");
        assert!(diagnostic.message.contains("connection other,"));
    }

    // Start needs a loaded plan before it can create a run or launch a child.
    fn assert_start_refusal(root: &Path, diagnostic: registry_platform_yaml::Diagnostic) {
        let refusal = load_for_start(root, &AtomicBool::new(false), false)
            .err()
            .expect("start must refuse the plan before launching anything")
            .downcast::<Report>()
            .unwrap();
        assert_eq!(refusal.diagnostics(), &[diagnostic]);
    }

    #[test]
    fn source_mocks_refuse_endpoints_with_different_authentication() {
        let project = tempfile::tempdir().unwrap();
        let root = &canonical(&project);
        let mut dev = evidence_dev_plan(root);
        dev["sourceMocks"] = source_mocks();
        let origin = format!("http://{}:8081", Ipv4Addr::LOCALHOST);
        let none = json!({"type": "none"});
        let token = json!({"type": "static-authorization", "tokenRef": "secret:file/source-token"});
        let other = json!({"type": "static-authorization", "tokenRef": "secret:file/other-token"});
        let endpoints = |first: &Value, second: &Value| {
            json!({
                "first": {"origin": origin, "authentication": first},
                "second": {"origin": origin, "authentication": second}
            })
        };
        for shared in [&none, &token] {
            write_mock_target(root, &endpoints(shared, shared));
            accept_dev_structure(root, &dev);
        }
        for (first, second) in [(&none, &token), (&token, &none), (&token, &other)] {
            write_mock_target(root, &endpoints(first, second));
            let diagnostic = check_dev_refusal(root, &dev, "/sourceMocks/synthetic-register");
            assert_eq!(diagnostic.code, "rstack.dev.source-mock-authentication");
            assert_eq!(
                diagnostic.message,
                "dev.yaml serves a source mock for connection synthetic-register, but its \
                 endpoints in local-target.yaml do not share one authentication. Give every \
                 endpoint of synthetic-register the same tokenRef, or no authentication."
            );
            assert_start_refusal(root, diagnostic);
        }
    }

    #[test]
    fn source_mocks_refuse_a_connection_pointed_away_from_loopback() {
        let project = tempfile::tempdir().unwrap();
        let root = &canonical(&project);
        let mut dev = evidence_dev_plan(root);
        dev["sourceMocks"] = source_mocks();
        let mut endpoints = json!({
            "register": {"origin": "http://127.0.0.1:8081", "authentication": {"type": "none"}},
            "second": {"origin": "http://[::1]:8081", "authentication": {"type": "none"}}
        });
        write_mock_target(root, &endpoints);
        accept_dev_structure(root, &dev);
        for origin in [
            "http://register.example.invalid:8081",
            "http://0.0.0.0:8081",
            "http://localhost:8081",
            "https://127.0.0.1:8081",
            "http://127.0.0.1:8081/people",
            "http://127.0.0.1:8081?query",
            "http://127.0.0.1:8081#fragment",
            "http://user@127.0.0.1:8081",
            "http://127.1:8081",
            "http://[::1%1]:8081",
        ] {
            endpoints["second"]["origin"] = json!(origin);
            write_mock_target(root, &endpoints);
            let diagnostic = check_dev_refusal(root, &dev, "/sourceMocks");
            assert_eq!(diagnostic.code, "rstack.dev.source-mock-target");
            assert_eq!(
                diagnostic.message,
                "dev.yaml serves a source mock for connection synthetic-register, but \
                 local-target.yaml points it away from this computer. To use the mock, \
                 set the origin back to a loopback address such as http://127.0.0.1:8081. \
                 To use that register, first review the requests this run sends on its own \
                 (askOnStart and the journeys in journeyFile), because they would go to the \
                 register, then delete synthetic-register under sourceMocks in dev.yaml."
            );

            assert_start_refusal(root, diagnostic);
        }
    }

    #[test]
    fn source_mocks_and_ask_on_start_need_exactly_one_evidence_project() {
        for (key, value) in [
            ("sourceMocks", source_mocks()),
            ("askOnStart", ask_on_start()),
        ] {
            let project = tempfile::tempdir().unwrap();
            let root = &canonical(&project);
            let mut dev = evidence_dev_plan(root);
            dev[key] = value;
            write_mock_target(
                root,
                &json!({
                    "register": {"origin": "http://127.0.0.1:8081", "authentication": {"type": "none"}}
                }),
            );
            accept_dev_structure(root, &dev);

            fs::write(root.join("registry.yaml"), "fixture").unwrap();
            let mut no_evidence = dev.clone();
            no_evidence["issuer"] = json!("https://issuer.example.invalid");
            no_evidence["products"] = json!({"breg": {"projects": {"breg": {"path": "."}}}});
            no_evidence["audiences"] = json!({"breg": "urn:test:breg"});
            check_dev_refusal(root, &no_evidence, &format!("/{key}"));

            // Only service.yaml can declare repeated projects of one kind.
            fs::write(root.join("evidence.yaml"), "fixture").unwrap();
            fs::copy(
                root.join("age-check/local-target.yaml"),
                root.join("local-target.yaml"),
            )
            .unwrap();
            let mut products = dev.as_object_mut().unwrap().remove("products").unwrap();
            products["evidence"]["projects"]["second"] = json!({"path": "."});
            let service = json!({
                "apiVersion": service::SERVICE_API_VERSION, "kind": service::SERVICE_FORMAT.kind,
                "products": products
            });
            fs::write(root.join("service.yaml"), service.to_string()).unwrap();
            dev["audiences"]["second"] = json!("urn:test:second");
            check_dev_refusal(root, &dev, &format!("/{key}"));
        }
    }

    #[test]
    fn ask_on_start_must_name_a_declared_person() {
        let project = tempfile::tempdir().unwrap();
        let root = &canonical(&project);
        let mut dev = evidence_dev_plan(root);
        dev["askOnStart"] = ask_on_start();
        accept_dev_structure(root, &dev);
        dev["askOnStart"]["as"] = json!("other");
        check_dev_refusal(root, &dev, "/askOnStart/as");
    }

    #[test]
    fn evidence_grant_requires_profile() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("evidence.yaml"), "fixture").unwrap();
        write_journeys(
            root.path(),
            json!({"id": "ask", "steps": [{
                "id": "assert", "product": "evidence", "as": "caller",
                "method": "POST", "path": "/v1/evidence", "body": {},
                "expect": {"status": 200}
            }]}),
        );
        let plan = |grant: &str| {
            format!(
                "apiVersion: {API_VERSION}\nkind: {KIND}\nissuer: run\nproducts:\n  - {{product: evidence, project: ., audience: evidence}}\npeople:\n  caller:\n    subject: caller\n    client: caller-client\n    grants:\n      evidence: {grant}\njourneyFile: dev-journeys.yaml\n"
            )
        };

        fs::write(
            root.path().join("dev.yaml"),
            plan("{profile: local-service, scopes: [\"evidence:request\"]}"),
        )
        .unwrap();
        let decoded = read_snapshot_fixture_plan(root.path()).unwrap();
        validate_plan(root.path(), &decoded).unwrap();
        assert_eq!(decoded.value.products[0].product, Product::Evidence);
        assert!(decoded.value.people["caller"]
            .grants
            .contains_key(&Product::Evidence));

        fs::write(
            root.path().join("dev.yaml"),
            plan("{scopes: [\"evidence:request\"]}"),
        )
        .unwrap();
        let error = read_snapshot_fixture_plan(root.path())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("profile"), "{error}");
    }

    /// A Notifications-only plan: the project holds `notifications.yaml`, the run issuer
    /// is an HTTPS name (Notifications verifies tokens against the run's static key
    /// set), and the grant is the Notifications access profile with its scopes.
    #[test]
    fn notifications_plan_and_grant_decode_and_validate() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("notifications.yaml"), "fixture").unwrap();
        write_journeys(
            root.path(),
            json!({"id": "send", "steps": [{
                "id": "list", "product": "notifications", "as": "operator",
                "method": "GET", "path": "/v1/messages",
                "expect": {"status": 200}
            }]}),
        );
        let plan = |issuer: &str, grant: &str| {
            format!(
                "apiVersion: {API_VERSION}\nkind: {KIND}\nissuer: {issuer}\nproducts:\n  - {{product: notifications, project: ., audience: urn:example:notifications}}\npeople:\n  operator:\n    subject: operator\n    client: operations-console\n    grants:\n      notifications: {grant}\njourneyFile: dev-journeys.yaml\n"
            )
        };

        fs::write(
            root.path().join("dev.yaml"),
            plan(
                "https://issuer.example.invalid",
                "{profile: operations, scopes: [\"notifications:operate\"]}",
            ),
        )
        .unwrap();
        let decoded = read_snapshot_fixture_plan(root.path()).unwrap();
        validate_plan(root.path(), &decoded).unwrap();
        assert_eq!(decoded.value.products[0].product, Product::Notifications);
        assert_eq!(Product::Notifications.name(), "notifications");
        assert_eq!(
            decoded.value.people["operator"].grants[&Product::Notifications].profile,
            "operations"
        );

        // Notifications verifies a static key set, so it does not own the run issuer.
        fs::write(
            root.path().join("dev.yaml"),
            plan("run", "{profile: operations, scopes: []}"),
        )
        .unwrap();
        let decoded = read_snapshot_fixture_plan(root.path()).unwrap();
        let refusal = validate_plan(root.path(), &decoded).err().unwrap();
        assert!(format!("{refusal:#}").contains("/issuer"), "{refusal:#}");

        fs::write(
            root.path().join("dev.yaml"),
            plan("https://issuer.example.invalid", "{scopes: []}"),
        )
        .unwrap();
        let error = read_snapshot_fixture_plan(root.path())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("profile"), "{error}");
    }
    #[test]
    fn product_names_keep_document_generation_ids_separate_from_grant_keys() {
        let product = Product::from_name("document-generation").unwrap();
        assert_eq!(product.name(), "document-generation");
        assert_eq!(product.manifest(), "document-generation.yaml");
        assert_eq!(
            serde_json::to_value(product).unwrap(),
            "document-generation"
        );
        assert_eq!(
            product.runtime_api_version(),
            "id.registrystack.org/formats/document-generation/runtime/v1alpha1"
        );
        for name in ["documentgeneration", "documentGeneration", "render"] {
            assert!(Product::from_name(name).is_none());
        }
        let grant = |key: &str| {
            serde_json::from_value::<GrantsDocument>(
                json!({key: {"profile": "issue", "scopes": []}}),
            )
        };
        assert!(grant("documentGeneration").is_ok());
        assert!(grant("document-generation").is_err());
    }

    #[test]
    fn new_products_have_closed_grants_and_discovery_needs_none() {
        for (name, manifest) in [
            ("booking", "booking.yaml"),
            ("documents", "documents.yaml"),
            ("adapter", "project.yaml"),
            ("document-generation", "document-generation.yaml"),
            ("discovery", "origins.yaml"),
        ] {
            let root = tempfile::tempdir().unwrap();
            fs::write(root.path().join(manifest), "fixture").unwrap();
            fs::write(root.path().join("dev-journeys.yaml"), "fixture").unwrap();
            let plan = |people: Value| {
                json!({
                    "apiVersion": API_VERSION,
                    "kind": KIND,
                    "issuer": "https://issuer.example.invalid",
                    "products": [{"product": name, "project": ".", "audience": name}],
                    "people": people,
                    "journeyFile": "dev-journeys.yaml",
                })
            };
            let people = if name == "discovery" {
                json!({})
            } else {
                json!({"operator": {"subject": "operator", "client": "console",
                    "grants": {Product::from_name(name).unwrap().key(): {"profile": "console", "scopes": []}}}})
            };
            let file = root.path().join("dev.yaml");
            fs::write(&file, plan(people).to_string()).unwrap();
            let decoded = read_snapshot_fixture_plan(root.path())
                .unwrap_or_else(|error| panic!("{name}: {error:#}"));
            validate_plan(root.path(), &decoded)
                .unwrap_or_else(|error| panic!("{name}: {error:#}"));
            assert_eq!(decoded.value.products[0].product.name(), name);

            if name != "discovery" {
                fs::write(root.path().join("notifications.yaml"), "fixture").unwrap();
                let mut missing_grant = plan(json!({
                    "operator": {"subject": "operator", "client": "console",
                        "grants": {"notifications": {"profile": "operator", "scopes": []}}}
                }));
                missing_grant["products"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({
                        "product": "notifications", "project": ".", "audience": "notifications"
                    }));
                fs::write(&file, missing_grant.to_string()).unwrap();
                let decoded = read_snapshot_fixture_plan(root.path()).unwrap();
                let error = validate_plan(root.path(), &decoded).unwrap_err();
                assert!(format!("{error:#}").contains(&format!(
                    "The plan must define at least one grant for {name}."
                )));
            }
        }
    }
    #[test]
    fn retired_products_and_grants_are_not_accepted_in_snapshots() {
        assert!(serde_json::from_value::<Product>(json!("coordinator")).is_err());
        assert!(serde_json::from_value::<GrantsDocument>(
            json!({"coordinator": {"profile": "run", "scopes": ["read"]}})
        )
        .is_err());
    }

    #[test]
    fn plan_does_not_accept_authentication_overrides_or_unknown_grants() {
        let root = tempfile::tempdir().unwrap();
        let valid = json!({
            "apiVersion": API_VERSION,
            "kind": KIND,
            "issuer": "https://issuer.example.invalid",
            "products": [{"product": "booking", "project": ".", "audience": "urn:booking"}],
            "people": {"reader": {"subject": "reader", "client": "console",
                "grants": {"booking": {"profile": "reader", "scopes": []}}}},
            "journeyFile": "dev-journeys.yaml",
        });
        for (pointer, field) in [
            ("", "issuerUrl"),
            ("/products/0", "jwksUri"),
            ("/people/reader/grants", "unknown"),
            ("/people/reader/grants/booking", "role"),
        ] {
            let mut invalid = valid.clone();
            invalid.pointer_mut(pointer).unwrap()[field] = json!("unexpected");
            fs::write(root.path().join("dev.yaml"), invalid.to_string()).unwrap();
            let error = read_snapshot_fixture_plan(root.path())
                .err()
                .expect("unknown member refused");
            assert!(
                error.to_string().contains(&format!("{pointer}/{field}")),
                "{error:#}"
            );
        }
    }

    #[test]
    fn grants_snapshot_refuses_email_verified_as_an_unknown_key() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("dev.yaml"),
            format!(
                "apiVersion: {API_VERSION}
kind: {KIND}
issuer: run
products: [{{product: breg, project: ., audience: registry}}]
people:
  operator:
    subject: operator
    client: console
    emailVerified: true
    grants:
      breg: {{profile: operator, scopes: []}}
journeyFile: dev-journeys.yaml
"
            ),
        )
        .unwrap();
        let error = read_snapshot_fixture_plan(root.path())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("config.unknown-key"), "{error}");
        assert!(error.contains("/people/operator/emailVerified"), "{error}");
    }

    fn read_preview_person(value: &str) -> Result<TestPerson> {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("registry.yaml"), "fixture").unwrap();
        fs::write(
            root.path().join("dev.yaml"),
            format!(
                "apiVersion: {API_VERSION}
kind: {KIND}
issuer: run
products: {{breg: {{projects: {{breg: {{path: .}}}}}}}}
audiences: {{breg: urn:test:breg}}
people:
  operator:
    subject: operator
    client: console
    emailVerified: {value}
    roles: [reader]
    claims: {{breg: {{office: central}}}}
journeyFile: dev-journeys.yaml
preview: {{actor: operator, page: /, breg: {{get: [/v1/records]}}}}
"
            ),
        )
        .unwrap();
        let (mut plan, _) = decode_authored_plan(root.path(), &AtomicBool::new(false))?;
        Ok(crate::roles::preview_viewer(
            plan.value.people.remove("operator").unwrap(),
        ))
    }

    #[test]
    fn authored_email_verification_reaches_the_resolved_person() {
        for verified in [true, false] {
            let person = read_preview_person(&verified.to_string()).unwrap();
            assert_eq!(person.email_verified, Some(verified));
        }
    }

    fn assert_email_verified_error(value: &str, code: &str) {
        let error = read_preview_person(value).err().unwrap();
        let report = error.downcast_ref::<Report>().unwrap();
        let [diagnostic] = report.diagnostics() else {
            panic!("expected one diagnostic: {report}");
        };
        assert_eq!(diagnostic.code, code);
        assert_eq!(diagnostic.path, "/people/operator/emailVerified");
    }

    #[test]
    fn email_verified_refuses_a_quoted_boolean() {
        assert_email_verified_error(r#""true""#, "config.expected-boolean");
    }

    #[test]
    fn email_verified_refuses_null() {
        assert_email_verified_error("null", "config.null-value");
    }

    fn email_verified_preview(alias: &str) -> (tempfile::TempDir, Plan) {
        let (root, mut plan) = subject_preview_fixture(json!({
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }));
        plan.people.get_mut(alias).unwrap().email_verified = Some(false);
        (root, plan)
    }

    #[test]
    fn email_verified_requires_a_selected_preview_actor() {
        let (root, plan) = email_verified_preview("observer");
        let refusal = plan.validate(root.path()).unwrap_err();
        assert_eq!(refusal.field, "/people/observer/emailVerified");
        assert!(refusal.reason.contains("preview actor"), "{refusal}");
        assert!(
            refusal.remedy.contains("preview.actors") && refusal.remedy.contains("emailVerified"),
            "{refusal}"
        );
    }

    #[test]
    fn email_verified_refuses_a_plan_without_preview() {
        let (root, mut plan) = email_verified_preview("operator");
        plan.preview = None;
        plan.issuer = "https://issuer.example.invalid".to_owned();
        let refusal = plan.validate(root.path()).unwrap_err();
        assert_eq!(refusal.field, "/people/operator/emailVerified");
        assert!(refusal.remedy.contains("preview.actor"), "{refusal}");
    }

    #[test]
    fn email_verified_refuses_an_esignet_preview_actor() {
        let (root, plan) = email_verified_preview("operator");
        plan.validate(root.path()).unwrap();
        let dev = format!("apiVersion: {API_VERSION}\nkind: {KIND}\npeople: {{operator: {{roles: [operator], emailVerified: false}}}}\n");
        let decoded = AuthoredPlan {
            document: Reader::new("dev.yaml")
                .read(dev.as_bytes(), &Expect::one(&FORMAT))
                .unwrap(),
            value: plan,
            sources: None,
            flows: None,
        };
        let mut preview = crate::preview::BuildPlan::serving(&[], &[]);
        assert!(check_preview_session(&decoded, Some(&preview), None)
            .unwrap()
            .is_none());
        let file = root.path().join("session.yaml");
        let session = "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
signIns:
  citizen:
    identityProvider: {id: 'https://identity.example.test'}
";
        fs::write(&file, session).unwrap();
        preview.authored_session = Some(crate::preview::AuthoredSession {
            file,
            digest: registry_platform_config::sha256_uri(session.as_bytes()),
        });
        let error = check_preview_session(&decoded, Some(&preview), None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("/people/operator/emailVerified"), "{error}");
        assert!(
            error.contains("eSignet") && error.contains("provider"),
            "{error}"
        );
        assert!(error.contains("Remove emailVerified"), "{error}");
    }

    #[test]
    fn registry_posture_is_reserved_for_the_development_issuer() {
        assert!(reserved_claim("registry_posture"));
    }

    #[test]
    fn protocol_and_issuer_owned_claims_are_reserved_and_assurance_claims_are_not() {
        for claim in [
            "act",
            "may_act",
            "nonce",
            "scp",
            "cnf",
            "sid",
            "registry_approver",
            "registry_grant_id",
            "registry_principal",
        ] {
            assert!(reserved_claim(claim), "{claim}");
        }
        for claim in ["acr", "amr", "auth_time", "household_id", "identity"] {
            assert!(!reserved_claim(claim), "{claim}");
        }
    }

    #[test]
    fn casework_context_key_is_refused_with_two_token_replacement() {
        let root = tempfile::tempdir().unwrap();
        let plan = json!({
            "apiVersion": API_VERSION,
            "kind": KIND,
            "issuer": "https://issuer.example.invalid",
            "products": [
                {"product": "breg", "project": ".", "audience": "urn:example:registry"},
                {"product": "casework", "project": ".", "audience": "urn:example:review"}
            ],
            "people": {
                "reviewer": {
                    "subject": "reviewer",
                    "client": "console",
                    "caseworkContext": true,
                    "grants": {
                        "breg": {"profile": "reviewer", "scopes": ["registry:read"]},
                        "casework": {"profile": "staff", "scopes": ["casework:staff"]}
                    }
                },
                "context-status": {
                    "subject": "context-status",
                    "client": "context-status",
                    "grants": {
                        "breg": {"profile": "review-status", "scopes": ["registry:review-status"]}
                    }
                }
            },
            "bindings": {
                "caseworkContextProvider": {
                    "id": "registry",
                    "identity": "context-status",
                    "action": "correct-status"
                }
            },
            "journeyFile": "dev-journeys.yaml",
        });
        fs::write(root.path().join("dev.yaml"), plan.to_string()).unwrap();
        let error = read_snapshot_fixture_plan(root.path())
            .err()
            .expect("caseworkContext must be refused as a removed key");
        let text = format!("{error:#}");
        assert!(
            text.contains("config.removed-key") && text.contains("caseworkContext"),
            "expected removed-key refusal naming caseworkContext and replacement, got: {text}"
        );
    }
}

#[cfg(test)]
mod preview_tests {
    #[test]
    fn preview_paths_admit_only_bounded_literal_segments_and_record_ids() {
        assert!(super::super::preview::valid_path(
            "/v1/records/licences/{recordId}",
            true
        ));
        for id in ["{recordId}", "{record_id}", "{taskId}", "{requestId}"] {
            let path = format!("/v1/records/applications/{id}/revisions/{{revision}}");
            assert!(super::super::preview::valid_path(&path, true), "{path}");
        }
        assert!(super::super::preview::valid_path("/check.html", false));
        for path in [
            "//elsewhere",
            "/../../etc",
            "/v1//records",
            "/v1/%2e%2e",
            "/v1/records?accessProfile=admin",
            "/v1/records/{anything}",
            "/v1/records/{recordId}/{recordId}",
            "/v1/records/{recordId}/{record_id}",
            "/v1/review-tasks/{record_id}/{taskId}",
            "/v1/runs/{runId}/revisions/{revision}",
            "/v1/records/{recordId}/revisions/{revision}/{revision}",
            "/v1/records/#fragment",
        ] {
            assert!(!super::super::preview::valid_path(path, true), "{path}");
        }
        assert!(!super::super::preview::valid_path(
            "/v1/records/{recordId}",
            false
        ));
    }
}
