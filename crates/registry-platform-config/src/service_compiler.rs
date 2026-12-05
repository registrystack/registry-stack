// SPDX-License-Identifier: Apache-2.0

//! Offline inventory and development-plan projection for authored services.

#[cfg(feature = "schema")]
use crate::service_roles::ServiceRole;
pub use crate::service_roles::{API_VERSION as SERVICE_API_VERSION, FORMAT as SERVICE_FORMAT};
use crate::{
    identity_facts::ActorKind,
    service_roles::{roles_from_document, ServiceRoles},
    AuthoredExpressions,
};
use registry_platform_yaml::{
    ApiVersion, BoundedU32, Decoded, Diagnostic, Digest, Document, EnvelopeRule, Expect,
    ExternalId, FormatSpec, LocalId, Reader, Report, Severity, Source, UniqueList, Url,
    MAXIMUM_DOCUMENT_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Version of the JSON returned by `rstack service plan`.
pub const SERVICE_PLAN_VERSION: &str = "v1alpha1";

/// The timeout of a function that declares no `limits`.
pub const DEFAULT_FUNCTION_TIMEOUT_SECONDS: u32 = 10;

/// The longest timeout a function with a page caller may declare.
pub const MAXIMUM_PAGE_FUNCTION_TIMEOUT_SECONDS: u32 = 60;

const DEV_FORMAT: FormatSpec = FormatSpec {
    kind: "RStackDev",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/rstack/dev/v1alpha1",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

// Client fields reserved by generate-service.ts that can be derived from a LocalId.
const RESERVED_CLIENT_MEMBERS: &[&str] = &[
    "casework",
    "constructor",
    "coordinator",
    "documents",
    "evidence",
    "hasOwnProperty",
    "isPrototypeOf",
    "messaging",
    "oid4vci",
    "propertyIsEnumerable",
    "scheduling",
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
    /// Path to the Session configuration, relative to this service file.
    session: Option<PathBuf>,
    /// Service role declarations shared with the identity deployment checker.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "roles_schema"))]
    roles: Option<Value>,
}

/// One service function: the products it reaches, who may call it, and what it holds.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct FunctionDeclaration {
    /// Service product IDs from this file that the function reaches as the person who called it. Declaring a product never widens what that person may do. Omit when the function reaches no product as the person.
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1)))]
    products: Option<UniqueList<LocalId>>,
    /// Who may invoke the function. Omitted, any signed-in person may call it from a page of this service. A function with a `principal` must declare its callers.
    #[cfg_attr(feature = "schema", schemars(extend("default" = {"page": {}})))]
    callers: Option<FunctionCallers>,
    /// The function's own service identity and the products it reaches under it. Omit when the function acts only as the person who called it.
    principal: Option<PrincipalDeclaration>,
    /// Names of the secrets this function receives. The deployment supplies their values, and the function receives no other secret. Omit when it needs none.
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1)))]
    secrets: Option<UniqueList<LocalId>>,
    /// Bounds on one call. Omit for a 10-second timeout.
    #[cfg_attr(
        feature = "schema",
        schemars(extend("default" = {"timeoutSeconds": DEFAULT_FUNCTION_TIMEOUT_SECONDS}))
    )]
    limits: Option<FunctionLimits>,
}

/// Who may invoke a function. Declare at least one caller.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(extend("minProperties" = 1))
)]
struct FunctionCallers {
    /// A signed-in person on a page of this service.
    page: Option<PageCallers>,
    /// A machine client acting under one of the listed service roles. Under `rstack dev`, Coordinator calls a function that declares a machine caller.
    machine: Option<MachineCallers>,
    /// A signed webhook, verified against its scheme before the function runs. `rstack dev` does not serve webhook callers yet.
    webhook: Option<WebhookCallers>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct PageCallers {
    /// Human roles from this file whose people may call the function. Omit to admit any signed-in person of this service.
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1)))]
    roles: Option<UniqueList<LocalId>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct MachineCallers {
    /// Service roles from this file whose machine clients may call the function.
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1)))]
    roles: UniqueList<LocalId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct WebhookCallers {
    /// How the webhook's signature is verified.
    scheme: WebhookScheme,
}

/// A webhook signature scheme.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WebhookScheme {
    /// Standard Webhooks version 1.
    StandardWebhooks,
    /// HMAC-SHA1 over the URL and the form fields.
    HmacSha1UrlForm,
    /// HMAC-SHA256 over the body.
    HmacSha256Body,
    /// A secret token in the path.
    PathToken,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct PrincipalDeclaration {
    /// A service role from this file. Each product admits it under that role's access profile, which bounds what the function can do as its principal.
    role: LocalId,
    /// Service product IDs from this file that the function reaches as its principal. The role needs an access profile for each product's kind.
    #[cfg_attr(feature = "schema", schemars(extend("minItems" = 1)))]
    products: UniqueList<LocalId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct FunctionLimits {
    /// Seconds one call may run, from 1 to 900. A function with a page caller may run at most 60.
    timeout_seconds: BoundedU32<1, 900>,
}

/// A function declaration resolved against its service's products and roles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceFunction {
    /// Service product IDs the function reaches as the person who called it.
    pub products: Vec<LocalId>,
    /// Who may call it from a page, or `None` when it has no page caller.
    pub page: Option<PageAccess>,
    /// Service roles of its machine callers; empty when it has none.
    pub machine_roles: Vec<LocalId>,
    /// The scheme of its webhook caller, if it has one.
    pub webhook: Option<WebhookScheme>,
    /// The function's own service identity, if it has one.
    pub principal: Option<FunctionPrincipal>,
    /// Names of the secrets it receives.
    pub secrets: Vec<LocalId>,
    /// Seconds one call may run.
    pub timeout_seconds: u32,
}

/// Which signed-in people may call a function from a page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageAccess {
    /// Any signed-in person of the service.
    AnyRole,
    /// People holding one of these human roles.
    Roles(Vec<LocalId>),
}

/// A function's own service identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionPrincipal {
    pub role: LocalId,
    pub products: Vec<LocalId>,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(extend("minProperties" = 1)))]
struct ProductReferences {
    adapter: Option<ProjectReference>,
    breg: Option<NamedProjects>,
    casework: Option<ProjectReference>,
    coordinator: Option<NamedProjects>,
    discovery: Option<ProjectReference>,
    documents: Option<ProjectReference>,
    evidence: Option<NamedProjects>,
    messaging: Option<ProjectReference>,
    render: Option<ProjectReference>,
    scheduling: Option<ProjectReference>,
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
fn local_index<T: schemars::JsonSchema>(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<LocalId>(),
        "additionalProperties": generator.subschema_for::<T>(),
    })
}

#[derive(Serialize)]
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
    dyn Fn(&Document, &[Product]) -> Result<Option<ReviewWiring>, Report> + 'a;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServicePlan {
    pub file: PathBuf,
    pub workspace_root: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<ManifestReference>,
    pub products: Vec<Product>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_wiring: Option<ReviewWiring>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui: Option<UiReference>,
    pub functions: BTreeMap<LocalId, PathBuf>,
    /// Each function's declaration, resolved against this service.
    #[serde(skip)]
    pub function_declarations: BTreeMap<LocalId, ServiceFunction>,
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
}

impl ServicePlan {
    /// The service file as read, for diagnostics located in it.
    pub fn document(&self) -> &Document {
        &self.document
    }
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

pub fn plan(file: &Path, options: Options<'_>) -> Result<ServicePlan, Report> {
    let ServiceDocument {
        file,
        workspace,
        decoded,
        roles,
    } = read_service(file, options.workspace_root)?;
    let directory = file
        .parent()
        .expect("a readable service file has a directory");
    let doc = &decoded.document;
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
        .map(|mut ui| {
            ui.project = resolve(doc, directory, &workspace, &ui.project, "/ui/project", true)?;
            ui.output = build_path(&ui.project, &ui.output)
                .ok_or_else(|| path_error(doc, "/ui/output", "directory inside the UI project"))?;
            Ok::<_, Report>(ui)
        })
        .transpose()?;
    let mut functions = BTreeMap::new();
    for id in input.functions.keys() {
        let entry = Path::new("functions").join(id.as_str()).join("index.ts");
        let entry = resolve(
            doc,
            directory,
            &workspace,
            &entry,
            &format!("/functions/{}", id.as_str()),
            false,
        )?;
        functions.insert(id.clone(), entry);
    }
    let function_declarations = resolve_functions(doc, input.functions, &products, &roles)?;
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
    let (review_wiring, dev_root, dev_plan) = match options.dev_config {
        Some(path) => {
            let path = path.canonicalize().map_err(|_| unreadable(path))?;
            let root = path.parent().ok_or_else(|| unreadable(&path))?;
            let settings = Reader::new(path.display().to_string())
                .with_hook(&mut AuthoredExpressions)
                .read(&read(&path)?, &Expect::one(&DEV_FORMAT))?;
            let (review, projection) = if settings.span_of("/products").is_none() {
                let review = inspect_dev_review(&settings, doc, &products, options.inspect_review)?;
                let projection = project_dev(root, &settings, &products, doc, review.as_ref())?;
                (review, projection)
            } else if products.is_empty() {
                let entries = dev_inventory(root, &settings)?;
                (
                    None,
                    project_dev(root, &settings, &entries, &settings, None)?,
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
                .flatten(),
            None,
            None,
        ),
    };
    Ok(ServicePlan {
        file,
        workspace_root: workspace,
        service,
        products,
        review_wiring,
        ui,
        functions,
        function_declarations,
        session,
        roles,
        client_arguments,
        dev_root,
        dev_plan,
        document: decoded.document,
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
        let pointer = format!("{}{member}", self.function);
        self.found.push(self.doc.diagnostic_at_value(
            Severity::Error,
            code,
            &pointer,
            message,
            next,
        ));
    }

    /// A list member's items. An empty list is refused: omit an optional
    /// member instead.
    fn list(
        &mut self,
        member: &str,
        items: Option<UniqueList<LocalId>>,
        next: &str,
    ) -> Option<Vec<LocalId>> {
        let items = items.map(UniqueList::into_vec);
        if items.as_ref().is_some_and(Vec::is_empty) {
            self.add(
                member,
                "rstack.service.function-empty-list",
                "This list is empty.",
                next,
            );
        }
        items
    }

    fn product(
        &mut self,
        member: &str,
        name: &LocalId,
        products: &[Product],
    ) -> Option<&'static str> {
        let kind = products
            .iter()
            .find(|product| product.id == *name)
            .map(|product| product.product);
        if kind.is_none() {
            self.add(
                member,
                "rstack.service.function-product",
                "The function names a product this service does not declare.",
                "Use a product ID from products in service.yaml.",
            );
        }
        kind
    }

    fn role(
        &mut self,
        member: &str,
        name: &LocalId,
        roles: &ServiceRoles,
        kind: ActorKind,
        wrong_kind: &str,
    ) {
        match roles.get(name.as_str()) {
            None => self.add(
                member,
                "rstack.service.function-role",
                "The function names a role this service does not declare.",
                "Use a role from roles in service.yaml.",
            ),
            Some(role) if role.actor_kind != kind => self.add(
                member,
                "rstack.service.function-role",
                wrong_kind,
                &format!("Use a role whose actorKind is {}.", kind.as_str()),
            ),
            Some(_) => {}
        }
    }
}

/// Resolve each function's products and roles and check its members. Every
/// finding in the functions section is reported in one run.
fn resolve_functions(
    doc: &Document,
    declarations: BTreeMap<LocalId, FunctionDeclaration>,
    products: &[Product],
    roles: &ServiceRoles,
) -> Result<BTreeMap<LocalId, ServiceFunction>, Report> {
    let mut findings = FunctionFindings {
        doc,
        function: String::new(),
        found: Vec::new(),
    };
    let mut resolved = BTreeMap::new();
    for (id, declaration) in declarations {
        findings.function = format!("/functions/{}", id.as_str());
        let function_products = findings
            .list(
                "/products",
                declaration.products,
                "List the products the function reaches as the person, or remove products.",
            )
            .unwrap_or_default();
        let secrets = findings
            .list(
                "/secrets",
                declaration.secrets,
                "List the secret names the function receives, or remove secrets.",
            )
            .unwrap_or_default();
        let explicit_callers = declaration.callers.is_some();
        let (page, machine_roles, webhook) = match declaration.callers {
            None => (Some(PageAccess::AnyRole), Vec::new(), None),
            Some(callers) => {
                if callers.page.is_none() && callers.machine.is_none() && callers.webhook.is_none()
                {
                    findings.add(
                        "/callers",
                        "rstack.service.function-callers",
                        "The function declares no caller.",
                        "Declare page, machine or webhook under callers, or remove callers to let any signed-in person call it from a page.",
                    );
                }
                let page = callers.page.map(|page| {
                    match findings.list(
                        "/callers/page/roles",
                        page.roles,
                        "List the human roles that may call the function, or remove roles to admit any signed-in person.",
                    ) {
                        Some(roles) => PageAccess::Roles(roles),
                        None => PageAccess::AnyRole,
                    }
                });
                let machine = callers.machine.and_then(|machine| {
                    findings.list(
                        "/callers/machine/roles",
                        Some(machine.roles),
                        "List the service roles whose machine clients may call the function.",
                    )
                });
                (
                    page,
                    machine.unwrap_or_default(),
                    callers.webhook.map(|webhook| webhook.scheme),
                )
            }
        };
        let principal = declaration.principal.map(|principal| FunctionPrincipal {
            role: principal.role,
            products: findings
                .list(
                    "/principal/products",
                    Some(principal.products),
                    "List the products the function reaches as its principal.",
                )
                .unwrap_or_default(),
        });
        if principal.is_some() && !explicit_callers {
            findings.add(
                "/principal",
                "rstack.service.function-principal",
                "A function that acts as its own service principal must declare who may call it.",
                "Declare callers for this function. Without callers, any signed-in person could call it from a page.",
            );
        }
        let timeout_seconds = declaration
            .limits
            .map_or(DEFAULT_FUNCTION_TIMEOUT_SECONDS, |limits| {
                limits.timeout_seconds.get()
            });
        if page.is_some() && timeout_seconds > MAXIMUM_PAGE_FUNCTION_TIMEOUT_SECONDS {
            findings.add(
                "/limits/timeoutSeconds",
                "rstack.service.function-timeout",
                "A function with a page caller may run at most 60 seconds.",
                "Lower timeoutSeconds to 60 or less, or remove the page caller.",
            );
        }

        for (index, name) in function_products.iter().enumerate() {
            findings.product(&format!("/products/{index}"), name, products);
        }
        if let Some(PageAccess::Roles(names)) = &page {
            for (index, name) in names.iter().enumerate() {
                findings.role(
                    &format!("/callers/page/roles/{index}"),
                    name,
                    roles,
                    ActorKind::Human,
                    "A page caller's role must be a human role.",
                );
            }
        }
        for (index, name) in machine_roles.iter().enumerate() {
            findings.role(
                &format!("/callers/machine/roles/{index}"),
                name,
                roles,
                ActorKind::Service,
                "A machine caller's role must be a service role.",
            );
        }
        if let Some(principal) = &principal {
            findings.role(
                "/principal/role",
                &principal.role,
                roles,
                ActorKind::Service,
                "A function principal's role must be a service role.",
            );
            let role = roles
                .get(principal.role.as_str())
                .filter(|role| role.actor_kind == ActorKind::Service);
            for (index, name) in principal.products.iter().enumerate() {
                let member = format!("/principal/products/{index}");
                let kind = findings.product(&member, name, products);
                if let Some((kind, role)) = kind.zip(role) {
                    if !role.access_profiles.contains_key(kind) {
                        findings.add(
                            &member,
                            "rstack.service.function-principal",
                            "The principal's role has no access profile for this product.",
                            "Give the role an access profile for this product's kind under accessProfiles, or remove the product.",
                        );
                    }
                }
            }
        }
        resolved.insert(
            id,
            ServiceFunction {
                products: function_products,
                page,
                machine_roles,
                webhook,
                principal,
                secrets,
                timeout_seconds,
            },
        );
    }
    if findings.found.is_empty() {
        Ok(resolved)
    } else {
        Err(doc.report_with(findings.found))
    }
}

struct ServiceDocument {
    file: PathBuf,
    workspace: PathBuf,
    decoded: Decoded<ServiceFile>,
    roles: ServiceRoles,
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
    let reader = || Reader::new(file.display().to_string());
    let decoded = reader()
        .with_hook(&mut AuthoredExpressions)
        .decode::<ServiceFile>(&bytes, &Expect::one(&SERVICE_FORMAT))
        .map_err(|report| {
            // The retired list of function IDs is named with the mapping
            // that replaces it.
            let Ok(document) = reader()
                .with_hook(&mut AuthoredExpressions)
                .read(&bytes, &Expect::one(&SERVICE_FORMAT))
            else {
                return report;
            };
            if !document
                .to_json_value()
                .pointer("/functions")
                .is_some_and(Value::is_array)
            {
                return report;
            }
            problem(
                &document,
                "rstack.service.functions-list",
                "/functions",
                "Functions are a mapping of function IDs to their declarations, not a list.",
                "Write each function ID as a key with its declaration, such as functions: {renew: {products: [licences]}}. List the products it reaches as the person who calls it. Without callers, any signed-in person may call it from a page.",
            )
        })?;
    let roles = if decoded.value.roles.is_some() {
        roles_from_document(&decoded.document)?
    } else {
        ServiceRoles::new()
    };
    Ok(ServiceDocument {
        file,
        workspace,
        decoded,
        roles,
    })
}

/// The one product inventory of a development directory: the `products` of
/// its `dev.yaml`, or else those of a sibling `service.yaml`. Returns the
/// document that declares the inventory and its entries.
fn development_inventory(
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
            "Declare the native products to start under products in dev.yaml.",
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
            "Write each product as products.<kind>.projects.<member>.path for breg, coordinator and evidence, or products.<kind>.path for every other kind, and move its audience to audiences.<member>.",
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
    project_dev(root, settings, &entries, &inventory, review.as_ref())
}

fn inspect_dev_review(
    settings: &Document,
    inventory: &Document,
    entries: &[Product],
    inspect_review: Option<&ReviewInspector<'_>>,
) -> Result<Option<ReviewWiring>, Report> {
    match inspect_review {
        Some(inspect)
            if settings.span_of("/products").is_none() && needs_review_wiring(settings) =>
        {
            inspect(inventory, entries)
        }
        _ => Ok(None),
    }
}

const REVIEW_AUTHORITY: &str = "/bindings/bregReviewAuthority";
const CONTEXT_PROVIDER: &str = "/bindings/caseworkContextProvider";

fn needs_review_wiring(settings: &Document) -> bool {
    [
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

fn products(
    references: ProductReferences,
    doc: &Document,
    directory: &Path,
    workspace: &Path,
) -> Result<Vec<Product>, Report> {
    let mut entries = Vec::new();
    let mut members = BTreeSet::new();
    for (kind, manifest, named) in [
        ("breg", "registry.yaml", references.breg),
        ("coordinator", "workflow.yaml", references.coordinator),
        ("evidence", "evidence.yaml", references.evidence),
    ] {
        if let Some(named) = named {
            let pointer = format!("/products/{kind}/projects");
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
                let member = (kind == "breg")
                    .then(|| breg_member(&id, doc, &pointer, &mut members))
                    .transpose()?;
                let source = format!("{pointer}/path");
                let project = product_path(
                    doc,
                    directory,
                    workspace,
                    &reference.path,
                    &source,
                    manifest,
                )?;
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
        ("casework", "casework.yaml", references.casework),
        ("discovery", "origins.yaml", references.discovery),
        ("documents", "documents.yaml", references.documents),
        ("messaging", "messaging.yaml", references.messaging),
        ("render", "render.yaml", references.render),
        ("scheduling", "scheduling.yaml", references.scheduling),
    ] {
        if let Some(reference) = reference {
            let source = format!("/products/{kind}/path");
            let project = product_path(
                doc,
                directory,
                workspace,
                &reference.path,
                &source,
                manifest,
            )?;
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
    }
    Ok(entries)
}

fn breg_member(
    id: &LocalId,
    doc: &Document,
    pointer: &str,
    members: &mut BTreeSet<String>,
) -> Result<String, Report> {
    let mut parts = id.as_str().split('-');
    let mut member = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let mut chars = part.chars();
        if let Some(letter) = chars.next() {
            member.push(letter.to_ascii_uppercase());
            member.push_str(chars.as_str());
        }
    }
    if RESERVED_CLIENT_MEMBERS.contains(&member.as_str()) {
        return Err(problem(
            doc,
            "rstack.service.client-member",
            pointer,
            "This BReg project name produces a reserved TypeScript client member.",
            "Choose a different project name.",
        ));
    }
    if !members.insert(member.clone()) {
        return Err(problem(
            doc,
            "rstack.service.client-member",
            pointer,
            "Two BReg project names produce the same client member.",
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
        if let Some(member) = &product.member {
            arguments.push("--register".into());
            arguments.push(format!("{member}={}", product.project.display()));
        }
    }
    if products.iter().any(|product| product.product == "casework") {
        arguments.extend(["--products".into(), "casework".into()]);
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
    review: Option<&ReviewWiring>,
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
    let mut audiences = doc.decode_at::<BTreeMap<LocalId, ExternalId>>("/audiences")?;
    let mut kinds = BTreeSet::new();
    let mut native_products = Vec::new();
    let mut sources = Vec::new();
    for product in products {
        if !kinds.insert(product.product) {
            return Err(problem(
                inventory,
                "rstack.service.dev-product",
                &product.source,
                "The development runner accepts one project per product kind.",
                "Use one project of each product kind in this development plan.",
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
        native_products
            .push(json!({"product": product.product, "project": project, "audience": audience}));
        sources.push(ProductSource {
            project: product.source.clone(),
            audience: format!("/audiences/{}", product.id.as_str()),
        });
    }
    if let Some((extra, _)) = audiences.first_key_value() {
        return Err(problem(
            doc,
            "rstack.service.dev-audience",
            &format!("/audiences/{}", extra.as_str()),
            "A development audience names an unknown product.",
            "Remove the audience or add its product to the inventory.",
        ));
    }
    let mut dev = doc.to_json_value();
    let automatic_review = connect_review(doc, &mut dev, review)?;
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
    })
}

fn connect_review(
    settings: &Document,
    dev: &mut Value,
    review: Option<&ReviewWiring>,
) -> Result<bool, Report> {
    const DEPLOYMENT_REF: &str = "/bindings/caseworkContextProvider/deploymentRef";
    if settings.span_of(DEPLOYMENT_REF).is_some() {
        return Err(problem(
            settings,
            "rstack.service.review-binding",
            DEPLOYMENT_REF,
            "The provider's deployment binding key is declared in the Casework project.",
            "Remove deploymentRef from dev.yaml.",
        ));
    }
    if !needs_review_wiring(settings) {
        return Ok(false);
    }
    let refusal = |pointer, message, next| {
        problem(
            settings,
            "rstack.service.review-binding",
            pointer,
            message,
            next,
        )
    };
    let review = review.ok_or_else(|| {
        refusal(
        "/bindings",
        "The abbreviated review bindings require one exact authored review pair in service.yaml.",
        "Resolve the service review wiring or supply the complete explicit bindings.",
    )
    })?;
    const EXTERNAL_JWKS: &str = "/externalJwksUri";
    if settings.span_of(EXTERNAL_JWKS).is_some() {
        return Err(refusal(
            EXTERNAL_JWKS,
            "The abbreviated review bindings need the run's own key set, so they cannot use externalJwksUri.",
            "Remove externalJwksUri and use a runner-managed issuer, or supply the complete explicit bindings.",
        ));
    }
    for (binding, field, expected) in [
        (REVIEW_AUTHORITY, "id", &review.authority),
        (CONTEXT_PROVIDER, "id", &review.context_provider),
        (CONTEXT_PROVIDER, "action", &review.action),
    ] {
        let value = dev.pointer_mut(binding).and_then(Value::as_object_mut).ok_or_else(|| {
            refusal(
                "/bindings",
                "The local review connector requires both machine bindings.",
                "Supply bregReviewAuthority and caseworkContextProvider with their local identities.",
            )
        })?;
        if let Some(authored) = value.get(field) {
            if authored.as_str() != Some(expected.as_str()) {
                return Err(refusal(
                    &format!("{binding}/{field}"),
                    "This explicit binding value conflicts with the authored review pair.",
                    "Remove this value to use the service review wiring, or supply complete explicit bindings.",
                ));
            }
        } else {
            value.insert(field.into(), json!(expected));
        }
    }
    const PRODUCER: &str = "/bindings/bregReviewAuthority/producer";
    let Some(admitted_issuer) = dev
        .pointer(PRODUCER)
        .and_then(Value::as_str)
        .and_then(|producer| LocalId::new(producer).ok())
        .and_then(|producer| review.admitted_producer_issuers.get(&producer))
    else {
        return Err(refusal(
            if settings.span_of(PRODUCER).is_some() {
                PRODUCER
            } else {
                REVIEW_AUTHORITY
            },
            "The local producer must be trusted for the authored policy and source namespace.",
            "Set producer to an existing trustedProducers entry that admits this policy and source.",
        ));
    };
    for binding in [REVIEW_AUTHORITY, "/bindings/coordinatorReviewProducer"] {
        let guard = format!("{binding}/runIssuerBinding");
        if dev.pointer(&guard).is_some_and(Value::is_object)
            && dev
                .pointer(&format!("{binding}/producer"))
                .and_then(Value::as_str)
                .is_some_and(|producer| {
                    review
                        .strict_policy_producers
                        .iter()
                        .any(|id| id.as_str() == producer)
                })
        {
            return Err(refusal(
                &guard,
                "This run issuer binding would change the digest of the Casework policy pinned by the BReg Action.",
                "Use a fixed issuer without rewriting the pinned policy's producers, or select the policy by ID alone in the BReg Action.",
            ));
        }
    }
    const BREG_RUN_GUARD: &str = "/bindings/bregReviewAuthority/runIssuerBinding";
    match dev["issuer"].as_str() {
        Some("run") if !dev.pointer(BREG_RUN_GUARD).is_some_and(Value::is_object) => {
            return Err(refusal(
                if settings.span_of(BREG_RUN_GUARD).is_some() {
                    BREG_RUN_GUARD
                } else {
                    REVIEW_AUTHORITY
                },
                "The selected BReg review producer needs its own runIssuerBinding to accept tokens from the run issuer.",
                "Supply the exact run issuer guards on bregReviewAuthority, or use the fixed issuer of the selected Casework producer.",
            ));
        }
        Some("run") => {}
        Some(issuer) if issuer != admitted_issuer.as_str() => {
            return Err(refusal(
                "/issuer",
                "The fixed development issuer must match the selected Casework producer's issuer.",
                "Set issuer to the issuer pinned by the selected trustedProducers entry.",
            ));
        }
        _ => {}
    }
    if review.deployment_ref.as_str() != review.context_provider.as_str() {
        dev.pointer_mut(CONTEXT_PROVIDER)
            .and_then(Value::as_object_mut)
            .expect("the connector checked the mapping")
            .insert("deploymentRef".into(), json!(review.deployment_ref));
    }
    Ok(true)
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

#[cfg(test)]
mod tests;
