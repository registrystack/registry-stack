// SPDX-License-Identifier: Apache-2.0

#[cfg(feature = "schema")]
use registry_platform_config::service_roles::ServiceRole;
pub use registry_platform_config::service_roles::API_VERSION as SERVICE_API_VERSION;
use registry_platform_config::{
    service_roles::{roles_from_document, ServiceRoles, KIND},
    AuthoredExpressions,
};
use registry_platform_yaml::{
    ApiVersion, Decoded, Diagnostic, Document, EnvelopeRule, Expect, ExternalId, FormatSpec,
    LocalId, Reader, Report, Source, UniqueList, MAXIMUM_DOCUMENT_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Version of the JSON returned by `rstack service plan`.
pub const SERVICE_PLAN_VERSION: &str = "v1alpha1";

pub const SERVICE_FORMAT: FormatSpec = FormatSpec {
    kind: KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(SERVICE_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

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
    /// Function IDs. A function named `renew` points to `functions/renew/index.ts`.
    #[serde(default)]
    functions: UniqueList<LocalId>,
    /// Path to the Session configuration, relative to this service file.
    session: Option<PathBuf>,
    /// Service role declarations shared with the identity deployment checker.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "roles_schema"))]
    roles: Option<Value>,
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
    breg: Option<NamedProjects>,
    casework: Option<ProjectReference>,
    coordinator: Option<NamedProjects>,
    evidence: Option<NamedProjects>,
    messaging: Option<ProjectReference>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct NamedProjects {
    /// Projects keyed by service product ID. BReg IDs form the generated client member names.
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
    /// Directory containing the product's native project file, relative to this service file.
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
    let mut schema = schemars::schema_for!(ServiceFile);
    schema.insert(
        "anyOf".to_owned(),
        json!([
            {"required": ["products"]},
            {"required": ["roles"]}
        ]),
    );
    schema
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServicePlan {
    pub file: PathBuf,
    pub workspace_root: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<ManifestReference>,
    pub products: Vec<Product>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui: Option<UiReference>,
    pub functions: BTreeMap<LocalId, PathBuf>,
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
}

#[derive(Default)]
pub struct Options<'a> {
    pub workspace_root: Option<&'a Path>,
    pub dev_config: Option<&'a Path>,
    pub checked_routes: Option<&'a Path>,
    pub route_selections: &'a [String],
    pub for_client: bool,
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
    for (index, id) in input.functions.into_vec().into_iter().enumerate() {
        let entry = Path::new("functions").join(id.as_str()).join("index.ts");
        let entry = resolve(
            doc,
            directory,
            &workspace,
            &entry,
            &format!("/functions/{index}"),
            false,
        )?;
        functions.insert(id, entry);
    }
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
    } else if session.is_some() && options.checked_routes.is_none() {
        if options.for_client {
            return Err(problem(
                doc,
                "rstack.service.checked-routes",
                "/session",
                "This service needs checked Session routes to generate its client.",
                "Pass --session-routes with the file emitted by the Session gateway checker.",
            ));
        }
        None
    } else {
        Some(client_arguments(
            &products,
            options.checked_routes,
            options.route_selections,
        )?)
    };
    let (dev_root, dev_plan) = match options.dev_config {
        Some(path) => {
            let path = path.canonicalize().map_err(|_| unreadable(path))?;
            let root = path.parent().ok_or_else(|| unreadable(&path))?;
            let settings = Reader::new(path.display().to_string())
                .with_hook(&mut AuthoredExpressions)
                .read(&read(&path)?, &Expect::one(&DEV_FORMAT))?;
            let projection = project_dev(root, &settings, &products, doc)?;
            (Some(root.to_owned()), Some(projection.native))
        }
        None => (None, None),
    };
    Ok(ServicePlan {
        file,
        workspace_root: workspace,
        service,
        products,
        ui,
        functions,
        session,
        roles,
        client_arguments,
        dev_root,
        dev_plan,
    })
}

struct ServiceDocument {
    file: PathBuf,
    workspace: PathBuf,
    decoded: Decoded<ServiceFile>,
    roles: ServiceRoles,
}

fn read_service(file: &Path, workspace: Option<&Path>) -> Result<ServiceDocument, Report> {
    let file = file.canonicalize().map_err(|_| unreadable(file))?;
    let directory = file.parent().ok_or_else(|| unreadable(&file))?;
    let workspace = match workspace {
        Some(root) => root.canonicalize().map_err(|_| unreadable(root))?,
        None => directory.to_owned(),
    };
    if !file.starts_with(&workspace) || !workspace.is_dir() {
        return Err(unreadable(&file));
    }
    let decoded = Reader::new(file.display().to_string())
        .with_hook(&mut AuthoredExpressions)
        .decode::<ServiceFile>(&read(&file)?, &Expect::one(&SERVICE_FORMAT))?;
    let roles = if decoded.value.roles.is_some() {
        roles_from_document(&decoded.document)?
    } else {
        ServiceRoles::new()
    };
    if decoded.value.products.is_none() && roles.is_empty() {
        return Err(problem(
            &decoded.document,
            "rstack.service.projects",
            "/products",
            "The service needs a product project or a role declaration.",
            "Declare products or roles in service.yaml.",
        ));
    }
    Ok(ServiceDocument {
        file,
        workspace,
        decoded,
        roles,
    })
}

fn development_inventory(root: &Path) -> Result<(Document, Vec<Product>), Report> {
    let ServiceDocument {
        file,
        workspace,
        decoded,
        ..
    } = read_service(&root.join("service.yaml"), Some(root))?;
    let directory = file
        .parent()
        .expect("a readable service file has a directory");
    let references = decoded.value.products.ok_or_else(|| {
        problem(
            &decoded.document,
            "rstack.service.projects",
            "/products",
            "The development plan needs product projects.",
            "Declare the native products to start in service.yaml.",
        )
    })?;
    let entries = products(references, &decoded.document, directory, &workspace)?;
    Ok((decoded.document, entries))
}

/// The native component kinds the launcher needs to select a development host.
pub fn development_product_kinds(root: &Path) -> Result<Vec<&'static str>, Report> {
    let (_, entries) = development_inventory(root)?;
    Ok(entries.into_iter().map(|entry| entry.product).collect())
}

/// Apply the service beside dev.yaml while leaving native dev validation to its runner.
pub fn development_plan(root: &Path, settings: &Document) -> Result<DevelopmentPlan, Report> {
    let (service, entries) = development_inventory(root)?;
    project_dev(root, settings, &entries, &service)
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
        ("casework", "casework.yaml", references.casework),
        ("messaging", "messaging.yaml", references.messaging),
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
}

pub struct DevelopmentSources {
    service: Document,
    products: Vec<ProductSource>,
}

struct ProductSource {
    project: String,
    audience: String,
}

impl DevelopmentSources {
    /// Locate a native plan field in one of the two authored documents.
    pub fn locate<'a>(&'a self, settings: &'a Document, path: &'a str) -> (&'a Document, &'a str) {
        if path == "/products" {
            return (&self.service, path);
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
                    (&self.service, &source.project)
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
    service: &Document,
) -> Result<DevelopmentPlan, Report> {
    if products.is_empty() {
        return Err(problem(
            service,
            "rstack.service.projects",
            "/products",
            "The development plan needs product projects.",
            "Declare the native products to start in service.yaml.",
        ));
    }
    if doc.span_of("/products").is_some() {
        return Err(problem(
            doc,
            "rstack.service.dev-products",
            "/products",
            "The service file supplies the development products.",
            "Remove products from the development settings and give each service product an audience.",
        ));
    }
    let mut audiences = doc.decode_at::<BTreeMap<LocalId, ExternalId>>("/audiences")?;
    let mut kinds = BTreeSet::new();
    let mut native_products = Vec::new();
    let mut sources = Vec::new();
    for product in products {
        if !kinds.insert(product.product) {
            return Err(problem(
                service,
                "rstack.service.dev-product",
                &product.source,
                "The development runner accepts one project per product kind.",
                "Use one project of each product kind in this development plan.",
            ));
        }
        let relative = product.project.strip_prefix(root).map_err(|_| {
            problem(
                service,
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
                "A service product needs a development audience.",
                "Set audiences for all declared service product IDs.",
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
            "A development audience names an unknown service product.",
            "Remove the audience or add its product to the service file.",
        ));
    }
    let mut dev = doc.to_json_value();
    let dev_mapping = dev
        .as_object_mut()
        .expect("the reader checked the envelope");
    dev_mapping.remove("audiences");
    dev_mapping.insert("products".to_owned(), Value::Array(native_products));
    Ok(DevelopmentPlan {
        native: dev,
        sources: DevelopmentSources {
            service: service.clone(),
            products: sources,
        },
    })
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
