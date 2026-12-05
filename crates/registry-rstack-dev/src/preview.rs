// SPDX-License-Identifier: Apache-2.0

use super::{clock, issuer, plan, write_private, Issuer, Product, RunInput};
use anyhow::{ensure, Context, Result};
use registry_platform_config::service_compiler::{self as service, UiReference};
use registry_platform_yaml::{LocalId, UniqueList};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(super) const VERSION: &str = concat!("registry-preview ", env!("CARGO_PKG_VERSION"));
pub(super) const CONFIG_SCHEMA: &str = "registry-stack.local-service-preview/v1";
pub(super) const CONFIG_ENVIRONMENT: &str = "RSTACK_PREVIEW_CONFIG";
pub(super) const AUTHORIZATION_FILE: &str = "application-preview-authorization";
pub(super) const HEALTH: &str = "/_rstack/ready";

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct Preview {
    /// Synthetic development identity whose checked BReg grant is used on the server. Use with `breg`, or use `actors` instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<LocalId>,
    /// Initial page on the loopback preview origin.
    pub page: String,
    /// BReg paths exposed to the page of the single `actor`, grouped by method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breg: Option<Routes>,
    /// Declared functions callable by the page and Coordinator.
    pub functions: UniqueList<LocalId>,
    /// Declared functions callable only by Coordinator. These names must be distinct from functions.
    #[serde(default, rename = "coordinatorFunctions")]
    pub coordinator_functions: UniqueList<LocalId>,
    /// One to eight synthetic identities, each served on its own loopback gateway origin over the same page, with the product paths it may reach. Use instead of `actor` and `breg`. Every actor needs a BReg grant, and a grant for each other product it reaches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "super::plan::keyed_schema::<LocalId, ActorRoutes>")
    )]
    pub actors: Option<BTreeMap<LocalId, ActorRoutes>>,
}

#[derive(Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct Routes {
    #[serde(default)]
    get: UniqueList<String>,
    #[serde(default)]
    post: UniqueList<String>,
    #[serde(default)]
    put: UniqueList<String>,
    #[serde(default)]
    delete: UniqueList<String>,
}

impl Routes {
    fn is_empty(&self) -> bool {
        self.by_method().iter().all(|(_, routes)| routes.is_empty())
    }

    fn by_method(&self) -> [(&'static str, &UniqueList<String>); 4] {
        [
            ("get", &self.get),
            ("post", &self.post),
            ("put", &self.put),
            ("delete", &self.delete),
        ]
    }
}

/// The product paths one preview actor may reach, grouped by product and
/// method.
#[derive(Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct ActorRoutes {
    #[serde(default, skip_serializing_if = "Routes::is_empty")]
    breg: Routes,
    #[serde(default, skip_serializing_if = "Routes::is_empty")]
    casework: Routes,
    #[serde(default, skip_serializing_if = "Routes::is_empty")]
    coordinator: Routes,
}

impl ActorRoutes {
    fn by_product(&self) -> [(Product, &Routes); 3] {
        [
            (Product::Breg, &self.breg),
            (Product::Casework, &self.casework),
            (Product::Coordinator, &self.coordinator),
        ]
    }
}

/// A product the page reaches only through the gateway, without a
/// generated client.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RouteProduct {
    pub id: LocalId,
    pub kind: String,
    pub audience: String,
    /// Whether the gateway sends the actor's BReg credential and profile as
    /// the source pair on this product's Casework review routes. Only a
    /// Casework project the plan binds as a context provider reads current
    /// source data with the reviewer's own credential; a submitted-only
    /// project's lists refuse the pair.
    pub source_pair: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct BuildPlan {
    pub file: PathBuf,
    workspace_root: PathBuf,
    ui: UiReference,
    functions: BTreeMap<LocalId, PathBuf>,
    pub product: PreviewProduct,
    pub declaration_digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_products: Vec<RouteProduct>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct PreviewProduct {
    pub id: LocalId,
    member: String,
    pub project: PathBuf,
    audience: String,
    pub profile: String,
}

impl Preview {
    /// The synthetic identities the preview serves.
    pub(super) fn actor_names(&self) -> Vec<&str> {
        self.actor
            .iter()
            .chain(self.actors.iter().flat_map(BTreeMap::keys))
            .map(LocalId::as_str)
            .collect()
    }

    pub(super) fn function_names(&self) -> impl Iterator<Item = &LocalId> {
        self.functions
            .iter()
            .chain(self.coordinator_functions.iter())
    }

    pub(super) fn build_plan(&self, root: &Path, native: &plan::Plan) -> Result<BuildPlan> {
        let refusal = || {
            plan::refuse(
            "/preview",
            "A browser preview requires one named BReg in service.yaml, a UI, and issuer run.",
            "Declare the one BReg project under products in service.yaml, set its audience in dev.yaml, and remove any explicit application or external issuer from this preview.",
        )
        };
        let multi = self.actors.is_some();
        if (self.actor.is_some() || self.breg.is_some()) == multi
            || self.actor.is_some() != self.breg.is_some()
        {
            return plan::refuse(
                "/preview",
                "A browser preview names either one actor with BReg routes or an actors map.",
                "Use actor and breg for one identity, or actors for several.",
            )
            .map_err(Into::into);
        }
        // Casework and the Coordinator are reachable only through actors.
        let route_kinds =
            |product: Product| multi && matches!(product, Product::Casework | Product::Coordinator);
        if native.application.is_some()
            || native.issuer != "run"
            || native
                .products
                .iter()
                .filter(|entry| entry.product == Product::Breg)
                .count()
                != 1
            || native
                .products
                .iter()
                .any(|entry| entry.product != Product::Breg && !route_kinds(entry.product))
        {
            return refusal().map_err(Into::into);
        }
        let root = root.canonicalize()?;
        let service_file = root.join("service.yaml");
        if service_file.canonicalize()? != service_file {
            return refusal().map_err(Into::into);
        }
        let read_declaration = || {
            plan::read(
                &service_file,
                registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64 + 1,
            )
        };
        let declaration = read_declaration()?;
        let service = service::plan(
            &service_file,
            service::Options {
                workspace_root: Some(&root),
                ..Default::default()
            },
        )?;
        if service.session.is_some() {
            return plan::refuse(
                "/preview",
                "Checked Session routes are unsupported in local browser previews.",
                "Use a preview service without Session. Follow https://github.com/registrystack/registry-stack/issues/2870 for checked Session route generation.",
            )
            .map_err(Into::into);
        }
        let Some(ui) = service.ui else {
            return refusal().map_err(Into::into);
        };
        let kind = |product: &service::Product| match product.product {
            "breg" => Some(Product::Breg),
            "casework" => Some(Product::Casework),
            "coordinator" => Some(Product::Coordinator),
            _ => None,
        };
        if service.file != service_file
            || service
                .products
                .iter()
                .filter(|product| product.product == "breg")
                .count()
                != 1
            || service.products.iter().any(|product| {
                kind(product).is_none_or(|product| {
                    product != Product::Breg
                        && (!route_kinds(product)
                            || !native.products.iter().any(|entry| entry.product == product))
                })
            })
        {
            return refusal().map_err(Into::into);
        }
        let ui_inputs = [ui.project.join("src/page.ts"), ui.project.join("public")];
        if ui.project == root
            || !ui_inputs[0].is_file()
            || !ui_inputs[1].is_dir()
            || ui_inputs.iter().any(|path| {
                path.canonicalize()
                    .as_ref()
                    .map_or(true, |canonical| canonical != path)
            })
            || ui.output.starts_with(ui.project.join("src"))
            || ui.output.starts_with(ui.project.join("public"))
        {
            return plan::refuse(
                "/preview",
                "The preview needs a UI subdirectory with src/page.ts, public/, and a separate output directory.",
                "Set ui.project and ui.output in service.yaml and add the preview page sources.",
            ).map_err(Into::into);
        }
        if service
            .functions
            .iter()
            .any(|(id, entry)| *entry != root.join("functions").join(id.as_str()).join("index.ts"))
        {
            return plan::refuse(
                "/preview/functions",
                "Preview functions require direct entry paths.",
                "Place each index.ts at its declared functions/<id> path.",
            )
            .map_err(Into::into);
        }
        let profile = match (&self.actor, &self.actors) {
            (Some(actor), None) => native
                .people
                .get(actor.as_str())
                .and_then(|actor| actor.grants.get(&Product::Breg))
                .map(|grant| grant.profile.clone()),
            (None, Some(actors)) => {
                check_actors(native, actors)?;
                actors
                    .keys()
                    .next()
                    .and_then(|actor| native.people.get(actor.as_str()))
                    .and_then(|actor| actor.grants.get(&Product::Breg))
                    .map(|grant| grant.profile.clone())
            }
            _ => None,
        };
        let Some(profile) = profile else {
            return plan::refuse(
                "/preview/actor",
                "The preview actor needs a BReg grant.",
                "Select a declared synthetic development identity with a checked BReg grant.",
            )
            .map_err(Into::into);
        };
        if !valid_page(&self.page) {
            return plan::refuse(
                "/preview/page",
                "The page needs a local literal path.",
                "Use a path such as /check.html.",
            )
            .map_err(Into::into);
        }
        if let Some(routes) = &self.breg {
            check_routes(routes, "/preview/breg")?;
        }
        let selected = &self.functions;
        if (self.function_names().next().is_none() && !service.functions.is_empty())
            || selected.len() > 64
            || selected
                .iter()
                .any(|id| !service.functions.contains_key(id))
        {
            return plan::refuse(
                "/preview/functions",
                "Select preview functions from the service inventory.",
                "Select declared names, or leave both lists empty for a service without functions.",
            )
            .map_err(Into::into);
        }
        if selected.len() + self.coordinator_functions.len() > 64
            || self
                .coordinator_functions
                .iter()
                .any(|id| selected.contains(id) || !service.functions.contains_key(id))
        {
            return plan::refuse(
                "/preview/coordinatorFunctions",
                "Select distinct declared Coordinator-only functions within the 64-function preview limit.",
                "Use names from service.yaml that do not appear in preview.functions.",
            )
            .map_err(Into::into);
        }
        let mut route_products: Vec<RouteProduct> = service
            .products
            .iter()
            .filter_map(|product| {
                let kind = kind(product).filter(|kind| *kind != Product::Breg)?;
                Some(RouteProduct {
                    id: product.id.clone(),
                    kind: kind.name().to_owned(),
                    audience: native.product(kind).audience.clone(),
                    source_pair: kind == Product::Casework
                        && native.bindings.casework_context_provider.is_some(),
                })
            })
            .collect();
        route_products.sort_by(|a, b| a.kind.cmp(&b.kind));
        // Each actor holds one credential per product kind, so a second
        // project of a routed kind would have no credential to reach it.
        if route_products
            .windows(2)
            .any(|pair| pair[0].kind == pair[1].kind)
        {
            return plan::refuse(
                "/preview/actors",
                "An actors preview reaches one project of each routed product.",
                "Keep one Casework project and one Coordinator project in service.yaml.",
            )
            .map_err(Into::into);
        }
        let product = service
            .products
            .into_iter()
            .find(|product| product.product == "breg")
            .context("missing preview product")?;
        ensure!(
            product.project
                == root
                    .join(&native.product(Product::Breg).project)
                    .canonicalize()?,
            "The service product changed while reading the development plan. Start again."
        );
        ensure!(
            declaration == read_declaration()?,
            "The service declaration changed while checking the preview. Start again."
        );
        Ok(BuildPlan {
            file: service.file,
            workspace_root: service.workspace_root,
            ui,
            functions: service.functions,
            product: PreviewProduct {
                id: product.id,
                member: product.member.context("missing preview client member")?,
                project: product.project,
                audience: native.product(Product::Breg).audience.clone(),
                profile,
            },
            declaration_digest: Sha256::digest(&declaration)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            route_products,
        })
    }
}

/// Bounded literal /v1/ paths with at most one product ID placeholder.
fn check_routes(routes: &Routes, field: &str) -> plan::SemanticResult<()> {
    for (method, routes) in routes.by_method() {
        if routes.len() > 64
            || routes
                .iter()
                .any(|route| !route.starts_with("/v1/") || !valid_path(route, true))
        {
            return plan::refuse(
                &format!("{field}/{method}"),
                "Preview routes need bounded literal product paths.",
                "Use /v1/ paths with at most one {recordId}, {record_id}, {taskId}, {runId} or {requestId} segment and at most one {revision} segment, without query strings.",
            );
        }
    }
    Ok(())
}

/// Each actor is a declared synthetic identity with a BReg grant, and a grant
/// for every other product it reaches through bounded literal paths.
fn check_actors(
    native: &plan::Plan,
    actors: &BTreeMap<LocalId, ActorRoutes>,
) -> plan::SemanticResult<()> {
    if actors.is_empty() || actors.len() > 8 {
        return plan::refuse(
            "/preview/actors",
            "A preview has one to eight actors.",
            "Declare between one and eight actors.",
        );
    }
    for (name, routes) in actors {
        let field = format!("/preview/actors/{}", name.as_str());
        let Some(person) = native.people.get(name.as_str()) else {
            return plan::refuse(
                &field,
                "The preview actor is not a declared synthetic identity.",
                "Name a person declared in people.",
            );
        };
        if !person.grants.contains_key(&Product::Breg) {
            return plan::refuse(
                &field,
                "Each preview actor needs a BReg grant.",
                "Give the person a BReg role.",
            );
        }
        for (product, routes) in routes.by_product() {
            let field = format!("{field}/{}", product.name());
            if !routes.is_empty() && !person.grants.contains_key(&product) {
                return plan::refuse(
                    &field,
                    "The preview actor has no grant for this product.",
                    "Give the person a role for this product, or remove its paths.",
                );
            }
            check_routes(routes, &field)?;
        }
    }
    Ok(())
}

/// The authorization files a preview run writes: one for the single actor's
/// BReg grant, or one per actor and product it reaches.
pub(super) struct PreviewAuthorization {
    pub single: Option<PathBuf>,
    pub actors: BTreeMap<String, BTreeMap<Product, PathBuf>>,
}

fn valid_page(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    let Some(stem) = path.strip_suffix(".html") else {
        return false;
    };
    valid_path(stem, false)
        && !stem.contains('.')
        && !["/_rstack/", "/api/", "/registry/"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
}

pub(super) fn valid_path(path: &str, parameter: bool) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let placeholder = |part: &str| {
        matches!(
            part,
            "{recordId}" | "{record_id}" | "{taskId}" | "{runId}" | "{requestId}"
        )
    };
    let mut identifier = false;
    let mut revision = false;
    path.len() <= 256
        && rest.split('/').all(|part| {
            if parameter {
                if placeholder(part) {
                    return !std::mem::replace(&mut identifier, true);
                }
                if part == "{revision}" {
                    return !std::mem::replace(&mut revision, true);
                }
            }
            part.len() <= 128
                && part
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
}

pub(super) fn authorization(
    root: &Path,
    input: &RunInput,
    signer: &Issuer,
    run_expires: u64,
) -> Result<PreviewAuthorization> {
    let preview = input.plan.preview.as_ref().context("missing preview")?;
    let expires = issuer::token_expiry(run_expires, clock()?);
    let write = |path: PathBuf, person, product| -> Result<PathBuf> {
        let bearer = signer.token(input, person, product, expires)?;
        write_private(
            &path,
            Zeroizing::new(format!("Authorization: Bearer {}\n", &*bearer)).as_bytes(),
        )?;
        Ok(path)
    };
    let mut written = PreviewAuthorization {
        single: None,
        actors: BTreeMap::new(),
    };
    if let Some(actor) = &preview.actor {
        let person = input
            .plan
            .people
            .get(actor.as_str())
            .context("missing preview actor")?;
        written.single = Some(write(root.join(AUTHORIZATION_FILE), person, Product::Breg)?);
    }
    for (name, routes) in preview.actors.iter().flatten() {
        let person = input
            .plan
            .people
            .get(name.as_str())
            .context("missing preview actor")?;
        let mut files = BTreeMap::new();
        for (product, routes) in routes.by_product() {
            if product == Product::Breg || !routes.is_empty() {
                let file = format!("{AUTHORIZATION_FILE}-{}-{}", name.as_str(), product.name());
                files.insert(product, write(root.join(file), person, product)?);
            }
        }
        written.actors.insert(name.as_str().to_owned(), files);
    }
    Ok(written)
}

pub(super) fn helper(root: &Path) -> Result<PathBuf> {
    let package = root.join("node_modules/@registrystack/client");
    let missing = || {
        format!("Install @registrystack/client@{} and locked application dependencies in the service root (npm ci).", env!("CARGO_PKG_VERSION"))
    };
    let directory = package.canonicalize().with_context(missing)?;
    let manifest = super::products::application_file(&directory, Path::new("package.json"))?;
    let package: serde_json::Value = super::read_json(&manifest, 128 * 1024)?;
    ensure!(
        package["name"] == "@registrystack/client"
            && package["version"] == env!("CARGO_PKG_VERSION"),
        "{}",
        missing()
    );
    let bin = package["bin"]["registry-preview"]
        .as_str()
        .context("The installed client package does not provide registry-preview.")?;
    ensure!(
        !Path::new(bin).is_absolute(),
        "The registry-preview entry must be package-relative."
    );
    super::products::application_file(&directory, Path::new(bin))
}

#[derive(Deserialize, Serialize)]
pub(super) struct Build {
    pub helper: PathBuf,
    pub plan: BuildPlan,
}

pub(super) fn application_plan() -> plan::ApplicationPlan {
    plan::ApplicationPlan {
        casework_source_credential_roles: None,
        client: String::new(),
        callback_path: String::new(),
        health_path: HEALTH.into(),
        entry: "run.mjs".into(),
        prepare: "configure.mjs".into(),
        checker: "configure.mjs".into(),
        deployment: "service.yaml".into(),
        config_schema: CONFIG_SCHEMA.into(),
        config_environment: CONFIG_ENVIRONMENT.into(),
        prepare_version: VERSION.into(),
    }
}

pub(super) const NATIVE_SOURCE: &str = "breg-preview-source";

/// Capture the native inputs once, before the owning tool reads them for build,
/// rehearsal or packaging. Ignore VCS metadata and installed UI dependencies.
pub(super) fn capture_native_project(source: &Path, run: &Path) -> Result<PathBuf> {
    let source = source.canonicalize()?;
    ensure!(
        !run.canonicalize()?.starts_with(&source),
        "Keep preview run state outside the BReg project to capture its source."
    );
    let captured = run.join(NATIVE_SOURCE);
    copy_native_directory(&source, &captured)?;
    Ok(captured)
}

const NATIVE_CHANGED: &str =
    "BReg source changed after preview authority was checked. Start again with the current source.";

pub(super) type NativeDigest = [u8; 32];

pub(super) fn native_source_digest(source: &Path) -> Result<NativeDigest> {
    let mut digest = Sha256::new();
    hash_native_directory(source, &mut digest)?;
    Ok(digest.finalize().into())
}

pub(super) fn verify_native_source(source: &Path, expected: NativeDigest) -> Result<()> {
    ensure!(
        native_source_digest(source).context(NATIVE_CHANGED)? == expected,
        "{NATIVE_CHANGED}"
    );
    Ok(())
}

fn native_entries(source: &Path) -> Result<Vec<fs::DirEntry>> {
    let mut entries = fs::read_dir(source)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.retain(|entry| !matches!(entry.file_name().to_str(), Some(".git" | "node_modules")));
    entries.sort_by_key(fs::DirEntry::file_name);
    Ok(entries)
}

fn open_native_file(path: &Path) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "The preview BReg source must contain only regular files and directories."
    );
    Ok(file)
}

fn hash_native_directory(source: &Path, digest: &mut Sha256) -> Result<()> {
    for entry in native_entries(source)? {
        let name = entry.file_name();
        let name = name.as_encoded_bytes();
        let directory = entry.file_type()?.is_dir();
        digest.update([if directory { b'D' } else { b'F' }]);
        digest.update((name.len() as u64).to_be_bytes());
        digest.update(name);
        if directory {
            hash_native_directory(&entry.path(), digest)?;
        } else {
            let mut file_digest = Sha256::new();
            let mut file = open_native_file(&entry.path())?;
            let mut buffer = [0; 16 * 1024];
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                file_digest.update(&buffer[..read]);
            }
            digest.update(file_digest.finalize());
        }
    }
    digest.update([b'E']);
    Ok(())
}

fn copy_native_directory(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir(destination)?;
    for entry in native_entries(source)? {
        let destination = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_native_directory(&entry.path(), &destination)?;
        } else {
            std::io::copy(
                &mut open_native_file(&entry.path())?,
                &mut fs::File::create_new(destination)?,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use std::fs;

    #[test]
    fn native_edit_after_capture_cannot_change_generation_or_activation() {
        let scratch = tempfile::tempdir().unwrap();
        let authored = scratch.path().join("authored");
        let run = scratch.path().join("run");
        fs::create_dir_all(authored.join("modules")).unwrap();
        fs::create_dir(&run).unwrap();
        let relative = "modules/facility.yaml";
        fs::write(authored.join(relative), "checked revision").unwrap();

        let checked = native_source_digest(&authored).unwrap();
        let captured = capture_native_project(&authored, &run).unwrap();
        fs::write(authored.join(relative), "edited revision").unwrap();
        verify_native_source(&captured, checked).unwrap();
        assert!(verify_native_source(&authored, checked)
            .unwrap_err()
            .to_string()
            .contains(NATIVE_CHANGED));
        assert_eq!(
            fs::read_to_string(captured.join(relative)).unwrap(),
            "checked revision"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const SERVICE: &str = "\
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
products:
  breg:
    projects:
      permits: {path: project}
  casework: {path: casework}
  coordinator:
    projects:
      permit-flow: {path: coordinator}
ui: {project: web, output: dist}
functions: [assess-permit]
";

    /// A service with BReg, Casework and the Coordinator, a UI and one
    /// function, with stub native manifests.
    fn project(root: &Path) {
        for (directory, file) in [
            ("project", "registry.yaml"),
            ("casework", "casework.yaml"),
            ("coordinator", "workflow.yaml"),
            ("web/src", "page.ts"),
            ("functions/assess-permit", "index.ts"),
        ] {
            fs::create_dir_all(root.join(directory)).unwrap();
            fs::write(root.join(directory).join(file), "{}\n").unwrap();
        }
        fs::create_dir_all(root.join("web/public")).unwrap();
        fs::write(root.join("service.yaml"), SERVICE).unwrap();
    }

    fn grant(profile: &str) -> Value {
        json!({"profile": profile, "scopes": ["read"]})
    }

    /// An applicant and an officer, each on its own origin.
    fn native(preview: Value) -> plan::Plan {
        native_with(preview, json!({}))
    }

    fn native_with(preview: Value, bindings: Value) -> plan::Plan {
        serde_json::from_value(json!({
            "issuer": "run",
            "products": [
                {"product": "breg", "project": "project", "audience": "urn:permits"},
                {"product": "casework", "project": "casework", "audience": "urn:review"},
                {"product": "coordinator", "project": "coordinator", "audience": "urn:flow"}
            ],
            "people": {
                "applicant": {"subject": "applicant", "client": "applicant-client", "grants": {
                    "breg": grant("permit-applicant"), "casework": grant("permit-requester"),
                    "coordinator": grant("permit-starter")
                }},
                "officer": {"subject": "officer", "client": "officer-client", "grants": {
                    "breg": grant("permit-reader"), "casework": grant("permit-officer")
                }}
            },
            "journeyFile": "dev-journeys.yaml",
            "bindings": bindings,
            "preview": preview
        }))
        .unwrap()
    }

    fn actors() -> Value {
        json!({
            "page": "/",
            "functions": ["assess-permit"],
            "actors": {
                "applicant": {
                    "breg": {"post": ["/v1/actions/submit-application"]},
                    "casework": {"post": ["/v1/review-tasks/{taskId}/decisions"]},
                    "coordinator": {"get": ["/v1/workflows/permit-flow", "/v1/runs/{runId}"], "post": ["/v1/runs"]}
                },
                "officer": {
                    "breg": {"get": ["/v1/records/permits/{recordId}"]},
                    "casework": {"get": ["/v1/review-tasks"], "post": ["/v1/review-tasks/{taskId}/claim", "/v1/review-tasks/{taskId}/decisions"]}
                }
            }
        })
    }

    fn build(preview: Value) -> Result<BuildPlan> {
        build_with(preview, |_| {})
    }

    fn build_with(preview: Value, edit: impl FnOnce(&Path)) -> Result<BuildPlan> {
        let root = tempfile::tempdir().unwrap();
        project(root.path());
        edit(root.path());
        let plan = native(preview);
        plan.preview
            .as_ref()
            .unwrap()
            .build_plan(root.path(), &plan)
    }

    fn pointer(preview: Value) -> String {
        refusal(build(preview))
    }

    fn refusal(built: Result<BuildPlan>) -> String {
        let Err(error) = built else {
            panic!("the preview plan was accepted");
        };
        error
            .downcast_ref::<plan::SemanticRefusal>()
            .unwrap_or_else(|| panic!("not a semantic refusal: {error:#}"))
            .to_string()
    }

    #[test]
    fn coordinator_only_functions_are_selected_and_disjoint_from_page_functions() {
        let mut preview = actors();
        preview["functions"] = json!([]);
        preview["coordinatorFunctions"] = json!(["assess-permit"]);
        let input = native(preview.clone());
        let selected = input.preview.as_ref().unwrap();
        assert_eq!(
            selected
                .function_names()
                .map(LocalId::as_str)
                .collect::<Vec<_>>(),
            ["assess-permit"]
        );
        build(preview.clone()).unwrap();

        preview["functions"] = json!(["assess-permit"]);
        assert!(pointer(preview.clone()).contains("/preview/coordinatorFunctions"));
        preview["functions"] = json!([]);
        preview["coordinatorFunctions"] = json!(["unlisted"]);
        assert!(pointer(preview).contains("/preview/coordinatorFunctions"));
    }

    #[test]
    fn the_combined_function_selection_cannot_exceed_64() {
        let names = (0..65)
            .map(|index| format!("function-{index}"))
            .collect::<Vec<_>>();
        let with_inventory = |root: &Path| {
            let declaration = SERVICE.replace(
                "functions: [assess-permit]",
                &format!("functions: [{}]", names.join(", ")),
            );
            fs::write(root.join("service.yaml"), declaration).unwrap();
            for name in &names {
                let directory = root.join("functions").join(name);
                fs::create_dir(&directory).unwrap();
                fs::write(directory.join("index.ts"), "").unwrap();
            }
        };
        let mut preview = actors();
        preview["functions"] = json!(&names[..32]);
        preview["coordinatorFunctions"] = json!(&names[32..64]);
        build_with(preview.clone(), with_inventory).unwrap();

        preview["coordinatorFunctions"] = json!(&names[32..]);
        assert!(
            refusal(build_with(preview, with_inventory)).contains("/preview/coordinatorFunctions")
        );
    }

    #[test]
    fn a_preview_accepts_an_empty_function_inventory_and_selection() {
        let without_functions = |root: &Path| {
            fs::remove_dir_all(root.join("functions")).unwrap();
            fs::write(
                root.join("service.yaml"),
                SERVICE.replace("functions: [assess-permit]\n", ""),
            )
            .unwrap();
        };
        let mut preview = actors();
        preview["functions"] = json!([]);
        let build = build_with(preview.clone(), without_functions).unwrap();
        assert!(build.functions.is_empty());

        // An empty selection still cannot silently discard a declared function.
        assert!(pointer(preview).contains("/preview/functions"));
        // Conversely, choosing a function requires declaring it.
        assert!(refusal(build_with(actors(), without_functions)).contains("/preview/functions"));
    }

    #[test]
    fn an_actors_preview_reaches_casework_and_the_coordinator_as_route_products() {
        let build = build(actors()).unwrap();
        assert_eq!(build.product.id.as_str(), "permits");
        // Each actor carries its own BReg grant, and the build takes the
        // first actor's as the generated client's profile.
        assert_eq!(build.product.profile, "permit-applicant");
        assert_eq!(
            serde_json::to_value(&build.route_products).unwrap(),
            json!([
                {"id": "casework", "kind": "casework", "audience": "urn:review", "sourcePair": false},
                {"id": "permit-flow", "kind": "coordinator", "audience": "urn:flow", "sourcePair": false}
            ])
        );
    }

    #[test]
    fn a_casework_context_provider_binding_pairs_the_casework_route_product() {
        // With the binding, Casework reads current source data with the
        // reviewer's own BReg credential, so the gateway sends the source pair
        // on its review routes. A submitted-only project gets none.
        let root = tempfile::tempdir().unwrap();
        project(root.path());
        let plan = native_with(
            actors(),
            json!({"caseworkContextProvider": {"id": "registry", "identity": "officer", "action": "review"}}),
        );
        let build = plan
            .preview
            .as_ref()
            .unwrap()
            .build_plan(root.path(), &plan)
            .unwrap();
        let paired = build
            .route_products
            .iter()
            .map(|product| (product.kind.as_str(), product.source_pair))
            .collect::<Vec<_>>();
        assert_eq!(paired, [("casework", true), ("coordinator", false)]);
    }

    #[test]
    fn an_actors_preview_refuses_each_mismatch_at_its_pointer() {
        let mut both = actors();
        both["actor"] = json!("applicant");
        assert!(pointer(both).starts_with("dev.yaml /preview: "));

        let mut stranger = actors();
        stranger["actors"]["stranger"] = json!({"breg": {"get": ["/v1/records/permits"]}});
        assert!(pointer(stranger).starts_with("dev.yaml /preview/actors/stranger: "));

        // The officer has no Coordinator grant, so it cannot reach the Coordinator.
        let mut ungranted = actors();
        ungranted["actors"]["officer"]["coordinator"] = json!({"get": ["/v1/runs/{runId}"]});
        assert!(pointer(ungranted).starts_with("dev.yaml /preview/actors/officer/coordinator: "));

        let mut route = actors();
        route["actors"]["officer"]["casework"]["get"] = json!(["/v1/review-tasks/../admin"]);
        assert!(pointer(route).starts_with("dev.yaml /preview/actors/officer/casework/get: "));

        let mut two = actors();
        two["actors"]["officer"]["casework"]["get"] = json!(["/v1/review-tasks/{taskId}/{runId}"]);
        assert!(pointer(two).starts_with("dev.yaml /preview/actors/officer/casework/get: "));
    }

    #[test]
    fn an_actors_preview_takes_put_delete_and_request_routes_and_checks_each_method() {
        let casework = json!({
            "get": ["/v1/review-tasks", "/v1/review-requests/{requestId}/history"],
            "post": ["/v1/review-requests/{requestId}/notes"],
            "put": ["/v1/review-tasks/{taskId}/draft"],
            "delete": ["/v1/review-tasks/{taskId}/draft"]
        });
        let mut routes = actors();
        routes["actors"]["officer"]["casework"] = casework.clone();
        build(routes.clone()).unwrap();
        // The gateway's build input carries every method as written.
        let input = serde_json::to_value(&native(routes).preview).unwrap();
        assert_eq!(input["actors"]["officer"]["casework"], casework);

        for method in ["get", "post", "put", "delete"] {
            let mut route = actors();
            route["actors"]["officer"]["casework"][method] = json!(["/v1/review-tasks/../admin"]);
            assert!(
                pointer(route).starts_with(&format!(
                    "dev.yaml /preview/actors/officer/casework/{method}: "
                )),
                "{method}"
            );
        }
        let mut two = actors();
        two["actors"]["officer"]["casework"]["put"] =
            json!(["/v1/review-requests/{requestId}/{taskId}"]);
        assert!(pointer(two).starts_with("dev.yaml /preview/actors/officer/casework/put: "));
    }

    #[test]
    fn an_actors_preview_refuses_an_empty_or_oversized_map_and_a_later_actor_without_breg() {
        let mut empty = actors();
        empty["actors"] = json!({});
        assert_eq!(
            pointer(empty),
            "dev.yaml /preview/actors: A preview has one to eight actors. Next: Declare between one and eight actors."
        );

        // Two declared actors and seven more make nine.
        let mut nine = actors();
        for index in 0..7 {
            nine["actors"][format!("extra{index}")] = json!({});
        }
        assert_eq!(
            pointer(nine),
            "dev.yaml /preview/actors: A preview has one to eight actors. Next: Declare between one and eight actors."
        );

        // The officer is not first in name order, and has only a Casework grant.
        let mut plan = native(actors());
        plan.people
            .get_mut("officer")
            .unwrap()
            .grants
            .remove(&Product::Breg);
        let root = tempfile::tempdir().unwrap();
        project(root.path());
        assert_eq!(
            refusal(plan.preview.as_ref().unwrap().build_plan(root.path(), &plan)),
            "dev.yaml /preview/actors/officer: Each preview actor needs a BReg grant. Next: Give the person a BReg role."
        );
    }

    #[test]
    fn an_actors_preview_refuses_a_product_it_cannot_route() {
        let messaging = build_with(actors(), |root| {
            fs::create_dir_all(root.join("messaging")).unwrap();
            fs::write(root.join("messaging/messaging.yaml"), "{}\n").unwrap();
            fs::write(
                root.join("service.yaml"),
                SERVICE.replace("ui: {", "  messaging: {path: messaging}\nui: {"),
            )
            .unwrap();
        });
        assert!(refusal(messaging).starts_with("dev.yaml /preview: "));
    }

    #[test]
    fn an_actors_preview_refuses_two_projects_of_one_routed_product() {
        let two = build_with(actors(), |root| {
            fs::create_dir_all(root.join("second")).unwrap();
            fs::write(root.join("second/workflow.yaml"), "{}\n").unwrap();
            fs::write(
                root.join("service.yaml"),
                SERVICE.replace(
                    "      permit-flow: {path: coordinator}\n",
                    "      permit-flow: {path: coordinator}\n      second-flow: {path: second}\n",
                ),
            )
            .unwrap();
        });
        assert_eq!(
            refusal(two),
            "dev.yaml /preview/actors: An actors preview reaches one project of each routed product. Next: Keep one Casework project and one Coordinator project in service.yaml."
        );
    }

    fn run_input() -> RunInput {
        let mut plan = serde_json::to_value(native(actors())).unwrap();
        plan["issuer"] = json!("http://127.0.0.1:45678");
        serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef",
            "project": "/project",
            "ttl_seconds": 1800,
            "plan": plan,
            "schema_people": [],
            "breg_authority": {"principal": "sub", "purpose": false,
                "requires_postgis": false, "encrypts_fields": false, "named_clients": []},
            "casework_principals": {"permit-requester": "sub", "permit-officer": "sub"},
            "binaries": {}
        }))
        .unwrap()
    }

    fn claims(file: &Path) -> Value {
        use base64::Engine as _;
        let line = fs::read_to_string(file).unwrap();
        let token = line
            .strip_prefix("Authorization: Bearer ")
            .unwrap()
            .trim_end();
        let payload = token.split('.').nth(1).unwrap();
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn authorization_writes_one_owner_only_file_per_actor_and_reached_product() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let signer = Issuer::create(root.path()).unwrap();
        let mut input = run_input();
        // The officer reaches BReg only through its always-present grant.
        input
            .plan
            .preview
            .as_mut()
            .unwrap()
            .actors
            .as_mut()
            .unwrap()
            .get_mut(&LocalId::new("officer").unwrap())
            .unwrap()
            .breg = Routes::default();
        let written = authorization(root.path(), &input, &signer, clock().unwrap() + 1800).unwrap();
        assert!(written.single.is_none());
        let expected = [
            ("applicant", Product::Breg, "urn:permits", "applicant"),
            ("applicant", Product::Casework, "urn:review", "applicant"),
            ("applicant", Product::Coordinator, "urn:flow", "applicant"),
            ("officer", Product::Breg, "urn:permits", "officer"),
            ("officer", Product::Casework, "urn:review", "officer"),
        ];
        let listed: Vec<(&str, Product)> = written
            .actors
            .iter()
            .flat_map(|(name, files)| files.keys().map(move |product| (name.as_str(), *product)))
            .collect();
        assert_eq!(
            listed,
            expected
                .iter()
                .map(|(name, product, ..)| (*name, *product))
                .collect::<Vec<_>>()
        );
        for (name, product, audience, subject) in expected {
            let file = &written.actors[name][&product];
            assert_eq!(
                file,
                &root
                    .path()
                    .join(format!("{AUTHORIZATION_FILE}-{name}-{}", product.name()))
            );
            assert_eq!(
                fs::metadata(file).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let claims = claims(file);
            assert_eq!(claims["aud"], audience, "{name} {product:?}");
            assert_eq!(claims["sub"], subject, "{name} {product:?}");
        }
    }

    #[test]
    fn each_actor_run_input_carries_its_own_origin_products_and_profiles() {
        let build = build(actors()).unwrap();
        let plan = native(actors());
        let file = |name: &str| PathBuf::from(format!("/run/{name}"));
        let authorization = PreviewAuthorization {
            single: None,
            actors: BTreeMap::from([
                (
                    "applicant".to_owned(),
                    BTreeMap::from([
                        (Product::Breg, file("a-breg")),
                        (Product::Coordinator, file("a-flow")),
                    ]),
                ),
                (
                    "officer".to_owned(),
                    BTreeMap::from([
                        (Product::Breg, file("o-breg")),
                        (Product::Casework, file("o-casework")),
                    ]),
                ),
            ]),
        };
        let urls = BTreeMap::from([
            (Product::Breg, "http://127.0.0.1:34567".to_owned()),
            (Product::Casework, "http://127.0.0.1:34568".to_owned()),
            (Product::Coordinator, "http://127.0.0.1:34569".to_owned()),
        ]);
        let super::super::products::PreviewActorInputs {
            actors,
            origins,
            held,
        } = super::super::products::preview_actor_inputs(
            &plan,
            &build,
            &authorization,
            &urls,
            ("http://127.0.0.1:23456", 23456),
        )
        .unwrap();
        assert_eq!(held.len(), 1);
        let officer = format!("http://{}", held[0].local_addr().unwrap());
        assert_eq!(
            origins,
            [
                ("applicant".to_owned(), "http://127.0.0.1:23456".to_owned()),
                ("officer".to_owned(), officer.clone()),
            ]
        );
        assert_eq!(
            Value::from(actors),
            json!([
                {"name": "applicant", "origin": "http://127.0.0.1:23456", "port": 23456, "products": {
                    "permits": {"baseUrl": "http://127.0.0.1:34567", "audience": "urn:permits",
                        "profile": "permit-applicant", "authorizationFile": "/run/a-breg"},
                    "permit-flow": {"baseUrl": "http://127.0.0.1:34569", "audience": "urn:flow",
                        "profile": null, "authorizationFile": "/run/a-flow"},
                }},
                {"name": "officer", "origin": officer, "port": held[0].local_addr().unwrap().port(), "products": {
                    "permits": {"baseUrl": "http://127.0.0.1:34567", "audience": "urn:permits",
                        "profile": "permit-reader", "authorizationFile": "/run/o-breg"},
                    "casework": {"baseUrl": "http://127.0.0.1:34568", "audience": "urn:review",
                        "profile": "permit-officer", "authorizationFile": "/run/o-casework"},
                }},
            ])
        );
    }

    #[test]
    fn a_single_actor_preview_keeps_one_breg_product() {
        let mut single = json!({
            "actor": "applicant", "page": "/", "functions": ["assess-permit"],
            "breg": {"get": ["/v1/records/permits"]}
        });
        // Casework and the Coordinator are reachable only through actors.
        assert!(pointer(single.clone()).starts_with("dev.yaml /preview: "));
        single["breg"] = json!({});
        single.as_object_mut().unwrap().remove("actor");
        assert!(pointer(single).starts_with("dev.yaml /preview"));
    }
}
