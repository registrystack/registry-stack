// SPDX-License-Identifier: Apache-2.0

use super::{
    bindings::SessionServiceKeyRefs,
    clock,
    explain::{BregFacts, StatisticalReaders},
    issuer, plan, write_private, Issuer, Product, RunInput,
};
use anyhow::{ensure, Context, Result};
use registry_platform_config::service_compiler::{
    self as service, access_report::AccessReport, ProductKind, UiReference,
};
use registry_platform_config::session_functions::{PageCaller, PassCaps, SessionFunctionsBlock};
use registry_platform_config::{SecretProvider, SecretReference};
use registry_platform_httputil::client::{
    unverified_jwt_claims, PrivateKeyJwt, PrivateKeyJwtConfig, TokenProvider,
};
use registry_platform_yaml::{Diagnostic, LocalId, Reader, Report, Severity, UniqueList};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use zeroize::Zeroizing;

pub(super) const VERSION: &str = concat!("registry-preview ", env!("CARGO_PKG_VERSION"));
pub(super) const CONFIG_SCHEMA: &str = "registry-stack.local-service-preview/v1";
pub(super) const CONFIG_ENVIRONMENT: &str = "RSTACK_PREVIEW_CONFIG";
pub(super) const AUTHORIZATION_FILE: &str = "application-preview-authorization";
pub(super) const HEALTH: &str = "/_rstack/ready";
/// Prefix of the owner-only run files that hold function secret values.
pub(super) const SECRET_FILE_PREFIX: &str = "preview-secret-";
/// The most functions one preview serves.
const MAXIMUM_FUNCTIONS: usize = 64;

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct Preview {
    /// Synthetic identity offered at preview sign-in. Use with `breg`, or use `actors` instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<LocalId>,
    /// Initial page on the loopback preview origin.
    pub page: String,
    /// BReg paths exposed to the page of the single `actor`, grouped by method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breg: Option<Routes>,
    /// Development values of the secrets the served functions declare in service.yaml and of the secret each served function's webhook caller names, keyed by secret name. Each value is a `secret:file/<file>` reference to an owner-only file in `fixture/` beside dev.yaml. Only Session receives a webhook secret. Omit when no served function declares a secret or names a webhook secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "secrets_schema"))]
    pub secrets: Option<BTreeMap<LocalId, SecretReference>>,
    /// One to eight synthetic identities offered at preview sign-in, with the product paths each may reach. Use instead of `actor` and `breg`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "super::plan::keyed_schema::<LocalId, ActorRoutes>")
    )]
    pub actors: Option<BTreeMap<LocalId, ActorRoutes>>,
}

impl Preview {
    pub(super) fn browser_actors<'a>(
        &'a self,
        plan: &'a plan::Plan,
    ) -> impl Iterator<Item = &'a str> {
        self.actor
            .iter()
            .chain(self.actors.iter().flat_map(BTreeMap::keys))
            .map(LocalId::as_str)
            .filter(|name| {
                plan.people
                    .get(*name)
                    .is_some_and(|person| plan.browser_eligible(name, person))
            })
    }

    pub(super) fn allows_casework(&self, actor: &str, method: &str, path: &str) -> bool {
        self.actors
            .as_ref()
            .and_then(|actors| {
                actors
                    .iter()
                    .find(|(name, _)| name.as_str() == actor)
                    .map(|(_, routes)| routes)
            })
            .is_some_and(|routes| routes.casework.allows(method, path))
    }
}

#[cfg(feature = "schema")]
fn secrets_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut schema = super::plan::keyed_schema::<LocalId, SecretReference>(generator);
    schema.insert("minProperties".into(), 1.into());
    schema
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
    /// BReg proposal uploads only. Name each attachment slot literally.
    #[serde(default, skip_serializing_if = "<[String]>::is_empty")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = [])))]
    patch: UniqueList<String>,
    #[serde(default)]
    delete: UniqueList<String>,
}

impl Routes {
    fn is_empty(&self) -> bool {
        self.by_method().iter().all(|(_, routes)| routes.is_empty())
    }

    fn by_method(&self) -> [(&'static str, &UniqueList<String>); 5] {
        [
            ("get", &self.get),
            ("post", &self.post),
            ("put", &self.put),
            ("patch", &self.patch),
            ("delete", &self.delete),
        ]
    }

    fn allows(&self, method: &str, path: &str) -> bool {
        self.by_method()
            .into_iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(method))
            .is_some_and(|(_, routes)| routes.iter().any(|route| route_matches(route, path)))
    }
}

pub(super) fn route_matches(pattern: &str, path: &str) -> bool {
    let pattern = pattern.split('/');
    let path = path.split('/');
    pattern.clone().count() == path.clone().count()
        && pattern.zip(path).all(|(expected, actual)| match expected {
            "{recordId}" | "{record_id}" | "{taskId}" | "{requestId}" | "{uploadId}"
            | "{documentId}" | "{versionId}" => {
                actual.len() == 36 && uuid::Uuid::try_parse(actual).is_ok()
            }
            "{revision}" | "{version}" => revision_number(actual),
            "{period}" => period_code(actual),
            literal => literal == actual,
        })
}

/// A Record revision or statistical release version: a positive integer
/// within BReg's 64-bit range, without a leading zero.
fn revision_number(value: &str) -> bool {
    let bytes = value.as_bytes();
    matches!(bytes.first(), Some(b'1'..=b'9'))
        && bytes.iter().all(u8::is_ascii_digit)
        && value.parse::<i64>().is_ok()
}

/// A BReg statistical period code: a year `2026`, a quarter `2026-Q1`, a
/// month `2026-03` or a day `2026-03-31`. As BReg does, refuse year 0 and a
/// period whose exclusive end falls after year 9999.
fn period_code(code: &str) -> bool {
    let number = |start: usize, end: usize| {
        code.get(start..end)
            .filter(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|part| part.parse::<u32>().ok())
    };
    let Some(year) = number(0, 4).filter(|year| *year >= 1) else {
        return false;
    };
    let last = year == 9999;
    let bytes = code.as_bytes();
    match (bytes.len(), bytes.get(4), bytes.get(5)) {
        (4, ..) => !last,
        (7, Some(b'-'), Some(b'Q')) => number(6, 7)
            .is_some_and(|quarter| (1..=4).contains(&quarter) && !(last && quarter == 4)),
        (7, Some(b'-'), _) => {
            number(5, 7).is_some_and(|month| (1..=12).contains(&month) && !(last && month == 12))
        }
        (10, Some(b'-'), _) if bytes[7] == b'-' => match (number(5, 7), number(8, 10)) {
            (Some(month @ 1..=12), Some(day)) => {
                let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
                let days = match month {
                    2 if leap => 29,
                    2 => 28,
                    4 | 6 | 9 | 11 => 30,
                    _ => 31,
                };
                (1..=days).contains(&day) && !(last && month == 12 && day == 31)
            }
            _ => false,
        },
        _ => false,
    }
}

/// A custom method on the last segment of a product route, such as the
/// `live` of `births:live`.
fn custom_method(method: &str) -> bool {
    (1..=32).contains(&method.len())
        && method.as_bytes()[0].is_ascii_lowercase()
        && method
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
}

/// The read grant a BReg statistics operation requires.
#[derive(Clone, Copy)]
enum StatisticsGrant {
    Live,
    Exact,
    Releases,
}

impl StatisticsGrant {
    fn name(self) -> &'static str {
        match self {
            Self::Live => "read-live",
            Self::Exact => "read-exact",
            Self::Releases => "read-releases",
        }
    }

    fn holders(self, readers: &StatisticalReaders) -> &BTreeSet<String> {
        match self {
            Self::Live => &readers.read_live,
            Self::Exact => &readers.read_exact,
            Self::Releases => &readers.read_releases,
        }
    }
}

/// The dataset and grant of one published BReg statistics read below
/// `/v1/statistics/`. A period or version may be a placeholder or a literal.
fn statistics_read(rest: &str) -> Option<(&str, StatisticsGrant)> {
    let period = |part: &str| part == "{period}" || period_code(part);
    let version = |part: &str| part == "{version}" || revision_number(part);
    match rest.split('/').collect::<Vec<_>>()[..] {
        [read] => match read.split_once(':')? {
            (dataset, "live") => Some((dataset, StatisticsGrant::Live)),
            (dataset, "exact") => Some((dataset, StatisticsGrant::Exact)),
            _ => None,
        },
        [dataset, "releases" | "releases:series" | "releases:definitions"] => {
            Some((dataset, StatisticsGrant::Releases))
        }
        [dataset, "releases", released] if period(released) => {
            Some((dataset, StatisticsGrant::Releases))
        }
        [dataset, "releases", released, "versions", number]
            if period(released) && version(number) =>
        {
            Some((dataset, StatisticsGrant::Releases))
        }
        _ => None,
    }
}

/// Whether a statistics path below `/v1/statistics/` is one of BReg's POST
/// routes that publish, dry-run or withdraw a release version.
fn statistics_release_write(rest: &str) -> bool {
    matches!(
        rest.split('/').collect::<Vec<_>>()[..],
        [_, "releases", _, "versions" | "versions:dry-run"]
            | [_, "releases", _, "versions", _, "withdrawal"]
    )
}

/// Each BReg statistics route an actor declares reads a dataset the project
/// publishes, with a grant the actor's pinned BReg access profile holds.
/// Publishing and withdrawing releases stay outside preview routes.
pub(super) fn check_statistics_routes(
    plan: &plan::Plan,
    build: &BuildPlan,
    facts: &BregFacts,
) -> plan::SemanticResult<()> {
    statistics_routes(plan, &build.preview, facts)
}

fn statistics_routes(
    plan: &plan::Plan,
    preview: &Value,
    facts: &BregFacts,
) -> plan::SemanticResult<()> {
    let single = preview["actor"]
        .as_str()
        .map(|actor| (actor, &preview["breg"], "/preview/breg".to_owned()));
    let actors = preview["actors"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(actor, routes)| {
            (
                actor.as_str(),
                &routes["breg"],
                format!("/preview/actors/{actor}/breg"),
            )
        });
    for (actor, routes, field) in single.into_iter().chain(actors) {
        let profile = plan
            .people
            .get(actor)
            .and_then(|person| person.grant_for(plan.product(Product::Breg)))
            .map(|grant| grant.profile.as_str());
        for (method, paths) in routes.as_object().into_iter().flatten() {
            let field = format!("{field}/{method}");
            let statistics = paths
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|path| path.as_str()?.strip_prefix("/v1/statistics/"));
            for rest in statistics {
                if method == "post" && statistics_release_write(rest) {
                    return plan::refuse(
                        &field,
                        "A preview route cannot publish or withdraw a statistical release.",
                        "Remove the statistics route from this method; preview pages read published statistics with GET.",
                    );
                }
                if method != "get" {
                    return plan::refuse(
                        &field,
                        &format!(
                            "BReg serves no {} /v1/statistics/{rest}.",
                            method.to_ascii_uppercase()
                        ),
                        "Read statistics with GET: move the route under get.",
                    );
                }
                let Some((dataset, grant)) = statistics_read(rest) else {
                    return plan::refuse(
                        &field,
                        &format!("/v1/statistics/{rest} is not a published BReg statistics read."),
                        "Use {dataset}:live, {dataset}:exact, {dataset}/releases, {dataset}/releases:series, {dataset}/releases:definitions, {dataset}/releases/{period} or {dataset}/releases/{period}/versions/{version} below /v1/statistics/, with the dataset ID written out.",
                    );
                };
                let Some(readers) = facts.statistical_datasets.get(dataset) else {
                    return plan::refuse(
                        &field,
                        &format!("The BReg project publishes no statistical dataset {dataset}."),
                        "Name a dataset declared under statisticalDatasets in registry.yaml.",
                    );
                };
                if !profile.is_some_and(|profile| grant.holders(readers).contains(profile)) {
                    let grant = grant.name();
                    let holder = profile.map_or_else(
                        || "it has no BReg access profile".to_owned(),
                        |profile| format!("its BReg access profile {profile} does not hold it"),
                    );
                    return plan::refuse(
                        &field,
                        &format!("Preview actor {actor} reads statistical dataset {dataset} with the {grant} grant, but {holder}."),
                        &format!("Give the actor a role whose BReg access profile holds {grant} on {dataset}, or remove the route."),
                    );
                }
            }
        }
    }
    Ok(())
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
    documents: Routes,
}

impl ActorRoutes {
    pub(super) fn reaches_casework(&self) -> bool {
        !self.casework.is_empty()
    }

    fn by_product(&self) -> [(Product, &Routes); 3] {
        [
            (Product::Breg, &self.breg),
            (Product::Casework, &self.casework),
            (Product::Documents, &self.documents),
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
    /// The function reference, when it differs from the runtime project ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_reference: Option<LocalId>,
    pub audience: String,
}

/// Each function bound to a Casework hook destination can verify the run's
/// signature, and the project's hooks name that destination.
fn check_casework_hooks(
    native: &plan::Plan,
    root: &Path,
    webhooks: &BTreeMap<LocalId, service::WebhookScheme>,
) -> Result<()> {
    let bound = &native.bindings.casework_hooks;
    if bound.is_empty() {
        return Ok(());
    }
    let project = &native.product(Product::Casework).project;
    let named = super::products::signed_hook_destinations(Product::Casework, &root.join(project))?;
    let mut functions = BTreeSet::new();
    for (id, binding) in bound {
        let field = format!("{}/{id}", super::bindings::CASEWORK_HOOKS);
        plan::require(
            named.contains(id),
            &field,
            "No hook in casework.yaml names this destination.",
            "Use the destinationId of a hook handler in casework.yaml.",
        )?;
        let field = format!("{field}/function");
        plan::require(
            matches!(
                webhooks.get(&binding.function),
                Some(service::WebhookScheme::StandardWebhooks)
            ),
            &field,
            "The preview serves no function of this name with a standard-webhooks caller.",
            "Name a function in service.yaml that declares callers.webhook with scheme standard-webhooks.",
        )?;
        plan::require(
            functions.insert(&binding.function),
            &field,
            "Another destination already uses this function, and each destination needs its own key.",
            "Give the hooks one destinationId, or name another function.",
        )?;
    }
    Ok(())
}

impl RouteProduct {
    pub(super) fn entry_in<'a>(&self, plan: &'a plan::Plan) -> Option<&'a plan::ProductPlan> {
        let kind = Product::from_name(&self.kind)?;
        plan.products.iter().find(|entry| {
            entry.product == kind && entry.id.as_ref().is_none_or(|id| id == &self.id)
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct BuildPlan {
    pub file: PathBuf,
    workspace_root: PathBuf,
    pub(super) ui: UiReference,
    /// Entry files of the functions the preview serves.
    functions: BTreeMap<LocalId, PathBuf>,
    /// The service products each served function reaches as the person
    /// who calls it.
    function_products: BTreeMap<LocalId, Vec<LocalId>>,
    /// The checked declaration, including an explicit empty list for open pages.
    #[serde(default)]
    page_roles: BTreeMap<LocalId, Vec<LocalId>>,
    /// Only browser actors from the run, captured with their service assignments.
    #[serde(default)]
    pub(super) actor_roles: BTreeMap<String, BTreeSet<String>>,
    /// The gateway policy: the authored preview, with each function's
    /// callers and actors from service.yaml.
    pub preview: Value,
    /// Served functions with a machine caller.
    machine_functions: BTreeSet<LocalId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) machine_callers: BTreeMap<LocalId, BTreeMap<String, MachineCaller>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) function_service_products: BTreeMap<LocalId, FunctionServiceProducts>,
    /// The secret names each served function declares.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub declared_secrets: BTreeMap<LocalId, Vec<LocalId>>,
    /// The secret each served function's webhook names, which only
    /// Session receives.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub webhook_secrets: BTreeMap<LocalId, LocalId>,
    /// The scheme Session verifies each served function's webhook
    /// deliveries with.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    webhook_schemes: BTreeMap<LocalId, service::WebhookScheme>,
    pub product: PreviewProduct,
    /// Profiles of the primary BReg's actors with a declared Proposal start.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    proposal_author_profiles: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registers: Vec<PreviewRegister>,
    pub declaration_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) authored_session: Option<AuthoredSession>,
    /// Checked deployment pin for portable exports and private Session startup.
    #[serde(default)]
    pub deployment_declaration_digest: String,
    /// Service declaration warnings for the CLI.
    #[serde(skip)]
    pub warnings: Vec<Diagnostic>,
    /// Authority facts needed only by check and export before starting a supervisor.
    #[serde(skip)]
    pub(super) access_report: Option<AccessReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_products: Vec<RouteProduct>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    adapter_project: Option<PathBuf>,
    /// The service ID the bundle manifest names, `service.publicService`.
    /// A service without functions may name none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service_id: Option<LocalId>,
    /// The service inventory, including names no served function uses.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) connections: BTreeMap<LocalId, service::CompiledConnection>,
    /// The service's store, with every declared collection, including ones
    /// no served function lists. Absent when the service declares no store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    store: Option<ManifestStore>,
    /// Each served function as the bundle manifest lists it, sorted by ID.
    #[serde(default)]
    manifest_functions: Vec<ManifestFunction>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct PreviewRegister {
    pub id: LocalId,
    pub member: String,
    pub project: PathBuf,
}

/// One served function as the bundle manifest lists it: its module, the
/// secret names it receives and its limits. It holds no product, module or
/// caller: Session checks who may call it.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ManifestFunction {
    id: LocalId,
    /// The compiled module, `functions/<id>.mjs`.
    entry: String,
    secrets: Vec<LocalId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    connections: Vec<service::ManifestConnection>,
    /// The store collections the function lists, in declared order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    store: Vec<LocalId>,
    timeout_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stream: Option<service::CompiledStream>,
    body_bytes: u32,
    concurrency: ManifestConcurrency,
}

#[derive(Deserialize, Serialize)]
struct ManifestStore {
    collections: Vec<LocalId>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ManifestConcurrency {
    per_caller: u32,
    total: u32,
}

#[derive(Deserialize, Serialize)]
pub(super) struct PreviewProduct {
    pub id: LocalId,
    #[serde(flatten)]
    client: PreviewClient,
    pub project: PathBuf,
    audience: String,
    pub profile: Option<String>,
}

/// Preserve the register member in existing plans. A standalone product
/// uses its installed client and has no register to compile.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
enum PreviewClient {
    Member(String),
    Kind(Product),
}

impl PreviewProduct {
    pub(super) fn kind(&self) -> Product {
        match self.client {
            PreviewClient::Member(_) => Product::Breg,
            PreviewClient::Kind(kind) => kind,
        }
    }

    // Casework always has its own module audience. It cannot also serve
    // as Session's shared person audience.
    pub(super) fn person_audience(&self) -> Option<&str> {
        (self.kind() == Product::Breg).then_some(self.audience.as_str())
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct AuthoredSession {
    pub(super) file: PathBuf,
    pub(super) digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct MachineCaller {
    pub(super) kind: String,
    pub(super) role: Option<LocalId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct FunctionServiceProducts {
    pub(super) role: LocalId,
    pub(super) products: Vec<LocalId>,
}

impl BuildPlan {
    pub(super) fn check_authored_session(&self, plan: &plan::Plan, use_dev_ui: bool) -> Result<()> {
        let Some(authored) = &self.authored_session else {
            return Ok(());
        };
        let source =
            super::esignet_run::read_authored_document(&authored.file, Some(&authored.digest))?;
        let document = source.to_json_value();
        if document["signIns"].as_object().is_some_and(|kinds| {
            kinds
                .values()
                .any(|kind| kind["productTokens"]["scopes"].is_object())
        }) {
            self.authored_session_modules(authored, plan)?;
        }
        super::esignet_run::check_preview_function_entries(
            document.get("functions"),
            self.page_functions()
                .map(|function| (function.id.as_str(), self.is_public_function(&function.id))),
        )?;
        check_session_ui_pages(&source, use_dev_ui && self.ui.dev.is_some())
    }

    pub(super) fn check_authored_review_source(&self, runs_review_relay: bool) -> Result<()> {
        if let Some(document) = self.checked_authored_session()? {
            super::esignet_run::check_preview_review_source(
                document.get("modules"),
                runs_review_relay,
            )?;
        }
        Ok(())
    }

    fn checked_authored_session(&self) -> Result<Option<Value>> {
        self.authored_session
            .as_ref()
            .map(|authored| {
                super::esignet_run::read_authored(&authored.file, Some(&authored.digest))
            })
            .transpose()
    }

    fn page_functions(&self) -> impl Iterator<Item = &ManifestFunction> {
        self.manifest_functions
            .iter()
            .filter(|function| self.is_page_function(&function.id))
    }

    /// The served functions Session admits a caller of: page and public
    /// functions, and every function with a webhook caller.
    fn session_admitted_functions(&self) -> impl Iterator<Item = &ManifestFunction> {
        self.manifest_functions.iter().filter(|function| {
            self.is_page_function(&function.id) || self.webhook_schemes.contains_key(&function.id)
        })
    }

    fn is_page_function(&self, id: &LocalId) -> bool {
        self.preview["functions"]
            .as_array()
            .is_some_and(|page| page.iter().any(|name| name == id.as_str()))
    }

    fn is_public_function(&self, id: &LocalId) -> bool {
        self.preview["publicFunctions"]
            .as_array()
            .is_some_and(|public| public.iter().any(|name| name == id.as_str()))
    }

    /// The service authorities Session holds: those of the functions it
    /// admits a caller of, webhook functions included.
    pub(super) fn page_service_authorities(
        &self,
    ) -> impl Iterator<Item = &FunctionServiceProducts> {
        self.session_admitted_functions()
            .filter_map(|function| self.function_service_products.get(&function.id))
    }

    pub(super) fn active_session_service_keys(
        &self,
        registered: &SessionServiceKeyRefs,
    ) -> Result<SessionServiceKeyRefs> {
        let mut active = SessionServiceKeyRefs::new();
        for authority in self.page_service_authorities() {
            let existing = registered
                .get(&authority.role)
                .context("the function needs a service role the running issuer did not register")?;
            let assigned = active.entry(authority.role.clone()).or_default();
            for product in &authority.products {
                let key = existing.get(product).context(
                    "the function needs a service product the running issuer did not register",
                )?;
                assigned.insert(product.clone(), key.clone());
            }
        }
        Ok(active)
    }

    pub(super) fn same_session_wiring(&self, candidate: &Self, native: &plan::Plan) -> bool {
        let person_products = |build: &Self| {
            build
                .session_products(native)
                .into_iter()
                .map(|(id, entry)| (id.to_string(), entry.key().to_owned()))
                .collect::<BTreeSet<_>>()
        };
        // Session reads each webhook secret from the file staged at the
        // first start.
        self.machine_callers == candidate.machine_callers
            && self.webhook_secrets == candidate.webhook_secrets
            && self.function_connection_names() == candidate.function_connection_names()
            && person_products(self) == person_products(candidate)
    }

    /// The service authorities the function host holds itself: those of the
    /// functions a machine caller reaches. Session holds the rest.
    pub(super) fn local_service_authorities(
        &self,
    ) -> impl Iterator<Item = &FunctionServiceProducts> {
        self.function_service_products
            .iter()
            .filter(|(function, _)| self.machine_callers.contains_key(*function))
            .map(|(_, authority)| authority)
    }

    pub(super) fn session_products<'a>(
        &'a self,
        plan: &'a plan::Plan,
    ) -> Vec<(&'a LocalId, &'a plan::ProductPlan)> {
        let direct: BTreeSet<_> = plan
            .preview
            .iter()
            .flat_map(|preview| preview.actors.iter().flatten())
            .flat_map(|(_, routes)| routes.by_product())
            .filter_map(|(product, routes)| (!routes.is_empty()).then_some(product))
            .collect();
        let function_products: BTreeSet<_> = self
            .page_functions()
            .filter_map(|function| self.function_products.get(&function.id))
            .flatten()
            .collect();
        std::iter::once((&self.product.id, plan.product(self.product.kind())))
            .chain(self.route_products.iter().filter_map(|route| {
                let entry = route.entry_in(plan)?;
                let reference = route.function_reference.as_ref().unwrap_or(&route.id);
                ((entry.product != Product::Breg && direct.contains(&entry.product))
                    || function_products.contains(reference))
                .then_some((&route.id, entry))
            }))
            .collect()
    }

    pub(super) fn authored_session_modules(
        &self,
        authored: &AuthoredSession,
        plan: &plan::Plan,
    ) -> Result<super::esignet_preview::ModuleBindings> {
        let inventory = self
            .session_module_products(plan)?
            .into_iter()
            .map(
                |(id, entry, admits_people)| super::esignet_preview::ProductBinding {
                    id: id.as_str(),
                    key: entry.key(),
                    kind: entry.product.name(),
                    audience: &entry.audience,
                    admits_people,
                },
            )
            .collect::<Vec<_>>();
        super::esignet_preview::load_modules(authored, &inventory)
    }

    pub(super) fn session_modules<'a>(
        &'a self,
        plan: &'a plan::Plan,
    ) -> Result<Vec<super::session_run::SessionModule<'a>>> {
        Ok(self
            .session_module_products(plan)?
            .into_iter()
            .map(
                |(id, entry, admits_people)| super::session_run::SessionModule {
                    id: id.as_str(),
                    product: entry.product.name(),
                    audience: &entry.audience,
                    admits_people,
                },
            )
            .collect())
    }

    pub(super) fn session_module_products<'a>(
        &'a self,
        plan: &'a plan::Plan,
    ) -> Result<Vec<(&'a LocalId, &'a plan::ProductPlan, bool)>> {
        let mut products: Vec<_> = self
            .session_products(plan)
            .into_iter()
            .map(|(id, entry)| (id, entry, true))
            .collect();
        let mut seen: BTreeSet<_> = products.iter().map(|(id, _, _)| id.as_str()).collect();
        for reference in self
            .page_service_authorities()
            .flat_map(|authority| &authority.products)
        {
            let (id, entry) = self
                .product_binding(reference, plan)
                .context("missing preview service module")?;
            if seen.insert(id.as_str()) {
                products.push((id, entry, false));
            }
        }
        Ok(products)
    }

    pub(super) fn role_scopes(&self, alias: &str, requested: &[String]) -> Vec<String> {
        let held = self.actor_roles.get(alias);
        requested
            .iter()
            .filter(|scope| {
                scope
                    .strip_prefix("flow:role:")
                    .is_some_and(|role| held.is_some_and(|roles| roles.contains(role)))
            })
            .cloned()
            .collect()
    }

    /// Keep a preview's product clients and product grants unchanged. The
    /// local issuer gives Session a separate, short-lived token that cannot
    /// reach a product or be passed to a function.
    pub(super) fn bind_session_roles(&self, runtime: &mut Value) -> Result<()> {
        let mut roles = BTreeSet::new();
        for (function, declared) in &self.page_roles {
            let page = &runtime["functions"]["entries"][function.as_str()]["callers"]["page"];
            let supplied: UniqueList<LocalId> = serde_json::from_value(page["roles"].clone())
                .with_context(|| format!("declare the page roles of {function} in Session"))?;
            ensure!(
                supplied.iter().collect::<BTreeSet<_>>() == declared.iter().collect(),
                "the Session page roles for {function} must match service.yaml"
            );
            roles.extend(declared.iter().map(LocalId::as_str));
        }
        // A live edit can add a function to the page while an actor is
        // signed in. Keep that actor's existing permissions across reloads.
        if self.authored_session.is_none() {
            roles.extend(self.actor_roles.values().flatten().map(String::as_str));
        }
        if roles.is_empty() {
            return Ok(());
        }
        let audience = super::session_run::ROLE_AUDIENCE;
        let permissions: BTreeMap<_, _> = roles
            .iter()
            .map(|name| {
                (
                    *name,
                    json!({"audience": audience, "scope":format!("flow:role:{name}")}),
                )
            })
            .collect();
        let mut native = Vec::new();
        for (kind, sign_in) in runtime["signIns"]
            .as_object_mut()
            .context("missing preview sign-ins")?
        {
            if !sign_in["identityProvider"].is_null() {
                continue;
            }
            native.push(kind.clone());
            let scopes = sign_in["scopes"]
                .as_array_mut()
                .context("missing preview sign-in scopes")?;
            for binding in permissions.values() {
                if !scopes.contains(&binding["scope"]) {
                    scopes.push(binding["scope"].clone());
                }
            }
            ensure!(
                scopes.len() <= 16,
                "preview sign-in {kind} can request at most 16 scopes including page roles"
            );
        }
        if native.is_empty() {
            // External providers never issue a permission for a service role.
            return Ok(());
        }
        let mut module = json!({
            "id": "rstack-preview-roles", "audience": audience, "signIns":native,
            "prefix": "/_rstack/person-roles/", "directBrowserAccess":false
        });
        if runtime.get("gateway").is_some() {
            module["upstream"] = json!({"cluster":"preview"});
        }
        let modules = runtime["modules"]
            .as_array_mut()
            .context("missing preview modules")?;
        ensure!(
            modules
                .iter()
                .all(|other| other["id"] != module["id"] && other["audience"] != audience),
            "a product uses the preview's reserved role module or audience"
        );
        modules.push(module);
        runtime["personRoles"] = json!(permissions);
        Ok(())
    }

    pub(super) fn session_functions(
        &self,
        plan: &plan::Plan,
        keys: &SessionServiceKeyRefs,
    ) -> Result<Option<SessionFunctionsBlock>> {
        let products = |references: &[LocalId]| -> Result<Vec<Value>> {
            references
                .iter()
                .map(|product| {
                    let (module, _) = self
                        .product_binding(product, plan)
                        .context("missing preview function module")?;
                    Ok(json!({"product": product, "module": module}))
                })
                .collect()
        };
        let entries = self
            .session_admitted_functions()
            .map(|function| {
                let name = function.id.as_str();
                let callers = self
                    .function_products
                    .get(&function.id)
                    .map_or(&[] as &[LocalId], Vec::as_slice);
                let mut admission = if self.is_public_function(&function.id) {
                    json!({"public": {}})
                } else if self.is_page_function(&function.id) {
                    let roles = self
                        .page_roles
                        .get(&function.id)
                        .context("missing checked page roles, restart the preview")?;
                    let kind = LocalId::new(super::session_run::SIGN_IN).expect("preview sign-in");
                    json!({"page": PageCaller::from_service(roles, vec![kind])
                        .context("invalid preview page binding")?})
                } else {
                    json!({})
                };
                // A machine caller stays with the host. The
                // webhook secret is the file staged at the first start.
                if let (Some(scheme), Some(secret)) = (
                    self.webhook_schemes.get(&function.id),
                    self.webhook_secrets.get(&function.id),
                ) {
                    admission["webhook"] = json!({
                        "scheme": scheme,
                        "secretRef": format!("secret:file/{SECRET_FILE_PREFIX}{secret}"),
                        "delivery": "inline",
                    });
                }
                let mut entry = json!({
                    "prefix": format!("/api/functions/{name}"),
                    "asCaller": products(callers)?,
                    "callers": admission,
                    "timeoutSeconds": function.timeout_seconds,
                });
                if let Some(stream) = &function.stream {
                    entry["stream"] = json!(stream);
                }
                if let Some(authority) = self.function_service_products.get(&function.id) {
                    entry["asService"] = json!({
                        "role": authority.role,
                        "products": products(&authority.products)?,
                    });
                }
                Ok((name.to_owned(), entry))
            })
            .collect::<Result<serde_json::Map<String, Value>>>()?;
        if entries.is_empty() {
            return Ok(None);
        }
        let mut identities = Vec::new();
        for (role, references) in keys {
            let identity = plan
                .function_identities
                .get(role.as_str())
                .context("missing preview service identity")?;
            let default = references
                .values()
                .next()
                .context("missing preview service key")?;
            let mut required_scopes = BTreeMap::new();
            let mut product_signing_keys = BTreeMap::new();
            for (product, reference) in references {
                let entry = self
                    .product_for_reference(product, plan)
                    .context("missing preview service product")?;
                let grant = identity
                    .grant_for(entry)
                    .context("missing preview service grant")?;
                if !grant.scopes.is_empty() {
                    required_scopes.insert(product, &grant.scopes);
                }
                product_signing_keys.insert(product, json!({"signingKeyRef": reference}));
            }
            identities.push(json!({
                "role": role,
                "clientId": identity.client,
                "signingKeyRef": default,
                "productSigningKeys": product_signing_keys,
                "requiredScopes": required_scopes,
            }));
        }
        serde_json::from_value(json!({
            "serviceId": self.service_id,
            "declarationDigest": format!("sha256:{}", self.declaration_digest),
            "entries": entries,
            "serviceIdentities": identities,
        }))
        .context("cannot compile the preview's Session functions")
        .map(Some)
    }

    pub(super) fn service_id(&self) -> Option<&LocalId> {
        self.service_id.as_ref()
    }

    pub(super) fn has_postgres_connections(&self) -> bool {
        self.connections
            .values()
            .any(|connection| connection.kind == service::ConnectionKind::Postgres)
    }

    pub(super) fn function_connection_names(&self) -> BTreeSet<&LocalId> {
        self.manifest_functions
            .iter()
            .flat_map(|function| {
                function
                    .connections
                    .iter()
                    .map(|connection| &connection.name)
            })
            .collect()
    }

    pub(super) fn product_for_reference<'a>(
        &self,
        reference: &LocalId,
        native: &'a plan::Plan,
    ) -> Option<&'a plan::ProductPlan> {
        self.product_binding(reference, native)
            .map(|(_, entry)| entry)
    }

    pub(super) fn product_binding<'a>(
        &self,
        reference: &LocalId,
        native: &'a plan::Plan,
    ) -> Option<(&LocalId, &'a plan::ProductPlan)> {
        if reference == &self.product.id {
            Some((&self.product.id, native.product(self.product.kind())))
        } else {
            let route = self.route_product_for_reference(reference)?;
            Some((&route.id, route.entry_in(native)?))
        }
    }

    fn route_product_for_reference(&self, reference: &LocalId) -> Option<&RouteProduct> {
        self.route_products
            .iter()
            .find(|route| route.function_reference.as_ref().unwrap_or(&route.id) == reference)
    }

    /// Products the actor reaches through a function it may call as a person.
    pub(super) fn actor_function_products<'a>(
        &'a self,
        actor: &'a str,
        native: &'a plan::Plan,
    ) -> impl Iterator<Item = &'a plan::ProductPlan> {
        self.function_products
            .iter()
            .filter(move |(function, _)| {
                self.preview["functionActors"][function.as_str()]
                    .as_array()
                    .is_some_and(|actors| actors.iter().any(|admitted| admitted == actor))
            })
            .flat_map(|(_, references)| references)
            .filter_map(move |reference| self.product_for_reference(reference, native))
    }

    pub(super) fn functions_audience(&self) -> Option<String> {
        self.service_id
            .as_ref()
            .map(registry_thunderid_tooling::function_caller::audience)
    }

    pub(super) fn functions_scopes(&self, client: &str) -> BTreeSet<String> {
        self.machine_callers
            .iter()
            .filter(|(_, callers)| callers.contains_key(client))
            .map(|(name, _)| registry_thunderid_tooling::function_caller::scope(name))
            .collect()
    }

    /// Whether the preview serves any function, and so runs its host.
    pub(super) fn serves_functions(&self) -> bool {
        !self.functions.is_empty()
    }

    #[cfg(test)]
    pub(super) fn machine_callable(&self, name: &str) -> bool {
        self.machine_functions.iter().any(|id| id.as_str() == name)
    }
}

#[cfg(test)]
impl BuildPlan {
    /// A plan that serves `page` functions to the page and `machine`
    /// functions only to machine callers.
    pub(super) fn serving(page: &[&str], machine: &[&str]) -> Self {
        let entry = |name: &&str| {
            (
                name.to_string(),
                format!("/tmp/project/functions/{name}/index.ts"),
            )
        };
        serde_json::from_value(json!({
            "file": "/tmp/project/service.yaml",
            "workspaceRoot": "/tmp/project",
            "ui": {"project": "/tmp/project/web", "output": "/tmp/project/web/dist"},
            "functions": page.iter().chain(machine).map(entry).collect::<BTreeMap<_, _>>(),
            "functionProducts": page.iter().chain(machine).map(|name| (name.to_string(), Vec::<String>::new())).collect::<BTreeMap<_, _>>(),
            "preview": {"actor": "tester", "page": "/", "breg": {}, "functions": page, "machineOnlyFunctions": machine},
            "machineFunctions": machine,
            "product": {"id": "registry", "member": "registry", "project": "/tmp/project",
                "audience": "registry", "profile": "reader"},
            "declarationDigest": "0".repeat(64),
        }))
        .unwrap()
    }

    /// The same plan, with `function` declaring `secrets`.
    pub(super) fn declaring_secrets(mut self, function: &str, secrets: &[&str]) -> Self {
        self.declared_secrets.insert(
            LocalId::new(function).unwrap(),
            secrets
                .iter()
                .map(|name| LocalId::new(*name).unwrap())
                .collect(),
        );
        self
    }

    /// The same plan, with `function` naming `secret` for its webhook.
    pub(super) fn naming_webhook_secret(mut self, function: &str, secret: &str) -> Self {
        self.webhook_secrets.insert(
            LocalId::new(function).unwrap(),
            LocalId::new(secret).unwrap(),
        );
        self
    }
}

/// What the preview serves of the service's functions.
struct ServedFunctions {
    entries: BTreeMap<LocalId, PathBuf>,
    page: Vec<LocalId>,
    public: Vec<LocalId>,
    machine_only: Vec<LocalId>,
    machine: BTreeSet<LocalId>,
    actors: BTreeMap<LocalId, Vec<String>>,
    products: BTreeMap<LocalId, Vec<LocalId>>,
    service_products: BTreeMap<LocalId, FunctionServiceProducts>,
    secrets: BTreeMap<LocalId, Vec<LocalId>>,
    webhook_secrets: BTreeMap<LocalId, LocalId>,
    webhook_schemes: BTreeMap<LocalId, service::WebhookScheme>,
    manifest: Vec<ManifestFunction>,
}

/// Serve every function with a public, page, machine or webhook caller. A
/// function the preview cannot serve, or one that reaches a product the
/// preview does not route, is refused in service.yaml, with every finding at
/// once.
fn serve_functions(
    service: &service::ServicePlan,
    root: &Path,
    multi: bool,
    named_breg: bool,
    actors: &[&str],
    people_roles: &BTreeMap<String, BTreeSet<String>>,
) -> Result<ServedFunctions, Report> {
    let document = service.document();
    let finding = |pointer: &str, code: &str, message: &str, next: &str| {
        document.diagnostic_at_value(Severity::Error, code, pointer, message, next)
    };
    let bregs = service
        .products
        .iter()
        .filter(|product| product.product == "breg")
        .count();
    let mut findings = Vec::new();
    let mut served = ServedFunctions {
        entries: BTreeMap::new(),
        page: Vec::new(),
        public: Vec::new(),
        machine_only: Vec::new(),
        machine: BTreeSet::new(),
        actors: BTreeMap::new(),
        products: BTreeMap::new(),
        service_products: BTreeMap::new(),
        secrets: BTreeMap::new(),
        webhook_secrets: BTreeMap::new(),
        webhook_schemes: BTreeMap::new(),
        manifest: Vec::new(),
    };
    // The preview gateway uses the same default per-function pass cap as Session.
    let pass_cap = PassCaps::default().per_function.get();
    // Let preview actor validation diagnose missing identities first.
    let known_actors =
        !actors.is_empty() && actors.iter().all(|actor| people_roles.contains_key(*actor));
    for function in &service.compiled_functions {
        let id = &function.id;
        let name = id.as_str();
        let at = format!("/functions/{name}");
        if function.limits.total > pass_cap {
            findings.push(finding(
                &format!("{at}/limits/concurrency/total"),
                "rstack.service.function-concurrency-above-pass-cap",
                &format!(
                    "Function {name} exceeds the preview's per-function pass cap of {pass_cap}."
                ),
                "Lower limits.concurrency.total for this function.",
            ));
        }
        if let Some(identity) = &function.as_service {
            for (index, product) in identity.products.iter().enumerate() {
                if !multi && product.kind != ProductKind::Breg {
                    findings.push(finding(
                        &format!("{at}/asService/products/{index}"),
                        "rstack.dev.preview-function-product",
                        &format!("Function {name} reaches {}, a product the preview routes only for actors.", product.name),
                        "Use preview.actors in dev.yaml to reach products beside the primary BReg.",
                    ));
                }
            }
            served.service_products.insert(
                id.clone(),
                FunctionServiceProducts {
                    role: identity.role.clone(),
                    products: identity
                        .products
                        .iter()
                        .map(|product| product.name.clone())
                        .collect(),
                },
            );
        }
        for (index, product) in function.as_caller.iter().enumerate() {
            let product_id = product.name.as_str();
            let (message, next) = match product.kind {
                ProductKind::Breg if bregs == 1 || (multi && named_breg) => continue,
                kind if multi && kind != ProductKind::Breg => continue,
                ProductKind::Breg => (
                    format!("Function {name} reaches {product_id}, but the preview routes one BReg product and this service declares more."),
                    "Keep one BReg project in service.yaml to preview this function.".to_owned(),
                ),
                kind => (
                    format!("Function {name} reaches {product_id}, a {} product the preview routes only for actors.", kind.as_str()),
                    format!("Use preview.actors in dev.yaml, or remove {product_id} from this function's asCaller."),
                ),
            };
            findings.push(finding(
                &format!("{at}/asCaller/{index}"),
                "rstack.dev.preview-function-product",
                &message,
                &next,
            ));
        }
        let entry = &service.functions[id];
        if *entry != root.join(&function.entry) {
            findings.push(finding(
                &at,
                "rstack.dev.preview-function-entry",
                "A preview function needs its entry file directly at functions/<id>/index.ts.",
                "Place the function's index.ts at its declared functions/<id> path, without a link.",
            ));
        }
        served.entries.insert(id.clone(), entry.clone());
        if function.callers.public {
            served.public.push(id.clone());
            served.page.push(id.clone());
        } else if let Some(page) = &function.callers.page {
            served.page.push(id.clone());
            let admitted: Vec<_> = actors
                .iter()
                .filter(|actor| {
                    page.roles.is_empty()
                        || people_roles.get(**actor).is_some_and(|held| {
                            page.roles.iter().any(|role| held.contains(role.as_str()))
                        })
                })
                .map(|actor| (*actor).to_owned())
                .collect();
            if known_actors && !page.roles.is_empty() && admitted.is_empty() {
                findings.push(finding(
                    &format!("{at}/callers/page/roles"),
                    "rstack.service.function-role-no-sign-in",
                    &format!("No preview actor holds a page role for function {name}."),
                    "Assign one of the listed roles to a development person and name that person as a preview actor.",
                ));
            }
            served.actors.insert(id.clone(), admitted);
        }
        if function.callers.machine.is_some() {
            if !served.page.contains(id) {
                served.machine_only.push(id.clone());
            }
            served.machine.insert(id.clone());
        }
        // The pass door uses the reference the function author declared.
        served.products.insert(
            id.clone(),
            function
                .as_caller
                .iter()
                .map(|product| product.name.clone())
                .collect(),
        );
        if !function.secrets.is_empty() {
            served.secrets.insert(id.clone(), function.secrets.clone());
        }
        if let Some(webhook) = &function.callers.webhook {
            served
                .webhook_secrets
                .insert(id.clone(), webhook.secret.clone());
            served.webhook_schemes.insert(id.clone(), webhook.scheme);
        }
        served.manifest.push(ManifestFunction {
            id: id.clone(),
            entry: format!("functions/{name}.mjs"),
            secrets: function.secrets.clone(),
            connections: service.manifest_connections(function),
            store: function.store.clone(),
            timeout_seconds: function.limits.timeout_seconds,
            stream: function.limits.stream.clone(),
            body_bytes: function.limits.body_bytes,
            concurrency: ManifestConcurrency {
                per_caller: function.limits.per_caller,
                total: function.limits.total,
            },
        });
    }
    if served.entries.len() > MAXIMUM_FUNCTIONS {
        findings.push(finding(
            "/functions",
            "rstack.dev.preview-functions",
            "The preview serves at most 64 functions.",
            "Declare at most 64 functions with a page or machine caller.",
        ));
    }
    if findings.is_empty() {
        Ok(served)
    } else {
        Err(document.report_with(findings))
    }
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

    /// Each served function's secrets, and the secret its webhook names,
    /// have a development value in an owner-only file under `fixture/`, and
    /// every value belongs to one.
    fn check_secrets(
        &self,
        root: &Path,
        declared: &BTreeMap<LocalId, Vec<LocalId>>,
        webhooks: &BTreeMap<LocalId, LocalId>,
    ) -> plan::SemanticResult<()> {
        let values = self.secrets.as_ref();
        if values.is_some_and(BTreeMap::is_empty) {
            return plan::refuse(
                "/preview/secrets",
                "This mapping is empty.",
                "Remove secrets, or give each secret a served function declares a value.",
            );
        }
        for (function, names) in declared {
            if let Some(name) = names
                .iter()
                .find(|name| !values.is_some_and(|values| values.contains_key(*name)))
            {
                let (function, name) = (function.as_str(), name.as_str());
                return Err(plan::SemanticRefusal::new(
                    if values.is_some() { "/preview/secrets" } else { "/preview" },
                    format!("Function {function} declares secret {name}, which has no development value."),
                    format!("Add {name} under preview.secrets as secret:file/<file>, with the file in fixture/ beside dev.yaml."),
                ));
            }
        }
        for (function, name) in webhooks {
            if !values.is_some_and(|values| values.contains_key(name)) {
                let (function, name) = (function.as_str(), name.as_str());
                return Err(plan::SemanticRefusal::new(
                    if values.is_some() { "/preview/secrets" } else { "/preview" },
                    format!("Function {function} names webhook secret {name}, which has no development value."),
                    format!("Add {name} under preview.secrets as secret:file/<file>, with the file in fixture/ beside dev.yaml."),
                ));
            }
        }
        for (name, reference) in values.into_iter().flatten() {
            let field = format!("/preview/secrets/{}", name.as_str());
            if !declared.values().flatten().any(|declared| declared == name)
                && !webhooks.values().any(|webhook| webhook == name)
            {
                return plan::refuse(
                    &field,
                    "No function the preview serves declares this secret.",
                    "Remove it, or declare it under secrets of a function in service.yaml.",
                );
            }
            if reference.provider() != SecretProvider::File {
                return plan::refuse(
                    &field,
                    "A preview secret is read from a file.",
                    "Use secret:file/<file>, with an owner-only file in fixture/ beside dev.yaml.",
                );
            }
            super::external_breg::private_fixture(root, reference).map_err(|error| {
                plan::SemanticRefusal::new(
                    &field,
                    format!("{error:#}"),
                    "Write the value to an owner-only regular file in fixture/ beside dev.yaml.",
                )
            })?;
        }
        Ok(())
    }

    pub(super) fn build_plan(
        &self,
        root: &Path,
        native: &plan::Plan,
        people_roles: &BTreeMap<String, BTreeSet<String>>,
    ) -> Result<BuildPlan> {
        self.build_plan_for_issuer(root, native, people_roles, &native.issuer)
    }

    /// The running plan has already resolved its loopback issuer. Rebuilds
    /// retain that runtime authority while checking the authored issuer mode.
    pub(super) fn build_plan_for_issuer(
        &self,
        root: &Path,
        native: &plan::Plan,
        people_roles: &BTreeMap<String, BTreeSet<String>>,
        authored_issuer: &str,
    ) -> Result<BuildPlan> {
        let refusal = || {
            plan::refuse(
            "/preview",
            "A browser preview requires a BReg project or Casework alone in service.yaml, a UI, and issuer run.",
            "Declare the products and UI in service.yaml. Set their audiences and issuer run in dev.yaml. Use preview.actors for Casework.",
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
        // Outside the primary register, the preview reaches products only
        // in actors mode, where each actor can hold a separate product grant.
        let route_kinds = |product: Product| multi && product != Product::Discovery;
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
        let declaration_digest = service.declaration_digest().to_owned();
        let deployment_declaration_digest = service.deployment_declaration_digest().to_owned();
        let access_report = AccessReport::from(&service);
        super::connections::check_mappings(&service.connections, &native.connections)?;
        if service.service_id().is_none()
            && service
                .connections
                .values()
                .any(|connection| connection.kind == service::ConnectionKind::Postgres)
        {
            return plan::refuse(
                "/preview",
                "Development PostgreSQL needs the service ID for its database and role.",
                "Set service.publicService in service.yaml.",
            )
            .map_err(Into::into);
        }
        // Session needs a browser profile for each actor the gateway serves.
        // Diagnose an ineligible actor before checking the page roles it holds.
        let actors = self.actor_names();
        for &actor in &actors {
            if native
                .people
                .get(actor)
                .is_some_and(|person| !native.browser_eligible(actor, person))
            {
                let field = if multi {
                    format!("/preview/actors/{actor}")
                } else {
                    "/preview/actor".to_owned()
                };
                return plan::refuse(
                    &field,
                    "This preview actor is unavailable for browser sign-in.",
                    "Select a person who has not enabled clientCredentials and is not used by a binding.",
                )
                .map_err(Into::into);
            }
        }
        // A function the preview cannot serve is named before the service
        // as a whole is refused.
        let named_breg = native
            .products
            .iter()
            .any(|entry| entry.product == Product::Breg && entry.id.is_some());
        let served = serve_functions(&service, &root, multi, named_breg, &actors, people_roles)?;
        let service_id = service.service_id().cloned();
        if native.application.is_some() {
            return plan::refuse(
                "/preview",
                "A development run cannot combine a browser preview and an application.",
                "Use a second dev.yaml with the same products and a preview. Omit application from that file. Declare ui in service.yaml. From the preview project's directory, run rstack function call FUNCTION --as ROLE with a role in callers.machine.roles. Declare asService for product calls from the CLI. Use the preview page for calls acting as a person through asCaller.",
            )
            .map_err(Into::into);
        }
        let casework_only =
            matches!(native.products.as_slice(), [entry] if entry.product == Product::Casework);
        if casework_only
            && (native.bindings.has_context_provider()
                || service.session.is_some()
                || self
                    .actors
                    .iter()
                    .flat_map(|actors| actors.values())
                    .any(ActorRoutes::reaches_casework)
                || !served.service_products.is_empty()
                || !served.public.is_empty()
                || !served.machine.is_empty()
                || !served.webhook_schemes.is_empty())
        {
            return plan::refuse(
                "/preview",
                "A standalone Casework preview supports the run's sign-in and signed-in page functions only.",
                "Leave each actor's product routes empty and call Casework through asCaller.",
            ).map_err(Into::into);
        }
        if authored_issuer != "run"
            || (!casework_only
                && native
                    .products
                    .iter()
                    .all(|entry| entry.product != Product::Breg))
            || (named_breg && !multi)
            || native
                .products
                .iter()
                .any(|entry| entry.product != Product::Breg && !route_kinds(entry.product))
        {
            return refusal().map_err(Into::into);
        }
        let authored_session = service
            .session
            .as_ref()
            .map(|file| capture_authored_session(file))
            .transpose()?
            .flatten();
        if service.session.is_some() && authored_session.is_none() {
            return plan::refuse(
                "/preview",
                "Checked Session routes need a public page, public function or external sign-in in local browser previews.",
                "Declare a public page, public function or external sign-in, or use a preview service without Session.",
            )
            .map_err(Into::into);
        }
        let Some(ui) = service.ui else {
            return refusal().map_err(Into::into);
        };
        // Flow runs separately under the supervisor. It grants no browser
        // routes or Session tokens, even when it has a machine caller.
        let routed = || {
            service
                .products
                .iter()
                .filter(|product| product.product != "flow")
        };
        let kind = |product: &service::Product| Product::from_name(product.product);
        let native_entry = |product: &service::Product| {
            native.products.iter().find(|entry| {
                Some(entry.product) == kind(product)
                    && entry.id.as_ref().is_none_or(|id| id == &product.id)
            })
        };
        if service.file != service_file
            || service
                .products
                .iter()
                .filter(|product| product.product == "breg")
                .count()
                != native
                    .products
                    .iter()
                    .filter(|entry| entry.product == Product::Breg)
                    .count()
            || routed().any(|product| {
                kind(product)
                    .is_none_or(|product| product != Product::Breg && !route_kinds(product))
                    || native_entry(product).is_none()
            })
        {
            return refusal().map_err(Into::into);
        }
        let ui_inputs = [ui.project.join("src/page.ts"), ui.project.join("public")];
        let has_builtin_page = ui_inputs[0].is_file()
            && ui_inputs[1].is_dir()
            && ui_inputs.iter().all(|path| {
                path.canonicalize()
                    .is_ok_and(|canonical| canonical == *path)
            });
        if ui.project == root
            || (ui.dev.is_none() && ui.build.is_none() && !has_builtin_page)
            || ui.output.starts_with(ui.project.join("src"))
            || ui.output.starts_with(ui.project.join("public"))
        {
            return plan::refuse(
                "/preview",
                "The preview needs a UI subdirectory with src/page.ts, public/, and a separate output directory.",
                "Set ui.project and ui.output in service.yaml and add the preview page sources.",
            ).map_err(Into::into);
        }
        let legacy = native.bindings.has_context_provider()
            || served
                .page
                .iter()
                .any(|id| served.service_products.contains_key(id));
        let primary_kind = if casework_only {
            Product::Casework
        } else {
            Product::Breg
        };
        let primary_product = native.product(primary_kind);
        let profile = match (&self.actor, &self.actors) {
            (Some(actor), None) => {
                let Some(person) = native.people.get(actor.as_str()) else {
                    return plan::refuse(
                        "/preview/actor",
                        "The preview actor is not a declared synthetic identity.",
                        "Name a person declared in people.",
                    )
                    .map_err(Into::into);
                };
                person
                    .grant_for(primary_product)
                    .map(|grant| grant.profile.clone())
            }
            (None, Some(actors)) => {
                check_actors(native, actors, legacy)?;
                for function in &service.compiled_functions {
                    for actor in served.actors.get(&function.id).into_iter().flatten() {
                        let person = &native.people[actor];
                        for reference in &function.as_caller {
                            let entry = native.products.iter().find(|entry| {
                                entry.product.name() == reference.kind.as_str()
                                    && entry
                                        .id
                                        .as_ref()
                                        .is_none_or(|id| Some(id) == reference.project.as_ref())
                            });
                            if entry.is_none_or(|entry| legacy && person.grant_for(entry).is_none())
                            {
                                return plan::refuse(
                                    &format!("/preview/actors/{actor}"),
                                    &format!(
                                        "Preview actor {actor} has no grant for product {} reached by function {}.",
                                        reference.name, function.id
                                    ),
                                    "Give the person a role for the product, or restrict the function's page callers.",
                                )
                                .map_err(Into::into);
                            }
                        }
                    }
                }
                actors
                    .keys()
                    .filter_map(|actor| native.people.get(actor.as_str()))
                    .find_map(|actor| actor.grant_for(primary_product))
                    .map(|grant| grant.profile.clone())
            }
            _ => None,
        };
        if legacy && profile.is_none() {
            return plan::refuse(
                "/preview/actor",
                "The preview actor needs a BReg grant.",
                "Select a declared synthetic development identity with a checked BReg grant.",
            )
            .map_err(Into::into);
        }
        if !valid_page(&self.page) {
            return plan::refuse(
                "/preview/page",
                "The page needs a local literal path.",
                "Use a path such as /check.html.",
            )
            .map_err(Into::into);
        }
        if let Some(routes) = &self.breg {
            check_routes(Product::Breg, routes, "/preview/breg")?;
        }
        self.check_secrets(&root, &served.secrets, &served.webhook_secrets)?;
        check_casework_hooks(native, &root, &served.webhook_schemes)?;
        let adapter_project = service
            .products
            .iter()
            .find(|product| product.product == "adapter")
            .map(|product| product.project.clone());
        let primary = service
            .products
            .iter()
            .find(|product| product.product == primary_kind.name())
            .context("missing preview product")?;
        let mut registers = Vec::new();
        let mut route_products = Vec::new();
        let mut single_kinds = BTreeSet::new();
        for product in routed() {
            let entry = native_entry(product).context("missing native preview project")?;
            if entry.id.is_none() && !single_kinds.insert(entry.product) {
                return plan::refuse(
                    "/preview/actors",
                    "An actors preview reaches one project of each routed product.",
                    "Keep one native project for each product kind in service.yaml.",
                )
                .map_err(Into::into);
            }
            ensure!(
                product.project == root.join(&entry.project).canonicalize()?,
                "A service product changed while reading the development plan. Start again."
            );
            if product.id == primary.id {
                continue;
            }
            if entry.product == Product::Breg {
                registers.push(PreviewRegister {
                    id: product.id.clone(),
                    member: product
                        .member
                        .clone()
                        .context("missing BReg client member")?,
                    project: product.project.clone(),
                });
            }
            let function_reference = (entry.id.is_none() && entry.product == Product::Evidence)
                .then(|| {
                    LocalId::new(entry.product.name()).expect("product kind is a local identifier")
                })
                .filter(|reference| reference != &product.id);
            route_products.push(RouteProduct {
                id: product.id.clone(),
                kind: entry.product.name().to_owned(),
                function_reference,
                audience: entry.audience.clone(),
            });
        }
        route_products.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.id.cmp(&b.id)));
        ensure!(
            declaration == read_declaration()?
                && service::declaration_digest(&declaration) == declaration_digest,
            "The service declaration changed while checking the preview. Start again."
        );
        // The gateway reads the authored preview with the callers and actors
        // service.yaml declares. Secret references stay in the run.
        let mut gateway = serde_json::to_value(self)?;
        let policy = gateway
            .as_object_mut()
            .context("the preview is a mapping")?;
        policy.remove("secrets");
        policy.insert("functions".into(), json!(served.page));
        if !served.public.is_empty() {
            policy.insert("publicFunctions".into(), json!(served.public));
        }
        policy.insert("machineOnlyFunctions".into(), json!(served.machine_only));
        if !served.webhook_schemes.is_empty() {
            policy.insert(
                "webhookFunctions".into(),
                json!(served.webhook_schemes.keys().collect::<Vec<_>>()),
            );
        }
        policy.insert("functionActors".into(), json!(served.actors));
        let mut machine_callers = BTreeMap::new();
        if let Some(id) = &service_id {
            for function in &service.compiled_functions {
                let mut callers = BTreeMap::new();
                if let Some(machine) = &function.callers.machine {
                    if machine.roles.is_empty() {
                        callers.insert(
                            format!("{id}-functions-caller"),
                            MachineCaller {
                                kind: "machine".to_owned(),
                                role: None,
                            },
                        );
                    }
                    for role in &machine.roles {
                        callers.insert(
                            format!("{id}-functions-caller-{role}"),
                            MachineCaller {
                                kind: "machine".to_owned(),
                                role: Some(role.clone()),
                            },
                        );
                    }
                }
                if !callers.is_empty() {
                    machine_callers.insert(function.id.clone(), callers);
                }
            }
        }
        if !machine_callers.is_empty() {
            let id = service_id
                .as_ref()
                .expect("machine functions name a service");
            let audience = registry_thunderid_tooling::function_caller::audience(id);
            if native
                .products
                .iter()
                .any(|entry| entry.audience == audience)
                || machine_callers
                    .values()
                    .flat_map(BTreeMap::keys)
                    .any(|client| {
                        native
                            .people
                            .values()
                            .chain(native.function_identities.values())
                            .any(|person| &person.client == client)
                    })
            {
                return plan::refuse("/preview", "The functions audience or machine client overlaps a product audience or caller.",
                    "Use distinct development product audiences and client identifiers.").map_err(Into::into);
            }
        }
        let proposal_author_profiles =
            self.actors
                .iter()
                .flatten()
                .filter(|(_, routes)| {
                    routes.breg.post.iter().any(|path| {
                        path.starts_with("/v1/actions/") && path.ends_with("/proposals")
                    })
                })
                .filter_map(|(actor, _)| {
                    native.people[actor.as_str()]
                        .grant_for(native.product(Product::Breg))
                        .map(|grant| grant.profile.clone())
                })
                .collect();

        Ok(BuildPlan {
            file: service.file,
            workspace_root: service.workspace_root,
            ui,
            functions: served.entries,
            function_products: served.products,
            page_roles: service
                .compiled_functions
                .iter()
                .filter_map(|function| {
                    function
                        .callers
                        .page
                        .as_ref()
                        .map(|page| (function.id.clone(), page.roles.clone()))
                })
                .collect(),
            actor_roles: actors
                .iter()
                .filter_map(|actor| {
                    people_roles
                        .get(*actor)
                        .map(|roles| ((*actor).to_owned(), roles.clone()))
                })
                .collect(),
            preview: gateway,
            machine_functions: served.machine,
            machine_callers,
            function_service_products: served.service_products,
            declared_secrets: served.secrets,
            webhook_secrets: served.webhook_secrets,
            webhook_schemes: served.webhook_schemes,
            product: PreviewProduct {
                id: primary.id.clone(),
                client: if casework_only {
                    PreviewClient::Kind(Product::Casework)
                } else {
                    PreviewClient::Member(
                        primary
                            .member
                            .clone()
                            .context("missing preview client member")?,
                    )
                },
                project: primary.project.clone(),
                audience: primary_product.audience.clone(),
                profile,
            },
            declaration_digest,
            authored_session,
            deployment_declaration_digest,
            warnings: service.warnings,
            access_report: Some(access_report),
            proposal_author_profiles,
            registers,
            route_products,
            adapter_project,
            service_id,
            connections: service.connections,
            store: (!service.store.is_empty()).then_some(ManifestStore {
                collections: service.store,
            }),
            manifest_functions: served.manifest,
        })
    }
}

fn capture_authored_session(file: &Path) -> Result<Option<AuthoredSession>> {
    let bytes = plan::read(file, registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64)?;
    let Some(document) = Reader::new(file.display().to_string()).scan(&bytes)? else {
        return Ok(None);
    };
    let document = document.to_json_value();
    let external = document["signIns"].as_object().is_some_and(|sign_ins| {
        sign_ins.values().any(|kind| {
            kind.get("identityProvider")
                .is_some_and(|provider| !provider.is_null())
        })
    });
    let public_page = document["pages"]
        .as_array()
        .is_some_and(|pages| pages.iter().any(|page| page["public"] == true));
    let public_function = document["functions"]["entries"]
        .as_object()
        .is_some_and(|entries| {
            entries
                .values()
                .any(|function| function["callers"]["public"].is_object())
        });
    Ok(
        (external || public_page || public_function).then(|| AuthoredSession {
            file: file.to_owned(),
            digest: registry_platform_config::sha256_uri(&bytes),
        }),
    )
}

fn check_session_ui_pages(
    source: &registry_platform_yaml::Document,
    use_dev_ui: bool,
) -> Result<()> {
    if !use_dev_ui {
        return Ok(());
    }
    let document = source.to_json_value();
    let pages = document["pages"].as_array().into_iter().flatten();
    let root = pages.clone().enumerate().find(|(_, page)| {
        page["prefix"].as_str() == Some("/") && page["match"].as_str() != Some("exact")
    });
    let Some((index, root_page)) = root else {
        return Ok(());
    };
    let Some(root_kind) = root_page["signIn"].as_str() else {
        return Ok(());
    };
    let mixed_root = pages
        .filter_map(|page| page["signIn"].as_str())
        .any(|kind| kind != root_kind);
    if !mixed_root {
        return Ok(());
    }
    let pointer = format!("/pages/{index}/match");
    let diagnostic = source.diagnostic_at_value(
        Severity::Error,
        "rstack.dev.invalid-plan",
        &pointer,
        "A live development UI cannot share a root page that holds every path with pages of another sign-in kind.",
        "Set match: exact on the root page so / belongs to that page and the development server's files are shared by the signed-in pages, or remove ui.dev to start the built preview.",
    );
    Err(source.report_with([diagnostic]).into())
}

/// Bounded literal /v1/ paths with at most one product ID placeholder and
/// one custom method on the last segment.
fn check_routes(product: Product, routes: &Routes, field: &str) -> plan::SemanticResult<()> {
    for (method, routes) in routes.by_method() {
        if routes.len() > 64
            || routes
                .iter()
                .any(|route| !route.starts_with("/v1/") || !valid_path(route, true))
        {
            return plan::refuse(
                &format!("{field}/{method}"),
                "Preview routes need bounded literal product paths.",
                "Use /v1/ paths with at most one {recordId}, {record_id}, {taskId} or {requestId} segment, at most one each of {revision}, {period} and {version}, and at most one custom method such as :live on the last segment, without query strings.",
            );
        }
    }
    if !routes.patch.is_empty()
        && (product != Product::Breg || !routes.patch.iter().all(|path| proposal_upload(path)))
    {
        return plan::refuse(
            &format!("{field}/patch"),
            "PATCH is available only for BReg proposal attachments.",
            "Under breg.patch, use /v1/proposals/{recordId}/attachments/ followed by a literal slot ID.",
        );
    }
    Ok(())
}

fn proposal_upload(path: &str) -> bool {
    matches!(
        path.split('/').collect::<Vec<_>>()[..],
        ["", "v1", "proposals", id, "attachments", slot]
            if (id_placeholder(id) || (id.len() == 36 && uuid::Uuid::try_parse(id).is_ok()))
                && LocalId::new(slot).is_ok()
    )
}

/// A page may place a document and read one exact version.
fn check_document_routes(routes: &Routes, field: &str) -> plan::SemanticResult<()> {
    const ALLOWED: &[(&str, &str)] = &[
        ("post", "/v1/documents"),
        ("put", "/v1/uploads/{uploadId}/content"),
        ("get", "/v1/documents/{documentId}"),
        (
            "get",
            "/v1/documents/{documentId}/versions/{versionId}/content",
        ),
    ];
    for (method, paths) in routes.by_method() {
        for (index, path) in paths.iter().enumerate() {
            if !ALLOWED.contains(&(method, path.as_str())) {
                let choices = ALLOWED
                    .iter()
                    .map(|(verb, route)| format!("{} {route}", verb.to_ascii_uppercase()))
                    .collect::<Vec<_>>()
                    .join(", ");
                return plan::refuse(
                    &format!("{field}/{method}/{index}"),
                    "This Document Store route is not available in a preview.",
                    &format!("Choose one of these routes: {choices}."),
                );
            }
        }
    }
    Ok(())
}

/// Each actor is a declared synthetic identity with bounded literal paths.
/// Actor addresses also need BReg and routed product grants because they
/// prepare those credentials ahead of time.
fn check_actors(
    native: &plan::Plan,
    actors: &BTreeMap<LocalId, ActorRoutes>,
    legacy: bool,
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
        if legacy && person.grant_for(native.product(Product::Breg)).is_none() {
            return plan::refuse(
                &field,
                "Each preview actor needs a BReg grant.",
                "Give the person a BReg role.",
            );
        }
        for (product, routes) in routes.by_product() {
            let field = format!("{field}/{}", product.name());
            if !routes.is_empty() {
                let Some(entry) = native
                    .products
                    .iter()
                    .find(|entry| entry.product == product)
                else {
                    return plan::refuse(
                        &field,
                        "The preview routes a product this service does not declare.",
                        "Declare the product in service.yaml or remove its paths.",
                    );
                };
                if legacy && person.grant_for(entry).is_none() {
                    return plan::refuse(
                        &field,
                        "The preview actor has no grant for this product.",
                        "Give the person a role for this product, or remove its paths.",
                    );
                }
            }
            if product == Product::Documents {
                check_document_routes(routes, &field)?;
            } else {
                check_routes(product, routes, &field)?;
            }
        }
    }
    Ok(())
}

/// The authorization files a preview run writes: one per function service
/// role and product it reaches. Registry Session holds every browser person's
/// credentials, so a preview writes none for them.
pub(super) struct PreviewAuthorization {
    pub services: BTreeMap<String, BTreeMap<String, PathBuf>>,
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

fn id_placeholder(part: &str) -> bool {
    matches!(
        part,
        "{recordId}" | "{record_id}" | "{taskId}" | "{requestId}"
    )
}

pub(super) fn valid_path(path: &str, parameter: bool) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let mut identifier = false;
    let mut revision = false;
    let mut period = false;
    let mut version = false;
    let last = rest.split('/').count() - 1;
    path.len() <= 256
        && rest.split('/').enumerate().all(|(index, part)| {
            if parameter {
                if id_placeholder(part) {
                    return !std::mem::replace(&mut identifier, true);
                }
                let once = match part {
                    "{revision}" => Some(&mut revision),
                    "{period}" => Some(&mut period),
                    "{version}" => Some(&mut version),
                    _ => None,
                };
                if let Some(seen) = once {
                    return !std::mem::replace(seen, true);
                }
            }
            let literal = match part.split_once(':') {
                Some((literal, method)) if parameter && index == last && custom_method(method) => {
                    literal
                }
                Some(_) => return false,
                None => part,
            };
            literal.len() <= 128
                && literal
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && literal
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
}

pub(super) fn authorization(
    root: &Path,
    input: &RunInput,
    signer: &Issuer,
    run_expires: u64,
    service_credential: impl Fn(&str, &str, u64) -> Result<PrivateKeyJwtConfig>,
) -> Result<PreviewAuthorization> {
    ensure!(input.plan.preview.is_some(), "missing preview");
    let expires = issuer::token_expiry(run_expires, clock()?);
    let write = |path: PathBuf, person, entry: &plan::ProductPlan| -> Result<PathBuf> {
        let bearer = signer.token_for_project(input, person, entry, expires)?;
        write_private(
            &path,
            Zeroizing::new(format!("Authorization: Bearer {}\n", &*bearer)).as_bytes(),
        )?;
        Ok(path)
    };
    let mut written = PreviewAuthorization {
        services: BTreeMap::new(),
    };
    if let Some(build) = &input.preview {
        let mut token_runtime = None;
        for (role, person) in &input.plan.function_identities {
            let mut files = BTreeMap::new();
            for product in build
                .plan
                .local_service_authorities()
                .filter(|identity| identity.role.as_str() == role)
                .flat_map(|identity| &identity.products)
                .collect::<BTreeSet<_>>()
            {
                let entry = build
                    .plan
                    .product_for_reference(product, &input.plan)
                    .context("missing preview service product")?;
                let grant = person
                    .grant_for(entry)
                    .context("missing preview service grant")?;
                let file = root.join(format!(
                    "{AUTHORIZATION_FILE}-service-{}-{role}-{}",
                    role.len(),
                    entry.key()
                ));
                let file = if grant.scopes.is_empty() {
                    write(file, person, entry)?
                } else {
                    if token_runtime.is_none() {
                        token_runtime = Some(
                            tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()?,
                        );
                    }
                    let line = token_runtime
                        .as_ref()
                        .expect("runtime for scoped preview credentials")
                        .block_on(scoped_authorization_line(
                            service_credential(role, product.as_str(), run_expires),
                            role,
                            product.as_str(),
                            &entry.audience,
                            grant,
                            run_expires,
                        ))?;
                    write_private(&file, line.as_bytes())?;
                    file
                };
                files.insert(product.as_str().to_owned(), file);
            }
            if !files.is_empty() {
                written.services.insert(role.clone(), files);
            }
        }
    }
    Ok(written)
}

async fn scoped_authorization_line(
    config: Result<PrivateKeyJwtConfig>,
    role: &str,
    product: &str,
    audience: &str,
    grant: &plan::Grant,
    run_expires: u64,
) -> Result<Zeroizing<String>> {
    let guidance = |scopes: &[String]| {
        format!(
            "Function service role {role} could not acquire scope {} for {product}. Check requiredScopes on access profile {}.",
            scopes.join(", "),
            grant.profile
        )
    };
    let missing = Arc::new(OnceLock::new());
    let recorded = missing.clone();
    let config = config.with_context(|| guidance(&grant.scopes))?;
    let provider = PrivateKeyJwt::new(config.with_client_credentials_scope_check(move |scopes| {
        recorded.get_or_init(|| {
            scopes
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect::<Vec<_>>()
        });
    }))
    .with_context(|| guidance(&grant.scopes))?;
    let token = provider
        .bearer_token()
        .await
        .with_context(|| guidance(missing.get().unwrap_or(&grant.scopes)))?;
    let authorization = token.authorization_header_value();
    let header = authorization
        .to_str()
        .context("the development issuer returned an unreadable service token")?;
    let claims = header
        .strip_prefix("Bearer ")
        .and_then(unverified_jwt_claims)
        .context("the development issuer returned an unreadable service token")?;
    let audience_matches = match &claims["aud"] {
        Value::String(value) => value == audience,
        Value::Array(values) => values.len() == 1 && values[0].as_str() == Some(audience),
        _ => false,
    };
    let now = clock()?;
    ensure!(
        audience_matches
            && claims["exp"]
                .as_u64()
                .is_some_and(|expiry| now < expiry && expiry <= run_expires),
        "Function service role {role} received an unusable token for {product}."
    );
    Ok(Zeroizing::new(format!("Authorization: {header}\n")))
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
service:
  manifest: manifest.yaml
  publicService: permits
products:
  breg:
    projects:
      permits: {path: project}
  casework: {path: casework}
  evidence:
    projects:
      permit-check: {path: evidence}
ui: {project: web, output: dist}
roles:
  applicant:
    actorKind: human
    accessProfiles: {breg: [permit-applicant]}
  officer:
    actorKind: human
    accessProfiles: {breg: [permit-reader]}
  flow:
    actorKind: service
    accessProfiles: {breg: [permit-reader]}
functions:
  assess-permit:
    asCaller: [permits]
";

    /// A service with BReg, Casework and Evidence, a UI and one
    /// function, with stub native manifests.
    fn project(root: &Path) {
        for (directory, file) in [
            ("project", "registry.yaml"),
            ("casework", "casework.yaml"),
            ("evidence", "evidence.yaml"),
            ("web/src", "page.ts"),
            ("functions/assess-permit", "index.ts"),
            (".", "manifest.yaml"),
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
                {"product": "evidence", "project": "evidence", "audience": "urn:checks"}
            ],
            "people": {
                "applicant": {"subject": "applicant", "client": "applicant-client", "grants": {
                    "breg": grant("permit-applicant"), "casework": grant("permit-requester"),
                    "evidence": grant("permit-reader")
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
            "actors": {
                "applicant": {
                    "breg": {"post": ["/v1/actions/submit-application"]},
                    "casework": {"post": ["/v1/review-tasks/{taskId}/decisions"]},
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

    #[test]
    fn flow_hosts_do_not_add_browser_routes() {
        let built = build_with(actors(), |root| {
            fs::create_dir(root.join("desk")).unwrap();
            fs::write(root.join("desk/flow.yaml"), "{}").unwrap();
            fs::write(
                root.join("service.yaml"),
                SERVICE.replace(
                    "products:",
                    "products:\n  flow: {projects: {desk: {path: desk}}}",
                ),
            )
            .unwrap();
        })
        .unwrap();
        assert_eq!(
            built.route_products.len(),
            build(actors()).unwrap().route_products.len()
        );
    }

    #[test]
    fn a_proposal_author_outside_the_browser_actor_map_is_not_exported() {
        let start = "/v1/actions/submit-application/proposals";
        let mut preview = actors();
        preview["actors"]["applicant"]["breg"]["post"] = json!([start]);
        let authored = build(preview.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&authored).unwrap()["proposalAuthorProfiles"],
            json!(["permit-applicant"])
        );

        // The applicant's development grant still exists, but that person no
        // longer has a browser origin.
        preview["actors"]
            .as_object_mut()
            .unwrap()
            .remove("applicant");
        let authorless = build(preview).unwrap();
        let exported = serde_json::to_value(&authorless).unwrap();
        assert!(exported.get("proposalAuthorProfiles").is_none());
        assert!(exported["preview"]["actors"].get("applicant").is_none());
        assert_eq!(
            exported["preview"]["actors"]["officer"]["breg"]["post"],
            json!([])
        );
    }

    #[test]
    fn captured_preview_plan_preserves_checked_deployment_digest() {
        let built = build_with(actors(), |root| {
            let original_ui = "ui: {project: web, output: dist}";
            let live_ui = "ui:\n  project: web\n  output: dist\n  dev:\n    command: [node, --version]\n    url: http://127.0.0.1:5173/";
            assert!(SERVICE.contains(original_ui));
            fs::write(root.join("service.yaml"), SERVICE.replace(original_ui, live_ui)).unwrap();
        })
        .unwrap();
        assert_ne!(
            built.declaration_digest,
            built.deployment_declaration_digest
        );
        let mut serialized = serde_json::to_value(&built).unwrap();
        let captured: BuildPlan = serde_json::from_value(serialized.clone()).unwrap();
        assert_eq!(
            captured.deployment_declaration_digest,
            built.deployment_declaration_digest
        );
        assert_eq!(captured.declaration_digest, built.declaration_digest);

        serialized
            .as_object_mut()
            .unwrap()
            .remove("deploymentDeclarationDigest");
        assert!(serde_json::from_value::<BuildPlan>(serialized).is_ok());
    }

    /// The service roles each development person holds.
    fn people_roles() -> BTreeMap<String, BTreeSet<String>> {
        BTreeMap::from([
            (
                "applicant".to_owned(),
                BTreeSet::from(["applicant".to_owned()]),
            ),
            ("officer".to_owned(), BTreeSet::from(["officer".to_owned()])),
        ])
    }

    fn build_with(preview: Value, edit: impl FnOnce(&Path)) -> Result<BuildPlan> {
        let root = tempfile::tempdir().unwrap();
        project(root.path());
        edit(root.path());
        let plan = native(preview);
        plan.preview
            .as_ref()
            .unwrap()
            .build_plan(root.path(), &plan, &people_roles())
    }

    fn casework_only_project(root: &Path) -> (plan::Plan, BTreeMap<String, BTreeSet<String>>) {
        for file in [
            "manifest.yaml",
            "casework.yaml",
            "web/src/page.ts",
            "functions/inbox/index.ts",
        ] {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "{}\n").unwrap();
        }
        fs::create_dir_all(root.join("web/public")).unwrap();
        fs::write(
            root.join("service.yaml"),
            "\
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: reviews}
products: {casework: {path: .}}
ui: {project: web, output: dist}
roles:
  staff: {actorKind: human, accessProfiles: {casework: [staff]}}
  requester: {actorKind: service, accessProfiles: {casework: [requester]}}
functions:
  inbox:
    asCaller: [casework]
    callers: {page: {roles: [staff]}}
",
        )
        .unwrap();
        let roles = BTreeMap::from([
            ("staff".to_owned(), BTreeSet::from(["staff".to_owned()])),
            (
                "requester".to_owned(),
                BTreeSet::from(["requester".to_owned()]),
            ),
        ]);
        let plan: plan::Plan = serde_json::from_value(json!({
            "issuer": "run",
            "products": [{"product": "casework", "project": ".", "audience": "urn:review"}],
            "people": {
                "staff": {"subject": "staff", "client": "workbench",
                    "grants": {"casework": {"profile": "staff", "scopes": ["casework:staff"]}}},
                "requester": {"subject": "requester", "client": "producer", "client_credentials": true,
                    "grants": {"casework": {"profile": "requester", "scopes": ["casework:request"]}}}
            },
            "journeyFile": "dev-journeys.yaml",
            "preview": {"page": "/", "actors": {"staff": {}}}
        }))
        .unwrap();
        (plan, roles)
    }

    fn check_ineligible_requester(actors: Value) {
        let root = tempfile::tempdir().unwrap();
        let (plan, roles) = casework_only_project(root.path());
        let preview: Preview =
            serde_json::from_value(json!({"page": "/", "actors": actors})).unwrap();
        let error = refusal(preview.build_plan(root.path(), &plan, &roles));
        assert!(
            error.starts_with("dev.yaml /preview/actors/requester: "),
            "{error}"
        );
        assert!(error.contains("browser sign-in"), "{error}");
        assert!(error.contains("clientCredentials"), "{error}");
    }

    #[test]
    fn preview_actor_eligibility_rejects_a_machine_among_people() {
        check_ineligible_requester(json!({"staff": {}, "requester": {}}));
    }

    #[test]
    fn preview_actor_eligibility_names_the_machine_before_checking_page_roles() {
        check_ineligible_requester(json!({"requester": {}}));
    }

    #[test]
    fn preview_actor_eligibility_preserves_unbound_service_aliases_without_client_credentials() {
        let root = tempfile::tempdir().unwrap();
        let (mut plan, roles) = casework_only_project(root.path());
        plan.people.get_mut("requester").unwrap().client_credentials = false;
        let preview: Preview = serde_json::from_value(json!({
            "page": "/", "actors": {"staff": {}, "requester": {}}
        }))
        .unwrap();
        let build = preview.build_plan(root.path(), &plan, &roles).unwrap();
        assert_eq!(
            preview.browser_actors(&plan).collect::<Vec<_>>(),
            ["requester", "staff"]
        );
        assert_eq!(build.preview["functionActors"]["inbox"], json!(["staff"]));
    }

    #[test]
    fn preview_actor_eligibility_rejects_a_bound_identity() {
        let root = tempfile::tempdir().unwrap();
        project(root.path());
        let plan = native_with(
            actors(),
            json!({"bregReviewAuthority": {"id": "review", "producer": "permits", "identity": "applicant"}}),
        );
        plan.bindings.validate(&plan).unwrap();
        let preview = plan.preview.as_ref().unwrap();
        let error = refusal(preview.build_plan(root.path(), &plan, &people_roles()));
        assert!(
            error.starts_with("dev.yaml /preview/actors/applicant: "),
            "{error}"
        );
        assert!(error.contains("binding"), "{error}");
    }

    #[test]
    fn preview_actor_eligibility_checks_the_single_breg_actor() {
        let root = tempfile::tempdir().unwrap();
        project(root.path());
        let service = SERVICE.replace(
            "  casework: {path: casework}\n  evidence:\n    projects:\n      permit-check: {path: evidence}\n",
            "",
        );
        fs::write(root.path().join("service.yaml"), service).unwrap();
        let mut plan = native(json!({"page": "/", "actor": "worker", "breg": {}}));
        plan.products.retain(|entry| entry.product == Product::Breg);
        plan.people = serde_json::from_value(json!({
            "worker": {"subject": "worker", "client": "worker-client", "grants": {"breg": grant("permit-reader")}}
        })).unwrap();
        let roles = BTreeMap::from([("worker".to_owned(), BTreeSet::from(["flow".to_owned()]))]);
        let preview = plan.preview.as_ref().unwrap();
        preview.build_plan(root.path(), &plan, &roles).unwrap();
        plan.people.get_mut("worker").unwrap().client_credentials = true;
        let error = refusal(preview.build_plan(root.path(), &plan, &roles));
        assert!(error.starts_with("dev.yaml /preview/actor: "), "{error}");
        assert!(error.contains("clientCredentials"), "{error}");
    }

    #[test]
    fn casework_only_preview_binds_the_declared_page_function_without_register_routes() {
        let root = tempfile::tempdir().unwrap();
        let (plan, roles) = casework_only_project(root.path());
        let preview = plan.preview.as_ref().unwrap();
        let build = preview.build_plan(root.path(), &plan, &roles).unwrap();
        let serialized = serde_json::to_value(&build).unwrap();
        assert_eq!(serialized["product"]["kind"], "casework");
        assert!(serialized["product"].get("member").is_none());
        assert!(serialized.get("registers").is_none());
        assert_eq!(
            serialized["preview"]["functionActors"]["inbox"],
            json!(["staff"])
        );
        assert!(!preview.allows_casework("staff", "GET", "/v1/review-tasks"));
        let captured: BuildPlan = serde_json::from_value(serialized).unwrap();
        assert!(captured.product.person_audience().is_none());
        let modules = captured.session_modules(&plan).unwrap();
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].product, "casework");
        assert_eq!(modules[0].audience, "urn:review");
        let functions = captured
            .session_functions(&plan, &SessionServiceKeyRefs::new())
            .unwrap()
            .unwrap();
        let functions = serde_json::to_value(functions).unwrap();
        assert_eq!(
            functions["entries"]["inbox"]["asCaller"],
            json!([{"product": "casework", "module": "casework"}])
        );
        assert!(functions["entries"]["inbox"].get("asService").is_none());

        for invalid in [
            json!({"page": "/", "actor": "staff", "breg": {}}),
            json!({"page": "/", "actors": {"staff": {"breg": {"get": ["/v1/registry"]}}}}),
            json!({"page": "/", "actors": {"staff": {"casework": {"get": ["/v1/review-tasks"]}}}}),
            json!({"page": "/", "actors": {"unknown": {}}}),
        ] {
            let invalid: Preview = serde_json::from_value(invalid).unwrap();
            assert!(invalid.build_plan(root.path(), &plan, &roles).is_err());
        }
        assert!(preview
            .build_plan_for_issuer(root.path(), &plan, &roles, "https://issuer.invalid")
            .is_err());
    }

    #[test]
    #[ignore = "requires a built Registry Session executable in RSTACK_SESSION_BIN"]
    fn casework_only_preview_passes_the_registry_session_checker() {
        use super::super::session_run::{PreviewCallContext, SessionRuntime};
        let root = tempfile::tempdir().unwrap();
        let run = root.path().canonicalize().unwrap();
        let (plan, roles) = casework_only_project(&run);
        let build = plan
            .preview
            .as_ref()
            .unwrap()
            .build_plan(&run, &plan, &roles)
            .unwrap();
        let functions = build
            .session_functions(&plan, &SessionServiceKeyRefs::new())
            .unwrap()
            .unwrap();
        let mut document = SessionRuntime {
            run_id: "00000000000040008000000000000123",
            call_context: &PreviewCallContext::prepare(&run, "http://127.0.0.1:41000").unwrap(),
            issuer: "http://127.0.0.1:41001",
            public: "127.0.0.1:41002".parse().unwrap(),
            check: "127.0.0.1:41003".parse().unwrap(),
            pass: Some("127.0.0.1:41004".parse().unwrap()),
            webhook: None,
            store: registry_platform_config::DatabaseTransport::LoopbackPlaintext,
            person_audience: build.product.person_audience(),
            modules: &build.session_modules(&plan).unwrap(),
            scopes: &plan.people["staff"].grants[&Product::Casework].scopes,
            functions: Some(&functions),
            review: None,
            function_gateway: None,
        }
        .document(&run);
        build.bind_session_roles(&mut document).unwrap();
        assert_eq!(document["personRoles"]["staff"]["scope"], "flow:role:staff");
        assert!(document["signIns"]["preview"]["scopes"]
            .as_array()
            .unwrap()
            .contains(&json!("flow:role:staff")));
        assert!(document.get("personAudience").is_none());
        let path = run.join("session.json");
        write_private(&path, &serde_json::to_vec(&document).unwrap()).unwrap();
        let checker = std::env::var_os("RSTACK_SESSION_BIN").expect("set RSTACK_SESSION_BIN");
        let output = std::process::Command::new(checker)
            .args(["--posture", "development", "--runtime-config"])
            .arg(path)
            .args(["check", "--format", "json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "Registry Session refused the preview: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Rewrite the service with `products` added to its inventory and
    /// `functions` as its functions section, and give each named function
    /// an entry file.
    fn declare(root: &Path, products: &str, functions: &str, names: &[&str]) {
        let service = SERVICE
            .split("functions:\n")
            .next()
            .unwrap()
            .replace("ui: {", &format!("{products}ui: {{"));
        fs::write(root.join("service.yaml"), format!("{service}{functions}")).unwrap();
        for name in names {
            let directory = root.join("functions").join(name);
            fs::create_dir_all(&directory).unwrap();
            fs::write(directory.join("index.ts"), "").unwrap();
        }
    }

    /// A refusal located in service.yaml, as the codes and pointers of its
    /// errors.
    fn service_findings(built: Result<BuildPlan>) -> (Report, BTreeSet<(String, String)>) {
        let Err(error) = built else {
            panic!("the preview plan was accepted");
        };
        let report = error
            .downcast::<Report>()
            .unwrap_or_else(|error| panic!("not a service.yaml report: {error:#}"));
        let found = report
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Error)
            .map(|diagnostic| {
                let source = diagnostic.source.as_ref().expect("a located finding");
                assert!(
                    source.file.ends_with("service.yaml") && source.line.is_some(),
                    "{diagnostic:?}"
                );
                (diagnostic.code.clone(), diagnostic.path.clone())
            })
            .collect();
        (report, found)
    }

    fn findings(items: &[(&str, &str)]) -> BTreeSet<(String, String)> {
        items
            .iter()
            .map(|(code, path)| ((*code).to_owned(), (*path).to_owned()))
            .collect()
    }

    fn message(report: &Report, path: &str) -> String {
        report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.path == path)
            .map(|diagnostic| diagnostic.message.clone())
            .unwrap_or_else(|| panic!("no finding at {path}"))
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
    fn preview_with_application_suggests_a_separate_function_run() {
        let root = tempfile::tempdir().unwrap();
        project(root.path());
        let mut plan = native(actors());
        plan.application = Some(
            serde_json::from_value(json!({
                "client": "browser-client", "callbackPath": "/callback", "healthPath": "/health",
                "entry": "dist/main.js", "prepare": "dist/prepare.js",
                "checker": "dist/check.js", "deployment": "deployment.json",
                "configSchema": "example/host-run/v1", "configEnvironment": "HOST_CONFIG",
                "prepareVersion": "example-prepare 1.0"
            }))
            .unwrap(),
        );
        let error = refusal(plan.preview.as_ref().unwrap().build_plan(
            root.path(),
            &plan,
            &people_roles(),
        ));
        assert!(error.contains("second dev.yaml"), "{error}");
        assert!(
            error.contains("rstack function call FUNCTION --as ROLE"),
            "{error}"
        );
        for requirement in [
            "Declare ui",
            "callers.machine.roles",
            "asService",
            "asCaller",
        ] {
            assert!(error.contains(requirement), "{error}");
        }
    }

    #[test]
    fn preview_with_session_points_to_a_service_without_session() {
        let error = refusal(build_with(actors(), |root| {
            fs::write(root.join("session.yaml"), "{}\n").unwrap();
            fs::write(
                root.join("service.yaml"),
                format!("{SERVICE}session: session.yaml\n"),
            )
            .unwrap();
        }));
        assert!(
            error.contains(
                "Checked Session routes need a public page, public function or external sign-in"
            ),
            "{error}"
        );
        assert!(
            error.contains("or use a preview service without Session."),
            "{error}"
        );
        assert!(!error.contains("2870"), "{error}");
    }

    #[test]
    fn public_pages_are_captured_with_the_native_staff_sign_in() {
        let session = concat!(
            "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\n",
            "kind: PlatformSessionRuntimeConfig\n",
            "pages: [{prefix: /public/, public: true}, {prefix: /staff/, signIn: staff}]\n",
            "signIns: {staff: {clientId: staff, clientSecretRef: secret:file/staff, scopes: []}}\n",
        );
        let built = build_with(actors(), |root| {
            fs::write(root.join("session.yaml"), session).unwrap();
            fs::write(
                root.join("service.yaml"),
                format!("{SERVICE}session: session.yaml\n"),
            )
            .unwrap();
        })
        .unwrap();
        let captured = built.authored_session.expect("the authored pages");
        assert_eq!(
            captured.digest,
            registry_platform_config::sha256_uri(session.as_bytes())
        );
    }

    #[test]
    fn a_public_function_does_not_require_a_public_page_or_external_issuer() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("session.yaml");
        let session = concat!(
            "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\n",
            "kind: PlatformSessionRuntimeConfig\n",
            "pages: [{prefix: /staff/, signIn: staff}]\n",
            "signIns: {staff: {clientId: staff, clientSecretRef: secret:file/staff, scopes: []}}\n",
            "functions:\n  entries:\n    directory:\n      callers: {public: {}}\n",
        );
        fs::write(&file, session).unwrap();
        let captured = capture_authored_session(&file)
            .unwrap()
            .expect("a public function requires captured Session admission");
        assert_eq!(captured.file, file);
        assert_eq!(
            captured.digest,
            registry_platform_config::sha256_uri(session.as_bytes())
        );
    }

    #[test]
    fn a_preview_captures_the_authored_session_for_an_external_sign_in() {
        let session = concat!(
            "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\n",
            "kind: PlatformSessionRuntimeConfig\n",
            "signIns:\n",
            "  citizen:\n",
            "    clientId: example-client\n",
            "    clientSigningKeyRef: secret:file/provider-client\n",
            "    scopes: []\n",
            "    identityProvider: {id: 'https://identity.example.test'}\n",
            "    productTokens:\n",
            "      clientId: example-exchange\n",
            "      signingKeyRef: secret:file/product-client\n",
            "      scopes: []\n",
        );
        let built = build_with(actors(), |root| {
            fs::write(root.join("session.yaml"), session).unwrap();
            fs::write(
                root.join("service.yaml"),
                format!("{SERVICE}session: session.yaml\n"),
            )
            .unwrap();
        })
        .unwrap();
        let captured = built.authored_session.expect("the external Session file");
        assert!(captured.file.ends_with("session.yaml"));
        assert_eq!(
            captured.digest,
            registry_platform_config::sha256_uri(session.as_bytes())
        );
    }

    #[test]
    fn a_preview_treats_a_null_identity_provider_as_native_only() {
        let session = concat!(
            "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\n",
            "kind: PlatformSessionRuntimeConfig\n",
            "signIns:\n",
            "  citizen:\n",
            "    clientId: example-client\n",
            "    clientSecretRef: secret:file/native-client\n",
            "    scopes: []\n",
            "    identityProvider: null\n",
        );
        let error = refusal(build_with(actors(), |root| {
            fs::write(root.join("session.yaml"), session).unwrap();
            fs::write(
                root.join("service.yaml"),
                format!("{SERVICE}session: session.yaml\n"),
            )
            .unwrap();
        }));
        assert!(
            error.contains(
                "Checked Session routes need a public page, public function or external sign-in"
            ),
            "{error}"
        );
    }

    fn session_doc(yaml: &str) -> registry_platform_yaml::Document {
        let full = format!(
            "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\nkind: PlatformSessionRuntimeConfig\n{yaml}"
        );
        Reader::new("session.yaml")
            .read(
                full.as_bytes(),
                &registry_platform_yaml::Expect::one(
                    &registry_platform_config::session_functions::SESSION_RUNTIME_FORMAT,
                ),
            )
            .unwrap()
    }

    #[test]
    fn live_ui_refuses_a_root_session_page_shared_with_another_sign_in_kind() {
        let document = session_doc(concat!(
            "pages:\n",
            "  - prefix: /\n",
            "    signIn: applicant\n",
            "  - prefix: /review/\n",
            "    signIn: reviewer\n",
        ));
        let error = check_session_ui_pages(&document, true)
            .expect_err("a prefix root owner cannot share live UI assets with another kind")
            .to_string();
        assert!(error.contains("session.yaml"), "{error}");
        assert!(error.contains("/pages/0/match"), "{error}");
        assert!(
            error.contains(
                "A live development UI cannot share a root page that holds every path with pages of another sign-in kind."
            ),
            "{error}"
        );
        assert!(
            error.contains(
                "Set match: exact on the root page so / belongs to that page and the development server's files are shared by the signed-in pages, or remove ui.dev to start the built preview."
            ),
            "{error}"
        );

        let second_index = session_doc(concat!(
            "pages:\n",
            "  - prefix: /review/\n",
            "    signIn: reviewer\n",
            "  - prefix: /\n",
            "    match: prefix\n",
            "    signIn: applicant\n",
        ));
        let second_error = check_session_ui_pages(&second_index, true)
            .expect_err("explicit match: prefix on a mixed root is refused")
            .to_string();
        assert!(second_error.contains("session.yaml"), "{second_error}");
        assert!(second_error.contains("/pages/1/match"), "{second_error}");
    }

    #[test]
    fn live_ui_accepts_an_exact_root_session_page_with_another_sign_in_kind() {
        let document = session_doc(concat!(
            "pages:\n",
            "  - prefix: /\n",
            "    match: exact\n",
            "    signIn: applicant\n",
            "  - prefix: /review/\n",
            "    signIn: reviewer\n",
        ));
        check_session_ui_pages(&document, true).unwrap();
    }

    #[test]
    fn live_ui_accepts_a_public_prefix_root_session_page_with_a_signed_page() {
        let document = session_doc(concat!(
            "pages:\n",
            "  - prefix: /\n",
            "    public: true\n",
            "  - prefix: /review/\n",
            "    signIn: reviewer\n",
        ));
        check_session_ui_pages(&document, true).unwrap();
    }

    #[test]
    fn one_kind_live_and_built_multi_kind_session_pages_are_allowed() {
        let one_kind = session_doc(concat!(
            "pages:\n",
            "  - prefix: /\n",
            "    signIn: applicant\n",
            "  - prefix: /apply/\n",
            "    signIn: applicant\n",
        ));
        check_session_ui_pages(&one_kind, true).unwrap();

        let multi_kind = session_doc(concat!(
            "pages:\n",
            "  - prefix: /\n",
            "    signIn: applicant\n",
            "  - prefix: /review/\n",
            "    signIn: reviewer\n",
        ));
        check_session_ui_pages(&multi_kind, false).unwrap();
    }

    #[test]
    fn live_ui_preflight_allows_different_kinds_with_disjoint_non_root_prefixes() {
        let document = session_doc(concat!(
            "pages:\n",
            "  - prefix: /apply/\n",
            "    signIn: applicant\n",
            "  - prefix: /review/\n",
            "    signIn: reviewer\n",
        ));
        check_session_ui_pages(&document, true).unwrap();
    }

    #[test]
    fn the_preview_projects_the_service_inventory_and_each_functions_connections() {
        let built = build_with(actors(), |root| {
            let declaration = SERVICE
                .replace("functions:\n", "connections:\n  ledger: {kind: postgres}\n  archive: {kind: postgres}\nfunctions:\n")
                .replace("    asCaller: [permits]", "    asCaller: [permits]\n    connections: [ledger]");
            fs::write(root.join("service.yaml"), declaration).unwrap();
        })
        .unwrap();
        let plan = serde_json::to_value(built).unwrap();
        assert_eq!(
            plan["connections"],
            json!({
                "archive": {"kind": "postgres"},
                "ledger": {"kind": "postgres"}
            })
        );
        assert_eq!(
            plan["manifestFunctions"][0]["connections"],
            json!([
                {"name": "ledger", "kind": "postgres"}
            ])
        );
        assert!(plan.get("store").is_none());
        assert!(plan["manifestFunctions"][0].get("store").is_none());
    }

    #[test]
    fn the_preview_projects_the_declared_store_beside_a_connection_named_store() {
        let built = build_with(actors(), |root| {
            let declaration = SERVICE
                .replace(
                    "functions:\n",
                    "connections:\n  store: {kind: postgres}\nstore:\n  collections: [cursors, leases, unused]\nfunctions:\n",
                )
                .replace(
                    "    asCaller: [permits]",
                    "    asCaller: [permits]\n    connections: [store]\n    store: [leases, cursors]",
                );
            fs::write(root.join("service.yaml"), declaration).unwrap();
        })
        .unwrap();
        let plan = serde_json::to_value(built).unwrap();
        // Every declared collection is kept, including one no function lists.
        assert_eq!(
            plan["store"],
            json!({"collections": ["cursors", "leases", "unused"]})
        );
        assert_eq!(plan["connections"], json!({"store": {"kind": "postgres"}}));
        assert_eq!(
            plan["manifestFunctions"][0]["connections"],
            json!([{"name": "store", "kind": "postgres"}])
        );
        assert_eq!(
            plan["manifestFunctions"][0]["store"],
            json!(["leases", "cursors"])
        );
        let captured: BuildPlan = serde_json::from_value(plan.clone()).unwrap();
        assert_eq!(serde_json::to_value(captured).unwrap(), plan);
    }

    #[test]
    fn preview_manifest_keeps_compiled_stream_limits_only_when_declared() {
        let built = build_with(actors(), |root| {
            declare(
                root,
                "",
                "functions:
  assess-permit: {}
  export:
    callers: {machine: {}}
    limits: {timeoutSeconds: 120, stream: {idleSeconds: 45, maximumSeconds: 900}}
  search:
    asService: {role: flow, products: [permits]}
    callers: {public: {}}
    limits: {stream: {idleSeconds: 90, maximumSeconds: 60, productCalls: false}}
  watch:
    callers: {page: {}}
    limits: {stream: {}}
  watch-permits:
    asCaller: [permits]
    callers: {page: {}}
    limits: {timeoutSeconds: 7, stream: {maximumSeconds: 900, productCalls: true}}
",
                &["export", "search", "watch", "watch-permits"],
            );
        })
        .unwrap();
        assert_eq!(
            serde_json::to_string(&built.manifest_functions[0]).unwrap(),
            r#"{"id":"assess-permit","entry":"functions/assess-permit.mjs","secrets":[],"timeoutSeconds":10,"bodyBytes":1048576,"concurrency":{"perCaller":8,"total":32}}"#
        );
        let input = serde_json::to_value(&built).unwrap();
        let functions = &input["manifestFunctions"];
        assert_eq!(functions[1]["timeoutSeconds"], 120);
        assert_eq!(
            functions[1]["stream"],
            json!({"idleSeconds": 45, "maximumSeconds": 900, "productCalls": false})
        );
        assert_eq!(
            functions[2]["stream"],
            json!({"idleSeconds": 90, "maximumSeconds": 60, "productCalls": false})
        );
        assert_eq!(
            functions[3]["stream"],
            json!({"idleSeconds": 30, "maximumSeconds": 60, "productCalls": false})
        );
        assert_eq!(functions[4]["id"], "watch-permits");
        assert_eq!(functions[4]["timeoutSeconds"], 7);
        assert_eq!(
            functions[4]["stream"],
            json!({"idleSeconds": 30, "maximumSeconds": 900, "productCalls": true})
        );
    }

    #[test]
    fn session_functions_keep_page_and_public_stream_limits_only_when_declared() {
        let built = build_with(actors(), |root| {
            declare(
                root,
                "",
                "functions:
  assess-permit: {}
  watch:
    callers: {page: {}}
    limits: {stream: {}}
  export:
    asCaller: [permits]
    callers: {page: {}}
    limits: {timeoutSeconds: 7, stream: {idleSeconds: 45, maximumSeconds: 300}}
  feed:
    asService: {role: flow, products: [permits]}
    callers: {public: {}}
    limits: {stream: {}}
  search:
    asService: {role: flow, products: [permits]}
    callers: {public: {}}
    limits: {timeoutSeconds: 3, stream: {idleSeconds: 90, maximumSeconds: 40}}
  watch-permits:
    asCaller: [permits]
    callers: {page: {}}
    limits: {timeoutSeconds: 7, stream: {maximumSeconds: 900, productCalls: true}}
  public-feed:
    asService: {role: flow, products: [permits]}
    callers: {public: {}}
    limits: {timeoutSeconds: 3, stream: {productCalls: true}}
",
                &[
                    "watch",
                    "export",
                    "feed",
                    "search",
                    "watch-permits",
                    "public-feed",
                ],
            );
        })
        .unwrap();
        let functions = built
            .session_functions(&native(actors()), &SessionServiceKeyRefs::new())
            .unwrap()
            .unwrap();
        let entries = &serde_json::to_value(functions).unwrap()["entries"];
        assert_eq!(
            entries["assess-permit"],
            json!({
                "prefix": "/api/functions/assess-permit",
                "asCaller": [],
                "callers": {"page": {"signIns": ["preview"], "roles": []}},
                "timeoutSeconds": 10
            })
        );
        for id in ["watch", "feed"] {
            assert_eq!(entries[id]["timeoutSeconds"], 10);
            assert_eq!(
                entries[id]["stream"],
                json!({"idleSeconds": 30, "maximumSeconds": 60, "productCalls": false})
            );
        }
        for (id, timeout, maximum) in [("watch-permits", 7, 900), ("public-feed", 3, 60)] {
            assert_eq!(entries[id]["timeoutSeconds"], timeout);
            assert_eq!(
                entries[id]["stream"],
                json!({"idleSeconds": 30, "maximumSeconds": maximum, "productCalls": true})
            );
        }
        assert_eq!(
            entries["export"],
            json!({
                "prefix": "/api/functions/export",
                "asCaller": [{"product": "permits", "module": "permits"}],
                "callers": {"page": {"signIns": ["preview"], "roles": []}},
                "timeoutSeconds": 7,
                "stream": {"idleSeconds": 45, "maximumSeconds": 300, "productCalls": false}
            })
        );
        assert_eq!(
            entries["search"],
            json!({
                "prefix": "/api/functions/search",
                "asCaller": [],
                "asService": {"role": "flow", "products": [{"product": "permits", "module": "permits"}]},
                "callers": {"public": {}},
                "timeoutSeconds": 3,
                "stream": {"idleSeconds": 90, "maximumSeconds": 40, "productCalls": false}
            })
        );
    }

    #[test]
    fn an_officer_function_in_preview_keeps_the_resident_out() {
        let plan = native(actors());
        let build = build_with(actors(), |root| {
            declare(
                root,
                "",
                "functions:
  assess-permit:
    asCaller: [permits]
    callers: {page: {roles: [officer]}}
",
                &[],
            );
        })
        .unwrap();
        let captured: BuildPlan =
            serde_json::from_value(serde_json::to_value(build).unwrap()).unwrap();
        let functions = captured
            .session_functions(&plan, &SessionServiceKeyRefs::new())
            .unwrap()
            .unwrap();
        let page = &serde_json::to_value(functions).unwrap()["entries"]["assess-permit"]["callers"]
            ["page"];
        assert_eq!(page, &json!({"signIns": ["preview"], "roles":["officer"]}));
        assert_eq!(
            captured.preview["functionActors"]["assess-permit"],
            json!(["officer"])
        );
        let requested = vec![String::from("flow:role:officer")];
        assert_eq!(captured.role_scopes("officer", &requested), requested);
        assert!(captured.role_scopes("applicant", &requested).is_empty());
        let mut file =
            json!({"functions":{"entries":{"assess-permit":{"callers":{"page":{"roles":[]}}}}}});
        assert!(captured
            .bind_session_roles(&mut file)
            .unwrap_err()
            .to_string()
            .contains("must match service.yaml"));
    }

    #[test]
    fn the_preview_serves_each_page_and_machine_function_service_yaml_declares() {
        let built = build_with(actors(), |root| {
            declare(
                root,
                "",
                "functions:
  assess-permit:
    asCaller: [permits]
    callers:
      page: {roles: [officer]}
  notify-applicant:
    callers:
      machine: {roles: [flow]}
    limits: {timeoutSeconds: 120}
  digest:
    callers:
      machine: {}
  lookup: {}
  review-and-notify:
    asCaller: [permits, casework]
    callers:
      page: {}
      machine: {}
    limits: {timeoutSeconds: 45, bodyBytes: 2048, concurrency: {perCaller: 2, total: 4}}
",
                &["notify-applicant", "digest", "lookup", "review-and-notify"],
            );
        })
        .unwrap();
        assert_eq!(
            built
                .functions
                .keys()
                .map(LocalId::as_str)
                .collect::<Vec<_>>(),
            [
                "assess-permit",
                "digest",
                "lookup",
                "notify-applicant",
                "review-and-notify"
            ]
        );
        // A function with a page caller is the page's. One with only a
        // machine caller stays out of the page function list.
        assert_eq!(
            built.preview["functions"],
            json!(["assess-permit", "lookup", "review-and-notify"])
        );
        assert_eq!(
            built.preview["machineOnlyFunctions"],
            json!(["digest", "notify-applicant"])
        );
        assert!(built.preview.get("webhookFunctions").is_none());
        // The actors whose roles may call each page function.
        assert_eq!(
            built.preview["functionActors"],
            json!({
                "assess-permit": ["officer"],
                "lookup": ["applicant", "officer"],
                "review-and-notify": ["applicant", "officer"]
            })
        );
        let input = serde_json::to_value(&built).unwrap();
        assert!(input.get("functionTimeouts").is_none());
        assert!(built.preview.get("functionTimeoutSeconds").is_none());
        assert_eq!(
            input["functionProducts"],
            json!({
                "assess-permit": ["permits"],
                "digest": [],
                "lookup": [],
                "notify-applicant": [],
                "review-and-notify": ["permits", "casework"]
            })
        );
        assert_eq!(
            input["machineFunctions"],
            json!(["digest", "notify-applicant", "review-and-notify"])
        );
        // The bundle manifest names the service and lists each served
        // function with its module, secrets and limits.
        assert_eq!(input["serviceId"], "permits");
        let item = |id: &str, timeout: u32, body: u32, per_caller: u32, total: u32| {
            json!({
                "id": id,
                "entry": format!("functions/{id}.mjs"),
                "secrets": [],
                "timeoutSeconds": timeout,
                "bodyBytes": body,
                "concurrency": {"perCaller": per_caller, "total": total},
            })
        };
        assert_eq!(
            input["manifestFunctions"],
            json!([
                item("assess-permit", 10, 1_048_576, 8, 32),
                item("digest", 10, 1_048_576, 8, 32),
                item("lookup", 10, 1_048_576, 8, 32),
                item("notify-applicant", 120, 1_048_576, 8, 32),
                item("review-and-notify", 45, 2048, 2, 4),
            ])
        );
        // The gateway keeps the authored page and actors.
        assert_eq!(built.preview["page"], "/");
        assert_eq!(
            built.preview["actors"]["applicant"]["breg"]["post"],
            json!(["/v1/actions/submit-application"])
        );
        assert!(built.serves_functions());
        assert!(built.machine_callable("notify-applicant"));
        assert!(built.machine_callable("digest"));
        assert!(built.machine_callable("review-and-notify"));
        assert!(!built.machine_callable("assess-permit"));
        assert!(!built.machine_callable("lookup"));
    }

    #[test]
    fn the_preview_refuses_unreachable_page_roles_and_totals_above_the_pass_cap() {
        let mut preview = actors();
        preview["actors"].as_object_mut().unwrap().remove("officer");
        let built = build_with(preview, |root| {
            declare(
                root,
                "",
                "functions:
  reachable:
    callers: {page: {roles: [officer, applicant]}}
    limits: {concurrency: {total: 64}}
  unreachable:
    callers: {page: {roles: [officer]}}
  too-many:
    callers: {machine: {}}
    limits: {concurrency: {total: 65}}
",
                &["reachable", "unreachable", "too-many"],
            );
        });
        let (_, found) = service_findings(built);
        assert_eq!(
            found,
            findings(&[
                (
                    "rstack.service.function-role-no-sign-in",
                    "/functions/unreachable/callers/page/roles"
                ),
                (
                    "rstack.service.function-concurrency-above-pass-cap",
                    "/functions/too-many/limits/concurrency/total"
                )
            ])
        );
    }

    #[test]
    fn a_restricted_function_keeps_the_unknown_actor_diagnostic() {
        let mut preview = actors();
        let named = preview["actors"].as_object_mut().unwrap();
        named.remove("officer");
        let applicant = named.remove("applicant").unwrap();
        named.insert("typo".into(), applicant);
        let error = refusal(build_with(preview, |root| {
            declare(
                root,
                "",
                "functions:
  assess-permit:
    callers: {page: {roles: [officer]}}
",
                &[],
            );
        }));
        assert!(error.contains("/preview/actors/typo"), "{error}");
    }

    #[test]
    fn a_function_free_service_without_a_service_block_names_no_service_id() {
        let built = build_with(actors(), |root| {
            declare(root, "", "", &[]);
            let service = fs::read_to_string(root.join("service.yaml"))
                .unwrap()
                .replace(
                    "service:\n  manifest: manifest.yaml\n  publicService: permits\n",
                    "",
                );
            fs::write(root.join("service.yaml"), service).unwrap();
        })
        .unwrap();
        let input = serde_json::to_value(&built).unwrap();
        assert!(input.get("serviceId").is_none(), "{input}");
        assert_eq!(input["manifestFunctions"], json!([]));
    }

    #[test]
    fn preview_public_functions_use_the_page_route_without_an_actor() {
        let built = build_with(actors(), |root| {
            declare(
                root,
                "",
                "functions:\n  search:\n    asService: {role: flow, products: [permits]}\n    callers: {public: {}}\n  staff:\n    callers: {page: {}}\n",
                &["search", "staff"],
            );
        })
        .unwrap();
        assert_eq!(built.preview["publicFunctions"], json!(["search"]));
        assert_eq!(built.preview["functions"], json!(["search", "staff"]));
        assert_eq!(built.preview["machineOnlyFunctions"], json!([]));
        assert!(built.preview["functionActors"].get("search").is_none());
        assert_eq!(
            built.preview["functionActors"]["staff"],
            json!(["applicant", "officer"])
        );
    }

    #[test]
    fn the_preview_binds_page_and_machine_functions_to_their_service_roles() {
        let build = build_with(actors(), |root| {
            declare(
                root,
                "",
                "functions:
  fee-paid:
    asService: {role: flow, products: [permits]}
    callers: {machine: {}}
  apply-for-permit:
    asService: {role: flow, products: [permits]}
    callers: {page: {}}
",
                &["fee-paid", "apply-for-permit"],
            );
        })
        .unwrap();
        for name in ["fee-paid", "apply-for-permit"] {
            let identity = &build.function_service_products[&LocalId::new(name).unwrap()];
            assert_eq!(identity.role.as_str(), "flow");
            assert_eq!(identity.products, [LocalId::new("permits").unwrap()]);
        }
    }

    #[test]
    fn an_actors_preview_binds_every_callable_kind_by_its_authored_reference() {
        let root = tempfile::tempdir().unwrap();
        project(root.path());
        let extra = [
            (Product::Adapter, "project.yaml"),
            (Product::DocumentGeneration, "document-generation.yaml"),
            (Product::Notifications, "notifications.yaml"),
            (Product::Booking, "booking.yaml"),
            (Product::Documents, "documents.yaml"),
        ];
        let mut projects = String::new();
        let mut plan = native(actors());
        for (kind, manifest) in extra {
            let name = kind.name();
            fs::create_dir(root.path().join(name)).unwrap();
            fs::write(root.path().join(name).join(manifest), "{}\n").unwrap();
            projects.push_str(&format!("  {}: {{path: {name}}}\n", kind.key()));
            plan.products.push(
                serde_json::from_value(json!({
                    "product": name, "project": name, "audience": format!("urn:{name}"),
                }))
                .unwrap(),
            );
        }
        let officer = plan.people.get_mut("officer").unwrap();
        for (kind, _) in extra.into_iter().chain([(Product::Evidence, "")]) {
            officer
                .grants
                .insert(kind, serde_json::from_value(grant(kind.name())).unwrap());
        }
        declare(
            root.path(),
            &projects,
            "functions:\n  inspect:\n    asCaller: [permits, adapter, document-generation, notifications, booking, documents, evidence, casework]\n    callers: {page: {roles: [officer]}}\n",
            &["inspect"],
        );
        let build = plan
            .preview
            .as_ref()
            .unwrap()
            .build_plan(root.path(), &plan, &people_roles())
            .unwrap();
        assert_eq!(
            serde_json::to_value(&build).unwrap()["functionProducts"]["inspect"],
            json!([
                "permits",
                "adapter",
                "document-generation",
                "notifications",
                "booking",
                "documents",
                "evidence",
                "casework"
            ]),
        );
        assert_eq!(build.route_products.len(), 7);
    }

    #[test]
    fn machine_roles_bound_default_and_named_clients() {
        let built = build_with(actors(), |root| {
            declare(root, "", "functions:\n  common:\n    callers: {machine: {}}\n  restricted:\n    callers: {machine: {roles: [flow]}}\n",
                &["common", "restricted"]);
        }).unwrap();
        let service = built.service_id().unwrap();
        assert_eq!(
            built.functions_scopes(&format!("{service}-functions-caller")),
            ["function:common".to_owned()].into_iter().collect()
        );
        assert_eq!(
            built.functions_scopes(&format!("{service}-functions-caller-flow")),
            ["function:restricted".to_owned()].into_iter().collect()
        );
    }

    #[test]
    fn session_function_callers_may_lack_a_product_grant() {
        let built = build_with(actors(), |root| {
            declare(
                root,
                "",
                "functions:\n  inspect:\n    asCaller: [evidence]\n    callers: {page: {roles: [officer]}}\n",
                &["inspect"],
            );
        })
        .unwrap();
        assert_eq!(
            built.preview["functionActors"]["inspect"],
            json!(["officer"])
        );
        assert!(built
            .session_modules(&native(actors()))
            .unwrap()
            .iter()
            .any(|module| module.product == "evidence"));
    }

    fn secondary_breg_session_products(
        target_secondary: bool,
        service_secondary: bool,
    ) -> (tempfile::TempDir, BuildPlan, plan::Plan) {
        let root = tempfile::tempdir().unwrap();
        project(root.path());
        for name in ["registrations", "taxes"] {
            fs::create_dir(root.path().join(name)).unwrap();
            fs::write(root.path().join(name).join("registry.yaml"), "{}\n").unwrap();
        }
        let mut service = fs::read_to_string(root.path().join("service.yaml"))
            .unwrap()
            .replace("accessProfiles: {breg:", "accessProfiles: {permits:")
            .replace(
                "      permits: {path: project}\n",
                "      permits: {path: project}\n      registrations: {path: registrations}\n      taxes: {path: taxes}\n",
            );
        if target_secondary {
            service.push_str(
                "  inspect-registration:\n    asCaller: [registrations]\n    callers: {page: {roles: [officer]}}\n",
            );
            fs::create_dir_all(root.path().join("functions/inspect-registration")).unwrap();
            fs::write(
                root.path().join("functions/inspect-registration/index.ts"),
                "",
            )
            .unwrap();
        }
        if service_secondary {
            service = service.replace(
                "actorKind: service\n    accessProfiles: {permits: [permit-reader]}",
                "actorKind: service\n    accessProfiles: {registrations: [registration-reader]}",
            );
            service.push_str(
                "  update-registration:\n    asService: {role: flow, products: [registrations]}\n    callers: {page: {roles: [officer]}}\n",
            );
            fs::create_dir_all(root.path().join("functions/update-registration")).unwrap();
            fs::write(
                root.path().join("functions/update-registration/index.ts"),
                "",
            )
            .unwrap();
            fs::write(
                root.path().join("session.yaml"),
                concat!(
                    "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\n",
                    "kind: PlatformSessionRuntimeConfig\n",
                    "personAudience: urn:person\n",
                    "signIns:\n",
                    "  citizen:\n",
                    "    clientId: citizen-client\n",
                    "    clientSigningKeyRef: secret:file/citizen-client\n",
                    "    scopes: []\n",
                    "    identityProvider: {id: 'https://identity.example.test'}\n",
                    "    productTokens:\n",
                    "      clientId: product-exchange\n",
                    "      signingKeyRef: secret:file/product-exchange\n",
                    "      scopes: []\n",
                    "modules:\n",
                    "  - id: registration-records\n",
                    "    product: breg\n",
                    "    prefix: /registrations/\n",
                    "    audience: urn:registrations\n",
                    "    signIns: [citizen]\n",
                ),
            )
            .unwrap();
            service.push_str("session: session.yaml\n");
        }
        fs::write(root.path().join("service.yaml"), service).unwrap();

        let mut plan = native(actors());
        let primary = LocalId::new("permits").unwrap();
        plan.products
            .iter_mut()
            .find(|entry| entry.product == Product::Breg)
            .unwrap()
            .id = Some(primary.clone());
        for person in plan.people.values_mut() {
            let grant = person.grants.remove(&Product::Breg).unwrap();
            person.project_grants.insert(primary.clone(), grant);
        }
        for name in ["registrations", "taxes"] {
            let id = LocalId::new(name).unwrap();
            plan.products.push(plan::ProductPlan {
                id: Some(id.clone()),
                product: Product::Breg,
                project: root.path().join(name).canonicalize().unwrap(),
                audience: format!("urn:{name}"),
            });
            if name == "registrations" {
                plan.people
                    .get_mut("officer")
                    .unwrap()
                    .project_grants
                    .insert(
                        id,
                        serde_json::from_value(grant("registration-reader")).unwrap(),
                    );
            }
        }
        let build = plan
            .preview
            .as_ref()
            .unwrap()
            .build_plan(root.path(), &plan, &people_roles())
            .unwrap();
        (root, build, plan)
    }

    #[test]
    fn unused_secondary_bregs_do_not_become_session_products() {
        let (_root, build, plan) = secondary_breg_session_products(false, false);
        assert_eq!(
            build.function_products[&LocalId::new("assess-permit").unwrap()],
            [LocalId::new("permits").unwrap()]
        );
        let products: BTreeSet<_> = build
            .session_products(&plan)
            .into_iter()
            .map(|(id, _)| id.as_str())
            .collect();
        assert!(products.contains("permits"));
        assert!(!products.contains("registrations"));
        assert!(!products.contains("taxes"));
    }

    #[test]
    fn a_page_function_keeps_its_declared_secondary_breg_session_product() {
        let (_root, build, plan) = secondary_breg_session_products(true, false);
        let products: BTreeSet<_> = build
            .session_products(&plan)
            .into_iter()
            .map(|(id, _)| id.as_str())
            .collect();
        assert!(products.contains("permits"));
        assert!(products.contains("registrations"));
        assert!(!products.contains("taxes"));
    }

    #[test]
    fn external_session_binds_a_secondary_product_used_only_as_service() {
        let (_root, build, plan) = secondary_breg_session_products(false, true);
        let products = build.session_products(&plan);
        assert!(
            !products
                .iter()
                .any(|(id, _)| id.as_str() == "registrations"),
            "an asService-only product must not admit browser people"
        );
        let modules = build.session_modules(&plan).unwrap();
        let registrations = modules
            .iter()
            .find(|module| module.id == "registrations")
            .expect("the asService target is a Session module");
        assert!(!registrations.admits_people);

        let inventory = build
            .session_module_products(&plan)
            .unwrap()
            .iter()
            .map(
                |(id, entry, admits_people)| super::super::esignet_preview::ProductBinding {
                    id: id.as_str(),
                    key: entry.key(),
                    kind: entry.product.name(),
                    audience: &entry.audience,
                    admits_people: *admits_people,
                },
            )
            .collect::<Vec<_>>();
        let bindings = super::super::esignet_preview::load_modules(
            build
                .authored_session
                .as_ref()
                .expect("the external Session is captured"),
            &inventory,
        )
        .expect("the external Session binds the service-only module");
        assert!(
            bindings.routes.is_empty(),
            "service-only modules are not browser routes"
        );
        assert!(
            bindings.audiences["citizen"].is_empty(),
            "service-only modules are not person product exchanges"
        );
        assert_eq!(
            bindings.service_only_module_ids,
            BTreeSet::from(["registration-records".to_owned()])
        );
    }

    #[test]
    fn function_checks_point_a_single_actor_to_actors_for_other_products() {
        let single = json!({"actor": "applicant", "page": "/", "breg": {}});
        let (report, _) = service_findings(build_with(single, |root| {
            fs::create_dir(root.join("document-generation")).unwrap();
            fs::write(
                root.join("document-generation/document-generation.yaml"),
                "{}\n",
            )
            .unwrap();
            declare(
                root,
                "  documentGeneration: {path: document-generation}\n",
                "functions:\n  print:\n    asCaller: [document-generation]\n",
                &["print"],
            );
        }));
        assert_eq!(
            message(&report, "/functions/print/asCaller/0"),
            "Function print reaches document-generation, a document-generation product the preview routes only for actors."
        );
    }

    #[test]
    fn the_preview_names_each_function_product_it_does_not_route() {
        let (report, _) = service_findings(build_with(actors(), |root| {
            fs::create_dir_all(root.join("licensing")).unwrap();
            fs::write(root.join("licensing/registry.yaml"), "{}\n").unwrap();
            declare(
                root,
                "",
                "functions:\n  renew:\n    asCaller: [licences]\n",
                &["renew"],
            );
            let service = fs::read_to_string(root.join("service.yaml"))
                .unwrap()
                .replace(
                    "      permits: {path: project}\n",
                    "      permits: {path: project}\n      licences: {path: licensing}\n",
                )
                .replace("accessProfiles: {breg:", "accessProfiles: {permits:");
            fs::write(root.join("service.yaml"), service).unwrap();
        }));
        assert_eq!(
            message(&report, "/functions/renew/asCaller/0"),
            "Function renew reaches licences, but the preview routes one BReg product and this service declares more."
        );

        // A single-actor preview routes BReg alone.
        let single =
            json!({"actor": "applicant", "page": "/", "breg": {"get": ["/v1/records/permits"]}});
        let (report, _) = service_findings(build_with(single, |root| {
            declare(
                root,
                "",
                "functions:\n  review:\n    asCaller: [casework]\n",
                &["review"],
            );
        }));
        assert_eq!(
            message(&report, "/functions/review/asCaller/0"),
            "Function review reaches casework, a casework product the preview routes only for actors."
        );
    }

    #[test]
    fn the_preview_serves_at_most_64_functions() {
        let names = (0..65)
            .map(|index| format!("function-{index}"))
            .collect::<Vec<_>>();
        let with_inventory = |count: usize| {
            let names = &names[..count];
            move |root: &Path| {
                let section = names
                    .iter()
                    .map(|name| format!("  {name}: {{}}\n"))
                    .collect::<String>();
                let names = names.iter().map(String::as_str).collect::<Vec<_>>();
                declare(root, "", &format!("functions:\n{section}"), &names);
            }
        };
        assert_eq!(
            build_with(actors(), with_inventory(64))
                .unwrap()
                .functions
                .len(),
            64
        );
        let (report, found) = service_findings(build_with(actors(), with_inventory(65)));
        assert_eq!(
            found,
            findings(&[("rstack.dev.preview-functions", "/functions")])
        );
        assert_eq!(
            message(&report, "/functions"),
            "The preview serves at most 64 functions."
        );
    }

    #[test]
    fn a_preview_without_functions_serves_none() {
        let built = build_with(actors(), |root| {
            fs::remove_dir_all(root.join("functions")).unwrap();
            declare(root, "", "", &[]);
        })
        .unwrap();
        assert!(built.functions.is_empty());
        assert!(!built.serves_functions());
        assert_eq!(built.preview["functions"], json!([]));
        assert_eq!(built.preview["machineOnlyFunctions"], json!([]));
        assert_eq!(built.preview["functionActors"], json!({}));
        assert!(built.manifest_functions.is_empty());
    }

    #[test]
    fn a_page_function_may_not_run_longer_than_a_page_waits() {
        let (report, found) = service_findings(build_with(actors(), |root| {
            declare(
                root,
                "",
                "functions:
  assess-permit:
    callers:
      page: {}
      machine: {}
    limits: {timeoutSeconds: 120}
",
                &["assess-permit"],
            );
        }));
        assert_eq!(
            found,
            findings(&[(
                "rstack.service.function-limit-range",
                "/functions/assess-permit/limits/timeoutSeconds"
            )])
        );
        assert_eq!(
            message(&report, "/functions/assess-permit/limits/timeoutSeconds"),
            "timeoutSeconds must be between 1 and 60 when a page may call the function."
        );
    }

    #[test]
    fn each_served_function_secret_takes_an_owner_only_file_value() {
        use std::os::unix::fs::PermissionsExt;
        let notify = |root: &Path| {
            declare(
                root,
                "",
                "functions:
  notify:
    callers: {machine: {}}
    secrets: [smskey]
  unserved:
    asService: {role: flow, products: [permits]}
    callers: {machine: {}}
    secrets: [hookkey]
",
                &["notify", "unserved"],
            );
            fs::create_dir(root.join("fixture")).unwrap();
            fs::write(root.join("fixture/smskey"), "value\n").unwrap();
            fs::set_permissions(
                root.join("fixture/smskey"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        };
        let served = |root: &Path| {
            notify(root);
            let service = fs::read_to_string(root.join("service.yaml")).unwrap();
            let service = &service[..service.find("  unserved:").unwrap()];
            fs::write(root.join("service.yaml"), service).unwrap();
        };
        let with_secrets = |secrets: Value| {
            let mut preview = actors();
            preview["secrets"] = secrets;
            preview
        };
        let built = build_with(
            with_secrets(json!({"smskey": "secret:file/smskey"})),
            served,
        )
        .unwrap();
        assert_eq!(
            built.declared_secrets,
            BTreeMap::from([(
                LocalId::new("notify").unwrap(),
                vec![LocalId::new("smskey").unwrap()]
            )])
        );
        // The bundle carries no secret reference, only the names the
        // function declares.
        assert!(built.preview.get("secrets").is_none());
        assert_eq!(
            serde_json::to_value(&built).unwrap()["manifestFunctions"][0]["secrets"],
            json!(["smskey"])
        );

        assert_eq!(
            refusal(build_with(actors(), served)),
            "dev.yaml /preview: Function notify declares secret smskey, which has no development value. Next: Add smskey under preview.secrets as secret:file/<file>, with the file in fixture/ beside dev.yaml."
        );
        assert_eq!(
            refusal(build_with(with_secrets(json!({"smskey": "secret:env/SMS_KEY"})), served)),
            "dev.yaml /preview/secrets/smskey: A preview secret is read from a file. Next: Use secret:file/<file>, with an owner-only file in fixture/ beside dev.yaml."
        );
        assert_eq!(
            refusal(build_with(
                with_secrets(json!({"smskey": "secret:file/smskey", "other": "secret:file/smskey"})),
                served
            )),
            "dev.yaml /preview/secrets/other: No function the preview serves declares this secret. Next: Remove it, or declare it under secrets of a function in service.yaml."
        );
        assert_eq!(
            refusal(build_with(with_secrets(json!({})), served)),
            "dev.yaml /preview/secrets: This mapping is empty. Next: Remove secrets, or give each secret a served function declares a value."
        );
        assert!(refusal(build_with(
            with_secrets(json!({"smskey": "secret:file/absent"})),
            served
        ))
        .starts_with("dev.yaml /preview/secrets/smskey: "));
        assert!(refusal(build_with(
            with_secrets(json!({"smskey": "secret:file/smskey"})),
            notify
        ))
        .contains("Function unserved declares secret hookkey, which has no development value."));
    }

    #[test]
    fn a_served_webhook_secret_takes_an_owner_only_file_value_kept_from_the_function() {
        use std::os::unix::fs::PermissionsExt;
        let receive = |root: &Path| {
            declare(
                root,
                "",
                "functions:
  receive:
    callers:
      machine: {}
      webhook: {scheme: standard-webhooks, secret: hookkey, delivery: inline}
",
                &["receive"],
            );
            fs::create_dir(root.join("fixture")).unwrap();
            fs::write(root.join("fixture/hookkey"), "synthetic\n").unwrap();
            fs::set_permissions(
                root.join("fixture/hookkey"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        };
        let with_secrets = |secrets: Value| {
            let mut preview = actors();
            preview["secrets"] = secrets;
            preview
        };
        let built = build_with(
            with_secrets(json!({"hookkey": "secret:file/hookkey"})),
            receive,
        )
        .unwrap();
        assert_eq!(
            built.webhook_secrets,
            BTreeMap::from([(
                LocalId::new("receive").unwrap(),
                LocalId::new("hookkey").unwrap()
            )])
        );
        // Only Session receives it: the function declares no secret and
        // the host manifest names none.
        assert!(built.declared_secrets.is_empty());
        assert!(built.preview.get("secrets").is_none());
        assert_eq!(
            serde_json::to_value(&built).unwrap()["manifestFunctions"][0]["secrets"],
            json!([])
        );

        assert_eq!(
            refusal(build_with(actors(), receive)),
            "dev.yaml /preview: Function receive names webhook secret hookkey, which has no development value. Next: Add hookkey under preview.secrets as secret:file/<file>, with the file in fixture/ beside dev.yaml."
        );
        assert_eq!(
            refusal(build_with(
                with_secrets(json!({"hookkey": "secret:env/HOOK_KEY"})),
                receive
            )),
            "dev.yaml /preview/secrets/hookkey: A preview secret is read from a file. Next: Use secret:file/<file>, with an owner-only file in fixture/ beside dev.yaml."
        );
        assert!(refusal(build_with(
            with_secrets(json!({"hookkey": "secret:file/hookkey"})),
            |root| {
                receive(root);
                fs::set_permissions(
                    root.join("fixture/hookkey"),
                    fs::Permissions::from_mode(0o644),
                )
                .unwrap();
            }
        ))
        .starts_with("dev.yaml /preview/secrets/hookkey: "));
    }

    #[test]
    fn a_casework_hook_binds_only_to_a_function_that_checks_its_signature() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("casework")).unwrap();
        fs::write(
            root.path().join("casework/casework.yaml"),
            "hooks:
  opened: {handler: {type: url, destinationId: officer-notices}}
  reminder: {handler: {type: url, destinationId: reminders}}
",
        )
        .unwrap();
        let webhooks = BTreeMap::from([
            (
                LocalId::new("notify").unwrap(),
                service::WebhookScheme::StandardWebhooks,
            ),
            (
                LocalId::new("unsigned").unwrap(),
                service::WebhookScheme::PathToken,
            ),
        ]);
        let check = |hooks: Value| {
            check_casework_hooks(
                &native_with(actors(), json!({ "caseworkHooks": hooks })),
                root.path(),
                &webhooks,
            )
            .map_err(|error| error.to_string())
        };
        check(json!({"officer-notices": {"function": "notify"}})).unwrap();
        for (hooks, expected) in [
            (
                json!({"officer-notice": {"function": "notify"}}),
                "/bindings/caseworkHooks/officer-notice: No hook in casework.yaml names",
            ),
            (
                json!({"officer-notices": {"function": "absent"}}),
                "/bindings/caseworkHooks/officer-notices/function: The preview serves no function",
            ),
            (
                json!({"officer-notices": {"function": "unsigned"}}),
                "/bindings/caseworkHooks/officer-notices/function: The preview serves no function",
            ),
            (
                json!({"officer-notices": {"function": "notify"}, "reminders": {"function": "notify"}}),
                "/bindings/caseworkHooks/reminders/function: Another destination already uses",
            ),
        ] {
            let refused = check(hooks).unwrap_err();
            assert!(refused.contains(expected), "{refused}");
        }
    }

    #[test]
    fn a_webhook_caller_is_admitted_by_session_and_grants_no_other_caller() {
        use std::os::unix::fs::PermissionsExt;
        let built = build_with(
            {
                let mut preview = actors();
                preview["secrets"] = json!({
                    "hookkey": "secret:file/hookkey",
                    "pagekey": "secret:file/pagekey",
                    "machinekey": "secret:file/machinekey"
                });
                preview
            },
            |root| {
                declare(
                    root,
                    "",
                    "functions:
  hook-only:
    asService: {role: flow, products: [permits]}
    callers:
      webhook: {scheme: standard-webhooks, secret: hookkey, delivery: inline}
  page-hook:
    asCaller: [permits]
    callers:
      page: {}
      webhook: {scheme: path-token, secret: pagekey, delivery: inline}
  machine-hook:
    asService: {role: flow, products: [permits]}
    callers:
      machine: {}
      webhook: {scheme: standard-webhooks, secret: machinekey, delivery: inline}
",
                    &["hook-only", "page-hook", "machine-hook"],
                );
                fs::create_dir(root.join("fixture")).unwrap();
                for name in ["hookkey", "pagekey", "machinekey"] {
                    fs::write(root.join("fixture").join(name), "synthetic\n").unwrap();
                    fs::set_permissions(
                        root.join("fixture").join(name),
                        fs::Permissions::from_mode(0o600),
                    )
                    .unwrap();
                }
            },
        )
        .unwrap();
        // Only explicit machine callers grant machine access.
        assert_eq!(
            built.preview["machineOnlyFunctions"],
            json!(["machine-hook"])
        );
        assert_eq!(built.preview["functions"], json!(["page-hook"]));
        assert_eq!(
            built.preview["webhookFunctions"],
            json!(["hook-only", "machine-hook", "page-hook"])
        );
        assert_eq!(
            built.preview["functionActors"],
            json!({"page-hook": ["applicant", "officer"]})
        );
        assert!(built.machine_callable("machine-hook"));
        assert!(!built.machine_callable("hook-only"));
        assert!(!built.machine_callable("page-hook"));
        assert_eq!(
            built
                .machine_callers
                .keys()
                .map(LocalId::as_str)
                .collect::<Vec<_>>(),
            ["machine-hook"]
        );
        // Session holds the service authority of every function it admits.
        // The host holds a credential only for the explicit machine caller.
        assert_eq!(built.page_service_authorities().count(), 2);
        assert_eq!(built.local_service_authorities().count(), 1);

        let functions = built
            .session_functions(&native(actors()), &SessionServiceKeyRefs::new())
            .unwrap()
            .unwrap();
        let entries = &serde_json::to_value(functions).unwrap()["entries"];
        let webhook = |scheme: &str, secret: &str| {
            json!({
                "scheme": scheme,
                "secretRef": format!("secret:file/preview-secret-{secret}"),
                "delivery": "inline"
            })
        };
        let service =
            json!({"role": "flow", "products": [{"product": "permits", "module": "permits"}]});
        assert_eq!(
            entries["hook-only"],
            json!({
                "prefix": "/api/functions/hook-only",
                "asCaller": [],
                "asService": service,
                "callers": {"webhook": webhook("standard-webhooks", "hookkey")},
                "timeoutSeconds": 10
            })
        );
        assert_eq!(
            entries["page-hook"],
            json!({
                "prefix": "/api/functions/page-hook",
                "asCaller": [{"product": "permits", "module": "permits"}],
                "callers": {
                    "page": {"signIns": ["preview"], "roles": []},
                    "webhook": webhook("path-token", "pagekey")
                },
                "timeoutSeconds": 10
            })
        );
        // The machine caller stays with the host, under its local
        // credential. Session admits only the webhook.
        assert_eq!(
            entries["machine-hook"],
            json!({
                "prefix": "/api/functions/machine-hook",
                "asCaller": [],
                "asService": service,
                "callers": {"webhook": webhook("standard-webhooks", "machinekey")},
                "timeoutSeconds": 10
            })
        );

        // A reload that changes a webhook keeps the first start's Session
        // files, so it needs a new run.
        let first = BuildPlan::serving(&[], &[]).naming_webhook_secret("receive", "hookkey");
        let renamed = BuildPlan::serving(&[], &[]).naming_webhook_secret("receive", "otherkey");
        assert!(first.same_session_wiring(&first, &native(actors())));
        assert!(!first.same_session_wiring(&renamed, &native(actors())));
    }

    #[test]
    fn an_actors_preview_reaches_casework_and_evidence_as_route_products() {
        let build = build(actors()).unwrap();
        assert_eq!(build.product.id.as_str(), "permits");
        let product = serde_json::to_value(&build.product).unwrap();
        assert!(product["member"].is_string());
        assert!(product.get("kind").is_none());
        let restored: PreviewProduct = serde_json::from_value(product).unwrap();
        assert_eq!(restored.kind(), Product::Breg);
        assert_eq!(restored.person_audience(), Some("urn:permits"));
        // Each actor carries its own BReg grant, and the build takes the
        // first actor's as the generated client's profile.
        assert_eq!(build.product.profile.as_deref(), Some("permit-applicant"));
        assert_eq!(
            serde_json::to_value(&build.route_products).unwrap(),
            json!([
                {"id": "casework", "kind": "casework", "audience": "urn:review"},
                {"id": "permit-check", "kind": "evidence", "functionReference": "evidence", "audience": "urn:checks"}
            ])
        );
    }

    #[test]
    fn an_actors_preview_refuses_each_mismatch_at_its_pointer() {
        let mut both = actors();
        both["actor"] = json!("applicant");
        assert!(pointer(both).starts_with("dev.yaml /preview: "));

        let mut stranger = actors();
        stranger["actors"]["stranger"] = json!({"breg": {"get": ["/v1/records/permits"]}});
        assert!(pointer(stranger).starts_with("dev.yaml /preview/actors/stranger: "));

        let mut route = actors();
        route["actors"]["officer"]["casework"]["get"] = json!(["/v1/review-tasks/../admin"]);
        assert!(pointer(route).starts_with("dev.yaml /preview/actors/officer/casework/get: "));

        let mut two = actors();
        two["actors"]["officer"]["casework"]["get"] =
            json!(["/v1/review-tasks/{taskId}/{requestId}"]);
        assert!(pointer(two).starts_with("dev.yaml /preview/actors/officer/casework/get: "));
    }

    fn with_document_store(preview: Value) -> plan::Plan {
        let mut plan = native(preview);
        plan.products.push(
            serde_json::from_value(json!({
                "product": "documents", "project": "documents", "audience": "urn:documents"
            }))
            .unwrap(),
        );
        plan
    }

    #[test]
    fn a_preview_actor_can_place_and_read_only_the_declared_document_routes() {
        let mut preview = actors();
        preview["actors"]["applicant"]["documents"] = json!({
            "post": ["/v1/documents"],
            "put": ["/v1/uploads/{uploadId}/content"],
            "get": ["/v1/documents/{documentId}", "/v1/documents/{documentId}/versions/{versionId}/content"]
        });
        let plan = with_document_store(preview);
        let actors = plan.preview.as_ref().unwrap().actors.as_ref().unwrap();
        check_actors(&plan, actors, false).unwrap();
        let routes = |name: &str| {
            actors[&LocalId::new(name).unwrap()]
                .by_product()
                .into_iter()
                .find(|(kind, _)| *kind == Product::Documents)
                .unwrap()
                .1
        };
        let id = "00000000-0000-4000-8000-000000000001";
        for (method, path) in [
            ("POST", "/v1/documents".to_owned()),
            ("PUT", format!("/v1/uploads/{id}/content")),
            ("GET", format!("/v1/documents/{id}")),
            ("GET", format!("/v1/documents/{id}/versions/{id}/content")),
        ] {
            assert!(routes("applicant").allows(method, &path));
            assert!(!routes("officer").allows(method, &path));
        }
        assert!(!routes("applicant").allows("GET", "/v1/documents"));
        assert!(!routes("applicant").allows("GET", "/v1/documents/bad"));
        assert!(!routes("applicant").allows("PUT", "/v1/uploads/bad/content"));
        assert!(
            !routes("applicant").allows("GET", &format!("/v1/documents/{id}/versions/bad/content"))
        );
    }

    #[test]
    fn a_document_route_outside_the_four_paths_names_the_allowed_routes() {
        for (method, path) in [
            ("get", "/v1/documents"),
            ("patch", "/v1/documents/{documentId}"),
            ("post", "/v1/documents/{documentId}/grants"),
            ("delete", "/v1/documents/{documentId}"),
            ("get", "/v1/documents/{recordId}"),
        ] {
            let mut preview = actors();
            preview["actors"]["applicant"]["documents"][method] = json!([path]);
            let plan = with_document_store(preview);
            let actors = plan.preview.as_ref().unwrap().actors.as_ref().unwrap();
            let message = check_actors(&plan, actors, false).unwrap_err().to_string();
            assert!(message.contains(&format!("/preview/actors/applicant/documents/{method}/0")));
            assert!(message.contains("POST /v1/documents"));
            assert!(message.contains("PUT /v1/uploads/{uploadId}/content"));
            assert!(message.contains("GET /v1/documents/{documentId}"));
            assert!(message.contains("GET /v1/documents/{documentId}/versions/{versionId}/content"));
        }
    }

    #[test]
    fn preview_patch_is_specific_to_the_declared_breg_actor_and_path() {
        let path = "/v1/proposals/{recordId}/attachments/proof";
        let mut preview = actors();
        preview["actors"]["applicant"]["breg"] = json!({"patch": [path]});
        let built = build(preview.clone()).unwrap();
        let routes = &built.preview["actors"];
        assert_eq!(routes["applicant"]["breg"]["patch"], json!([path]));
        assert!(routes["officer"]["breg"].get("patch").is_none());
        let declared: Routes = serde_json::from_value(routes["applicant"]["breg"].clone()).unwrap();
        let proof = path.replace("{recordId}", "00000000-0000-4000-8000-000000000001");
        assert!(declared.allows("PATCH", &proof));
        assert!(!declared.allows("PUT", &proof));
        assert!(!declared.allows("PATCH", &proof.replace("proof", "other")));
        assert!(!declared.allows("PATCH", &path.replace("{recordId}", "bad")));
        for invalid in [
            "/v1/proposals/*",
            "/v1/records/notices/{recordId}",
            "/v1/proposals/{recordId}/attachments/{version}",
            "/v1/proposals/{recordId}/attachments/proof?other",
        ] {
            preview["actors"]["applicant"]["breg"]["patch"] = json!([invalid]);
            assert!(pointer(preview.clone())
                .starts_with("dev.yaml /preview/actors/applicant/breg/patch: "));
        }
    }

    #[test]
    fn preview_patch_does_not_add_casework_routes() {
        let mut preview = actors();
        preview["actors"]["officer"]["casework"]["patch"] =
            json!(["/v1/proposals/{recordId}/attachments/proof"]);
        assert!(pointer(preview).starts_with("dev.yaml /preview/actors/officer/casework/patch: "));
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
        let built = build(routes).unwrap();
        // The gateway's build input carries every method as written.
        assert_eq!(built.preview["actors"]["officer"]["casework"], casework);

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
    fn an_actors_preview_refuses_an_empty_or_oversized_map() {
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
    }

    #[test]
    fn preview_sign_in_admits_declared_actors_without_breg_grants() {
        let mut plan = native(actors());
        plan.people
            .get_mut("officer")
            .unwrap()
            .grants
            .remove(&Product::Breg);
        let root = tempfile::tempdir().unwrap();
        project(root.path());
        let preview = plan.preview.as_ref().unwrap();
        let built = preview
            .build_plan(root.path(), &plan, &people_roles())
            .unwrap();
        assert_eq!(
            preview.browser_actors(&plan).collect::<Vec<_>>(),
            ["applicant", "officer"]
        );
        assert_eq!(
            built.preview["actors"]["officer"]["casework"]["get"],
            json!(["/v1/review-tasks"])
        );
        assert_eq!(
            check_actors(&plan, preview.actors.as_ref().unwrap(), true)
                .unwrap_err()
                .to_string(),
            "dev.yaml /preview/actors/officer: Each preview actor needs a BReg grant. Next: Give the person a BReg role."
        );
    }

    #[test]
    fn an_actors_preview_refuses_a_product_the_run_does_not_start() {
        let notifications = build_with(actors(), |root| {
            fs::create_dir_all(root.join("notifications")).unwrap();
            fs::write(root.join("notifications/notifications.yaml"), "{}\n").unwrap();
            fs::write(
                root.join("service.yaml"),
                SERVICE.replace("ui: {", "  notifications: {path: notifications}\nui: {"),
            )
            .unwrap();
        });
        assert!(refusal(notifications).starts_with("dev.yaml /preview: "));
    }

    #[test]
    fn an_actors_preview_refuses_two_projects_of_one_routed_product() {
        let two = build_with(actors(), |root| {
            fs::create_dir_all(root.join("second")).unwrap();
            fs::write(root.join("second/evidence.yaml"), "{}\n").unwrap();
            fs::write(
                root.join("service.yaml"),
                SERVICE.replace(
                    "      permit-check: {path: evidence}\n",
                    "      permit-check: {path: evidence}\n      second-check: {path: second}\n",
                ),
            )
            .unwrap();
        });
        assert_eq!(
            refusal(two),
            "dev.yaml /preview/actors: An actors preview reaches one project of each routed product. Next: Keep one native project for each product kind in service.yaml."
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

    fn attach_preview_service_role(input: &mut RunInput, service: Value) -> String {
        input.plan.function_identities.insert(
            "auditor".to_owned(),
            serde_json::from_value(service).unwrap(),
        );
        // The function host holds a service credential only for a function a
        // machine caller reaches: Session holds the rest.
        let mut plan = BuildPlan::serving(&[], &["review"]);
        plan.machine_callers.insert(
            LocalId::new("review").unwrap(),
            BTreeMap::from([(
                "registry-functions-caller-auditor".to_owned(),
                MachineCaller {
                    kind: "machine".to_owned(),
                    role: Some(LocalId::new("auditor").unwrap()),
                },
            )]),
        );
        plan.function_service_products.insert(
            LocalId::new("review").unwrap(),
            FunctionServiceProducts {
                role: LocalId::new("auditor").unwrap(),
                products: vec![plan.product.id.clone()],
            },
        );
        let product = plan.product.id.as_str().to_owned();
        input.preview = Some(Build {
            helper: PathBuf::new(),
            plan,
        });
        product
    }

    fn unexpected_scoped_credential(_: &str, _: &str, _: u64) -> Result<PrivateKeyJwtConfig> {
        panic!("this preview must keep its direct scope-free signing path");
    }

    #[test]
    fn preview_authorization_writes_only_owner_only_service_files() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let signer = Issuer::create(root.path()).unwrap();
        let mut input = run_input();
        let mut service = serde_json::to_value(&input.plan.people["officer"]).unwrap();
        service["subject"] = json!("synthetic-service");
        service["client"] = json!("synthetic-client");
        service["grants"]["breg"]["scopes"] = json!([]);
        let product = attach_preview_service_role(&mut input, service);

        let written = authorization(
            root.path(),
            &input,
            &signer,
            clock().unwrap() + 1800,
            unexpected_scoped_credential,
        )
        .unwrap();
        let file = &written.services["auditor"][&product];
        assert_eq!(claims(file)["sub"], "synthetic-service");
        assert_eq!(
            fs::metadata(file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Registry Session holds each browser person's credentials: the run
        // writes no file for a preview actor.
        let mut files = fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with("application-preview-"))
            .collect::<Vec<_>>();
        files.sort();
        assert_eq!(files, [file.file_name().unwrap().to_str().unwrap()]);
    }

    #[test]
    fn scoped_preview_reports_a_missing_issuer_binding_before_writing_a_token() {
        let root = tempfile::tempdir().unwrap();
        let signer = Issuer::create(root.path()).unwrap();
        let mut input = run_input();
        let mut service = serde_json::to_value(&input.plan.people["officer"]).unwrap();
        service["client"] = json!("synthetic-client");
        service["grants"]["breg"] =
            json!({"profile": "business-claim-service", "scopes": ["registry:business:claim"]});
        let product = attach_preview_service_role(&mut input, service);

        let error = authorization(
            root.path(),
            &input,
            &signer,
            clock().unwrap() + 1800,
            |role, reference, _| {
                assert_eq!(role, "auditor");
                assert_eq!(reference, product);
                let key = registry_platform_crypto::generate_private_jwk(
                    registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
                )
                .unwrap();
                Ok(PrivateKeyJwtConfig::new(
                    "http://127.0.0.1:1/oauth2/token".parse().unwrap(),
                    "synthetic-client",
                    key,
                )
                .with_audience("http://127.0.0.1:1")
                .with_resource("urn:permits"))
            },
        )
        .err()
        .expect("the issuer has no scoped binding");
        let message = format!("{error:#}");
        for expected in [
            "auditor",
            &product,
            "registry:business:claim",
            "requiredScopes",
            "business-claim-service",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        assert!(!root
            .path()
            .join(format!("{AUTHORIZATION_FILE}-service-7-auditor-breg"))
            .exists());
    }

    #[test]
    fn a_single_actor_preview_keeps_one_breg_product() {
        let mut single = json!({
            "actor": "applicant", "page": "/",
            "breg": {"get": ["/v1/records/permits"]}
        });
        // Casework is reachable only through actors.
        assert!(pointer(single.clone()).starts_with("dev.yaml /preview: "));
        single["breg"] = json!({});
        single.as_object_mut().unwrap().remove("actor");
        assert!(pointer(single).starts_with("dev.yaml /preview"));
    }

    #[test]
    fn preview_routes_admit_one_custom_method_and_statistics_placeholders() {
        let longest = format!("/v1/statistics/births:{}", "a".repeat(32));
        for path in [
            "/v1/statistics/births:live",
            "/v1/statistics/births:exact",
            "/v1/statistics/births:live-cell",
            "/v1/statistics/births/releases",
            "/v1/statistics/births/releases:series",
            "/v1/statistics/births/releases:definitions",
            "/v1/statistics/births/releases/{period}",
            "/v1/statistics/births/releases/{period}/versions/{version}",
            "/v1/records/permits/{recordId}/revisions/{revision}",
            &longest,
        ] {
            assert!(valid_path(path, true), "{path}");
        }
        let too_long = format!("/v1/statistics/births:{}", "a".repeat(33));
        for path in [
            "/v1/statistics/births:live/releases",
            "/v1/statistics/births:live:exact",
            "/v1/statistics/:live",
            "/v1/statistics/births:",
            "/v1/statistics/births:Live",
            "/v1/statistics/births:1live",
            "/v1/statistics/births:live_cell",
            "/v1/statistics/{recordId}:live",
            "/v1/statistics/births/releases/{period}:series",
            "/v1/statistics/births/releases/{period}/{period}",
            "/v1/statistics/births/versions/{version}/{version}",
            "/v1/statistics/births/releases/{dataset}",
            &too_long,
        ] {
            assert!(!valid_path(path, true), "{path}");
        }
        assert!(!valid_path("/v1/statistics/births:live", false));
        assert!(!valid_page("/check:live.html"));
    }

    #[test]
    fn statistics_routes_match_bregs_period_codes_and_release_versions() {
        let release = "/v1/statistics/births/releases/{period}/versions/{version}";
        let path = |period: &str, version: &str| {
            format!("/v1/statistics/births/releases/{period}/versions/{version}")
        };
        for period in [
            "0001",
            "2026",
            "2026-Q1",
            "2026-Q4",
            "2026-03",
            "2026-12",
            "2024-02-29",
            "2000-02-29",
            "2026-04-30",
            "2026-12-31",
            "9998",
            "9999-Q3",
            "9999-11",
            "9999-12-30",
        ] {
            assert!(route_matches(release, &path(period, "1")), "{period}");
        }
        for period in [
            "0000",
            "9999",
            "9999-Q4",
            "9999-12",
            "9999-12-31",
            "2026-Q0",
            "2026-Q5",
            "2026-q1",
            "2026Q1",
            "2026-00",
            "2026-13",
            "2026-3",
            "2026-02-29",
            "1900-02-29",
            "2026-04-31",
            "2026-00-10",
            "2026-1-01",
            "2026-W01",
            "26",
            "+2026",
            "２０２６",
            "{period}",
        ] {
            assert!(!route_matches(release, &path(period, "1")), "{period}");
        }
        assert!(route_matches(release, &path("2026", "9223372036854775807")));
        for version in ["0", "01", "-1", "9223372036854775808", "{version}"] {
            assert!(!route_matches(release, &path("2026", version)), "{version}");
        }
        assert!(route_matches(
            "/v1/statistics/births:live",
            "/v1/statistics/births:live"
        ));
        assert!(!route_matches(
            "/v1/statistics/births:live",
            "/v1/statistics/births:exact"
        ));
    }

    fn statistics_facts() -> BregFacts {
        let set = |profiles: &[&str]| {
            profiles
                .iter()
                .map(|profile| (*profile).to_owned())
                .collect()
        };
        BregFacts {
            statistical_datasets: BTreeMap::from([(
                "births".to_owned(),
                StatisticalReaders {
                    read_live: set(&["permit-reader"]),
                    read_exact: BTreeSet::new(),
                    read_releases: set(&["permit-applicant", "permit-reader"]),
                },
            )]),
            ..BregFacts::default()
        }
    }

    /// The plan check's answer for `actors` with the officer's BReg routes
    /// replaced by `breg`.
    fn statistics_check(breg: Value) -> plan::SemanticResult<()> {
        let mut preview = actors();
        preview["actors"]["officer"]["breg"] = breg;
        let plan = native(preview.clone());
        let built = build_with(preview, |_| {}).unwrap();
        check_statistics_routes(&plan, &built, &statistics_facts())
    }

    #[test]
    fn statistics_routes_need_a_published_dataset_and_the_actors_read_grant() {
        statistics_check(json!({"get": [
            "/v1/statistics/births:live",
            "/v1/statistics/births/releases",
            "/v1/statistics/births/releases:series",
            "/v1/statistics/births/releases:definitions",
            "/v1/statistics/births/releases/{period}",
            "/v1/statistics/births/releases/2026-Q1/versions/{version}",
            "/v1/records/permits/{recordId}"
        ]}))
        .unwrap();
        let refused = |breg: Value| statistics_check(breg).unwrap_err().to_string();
        assert_eq!(
            refused(json!({"get": ["/v1/statistics/births:exact"]})),
            "dev.yaml /preview/actors/officer/breg/get: Preview actor officer reads statistical dataset births with the read-exact grant, but its BReg access profile permit-reader does not hold it. Next: Give the actor a role whose BReg access profile holds read-exact on births, or remove the route."
        );
        assert_eq!(
            refused(json!({"get": ["/v1/statistics/deaths:live"]})),
            "dev.yaml /preview/actors/officer/breg/get: The BReg project publishes no statistical dataset deaths. Next: Name a dataset declared under statisticalDatasets in registry.yaml."
        );
        for write in [
            json!({"post": ["/v1/statistics/births/releases/{period}/versions"]}),
            json!({"post": ["/v1/statistics/births/releases/{period}/versions:dry-run"]}),
            json!({"post": ["/v1/statistics/births/releases/{period}/versions/{version}/withdrawal"]}),
        ] {
            assert!(refused(write).starts_with(
                "dev.yaml /preview/actors/officer/breg/post: A preview route cannot publish or withdraw a statistical release."
            ));
        }
        assert_eq!(
            refused(json!({"post": ["/v1/statistics/births:live"]})),
            "dev.yaml /preview/actors/officer/breg/post: BReg serves no POST /v1/statistics/births:live. Next: Read statistics with GET: move the route under get."
        );
        assert_eq!(
            refused(json!({"delete": ["/v1/statistics/births/releases/{period}/versions"]})),
            "dev.yaml /preview/actors/officer/breg/delete: BReg serves no DELETE /v1/statistics/births/releases/{period}/versions. Next: Read statistics with GET: move the route under get."
        );
        assert!(
            refused(json!({"get": ["/v1/statistics/births/releases/{period}/versions"]}))
                .starts_with("dev.yaml /preview/actors/officer/breg/get: /v1/statistics/births/releases/{period}/versions is not a published BReg statistics read.")
        );
    }

    #[test]
    fn a_single_actor_statistics_route_is_checked_against_its_profile() {
        let plan = native(actors());
        let preview = json!({"actor": "applicant", "page": "/",
            "breg": {"get": ["/v1/statistics/births/releases/{period}", "/v1/statistics/births:live"]}});
        assert_eq!(
            statistics_routes(&plan, &preview, &statistics_facts()).unwrap_err().to_string(),
            "dev.yaml /preview/breg/get: Preview actor applicant reads statistical dataset births with the read-live grant, but its BReg access profile permit-applicant does not hold it. Next: Give the actor a role whose BReg access profile holds read-live on births, or remove the route."
        );
        let mut plan = native(actors());
        plan.people
            .get_mut("applicant")
            .unwrap()
            .grants
            .remove(&Product::Breg);
        let preview = json!({"actor": "applicant", "page": "/",
            "breg": {"get": ["/v1/statistics/births/releases"]}});
        assert!(statistics_routes(&plan, &preview, &statistics_facts())
            .unwrap_err()
            .to_string()
            .contains("read-releases grant, but it has no BReg access profile."));
    }

    #[test]
    fn a_preview_without_statistics_routes_needs_no_statistics_facts() {
        let built = build_with(actors(), |_| {}).unwrap();
        check_statistics_routes(&native(actors()), &built, &BregFacts::default()).unwrap();
    }
}
