// SPDX-License-Identifier: Apache-2.0
//! Activate ordinary packages and serve them on the run's private bindings.

use anyhow::{bail, ensure, Context, Result};
use registry_platform_config::{
    identity_facts::{ActorKind, ACTOR_KIND_CLAIM},
    service_authoring::{
        self, review_tool_failure, run_review_tool, ActionContracts, NamedProject,
        ReviewToolFailure,
    },
    session_functions::{FUNCTIONS_PREFIX, MACHINE_FUNCTIONS_PREFIX},
    DatabaseTransport,
};
use registry_platform_yaml::LocalId;
use registry_platform_yaml::{escape_pointer_segment, Diagnostic, Node, Related, Report, Source};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener},
    os::fd::OwnedFd,
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

use super::{
    bindings::{
        prepare_session_service_clients, Bindings, RunInitiator, RunProducer, RuntimeBindings,
        SessionServiceKeyRefs,
    },
    browser::{BrowserClient, BrowserServer},
    clock,
    database::{Database, DatabaseUrls},
    docker::Docker,
    esignet_preview::{self, ModuleRoute},
    esignet_run::{self, ExternalKindFact, ProviderBinding},
    explain::{breg_facts, BregFacts, InvalidBregProject},
    generated_yaml, guard,
    issuer::Issuer,
    operational,
    owner_report::CASEWORK_REPORT_API_VERSION,
    plan::{self, ApplicationPlan, Plan, Product},
    ports::{PortClaim, ReservedListener},
    private_directory,
    refusal_steps::{BregProject, BregRules, CaseworkRules, Rules},
    retained_proof,
    session_run::{self, SessionRuntime},
    sinks::GatewayServer,
    stopping, write_private, BregAuthority, RunInput, CLEAN_START_HINT, MAILPIT_MARKER, POLL,
};

#[path = "evidence.rs"]
pub(super) mod evidence;
#[path = "messaging.rs"]
mod messaging;

/// Makes the run's Evidence package and packaging output writable again so the run directory can be removed.
pub(super) fn unlock_package(root: &Path) -> Result<()> {
    evidence::unlock_package(root)
}

/// The run's development field-encryption data key, inside the owner-only run
/// directory and removed with it.
pub(super) const FIELD_KEY: &str = "field-key";

pub(super) fn field_key_name(entry: &plan::ProductPlan) -> String {
    entry.id.as_ref().map_or_else(
        || FIELD_KEY.to_owned(),
        |id| format!("project-{id}-{FIELD_KEY}"),
    )
}

/// The largest tool report the runner reads or retains.
const MAX_TOOL_REPORT: u64 = 4 * 1024 * 1024;
const TOOL_REPORT_WAIT: Duration = Duration::from_secs(30);

/// The format of the file `bregctl test --credentials` reads. The published
/// schema is `products/breg/generated/tools/schema-test-credentials.v1.schema.json`.
const SCHEMA_CREDENTIALS_API_VERSION: &str =
    "id.registrystack.org/formats/breg/schema-test-credentials/v1";
const SCHEMA_CREDENTIALS_KIND: &str = "BRegSchemaTestCredentials";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SchemaCredentials<'a> {
    api_version: &'static str,
    kind: &'static str,
    bindings: Vec<SchemaCredentialBinding<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SchemaCredentialBinding<'a> {
    journey_id: &'a str,
    step_id: &'a str,
    credential: SchemaCredential,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SchemaCredential {
    #[serde(rename = "type")]
    kind: &'static str,
    token_ref: String,
}

#[derive(Clone, Eq, PartialEq)]
enum RuntimeKind {
    Product(Product),
    Project {
        id: String,
        name: String,
    },
    SourceMock {
        connection: LocalId,
        authenticated: bool,
        address: SocketAddr,
    },
    Application,
    ApplicationUi,
    DevUi,
    Session,
}

impl RuntimeKind {
    fn name(&self) -> String {
        match self {
            Self::Product(product) => product.name().to_owned(),
            Self::Project { name, .. } => name.clone(),
            Self::SourceMock { connection, .. } => format!("source-mock-{connection}"),
            Self::Application => "application".into(),
            Self::ApplicationUi => "application-ui".into(),
            Self::DevUi => "ui-dev".into(),
            Self::Session => "session".into(),
        }
    }

    fn accepts_readiness(&self, status: reqwest::StatusCode) -> bool {
        match self {
            // The probe carries no bearer token and asks for `/`. A mock that
            // requires a token refuses it before routing. One that does not
            // answers as its routes say, and a project may declare a route at
            // `/`, so any answer but the token refusal and the busy answer
            // shows the mock is serving.
            Self::SourceMock { authenticated, .. } => {
                if *authenticated {
                    status == reqwest::StatusCode::UNAUTHORIZED
                } else {
                    status != reqwest::StatusCode::UNAUTHORIZED
                        && status != reqwest::StatusCode::SERVICE_UNAVAILABLE
                }
            }
            _ => status.is_success(),
        }
    }
}

/// The refusal for a product that needs the run's database when the run has none.
const NEEDS_DATABASE: &str = "the product needs a database but the run has none";

/// The code `bregctl apply` reports when BReg keeps a hook delivery that the
/// applied package or its runtime configuration would disconnect.
const KEPT_HOOKS_CODE: &str = "apply.hooks.retained-bindings";

/// How long a started product has to answer `/ready`.
const READINESS_WAIT: Duration = Duration::from_secs(30);

/// A locally built application process. Its configuration and environment are
/// prepared by the caller before the run starts a guarded child.
pub(super) struct ApplicationLaunch {
    pub(super) program: PathBuf,
    pub(super) arguments: Vec<OsString>,
    pub(super) workdir: PathBuf,
    pub(super) environment: BTreeMap<String, String>,
    reservation: LaunchListener,
    review_listener: Option<TcpListener>,
    /// Further loopback ports the application binds, such as the preview's
    /// private function host and each further actor's gateway, held until
    /// it starts.
    held: Vec<LaunchListener>,
    pub(super) health_path: String,
    frontend: Option<ApplicationFrontend>,
}

/// A checked loopback address. Replacement listeners that still belong to
/// the active preview are reserved when that preview has stopped.
struct LaunchListener {
    address: SocketAddr,
    claim: PortClaim,
    reservation: Option<ReservedListener>,
}

impl LaunchListener {
    fn held(listener: ReservedListener) -> Result<Self> {
        Ok(Self {
            address: listener.local_addr()?,
            claim: listener.claim(),
            reservation: Some(listener),
        })
    }

    fn deferred(&self) -> Self {
        Self {
            address: self.address,
            claim: self.claim.clone(),
            reservation: None,
        }
    }

    fn reserve(self) -> std::io::Result<ReservedListener> {
        self.reservation.map_or_else(|| self.claim.listen(), Ok)
    }

    fn hold(&mut self) -> std::io::Result<()> {
        if self.reservation.is_none() {
            self.reservation = Some(self.claim.listen()?);
        }
        Ok(())
    }
}

impl ApplicationLaunch {
    fn rebind(&self) -> Result<Self> {
        ensure!(
            self.frontend.is_none(),
            "cannot restart a separate application frontend"
        );
        Ok(Self {
            program: self.program.clone(),
            arguments: self.arguments.clone(),
            workdir: self.workdir.clone(),
            environment: self.environment.clone(),
            reservation: self.reservation.deferred(),
            review_listener: self
                .review_listener
                .as_ref()
                .map(TcpListener::try_clone)
                .transpose()?,
            held: self.held.iter().map(LaunchListener::deferred).collect(),
            health_path: self.health_path.clone(),
            frontend: None,
        })
    }
}

struct ApplicationFrontend {
    listener: ReservedListener,
    helper: PathBuf,
    url: url::Url,
    callback: String,
}

/// The preview's private function host: a loopback port reserved before any
/// product starts, so Coordinator can name it. The gateway presents the run
/// host key. Named Coordinator projects each have their own host credential.
struct FunctionHost {
    listener: RefCell<Option<ReservedListener>>,
    claim: PortClaim,
    port: u16,
    key_ref: String,
    key_file: PathBuf,
    coordinator_key_files: BTreeMap<LocalId, PathBuf>,
    coordinator_machine: Option<CoordinatorMachine>,
}

struct CoordinatorMachine {
    gateway: RefCell<Option<ReservedListener>>,
    origin: String,
    issuer: super::bindings::TokenServer,
    keys: BTreeMap<String, (String, String)>,
}

pub(super) struct PreparedApplication {
    pub(super) launch: ApplicationLaunch,
    pub(super) client: Option<BrowserClient>,
    pub(super) session: Option<PreparedSession>,
}

pub(super) struct PreparedSession {
    config: PathBuf,
    public: LaunchListener,
    check: LaunchListener,
    pass: Option<LaunchListener>,
    webhook: Option<LaunchListener>,
    review: Option<LaunchListener>,
    journey: Option<std::result::Result<esignet_preview::JourneyBinding, String>>,
}

impl PreparedSession {
    fn rebind(&self) -> Self {
        Self {
            config: self.config.clone(),
            public: self.public.deferred(),
            check: self.check.deferred(),
            pass: self.pass.as_ref().map(LaunchListener::deferred),
            webhook: self.webhook.as_ref().map(LaunchListener::deferred),
            review: self.review.as_ref().map(LaunchListener::deferred),
            journey: self.journey.clone(),
        }
    }
}

struct LiveSessionPreview {
    application: ApplicationLaunch,
    session: PreparedSession,
    urls: BTreeMap<String, String>,
}

struct ReplacementPreview<'a> {
    generation: u64,
    build: &'a super::preview::BuildPlan,
    secrets: Option<&'a BTreeMap<LocalId, registry_platform_config::SecretReference>>,
    previous: &'a LiveSessionPreview,
}

pub(super) struct SessionPreviewUpdate<'a> {
    pub build: &'a super::preview::BuildPlan,
    pub directory: &'a Path,
    pub secrets: Option<&'a BTreeMap<LocalId, registry_platform_config::SecretReference>>,
    pub generation: u64,
    pub active_generation: u64,
}

struct ExternalPreviewSession {
    providers: Vec<BrowserServer>,
    lease: Option<super::shared_sign_in::Lease>,
    shared_identity: Option<String>,
    provider_bindings: BTreeMap<String, ProviderBinding>,
    /// External exchange clients and stand-in provider issuers by target product key.
    product_exchanges: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    secret_references: BTreeMap<String, String>,
    routes: Vec<ModuleRoute>,
    service_only_module_ids: BTreeSet<String>,
    facts: Vec<ExternalKindFact>,
    caller_actors: Vec<Value>,
    sign_in_subjects: super::journey::SignInSubjects,
}

impl ExternalPreviewSession {
    fn assertion_issuers_for(
        &self,
        product_key: &str,
    ) -> Option<&BTreeMap<String, BTreeSet<String>>> {
        self.product_exchanges
            .get(product_key)
            .filter(|exchanges| !exchanges.is_empty())
    }
}

pub(super) struct RunningPreview {
    pub(super) origin: String,
}

fn application_run_input(
    input: &RunInput,
    urls: &BTreeMap<Product, String>,
    origin: &str,
    port: u16,
    client_secret_file: &Path,
    recovery_file: Option<&Path>,
) -> Value {
    let plan = input
        .plan
        .application
        .as_ref()
        .expect("declared application");
    let mut oidc = json!({
        "issuer": input.plan.issuer,
        "clientSecretFile": client_secret_file,
        "accessTokenSigningAlgorithm": "ES256",
    });
    let mut run = json!({
        "schema": plan.config_schema,
        "origin": origin,
        "port": port,
        "insecureLocal": true,
        "cookieNamespace": input.run_id,
        "oidc": oidc,
        "breg": {
            "baseUrl": urls[&Product::Breg],
            "audience": input.plan.product(Product::Breg).audience,
        }
    });
    if let Some(base_url) = urls.get(&Product::Casework) {
        oidc["recoveryKeyFile"] = json!(recovery_file.expect("Casework recovery key"));
        oidc["separateResourceGrants"] = json!(true);
        run["oidc"] = oidc;
        run["casework"] = json!({
            "baseUrl": base_url,
            "audience": input.plan.product(Product::Casework).audience,
        });
        if let Some(roles) = &plan.casework_source_credential_roles {
            run["casework"]["sourceCredentialRoles"] = json!(roles);
        }
    }
    run
}

pub(super) fn application_file(root: &Path, relative: &Path) -> Result<PathBuf> {
    let root = root
        .canonicalize()
        .context("built application root is missing")?;
    let path = root
        .join(relative)
        .canonicalize()
        .context("built application file is missing")?;
    ensure!(
        path.starts_with(root) && path.is_file(),
        "built application file must be inside its root"
    );
    Ok(path)
}

/// The application's Node floor. A newer Node runs with a warning, because the
/// application is built and tested against this major version.
const NODE_MAJOR_FLOOR: u32 = 24;

/// What the application preflight observed about the toolchain.
struct ApplicationPreflight {
    node: PathBuf,
    warnings: Vec<String>,
}

pub(super) fn preflight_application(root: &Path, plan: &ApplicationPlan) -> Result<PathBuf> {
    let preflight = preflight_application_with(root, plan, application_node)?;
    for warning in &preflight.warnings {
        eprintln!("warning: {warning}");
    }
    Ok(preflight.node)
}

fn application_node() -> Result<PathBuf> {
    let found = std::env::var_os("PATH")
        .into_iter()
        .flat_map(|value| std::env::split_paths(&value).collect::<Vec<_>>())
        .map(|directory| directory.join("node"))
        .find(|path| path.is_file())
        .context("Node 24 or newer is required to start the declared application")?;
    node_executable(&found)
}

/// The executable of the Node.js that `found` runs. A version manager puts a
/// shim named `node` on `PATH`, often a link to its own program, so the
/// target of the link is not Node. Node names its own executable.
fn node_executable(found: &Path) -> Result<PathBuf> {
    let mut command = Command::new(found);
    command.args(["-p", "process.execPath"]);
    bounded_line(command, 4096)
        .and_then(|line| {
            let path = PathBuf::from(line);
            ensure!(
                path.is_absolute() && path.is_file(),
                "it did not name its own executable"
            );
            Ok(path.canonicalize()?)
        })
        .with_context(|| {
            format!(
                "{} is the first node on PATH and did not run as Node.js; put Node \
                 {NODE_MAJOR_FLOOR} or newer first on PATH, or select a version in the version \
                 manager that provides it",
                found.display()
            )
        })
}

pub(super) fn preflight_preview() -> Result<PathBuf> {
    let node = application_node()?;
    let warnings = node_warnings(&node)?;
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
    Ok(node)
}

fn preflight_application_with(
    root: &Path,
    plan: &ApplicationPlan,
    node: impl FnOnce() -> Result<PathBuf>,
) -> Result<ApplicationPreflight> {
    for relative in [&plan.entry, &plan.prepare, &plan.checker] {
        application_file(root, relative)?;
    }
    let node = node()?;
    let mut warnings = node_warnings(&node)?;
    let prepare = application_file(root, &plan.prepare)?;
    let prepare_version = bounded_version(&node, Some(&prepare))?;
    if prepare_version != plan.prepare_version {
        warnings.push(format!(
            "the application configuration command reports {prepare_version:?}; /application/prepareVersion in dev.yaml names {:?}",
            plan.prepare_version
        ));
    }
    Ok(ApplicationPreflight { node, warnings })
}

fn node_warnings(node: &Path) -> Result<Vec<String>> {
    let node_version = bounded_version(node, None)?;
    let major = node_version
        .strip_prefix('v')
        .and_then(|version| version.split('.').next())
        .and_then(|major| major.parse::<u32>().ok())
        .with_context(|| format!("cannot read the Node version from {node_version:?}"))?;
    ensure!(
        major >= NODE_MAJOR_FLOOR,
        "declared application requires Node {NODE_MAJOR_FLOOR} or newer; found {node_version}"
    );
    let mut warnings = Vec::new();
    if major > NODE_MAJOR_FLOOR {
        warnings.push(format!(
            "the declared application is tested with Node {NODE_MAJOR_FLOOR}; found {node_version}"
        ));
    }
    Ok(warnings)
}

/// The URL observer destinations the checked project declares. A development
/// run binds each to its signed hook sink, and the owner facts check declares
/// the same set, so the two runtime documents agree.
pub(super) fn signed_hook_destinations(
    product: Product,
    project: &Path,
) -> Result<BTreeSet<String>> {
    use registry_platform_yaml::LocalId;

    let project_file = match product {
        Product::Documents => "documents.yaml",
        Product::Scheduling => "scheduling.yaml",
        _ => return Ok(BTreeSet::new()),
    };
    // The product has already validated and packaged the authored policy.
    // Read only the URL destination names the development runtime must bind.
    let document = authored_document(&project.join(project_file))?;
    let hooks = match &document["hooks"] {
        Value::Null => Vec::new(),
        Value::Array(hooks) if product == Product::Documents => hooks.iter().collect(),
        Value::Object(hooks) if product == Product::Scheduling => hooks.values().collect(),
        _ => anyhow::bail!("unexpected observer hook inventory in the checked project"),
    };
    hooks
        .into_iter()
        .filter(|hook| hook["handler"]["type"] == "url")
        .map(|hook| {
            let id = hook["handler"]["destinationId"]
                .as_str()
                .context("the URL observer must name a destination")?;
            LocalId::new(id).context("invalid URL observer destination identifier")?;
            Ok(id.to_owned())
        })
        .collect()
}

/// The runtime destination of one URL observer bound to a signed hook sink.
pub(super) fn signed_hook_destination(origin: &str, id: &str, key_reference: &str) -> Value {
    json!({
        "url": format!("{origin}/events/{id}"),
        "hmacSha256KeyRef": key_reference,
        "attemptTimeoutMilliseconds": 2000,
        "maximumAttempts": 5,
    })
}

#[cfg(test)]
fn preflight_application_with_node(
    root: &Path,
    plan: &ApplicationPlan,
    node: &Path,
) -> Result<ApplicationPreflight> {
    preflight_application_with(root, plan, || node_executable(node))
}

fn bounded_version(node: &Path, script: Option<&Path>) -> Result<String> {
    let mut command = Command::new(node);
    if let Some(script) = script {
        command.arg(script);
    }
    command.arg("--version");
    bounded_line(command, 256)
}

/// Run a toolchain command for at most five seconds and return the one line it
/// prints, of at most `limit` bytes.
fn bounded_line(mut command: Command, limit: u64) -> Result<String> {
    command
        .env(super::POSTURE_ENV, super::DEVELOPMENT)
        .env_remove("RSTACK_DEV_DATABASE_URL")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .context("cannot inspect application toolchain")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(status.success(), "application toolchain command failed");
            let mut output = Vec::new();
            child
                .stdout
                .take()
                .context("missing version output")?
                .take(limit)
                .read_to_end(&mut output)?;
            let line = std::str::from_utf8(&output)?.trim_end_matches('\n');
            ensure!(
                !line.contains('\n') && !line.contains('\r'),
                "application toolchain output must be one line"
            );
            return Ok(line.to_owned());
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            bail!("application toolchain command timed out");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// The run's field-encryption key file, when the run wrote one, so recovery
/// can name it for removal.
pub(super) fn field_key_file(root: &Path) -> Option<PathBuf> {
    let path = root.join(FIELD_KEY);
    fs::symlink_metadata(&path).is_ok().then_some(path)
}

struct PreviewReviewDoor {
    listener: TcpListener,
    origin: String,
    profile: String,
}

/// The one source profile shared by the preview's human Casework actors.
#[derive(Deserialize, Serialize)]
pub(super) struct PreviewReviewSource {
    pub action: String,
    pub profile: String,
    pub actors: BTreeSet<String>,
}

impl PreviewReviewSource {
    fn select(
        plan: &Plan,
        preview: &super::preview::BuildPlan,
        facts: &BregFacts,
    ) -> plan::SemanticResult<Option<Self>> {
        let Some(binding) = &plan.bindings.casework_context_provider else {
            return Ok(None);
        };
        let action = &binding.action;
        let allowed = facts.review_context_profiles.get(action);
        let mut actors = BTreeSet::new();
        let mut shared = None;
        for (actor, routes) in plan
            .preview
            .iter()
            .flat_map(|preview| preview.actors.iter())
            .flatten()
        {
            let person = &plan.people[actor.as_str()];
            let human = |product| {
                person.grant_for(plan.product(product)).filter(|grant| {
                    grant.claims.get(ACTOR_KIND_CLAIM).and_then(Value::as_str)
                        == Some(ActorKind::Human.as_str())
                })
            };
            let reaches_casework = routes.reaches_casework()
                || preview
                    .actor_function_products(actor.as_str(), plan)
                    .any(|entry| entry.product == Product::Casework);
            if !reaches_casework || human(Product::Casework).is_none() {
                continue;
            }
            let authored: BTreeSet<_> = human(Product::Breg)
                .into_iter()
                .flat_map(|grant| std::iter::once(&grant.profile).chain(&grant.additional_profiles))
                .map(String::as_str)
                .collect();
            let candidates: Vec<_> = authored
                .iter()
                .copied()
                .filter(|profile| allowed.is_some_and(|profiles| profiles.contains(*profile)))
                .collect();
            let field = &super::bindings::roles_field(actor.as_str());
            let remedy = "Give this actor one BReg profile granting get-review-context on the paired Action.";
            let profile = match candidates.as_slice() {
                [profile] => *profile,
                [] => return Err(plan::SemanticRefusal::new(
                    field,
                    format!("Actor {actor} cannot read review context for Action {action}: none grants get-review-context among the actor's BReg profiles {authored:?}."),
                    remedy,
                )),
                _ => return Err(plan::SemanticRefusal::new(
                    field,
                    format!("Actor {actor} cannot select a review source for Action {action}: multiple profiles grant get-review-context {candidates:?}."),
                    remedy,
                )),
            };
            if let Some((first_actor, first_profile)) = shared {
                plan::require(
                    first_profile == profile,
                    field,
                    format!("Action {action} needs one shared BReg review source profile. Actor {actor} selects {profile} and actor {first_actor} selects {first_profile}."),
                    "Assign the same eligible BReg profile to both actors.",
                )?;
            } else {
                shared = Some((actor, profile));
            }
            actors.insert(actor.as_str().to_owned());
        }
        let (_, profile) = shared.ok_or_else(|| plan::SemanticRefusal::new(
            "/preview/actors",
            "A current-source Casework preview needs human Casework actors with a shared BReg access profile.",
            "Give the reviewers a Casework route or function and the shared BReg review source profile.",
        ))?;
        Ok(Some(Self {
            action: action.clone(),
            profile: profile.to_owned(),
            actors,
        }))
    }
}

impl PreviewReviewDoor {
    fn reserve(input: &RunInput) -> Result<Option<Self>> {
        let Some(source) = &input.preview_review_source else {
            ensure!(
                input.preview.is_none() || input.plan.bindings.casework_context_provider.is_none(),
                "The run input has no checked BReg review source profile."
            );
            return Ok(None);
        };
        if input.session_binary.is_none() {
            return Ok(None);
        }
        let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .context("reserve the preview review door")
            .map_err(operational)?;
        Ok(Some(Self {
            origin: format!("http://{}", reservation.local_addr()?),
            listener: reservation,
            profile: source.profile.clone(),
        }))
    }
}

pub(super) struct ProductRunner<'a> {
    input: Arc<RunInput>,
    root: &'a Path,
    preview_project: Option<PathBuf>,
    preview_artifact: Option<PathBuf>,
    preview_projects: BTreeMap<String, PathBuf>,
    prepared_casework_project: Option<PathBuf>,
    terminate: &'a AtomicBool,
    deadline: Instant,
    runtime: tokio::runtime::Runtime,
    http: reqwest::Client,
    children: Vec<(RuntimeKind, guard::Child)>,
    bindings: Option<RuntimeBindings>,
    /// The run issuer, kept so Evidence's key set can serve its public keys.
    issuer: Option<Arc<Issuer>>,
    /// The run issuer's reserved listener, held for the key set server of an
    /// Evidence run until Evidence activates.
    issuer_listener: Option<TcpListener>,
    /// The loopback key set server Evidence's target names, stopped with the run.
    jwks: Option<evidence::JwksServer>,
    coordinator_issuers: BTreeMap<String, evidence::JwksServer>,
    function_host: Option<FunctionHost>,
    preview_gateway: RefCell<Option<ReservedListener>>,
    /// The metrics port that Messaging's runtime file names, until Messaging starts.
    messaging_metrics: RefCell<Option<ReservedListener>>,
    external_preview_session: Option<ExternalPreviewSession>,
    live_session_preview: Option<LiveSessionPreview>,
    function_connections: BTreeMap<LocalId, super::connections::HostInput>,
    session_service_keys: SessionServiceKeyRefs,
    call_context: Option<session_run::PreviewCallContext>,
    /// How every Session process of the run reaches the database staged for
    /// it when the run started.
    session_store: Option<DatabaseTransport>,
    review_door: Option<PreviewReviewDoor>,
    journey_session: Option<(
        String,
        std::result::Result<esignet_preview::JourneyBinding, String>,
    )>,
    /// The mock gateway Messaging's `http` providers send to, stopped with the
    /// run.
    gateway: Option<GatewayServer>,
    /// Where the run's BReg sends its hooks. It passes a destination bound to
    /// a Coordinator trigger on and captures the others.
    hook_receiver: Option<GatewayServer>,
    signed_hook_sinks: BTreeMap<String, GatewayServer>,
    project_breg_hooks: BTreeMap<String, GatewayServer>,
    /// The run's BReg hook destinations matched to the Coordinator's event
    /// triggers, decided before any product starts.
    breg_event_triggers: Option<super::bindings::BregEventTriggers>,
    /// Where each Messaging provider's sent messages can be read, by provider
    /// ID.
    sinks: BTreeMap<String, Value>,
    /// The `providers` member of Messaging's runtime configuration, once the
    /// run has started the sinks the providers send to.
    messaging_providers: Option<Value>,
    /// The runtime configuration the run wrote for each product.
    runtime_configs: BTreeMap<String, PathBuf>,
    created_kept_keys: RefCell<Vec<PathBuf>>,
    /// What each retained BReg project's activation blocked, when it did.
    blocked_open_work: Vec<Value>,
    breg_client_declarations: BregClientDeclarations,
    /// The compiled revision of each kept BReg project this run activated.
    breg_revisions: BTreeMap<String, String>,
    dev_ui_url: Option<url::Url>,
}

fn route_prefix_holds(prefix: &str, path: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|suffix| prefix.ends_with('/') || suffix.is_empty() || suffix.starts_with('/'))
}

fn reserved_sign_in_return(path: &str, private_source_relay: bool) -> bool {
    [
        "/session",
        FUNCTIONS_PREFIX.trim_end_matches('/'),
        MACHINE_FUNCTIONS_PREFIX.trim_end_matches('/'),
        "/registry-call-pass",
    ]
    .into_iter()
    .any(|prefix| route_prefix_holds(prefix, path))
        || private_source_relay && route_prefix_holds("/source/v1", path)
}

fn sign_in_return_path(
    document: &Value,
    preview_path: &str,
    kind: &str,
    private_source_relay: bool,
) -> Option<String> {
    let pages = document["pages"].as_array()?;
    let page = pages
        .iter()
        .filter_map(|page| page["prefix"].as_str().map(|prefix| (page, prefix)))
        .filter(|(_, prefix)| route_prefix_holds(prefix, preview_path))
        .max_by_key(|(_, prefix)| prefix.len());
    let module = document["modules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|module| module["prefix"].as_str())
        .filter(|prefix| route_prefix_holds(prefix, preview_path))
        .max_by_key(|prefix| prefix.len());
    // Registry Session reserves these paths in previews, including function
    // paths that have no matching declaration.
    let page_wins = !reserved_sign_in_return(preview_path, private_source_relay)
        && page.is_some_and(|(_, page_prefix)| {
            module.is_none_or(|module_prefix| page_prefix.len() > module_prefix.len())
        });
    if page_wins && page.is_some_and(|(page, _)| page["signIn"].as_str() == Some(kind)) {
        return Some(preview_path.to_owned());
    }
    pages.iter().find_map(|page| {
        let prefix = page["prefix"].as_str()?;
        (page["signIn"].as_str() == Some(kind)
            && !reserved_sign_in_return(prefix, private_source_relay))
        .then(|| prefix.to_owned())
    })
}

fn restrict_service_only_module_sign_ins(
    document: &mut Value,
    service_only_module_ids: &BTreeSet<String>,
) -> Result<()> {
    if service_only_module_ids.is_empty() {
        return Ok(());
    }
    let mut referenced = BTreeSet::new();
    if let Some(functions) = document.get("functions").filter(|value| !value.is_null()) {
        let entries = functions
            .get("entries")
            .and_then(Value::as_object)
            .context("the projected Session functions must declare entries as an object")?;
        for entry in entries.values() {
            let Some(authority) = entry.get("asService").filter(|value| !value.is_null()) else {
                continue;
            };
            let products = authority
                .get("products")
                .and_then(Value::as_array)
                .context(
                    "the projected Session asService authority must declare products as a list",
                )?;
            for product in products {
                referenced.insert(
                    product
                        .get("module")
                        .and_then(Value::as_str)
                        .context("the projected Session asService product must name its module")?
                        .to_owned(),
                );
            }
        }
    }
    let configured = document
        .get_mut("modules")
        .and_then(Value::as_array_mut)
        .context("the projected Session runtime must declare modules as a list")?;
    configured.retain_mut(|module| {
        let Some(id) = module.get("id").and_then(Value::as_str) else {
            return true;
        };
        let service_only = service_only_module_ids.contains(id);
        let is_referenced = referenced.contains(id);
        if service_only && is_referenced {
            module["signIns"] = json!([]);
        }
        !service_only || is_referenced
    });
    Ok(())
}

fn person_casework_module<'a>(modules: &[session_run::SessionModule<'a>]) -> Option<&'a str> {
    modules
        .iter()
        .find(|module| module.product == Product::Casework.name() && module.admits_people)
        .map(|module| module.id)
}

impl<'a> ProductRunner<'a> {
    pub(super) fn new(
        input: Arc<RunInput>,
        root: &'a Path,
        terminate: &'a AtomicBool,
    ) -> Result<Self> {
        if input.session_binary.is_some() {
            let reserved = super::issuer::preview_identity_client(&input.run_id);
            for entry in input
                .plan
                .products
                .iter()
                .filter(|entry| entry.product == Product::Breg)
            {
                ensure!(
                    !input
                        .breg_authority_for(entry)
                        .is_some_and(|authority| authority.named_clients.contains(&reserved)),
                    "{} declares the reserved preview identity client. Choose a different requester client.",
                    entry.key()
                );
            }
        }
        let breg_client_declarations = input.plan.breg_client_declarations()?;
        Ok(Self {
            input,
            root,
            preview_project: None,
            preview_artifact: None,
            preview_projects: BTreeMap::new(),
            prepared_casework_project: None,
            terminate,
            deadline: Instant::now() + Duration::from_secs(300),
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            http: registry_platform_httputil::try_reqwest_client_builder()?
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()?,
            children: Vec::new(),
            bindings: None,
            issuer: None,
            issuer_listener: None,
            jwks: None,
            coordinator_issuers: BTreeMap::new(),
            function_host: None,
            preview_gateway: RefCell::new(None),
            messaging_metrics: RefCell::new(None),
            external_preview_session: None,
            live_session_preview: None,
            function_connections: BTreeMap::new(),
            session_service_keys: SessionServiceKeyRefs::new(),
            call_context: None,
            session_store: None,
            review_door: None,
            journey_session: None,
            gateway: None,
            hook_receiver: None,
            signed_hook_sinks: BTreeMap::new(),
            project_breg_hooks: BTreeMap::new(),
            breg_event_triggers: None,
            sinks: BTreeMap::new(),
            messaging_providers: None,
            runtime_configs: BTreeMap::new(),
            created_kept_keys: RefCell::default(),
            blocked_open_work: Vec::new(),
            breg_client_declarations,
            breg_revisions: BTreeMap::new(),
            dev_ui_url: None,
        })
    }

    pub(super) fn breg_revisions(&self) -> &BTreeMap<String, String> {
        &self.breg_revisions
    }

    pub(super) fn created_kept_keys(&self) -> std::cell::Ref<'_, Vec<PathBuf>> {
        self.created_kept_keys.borrow()
    }

    pub(super) fn blocked_open_work(&self) -> &[Value] {
        &self.blocked_open_work
    }

    /// Reserve no authority for a new key until its file and its marker are
    /// both in owner-only project state, under the supervisor's project lock.
    fn kept_key(
        &self,
        state: &Path,
        name: &str,
        create: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let path = state.join(name);
        let marker = state.join(format!("kept-key-{name}"));
        let recorded = super::read_private(&marker)?.is_some();
        let existing = super::read_private(&path)?.map(zeroize::Zeroizing::new);
        let created = existing.is_none();
        let bytes = match existing {
            Some(bytes) => bytes,
            None => {
                ensure!(
                    !recorded,
                    "Retained key {} is missing. {CLEAN_START_HINT}",
                    path.display()
                );
                create(&path)?;
                super::read_private(&path)?
                    .map(zeroize::Zeroizing::new)
                    .context("key generation produced no key")?
            }
        };
        if !recorded {
            write_private(&marker, b"")?;
        }
        if created {
            self.created_kept_keys.borrow_mut().push(path);
        }
        Ok(bytes)
    }

    /// Hands over the run issuer's listener to serve Evidence's key set.
    pub(super) fn hold_issuer_listener(&mut self, listener: TcpListener) {
        self.issuer_listener = Some(listener);
    }

    pub(super) fn capture_preview_project(&mut self) -> Result<()> {
        if let Some(preview) = &self.input.preview {
            let captured =
                super::preview::capture_native_project(&preview.plan.product.project, self.root)?;
            self.input
                .authored_digests
                .as_ref()
                .context("Missing checked BReg source for preview.")?
                .verify_preview_native(&captured)?;
            self.preview_project = Some(captured);
            let digests = self
                .input
                .authored_digests
                .as_ref()
                .context("Missing checked BReg sources for preview.")?;
            for register in &preview.plan.registers {
                let state = self.root.join(format!("project-{}", register.id));
                private_directory(&state)?;
                let captured = super::preview::capture_native_project(&register.project, &state)?;
                let expected = digests
                    .preview_projects
                    .get(&register.id)
                    .context("missing checked preview project")?;
                super::preview::verify_native_source(&captured, *expected)?;
                self.preview_projects
                    .insert(register.id.as_str().to_owned(), captured);
            }
        }
        Ok(())
    }

    fn product_project(&self, entry: &plan::ProductPlan) -> PathBuf {
        if entry.product == Product::Breg {
            if let Some(project) = self.preview_projects.get(entry.key()) {
                return project.clone();
            }
            if entry.id == self.input.plan.product(Product::Breg).id {
                if let Some(project) = &self.preview_project {
                    return project.clone();
                }
            }
        }
        self.input.project.join(&entry.project)
    }

    pub(super) fn check(&self) -> Result<()> {
        for entry in &self.input.plan.products {
            if entry.product == Product::Casework
                && self.input.plan.bindings.casework_context_provider.is_some()
            {
                // Inspection checks the authored policy. The owning tool
                // checks the imported provider export after pairing.
                continue;
            }
            let project = self.product_project(entry);
            if entry.product == Product::Evidence {
                if self.input.plan.bindings.evidence_source.is_some() {
                    // Inspection checks a private target with the binding filled in.
                    // Activation checks the target with the actual listener and key references.
                    continue;
                }
                // Evidence checks a project against a target. The project's
                // `local-target.yaml` names its development connections.
                let target = project.join("local-target.yaml");
                self.tool(
                    entry.product,
                    "check",
                    &[project.as_os_str(), "--target".as_ref(), target.as_os_str()],
                )?;
                continue;
            }
            let staged = match entry.product {
                Product::Coordinator => self.coordinator_check_copy(entry, &project)?,
                _ => None,
            };
            let project = staged
                .as_ref()
                .map_or(project, |copy| copy.path().join("project"));
            let args = product_check_arguments(entry.product, &project);
            self.tool(entry.product, "check", &args)?;
        }
        Ok(())
    }

    /// A copy of the Coordinator `project` for its check, when the run's BReg
    /// feeds its event triggers and the authored runtime.yaml leaves some
    /// without a key entry. The run writes those entries, so the copy's
    /// runtime.yaml adds them as [`super::bindings::check_runtime_text`]
    /// describes. The copy holds what the check reads: the YAML files of the
    /// project root and of `fixtures/`, the drawing, the installed `packs/`, and
    /// the assets the workflow declares.
    fn coordinator_check_copy(
        &self,
        entry: &plan::ProductPlan,
        project: &Path,
    ) -> Result<Option<tempfile::TempDir>> {
        let input = self.input.clone();
        // An unreadable workflow is the check's to report, with its position.
        let Ok(Some((_, coordinator, workflow))) = self.breg_fed_coordinator(&input) else {
            return Ok(None);
        };
        if coordinator.key() != entry.key() {
            return Ok(None);
        }
        let path = project.join("runtime.yaml");
        if !fs::symlink_metadata(&path).is_ok_and(|info| info.is_file()) {
            return Ok(None);
        }
        let Ok(runtime) = authored_document(&path) else {
            return Ok(None);
        };
        let text = fs::read_to_string(&path)?;
        let Some(text) = super::bindings::check_runtime_text(&text, &runtime, &workflow)? else {
            return Ok(None);
        };
        let copy = tempfile::Builder::new()
            .prefix("coordinator-check-")
            .tempdir_in(self.root)?;
        let target = copy.path().join("project");
        copy_coordinator_check_files(project, &workflow, &target)?;
        write_private(&target.join("runtime.yaml"), text.as_bytes())?;
        Ok(Some(copy))
    }

    /// Prepare the private project that activation will pair and package.
    pub(super) fn prepare_casework(&mut self) -> Result<()> {
        let plan = &self.input.plan;
        let run_issuer = has_run_source(plan);
        if !run_issuer && plan.bindings.casework_context_provider.is_none() {
            return Ok(());
        }
        self.ensure_active()?;
        let project = product_root(&self.input.project, plan, Product::Casework)?
            .context("missing Casework project for review")?;
        let prepared = SelectedProduct {
            field: project.field,
            root: self.root.join(if run_issuer {
                "casework-bound"
            } else {
                "casework-paired"
            }),
        };
        if run_issuer {
            bind_casework_run_issuer(plan, &project.root, &prepared.root)?;
            if self.input.automatic_review {
                let report = self.prepared_casework_report(&prepared.root, None);
                check_prepared_casework(
                    &prepared,
                    report,
                    stopping(self.root, self.terminate),
                    false,
                )?;
            } else {
                self.tool(Product::Casework, "check", &[prepared.root.as_os_str()])?;
            }
        } else {
            copy_project(&project.root, &prepared.root)?;
        }
        if let Some(binding) = &plan.bindings.casework_context_provider {
            let report = self.prepared_casework_report(&prepared.root, Some(&binding.id));
            check_prepared_casework(&prepared, report, stopping(self.root, self.terminate), true)?;
        }
        self.ensure_active()?;
        self.prepared_casework_project = Some(prepared.root);
        Ok(())
    }

    fn prepared_casework_report(
        &self,
        project: &Path,
        provider: Option<&str>,
    ) -> Result<(ExitStatus, Value)> {
        self.ensure_active()?;
        // Drain the report while polling the guard so a blocked pipe cannot
        // delay the supervisor's response to a stop request.
        let (report, stdout) = std::io::pipe()?;
        let flags = rustix::fs::fcntl_getfl(&report)?;
        rustix::fs::fcntl_setfl(&report, flags | rustix::fs::OFlags::NONBLOCK)?;
        let mut report = report.take(MAX_TOOL_REPORT + 1);
        let mut bytes = Vec::new();
        let mut read_report = || -> Result<()> {
            match report.read_to_end(&mut bytes) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.into()),
            }
            ensure!(
                bytes.len() as u64 <= MAX_TOOL_REPORT,
                "the caseworkctl check report exceeds the size limit"
            );
            Ok(())
        };
        let mut args = vec![
            "--format".as_ref(),
            "json".as_ref(),
            "check".as_ref(),
            project.as_os_str(),
        ];
        if let Some(provider) = provider {
            use registry_platform_config::service_authoring::REVIEW_PACKAGE_PROVIDER_ARG;
            args.extend([REVIEW_PACKAGE_PROVIDER_ARG, provider].map(std::ffi::OsStr::new));
        }
        let mut child = spawn_guarded_tool(
            &self.input.binaries[&Product::Casework].tool,
            &args,
            self.root,
            ("caseworkctl", "check"),
            stdout.into(),
            Stdio::null(),
        )?;
        let deadline = Instant::now() + TOOL_REPORT_WAIT;
        let status = wait_for_guarded_tool(&mut child, || {
            self.ensure_active()?;
            ensure!(Instant::now() < deadline, "caseworkctl check timed out");
            read_report()
        })?;
        self.ensure_active()?;
        read_report()?;
        Ok((
            status,
            parse_tool_report(&bytes, "caseworkctl", "check", true)?,
        ))
    }

    /// Where each Messaging provider's sent messages can be read, by provider
    /// ID. It is empty unless the run started Messaging.
    pub(super) fn sinks(&self) -> Value {
        json!(self.sinks)
    }

    pub(super) fn report_source_mocks(&self, report: &mut Value) {
        for (kind, _) in &self.children {
            if let RuntimeKind::SourceMock {
                connection,
                address,
                ..
            } = kind
            {
                report["sourceMocks"][connection.as_str()] = json!({
                    "configFile": self.input.plan.source_mocks[connection].config_file,
                    "origin": format!("http://{address}"),
                });
            }
        }
    }

    /// The absolute path of the runtime configuration the run wrote for each
    /// started product.
    pub(super) fn runtime_configs(&self) -> Value {
        json!(self.runtime_configs)
    }

    fn call_context(&self) -> Result<&session_run::PreviewCallContext> {
        self.call_context
            .as_ref()
            .context("missing Session call-context keys")
    }

    /// Starts every product in the plan. `docker` is the run's Docker
    /// connection when it has one, and is connected here when a sink needs it.
    pub(super) fn start(
        &mut self,
        mut database: Option<&mut Database>,
        docker: &mut Option<Docker>,
        issuer: Arc<Issuer>,
    ) -> Result<BTreeMap<String, String>> {
        if self.call_context.is_none() {
            self.call_context = Some(session_run::PreviewCallContext::unserved(self.root)?);
        }
        if let Some(preview) = &self.input.preview {
            self.function_connections = super::connections::start(
                self.root,
                &self.input,
                &preview.plan,
                self.preview_artifact.as_deref(),
                docker,
                &self.runtime,
                || self.ensure_active(),
            )?;
            self.ensure_active()?;
        }
        self.issuer = Some(issuer.clone());
        self.session_store = self.stage_session_store(database.as_deref_mut())?;
        let (ports, urls) = self.reserve_addresses(&issuer)?;
        let mut breg_package = None;
        // A BReg that feeds the run's Coordinator starts right before it, once
        // every slower product is up. It resumes kept deliveries as it starts,
        // and waits longer after each failed attempt, so an earlier start would
        // only delay them. It starts first because Coordinator resumes kept
        // workflows, whose calls BReg must answer.
        let feeds_coordinator = self
            .breg_event_triggers
            .as_ref()
            .is_some_and(super::bindings::BregEventTriggers::feeds);
        let mut waiting_breg = None;
        let input = self.input.clone();
        let identity_client = input
            .session_binary
            .as_ref()
            .map(|_| super::issuer::preview_identity_client(&input.run_id));
        for (entry, reservation) in input.plan.products.iter().zip(ports) {
            self.ensure_active()?;
            let product = entry.product;
            let project = self.product_project(entry);
            let url = &urls[entry.key()];
            let name = entry.resource_name();
            let bind = url.strip_prefix("http://").expect("local URL");
            let config = match product {
                Product::Breg => {
                    let activated = self.activate_breg(
                        database.as_deref_mut().context(NEEDS_DATABASE)?,
                        &issuer,
                        entry,
                        &project,
                        bind,
                    );
                    let (config, package) = explain_kept_hooks(activated)?;
                    if entry.id.is_none() {
                        breg_package = Some(package);
                    }
                    config
                }
                Product::Casework => self.activate_casework(
                    database.as_deref_mut().context(NEEDS_DATABASE)?,
                    &project,
                    bind,
                    breg_package.as_deref(),
                )?,
                Product::Evidence => self.activate_evidence(entry, &project, bind)?,
                Product::Messaging => self.activate_messaging(
                    database.as_deref_mut().context(NEEDS_DATABASE)?,
                    docker,
                    &project,
                    bind,
                )?,
                _ => self.activate_additional(entry, database.as_deref_mut(), &project, bind)?,
            };
            let binaries = &self.input.binaries[&product];
            if let Some(client) = &identity_client {
                ensure!(
                    !names_client(&authored_document(&config)?, client),
                    "{} declares the reserved preview identity client. Choose a different requester client.",
                    entry.key()
                );
            }
            let mut command =
                guard::Command::new(self.root, &format!("runtime-{name}"), &binaries.runtime)
                    .map_err(operational)?;
            if matches!(
                product,
                Product::Evidence | Product::Adapter | Product::Render
            ) {
                command.arg("serve");
            }
            command.arg("--runtime-config").arg(&config);
            self.runtime_configs.insert(entry.key().to_owned(), config);
            if product == Product::Adapter {
                command.arg("--project").arg(&project);
            }
            if matches!(
                product,
                Product::Casework | Product::Messaging | Product::Scheduling | Product::Documents
            ) {
                command.arg("serve");
            }
            if let Some(metrics) = self.messaging_metrics.take() {
                command.hand_over(metrics);
            }
            let kind = entry
                .id
                .as_ref()
                .map_or(RuntimeKind::Product(product), |id| RuntimeKind::Project {
                    id: id.as_str().to_owned(),
                    name,
                });
            let feeding = feeds_coordinator && entry.id.is_none();
            if feeding && product == Product::Breg {
                waiting_breg = Some((kind, command, reservation));
                continue;
            }
            let fed = feeding && product == Product::Coordinator;
            if fed {
                let (kind, command, reservation) = waiting_breg
                    .take()
                    .context("the BReg that feeds the Coordinator was not prepared")?;
                self.start_runtime(kind, command, reservation, "/ready")?;
            }
            self.start_runtime(kind, command, reservation, "/ready")?;
            if fed {
                if let Some(receiver) = &self.hook_receiver {
                    receiver.open();
                }
            }
        }
        Ok(urls)
    }

    fn start_runtime(
        &mut self,
        kind: RuntimeKind,
        mut command: guard::Command,
        reservation: ReservedListener,
        readiness_path: &str,
    ) -> Result<()> {
        let name = kind.name();
        let origin = format!("http://{}", reservation.local_addr()?);
        let log = open_log(self.root, &format!("{name}-runtime"))?;
        command.stdout(log.try_clone()?).stderr(log);
        // Released runtimes own their listeners, so the reservation stops
        // listening before the spawn. Where the port cannot stay claimed, see
        // `ports`, a competing process can take it in that gap; the runtime
        // then fails to bind and exits, which the readiness wait reports along
        // with the end of its log.
        command.hand_over(reservation);
        let child = command
            .spawn()
            .with_context(|| format!("cannot start {name}"))
            .map_err(operational)?;
        self.children.push((kind.clone(), child));
        self.record_processes()?;
        self.ready(kind, &origin, readiness_path, READINESS_WAIT)
    }

    /// Session's own database and sealing key, staged once when the run
    /// starts, so every Session process of the run reuses them. Returns how
    /// Session reaches that database, or nothing for a run without Session.
    fn stage_session_store(
        &self,
        database: Option<&mut Database>,
    ) -> Result<Option<DatabaseTransport>> {
        if self.input.session_binary.is_none() {
            return Ok(None);
        }
        let urls = database
            .context(NEEDS_DATABASE)?
            .provision(super::database::SESSION_LABEL, false, false)
            .map_err(operational)?;
        self.secret("session-runtime-url", urls.runtime.as_bytes())?;
        self.secret("session-migration-url", urls.migration.as_bytes())?;
        self.secret(session_run::SEALING_KEY, random_key_bytes()?.as_slice())?;
        Ok(Some(urls.transport))
    }

    /// For a journey that stages the store files itself instead of `start`.
    #[cfg(test)]
    pub(super) fn assume_staged_session_store(&mut self, transport: DatabaseTransport) {
        self.session_store = Some(transport);
    }

    fn singleton_urls(&self, urls: &BTreeMap<String, String>) -> BTreeMap<Product, String> {
        self.input
            .plan
            .products
            .iter()
            .filter(|entry| entry.id.is_none())
            .filter_map(|entry| {
                urls.get(entry.key())
                    .map(|url| (entry.product, url.clone()))
            })
            .collect()
    }

    pub(super) fn start_application(&mut self, launch: ApplicationLaunch) -> Result<String> {
        self.ensure_active()?;
        ensure!(
            launch.program.is_absolute() && launch.program.is_file(),
            "application program must be a built local file"
        );
        ensure!(
            launch.workdir.is_absolute() && launch.workdir.is_dir(),
            "application working directory is unavailable"
        );
        ensure!(
            valid_health_path(&launch.health_path),
            "application health path must be a local absolute path"
        );
        let reservation = launch
            .reservation
            .reserve()
            .context("cannot rebind application listener")?;
        let held = launch
            .held
            .into_iter()
            .map(LaunchListener::reserve)
            .collect::<std::io::Result<Vec<_>>>()
            .context("cannot rebind a private application listener")?;
        let origin = format!("http://{}", reservation.local_addr()?);
        let mut command = guard::Command::isolated(
            self.root,
            "runtime-application",
            &launch.program,
            &launch.workdir,
            &launch.environment,
        )?;
        command.args(&launch.arguments);
        let log = open_log(self.root, "application-runtime")?;
        command.stdout(log.try_clone()?).stderr(log);
        if let Some(listener) = launch.review_listener {
            command.stdout(Stdio::from(OwnedFd::from(listener)));
        }
        for listener in std::iter::once(reservation).chain(held) {
            command.hand_over(listener);
        }
        let child = command
            .spawn()
            .context("cannot start application")
            .map_err(operational)?;
        self.children.push((RuntimeKind::Application, child));
        self.record_processes()?;
        let (kind, origin) = if let Some(frontend) = launch.frontend {
            let address = frontend.listener.local_addr()?;
            let public_origin = format!("http://{address}");
            let kind = RuntimeKind::ApplicationUi;
            let mut command = guard::Command::isolated(
                self.root,
                "runtime-application-ui",
                &launch.program,
                &launch.workdir,
                &BTreeMap::new(),
            )?;
            let log = open_log(self.root, "application-ui-runtime")?;
            command
                .arg(frontend.helper)
                .args([
                    "forward-application",
                    &address.port().to_string(),
                    &origin,
                    frontend.url.as_str(),
                    &frontend.callback,
                    &launch.health_path,
                ])
                .stdout(log.try_clone()?)
                .stderr(log);
            command.hand_over(frontend.listener);
            let child = command
                .spawn()
                .context("cannot start application UI forwarder")
                .map_err(operational)?;
            self.children.push((kind.clone(), child));
            self.record_processes()?;
            (kind, public_origin)
        } else {
            (RuntimeKind::Application, origin)
        };
        self.ready(kind, &origin, &launch.health_path, READINESS_WAIT)?;
        Ok(origin)
    }

    pub(super) fn has_review_door(&self) -> bool {
        self.review_door.is_some()
    }

    fn prepare_preview_gateway(&mut self) -> Result<String> {
        self.reserve_function_host()?;
        let origin = if let Some(machine) = self
            .function_host
            .as_ref()
            .and_then(|host| host.coordinator_machine.as_ref())
        {
            machine.origin.clone()
        } else {
            let listener = session_run::reserve_listener()?;
            let origin = format!("http://{}", listener.local_addr()?);
            *self.preview_gateway.borrow_mut() = Some(listener);
            origin
        };
        self.call_context = Some(session_run::PreviewCallContext::prepare(
            self.root,
            self.input.public_origin.as_deref().unwrap_or(&origin),
        )?);
        Ok(origin)
    }

    pub(super) fn prepare_preview_browser(
        &mut self,
        listener: TcpListener,
        issuer: Arc<Issuer>,
    ) -> Result<BrowserServer> {
        self.issuer = Some(issuer.clone());
        let origin = self.prepare_preview_gateway()?;
        let build = &self
            .input
            .preview
            .as_ref()
            .context("missing preview build")?
            .plan;
        let (session_service_clients, keys) = prepare_session_service_clients(
            self.root,
            &self.input,
            build.page_service_authorities(),
        )?;
        self.session_service_keys = keys;
        let plan = &self.input.plan;
        let preview = plan.preview.as_ref().context("missing preview people")?;
        let products = build.session_products(plan);
        let actors = preview
            .browser_actors(plan)
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        let keys = products
            .iter()
            .map(|(_, entry)| entry.key().to_owned())
            .collect();
        if let Some(authored) = &build.authored_session {
            let modules = build.authored_session_modules(authored, plan)?;
            let people = actors
                .iter()
                .map(|alias| (alias.clone(), plan.people[alias].subject.clone()))
                .collect();
            let retained = self
                .input
                .project_state(self.root)
                .map(|state| state.join("esignet"));
            let selection = super::shared_sign_in::Selection::read()?;
            let esignet_run::PreparedExternalSignIns {
                lease,
                shared_identity,
                secret_references,
                provider_bindings,
                providers,
                exchanges,
                native_clients,
                facts,
                ..
            } = esignet_run::prepare_external_sign_ins(
                selection.as_ref(),
                &authored.file,
                &authored.digest,
                self.root,
                retained.as_deref(),
                &origin,
                &people,
                &modules.audiences,
            )?;
            let providers = providers
                .into_iter()
                .map(|provider| {
                    BrowserServer::start_esignet(
                        provider.listener,
                        self.input.clone(),
                        provider.issuer,
                        provider.client,
                        actors.clone(),
                        provider.offer,
                    )
                    .with_context(|| {
                        format!("cannot start the eSignet stand-in for {}", provider.kind)
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let mut caller_actors = Vec::new();
            let mut sign_in_subjects = super::journey::SignInSubjects::new();
            let mut product_exchanges: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> =
                BTreeMap::new();
            for exchange in &exchanges {
                caller_actors.extend(exchange.subjects.iter().map(|(subject, alias)| {
                    json!([exchange.kind, exchange.provider_issuer, subject, alias])
                }));
                sign_in_subjects.insert(
                    exchange.kind.clone(),
                    exchange
                        .subjects
                        .iter()
                        .map(|(subject, alias)| (alias.clone(), subject.clone()))
                        .collect(),
                );
                for product_key in exchange.product_scopes.keys() {
                    product_exchanges
                        .entry(product_key.clone())
                        .or_default()
                        .entry(exchange.client_id.clone())
                        .or_default()
                        .insert(exchange.provider_issuer.clone());
                }
            }
            let clients =
                native_clients
                    .into_iter()
                    .map(|native| {
                        for kind in native.kinds {
                            caller_actors.extend(people.iter().map(|(alias, subject)| {
                                json!([kind, plan.issuer, subject, alias])
                            }));
                        }
                        native.client
                    })
                    .collect();
            let browser = BrowserServer::start_preview_with_clients_and_esignet_exchanges(
                listener,
                self.input.clone(),
                issuer,
                clients,
                actors,
                keys,
                exchanges,
                session_service_clients,
            )?;
            self.external_preview_session = Some(ExternalPreviewSession {
                lease,
                shared_identity,
                providers,
                provider_bindings,
                product_exchanges,
                secret_references,
                routes: modules.routes,
                service_only_module_ids: modules.service_only_module_ids,
                facts,
                caller_actors,
                sign_in_subjects,
            });
            return Ok(browser);
        }
        let secret = random_secret()?;
        write_private(
            &self.root.join(session_run::CLIENT_SECRET),
            secret.as_bytes(),
        )?;
        let client = BrowserClient::for_callback(
            session_run::CLIENT.to_owned(),
            secret,
            self.input.public_origin.as_deref().unwrap_or(&origin),
            session_run::CALLBACK_PATH,
        );
        BrowserServer::start_preview(
            listener,
            self.input.clone(),
            issuer,
            client,
            actors,
            keys,
            session_service_clients,
        )
    }

    pub(super) fn shared_identity(&self) -> Option<&str> {
        self.external_preview_session
            .as_ref()?
            .shared_identity
            .as_deref()
    }

    pub(super) fn activate_preview_identity(&self, expires_at: u64) -> Result<()> {
        if let Some(session) = &self.external_preview_session {
            for provider in &session.providers {
                provider.activate(expires_at);
            }
            if let Some(lease) = &session.lease {
                lease.activate(expires_at)?;
            }
        }
        Ok(())
    }

    pub(super) fn preview_identity_alive(&self) -> bool {
        self.external_preview_session
            .as_ref()
            .is_none_or(|session| {
                session.providers.iter().all(BrowserServer::alive)
                    && session
                        .lease
                        .as_ref()
                        .is_none_or(super::shared_sign_in::Lease::alive)
            })
    }

    pub(super) fn stop_preview_identity(&mut self) {
        self.external_preview_session.take();
    }

    pub(super) fn preview_identity_report(&self, page_url: &str) -> Result<Option<Value>> {
        let Some(session) = &self.external_preview_session else {
            return Ok(None);
        };
        let path = self
            .runtime_configs
            .get("session")
            .context("missing Registry Session runtime")?;
        let bytes = super::read_private(path)?.context("missing Registry Session runtime file")?;
        let document: Value = serde_json::from_slice(&bytes)?;
        let preview = url::Url::parse(page_url)?;
        let mut origin = preview.clone();
        origin.set_path(session_run::SIGN_IN_PATH);
        let private_source_relay = self.has_review_door();
        let sign_ins = session
            .facts
            .iter()
            .map(|fact| {
                let return_path = sign_in_return_path(
                    &document,
                    preview.path(),
                    &fact.kind,
                    private_source_relay,
                );
                let address = return_path.map(|path| {
                    let mut address = origin.clone();
                    address.query_pairs_mut().append_pair("return", &path);
                    address.to_string()
                });
                json!({"kind": fact.kind, "replaces": fact.replaced_provider_id, "signIn": address})
            })
            .collect::<Vec<_>>();
        Ok(Some(json!(sign_ins)))
    }

    fn start_session(&mut self, launch: PreparedSession) -> Result<()> {
        self.ensure_active()?;
        let public = launch
            .public
            .reserve()
            .context("cannot rebind Session public listener")?;
        let check = launch
            .check
            .reserve()
            .context("cannot rebind Session check listener")?;
        let pass = launch
            .pass
            .map(LaunchListener::reserve)
            .transpose()
            .context("cannot rebind Session pass listener")?;
        let webhook = launch
            .webhook
            .map(LaunchListener::reserve)
            .transpose()
            .context("cannot rebind Session webhook listener")?;
        let review = launch
            .review
            .map(LaunchListener::reserve)
            .transpose()
            .context("cannot rebind Session review listener")?;
        let origin = format!("http://{}", check.local_addr()?);
        self.journey_session = launch.journey.map(|journey| (origin.clone(), journey));
        let binary = self
            .input
            .session_binary
            .as_ref()
            .context("missing Registry Session binary")?;
        let mut command =
            guard::Command::new(self.root, "runtime-session", binary).map_err(operational)?;
        let log = open_log(self.root, "session-runtime")?;
        command
            .args(["--posture", "development", "--runtime-config"])
            .arg(&launch.config)
            .stdout(log.try_clone()?)
            .stderr(log);
        for listener in [Some(public), Some(check), pass, webhook, review]
            .into_iter()
            .flatten()
        {
            command.hand_over(listener);
        }
        let child = command
            .spawn()
            .context("cannot start Registry Session")
            .map_err(operational)?;
        self.children.push((RuntimeKind::Session, child));
        self.runtime_configs
            .insert("session".to_owned(), launch.config);
        self.record_processes()?;
        self.ready(RuntimeKind::Session, &origin, "/readyz", READINESS_WAIT)
    }

    pub(super) fn start_session_preview(
        &mut self,
        prepared: PreparedApplication,
        urls: &BTreeMap<String, String>,
    ) -> Result<RunningPreview> {
        let session = prepared
            .session
            .context("missing prepared Registry Session")?;
        let saved = LiveSessionPreview {
            application: prepared.launch.rebind()?,
            session: session.rebind(),
            urls: urls.clone(),
        };
        let origin = self.launch_session_preview(session, prepared.launch)?;
        self.live_session_preview = Some(saved);
        Ok(RunningPreview { origin })
    }

    fn launch_session_preview(
        &mut self,
        session: PreparedSession,
        mut application: ApplicationLaunch,
    ) -> Result<String> {
        // Keep the application origin reserved while Session becomes ready.
        application
            .reservation
            .hold()
            .context("cannot rebind application listener")?;
        self.start_session(session)?;
        self.start_application(application)
    }

    fn stop_session_preview(&mut self) -> Result<()> {
        for selected in [RuntimeKind::Application, RuntimeKind::Session] {
            if let Some(index) = self.children.iter().position(|(kind, _)| *kind == selected) {
                self.children[index].1.stop().with_context(|| {
                    format!("cannot stop {} for preview restart", selected.name())
                })?;
                self.children.remove(index);
                self.record_processes()?;
            }
        }
        Ok(())
    }

    pub(super) fn replace_session_preview(
        &mut self,
        update: SessionPreviewUpdate<'_>,
        browser: &BrowserServer,
        deadline: Instant,
    ) -> Result<Option<PathBuf>> {
        let startup_deadline = std::mem::replace(&mut self.deadline, deadline);
        let result = self.replace_session_preview_until_deadline(update, browser);
        self.deadline = startup_deadline;
        result
    }

    fn replace_session_preview_until_deadline(
        &mut self,
        update: SessionPreviewUpdate<'_>,
        browser: &BrowserServer,
    ) -> Result<Option<PathBuf>> {
        let previous = self
            .live_session_preview
            .take()
            .context("missing active Session preview")?;
        let replacement = ReplacementPreview {
            generation: update.generation,
            build: update.build,
            secrets: update.secrets,
            previous: &previous,
        };
        let had_function_host = self.function_host.is_some();
        let prepared = match self.stage_session_preview(update.directory, &replacement) {
            Ok(prepared) => prepared,
            Err(error) => {
                eprintln!("Registry Session preview validation failed: {error:#}");
                if !had_function_host {
                    self.function_host = None;
                }
                self.live_session_preview = Some(previous);
                return Ok(None);
            }
        };
        self.stop_session_preview()?;
        browser.clear_preview_sign_ins()?;
        if let Err(error) = self.start_session_preview(prepared, &previous.urls) {
            eprintln!("Registry Session preview replacement failed: {error:#}");
            self.stop_session_preview()?;
            browser.clear_preview_sign_ins()?;
            let mut application = previous.application.rebind()?;
            application.environment.insert(
                "RSTACK_PREVIEW_BOOT_GENERATION".to_owned(),
                update.active_generation.to_string(),
            );
            self.launch_session_preview(previous.session.rebind(), application)
                .context("cannot restore the previous Registry Session preview")?;
            if !had_function_host {
                self.function_host = None;
            }
            self.live_session_preview = Some(previous);
            return Ok(None);
        }
        self.runtime_configs
            .get("session")
            .cloned()
            .map(Some)
            .context("missing activated Session runtime")
    }

    fn stage_session_preview(
        &mut self,
        artifact: &Path,
        replacement: &ReplacementPreview<'_>,
    ) -> Result<PreparedApplication> {
        self.reserve_preview_function_host(replacement.build.serves_functions())?;
        let issuer = self.issuer.as_ref().context("missing preview issuer")?;
        let expires_at = clock()?
            + self
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs();
        let authorization = self.preview_authorization(issuer, expires_at)?;
        let prepared = self.prepare_application_for(
            &replacement.previous.urls,
            Some((artifact, &authorization)),
            Some(replacement),
        )?;
        let session = prepared
            .session
            .as_ref()
            .context("missing prepared Registry Session")?;
        let read = |file: &Path| super::read_json::<Value>(file, super::MAXIMUM_RUN_REPORT_BYTES);
        let previous = read(&replacement.previous.session.config)?;
        let candidate = read(&session.config)?;
        let steady_policy = |mut document: Value| {
            let object = document
                .as_object_mut()
                .expect("generated Session runtime is an object");
            for name in ["functions", "passCheckListener", "gateway"] {
                object.remove(name);
            }
            if self.external_preview_session.is_none() {
                object.remove("rateLimits");
                if let Some(modules) = object.get_mut("modules").and_then(Value::as_array_mut) {
                    modules.retain(|module| {
                        module["signIns"]
                            .as_array()
                            .is_none_or(|kinds| !kinds.is_empty())
                    });
                }
            }
            document
        };
        ensure!(
            steady_policy(previous) == steady_policy(candidate),
            "the edit changes the running Session sign-in or product policy"
        );
        let name = format!("session-check-generation-{}", replacement.generation);
        let binary = self
            .input
            .session_binary
            .as_ref()
            .context("missing Registry Session binary")?;
        let mut command = guard::Command::new(self.root, &name, binary)?;
        let log = open_log(self.root, &name)?;
        command
            .args(["--posture", "development", "--runtime-config"])
            .arg(&session.config)
            .arg("check")
            .stdout(log.try_clone()?)
            .stderr(log);
        let mut child = command
            .spawn()
            .context("cannot check staged Registry Session")?;
        let status = wait_for_guarded_tool(&mut child, || self.ensure_active())?;
        ensure!(
            status.success(),
            "Registry Session refused the staged runtime file; inspect the owner-only {name} log"
        );
        Ok(prepared)
    }

    pub(super) fn start_dev_ui(
        &mut self,
        ui: &registry_platform_config::service_compiler::UiReference,
    ) -> Result<()> {
        let Some(dev) = &ui.dev else {
            return Ok(());
        };
        let url = dev.loopback_url().context("invalid captured ui.dev.url")?;
        let port = url
            .port_or_known_default()
            .context("missing ui.dev.url port")?;
        // Pin localhost to numeric loopback. Hold each address until launch,
        // so an already running server cannot satisfy this run's probe.
        let hosts: Vec<IpAddr> = match url.host().expect("checked loopback host") {
            url::Host::Domain(_) => vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()],
            url::Host::Ipv4(address) => vec![address.into()],
            url::Host::Ipv6(address) => vec![address.into()],
        };
        let listeners = hosts.iter().map(|host| TcpListener::bind((*host, port))).collect::<std::io::Result<Vec<_>>>()
            .context("cannot reserve ui.dev.url; stop the server using its port or choose another port in service.yaml")
            .map_err(operational)?;
        let targets = hosts
            .into_iter()
            .map(|host| {
                let mut target = url.clone();
                target.set_ip_host(host).expect("loopback IP");
                target
            })
            .collect::<Vec<_>>();
        let kind = RuntimeKind::DevUi;
        let mut command = self.ui_command("ui-dev-runtime", &ui.project, &dev.command)?;
        drop(listeners);
        let child = command
            .spawn()
            .context(
                "cannot start ui.dev.command; check the executable and arguments in service.yaml",
            )
            .map_err(operational)?;
        self.children.push((kind.clone(), child));
        self.record_processes()?;
        let deadline = Instant::now() + READINESS_WAIT;
        loop {
            self.ensure_active()?;
            self.ensure_alive(&kind)?;
            for target in &targets {
                let ready = self
                    .runtime
                    .block_on(async { self.http.get(target.clone()).send().await })
                    .is_ok_and(|response| {
                        response.status().is_success() || response.status().is_redirection()
                    });
                self.ensure_alive(&kind)?;
                if ready {
                    self.dev_ui_url = Some(target.clone());
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                return Err(operational(anyhow::anyhow!(
                    "ui.dev.url did not become ready; check the server's listen address, port and path in service.yaml{}",
                    self.runtime_log_tail(&kind)
                )));
            }
            thread::sleep(POLL);
        }
    }

    fn ui_command(
        &self,
        name: &str,
        directory: &Path,
        arguments: &[String],
    ) -> Result<guard::Command> {
        ensure!(
            directory.canonicalize()? == directory,
            "ui.project must be a directory without symbolic links"
        );
        let environment = ["PATH", "HOME"]
            .into_iter()
            .filter_map(|name| {
                std::env::var(name)
                    .ok()
                    .map(|value| (name.to_owned(), value))
            })
            .collect();
        let (program, arguments) = arguments
            .split_first()
            .context("missing UI command executable")?;
        let mut command =
            guard::Command::isolated(self.root, name, Path::new(program), directory, &environment)?;
        let log = open_log(self.root, name)?;
        command.args(arguments).stdout(log.try_clone()?).stderr(log);
        Ok(command)
    }

    pub(super) fn build_preview(&mut self, root: &Path, export: bool) -> Result<()> {
        let preview = self
            .input
            .preview
            .as_ref()
            .context("missing preview build")?;
        if self.dev_ui_url.is_none() {
            if preview.plan.ui.build.is_some() {
                self.build_declared_ui(&preview.plan.ui, None)?;
            } else {
                ensure!(preview.plan.ui.project.join("src/page.ts").is_file()
                    && preview.plan.ui.project.join("public").is_dir(),
                    "The built preview needs ui.build or the built-in src/page.ts and public/ in ui.project");
            }
        }
        self.build_preview_into(&preview.plan, root, None, export, None, false)?;
        if !export {
            self.preview_artifact = Some(root.to_path_buf());
        }
        Ok(())
    }

    pub(super) fn build_declared_ui(
        &self,
        ui: &registry_platform_config::service_compiler::UiReference,
        generation: Option<(u64, Instant)>,
    ) -> Result<()> {
        let arguments = ui.build.as_ref().context("missing ui.build command")?;
        for path in ui.output.ancestors().take_while(|path| *path != ui.project) {
            match fs::symlink_metadata(path) {
                Ok(metadata) => ensure!(
                    metadata.is_dir(),
                    "ui.output must name a directory inside ui.project without symbolic links"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("cannot inspect ui.output"),
            }
        }
        let name = generation.map_or_else(
            || "ui-build".to_owned(),
            |(number, _)| format!("ui-build-generation-{number}"),
        );
        let mut command = self.ui_command(&name, &ui.project, arguments)?;
        let mut child = command
            .spawn()
            .context("cannot start ui.build; check the executable and arguments in service.yaml")
            .map_err(operational)?;
        let deadline = Instant::now() + Duration::from_secs(120);
        let status = wait_for_guarded_tool(&mut child, || {
            if let Some((_, run_deadline)) = generation {
                ensure!(
                    !stopping(self.root, self.terminate),
                    "development run was stopped"
                );
                ensure!(Instant::now() < run_deadline, "development run expired");
            } else {
                self.ensure_active()?;
            }
            ensure!(
                Instant::now() < deadline,
                "ui.build timed out{}",
                failure_detail(&log_path(self.root, &name))
            );
            Ok(())
        })?;
        ensure!(
            status.success(),
            "ui.build failed; check the command in service.yaml{}",
            failure_detail(&log_path(self.root, &name))
        );
        Ok(())
    }

    pub(super) fn build_generation(
        &self,
        plan: &super::preview::BuildPlan,
        directory: &Path,
        generation: u64,
        run_deadline: Instant,
        live_declaration: Option<u64>,
        replace_session: bool,
    ) -> Result<()> {
        self.build_preview_into(
            plan,
            directory,
            Some((generation, run_deadline)),
            false,
            live_declaration,
            replace_session,
        )
    }

    pub(super) fn generation_log(&self, generation: u64) -> PathBuf {
        log_path(
            self.root,
            &format!("application-preview-generation-{generation}"),
        )
    }

    fn build_preview_into(
        &self,
        plan: &super::preview::BuildPlan,
        directory: &Path,
        generation: Option<(u64, Instant)>,
        export: bool,
        live_declaration: Option<u64>,
        replace_session: bool,
    ) -> Result<()> {
        let preview = self
            .input
            .preview
            .as_ref()
            .context("missing preview build")?;
        let node = self
            .input
            .application_node
            .as_ref()
            .context("missing preview Node executable")?;
        let name = generation.map_or_else(
            || "application-preview-build".to_owned(),
            |(number, _)| format!("application-preview-generation-{number}"),
        );
        let source = self.root.join(format!("{name}-plan.json"));
        let mut build = serde_json::to_value(plan)?;
        build["sourceProject"] = json!(self
            .preview_project
            .as_ref()
            .context("missing captured BReg source")?);
        if !self.preview_projects.is_empty() {
            build["sourceProjects"] = json!(self.preview_projects);
        }
        if let Some(generation) = live_declaration {
            build["useLiveDeclaration"] = json!(true);
            build["liveDeclarationGeneration"] = json!(generation);
        }
        if export {
            let bytes = plan::read(
                &plan.file,
                registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64,
            )?;
            ensure!(
                registry_platform_config::service_compiler::declaration_digest(&bytes)
                    == plan.declaration_digest,
                "The service declaration changed after it was checked. Start again."
            );
            build["exportDeclarationDigest"] = json!(plan.deployment_declaration_digest);
        }
        write_private(&source, &serde_json::to_vec(&build)?)?;
        let verb = match (
            generation.is_some() && !replace_session,
            self.dev_ui_url.is_some(),
        ) {
            (true, true) => "build-functions",
            (true, false) => "build-generation",
            (false, true) => "build-dev-ui",
            (false, false) => "build",
        };
        let mut command = self.application_tool_command(
            &name,
            node,
            &self.input.project,
            &preview.helper,
            &[verb.as_ref(), source.as_os_str(), directory.as_os_str()],
            Some(&self.input.binaries[&Product::Breg].tool),
        )?;
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut child = command
            .spawn()
            .context("cannot start preview builder")
            .map_err(operational)?;
        let status = wait_for_guarded_tool(&mut child, || {
            let Some((_, run_deadline)) = generation else {
                return self.ensure_active();
            };
            ensure!(
                !stopping(self.root, self.terminate),
                "development run was stopped"
            );
            ensure!(
                Instant::now() < deadline.min(run_deadline),
                "preview rebuild exceeded its deadline"
            );
            Ok(())
        })?;
        ensure!(
            status.success(),
            "{name} refused the declared application; inspect the owner-only run log"
        );
        Ok(())
    }

    pub(super) fn prepare_application(
        &self,
        urls: &BTreeMap<String, String>,
        preview_artifact: Option<(&Path, &super::preview::PreviewAuthorization)>,
    ) -> Result<PreparedApplication> {
        self.prepare_application_for(urls, preview_artifact, None)
    }

    fn prepare_application_for(
        &self,
        urls: &BTreeMap<String, String>,
        preview_artifact: Option<(&Path, &super::preview::PreviewAuthorization)>,
        replacement: Option<&ReplacementPreview<'_>>,
    ) -> Result<PreparedApplication> {
        self.ensure_active()?;
        let preview = self.input.preview.as_ref();
        let generated;
        let (root, plan) = match preview_artifact {
            Some((root, _)) => {
                generated = super::preview::application_plan();
                (root, &generated)
            }
            None => (
                self.input
                    .application_root
                    .as_deref()
                    .context("built application root is missing")?,
                self.input
                    .plan
                    .application
                    .as_ref()
                    .context("application is not declared")?,
            ),
        };
        let node = self
            .input
            .application_node
            .as_ref()
            .context("application Node executable is missing")?;
        let entry = application_file(root, &plan.entry)?;
        let prepare = application_file(root, &plan.prepare)?;
        let checker = application_file(root, &plan.checker)?;
        let deployment = application_file(&self.input.project, &plan.deployment)?;
        let reservation = match replacement {
            Some(replacement) => replacement.previous.application.reservation.deferred(),
            None => LaunchListener::held(
                self.function_host
                    .as_ref()
                    .and_then(|host| host.coordinator_machine.as_ref())
                    .and_then(|machine| machine.gateway.borrow_mut().take())
                    .or_else(|| self.preview_gateway.borrow_mut().take())
                    .map_or_else(|| ReservedListener::bind((Ipv4Addr::LOCALHOST, 0)), Ok)
                    .context("reserve application loopback listener")
                    .map_err(operational)?,
            )?,
        };
        let frontend = if let Some(url) = self
            .dev_ui_url
            .as_ref()
            .filter(|_| preview_artifact.is_none())
        {
            Some(ApplicationFrontend {
                listener: ReservedListener::bind((Ipv4Addr::LOCALHOST, 0))
                    .context("reserve application public loopback listener")
                    .map_err(operational)?,
                helper: super::preview::helper(&self.input.project)?,
                url: url.clone(),
                callback: plan.callback_path.clone(),
            })
        } else {
            None
        };
        let address = reservation.address;
        let public_address = frontend
            .as_ref()
            .map(|frontend| frontend.listener.local_addr())
            .transpose()?
            .unwrap_or(address);
        let origin = format!("http://{public_address}");
        let mut review_listener = None;
        let mut held = Vec::new();
        let mut session = None;
        let suffix = replacement.map_or_else(String::new, |stage| format!("-{}", stage.generation));
        let mut serves_functions = false;
        let (run, client) = if let Some((_, authorization)) = preview_artifact {
            // Every browser preview signs its people in through Registry Session.
            ensure!(
                self.input.session_binary.is_some(),
                "A browser preview needs Registry Session."
            );
            let build = replacement
                .map(|stage| stage.build)
                .or_else(|| preview.map(|preview| &preview.plan))
                .context("missing captured preview build")?;
            serves_functions = build.serves_functions();
            ensure!(
                bounded_version(node, Some(&prepare))? == super::preview::VERSION,
                "The built preview helper version does not match this Stack version."
            );
            let primary = self.input.plan.product(Product::Breg);
            let mut run_preview = json!({
                "productId": build.product.id,
                "profile": build.product.profile,
                "declarationDigest": build.declaration_digest,
            });
            if let Some(url) = &self.dev_ui_url {
                run_preview["devUiUrl"] = json!(url.as_str());
            }
            self.add_preview_function_host(&mut run_preview, build)?;
            if let Some(door) = &self.review_door {
                ensure!(
                    self.input.session_binary.is_some(),
                    "A current-source Casework preview needs Registry Session."
                );
                review_listener = Some(door.listener.try_clone()?);
            }
            if build.serves_functions() {
                run_preview["bundleDigest"] = json!(super::preview_export::bundle_digest(root)?);
            }
            if !build.machine_callers.is_empty() {
                let issuer = self.issuer.as_ref().context("missing preview issuer")?;
                run_preview["machine"] = json!({
                    "issuer": self.input.plan.issuer,
                    "audience": build.functions_audience(),
                    "jwk": issuer.public_key(),
                    "functions": build.machine_callers,
                });
            }
            if !authorization.services.is_empty() {
                let mut credentials = serde_json::Map::new();
                for (role, files) in &authorization.services {
                    let person = &self.input.plan.function_identities[role];
                    let mut products = serde_json::Map::new();
                    for (reference, file) in files {
                        let id = LocalId::new(reference.as_str())?;
                        let entry = build
                            .product_for_reference(&id, &self.input.plan)
                            .context("missing preview service product")?;
                        let grant = person
                            .grant_for(entry)
                            .context("missing preview service grant")?;
                        let profile = if matches!(
                            entry.product,
                            Product::Coordinator
                                | Product::Evidence
                                | Product::Adapter
                                | Product::Render
                        ) {
                            None
                        } else {
                            Some(&grant.profile)
                        };
                        products.insert(reference.clone(), json!({
                            "origin": urls[entry.key()], "kind": entry.product.name(), "profile": profile, "authorizationFile": file,
                        }));
                    }
                    credentials.insert(role.clone(), Value::Object(products));
                }
                run_preview["functionServiceCredentials"] = Value::Object(credentials);
            }
            let secrets = replacement.map_or_else(
                || {
                    self.input
                        .plan
                        .preview
                        .as_ref()
                        .and_then(|preview| preview.secrets.as_ref())
                },
                |stage| stage.secrets,
            );
            self.add_preview_function_secrets(&mut run_preview, build, secrets, &suffix)?;
            if !self.function_connections.is_empty() {
                run_preview["functionConnections"] =
                    serde_json::to_value(&self.function_connections)?;
            }
            let (prepared, config, function_door) =
                self.prepare_preview_session(build, &origin, urls, replacement)?;
            held.extend(function_door);
            session = Some(prepared);
            run_preview["session"] = config;
            (
                json!({
                    "schema": plan.config_schema,
                    "origin": origin,
                    "port": address.port(),
                    "runId": self.input.run_id,
                    "insecureLocal": true,
                    "breg": {
                        "baseUrl": urls[primary.key()],
                        "audience": primary.audience,
                    },
                    "preview": run_preview,
                }),
                None,
            )
        } else {
            let secret = random_secret()?;
            let client_secret_file = self.root.join("application-client-secret");
            write_private(&client_secret_file, secret.as_bytes())?;
            let recovery_file = if urls.contains_key(Product::Casework.name()) {
                let recovery_key = random_secret()?;
                let recovery_file = self.root.join("application-recovery-key");
                write_private(&recovery_file, recovery_key.as_bytes())?;
                Some(recovery_file)
            } else {
                None
            };
            (
                application_run_input(
                    &self.input,
                    &self.singleton_urls(urls),
                    &origin,
                    address.port(),
                    &client_secret_file,
                    recovery_file.as_deref(),
                ),
                Some(BrowserClient::for_callback(
                    plan.client.clone(),
                    secret,
                    &origin,
                    &plan.callback_path,
                )),
            )
        };
        let run_file = self.root.join(format!("application-run{suffix}.json"));
        let config_file = self.root.join(format!("application-host{suffix}.json"));
        write_private(&run_file, &serde_json::to_vec(&run)?)?;
        self.application_tool(
            "application-prepare",
            node,
            root,
            &prepare,
            &[
                "--deployment".as_ref(),
                deployment.as_os_str(),
                "--run".as_ref(),
                run_file.as_os_str(),
                "--out".as_ref(),
                config_file.as_os_str(),
            ],
            None,
        )?;
        let metadata = fs::symlink_metadata(&config_file)
            .context("application configuration was not written")?;
        ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() <= 1024 * 1024,
            "application configuration must be a bounded regular file"
        );
        self.application_tool(
            "application-check",
            node,
            root,
            &checker,
            &[config_file.as_os_str()],
            None,
        )?;
        let mut environment = BTreeMap::new();
        environment.insert(
            plan.config_environment.clone(),
            config_file.to_string_lossy().into_owned(),
        );
        if preview_artifact.is_some() {
            if self.input.no_watch {
                environment.insert("RSTACK_PREVIEW_NO_WATCH".to_owned(), "1".to_owned());
            }
            if self.input.strict {
                environment.insert("RSTACK_PREVIEW_REQUIRE_SANDBOX".to_owned(), "1".to_owned());
            }
        }
        if review_listener.is_some() {
            environment.insert(guard::REVIEW_LISTENER_ENV.to_owned(), "0".to_owned());
        }
        let mut held = held
            .into_iter()
            .map(LaunchListener::held)
            .collect::<Result<Vec<_>>>()?;
        if serves_functions {
            let host = self
                .function_host
                .as_ref()
                .context("missing preview function host")?;
            held.push(match host.listener.borrow_mut().take() {
                Some(listener) => LaunchListener::held(listener)?,
                None => LaunchListener {
                    address: SocketAddr::from((Ipv4Addr::LOCALHOST, host.port)),
                    claim: host.claim.clone(),
                    reservation: None,
                },
            });
        }
        Ok(PreparedApplication {
            launch: ApplicationLaunch {
                program: node.clone(),
                arguments: vec![entry.into_os_string()],
                workdir: root.to_owned(),
                environment,
                reservation,
                review_listener,
                held,
                health_path: plan.health_path.clone(),
                frontend,
            },
            client,
            session,
        })
    }

    fn prepare_preview_session(
        &self,
        build: &super::preview::BuildPlan,
        origin: &str,
        urls: &BTreeMap<String, String>,
        replacement: Option<&ReplacementPreview<'_>>,
    ) -> Result<(PreparedSession, Value, Option<ReservedListener>)> {
        let preview = self
            .input
            .plan
            .preview
            .as_ref()
            .context("missing preview")?;
        let primary = self.input.plan.product(Product::Breg);
        let actors: Vec<_> = preview.browser_actors(&self.input.plan).collect();
        ensure!(
            !actors.is_empty(),
            "the preview has no people eligible for browser sign-in"
        );
        let mut products = serde_json::Map::new();
        let mut scopes = BTreeSet::new();
        for (id, entry) in build.session_products(&self.input.plan) {
            let mut profiles = BTreeMap::new();
            for actor in &actors {
                let grant = self.input.plan.people[*actor].grant_for(entry);
                let profile =
                    grant.and_then(|grant| preview_profile(entry.product, &grant.profile));
                profiles.insert(*actor, profile);
            }
            scopes.extend(
                actors
                    .iter()
                    .filter_map(|actor| self.input.plan.people[*actor].grant_for(entry))
                    .flat_map(|grant| &grant.scopes)
                    .filter(|scope| scope.as_str() != "openid")
                    .cloned(),
            );
            products.insert(
                id.as_str().to_owned(),
                json!({
                    "origin": urls.get(entry.key()).context("missing preview product origin")?,
                    "actorProfiles": profiles
                }),
            );
        }
        let scopes: Vec<_> = scopes.into_iter().collect();
        if replacement.is_none() {
            write_private(
                &self.root.join(session_run::AUDIT_KEY),
                random_secret()?.as_bytes(),
            )?;
        }
        let previous = replacement.map(|stage| &stage.previous.session);
        let reserve = |previous: Option<&LaunchListener>| match previous {
            Some(previous) => Ok(previous.deferred()),
            None => LaunchListener::held(session_run::reserve_listener()?),
        };
        let public = reserve(previous.map(|session| &session.public))?;
        let check = reserve(previous.map(|session| &session.check))?;
        let keys = build.active_session_service_keys(&self.session_service_keys)?;
        let functions = build.session_functions(&self.input.plan, &keys)?;
        let pass = functions
            .as_ref()
            .map(|_| reserve(previous.and_then(|session| session.pass.as_ref())))
            .transpose()?;
        let webhook = functions
            .as_ref()
            .filter(|functions| {
                functions
                    .entries
                    .iter()
                    .any(|function| function.callers.webhook.is_some())
            })
            .map(|_| reserve(previous.and_then(|session| session.webhook.as_ref())))
            .transpose()?;
        let function_door = functions
            .as_ref()
            .and(self.review_door.as_ref())
            .map(|_| session_run::reserve_listener())
            .transpose()?;
        let review = self
            .review_door
            .as_ref()
            .map(|_| reserve(previous.and_then(|session| session.review.as_ref())))
            .transpose()?;
        let modules = build.session_modules(&self.input.plan)?;
        let casework_module = person_casework_module(&modules).map(str::to_owned);
        let mut journey = casework_module.as_ref().map(|module| {
            Ok(esignet_preview::JourneyBinding {
                issuer_origin: self.input.plan.issuer.clone(),
                sign_in_return: "/".to_owned(),
                casework_prefix: format!("/registry/{module}/"),
                casework_rewrite: Some("/".to_owned()),
                external: false,
            })
        });
        let source = self
            .review_door
            .as_ref()
            .map(|door| session_run::SessionReview {
                check: review.as_ref().expect("review check reservation").address,
                relay: door.listener.local_addr().expect("review relay address"),
                source_module: build.product.id.as_str(),
                source_audience: &primary.audience,
                profile: &door.profile,
            });
        let function_gateway = function_door.as_ref().map(|door| {
            let host = self
                .function_host
                .as_ref()
                .expect("Session functions have a reserved function host");
            session_run::SessionFunctionGateway {
                door: door.local_addr().expect("function door address"),
                host: SocketAddr::from((Ipv4Addr::LOCALHOST, host.port)),
            }
        });
        let call_context = self.call_context()?;
        ensure!(
            call_context.origin == self.input.public_origin.as_deref().unwrap_or(origin),
            "Session preview origin changed after call-context preparation"
        );
        let settings = SessionRuntime {
            run_id: &self.input.run_id,
            call_context,
            issuer: &self.input.plan.issuer,
            public: public.address,
            check: check.address,
            pass: pass.as_ref().map(|listener| listener.address),
            webhook: webhook.as_ref().map(|listener| listener.address),
            store: self.session_store.context("missing Session store")?,
            person_audience: &primary.audience,
            modules: &modules,
            scopes: &scopes,
            functions: functions.as_ref(),
            review: source,
            function_gateway,
        };
        let config = self.root.join(replacement.map_or_else(
            || session_run::RUNTIME_FILE.to_owned(),
            |stage| format!("session-runtime-{}.yaml", stage.generation),
        ));
        let mut document = settings.document(self.root);
        let mut run_config = json!({
            "publicOrigin": format!("http://{}", settings.public),
            "checkOrigin": format!("http://{}", settings.check),
            "actorProfiles": products[build.product.id.as_str()]["actorProfiles"],
            "products": products,
        });
        if let Some(origin) = &self.input.public_origin {
            run_config["browserOrigin"] = json!(origin);
            run_config["issuerUpstream"] = json!(self.input.plan.issuer);
        }
        if let Some(pass) = settings.pass {
            run_config["passCheckOrigin"] = json!(format!("http://{pass}"));
        }
        if let Some(webhook) = settings.webhook {
            run_config["webhookCheckOrigin"] = json!(format!("http://{webhook}"));
        }
        let mut service_products = serde_json::Map::new();
        for (role, references) in &keys {
            let identity = self
                .input
                .plan
                .function_identities
                .get(role.as_str())
                .context("missing preview service identity")?;
            for reference in references.keys() {
                let (runtime, entry) = build
                    .product_binding(reference, &self.input.plan)
                    .context("missing preview service product")?;
                let origin = urls
                    .get(entry.key())
                    .context("missing preview service origin")?;
                let grant = identity
                    .grant_for(entry)
                    .context("missing preview service grant")?;
                let target = service_products
                    .entry(reference.as_str())
                    .or_insert_with(|| {
                        json!({
                            "runtimeId": runtime,
                            "origin": origin,
                            "clientProfiles": {},
                        })
                    });
                target["clientProfiles"][identity.client.as_str()] =
                    json!(preview_profile(entry.product, &grant.profile));
            }
        }
        if !service_products.is_empty() {
            run_config["serviceProducts"] = Value::Object(service_products);
        }
        if let Some(review) = &settings.review {
            run_config["reviewCheckOrigin"] = json!(format!("http://{}", review.check));
            run_config["reviewRelay"] = json!({"port": review.relay.port()});
        }
        if let Some(functions) = &settings.function_gateway {
            run_config["functionDoor"] = json!({"port": functions.door.port()});
        }
        if let Some(external) = &self.external_preview_session {
            let authored = build
                .authored_session
                .as_ref()
                .context("missing authored Session file")?;
            document = esignet_run::project(
                &authored.file,
                Some(&authored.digest),
                &build.deployment_declaration_digest,
                document,
                &external.provider_bindings,
                &external.secret_references,
            )?;
            restrict_service_only_module_sign_ins(
                &mut document,
                &external.service_only_module_ids,
            )?;
            if let Some(casework) = &casework_module {
                journey = Some(
                    esignet_preview::casework_journey(
                        &document,
                        &external.routes,
                        &external.provider_bindings,
                        casework,
                        &self.input.plan.issuer,
                    )
                    .map_err(|error| format!("{error:#}")),
                );
            }
            run_config["moduleRoutes"] = json!(external.routes);
            run_config["callerActors"] = json!(external.caller_actors);
            run_config["pages"] = json!(session_pages_run_config(&document));
        }
        write_private(&config, &serde_json::to_vec(&document)?)?;
        Ok((
            PreparedSession {
                config,
                public,
                check,
                pass,
                webhook,
                review,
                journey,
            },
            run_config,
            function_door,
        ))
    }

    fn application_tool(
        &self,
        name: &str,
        node: &Path,
        root: &Path,
        entry: &Path,
        arguments: &[&std::ffi::OsStr],
        bregctl: Option<&Path>,
    ) -> Result<()> {
        let mut command =
            self.application_tool_command(name, node, root, entry, arguments, bregctl)?;
        let mut child = command
            .spawn()
            .with_context(|| format!("cannot start {name}"))
            .map_err(operational)?;
        let status = wait_for_guarded_tool(&mut child, || self.ensure_active())?;
        ensure!(
            status.success(),
            "{name} refused the declared application; inspect the owner-only run log"
        );
        Ok(())
    }

    fn application_tool_command(
        &self,
        name: &str,
        node: &Path,
        root: &Path,
        entry: &Path,
        arguments: &[&std::ffi::OsStr],
        bregctl: Option<&Path>,
    ) -> Result<guard::Command> {
        let mut environment =
            BTreeMap::from([(super::POSTURE_ENV.to_owned(), super::DEVELOPMENT.to_owned())]);
        if let Some(tool) = bregctl {
            environment.insert(
                "RSTACK_BREGCTL_BIN".to_owned(),
                tool.to_str()
                    .context("BReg compiler path needs valid UTF-8")?
                    .to_owned(),
            );
            if let Some(adapter) = self.input.binaries.get(&Product::Adapter) {
                environment.insert(
                    "RSTACK_ADAPTERCTL_BIN".to_owned(),
                    adapter
                        .tool
                        .to_str()
                        .context("Adapter compiler path needs valid UTF-8")?
                        .to_owned(),
                );
            }
        }
        let mut command = guard::Command::isolated(self.root, name, node, root, &environment)?;
        command.arg(entry).args(arguments);
        let log = open_log(self.root, name)?;
        command.stdout(log.try_clone()?).stderr(log);
        Ok(command)
    }

    fn activate_breg(
        &mut self,
        database: &mut Database,
        issuer: &Issuer,
        entry: &plan::ProductPlan,
        project: &Path,
        bind: &str,
    ) -> Result<(PathBuf, PathBuf)> {
        let authority = self
            .input
            .breg_authority_for(entry)
            .context("missing BReg project authority")?;
        let requires_postgis = authority.requires_postgis;
        let access_profiles = authority.access_profiles.clone();
        let name = entry.resource_name();
        self.write_project_field_key(entry)?;
        self.prepare_breg_project_hooks(entry, project)?;
        let urls = database
            .provision_breg(
                &entry.database_label(false),
                requires_postgis,
                &access_profiles,
            )
            .map_err(operational)?;
        let build = self.root.join(format!("{name}-build"));
        let candidate = build.join("package");
        let receipt = self.root.join(if entry.id.is_none() {
            "schema-test-receipt.json".to_owned()
        } else {
            format!("{name}-schema-test-receipt.json")
        });
        let state = self.product_state(&name);
        // Taken before the tests read the project, so an edit made meanwhile
        // leaves a record that no longer matches.
        let test_inputs = if state.is_some() {
            let revision = self.breg_revision(project)?;
            let inputs = retained_proof::breg_test_inputs(&self.input, project, &revision)?;
            self.breg_revisions.insert(entry.key().to_owned(), revision);
            Some(inputs)
        } else {
            None
        };
        let baseline = if let Some(state) = &state {
            // Status validates the runtime file before it reads the ledger.
            let probe = self.root.join(format!("{name}-status-package"));
            private_directory(&probe)?;
            let config = self.project_config(entry, &name, bind, &probe, urls.clone())?;
            self.breg_baseline(&config, state)?
        } else {
            None
        };
        let mut retained_changes = Vec::new();
        if let Some(baseline) = &baseline {
            let (status, diff) = self.breg_report(
                "diff",
                &[
                    project.as_os_str(),
                    "--package".as_ref(),
                    baseline.as_os_str(),
                ],
            )?;
            ensure!(
                status.success(),
                "bregctl diff refused the retained package or project: {}. {CLEAN_START_HINT}",
                report_codes(serde_json::to_vec(&diff)?.as_slice())?
            );
            if diff["changes"].as_array().is_some_and(Vec::is_empty) {
                // There is no migration to rehearse, so the tests run on a
                // fresh rehearsal database and the active package stays.
                retained_proof::breg_tests(
                    state.as_deref(),
                    &name,
                    test_inputs.as_deref(),
                    true,
                    || self.test_breg(database, issuer, entry, project, None, &receipt),
                )?;
                let config = self.project_config(entry, &name, bind, baseline, urls)?;
                self.tool(
                    Product::Breg,
                    "verify",
                    &["--runtime-config".as_ref(), config.as_os_str()],
                )?;
                return Ok((config, baseline.clone()));
            }
            let change_count = diff["changes"].as_array().map_or(0, Vec::len);
            retained_changes.extend(
                diff["changes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|item| {
                        let change = &item["change"];
                        let code = change["code"].as_str()?;
                        let target = &change["target"];
                        let member = target["memberId"]
                            .as_str()
                            .or(target["recordTypeId"].as_str());
                        Some(member.map_or_else(
                            || code.to_owned(),
                            |member| format!("{code} at {member}"),
                        ))
                    })
                    .take(6),
            );
            let remaining = change_count.saturating_sub(retained_changes.len());
            if remaining > 0 {
                retained_changes.push(format!("{remaining} more"));
            }
        }
        let mut package_args = breg_package_arguments(project, &receipt, &build).to_vec();
        if let Some(baseline) = &baseline {
            package_args.extend(["--baseline-package".as_ref(), baseline.as_os_str()]);
        }
        let retained_refusal =
            |error| retained_breg_refusal(error, baseline.is_some(), &retained_changes);
        retained_proof::breg_tests(
            state.as_deref(),
            &name,
            test_inputs.as_deref(),
            false,
            || {
                self.test_breg(
                    database,
                    issuer,
                    entry,
                    project,
                    baseline.as_deref(),
                    &receipt,
                )
            },
        )
        .map_err(retained_refusal)?;
        self.tool(Product::Breg, "package", &package_args)
            .map_err(retained_refusal)?;
        let package = if let Some(state) = self.product_state(&name) {
            let sums = plan::read(&candidate.join("SHA256SUMS"), 4 * 1024 * 1024)?;
            let digest = registry_platform_config::sha256_uri(&sums);
            let retained = state.join(format!("breg-package-{}", &digest["sha256:".len()..]));
            if !retained.exists() {
                fs::rename(&candidate, &retained)
                    .context("cannot retain the verified BReg package")?;
            }
            retained
        } else {
            candidate
        };
        let config = self.project_config(
            entry,
            &name,
            bind,
            baseline.as_deref().unwrap_or(&package),
            urls.clone(),
        )?;
        let accepted = u64::MAX.to_string();
        let mut apply = vec![
            "--runtime-config".as_ref(),
            config.as_os_str(),
            "--package".as_ref(),
            package.as_os_str(),
        ];
        if baseline.is_none() {
            apply.push("--initial".as_ref());
        } else {
            // A development run replaces its own retained package on every
            // change, and the work it blocks is the developer's test data. The
            // run report says what it blocked.
            apply.extend([
                std::ffi::OsStr::new("--accept-blocked"),
                std::ffi::OsStr::new(&accepted),
            ]);
        }
        let mut applied = self
            .tool_output(Product::Breg, "apply", &apply)
            .map_err(retained_refusal)?;
        self.blocked_open_work
            .extend(blocked_open_work(&name, &tool_document(&mut applied)?)?);
        let config = self.project_config(entry, &name, bind, &package, urls)?;
        self.tool(
            Product::Breg,
            "verify",
            &["--runtime-config".as_ref(), config.as_os_str()],
        )?;
        Ok((config, package))
    }

    /// Run the project's BReg tests on a run-scoped rehearsal database, never
    /// on kept data.
    fn test_breg(
        &self,
        database: &mut Database,
        issuer: &Issuer,
        entry: &plan::ProductPlan,
        project: &Path,
        baseline: Option<&Path>,
        receipt: &Path,
    ) -> Result<()> {
        let authority = self
            .input
            .breg_authority_for(entry)
            .context("missing BReg project authority")?;
        let rehearsal_name = format!("{}-test", entry.resource_name());
        // A server that cannot provision, for example without PostGIS or the
        // privilege to create it, is an environment failure.
        let rehearsal = database
            .provision_breg(
                &entry.database_label(true),
                authority.requires_postgis,
                &authority.access_profiles,
            )
            .map_err(operational)?;
        let empty_package = self.root.join(format!("{rehearsal_name}-package"));
        fs::create_dir(&empty_package)?;
        let config = self.project_config(
            entry,
            &rehearsal_name,
            "127.0.0.1:0",
            &empty_package,
            rehearsal,
        )?;
        let mut test_args = vec![
            project.as_os_str(),
            "--runtime-config".as_ref(),
            config.as_os_str(),
            "--output".as_ref(),
            receipt.as_os_str(),
        ];
        let credentials;
        if entry.id.is_none()
            && self.input.plan.jwks_uri().is_none()
            && self
                .input
                .schema_people
                .iter()
                .filter(|actor| actor.project.is_none())
                .all(|actor| actor.named)
        {
            test_args.extend([
                std::ffi::OsStr::new("--dev-run"),
                std::ffi::OsStr::new(&self.input.run_id),
            ]);
        } else {
            credentials = self.project_schema_credentials(issuer, entry)?;
            test_args.extend(["--credentials".as_ref(), credentials.as_os_str()]);
        }
        if let Some(baseline) = baseline {
            test_args.extend(["--baseline-package".as_ref(), baseline.as_os_str()]);
        }
        self.tool(Product::Breg, "test", &test_args)
    }

    /// The revision of the compiled registry, which ignores comments, the
    /// tests and unrelated files in the project directory.
    fn breg_revision(&self, project: &Path) -> Result<String> {
        let (status, report) = self.breg_report("check", &[project.as_os_str()])?;
        ensure!(
            status.success(),
            "bregctl check refused the project: {}",
            report_codes(serde_json::to_vec(&report)?.as_slice())?
        );
        Ok(report["revision"]
            .as_str()
            .context("bregctl check did not report the registry revision")?
            .to_owned())
    }

    fn breg_report(&self, stage: &str, args: &[&std::ffi::OsStr]) -> Result<(ExitStatus, Value)> {
        tool_report(
            &self.input.binaries[&Product::Breg].tool,
            "bregctl",
            stage,
            args,
            self.terminate,
        )
    }

    fn breg_baseline(&self, config: &Path, state: &Path) -> Result<Option<PathBuf>> {
        let (status, report) =
            self.breg_report("status", &["--runtime-config".as_ref(), config.as_os_str()])?;
        if !status.success() {
            let codes = report_codes(serde_json::to_vec(&report)?.as_slice())?;
            ensure!(
                only_refusal(&report, "status.database.uninitialized"),
                "bregctl status refused the retained database: {codes}. {CLEAN_START_HINT}"
            );
            return Ok(None);
        }
        let digest = report["activePackageDigest"]
            .as_str()
            .filter(|digest| registry_platform_config::is_sha256_label(digest))
            .context("bregctl status did not report the active package digest")?;
        let package = state.join(format!("breg-package-{}", &digest["sha256:".len()..]));
        ensure!(
            package.is_dir(),
            "the active BReg package is missing at {}. {CLEAN_START_HINT}",
            package.display()
        );
        Ok(Some(package))
    }

    /// Draw the run's own data key when the project encrypts fields. `bregctl
    /// field-encryption keygen` creates the file owner-only from the platform
    /// random source; the key is read only by the runtime through its
    /// `secret:file` reference.
    #[cfg(test)]
    fn write_field_key(&self) -> Result<()> {
        self.write_project_field_key(self.input.plan.product(Product::Breg))
    }

    fn write_project_field_key(&self, entry: &plan::ProductPlan) -> Result<()> {
        if !self
            .input
            .breg_authority_for(entry)
            .is_some_and(|authority| authority.encrypts_fields)
        {
            return Ok(());
        }
        let generate = |path: &Path| {
            self.tool(
                Product::Breg,
                "field-encryption",
                &["keygen".as_ref(), "--output".as_ref(), path.as_os_str()],
            )
        };
        let filename = field_key_name(entry);
        let key = self.root.join(&filename);
        if let Some(state) = self.input.project_state(self.root) {
            let bytes = self.kept_key(&state, &filename, generate)?;
            write_private(&key, &bytes)?;
        } else if super::read_private(&key)?.is_none() {
            generate(&key)?;
        }
        Ok(())
    }

    fn project_schema_credentials(
        &self,
        issuer: &Issuer,
        entry: &plan::ProductPlan,
    ) -> Result<PathBuf> {
        let name = entry.resource_name();
        let mut bindings = Vec::with_capacity(self.input.schema_people.len());
        for (index, binding) in self
            .input
            .schema_people
            .iter()
            .filter(|binding| binding.project == entry.id)
            .enumerate()
        {
            let token = if self.input.plan.jwks_uri().is_some() {
                let path = self.input.plan.external_breg.as_ref()
                    .and_then(|external| external.schema_test_headers.get(&binding.person))
                    .context("external BReg rehearsals need an owner-only schema test header for each person")?;
                crate::external_breg::ExternalBreg::bearer(&self.input.project, path)?
            } else {
                issuer.token_for_project(
                    &self.input,
                    &self.input.plan.people[&binding.person],
                    entry,
                    clock()? + 300,
                )?
            };
            let filename = format!("{name}-schema-token-{index}");
            write_private(&self.root.join(&filename), token.as_bytes())?;
            bindings.push(SchemaCredentialBinding {
                journey_id: &binding.journey,
                step_id: &binding.step,
                credential: SchemaCredential {
                    kind: "bearer",
                    token_ref: secret_ref(&filename),
                },
            });
        }
        let path = self.root.join(if entry.id.is_none() {
            "schema-test-credentials.json".to_owned()
        } else {
            format!("{name}-schema-test-credentials.json")
        });
        write_private(
            &path,
            &serde_json::to_vec(&SchemaCredentials {
                api_version: SCHEMA_CREDENTIALS_API_VERSION,
                kind: SCHEMA_CREDENTIALS_KIND,
                bindings,
            })?,
        )?;
        Ok(path)
    }

    #[cfg(test)]
    fn prepare_breg_hooks(&mut self, project: &Path) -> Result<()> {
        let input = self.input.clone();
        self.prepare_breg_project_hooks(input.plan.product(Product::Breg), project)
    }

    fn prepare_breg_project_hooks(
        &mut self,
        entry: &plan::ProductPlan,
        project: &Path,
    ) -> Result<()> {
        let name = entry.resource_name();
        let deliveries = self.breg_event_inventory(project)?;
        let mut destinations = BTreeMap::<String, (u8, u64, u64)>::new();
        for delivery in &deliveries {
            let Some(id) = delivery["destinationId"].as_str() else {
                continue;
            };
            registry_platform_yaml::LocalId::new(id)
                .context("invalid BReg hook destination identifier")?;
            let classification = match delivery["classificationCeiling"].as_str() {
                Some("public") => 0,
                Some("internal") => 1,
                Some("restricted") => 2,
                _ => anyhow::bail!("invalid BReg hook classification ceiling"),
            };
            let timeout = delivery["attemptTimeoutMs"]
                .as_u64()
                .context("missing BReg hook timeout")?;
            let maximum_attempts = delivery["maximumAttempts"]
                .as_u64()
                .context("missing BReg hook attempt ceiling")?;
            let limits = destinations.entry(id.to_owned()).or_insert((
                classification,
                timeout,
                maximum_attempts,
            ));
            limits.0 = limits.0.max(classification);
            limits.1 = limits.1.min(timeout);
            limits.2 = limits.2.min(maximum_attempts);
        }
        let external_hooks = self
            .input
            .plan
            .external_breg
            .as_ref()
            .map(|bindings| &bindings.hooks)
            .filter(|hooks| !hooks.is_empty());
        if let Some(hooks) = external_hooks {
            ensure!(
                hooks.keys().eq(destinations.keys()),
                "The external hooks must name exactly the BReg destinations this project declares."
            );
        }
        if destinations.is_empty() {
            return Ok(());
        }
        let triggers = self
            .breg_event_triggers
            .as_ref()
            .filter(|_| entry.id.is_none());
        // BReg refuses to start while a retained delivery waits on a binding
        // the run no longer writes, and a binding holds the address. So BReg
        // sends every hook to one receiver at an address the project keeps,
        // and only gaining or losing a Coordinator trigger changes its path.
        let forwards = triggers.map(|triggers| triggers.urls()).unwrap_or_default();
        let fed: BTreeSet<_> = forwards.keys().cloned().collect();
        let receiver = if external_hooks.is_none() {
            let state = self.product_state(&name);
            let listener = retained_loopback_listener(
                state.as_deref(),
                &format!("{name}-hook-port"),
                "the BReg hook receiver",
                "for the hook deliveries this project keeps",
            )?
            .into_listener();
            let deliveries = state.map(|state| state.join(format!("{name}-hook-deliveries.jsonl")));
            Some(GatewayServer::start_hooks(
                listener,
                forwards,
                deliveries.as_deref(),
            )?)
        } else {
            None
        };
        let mut hooks = serde_json::Map::new();
        for (id, (classification, timeout, maximum_attempts)) in destinations {
            let file = super::bindings::hook_key_file(&name, &id);
            let (origin, path, key) = if let Some(hooks) = external_hooks {
                let hook = &hooks[&id];
                let key = crate::external_breg::ExternalBreg::hook_key(&self.input.project, hook)?;
                (
                    hook.origin.as_str().to_owned(),
                    hook.path.clone(),
                    self.secret(&file, &key)?,
                )
            } else {
                // Each destination signs with its own key, which the
                // Coordinator trigger it feeds verifies.
                let receiver = receiver.as_ref().expect("internal hook receiver");
                (
                    receiver.origin.clone(),
                    super::sinks::hook_path(&id, fed.contains(&id)),
                    self.retained_secret(&name, &file, random_secret()?.as_bytes())?,
                )
            };
            let classification = ["public", "internal", "restricted"][usize::from(classification)];
            hooks.insert(
                id,
                json!({
                    "origin": origin,
                    "path": path,
                    "networkProfile": "loopback-http",
                    "dnsFamily": "dual-stack-strict",
                    "allowedPrivateCidrs": [],
                    "hmacSha256KeyRef": key,
                    "classificationCeiling": classification,
                    "deliveryCeilings": {
                        "attemptTimeoutMilliseconds": timeout,
                        "maximumAttempts": maximum_attempts,
                    },
                }),
            );
        }
        write_private(
            &self.root.join(format!("{name}-hook-bindings.json")),
            &serde_json::to_vec(&hooks)?,
        )?;
        if let Some(id) = &entry.id {
            if let Some(receiver) = receiver {
                self.project_breg_hooks
                    .insert(id.as_str().to_owned(), receiver);
            }
        } else {
            self.hook_receiver = receiver;
        }
        Ok(())
    }

    pub(super) fn preview_authorization(
        &self,
        signer: &Issuer,
        expires: u64,
    ) -> Result<super::preview::PreviewAuthorization> {
        super::preview::authorization(
            self.root,
            &self.input,
            signer,
            expires,
            |role, product, run_expires| {
                self.bindings
                    .as_ref()
                    .context("missing development issuer bindings")?
                    .preview_service_credential(role, product, run_expires)
            },
        )
    }

    pub(super) fn report_client_credentials(&self, report: &mut Value, expires: u64) {
        if let Some(bindings) = &self.bindings {
            bindings.report_client_credentials(report, expires);
        }
    }

    pub(super) fn breg_client_declaration_report(&self) -> Option<Value> {
        (!self.breg_client_declarations.is_empty()).then(|| json!(self.breg_client_declarations))
    }

    /// Bind the loopback addresses that the products reach each other and their
    /// issuers at, before the first product starts. Answers each product's
    /// listener, in plan order, and its URL.
    fn reserve_addresses(
        &mut self,
        issuer: &Arc<Issuer>,
    ) -> Result<(Vec<ReservedListener>, BTreeMap<String, String>)> {
        if self.input.plan.jwks_uri().is_none() {
            for entry in self
                .input
                .plan
                .products
                .iter()
                .filter(|entry| entry.product == Product::Coordinator)
            {
                let runtime = authored_document(&self.product_project(entry).join("runtime.yaml"))?;
                let name = entry.resource_name();
                let state = needs_stable_issuer(&runtime, self.input.plan.jwks_uri())
                    .then(|| self.product_state(&name))
                    .flatten();
                let listener = coordinator_issuer_listener(state.as_deref(), &name)?;
                self.coordinator_issuers.insert(
                    entry.key().to_owned(),
                    evidence::JwksServer::start(listener, &issuer.public_jwks())?,
                );
            }
        }
        self.reserve_function_host()?;
        self.review_door = PreviewReviewDoor::reserve(&self.input)?;
        // Keep the reservations for later products until each is ready to bind.
        let ports = self.reserve_product_listeners()?;
        let urls = self
            .input
            .plan
            .products
            .iter()
            .zip(&ports)
            .map(|(entry, listener)| {
                Ok((
                    entry.key().to_owned(),
                    format!("http://{}", listener.local_addr()?),
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        self.plan_breg_event_triggers(&urls)?;
        self.bindings = Some(RuntimeBindings::prepare(
            self.root,
            self.input.clone(),
            issuer.clone(),
            &urls,
        )?);
        Ok((ports, urls))
    }

    /// A loopback listener for each product in the plan, in plan order.
    fn reserve_product_listeners(&self) -> Result<Vec<ReservedListener>> {
        let state = self.input.workflow_state(self.root);
        self.input
            .plan
            .products
            .iter()
            .map(|entry| {
                let name = entry.resource_name();
                retained_loopback_listener(
                    state.as_deref(),
                    &format!("{name}-listener-port"),
                    &format!("the {name} listener"),
                    "for resumable workflow connections",
                )
            })
            .collect()
    }

    /// The unnamed BReg and Coordinator of the plan, with the Coordinator's
    /// workflow, when that workflow declares event triggers. Only these
    /// projects take part in hook matching.
    fn breg_fed_coordinator<'i>(
        &self,
        input: &'i RunInput,
    ) -> Result<Option<(&'i plan::ProductPlan, &'i plan::ProductPlan, Value)>> {
        let unnamed = |product| {
            input
                .plan
                .products
                .iter()
                .find(|entry| entry.product == product && entry.id.is_none())
        };
        let (Some(breg), Some(coordinator)) =
            (unnamed(Product::Breg), unnamed(Product::Coordinator))
        else {
            return Ok(None);
        };
        let workflow = authored_document(&self.product_project(coordinator).join("workflow.yaml"))?;
        let triggers = workflow
            .pointer("/workflow/eventTriggers")
            .and_then(Value::as_object)
            .is_some_and(|triggers| !triggers.is_empty());
        Ok(triggers.then_some((breg, coordinator, workflow)))
    }

    /// Matches the hooks of the run's BReg to the event triggers of its
    /// Coordinator, so an ambiguous match is refused before any product
    /// runtime starts.
    fn plan_breg_event_triggers(&mut self, origins: &BTreeMap<String, String>) -> Result<()> {
        self.breg_event_triggers = None;
        let input = self.input.clone();
        let Some((breg, coordinator, workflow)) = self.breg_fed_coordinator(&input)? else {
            return Ok(());
        };
        let project = self.product_project(breg);
        let deliveries = self.breg_event_inventory(&project)?;
        let registry = authored_document(&project.join("registry.yaml"))?;
        let registry_id = registry
            .pointer("/project/id")
            .and_then(Value::as_str)
            .context("the BReg project does not name an id")?;
        let name = breg.resource_name();
        // BReg stamps this source on every delivery from the identity the
        // run writes into its runtime file.
        let source = format!(
            "urn:registrystack:registry:{registry_id}:instance:{}",
            bounded_breg_identity(self.database_identity(&name))
        );
        let external = input
            .plan
            .external_breg
            .as_ref()
            .map(|bindings| bindings.hooks.keys().cloned().collect())
            .unwrap_or_default();
        self.breg_event_triggers = Some(super::bindings::BregEventTriggers::plan(
            &deliveries,
            &workflow,
            &external,
            origins
                .get(coordinator.key())
                .context("missing Coordinator origin")?,
            &source,
            &name,
        )?);
        Ok(())
    }

    /// Where each BReg hook destination delivers: its Coordinator trigger or
    /// the capture sink.
    pub(super) fn breg_hook_bindings_report(&self) -> Option<Value> {
        self.breg_event_triggers.as_ref().map(|triggers| {
            triggers.report(
                self.hook_receiver
                    .as_ref()
                    .map(|receiver| receiver.origin.as_str()),
            )
        })
    }

    fn breg_event_inventory(&self, project: &Path) -> Result<Vec<Value>> {
        let (status, report) = tool_report(
            &self.input.binaries[&Product::Breg].tool,
            "bregctl",
            "explain",
            &["events".as_ref(), project.as_os_str()],
            self.terminate,
        )?;
        ensure!(
            status.success() && report["ok"] == true,
            "bregctl explain events failed"
        );
        report
            .pointer("/explanation/deliveries")
            .and_then(Value::as_array)
            .cloned()
            .context("bregctl explain events did not return an event inventory")
    }

    /// The receiver, when it captures a destination no trigger takes.
    pub(super) fn breg_hook_report(&self) -> Option<Value> {
        self.hook_receiver
            .as_ref()
            .filter(|_| {
                self.breg_event_triggers
                    .as_ref()
                    .is_none_or(super::bindings::BregEventTriggers::captures)
            })
            .map(|receiver| {
                json!({
                    "origin": receiver.origin,
                    "receivedUrl": format!("{}/received", receiver.origin),
                })
            })
    }

    pub(super) fn signed_hook_reports(&self) -> serde_json::Map<String, Value> {
        self.signed_hook_sinks
            .iter()
            .chain(self.project_breg_hooks.iter())
            .map(|(product, sink)| {
                (
                    product.clone(),
                    json!({"receivedUrl": format!("{}/received", sink.origin)}),
                )
            })
            .collect()
    }

    fn bind_signed_hooks(
        &mut self,
        entry: &plan::ProductPlan,
        project: &Path,
        runtime: &mut Value,
    ) -> Result<()> {
        use registry_platform_crypto::delivery_signature::{DeliveryKey, DeliveryKeys};

        let destinations = signed_hook_destinations(entry.product, project)?;
        if destinations.is_empty() {
            return Ok(());
        }

        let mut keys = BTreeMap::new();
        let mut references = BTreeMap::new();
        for id in destinations {
            let key = random_key_bytes()?;
            let reference = self.secret(
                &format!("{}-hook-{id}", entry.resource_name()),
                key.as_slice(),
            )?;
            keys.insert(
                id.clone(),
                DeliveryKeys::new(DeliveryKey::new(key.as_slice())?, None)?,
            );
            references.insert(id, reference);
        }
        let sink = GatewayServer::start_signed_hooks(keys)?;
        let configs: serde_json::Map<String, Value> = references
            .into_iter()
            .map(|(id, reference)| {
                let destination = signed_hook_destination(&sink.origin, &id, &reference);
                (id, destination)
            })
            .collect();
        runtime["destinations"]["hooks"] = json!(configs);
        self.signed_hook_sinks.insert(entry.key().to_owned(), sink);
        Ok(())
    }

    fn activate_casework(
        &mut self,
        database: &mut Database,
        project: &Path,
        bind: &str,
        breg_package: Option<&Path>,
    ) -> Result<PathBuf> {
        let binding = self.input.plan.bindings.casework_context_provider.as_ref();
        let project = if binding.is_some() || has_run_source(&self.input.plan) {
            self.prepared_casework_project
                .as_deref()
                .context("missing prepared Casework project")?
        } else {
            project
        };
        if let Some(binding) = binding {
            // Pair against the exact package verified by BReg activation,
            // including when a retained package is reused.
            let source =
                breg_package.context("the Casework context provider needs the BReg package")?;
            self.tool(
                Product::Casework,
                "provider",
                &[
                    "pair".as_ref(),
                    project.as_os_str(),
                    "--provider-id".as_ref(),
                    binding.id.as_ref(),
                    "--breg-package".as_ref(),
                    source.as_os_str(),
                    "--action-id".as_ref(),
                    binding.action.as_ref(),
                    "--bregctl-bin".as_ref(),
                    self.input.binaries[&Product::Breg].tool.as_os_str(),
                    "--apply".as_ref(),
                ],
            )?;
            self.tool(Product::Casework, "check", &[project.as_os_str()])?;
        }
        let package = self.root.join("casework-package");
        self.tool(
            Product::Casework,
            "package",
            &[
                project.as_os_str(),
                "--output".as_ref(),
                package.as_os_str(),
            ],
        )?;
        let urls = database
            .provision("casework", false, false)
            .map_err(operational)?;
        let config = self.config(Product::Casework, "casework", bind, &package, urls)?;
        let arguments = ["--runtime-config".as_ref(), config.as_os_str()];
        // As for BReg, the work a changed project blocks is the developer's test
        // data, and the run report says what it blocked.
        let accepted = u64::MAX.to_string();
        let mut applied = self.tool_output(
            Product::Casework,
            "apply",
            &[
                arguments[0],
                arguments[1],
                "--accept-blocked".as_ref(),
                accepted.as_ref(),
            ],
        )?;
        self.blocked_open_work
            .extend(blocked_casework(&tool_document(&mut applied)?)?);
        self.tool(Product::Casework, "doctor", &arguments)?;
        Ok(config)
    }

    fn activate_additional(
        &mut self,
        entry: &plan::ProductPlan,
        database: Option<&mut Database>,
        project: &Path,
        bind: &str,
    ) -> Result<PathBuf> {
        let product = entry.product;
        let name = entry.resource_name();
        let package = self.root.join(format!("{name}-package"));
        if product != Product::Adapter {
            let args = additional_package_arguments(product, project, &package);
            self.tool(product, "package", &args)?;
        }

        let database_urls = if product.needs_database() {
            let urls = database
                .context(NEEDS_DATABASE)?
                .provision(&entry.database_label(false), false, false)
                .map_err(operational)?;
            self.secret(&format!("{name}-runtime-url"), urls.runtime.as_bytes())?;
            self.secret(&format!("{name}-migration-url"), urls.migration.as_bytes())?;
            Some(urls)
        } else {
            None
        };
        let mut configuration =
            self.additional_project_config(entry, project, bind, &package, database_urls.as_ref())?;
        self.bind_signed_hooks(entry, project, &mut configuration)?;
        let path = self.root.join(format!("{name}-runtime.yaml"));
        write_private(&path, &generated_yaml(&configuration)?)?;

        if matches!(
            product,
            Product::Scheduling | Product::Documents | Product::Coordinator
        ) {
            let args = ["--runtime-config".as_ref(), path.as_os_str()];
            let kept = self.input.project_state(self.root).is_some();
            self.tool(product, "apply", &args).map_err(|error| {
                if product == Product::Coordinator && kept {
                    retained_coordinator_refusal(error)
                } else {
                    error
                }
            })?;
            if product == Product::Scheduling {
                self.apply_scheduling_records(project, &path)?;
            }
        }
        Ok(path)
    }

    fn apply_scheduling_records(&self, project: &Path, config: &Path) -> Result<()> {
        let source = project.join("records.yaml");
        let retained = self
            .product_state("scheduling")
            .map(|state| {
                let bytes = plan::read(
                    &source,
                    registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64,
                )?;
                let digest = registry_platform_config::sha256_uri(&bytes);
                Ok::<_, anyhow::Error>((state.join("scheduling-records-digest"), bytes, digest))
            })
            .transpose()?;
        let records = if let Some((state, bytes, digest)) = &retained {
            if super::read_private(state)?.as_deref() == Some(digest.as_bytes()) {
                return Ok(());
            }
            let captured = self.root.join("scheduling-records.yaml");
            write_private(&captured, bytes)?;
            captured
        } else {
            source
        };
        self.tool(
            Product::Scheduling,
            "records",
            &[
                "apply".as_ref(),
                "--runtime-config".as_ref(),
                config.as_os_str(),
                records.as_os_str(),
            ],
        )?;
        if let Some((state, _, digest)) = retained {
            write_private(&state, digest.as_bytes())?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn additional_config(
        &self,
        product: Product,
        project: &Path,
        bind: &str,
        package: &Path,
        urls: Option<&DatabaseUrls>,
    ) -> Result<Value> {
        self.additional_project_config(
            self.input.plan.product(product),
            project,
            bind,
            package,
            urls,
        )
    }

    fn additional_project_config(
        &self,
        entry: &plan::ProductPlan,
        project: &Path,
        bind: &str,
        package: &Path,
        urls: Option<&DatabaseUrls>,
    ) -> Result<Value> {
        let product = entry.product;
        let name = &entry.resource_name();
        let identity = self.database_identity(name);
        let product_exchanges = matches!(
            product,
            Product::Documents | Product::Scheduling | Product::Coordinator | Product::Render
        )
        .then(|| {
            self.external_preview_session
                .as_ref()
                .and_then(|session| session.assertion_issuers_for(entry.key()))
        })
        .flatten();
        let extra_clients: BTreeSet<String> = product_exchanges
            .into_iter()
            .flat_map(|exchanges| exchanges.keys().cloned())
            .collect();
        let (mut config, mut oidc) = shared_project_config(
            &self.input.plan,
            entry,
            name,
            self.root,
            package,
            &extra_clients,
            urls.map_or(DatabaseTransport::VerifiedTls, |urls| urls.transport),
        );
        if let Some(exchanges) = product_exchanges {
            oidc["assertionIssuers"] = json!(exchanges);
        }
        config["audit"]["path"] = json!(self.audit_path(name));
        config["apiVersion"] = json!(product.runtime_api_version());
        config["listener"] = json!({"bind": bind, "tlsTermination": "loopback-plaintext"});
        match product {
            Product::Scheduling | Product::Documents => {
                self.retained_secret(
                    name,
                    &format!("{name}-audit-key"),
                    random_secret()?.as_bytes(),
                )?;
                config["kind"] = json!(if product == Product::Scheduling {
                    "SchedulingRuntimeConfig"
                } else {
                    "DocumentsRuntimeConfig"
                });
                config["identity"] = json!({"databaseId": identity});
                config["authentication"] = json!({
                    "oidc": issuer_set(oidc),
                    "callContext": self.call_context()?.verifier(),
                });
                if product == Product::Scheduling {
                    config["authentication"]["oidc"]["availabilityScope"] =
                        json!(super::dev_facts::SCHEDULING_AVAILABILITY_SCOPE);
                    config["taskGrantStatus"] = json!("unchecked-final-fifteen-minutes");
                    if let Some(external) = &self.input.plan.external_scheduling {
                        external.task_grant.configure(
                            |bytes| self.secret("scheduling-external-task-status-key", bytes),
                            &self.input.project,
                            &self.input.plan.issuer,
                            &mut config,
                        )?;
                    }
                    config["retention"] = json!({});
                } else {
                    config["storage"] = json!({"type": "database"});
                    config["contentVerification"] = json!({"type": "disabled"});
                    config["cleanup"] = json!({"erasure": "active"});
                    if let Some(bindings) = &self.bindings {
                        bindings.configure(product, &mut config);
                    }
                }
            }
            Product::Coordinator => {
                let runtime = authored_document(&project.join("runtime.yaml"))?;
                let workflow = authored_document(&project.join("workflow.yaml"))?;
                let workflow_id = workflow
                    .pointer("/project/id")
                    .and_then(Value::as_str)
                    .context("coordinator workflow does not name an id")?;
                let checksum =
                    registry_platform_config::sha256_uri(&fs::read(package.join("SHA256SUMS"))?);
                let filter_profiles = |pointer: &str, selected: &serde_json::Map<String, Value>| {
                    runtime
                        .pointer(pointer)
                        .and_then(Value::as_array)
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(|item| {
                                    let id = item.as_str()?;
                                    selected.contains_key(id).then(|| json!(id))
                                })
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default()
                };
                let (profiles, dep_operators, dep_recovery, wf_starting, wf_operators, wf_recovery) =
                    if self.input.authored_digests.is_some() {
                        let profiles = super::dev_facts::coordinator_project_profiles(
                            &runtime,
                            &self.input.plan,
                            entry,
                        )?;
                        let selected = profiles.as_object().expect("profiles object");
                        let dep_operators =
                            filter_profiles("/deployment/operatorProfiles", selected);
                        let dep_recovery =
                            filter_profiles("/deployment/recoveryProfiles", selected);
                        let wf_starting = filter_profiles(
                            &format!("/deployment/workflows/{workflow_id}/startingProfiles"),
                            selected,
                        );
                        let wf_operators = filter_profiles(
                            &format!("/deployment/workflows/{workflow_id}/operatorProfiles"),
                            selected,
                        );
                        let wf_recovery = filter_profiles(
                            &format!("/deployment/workflows/{workflow_id}/recoveryProfiles"),
                            selected,
                        );
                        (
                            profiles,
                            dep_operators,
                            dep_recovery,
                            wf_starting,
                            wf_operators,
                            wf_recovery,
                        )
                    } else {
                        // Older captured runs retain their resolved policy.
                        let mut profiles = serde_json::Map::new();
                        for person in self.input.plan.people.values() {
                            if let Some(grant) = person.grant_for(entry) {
                                let profile =
                                    profiles.entry(grant.profile.clone()).or_insert_with(|| {
                                        json!({
                                            "actsAs": "requester",
                                            "requesterClients": [person.client],
                                            "subjects": [],
                                            "requiredScopes": grant.scopes,
                                        })
                                    });
                                let subjects =
                                    profile["subjects"].as_array_mut().expect("subjects array");
                                if !subjects.contains(&json!(person.subject)) {
                                    subjects.push(json!(person.subject));
                                }
                            }
                        }
                        let wf_starting: Vec<Value> = profiles.keys().map(|id| json!(id)).collect();
                        (
                            Value::Object(profiles),
                            Vec::new(),
                            Vec::new(),
                            wf_starting,
                            Vec::new(),
                            Vec::new(),
                        )
                    };
                let key = |file| self.retained_secret(name, file, random_key_bytes()?.as_slice());
                let mut connections = runtime["connections"].clone();
                self.bind_service_functions(entry, &mut connections)?;
                if let Some(connections) = connections.as_object_mut() {
                    for (id, connection) in connections {
                        registry_platform_yaml::LocalId::new(id.as_str())
                            .context("invalid Coordinator connection identifier")?;
                        let preview_function = connection["type"] == "service-function"
                            && self.coordinator_function_client(entry).is_some();
                        for field in ["authorization", "observationAuthorization"] {
                            if self.input.plan.jwks_uri().is_some() || preview_function {
                                continue;
                            }
                            let Some(authorization) =
                                connection.get_mut(field).and_then(Value::as_object_mut)
                            else {
                                continue;
                            };
                            let origin = self
                                .coordinator_issuers
                                .get(entry.key())
                                .context("missing Coordinator development issuer")?
                                .origin();
                            let client_key = registry_platform_crypto::generate_private_jwk(
                                registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
                            )?;
                            let reference = self.retained_secret(
                                name,
                                &format!("{name}-{id}-{field}-key"),
                                &super::bindings::encode_private_jwk(&client_key)?,
                            )?;
                            // The starter reads workflow metadata. Its outbound
                            // clients cannot acquire tokens from an external issuer.
                            authorization
                                .insert("tokenEndpoint".into(), json!(format!("{origin}/token")));
                            authorization.insert("clientAssertionAudience".into(), json!(origin));
                            authorization.insert("signingKeyRef".into(), json!(reference));
                        }
                    }
                }
                if let Some(casework) =
                    product_root(&self.input.project, &self.input.plan, Product::Casework)?
                {
                    checked_coordinator_review_runtime(&self.input.plan, &casework.root, &runtime)?;
                }
                checked_coordinator_breg_runtime(&self.input.plan, &runtime)?;
                oidc["allowedClients"] = json!("from-access-profiles");
                let mut authentication = issuer_set(oidc);
                authentication["accessProfiles"] = json!(profiles);
                authentication["callContext"] = self.call_context()?.verifier();
                let mut coordinator = json!({
                    "apiVersion": config["apiVersion"],
                    "kind": "CoordinatorRuntimeConfig",
                    "secretProviders": config["secretProviders"],
                    "database": config["database"],
                    "namespace": "coordinator_dev",
                    "connections": connections,
                    "deployment": {
                        "databaseId": identity,
                        "runtimeRole": url::Url::parse(&urls.context(NEEDS_DATABASE)?.runtime)?.username(),
                        "operatorProfiles": dep_operators,
                        "recoveryProfiles": dep_recovery,
                        "workflows": {
                            workflow_id: {
                                "package": {"root": package, "expectedDigest": checksum},
                                "startingProfiles": wf_starting,
                                "operatorProfiles": wf_operators,
                                "recoveryProfiles": wf_recovery,
                            }
                        },
                        "listener": config["listener"],
                        "authentication": authentication,
                        "auditFile": config["audit"]["path"],
                        "auditKeyRef": key("coordinator-audit-key")?,
                        "activeStateKey": 1,
                        "stateKeys": {"1": {"keyRef": key("coordinator-state-key")?}},
                        "admissionKeyRef": key("coordinator-admission-key")?,
                    }
                });
                if let Some(bindings) = &self.bindings {
                    bindings.configure(Product::Coordinator, &mut coordinator);
                }
                if let Some(triggers) = self
                    .breg_event_triggers
                    .as_ref()
                    .filter(|_| entry.id.is_none())
                {
                    for file in triggers.unbound_key_files() {
                        self.secret(&file, random_secret()?.as_bytes())?;
                    }
                    triggers.configure_coordinator(&mut coordinator);
                }
                return Ok(coordinator);
            }
            Product::Adapter => {
                let template = authored_document(&project.join("runtime.example.yaml"))?;
                let mut endpoints = template["endpoints"]
                    .as_array()
                    .context("adapter development endpoints must be an array")?
                    .clone();
                for (index, endpoint) in endpoints.iter_mut().enumerate() {
                    let url = endpoint["baseUrl"]
                        .as_str()
                        .context("adapter development endpoint needs a loopback URL")?;
                    ensure!(
                        url::Url::parse(url)?.host().is_some_and(|host| match host {
                            url::Host::Ipv4(address) => address.is_loopback(),
                            url::Host::Ipv6(address) => address.is_loopback(),
                            url::Host::Domain(_) => false,
                        }),
                        "adapter development endpoints must use a numeric loopback URL"
                    );

                    if endpoint["credential"]["type"] == "basic" {
                        endpoint["credential"] = json!({
                            "type": "basic",
                            "usernameRef": self.secret(&format!("adapter-upstream-{index}-username"), b"development")?,
                            "passwordRef": self.secret(&format!("adapter-upstream-{index}-password"), random_secret()?.as_bytes())?,
                        });
                    }
                }
                oidc.as_object_mut()
                    .expect("OIDC object")
                    .remove("scopeClaim");
                return Ok(json!({
                    "apiVersion": config["apiVersion"],
                    "kind": "AdapterRuntimeConfig",
                    "id": identity,
                    "endpoints": endpoints,
                    // The Adapter policy requires a nonempty list. The authored
                    // endpoints above must still be numeric loopback addresses.
                    "allowedPrivateCidrs": ["10.0.0.1/32"],
                    "listener": {"bind": bind},
                    "database": config["database"],
                    "secretProviders": config["secretProviders"],
                    "oidc": issuer_set(oidc),
                    "authentication": {"callContext": self.call_context()?.verifier()},
                    "audit": {
                        "hashKeyRef": self.retained_secret(
                            name,
                            &format!("{name}-audit-key"),
                            random_secret()?.as_bytes(),
                        )?,
                        "hashKeyCustody": "development-generated",
                        "path": config["audit"]["path"],
                        "retentionDays": 90,
                    },
                    "idempotency": {"responseRetentionSeconds": 3600},
                    "cursorKeyRef": self.retained_secret(name, "adapter-cursor-key", random_key_bytes()?.as_slice())?,
                }));
            }
            Product::Render => {
                oidc.as_object_mut()
                    .expect("OIDC object")
                    .remove("scopeClaim");
                return Ok(json!({
                    "apiVersion": config["apiVersion"],
                    "kind": "RenderRuntimeConfig",
                    "listener": {"bind": bind},
                    "package": config["package"],
                    "secretProviders": config["secretProviders"],
                    "authentication": {
                        "oidc": issuer_set(oidc),
                        "callContext": self.call_context()?.verifier(),
                    },
                    "audit": {"path": config["audit"]["path"], "retentionDays": 90},
                }));
            }
            Product::Discovery => {
                return Ok(json!({
                    "apiVersion": config["apiVersion"],
                    "kind": "DiscoveryRuntimeConfig",
                    "listener": {
                        "bind": bind,
                        "tlsTermination": "loopback-plaintext",
                        "requestTimeoutMilliseconds": 10_000,
                    },
                    "package": config["package"],
                    "limits": {
                        "maximumRequestBytes": 65_536,
                        "maximumResponseBytes": 1_048_576,
                        "maximumResultRecords": 100,
                        "maximumResultAlternatives": 100,
                        "shutdownGraceMilliseconds": 10_000,
                    },
                    "logLevel": "info",
                }));
            }
            _ => unreachable!("only additional products use this configuration"),
        }
        Ok(config)
    }

    fn config(
        &self,
        product: Product,
        name: &str,
        bind: &str,
        package: &Path,
        urls: DatabaseUrls,
    ) -> Result<PathBuf> {
        self.project_config(self.input.plan.product(product), name, bind, package, urls)
    }

    fn project_config(
        &self,
        entry: &plan::ProductPlan,
        name: &str,
        bind: &str,
        package: &Path,
        urls: DatabaseUrls,
    ) -> Result<PathBuf> {
        let product = entry.product;
        let plan = &self.input.plan;
        self.secret(&format!("{name}-runtime-url"), urls.runtime.as_bytes())?;
        self.secret(&format!("{name}-migration-url"), urls.migration.as_bytes())?;
        self.retained_secret(
            name,
            &format!("{name}-audit-key"),
            random_secret()?.as_bytes(),
        )?;
        let identity = self.database_identity(name);
        let mut config = match product {
            Product::Breg => {
                let authority = self
                    .input
                    .breg_authority_for(entry)
                    .expect("BReg authority");
                let (mut config, mut oidc) = shared_project_config(
                    plan,
                    entry,
                    name,
                    self.root,
                    package,
                    &authority.named_clients,
                    urls.transport,
                );
                if let Some(clients) = self.breg_client_declarations.get(entry.key()) {
                    oidc["clientActorKinds"] = json!(clients
                        .iter()
                        .map(|(client, declaration)| (client, declaration.kind))
                        .collect::<BTreeMap<_, _>>());
                }
                oidc["allowedAlgorithm"] = json!(if plan.jwks_uri().is_some() {
                    "RS256"
                } else {
                    "ES256"
                });
                oidc["accessTokenType"] = json!("at+jwt");
                oidc["scopeSeparator"] = json!(" ");
                oidc["maximumTokenLifetimeSeconds"] = json!(super::issuer::TOKEN_LIFETIME_SECONDS);
                oidc["leewayMilliseconds"] = json!(1000);
                oidc["jwksCache"] = json!({
                    "cacheTtlSeconds": 600, "negativeCacheTtlSeconds": 60,
                    "refreshCooldownSeconds": 30, "maximumDocumentBytes": 65536,
                    "attemptTimeoutMilliseconds": 5000, "outageToleranceSeconds": 0
                });
                config["apiVersion"] = json!(product.runtime_api_version());
                config["kind"] = json!("BRegRuntimeConfig");
                config["database"]["pool"] = json!({"maximumConnections": 4});
                config["database"]["roles"] = json!({
                    "runtime": url::Url::parse(&urls.runtime)?.username(),
                    "migration": url::Url::parse(&urls.migration)?.username(),
                });
                config["audit"]["destination"] = json!("file");
                config["audit"]["retentionDays"] = json!(90);
                config["listener"] = json!({"bind": bind});
                if name == entry.resource_name() && authority.requires_postgis {
                    config["listener"]["publicOrigin"] = json!(format!("http://{bind}"));
                }
                // The run initializes a disposable database under the development posture.
                let identity = bounded_breg_identity(identity);
                config["identity"] = json!({
                    "environment": "local", "instanceId": identity,
                    "databaseId": identity
                });
                if authority.encrypts_fields {
                    config["fieldEncryption"] = json!({"provider": {
                        "type": "local-file", "dekRef": secret_ref(&field_key_name(entry))
                    }});
                }
                let mut authority_claims = json!({"principal": authority.principal});
                if authority.purpose {
                    authority_claims["purpose"] = json!("registry_purpose");
                }
                config["authentication"] = json!({
                    "oidc": issuer_set(oidc),
                    "authorityClaims": authority_claims
                });
                config["cursor"] = json!({
                    "secretRef": self.retained_secret(name, &format!("{name}-cursor-key"), random_secret()?.as_bytes())?, "maximumAgeSeconds": 300
                });
                let bindings = match fs::read(
                    self.root
                        .join(format!("{}-hook-bindings.json", entry.resource_name())),
                ) {
                    Ok(bytes) => serde_json::from_slice::<Value>(&bytes)?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => json!({}),
                    Err(error) => return Err(error.into()),
                };
                config["destinations"] = json!({"hooks": bindings});
                if let Some(external) = &plan.external_breg {
                    external.configure(
                        |file, bytes| self.secret(file, bytes),
                        &self.input.project,
                        &plan.issuer,
                        &mut config,
                    )?;
                }
                config["operationalTimeouts"] = json!({
                    "httpRequestMilliseconds": 10000, "shutdownGraceMilliseconds": 1000,
                    "recordLockMilliseconds": 5000, "migrationLockMilliseconds": 30000,
                    "migrationStatementMilliseconds": 60000
                });
                config
            }
            Product::Casework => casework_config(
                plan,
                name,
                self.root,
                package,
                &identity,
                bind,
                urls.transport,
            ),
            Product::Messaging => {
                let mut config = messaging::messaging_config(
                    plan,
                    name,
                    self.root,
                    package,
                    &identity,
                    bind,
                    self.messaging_providers.as_ref(),
                    urls.transport,
                );
                let metrics = ReservedListener::bind((Ipv4Addr::LOCALHOST, 0))?;
                config["metricsListener"] = json!({"bind": metrics.local_addr()?.to_string()});
                *self.messaging_metrics.borrow_mut() = Some(metrics);
                config
            }
            Product::Evidence => {
                unreachable!("Evidence writes its runtime configuration by packaging")
            }
            _ => unreachable!("additional products write their own runtime configuration"),
        };
        config["authentication"]["callContext"] = self.call_context()?.verifier();
        if let Some(exchanges) = self
            .external_preview_session
            .as_ref()
            .and_then(|session| session.assertion_issuers_for(entry.key()))
        {
            if let Some(oidc) = config
                .pointer_mut("/authentication/oidc/issuers/main")
                .and_then(Value::as_object_mut)
            {
                admit_exchange_clients(oidc, exchanges);
            }
        }
        config["audit"]["path"] = json!(self.audit_path(name));
        if let Some(bindings) = &self.bindings {
            bindings.configure(product, &mut config);
            if let Some(door) = self
                .review_door
                .as_ref()
                .filter(|_| product == Product::Casework)
            {
                super::bindings::render_preview_review(
                    plan,
                    &door.origin,
                    &door.profile,
                    &mut config,
                );
            }
        }
        let path = self.root.join(format!("{name}-runtime.yaml"));
        write_private(&path, &generated_yaml(&config)?)?;
        Ok(path)
    }

    /// Reserve the preview function host before products start. The port is
    /// kept with the Coordinator state, like its issuer, because a live
    /// workflow binds the function host address.
    fn reserve_function_host(&mut self) -> Result<()> {
        self.reserve_preview_function_host(
            self.input
                .preview
                .as_ref()
                .is_some_and(|preview| preview.plan.serves_functions()),
        )
    }

    fn reserve_preview_function_host(&mut self, needed: bool) -> Result<()> {
        if !needed || self.function_host.is_some() {
            return Ok(());
        }
        let state = self.input.workflow_state(self.root);
        let listener = retained_loopback_listener(
            state.as_deref(),
            "preview-function-host-port",
            "the preview function host",
            "for resumable workflow connections",
        )?;
        let port = listener.local_addr()?.port();
        let key_ref = self.secret(FUNCTION_HOST_KEY, random_secret()?.as_bytes())?;
        let coordinator_machine = self.prepare_coordinator_machine()?;
        let mut coordinator_key_files = BTreeMap::new();
        for entry in self
            .input
            .plan
            .products
            .iter()
            .filter(|_| coordinator_machine.is_none())
        {
            if let Some(id) = entry
                .id
                .as_ref()
                .filter(|_| entry.product == Product::Coordinator)
            {
                let name = format!("{}-function-host-key", entry.resource_name());
                self.secret(&name, random_secret()?.as_bytes())?;
                coordinator_key_files.insert(id.clone(), self.root.join(name));
            }
        }
        self.function_host = Some(FunctionHost {
            claim: listener.claim(),
            listener: RefCell::new(Some(listener)),
            port,
            key_ref,
            key_file: self.root.join(FUNCTION_HOST_KEY),
            coordinator_key_files,
            coordinator_machine,
        });
        Ok(())
    }

    fn prepare_coordinator_machine(&self) -> Result<Option<CoordinatorMachine>> {
        let Some(build) = self.input.preview.as_ref().map(|preview| &preview.plan) else {
            return Ok(None);
        };
        let mut clients = Vec::new();
        let mut keys = BTreeMap::new();
        for product in &build.route_products {
            let Some(entry) = product
                .entry_in(&self.input.plan)
                .filter(|entry| entry.product == Product::Coordinator)
            else {
                continue;
            };
            let client_id = super::preview::coordinator_client(product.id.as_str());
            let scopes = build.functions_scopes(&client_id);
            if scopes.is_empty() {
                continue;
            }
            let key = registry_platform_crypto::generate_private_jwk(
                registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
            )?;
            let public_key = key.public();
            let key_ref = self.secret(
                &format!("{}-function-client-key", entry.resource_name()),
                &super::bindings::encode_private_jwk(&key)?,
            )?;
            keys.insert(entry.key().to_owned(), (client_id.clone(), key_ref));
            clients.push(super::bindings::PreviewCoordinatorClient {
                client_id,
                public_key,
                scopes,
            });
        }
        if clients.is_empty() {
            return Ok(None);
        }
        let state = self.product_state("coordinator");
        let gateway = retained_loopback_listener(
            state.as_deref(),
            "preview-function-gateway-port",
            "the preview's public function gateway",
            "for resumable workflow connections",
        )?;
        let origin = format!("http://{}", gateway.local_addr()?);
        let token_endpoint = retained_loopback_listener(
            state.as_deref(),
            "preview-function-token-port",
            "the token endpoint for the preview's functions",
            "for resumable workflow connections",
        )?
        .into_listener();
        let issuer = super::bindings::start_preview_coordinator_issuer(
            token_endpoint,
            self.issuer.as_ref().context("missing preview issuer")?,
            &self.input.plan.issuer,
            build
                .functions_audience()
                .context("missing functions audience")?,
            clients,
        )?;
        Ok(Some(CoordinatorMachine {
            gateway: RefCell::new(Some(gateway)),
            origin,
            issuer,
            keys,
        }))
    }

    fn coordinator_function_client(&self, entry: &plan::ProductPlan) -> Option<&(String, String)> {
        self.function_host
            .as_ref()?
            .coordinator_machine
            .as_ref()?
            .keys
            .get(entry.key())
    }

    /// Bind each `service-function` connection to the preview machine door.
    /// Its run-scoped OAuth client has scopes only for declared Coordinator callers.
    fn bind_service_functions(
        &self,
        entry: &plan::ProductPlan,
        connections: &mut Value,
    ) -> Result<()> {
        let Some(connections) = connections.as_object_mut() else {
            return Ok(());
        };
        for (id, connection) in connections {
            if connection["type"] != "service-function" {
                continue;
            }
            let host = self.function_host.as_ref().with_context(|| {
                format!("Coordinator connection {id} calls a service function, which needs the preview function host. Declare the function in service.yaml functions with callers.coordinator.")
            })?;
            let function = connection["function"]
                .as_str()
                .with_context(|| format!("Coordinator connection {id} names no function"))?;
            let preview = &self
                .input
                .preview
                .as_ref()
                .context("missing preview function policy")?
                .plan;
            let machine = host.coordinator_machine.as_ref();
            let client = self.coordinator_function_client(entry);
            let scope = format!("function:{function}");
            let callable = if preview.machine_callers.is_empty() {
                preview.machine_callable(function)
            } else {
                client.is_some_and(|(client_id, _)| {
                    preview.functions_scopes(client_id).contains(&scope)
                })
            };
            ensure!(
                callable,
                "Coordinator connection {id} binds function {function}, which the preview does not serve to Coordinator. Declare it in service.yaml functions with callers.coordinator."
            );
            let object = connection
                .as_object_mut()
                .context("a Coordinator connection must be a mapping")?;
            if let (Some(machine), Some((client_id, key_ref))) = (machine, client) {
                object.remove("hostKeyRef");
                object.insert(
                    "baseUrl".into(),
                    json!(format!("{}/api/machine/", machine.origin)),
                );
                object.insert("authorization".into(), json!({
                    "tokenEndpoint": machine.issuer.endpoint, "clientAssertionAudience": self.input.plan.issuer,
                    "clientId": client_id, "signingKeyRef": key_ref,
                    "resource": preview.functions_audience(), "scopes": [scope],
                }));
                continue;
            }
            object.remove("authorization");
            object.insert(
                "baseUrl".into(),
                json!(format!("http://127.0.0.1:{}/", host.port)),
            );
            let key_ref = if let Some(id) = &entry.id {
                let file = host.coordinator_key_files[id]
                    .file_name()
                    .and_then(std::ffi::OsStr::to_str)
                    .context("missing Coordinator project host key file name")?;
                secret_ref(file)
            } else {
                host.key_ref.clone()
            };
            object.insert("hostKeyRef".into(), json!(key_ref));
        }
        Ok(())
    }

    fn add_preview_function_host(
        &self,
        run_preview: &mut Value,
        build: &super::preview::BuildPlan,
    ) -> Result<()> {
        if build.serves_functions() {
            run_preview["functionHost"] = self.function_host_input()?;
        }
        Ok(())
    }

    /// Copy each secret the served functions declare, and each secret their
    /// webhooks name, from its development file into one owner-only run
    /// file, and name, for each function, the files of its own secrets. A
    /// webhook secret is for Session alone, so no function is named it.
    fn add_preview_function_secrets(
        &self,
        run_preview: &mut Value,
        build: &super::preview::BuildPlan,
        values: Option<&BTreeMap<LocalId, registry_platform_config::SecretReference>>,
        suffix: &str,
    ) -> Result<()> {
        let declared = &build.declared_secrets;
        if declared.is_empty() && build.webhook_secrets.is_empty() {
            return Ok(());
        }
        let values = values.context("missing preview secret values")?;
        let mut files = BTreeMap::new();
        for name in declared
            .values()
            .flatten()
            .chain(build.webhook_secrets.values())
        {
            if files.contains_key(name) {
                continue;
            }
            let reference = values
                .get(name)
                .with_context(|| format!("preview secret {} has no value", name.as_str()))?;
            let value = super::external_breg::private_fixture(&self.input.project, reference)?;
            let file = self.root.join(format!(
                "{}{suffix}{}",
                super::preview::SECRET_FILE_PREFIX,
                name.as_str()
            ));
            write_private(&file, &value)?;
            files.insert(name, file);
        }
        if declared.is_empty() {
            return Ok(());
        }
        run_preview["functionSecrets"] = json!(declared
            .iter()
            .map(|(function, names)| {
                let own = names
                    .iter()
                    .map(|name| (name, &files[&name]))
                    .collect::<BTreeMap<_, _>>();
                (function, own)
            })
            .collect::<BTreeMap<_, _>>());
        Ok(())
    }

    fn function_host_input(&self) -> Result<Value> {
        let host = self
            .function_host
            .as_ref()
            .context("missing preview function host reservation")?;
        let mut input = json!({"port": host.port, "keyFile": host.key_file});
        if !host.coordinator_key_files.is_empty() {
            input["coordinatorKeyFiles"] = json!(host.coordinator_key_files);
        }
        Ok(input)
    }

    fn product_state(&self, name: &str) -> Option<PathBuf> {
        self.input
            .project_state(self.root)
            .filter(|_| name != "breg-test")
    }

    fn database_identity(&self, name: &str) -> String {
        let id = self
            .input
            .project_key
            .as_deref()
            .filter(|_| name != "breg-test")
            .unwrap_or(&self.input.run_id);
        format!("dev-{id}-{name}")
    }

    fn audit_path(&self, name: &str) -> PathBuf {
        let state = self.product_state(name);
        state
            .as_deref()
            .unwrap_or(self.root)
            .join(format!("{name}-audit"))
            .join("audit.jsonl")
    }

    fn retained_secret(&self, product: &str, name: &str, fresh: &[u8]) -> Result<String> {
        let Some(state) = self.product_state(product) else {
            return self.secret(name, fresh);
        };
        let bytes = self.kept_key(&state, name, |path| write_private(path, fresh))?;
        self.secret(name, &bytes)
    }

    fn secret(&self, name: &str, bytes: &[u8]) -> Result<String> {
        write_private(&self.root.join(name), bytes)?;
        Ok(secret_ref(name))
    }

    fn tool(&self, product: Product, stage: &str, args: &[&std::ffi::OsStr]) -> Result<()> {
        self.tool_output(product, stage, args).map(drop)
    }

    /// Run a product tool and answer what it wrote to stdout.
    fn tool_output(
        &self,
        product: Product,
        stage: &str,
        args: &[&std::ffi::OsStr],
    ) -> Result<fs::File> {
        self.ensure_active()?;
        let mut arguments = vec![std::ffi::OsStr::new(stage)];
        arguments.extend_from_slice(args);
        if !matches!(
            (product, stage),
            (Product::Discovery | Product::Render, "package")
        ) {
            arguments.extend(["--format", "json"].map(std::ffi::OsStr::new));
        }
        run_logged_tool(
            &self.input.binaries[&product].tool,
            &arguments,
            self.root,
            (product.name(), stage),
            product == Product::Casework && has_run_source(&self.input.plan),
            || self.ensure_active(),
        )
    }

    /// Record every live runtime group for status diagnostics and manual
    /// cleanup evidence. Guards, not this record, own process lifetime.
    fn record_processes(&self) -> Result<()> {
        let entries: Vec<_> = self
            .children
            .iter()
            .map(|(kind, child)| (kind.clone(), child.id()))
            .collect();
        write_processes(self.root, &entries)
    }

    fn ready(&mut self, kind: RuntimeKind, base: &str, path: &str, wait: Duration) -> Result<()> {
        let end = Instant::now() + wait;
        let url = format!("{base}{path}");
        loop {
            self.ensure_active()?;
            self.ensure_alive(&kind)?;
            if self
                .runtime
                .block_on(async { self.http.get(&url).send().await })
                .is_ok_and(|response| kind.accepts_readiness(response.status()))
            {
                self.ensure_alive(&kind)?;
                return Ok(());
            }
            if Instant::now() >= end {
                // A child that exited during the last probe exited before the
                // deadline was observed: report the exit, not a missed deadline.
                self.ensure_alive(&kind)?;
                return Err(operational(anyhow::anyhow!(
                    "{} did not become ready{}",
                    kind.name(),
                    self.runtime_log_tail(&kind)
                )));
            }
            thread::sleep(POLL);
        }
    }

    /// Fail while waiting on `waiting`, naming whichever child exited.
    fn ensure_alive(&self, waiting: &RuntimeKind) -> Result<()> {
        for (kind, child) in &self.children {
            if child.exited()? {
                let detail = self.runtime_log_tail(kind);
                if kind == waiting {
                    bail!("{} exited before readiness{detail}", kind.name());
                }
                bail!(
                    "{} exited while {} was starting{detail}",
                    kind.name(),
                    waiting.name()
                );
            }
        }
        Ok(())
    }

    fn runtime_log_tail(&self, kind: &RuntimeKind) -> String {
        failure_detail(&log_path(self.root, &format!("{}-runtime", kind.name())))
    }

    pub(super) fn services_alive(&self) -> Result<bool> {
        for (kind, child) in &self.children {
            if child.exited()? {
                if kind == &RuntimeKind::DevUi {
                    bail!("ui.dev.command exited; check the development UI log and start the run again{}", self.runtime_log_tail(kind));
                }
                if kind == &RuntimeKind::ApplicationUi {
                    bail!(
                        "application UI forwarder exited{}",
                        self.runtime_log_tail(kind)
                    );
                }
                if kind == &RuntimeKind::Session {
                    bail!("Registry Session exited{}", self.runtime_log_tail(kind));
                }
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn ensure_active(&self) -> Result<()> {
        ensure!(
            !stopping(self.root, self.terminate),
            "development run was stopped"
        );
        if Instant::now() >= self.deadline {
            return Err(operational(anyhow::anyhow!(
                "development run did not start within five minutes"
            )));
        }
        Ok(())
    }

    pub(super) fn stop(&mut self) -> Result<()> {
        let mut failures = Vec::new();
        self.children.retain_mut(|(kind, child)| {
            if child.stop().is_err() {
                failures.push(kind.name());
                true
            } else {
                false
            }
        });
        // Drop reaped groups from the diagnostic record. Recovery waits on
        // guard locks and lifecycle receipts rather than signaling these IDs.
        self.record_processes()?;
        ensure!(failures.is_empty(), "cannot stop {}", failures.join(", "));
        let incomplete = guard::incomplete_launches(self.root)?;
        ensure!(
            incomplete.is_empty(),
            "process guards did not confirm cleanup for {}",
            incomplete.join(", ")
        );
        drop(self.bindings.take());
        drop(self.jwks.take());
        self.coordinator_issuers.clear();
        drop(self.gateway.take());
        drop(self.hook_receiver.take());
        self.signed_hook_sinks.clear();
        self.project_breg_hooks.clear();
        self.breg_event_triggers = None;
        Ok(())
    }

    pub(super) fn journey(
        &self,
        issuer: &Issuer,
        urls: &BTreeMap<String, String>,
        journey: &plan::Journey,
        session_origin: Option<&str>,
    ) -> Result<super::journey::JourneyReport> {
        let needs_session = journey.steps.iter().any(|step| {
            step.product == Product::Casework
                && step.person.as_ref().is_some_and(|actor| {
                    self.input
                        .preview_review_source
                        .as_ref()
                        .is_some_and(|source| source.actors.contains(actor))
                })
        });
        let session = if needs_session {
            session_origin
                .zip(self.journey_session.as_ref())
                .map(|(public_origin, (check_origin, binding))| -> Result<_> {
                    let binding = binding
                        .as_ref()
                        .map_err(|error| anyhow::anyhow!(error.clone()))?;
                    Ok(super::journey_session::Config {
                        public_origin: self
                            .input
                            .public_origin
                            .as_deref()
                            .unwrap_or(public_origin)
                            .to_owned(),
                        gateway_upstream: self
                            .input
                            .public_origin
                            .as_ref()
                            .map(|_| public_origin.to_owned()),
                        check_origin: check_origin.clone(),
                        issuer_origin: binding.issuer_origin.clone(),
                        external: binding.external,
                        sign_in_return: binding.sign_in_return.clone(),
                        casework_prefix: binding.casework_prefix.clone(),
                        casework_rewrite: binding.casework_rewrite.clone(),
                        run_id: self.input.run_id.clone(),
                    })
                })
                .transpose()?
        } else {
            None
        };
        super::journey::run(
            &self.input,
            issuer,
            &self.singleton_urls(urls),
            journey,
            super::journey::PreviewContext {
                session,
                sign_in_subjects: self
                    .external_preview_session
                    .as_ref()
                    .map(|external| &external.sign_in_subjects),
            },
            || self.ensure_active(),
        )
    }
}

/// Adds the run's external exchange clients to one issuer entry, each with the
/// stand-in authorities it may present. An entry that admits every client
/// keeps its keyword.
fn admit_exchange_clients(
    oidc: &mut serde_json::Map<String, Value>,
    exchanges: &BTreeMap<String, BTreeSet<String>>,
) {
    if let Some(allowed) = oidc.get_mut("allowedClients").and_then(Value::as_array_mut) {
        let mut clients: BTreeSet<String> = allowed
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        clients.extend(exchanges.keys().cloned());
        *allowed = clients.into_iter().map(Value::String).collect();
    }
    let assertion_issuers = oidc
        .entry("assertionIssuers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("assertionIssuers object");
    for (client, issuers) in exchanges {
        let entry = assertion_issuers
            .entry(client.clone())
            .or_insert_with(|| json!([]));
        let mut merged: BTreeSet<String> = entry
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        merged.extend(issuers.iter().cloned());
        *entry = json!(merged);
    }
}

fn bounded_breg_identity(identity: String) -> String {
    const MAXIMUM_BYTES: usize = 64;
    const HASH_PREFIX: &str = "dev-h-";
    if identity.len() <= MAXIMUM_BYTES {
        return identity;
    }
    // Keep existing database bindings. The hashed form uses a prefix that
    // cannot occur before the run or project key's lowercase hex digits.
    let digest = registry_platform_config::sha256_uri(identity.as_bytes());
    let hex = &digest["sha256:".len()..];
    format!("{HASH_PREFIX}{}", &hex[..MAXIMUM_BYTES - HASH_PREFIX.len()])
}

/// Coordinator binds the token endpoint into its live workflows. Keep the
/// local issuer address as long as those workflows can be resumed.
fn needs_stable_issuer(runtime: &Value, external_jwks: Option<&str>) -> bool {
    external_jwks.is_none()
        && runtime["connections"]
            .as_object()
            .is_some_and(|connections| {
                connections.values().any(|connection| {
                    ["authorization", "observationAuthorization"]
                        .iter()
                        .any(|field| connection[*field].is_object())
                })
            })
}

/// The listener of the issuer that the Coordinator project `name` gets its
/// tokens from. Every Coordinator project has an issuer of its own.
fn coordinator_issuer_listener(state: Option<&Path>, name: &str) -> Result<TcpListener> {
    retained_loopback_listener(
        state,
        &format!("{name}-issuer-port"),
        &format!("the {name} development issuer"),
        "for resumable workflow connections",
    )
    .map(ReservedListener::into_listener)
}

/// The run file holding the preview function host key.
pub(super) const FUNCTION_HOST_KEY: &str = "preview-function-host-key";

/// A loopback listener whose port is kept in the project state, so a resumed
/// run binds the same address its retained state names. A kept port that is in
/// use is an operational failure: the environment is at fault, not the project.
pub(super) fn retained_loopback_listener(
    state: Option<&Path>,
    name: &str,
    what: &str,
    kept_for: &str,
) -> Result<ReservedListener> {
    let listen = || -> Result<ReservedListener> {
        let Some(state) = state else {
            return Ok(ReservedListener::bind((Ipv4Addr::LOCALHOST, 0))?);
        };
        let file = state.join(name);
        if let Some(port) = super::retained_loopback_port(&file, what)? {
            return ReservedListener::bind((Ipv4Addr::LOCALHOST, port)).with_context(|| {
                format!("cannot bind {what} on loopback port {port}, which is kept {kept_for}. Free the port and start again. {CLEAN_START_HINT}")
            });
        }
        let listener = unkept_listener(&kept_loopback_ports(state)?, || {
            ReservedListener::bind((Ipv4Addr::LOCALHOST, 0))
        })?;
        #[cfg(test)]
        super::ports::keep_for_tests(listener.claim());
        write_private(&file, listener.local_addr()?.port().to_string().as_bytes())?;
        Ok(listener)
    };
    listen().map_err(operational)
}

/// Every port that this project state keeps, also for a listener that starts
/// later in this run. A file without a valid port is refused where its own
/// listener reads it.
fn kept_loopback_ports(state: &Path) -> Result<BTreeSet<u16>> {
    let mut ports = BTreeSet::new();
    for entry in fs::read_dir(state).context("cannot read the project state")? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().ends_with("-port") {
            let saved = fs::read_to_string(entry.path())
                .context("cannot read a kept port of the project state")?;
            ports.extend(saved.parse::<u16>().ok());
        }
    }
    Ok(ports)
}

/// A listener on a port outside `kept`. A refused listener stays open until
/// the choice is made, so the system offers another port the next time.
fn unkept_listener(
    kept: &BTreeSet<u16>,
    mut bind: impl FnMut() -> std::io::Result<ReservedListener>,
) -> Result<ReservedListener> {
    let mut refused = Vec::new();
    loop {
        let listener = bind()?;
        if !kept.contains(&listener.local_addr()?.port()) {
            return Ok(listener);
        }
        refused.push(listener);
    }
}

/// How long a test waits for the copies of a listener that it has closed.
#[cfg(test)]
const REBIND_WAIT: Duration = Duration::from_secs(30);

/// Bind the port of a listener that a server of this process has closed. A
/// process that a parallel test starts holds a copy of the listener until its
/// exec, and nothing announces that end, so this looks again until then. The
/// caller must keep the port claimed, or another test can take it for good.
#[cfg(test)]
pub(super) fn rebind<T>(mut bind: impl FnMut() -> Result<T>) -> T {
    let deadline = Instant::now() + REBIND_WAIT;
    loop {
        match bind() {
            Ok(bound) => return bound,
            Err(error) if Instant::now() >= deadline => panic!("{error:#}"),
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn log_path(root: &Path, name: &str) -> PathBuf {
    root.join("logs").join(format!("{name}.log"))
}

pub(super) fn valid_health_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains(['?', '#', '\\'])
        && !path.chars().any(char::is_control)
}

/// Open the owner-only log for one product stage, appending to earlier output.
fn open_log(root: &Path, name: &str) -> Result<fs::File> {
    let directory = root.join("logs");
    match private_directory(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("cannot create the development log directory"),
    }
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(log_path(root, name))
        .with_context(|| format!("cannot open the {name} log"))
}

const LOG_TAIL_LINES: usize = 20;
const LOG_TAIL_BYTES: u64 = 4096;

/// The last lines of a log, at most 4 KiB, decoded lossily. An unreadable
/// log yields an empty tail; the caller reports the path either way.
fn log_tail(path: &Path) -> String {
    let Ok(mut file) = fs::File::open(path) else {
        return String::new();
    };
    let mut bytes = Vec::new();
    let read = file
        .metadata()
        .map(|meta| meta.len())
        .and_then(|length| file.seek(SeekFrom::Start(length.saturating_sub(LOG_TAIL_BYTES))))
        .and_then(|_| file.take(LOG_TAIL_BYTES).read_to_end(&mut bytes));
    if read.is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<_> = text.lines().collect();
    lines[lines.len().saturating_sub(LOG_TAIL_LINES)..]
        .join("\n")
        .trim()
        .to_owned()
}

/// The suffix appended to a stage failure: the log path and its last lines.
fn failure_detail(path: &Path) -> String {
    let tail = log_tail(path);
    if tail.is_empty() {
        format!(" (log: {})", path.display())
    } else {
        format!(" (log: {}); last lines:\n{tail}", path.display())
    }
}

/// The JSON report a successful tool wrote to `output`.
fn tool_document(output: &mut fs::File) -> Result<Value> {
    output.rewind()?;
    let mut bytes = Vec::new();
    output.take(MAX_TOOL_REPORT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_TOOL_REPORT,
        "product report exceeds the run limit"
    );
    serde_json::from_slice(&bytes).context("invalid product report")
}

/// The open work one `bregctl apply` report says it blocked, by reason, or
/// `None` when it blocked nothing.
fn blocked_open_work(project: &str, applied: &Value) -> Result<Option<Value>> {
    let settled = &applied["blockedOpenWork"];
    let mut reasons = BTreeMap::<String, u64>::new();
    for (reason, count) in settled["proposals"]
        .as_object()
        .context("bregctl apply reported no blocked Proposals")?
    {
        reasons.insert(
            reason.clone(),
            count.as_u64().context("invalid blocked Proposal count")?,
        );
    }
    let runs = settled["importRuns"]
        .as_u64()
        .context("bregctl apply reported no blocked import runs")?;
    let blocked = reasons.values().sum::<u64>() + runs;
    Ok((blocked > 0).then(|| {
        json!({
            "project": project,
            "blocked": blocked,
            "proposals": reasons,
            "importRuns": runs,
        })
    }))
}

/// The open work one `caseworkctl apply` report says it blocked, or `None` when
/// it blocked nothing. An unchanged project activates nothing, so the work its
/// report counts was blocked and reported by an earlier start.
fn blocked_casework(applied: &Value) -> Result<Option<Value>> {
    if applied["change"] == "none" {
        return Ok(None);
    }
    let count = |kind: &str| {
        applied["effects"]["openWork"][kind]["blocked"]
            .as_u64()
            .with_context(|| format!("caseworkctl apply reported no open {kind}"))
    };
    let reviews = count("reviews")?;
    let deliveries = count("completionDeliveries")?;
    let blocked = reviews + deliveries;
    Ok((blocked > 0).then(|| {
        json!({
            "project": "casework",
            "blocked": blocked,
            "reviews": reviews,
            "completionDeliveries": deliveries,
        })
    }))
}

/// Run a product tool with its stderr in `<root>/logs/<name>.log`. Stdout is
/// the JSON report, which supplies the diagnostic codes of a failure and which
/// a success answers.
fn run_logged_tool(
    binary: &Path,
    args: &[&std::ffi::OsStr],
    root: &Path,
    (product, stage): (&str, &str),
    retain_receipt: bool,
    active: impl Fn() -> Result<()>,
) -> Result<fs::File> {
    let name = format!("{product}-{stage}");
    let mut output = tempfile::tempfile_in(root)?;
    let mut command =
        guard::Command::new(root, &format!("tool-{name}"), binary).map_err(operational)?;
    let mut child = command
        .args(args)
        .stdout(output.try_clone()?)
        .stderr(open_log(root, &name)?)
        .spawn()
        .with_context(|| format!("cannot start {product} {stage}"))
        .map_err(operational)?;
    let status = wait_for_guarded_tool(&mut child, active)?;
    logged_tool_result(status, &mut output, root, (product, stage))?;
    if retain_receipt {
        retain_tool_receipt(&mut output, root, product, stage)?;
    }
    Ok(output)
}

fn spawn_guarded_tool(
    binary: &Path,
    args: &[&std::ffi::OsStr],
    root: &Path,
    (product, stage): (&str, &str),
    stdout: Stdio,
    stderr: Stdio,
) -> Result<guard::Child> {
    guard::Command::new(root, &format!("tool-{product}-{stage}"), binary)
        .map_err(operational)?
        .args(args)
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .with_context(|| format!("cannot start {product} {stage}"))
        .map_err(operational)
}

fn retain_tool_receipt(
    output: &mut fs::File,
    root: &Path,
    product: &str,
    stage: &str,
) -> Result<()> {
    output.rewind()?;
    let mut bytes = Vec::new();
    output.take(MAX_TOOL_REPORT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_TOOL_REPORT,
        "product receipt exceeds the run limit"
    );
    let report: Value = serde_json::from_slice(&bytes).context("invalid product receipt")?;
    let command = if stage == "provider" {
        "provider-pair"
    } else {
        stage
    };
    ensure!(
        report["ok"] == true
            && report["command"] == command
            && report["status"] == "complete"
            && report["kind"] == "CaseworkReport"
            && report["apiVersion"] == CASEWORK_REPORT_API_VERSION,
        "product did not return its exact successful receipt"
    );
    write_private(
        &root.join(format!("{product}-{stage}-receipt.json")),
        &bytes,
    )
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub(super) struct LoggedToolFailure {
    message: String,
    codes: BTreeSet<String>,
    /// The live runs a Coordinator refusal counts, and those it names.
    conflicting_runs: (u64, Vec<String>),
    status: ExitStatus,
}

impl LoggedToolFailure {
    pub(super) fn operational(&self) -> bool {
        registry_cli_report::Status::from_exit(self.status.code().unwrap_or(3) as u8)
            == registry_cli_report::Status::OperationalFailure
    }
}

/// BReg refuses to apply a package while it keeps a delivery for a binding the
/// run no longer writes, so its refusal names the way out. With the package
/// unchanged it starts and holds the delivery.
fn explain_kept_hooks<T>(result: Result<T>) -> Result<T> {
    result.map_err(|error| {
        let kept = error
            .downcast_ref::<LoggedToolFailure>()
            .is_some_and(|failure| failure.codes.contains(KEPT_HOOKS_CODE));
        if !kept {
            return error;
        }
        error.context(format!("BReg did not start. It keeps events for a hook destination that has since lost its Coordinator trigger, gained one or been removed. Editing the hook's projection or the trigger's dataSchema also disconnects them, without removing either. Restore the trigger and the hook as they were and start the project, so that BReg delivers the events. While it runs, list those BReg gave up on with bregctl hook list --posture development --runtime-config FILE, where FILE is runtimeConfigs.breg in the start report, and settle each with bregctl hook replay or bregctl hook discard and the same two options. Then make the change again. {CLEAN_START_HINT}"))
    })
}

/// Ends in a space, because more advice follows it.
const KEEP_DATA_HINT: &str = "The data is unchanged. Undo these changes and start again to keep using it. A development run cannot apply the reviewed migration that they need. To keep data across such a change, use a registry that you operate; the development data does not move there. Start with rstack breg migration draft: https://docs.registrystack.org/operate/breg-changes/. ";

fn retained_breg_refusal(
    error: anyhow::Error,
    has_baseline: bool,
    changes: &[String],
) -> anyhow::Error {
    let retention_refusal = error
        .downcast_ref::<LoggedToolFailure>()
        .is_some_and(|failure| {
            failure.codes.iter().any(|code| {
                matches!(
                    code.as_str(),
                    "migration.review.required"
                        | "migration.change.unsupported"
                        | "migration.rehearsal.baseline-fingerprint-drift"
                        | "migration.rehearsal.baseline-unavailable"
                        | "migration.rehearsal.baseline-not-reproducible"
                        | "migration.rehearsal.baseline-roles-missing"
                        | "apply.package.active-mismatch"
                        | "apply.package.fingerprint-mismatch"
                        | "apply.successor.roles-differ"
                )
            })
        });
    let needs_reviewed_migration = error
        .downcast_ref::<LoggedToolFailure>()
        .is_some_and(|failure| failure.codes.contains("migration.review.required"));
    if has_baseline && retention_refusal {
        let keep = if needs_reviewed_migration {
            KEEP_DATA_HINT
        } else {
            ""
        };
        error.context(format!(
            "BReg refused changes to the retained package ({}). {keep}{CLEAN_START_HINT}",
            changes.join(", ")
        ))
    } else {
        error
    }
}

/// `coordinatorctl apply` has no upgrade for a database of another version, and
/// the run names the namespace, so only a clean start gets past its refusal. A
/// live run continues only with its original connections.
fn retained_coordinator_refusal(error: anyhow::Error) -> anyhow::Error {
    const NAMED_RUNS: usize = 5;
    let Some(failure) = error.downcast_ref::<LoggedToolFailure>() else {
        return error;
    };
    if failure
        .codes
        .contains("coordinator.command.live-binding-conflict")
    {
        let (total, runs) = &failure.conflicting_runs;
        let shown = runs.len().min(NAMED_RUNS);
        let more = total.saturating_sub(shown as u64);
        let named = match (shown, more) {
            (0, _) => String::new(),
            (_, 0) => format!(" ({})", runs[..shown].join(", ")),
            _ => format!(" ({} and {more} more)", runs[..shown].join(", ")),
        };
        error.context(format!("Coordinator keeps live workflow runs{named} that are bound to other connections than this start gives them: an address, a client, an issuer or scopes changed. If you changed a connection of the workflow, change it back and start again. The runs then continue, and you can finish them before you make the change. Runs from an rstack dev version that did not keep its addresses cannot continue. {CLEAN_START_HINT}"))
    } else if failure.codes.contains("deployment.refused") {
        error.context(format!("Coordinator refused its deployment. If an earlier version last ran this project, this version cannot use the Coordinator data it kept, and there is no upgrade in place. A clean start deletes the kept data of every product in this development project. {CLEAN_START_HINT}"))
    } else {
        error
    }
}

fn logged_tool_result(
    status: ExitStatus,
    output: &mut fs::File,
    root: &Path,
    (product, stage): (&str, &str),
) -> Result<()> {
    if status.success() {
        return Ok(());
    }
    output.rewind()?;
    let mut bytes = Vec::new();
    output.take(MAX_TOOL_REPORT + 1).read_to_end(&mut bytes)?;
    let report = (bytes.len() as u64 <= MAX_TOOL_REPORT)
        .then(|| serde_json::from_slice::<Value>(&bytes).ok())
        .flatten();
    if product == "breg" && stage == "test" {
        // The tool's own report is the failure record; the runner adds nothing.
        ensure!(
            bytes.len() as u64 <= MAX_TOOL_REPORT,
            "the breg test report exceeds the run limit"
        );
        write_private(&root.join("logs/breg-test-report.json"), &bytes)?;
    }
    let detail = failure_detail(&log_path(root, &format!("{product}-{stage}")));
    // The report holds the findings, and stderr is often empty beside it.
    open_log(root, &format!("{product}-{stage}"))?.write_all(&bytes)?;
    let shown = report_codes(bytes.as_slice())?;
    let codes = report
        .as_ref()
        .and_then(|report| report["diagnostics"].as_array())
        .into_iter()
        .flatten()
        .filter(|item| item["severity"] == "error")
        .filter_map(|item| item["code"].as_str().map(str::to_owned))
        .collect();
    let conflict = report.as_ref().map(|report| &report["conflictingRuns"]);
    let conflicting_runs = (
        conflict
            .and_then(|conflict| conflict["total"].as_u64())
            .unwrap_or_default(),
        conflict
            .and_then(|conflict| conflict["runIds"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|run| run.as_str().map(str::to_owned))
            .collect(),
    );
    Err(LoggedToolFailure {
        message: format!("{product} {stage} failed{shown}{detail}"),
        status,
        codes,
        conflicting_runs,
    }
    .into())
}

/// Exercise the log/result boundary in unit tests without routing a shell
/// through the Rust test harness as if it were a host CLI. The rstack
/// `dev_run` integration test covers the real hidden guard dispatch.
#[cfg(test)]
fn run_logged_tool_direct(
    binary: &Path,
    args: &[&std::ffi::OsStr],
    root: &Path,
    (product, stage): (&str, &str),
) -> Result<()> {
    let name = format!("{product}-{stage}");
    let mut output = tempfile::tempfile_in(root)?;
    let mut child = child_command(binary)
        .args(args)
        .stdout(output.try_clone()?)
        .stderr(open_log(root, &name)?)
        .spawn()?;
    let status = wait_for_tool(&mut child, || Ok(()))?;
    logged_tool_result(status, &mut output, root, (product, stage))
}

/// Record each runtime process group for diagnostics and an operator's manual
/// cleanup decision. Children start as group leaders, so the group ID is the
/// PID.
fn write_processes(root: &Path, children: &[(RuntimeKind, u32)]) -> Result<()> {
    let entries: Vec<_> = children
        .iter()
        .map(|(kind, pid)| match kind {
            RuntimeKind::Product(product) => {
                json!({"product": product.name(), "pid": pid, "pgid": pid})
            }
            RuntimeKind::Project { id, .. } => json!({"product": id, "pid": pid, "pgid": pid}),
            RuntimeKind::SourceMock { .. }
            | RuntimeKind::Application
            | RuntimeKind::ApplicationUi
            | RuntimeKind::DevUi
            | RuntimeKind::Session => {
                json!({"application": kind.name(), "pid": pid, "pgid": pid})
            }
        })
        .collect();
    write_private(&root.join("processes.json"), &serde_json::to_vec(&entries)?)
}

/// The reference to the secret the run writes as `name` in its directory.
fn secret_ref(name: &str) -> String {
    format!("secret:file/{name}")
}

fn product_check_arguments(product: Product, project: &Path) -> Vec<&std::ffi::OsStr> {
    match product {
        Product::Render => vec!["--bundle".as_ref(), project.as_os_str()],
        _ => vec![project.as_os_str()],
    }
}

fn additional_package_arguments<'a>(
    product: Product,
    project: &'a Path,
    package: &'a Path,
) -> Vec<&'a std::ffi::OsStr> {
    let mut args = Vec::new();
    if product == Product::Render {
        args.push("--bundle".as_ref());
    }
    args.extend([
        project.as_os_str(),
        "--output".as_ref(),
        package.as_os_str(),
    ]);
    args
}

fn breg_package_arguments<'a>(
    project: &'a Path,
    receipt: &'a Path,
    build: &'a Path,
) -> [&'a std::ffi::OsStr; 7] {
    [
        project.as_os_str(),
        "--test-receipt".as_ref(),
        receipt.as_os_str(),
        "--output".as_ref(),
        build.as_os_str(),
        "--posture".as_ref(),
        super::DEVELOPMENT.as_ref(),
    ]
}

/// The members both products' runtime configurations share, and the OIDC
/// settings each completes. They name the run's secrets by reference only:
/// `config` writes the secrets beside them.
fn shared_config(
    plan: &Plan,
    product: Product,
    name: &str,
    root: &Path,
    package: &Path,
    extra_clients: &BTreeSet<String>,
    database_transport: DatabaseTransport,
) -> (Value, Value) {
    shared_project_config(
        plan,
        plan.product(product),
        name,
        root,
        package,
        extra_clients,
        database_transport,
    )
}

/// The shared database block for the run's `{name}-runtime-url` and
/// `{name}-migration-url` files under `root`, reached over `transport`.
pub(super) fn database_config(root: &Path, name: &str, transport: DatabaseTransport) -> Value {
    let mut database = json!({
        "runtimeUrlRef": secret_ref(&format!("{name}-runtime-url")),
        "migrationUrlRef": secret_ref(&format!("{name}-migration-url"))
    });
    match transport {
        DatabaseTransport::LoopbackPlaintext => database["transport"] = json!("loopback-plaintext"),
        DatabaseTransport::PrivateNetworkPlaintext => {
            database["transport"] = json!("private-network-plaintext");
        }
        DatabaseTransport::VerifiedTls if root.join("postgres-ca").is_file() => {
            database["caBundleRef"] = json!(secret_ref("postgres-ca"));
        }
        DatabaseTransport::VerifiedTls => {}
    }
    database
}

fn shared_project_config(
    plan: &Plan,
    entry: &plan::ProductPlan,
    name: &str,
    root: &Path,
    package: &Path,
    extra_clients: &BTreeSet<String>,
    database_transport: DatabaseTransport,
) -> (Value, Value) {
    let product = entry.product;
    let clients: BTreeSet<_> = plan
        .people
        .values()
        .chain(plan.function_identities.values())
        .filter(|person| person.grant_for(entry).is_some())
        .map(|person| person.client.as_str())
        .chain(
            plan.application
                .iter()
                .filter(|_| {
                    matches!(
                        product,
                        Product::Breg | Product::Casework | Product::Messaging
                    )
                })
                .map(|application| application.client.as_str()),
        )
        .chain(extra_clients.iter().map(String::as_str))
        .collect();
    let oidc = json!({
        "issuer": plan.issuer,
        "audience": entry.audience,
        "allowedClients": clients,
        "scopeClaim": "scope",
        "jwksSource": plan.jwks_uri().map_or_else(
            || json!({"type": "test-issuer", "documentRef": secret_ref("jwks")}),
            |uri| json!({"type": "uri", "uri": uri}),
        )
    });
    let database = database_config(root, name, database_transport);
    let audit = json!({
        "hashKeyRef": secret_ref(&format!("{name}-audit-key")),
        "hashKeyCustody": "development-generated",
        "path": root.join(format!("{name}-audit")).join("audit.jsonl"),
        "retentionDays": 90,
    });
    let config = json!({
        "package": {"root": package},
        "secretProviders": {"file": {"root": root}},
        "database": database,
        "audit": audit,
    });
    (config, oidc)
}

pub(super) const BREG_CLIENT_KIND_CONFLICT: &str = "rstack.dev.breg-client-kind-conflict";

#[derive(serde::Serialize)]
pub(super) struct BregClientDeclaration {
    kind: ActorKind,
    profiles: BTreeSet<String>,
}

type BregClientDeclarations = BTreeMap<String, BTreeMap<String, BregClientDeclaration>>;

impl Plan {
    pub(super) fn breg_client_declarations(&self) -> Result<BregClientDeclarations> {
        let mut projects = BTreeMap::new();
        if self.external_jwks_uri.is_some()
            || !(self.issuer == "run" || is_loopback_run_issuer(&self.issuer))
        {
            return Ok(projects);
        }
        for entry in self
            .products
            .iter()
            .filter(|entry| entry.product == Product::Breg)
        {
            let browser_client = self
                .application
                .as_ref()
                .filter(|_| entry.id.is_none())
                .map(|application| application.client.as_str());
            let mut candidates = BTreeMap::new();
            let mut uses = Vec::new();
            let people = self.people.iter().map(|(alias, person)| {
                (
                    person,
                    browser_client.filter(|_| self.browser_eligible(alias, person)),
                )
            });
            let functions = self
                .function_identities
                .values()
                .map(|identity| (identity, None));
            for (person, browser_client) in people.chain(functions) {
                let Some(role) = person
                    .grant_for(entry)
                    .and_then(|grant| grant.breg_role.as_ref())
                else {
                    continue;
                };
                for client in std::iter::once(person.client.as_str()).chain(browser_client) {
                    if !role.scope_free_profiles.is_empty() {
                        let declaration =
                            candidates.entry(client.to_owned()).or_insert_with(|| {
                                BregClientDeclaration {
                                    kind: role.kind,
                                    profiles: BTreeSet::new(),
                                }
                            });
                        declaration
                            .profiles
                            .extend(role.scope_free_profiles.iter().cloned());
                    }
                    uses.push((client, role.kind));
                }
            }
            for (client, kind) in uses {
                if candidates
                    .get(client)
                    .is_some_and(|declaration| declaration.kind != kind)
                {
                    bail!("{BREG_CLIENT_KIND_CONFLICT}: BReg client {client} carries incompatible role kinds in {}.", entry.key());
                }
            }
            if !candidates.is_empty() {
                projects.insert(entry.key().to_owned(), candidates);
            }
        }
        Ok(projects)
    }
}

/// The issuer set a product reads: the run issuer as its one entry, `main`.
pub(super) fn issuer_set(entry: Value) -> Value {
    json!({"issuers": {"main": entry}})
}

/// The Casework runtime configuration the run writes, before its bindings.
/// `check` renders it with stand-in paths, so the configuration Casework
/// checks is the one `start` writes.
fn casework_config(
    plan: &Plan,
    name: &str,
    root: &Path,
    package: &Path,
    identity: &str,
    bind: &str,
    database_transport: DatabaseTransport,
) -> Value {
    let (mut config, mut oidc) = shared_config(
        plan,
        Product::Casework,
        name,
        root,
        package,
        &BTreeSet::new(),
        database_transport,
    );
    config["apiVersion"] = json!(Product::Casework.runtime_api_version());
    config["kind"] = json!("CaseworkRuntimeConfig");
    oidc["maximumTokenLifetimeSeconds"] = json!(super::issuer::TOKEN_LIFETIME_SECONDS);
    config["listener"] = json!({"bind": bind, "tlsTermination": "loopback-plaintext"});
    config["identity"] = json!({"databaseId": identity});
    // Casework reads its issuers as a set, and the run has one.
    config["authentication"] = json!({"oidc": issuer_set(oidc)});
    config
}

fn authored_document(path: &Path) -> Result<Value> {
    Ok(authored_tree(path)?.to_json_value())
}

// Product configs list clients as values and name client-specific rules by
// object key. Check both so sign-in-only credentials never match either form.
fn names_client(config: &Value, reserved: &str) -> bool {
    match config {
        Value::String(value) => value == reserved,
        Value::Array(values) => values.iter().any(|value| names_client(value, reserved)),
        Value::Object(properties) => {
            properties.contains_key(reserved)
                || properties
                    .values()
                    .any(|value| names_client(value, reserved))
        }
        _ => false,
    }
}

fn authored_tree(path: &Path) -> Result<Node> {
    use registry_platform_yaml::{Reader, MAXIMUM_DOCUMENT_BYTES};
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAXIMUM_DOCUMENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAXIMUM_DOCUMENT_BYTES,
        "project document exceeds the development limit"
    );
    Reader::new(path.display().to_string())
        .scan(&bytes)?
        .context("project document is empty")
}

fn random_key_bytes() -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| anyhow::anyhow!("cannot generate a local key"))?;
    Ok(bytes)
}

fn random_secret() -> Result<zeroize::Zeroizing<String>> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let bytes = random_key_bytes()?;
    let mut encoded = zeroize::Zeroizing::new(String::new());
    URL_SAFE_NO_PAD.encode_string(bytes.as_slice(), &mut encoded);
    Ok(encoded)
}

/// Copies a project into the run. The copy is private to the owner whatever
/// the caller's umask, because products refuse a secret directory that other
/// users can read. Copied files are writable so provider pairing can update
/// them in place.
fn copy_project(source: &Path, target: &Path) -> Result<()> {
    copy_directory(source, target, "Casework project", &|_| {
        "Casework project contains a symlink or non-file entry".to_owned()
    })
}

/// Copies the directory `source`, which refusals call `what`, within the
/// limits of [`copy_project`]. `not_a_file` words the refusal of an entry that
/// is neither a directory nor a regular file.
fn copy_directory(
    source: &Path,
    target: &Path,
    what: &str,
    not_a_file: &dyn Fn(&Path) -> String,
) -> Result<()> {
    fn copy_dir(
        source: &Path,
        target: &Path,
        what: &str,
        not_a_file: &dyn Fn(&Path) -> String,
        depth: usize,
        count: &mut usize,
        bytes: &mut u64,
    ) -> Result<()> {
        ensure!(depth <= 16, "{what} directories exceed the depth limit");
        super::private_directory(target)?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            if entry.file_name() == ".git" {
                continue;
            }
            *count += 1;
            ensure!(*count <= 256, "{what} exceeds the file count limit");
            let info = fs::symlink_metadata(entry.path())?;
            let destination = target.join(entry.file_name());
            if info.is_dir() {
                copy_dir(
                    &entry.path(),
                    &destination,
                    what,
                    not_a_file,
                    depth + 1,
                    count,
                    bytes,
                )?;
            } else {
                ensure!(info.is_file(), not_a_file(&entry.path()));
                *bytes = bytes.saturating_add(info.len());
                ensure!(
                    *bytes <= 32 * 1024 * 1024,
                    "{what} exceeds the copy size limit"
                );
                fs::copy(entry.path(), &destination)?;
                let owner_only = 0o600 | (info.permissions().mode() & 0o100);
                fs::set_permissions(&destination, fs::Permissions::from_mode(owner_only))?;
            }
        }
        Ok(())
    }
    copy_dir(source, target, what, not_a_file, 0, &mut 0, &mut 0)
}

/// Copies what `coordinatorctl check` reads of the Coordinator `project` to
/// the new directory `target`: the YAML files of its root and of `fixtures/`,
/// `procedure.bpmn`, the installed `packs/`, and the assets its `workflow`
/// declares. The check refuses a directory inside `fixtures/`, so the copy
/// keeps one there, empty. It also refuses a drawing that the workflow does not
/// name, so the copy keeps that one too.
fn copy_coordinator_check_files(project: &Path, workflow: &Value, target: &Path) -> Result<()> {
    fn not_a_file(path: &Path) -> String {
        format!(
            "the Coordinator project entry {} is not a regular file, so the run cannot check a copy of the project. Replace it with a regular file.",
            path.display()
        )
    }
    fn copy_yaml_files(source: &Path, target: &Path, directories: bool) -> Result<()> {
        private_directory(target)?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                if directories {
                    private_directory(&target.join(entry.file_name()))?;
                }
                continue;
            }
            if !matches!(
                path.extension().and_then(|value| value.to_str()),
                Some("yaml" | "yml")
            ) {
                continue;
            }
            ensure!(kind.is_file(), not_a_file(&path));
            fs::copy(&path, target.join(entry.file_name()))?;
        }
        Ok(())
    }
    copy_yaml_files(project, target, false)?;
    let fixtures = project.join("fixtures");
    if let Ok(info) = fs::symlink_metadata(&fixtures) {
        ensure!(
            info.is_dir(),
            "the Coordinator project entry {} is not a directory, so the run cannot check a copy of the project. Replace it with a directory of fixture files.",
            fixtures.display()
        );
        copy_yaml_files(&fixtures, &target.join("fixtures"), true)?;
    }
    let drawing = project.join("procedure.bpmn");
    if let Ok(info) = fs::symlink_metadata(&drawing) {
        ensure!(info.is_file(), not_a_file(&drawing));
        fs::copy(&drawing, target.join("procedure.bpmn"))?;
    }
    let packs = project.join("packs");
    if let Ok(info) = fs::symlink_metadata(&packs) {
        ensure!(
            info.is_dir(),
            "the Coordinator project entry {} is not a directory, so the run cannot check a copy of the project. Replace it with a directory of installed packs.",
            packs.display()
        );
        copy_directory(
            &packs,
            &target.join("packs"),
            "the Coordinator packs directory",
            &not_a_file,
        )?;
    }
    let root = project.canonicalize()?;
    for asset in ["contracts", "transforms"]
        .iter()
        .filter_map(|member| workflow[member].as_object())
        .flat_map(serde_json::Map::values)
        .filter_map(|declared| declared["source"].as_str())
    {
        let relative = Path::new(asset);
        // The check reports an asset it cannot read, at the entry naming it.
        let Ok(source) = root.join(relative).canonicalize() else {
            continue;
        };
        let destination = target.join(relative);
        if !relative
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
            || !source.starts_with(&root)
            || !source.is_file()
            || destination.exists()
        {
            continue;
        }
        fs::create_dir_all(destination.parent().context("asset has no directory")?)?;
        fs::copy(&source, &destination)?;
    }
    Ok(())
}

pub(super) struct ProductInspection {
    pub(super) preview_review_source: Option<PreviewReviewSource>,
    pub(super) breg_projects: BTreeMap<LocalId, BregAuthority>,
    pub(super) breg_authority: Option<BregAuthority>,
    pub(super) casework_principals: BTreeMap<String, String>,
    pub(super) rules: Rules,
}

#[derive(Debug, thiserror::Error)]
#[error("{reason}")]
pub(super) struct InspectionUnavailable {
    field: String,
    location: Option<registry_platform_yaml::Source>,
    reason: String,
    remedy: String,
}

impl InspectionUnavailable {
    pub(super) fn new(field: &str, reason: &str, remedy: &str) -> Self {
        Self {
            field: field.to_owned(),
            location: None,
            reason: reason.to_owned(),
            remedy: remedy.to_owned(),
        }
    }

    pub(super) fn field(&self) -> &str {
        &self.field
    }

    /// The authored file and position of the field, once located.
    pub(super) fn location(&self) -> Option<&registry_platform_yaml::Source> {
        self.location.as_ref()
    }

    /// The same refusal at the authored location of its native plan field.
    pub(super) fn at(mut self, field: &str, location: registry_platform_yaml::Source) -> Self {
        field.clone_into(&mut self.field);
        self.location = Some(location);
        self
    }

    pub(super) fn reason(&self) -> &str {
        &self.reason
    }

    pub(super) fn remedy(&self) -> &str {
        &self.remedy
    }
}

/// The error for an inspection that could not complete. An interrupt is the
/// operator's request and stays as it is. Any other failure is an unavailable
/// inspection whose reason keeps the cause; the cause comes from spawning the
/// tool, its timeout, temporary files and the report parse, and none of those
/// messages carries a configured value.
pub(super) fn inspection_failed(
    product: Product,
    field: &str,
    action: &str,
    error: anyhow::Error,
    terminate: &AtomicBool,
) -> anyhow::Error {
    if terminate.load(Ordering::Relaxed) {
        return error;
    }
    inspection_unavailable(product, field, action, error)
}

fn inspection_unavailable(
    product: Product,
    field: &str,
    action: &str,
    error: anyhow::Error,
) -> anyhow::Error {
    let (tool, variable) = super::product_tool_info(product);
    InspectionUnavailable::new(
        field,
        &format!("The selected `{tool}` helper could not {action}: {error:#}."),
        &format!(
            "Install the matching {} tools or provide {variable}, then run the check again.",
            product.name()
        ),
    )
    .into()
}

struct SelectedProduct {
    field: String,
    root: PathBuf,
}

/// Check that the canonical-review starter is paired with its BReg project.
pub(super) fn require_canonical_review_pair(root: &Path, plan: &Plan) -> Result<()> {
    if plan.bindings.casework_context_provider.is_some() {
        return Ok(());
    }
    let Some(project) = product_root(root, plan, Product::Casework)? else {
        return Ok(());
    };
    let policy = authored_document(&project.root.join("casework.yaml"))?;
    let provider = &policy["contextProviders"]["facility-proposal-context"];
    ensure!(
        policy["project"]["id"] != "canonical-review" || provider.is_null() || !provider["description"].is_null(),
        "Canonical review needs its facility-registry BReg project paired with `caseworkctl provider pair PROJECT --provider-id facility-proposal-context --breg-package BREG_PACKAGE --action-id correct-address --apply`."
    );
    Ok(())
}

/// Whether the project's Messaging providers need the run to start Mailpit.
pub(super) fn needs_mailpit(root: &Path, plan: &Plan) -> Result<bool> {
    messaging::needs_mailpit(root, plan)
}

pub(super) fn inspect(
    root: &Path,
    plan: &Plan,
    preview: Option<&super::preview::BuildPlan>,
    review_access: Option<&Value>,
    terminate: &AtomicBool,
) -> Result<ProductInspection> {
    inspect_with(
        root,
        plan,
        preview,
        review_access,
        terminate,
        super::product_tool,
    )
}

pub(super) fn inspect_with(
    root: &Path,
    plan: &Plan,
    preview: Option<&super::preview::BuildPlan>,
    review_access: Option<&Value>,
    terminate: &AtomicBool,
    tool: impl Fn(Product) -> Result<PathBuf>,
) -> Result<ProductInspection> {
    let mut breg_authority = None;
    let mut preview_review_source = None;
    let mut review_context_grant = None;
    let mut breg_projects = BTreeMap::new();
    let mut rules = Rules::default();
    for (index, entry) in plan
        .products
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.product == Product::Breg)
    {
        let project = select_product_root(root, index, entry)?;
        let primary = entry.key() == plan.product(Product::Breg).key();
        let source_preview = preview.filter(|_| primary);
        let access = review_access.filter(|_| primary);
        let (authority, source, grant, breg_rules) = breg_authority_for(
            plan,
            entry,
            &project,
            source_preview,
            access,
            terminate,
            &tool,
        )?;
        rules.breg.push(BregProject {
            id: entry.id.clone(),
            root: project.root,
            rules: breg_rules,
        });
        if source.is_some() {
            preview_review_source = source;
        }
        if primary {
            review_context_grant = grant;
        }
        if let Some(id) = &entry.id {
            breg_projects.insert(id.clone(), authority);
        } else {
            breg_authority = Some(authority);
        }
    }
    if let Some(declaration) = plan.preview.as_ref().filter(|_| preview.is_some()) {
        super::browser::check_preview_subjects(plan, declaration.browser_actors(plan))?;
    }
    let casework_principals = casework_principals(
        root,
        plan,
        breg_authority.as_ref(),
        review_context_grant.as_ref(),
        &mut rules.casework,
        terminate,
        &tool,
    )?;
    for (index, entry) in plan
        .products
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.product == Product::Coordinator)
    {
        let coordinator = select_product_root(root, index, entry)?;
        checked_coordinator_breg_client(plan, &coordinator.root)?;
    }
    if let Some(binding) = &plan.bindings.evidence_source {
        let evidence = product_root(root, plan, Product::Evidence)?
            .context("missing bound Evidence project")?;
        super::dev_facts::check_evidence_source(
            &tool(Product::Evidence)?,
            &evidence.root,
            plan,
            binding,
            terminate,
        )?;
    }
    Ok(ProductInspection {
        preview_review_source,
        breg_authority,
        breg_projects,
        casework_principals,
        rules,
    })
}

/// Compare the Action contracts the plan's workflows pin with the contracts
/// its BReg projects generate.
pub(super) fn check_action_contracts(
    root: &Path,
    plan: &Plan,
    terminate: &AtomicBool,
) -> Result<ActionContracts> {
    let mut roots = Vec::new();
    for (index, entry) in plan.products.iter().enumerate() {
        if matches!(entry.product, Product::Breg | Product::Coordinator) {
            roots.push((entry, select_product_root(root, index, entry)?.root));
        }
    }
    let projects: Vec<_> = roots
        .iter()
        .map(|(entry, root)| NamedProject {
            name: entry.key(),
            product: entry.product.name(),
            root,
        })
        .collect();
    service_authoring::check_action_contracts(&projects, |product, args| {
        let product = match product {
            "breg" => Product::Breg,
            _ => Product::Coordinator,
        };
        let tool = super::product_tool(product).map_err(|_| ReviewToolFailure::Unavailable)?;
        run_review_tool(&tool, args, terminate)
    })
    .map_err(|report| match review_tool_failure(&report) {
        Some(item) => {
            InspectionUnavailable::new(&item.path, &item.message, &item.suggested_action).into()
        }
        None => report.into(),
    })
}

fn product_root<Person>(
    root: &Path,
    plan: &Plan<Person>,
    product: Product,
) -> plan::SemanticResult<Option<SelectedProduct>> {
    let Some((index, entry)) = plan
        .products
        .iter()
        .enumerate()
        .find(|(_, entry)| entry.product == product)
    else {
        return Ok(None);
    };
    select_product_root(root, index, entry).map(Some)
}

fn select_product_root(
    root: &Path,
    index: usize,
    entry: &plan::ProductPlan,
) -> plan::SemanticResult<SelectedProduct> {
    let field = format!("/products/{index}/project");
    let project = root.join(&entry.project).canonicalize().map_err(|_| {
        plan::SemanticRefusal::new(
            &field,
            "The selected product project directory cannot be resolved.",
            "Restore the product project directory inside the development project.",
        )
    })?;
    plan::require(
        project.starts_with(root) && project.is_dir(),
        &field,
        "The selected product project directory is outside the development project.",
        "Select a product project directory inside the development project.",
    )?;
    let manifest_name = entry.product.manifest();
    let manifest = project.join(manifest_name).canonicalize().map_err(|_| {
        plan::SemanticRefusal::new(
            &field,
            "The selected product manifest cannot be resolved.",
            format!("Restore {manifest_name} inside the selected product project."),
        )
    })?;
    plan::require(
        manifest.starts_with(&project) && manifest.is_file(),
        &field,
        "The selected product manifest is outside the selected product project.",
        format!("Place {manifest_name} inside the selected product project."),
    )?;
    Ok(SelectedProduct {
        field,
        root: project,
    })
}

fn breg_authority_for(
    plan: &Plan,
    entry: &plan::ProductPlan,
    project: &SelectedProduct,
    preview: Option<&super::preview::BuildPlan>,
    review_access: Option<&Value>,
    terminate: &AtomicBool,
    resolve_tool: &impl Fn(Product) -> Result<PathBuf>,
) -> Result<(
    BregAuthority,
    Option<PreviewReviewSource>,
    Option<ReviewContextGrant>,
    BregRules,
)> {
    let tool = resolve_tool(Product::Breg).map_err(|_| {
        InspectionUnavailable::new(
            &project.field,
            "The BReg project cannot be inspected because its owning tool is unavailable.",
            "Install the matching BReg tools or provide RSTACK_BREGCTL_BIN, then run the check again.",
        )
    })?;
    let facts = match breg_facts(&tool, &project.root, review_access, terminate) {
        Ok(facts) => facts,
        Err(error) => match error.downcast::<InvalidBregProject>() {
            Ok(invalid) => return Err(breg_validation_refusal(&project.field, &invalid).into()),
            Err(error) => {
                return Err(inspection_failed(
                    Product::Breg,
                    &project.field,
                    "inspect the BReg project",
                    error,
                    terminate,
                ))
            }
        },
    };
    validate_breg_binding_ids(&plan.bindings, &facts)?;
    if let Some(binding) = &plan.bindings.evidence_source {
        let grant = &plan.people[&binding.identity].grants[&Product::Breg];
        plan::require(
            facts.evidence_lookup_profiles.contains(&grant.profile),
            &super::bindings::roles_field(&binding.identity),
            "The Evidence source role must grant only exact BReg lookups using request selectors.",
            "Assign a BReg lookup-only access profile with the selectors used by the Evidence Source.",
        )?;
    }
    if let Some(external) = &plan.external_breg {
        if let Some(review) = &external.review_authority {
            plan::require(
                plan.bindings.breg_review_authority.is_none()
                    && facts.review_authorities.contains(review.id.as_str()),
                "/externalBreg/reviewAuthority/id",
                "This BReg project needs the named review authority and cannot bind it to two producers.",
                "Declare this review authority in registry.yaml and remove the paired synthetic binding.",
            )?;
        }
        if let Some(grant) = &external.task_grant {
            let authored = authored_document(&project.root.join("registry.yaml"))?;
            let has_task_profile = authored["accessProfiles"]
                .as_object()
                .is_some_and(|profiles| {
                    profiles
                        .values()
                        .any(|profile| !profile["taskGrant"].is_null())
                });
            plan::require(
                has_task_profile && facts.named_clients.contains(&grant.assertion_client),
                "/externalBreg/taskGrant/assertionClient",
                "This BReg project needs a task-grant profile and must name the exact assertion client.",
                "Declare taskGrant and the registered assertion client in a BReg access profile.",
            )?;
        }
    }
    check_breg_grants_for(&facts, &plan.people, Some(entry))?;
    validate_automatic_review_status(plan, &facts)?;
    let principal = breg_principal_for(plan, &facts.principal_claims, Some(entry))?;
    if let Some(preview) = preview {
        super::preview::check_statistics_routes(plan, preview, &facts)?;
    }
    let source = match preview {
        Some(preview) => PreviewReviewSource::select(plan, preview, &facts)?,
        None => None,
    };
    let review_grant = selected_review_context_grant(plan, project, source.as_ref(), &facts);
    let authority = BregAuthority {
        principal,
        purpose: facts.purpose_required,
        named_clients: facts.named_clients,
        requires_postgis: facts.requires_postgis,
        encrypts_fields: facts.encrypts_fields,
        access_profiles: facts.access_profiles,
    };
    Ok((authority, source, review_grant, facts.rules))
}

struct ReviewContextGrant {
    action: String,
    profile: String,
    readable_fields: BTreeSet<String>,
    project: PathBuf,
}

fn selected_review_context_grant(
    plan: &Plan,
    project: &SelectedProduct,
    preview: Option<&PreviewReviewSource>,
    facts: &BregFacts,
) -> Option<ReviewContextGrant> {
    let binding = plan.bindings.casework_context_provider.as_ref()?;
    let mut matches = facts
        .review_context_fields
        .iter()
        .filter(|((action, profile), _)| {
            action == &binding.action && preview.is_none_or(|source| &source.profile == profile)
        });
    let ((action, profile), readable_fields) = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(ReviewContextGrant {
        action: action.clone(),
        profile: profile.clone(),
        readable_fields: readable_fields.clone(),
        project: project.root.clone(),
    })
}

/// The refusal for a BReg project its owning tool rejected. It carries the
/// tool's own diagnostics (file, line, message, suggested action) so the
/// adopter does not need a second command to learn what to correct.
fn breg_validation_refusal(field: &str, invalid: &InvalidBregProject) -> plan::SemanticRefusal {
    plan::SemanticRefusal::new(
        field,
        format!(
            "The BReg project did not pass its owning validation: {}.",
            invalid.findings
        ),
        format!(
            "Correct the BReg project where the diagnostics point (suggested action: {}).",
            invalid.actions
        ),
    )
}

/// The principal claim the project's access profiles select. Distinct claims
/// across profiles are refused by `bregctl` when it loads the runtime
/// configuration (`PrincipalClaimMismatch`, `crates/registry-breg/src/auth.rs`).
#[cfg(test)]
fn breg_principal(plan: &Plan, claims: &BTreeSet<String>) -> plan::SemanticResult<String> {
    breg_principal_for(plan, claims, None)
}

fn breg_principal_for(
    plan: &Plan,
    principal_claims: &BTreeSet<String>,
    entry: Option<&plan::ProductPlan>,
) -> plan::SemanticResult<String> {
    let principal = principal_claims
        .iter()
        .next()
        .cloned()
        .unwrap_or_else(|| "sub".to_owned());
    for (name, person) in &plan.people {
        if let Some(grant) = entry.map_or_else(
            || person.grants.get(&Product::Breg),
            |entry| person.grant_for(entry),
        ) {
            plan::require(
                !grant.claims.contains_key(&principal),
                &format!(
                    "/people/{}/claims/breg",
                    registry_platform_yaml::escape_pointer_segment(name)
                ),
                "The BReg grant claims cannot replace the principal claim selected by the BReg project.",
                "Remove the selected principal claim from this person's additional claims.",
            )?;
        }
    }
    Ok(principal)
}

fn validate_breg_binding_ids(bindings: &Bindings, facts: &BregFacts) -> plan::SemanticResult<()> {
    if let Some(binding) = &bindings.breg_review_authority {
        plan::require(
            facts.review_authorities.contains(&binding.id),
            "/bindings/bregReviewAuthority/id",
            "The BReg review authority ID does not name a review authority in the BReg project.",
            "Set id to a review authority defined by the BReg project.",
        )?;
    }
    if let Some(binding) = &bindings.casework_context_provider {
        plan::require(
            facts.actions.contains(&binding.action),
            "/bindings/caseworkContextProvider/action",
            "The Casework context provider action does not name an action in the BReg project.",
            "Set action to an action defined by the BReg project.",
        )?;
    }
    Ok(())
}

/// Every BReg grant must name an access profile the project declares,
/// including profiles that carry only proposal permissions and so belong to no
/// entity. BReg applies each operation's required scopes at runtime. The
/// automatic review pair checks its exact service-status grant separately.
#[cfg(test)]
fn check_breg_grants(
    facts: &BregFacts,
    people: &BTreeMap<String, plan::TestPerson>,
) -> plan::SemanticResult<()> {
    check_breg_grants_for(facts, people, None)
}

fn check_breg_grants_for(
    facts: &BregFacts,
    people: &BTreeMap<String, plan::TestPerson>,
    entry: Option<&plan::ProductPlan>,
) -> plan::SemanticResult<()> {
    for (name, person) in people {
        if let Some(grant) = entry.map_or_else(
            || person.grants.get(&Product::Breg),
            |entry| person.grant_for(entry),
        ) {
            plan::require(
                facts.access_profiles.contains(&grant.profile),
                &format!(
                    "/people/{}/roles",
                    registry_platform_yaml::escape_pointer_segment(name)
                ),
                "The BReg grant profile does not name an access profile in the BReg project.",
                "Assign a role that references an access profile defined by the BReg project.",
            )?;
        }
    }
    Ok(())
}

fn validate_automatic_review_status(plan: &Plan, facts: &BregFacts) -> plan::SemanticResult<()> {
    if !plan.automatic_review {
        return Ok(());
    }
    let provider = plan
        .bindings
        .casework_context_provider
        .as_ref()
        .expect("automatic review resolves a Casework context provider binding");
    let authority = plan
        .bindings
        .breg_review_authority
        .as_ref()
        .expect("automatic review resolves a BReg review authority binding");
    let grant = &plan.people[&provider.identity].grants[&Product::Breg];
    let field = super::bindings::roles_field(&provider.identity);
    let key = (
        provider.action.clone(),
        authority.id.clone(),
        grant.profile.clone(),
    );
    let scopes = facts.review_status_scopes.get(&key).ok_or_else(|| {
        plan::SemanticRefusal::new(
            &field,
            "The BReg grant lacks get-review-status for the selected Action and review authority.",
            "Give the status profile a get-review-status permission for the paired Action and its reviewAuthority.",
        )
    })?;
    plan::require(
        scopes.iter().all(|scope| grant.scopes.contains(scope)),
        &field,
        "The BReg status grant lacks required scopes for the selected Action.",
        "Supply the scopes the selected BReg status profile requires in the binding identity's grant.",
    )?;
    // The local machine issuer signs the resolved grant, including any
    // omissions applied by tokenFixtures. BReg requires a service caller for
    // the compiled named review-authority status permission.
    plan::require(
        grant.claims.get(ACTOR_KIND_CLAIM).and_then(Value::as_str)
            == Some(ActorKind::Service.as_str()),
        &field,
        "The BReg status grant must carry the service actor kind.",
        "Assign a service role to the status identity and retain registry_actor_kind in its BReg token fixture.",
    )
}

/// Check the completion declarations before Casework generates identity facts.
/// The facts runtime can load authored destinations, but the development
/// runtime only renders the hook owned by its bound Coordinator producer.
pub(super) fn check_automatic_review_completions<Person>(
    root: &Path,
    plan: &Plan<Person>,
) -> Result<()> {
    if !plan.automatic_review {
        return Ok(());
    }
    let Some(project) = product_root(root, plan, Product::Casework)? else {
        return Ok(());
    };
    let source = project.root.join("casework.yaml");
    let tree = authored_tree(&source)?;
    let policy = tree.to_json_value();
    let breg_producer = plan
        .bindings
        .breg_review_authority
        .as_ref()
        .map(|binding| &binding.producer);
    let mut findings = Vec::new();
    for (producer, entry) in policy["trustedProducers"].as_object().into_iter().flatten() {
        let Some(destination) = entry["completion"]["destinationId"].as_str() else {
            continue;
        };
        let receiver = plan
            .bindings
            .coordinator_review_producer
            .as_ref()
            .filter(|binding| binding.completion_destination == destination);
        let (message, remedy) = match receiver {
            _ if breg_producer == Some(producer) => (
                "The automatic BReg review producer uses polling and cannot declare a completion hook.",
                "Remove completion from the BReg review producer. Use a separate producer for the Coordinator hook.",
            ),
            Some(binding) if &binding.producer == producer => continue,
            Some(_) => (
                "The local completion destination belongs to the bound Coordinator producer.",
                "Remove completion from this producer. Keep the local hook on the bound Coordinator producer.",
            ),
            None => (
                "This producer declares a completion destination the development run does not configure.",
                "Remove completion from this producer or use the destination of its bound Coordinator connection.",
            ),
        };
        findings.push(casework_completion_diagnostic(
            &source,
            &tree,
            producer,
            "destinationId",
            message,
            remedy,
        ));
    }
    if findings.is_empty() {
        return Ok(());
    }
    Err(Report::new(findings).into())
}

fn casework_completion_diagnostic(
    source: &Path,
    tree: &Node,
    producer: &str,
    member: &str,
    message: &str,
    remedy: &str,
) -> Diagnostic {
    let pointer = format!(
        "/trustedProducers/{}/completion/{member}",
        escape_pointer_segment(producer)
    );
    let position = tree.pointer(&pointer).map(|node| node.span.start);
    let mut diagnostic = Diagnostic::error(
        "rstack.dev.invalid-review-completion",
        pointer,
        message,
        remedy,
    );
    diagnostic.source = Some(Source {
        file: source.display().to_string(),
        line: position.map(|pos| pos.line),
        column: position.map(|pos| pos.column),
    });
    diagnostic
}

fn casework_principals(
    root: &Path,
    plan: &Plan,
    breg: Option<&BregAuthority>,
    review_grant: Option<&ReviewContextGrant>,
    rules: &mut CaseworkRules,
    terminate: &AtomicBool,
    resolve_tool: &impl Fn(Product) -> Result<PathBuf>,
) -> Result<BTreeMap<String, String>> {
    let Some(project) = product_root(root, plan, Product::Casework)? else {
        return Ok(BTreeMap::new());
    };
    let tool = resolve_tool(Product::Casework).map_err(|_| {
        InspectionUnavailable::new(
            &project.field,
            "The Casework project cannot be inspected because its owning tool is unavailable.",
            "Install the matching Casework tools or provide RSTACK_CASEWORKCTL_BIN, then run the check again.",
        )
    })?;
    let inspection =
        match explain_casework_facts(&tool, &project.root, review_grant.is_some(), terminate) {
            Ok(facts) => facts,
            Err(error) if error.is::<InvalidCaseworkProject>() => {
                let findings = error
                    .downcast_ref::<InvalidCaseworkProject>()
                    .map(|invalid| invalid.findings.as_str())
                    .unwrap_or_default();
                return Err(plan::SemanticRefusal::new(
                    &project.field,
                    format!(
                    "The Casework project did not pass validation by its owning tool: {findings}."
                ),
                    "Correct the Casework project where the diagnostics point.",
                )
                .into());
            }
            Err(error) => {
                return Err(inspection_failed(
                    Product::Casework,
                    &project.field,
                    "inspect the Casework project",
                    error,
                    terminate,
                ));
            }
        };
    *rules = inspection.rules;
    let mut facts = inspection.facts;
    let status_profile = plan
        .bindings
        .casework_context_provider
        .as_ref()
        .and_then(|binding| plan.people.get(&binding.identity))
        .and_then(|person| person.grants.get(&Product::Breg))
        .map(|grant| grant.profile.as_str());
    validate_casework_binding_ids(&plan.bindings, &facts, status_profile)?;
    check_review_display_fields(
        &project.root,
        plan,
        &inspection.review_displays,
        review_grant,
    )?;
    if plan.automatic_review {
        let policy = authored_document(&project.root.join("casework.yaml")).map_err(|_| {
            plan::SemanticRefusal::new(
                &project.field,
                "The Casework policy could not be read to check the selected producer's scopes.",
                "Restore the Casework policy and run the development check again.",
            )
        })?;
        validate_automatic_review_producer(plan, &facts, breg, &policy)?;
    }
    if has_run_source(plan) {
        let document = checked_casework_run_issuer(plan, &project.root)?;
        if plan.automatic_review {
            let scratch = tempfile::tempdir()?;
            let bound = SelectedProduct {
                field: project.field.clone(),
                root: scratch.path().join("casework-bound"),
            };
            let issuer = casework_projection_issuer(&document)?;
            write_bound_casework_project(plan, &project.root, &bound.root, document, &issuer)?;
            inspect_projected_casework(&tool, &bound, terminate)?;
        }
    }
    if let Some(coordinator) = product_root(root, plan, Product::Coordinator)? {
        checked_coordinator_review_producer(plan, &project.root, &coordinator.root)?;
    }
    if let Some(binding) = &plan.bindings.casework_context_provider {
        check_casework_binding(&tool, &project, plan, binding, terminate)?;
    }
    if !facts.profiles.contains_key("task-status")
        && plan.people.values().any(|person| {
            person
                .grants
                .get(&Product::Casework)
                .is_some_and(|grant| grant.profile == "task-status")
        })
    {
        if let Some(authority) = super::dev_facts::casework_task_authority(&project.root)? {
            let status_clients = authority["statusClients"].as_object();
            if plan.people.values().all(|person| {
                person
                    .grants
                    .get(&Product::Casework)
                    .is_none_or(|grant| grant.profile != "task-status")
                    || status_clients.is_some_and(|clients| clients.contains_key(&person.client))
            }) {
                // The native facts writer validates exact status scopes and
                // admission; the endpoint takes its principal from the subject.
                facts
                    .profiles
                    .insert("task-status".to_owned(), "sub".to_owned());
            }
        }
    }
    Ok(casework_principals_from_facts(plan, &facts)?)
}

fn casework_principals_from_facts(
    plan: &Plan,
    facts: &CaseworkFacts,
) -> plan::SemanticResult<BTreeMap<String, String>> {
    let mut principals = BTreeMap::new();
    for (name, person) in plan.people.iter().chain(&plan.function_identities) {
        let Some(grant) = person.grants.get(&Product::Casework) else {
            continue;
        };
        let escaped = registry_platform_yaml::escape_pointer_segment(name);
        let claim = facts.profiles.get(&grant.profile).map(String::as_str).ok_or_else(|| {
            plan::SemanticRefusal::new(
                format!("/people/{escaped}/roles"),
                "The Casework grant profile does not name an access profile in the Casework project.",
                "Assign a role that references an access profile defined by the Casework project.",
            )
        })?;
        plan::require(
            matches!(claim, "sub" | "registry_principal")
                || (!plan::reserved_claim(claim)
                    && !matches!(claim, "registry_actor_kind" | "registry_purpose")),
            &format!("/people/{escaped}/roles"),
            "The Casework access profile selects an incompatible principal claim.",
            "Choose a Casework access profile whose principal claim is `sub`, `registry_principal`, or a non-reserved custom claim.",
        )?;
        plan::require(
            !grant.claims.contains_key(claim),
            &format!("/people/{escaped}/claims/casework"),
            "The Casework grant claims cannot replace the principal claim selected by its access profile.",
            "Remove the selected principal claim from this person's additional claims.",
        )?;
        principals.insert(grant.profile.clone(), claim.to_owned());
    }
    Ok(principals)
}

fn explain_casework_facts(
    tool: &Path,
    project: &Path,
    inspect_displays: bool,
    terminate: &AtomicBool,
) -> Result<CaseworkInspection> {
    let (status, report) = tool_report(
        tool,
        "caseworkctl",
        "explain",
        &[project.as_os_str()],
        terminate,
    )?;
    if status.success() {
        let facts = casework_report_facts(&report)?;
        let review_displays = if inspect_displays {
            casework_review_displays(&report)?
        } else {
            Vec::new()
        };
        return Ok(CaseworkInspection {
            facts,
            review_displays,
            rules: CaseworkRules::from_report(&report)?,
        });
    }
    if status.code() == Some(1) && casework_domain_refusal(&report, "explain") {
        return Err(InvalidCaseworkProject {
            findings: casework_findings(&report),
        }
        .into());
    }
    anyhow::bail!("caseworkctl explain did not complete successfully")
}

/// Runs `<tool> --format json <command> <arguments>` and returns its exit
/// status with the JSON report it printed. `name` is the tool's name in errors.
pub(super) fn tool_report(
    tool: &Path,
    name: &str,
    command: &str,
    arguments: &[&std::ffi::OsStr],
    terminate: &AtomicBool,
) -> Result<(ExitStatus, Value)> {
    read_tool_report(
        &mut child_command(tool),
        name,
        command,
        arguments,
        terminate,
        false,
    )
}

/// The offline owner check uses unique-member JSON while preserving existing
/// readers for other product inspection paths.
pub(super) fn strict_tool_report(
    tool: &Path,
    name: &str,
    command: &str,
    arguments: &[&std::ffi::OsStr],
    terminate: &AtomicBool,
) -> Result<(ExitStatus, Value)> {
    read_tool_report(
        &mut child_command(tool),
        name,
        command,
        arguments,
        terminate,
        true,
    )
}

/// Use the same project lookup as a subsequent `rstack evidence ask`. Only
/// Evidence can verify the response and reduce it to a yes or no answer.
pub(super) fn ask_on_start(
    input: &RunInput,
    ask: &plan::AskOnStart,
    terminate: &AtomicBool,
) -> Result<Value> {
    let (status, mut report) = read_tool_report(
        child_command(&input.binaries[&Product::Evidence].tool).current_dir(&input.project),
        "evidencectl",
        "ask",
        &[
            ask.definition.as_str().as_ref(),
            "--subject".as_ref(),
            ask.subject.as_ref(),
            "--as".as_ref(),
            ask.person.as_str().as_ref(),
        ],
        terminate,
        true,
    )?;
    let exit = status.code().context("evidencectl ask was interrupted")?;
    ensure!(
        report["kind"] == "EvidenceCtlReport"
            && report["apiVersion"] == "id.registrystack.org/formats/evidence/ctl-report/v1alpha1"
            && report["command"] == "ask"
            && report["ok"] == status.success()
            && report["status"] == registry_cli_report::Status::from_exit(exit as u8).as_str(),
        "evidencectl ask did not return the expected report"
    );
    if status.success() && report["outcome"] == "verified" {
        if let (Some(answer @ ("yes" | "no")), Some(purpose)) =
            (report["answer"].as_str(), report["purpose"].as_str())
        {
            return Ok(json!({"ok": true, "answer": answer, "purpose": purpose}));
        }
    }
    // The raw tool diagnostics may include a private cause. Keep only the
    // public diagnostic fields, never the response value or the error chain.
    let diagnostics: Vec<Diagnostic> = serde_json::from_value(report["diagnostics"].take())
        .context("evidencectl ask did not return readable diagnostics")?;
    Ok(json!({"ok": false, "diagnostics": diagnostics}))
}

fn read_tool_report(
    tool: &mut Command,
    name: &str,
    command: &str,
    arguments: &[&std::ffi::OsStr],
    terminate: &AtomicBool,
    strict: bool,
) -> Result<(ExitStatus, Value)> {
    let mut child = tool
        .args(["--format", "json", command])
        .args(arguments)
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot start {name} {command}"))?;
    let stdout = child.stdout.take().expect("the report output was piped");
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.take(MAX_TOOL_REPORT + 1).read_to_end(&mut bytes)?;
        Ok::<_, std::io::Error>(bytes)
    });
    let deadline = Instant::now() + TOOL_REPORT_WAIT;
    let status = wait_for_tool(&mut child, || {
        ensure!(
            !terminate.load(Ordering::Relaxed),
            "development product inspection was interrupted"
        );
        ensure!(Instant::now() < deadline, "{name} {command} timed out");
        Ok(())
    })?;
    let bytes = reader
        .join()
        .map_err(|_| anyhow::anyhow!("cannot collect the {name} {command} report"))??;
    ensure!(
        bytes.len() as u64 <= MAX_TOOL_REPORT,
        "the {name} {command} report exceeds the size limit"
    );
    Ok((status, parse_tool_report(&bytes, name, command, strict)?))
}

fn parse_tool_report(bytes: &[u8], name: &str, command: &str, strict: bool) -> Result<Value> {
    let malformed = || anyhow::anyhow!("{name} {command} did not emit a JSON report");
    if strict && (name, command) == ("evidence", "check") {
        // The unsigned check report includes fact schemas with native int64 bounds.
        registry_platform_canonical_json::parse_json_preserving_integers(bytes)
            .map_err(|_| malformed())
    } else if strict {
        registry_platform_crypto::parse_json_strict(bytes).map_err(|_| malformed())
    } else {
        serde_json::from_slice(bytes).map_err(|_| malformed())
    }
}

fn casework_domain_refusal(report: &Value, command: &str) -> bool {
    report["apiVersion"] == CASEWORK_REPORT_API_VERSION
        && report["kind"] == "CaseworkReport"
        && report["command"] == command
        && report["status"] == "domain-refusal"
        && report["ok"] == false
        && report["diagnostics"].as_array().is_some_and(|diagnostics| {
            diagnostics.iter().any(|diagnostic| {
                diagnostic["severity"] == "error"
                    && diagnostic["code"]
                        .as_str()
                        .is_some_and(|value| !value.is_empty())
                    && diagnostic["path"].is_string()
                    && diagnostic["message"]
                        .as_str()
                        .is_some_and(|value| !value.is_empty())
                    && diagnostic["suggestedAction"]
                        .as_str()
                        .is_some_and(|value| !value.is_empty())
            })
        })
}

/// The listener `check` renders the Casework configuration with. Nothing
/// binds it.
const CHECK_BIND: &str = "127.0.0.1:1";

/// Renders the Casework runtime configuration the run writes and lets the
/// selected `caseworkctl check` decide whether Casework would accept the
/// context provider binding in it or require task authority the run cannot
/// supply. A refusal lands on the relevant authored plan field.
fn check_casework_binding(
    tool: &Path,
    project: &SelectedProduct,
    plan: &Plan,
    binding: &super::bindings::CaseworkContextProvider,
    terminate: &AtomicBool,
) -> Result<()> {
    let action = "check the Casework configuration the run writes";
    let checked = (|| {
        let directory = tempfile::tempdir()?;
        // The runtime loader refuses a file reached through a symbolic link,
        // as the default temporary directory is on some systems.
        let root = directory.path().canonicalize()?;
        let mut config = casework_config(
            plan,
            "casework",
            &root,
            &root.join("casework-package"),
            "dev-check-casework",
            CHECK_BIND,
            DatabaseTransport::VerifiedTls,
        );
        config["authentication"]["oidc"]["issuers"]["main"]["issuer"] =
            json!(super::bindings::issuer_for_check(plan));
        super::bindings::render_for_check(plan, Product::Casework, &mut config);
        let path = root.join("casework-runtime.yaml");
        write_private(&path, &generated_yaml(&config)?)?;
        tool_report(
            tool,
            "caseworkctl",
            "check",
            &[
                project.root.as_os_str(),
                "--runtime-config".as_ref(),
                path.as_os_str(),
            ],
            terminate,
        )
    })();
    let (status, report) = match checked {
        Ok(checked) => checked,
        Err(error) => {
            return Err(inspection_failed(
                Product::Casework,
                &project.field,
                action,
                error,
                terminate,
            ))
        }
    };
    match casework_binding_check(status.code(), &report, binding.deployment_ref()) {
        BindingCheck::Accepted => Ok(()),
        BindingCheck::TaskAuthorityRequired => Err(plan::SemanticRefusal::new(
            &project.field,
            "Casework requires taskAuthority for this project, and the development runner cannot supply it.",
            "Select a Casework project without taskTemplates for this run, or deploy Casework with its own configured task authority.",
        )
        .into()),
        BindingCheck::Refused { member, message } => Err(plan::SemanticRefusal::new(
            super::bindings::casework_binding_field(plan, binding, &member),
            format!(
                "Casework refuses the binding configuration the run writes from this value: {}.",
                message.trim_end_matches('.')
            ),
            "Correct the value so the product accepts the configuration the run writes for this binding.",
        )
        .into()),
        BindingCheck::Unchecked => Err(inspection_failed(
            Product::Casework,
            &project.field,
            action,
            anyhow::anyhow!("caseworkctl check did not report a result for the binding"),
            terminate,
        )),
    }
}

#[derive(Debug, Eq, PartialEq)]
enum BindingCheck {
    Accepted,
    /// The project needs the task authority that the development run omits.
    TaskAuthorityRequired,
    /// Casework refused `member`, a JSON pointer relative to the binding.
    Refused {
        member: String,
        message: String,
    },
    /// Casework did not read the binding.
    Unchecked,
}

/// What a `caseworkctl check` that exited with `code` and printed `report`
/// decided about the context provider binding `id` in the configuration the
/// run writes. The overall file uses stand-in paths and the project has yet
/// to be paired, so `start` checks those inputs when they are available.
/// A required task authority stays absent at startup. A shared loader
/// refusal elsewhere in the file means Casework never read the binding.
fn casework_binding_check(code: Option<i32>, report: &Value, id: &str) -> BindingCheck {
    if code == Some(0)
        && report["apiVersion"] == CASEWORK_REPORT_API_VERSION
        && report["kind"] == "CaseworkReport"
        && report["command"] == "check"
        && report["status"] == "complete"
        && report["ok"] == true
    {
        return BindingCheck::Accepted;
    }
    if code != Some(1) || !casework_domain_refusal(report, "check") {
        return BindingCheck::Unchecked;
    }
    let binding = format!(
        "/contextProviders/{}",
        registry_platform_yaml::escape_pointer_segment(id)
    );
    let mut unread = false;
    let mut task_authority_required = false;
    for diagnostic in report["diagnostics"].as_array().into_iter().flatten() {
        if diagnostic["severity"] != "error" || diagnostic["artifact"] != "CaseworkRuntimeConfig" {
            continue;
        }
        let (Some(path), Some(code), Some(message)) = (
            diagnostic["path"].as_str(),
            diagnostic["code"].as_str(),
            diagnostic["message"].as_str(),
        ) else {
            return BindingCheck::Unchecked;
        };
        if let Some(member) = path.strip_prefix(&binding) {
            if member.is_empty() || member.starts_with('/') {
                return BindingCheck::Refused {
                    member: member.to_owned(),
                    message: message.to_owned(),
                };
            }
        }
        task_authority_required |=
            code == "casework.runtime.invalid-task-authority" && path == "/taskAuthority";
        unread |= !code.starts_with("casework.runtime.");
    }
    if task_authority_required {
        BindingCheck::TaskAuthorityRequired
    } else if unread {
        BindingCheck::Unchecked
    } else {
        BindingCheck::Accepted
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the Casework project did not pass its owning validation: {findings}")]
struct InvalidCaseworkProject {
    /// The owning tool's error diagnostics, one `path: message` entry each.
    findings: String,
}

fn casework_findings(report: &Value) -> String {
    report["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|diagnostic| diagnostic["severity"] == "error")
        .filter_map(|diagnostic| {
            Some(format!(
                "{}: {}",
                diagnostic["path"].as_str()?,
                diagnostic["message"].as_str()?.trim_end_matches('.')
            ))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

struct CaseworkFacts {
    profiles: BTreeMap<String, String>,
    trusted_producers: BTreeMap<String, Value>,
    /// Each context provider's ID with the profile its policy names for the
    /// `service-status` capability, when it names one.
    context_providers: BTreeMap<String, Option<String>>,
}

struct CaseworkInspection {
    facts: CaseworkFacts,
    review_displays: Vec<CaseworkReviewDisplay>,
    rules: CaseworkRules,
}

struct CaseworkReviewDisplay {
    policy: String,
    provider: String,
    action: Option<String>,
    required: BTreeSet<String>,
}

fn casework_report_facts(report: &Value) -> Result<CaseworkFacts> {
    ensure!(
        report["apiVersion"] == CASEWORK_REPORT_API_VERSION
            && report["kind"] == "CaseworkReport"
            && report["command"] == "explain"
            && report["status"] == "complete"
            && report["ok"] == true,
        "caseworkctl explain returned an incompatible report"
    );
    let profiles = report
        .pointer("/accessProfiles")
        .and_then(Value::as_array)
        .context("caseworkctl explain did not report access profiles")?;
    let mut principals = BTreeMap::new();
    for profile in profiles {
        let id = profile["id"]
            .as_str()
            .context("an explained Casework profile has no ID")?;
        let claim = profile["principalClaim"]
            .as_str()
            .filter(|claim| !claim.is_empty())
            .context("an explained Casework profile has no principal claim")?;
        ensure!(
            principals.insert(id.to_owned(), claim.to_owned()).is_none(),
            "caseworkctl explain returned duplicate access profiles"
        );
    }
    Ok(CaseworkFacts {
        profiles: principals,
        trusted_producers: casework_trusted_producers(report)?,
        context_providers: casework_context_providers(report)?,
    })
}

fn casework_review_displays(report: &Value) -> Result<Vec<CaseworkReviewDisplay>> {
    let policies = report["reviewPolicies"]
        .as_array()
        .context("caseworkctl explain did not report reviewPolicies")?;
    policies
        .iter()
        .filter(|policy| policy["context"]["mode"] == "current-source")
        .map(|policy| {
            let policy_id = policy["binding"]["id"]
                .as_str()
                .context("an explained current-source policy has no ID")?;
            let provider = policy["context"]["provider"]
                .as_str()
                .context("an explained current-source policy has no provider")?;
            let required = policy["displaySchema"]["required"]
                .as_array()
                .map(|fields| {
                    fields
                        .iter()
                        .map(|field| {
                            field.as_str().map(str::to_owned).context(
                                "an explained display schema has a non-string required field",
                            )
                        })
                        .collect()
                })
                .transpose()?
                .unwrap_or_default();
            Ok(CaseworkReviewDisplay {
                policy: policy_id.to_owned(),
                provider: provider.to_owned(),
                action: policy["displaySchema"]["x-registry-review-context"]["actionId"]
                    .as_str()
                    .map(str::to_owned),
                required,
            })
        })
        .collect()
}

fn check_review_display_fields(
    casework: &Path,
    plan: &Plan,
    displays: &[CaseworkReviewDisplay],
    grant: Option<&ReviewContextGrant>,
) -> Result<()> {
    let (Some(binding), Some(grant)) = (&plan.bindings.casework_context_provider, grant) else {
        return Ok(());
    };
    let deficient = displays
        .iter()
        .filter(|display| {
            display.provider == binding.id && display.action.as_deref() == Some(&grant.action)
        })
        .filter_map(|display| {
            let missing = display
                .required
                .difference(&grant.readable_fields)
                .cloned()
                .collect::<Vec<_>>();
            (!missing.is_empty()).then_some((display, missing))
        })
        .collect::<Vec<_>>();
    if deficient.is_empty() {
        return Ok(());
    }

    let casework_file = casework.join("casework.yaml");
    let casework_tree = authored_tree(&casework_file)?;
    let authored = casework_tree.to_json_value();
    let grant_related = review_grant_related(grant)?;
    let project = casework.canonicalize()?;
    let mut diagnostics = Vec::new();
    for (display, missing) in deficient {
        let policy_path = format!(
            "/reviewPolicies/{}/displaySchema",
            escape_pointer_segment(&display.policy)
        );
        let reference = authored
            .pointer(&format!("{policy_path}/$ref"))
            .and_then(Value::as_str);
        let (schema_file, required_path, position, artifact) = if let Some(reference) = reference {
            let schema_file = casework.join(reference).canonicalize()?;
            ensure!(
                schema_file.starts_with(&project) && schema_file.is_file(),
                "the paired Casework display schema is outside its project"
            );
            let schema_tree = authored_tree(&schema_file)?;
            let required_path = "/required".to_owned();
            let position = schema_tree
                .pointer(&required_path)
                .map(|node| node.span.start);
            (schema_file, required_path, position, None)
        } else {
            let required_path = format!("{policy_path}/required");
            let position = casework_tree
                .pointer(&required_path)
                .map(|node| node.span.start);
            (
                casework_file.clone(),
                required_path,
                position,
                Some("CaseworkProject".to_owned()),
            )
        };
        let mut diagnostic = Diagnostic::error(
            "rstack.dev.invalid-plan",
            &required_path,
            format!(
                "BReg profile {} cannot read required display fields for Action {}: {}",
                grant.profile,
                grant.action,
                missing.join(", ")
            ),
            "Grant the fields approved for this reviewer to the profile, or change the BReg review context, rebuild the BReg package and pair again.",
        );
        diagnostic.artifact = artifact;
        diagnostic.source = Some(Source {
            file: schema_file.display().to_string(),
            line: position.map(|position| position.line),
            column: position.map(|position| position.column),
        });
        diagnostic.related.push(grant_related.clone());
        diagnostics.push(diagnostic);
    }
    Err(Report::new(diagnostics).into())
}

fn review_grant_related(grant: &ReviewContextGrant) -> Result<Related> {
    let source = grant.project.join("registry.yaml");
    let tree = authored_tree(&source)?;
    let authored = tree.to_json_value();
    let profile_path = format!(
        "/accessProfiles/{}/permissions/proposals",
        escape_pointer_segment(&grant.profile)
    );
    let permissions = authored
        .pointer(&profile_path)
        .and_then(Value::as_array)
        .context("the explained BReg review profile has no authored Proposal permissions")?;
    let matches = permissions
        .iter()
        .enumerate()
        .filter(|(_, permission)| {
            permission["action"] == grant.action
                && permission["operations"]
                    .as_array()
                    .is_some_and(|operations| {
                        operations
                            .iter()
                            .any(|operation| operation == "get-review-context")
                    })
        })
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    ensure!(
        matches.len() == 1,
        "the explained BReg review grant does not resolve to one authored permission"
    );
    let path = format!("{profile_path}/{}/readableContextFields", matches[0]);
    let position = tree.pointer(&path).map(|node| node.span.start);
    Ok(Related {
        file: source.display().to_string(),
        line: position.map(|position| position.line),
        column: position.map(|position| position.column),
        path,
        message: "the selected BReg grant declares its readable review context fields here"
            .to_owned(),
    })
}

fn casework_context_providers(report: &Value) -> Result<BTreeMap<String, Option<String>>> {
    let entries = report["contextProviders"]
        .as_array()
        .context("caseworkctl explain did not report contextProviders")?;
    let mut providers = BTreeMap::new();
    for entry in entries {
        let id = entry["id"]
            .as_str()
            .context("a caseworkctl explain contextProviders entry has no ID")?;
        let status_profile = entry["serviceProfiles"]["service-status"]
            .as_str()
            .map(str::to_owned);
        ensure!(
            providers.insert(id.to_owned(), status_profile).is_none(),
            "caseworkctl explain returned duplicate contextProviders IDs"
        );
    }
    Ok(providers)
}

fn casework_trusted_producers(report: &Value) -> Result<BTreeMap<String, Value>> {
    let entries = report["trustedProducers"]
        .as_array()
        .context("caseworkctl explain did not report trustedProducers")?;
    let mut producers = BTreeMap::new();
    for entry in entries {
        let id = entry["id"]
            .as_str()
            .context("a caseworkctl explain trustedProducers entry has no ID")?;
        ensure!(
            producers.insert(id.to_owned(), entry.clone()).is_none(),
            "caseworkctl explain returned duplicate trustedProducers IDs"
        );
    }
    Ok(producers)
}

fn validate_casework_binding_ids(
    bindings: &Bindings,
    facts: &CaseworkFacts,
    status_profile: Option<&str>,
) -> plan::SemanticResult<()> {
    if let Some(binding) = &bindings.breg_review_authority {
        plan::require(
            facts.trusted_producers.contains_key(&binding.producer),
            "/bindings/bregReviewAuthority/producer",
            "The BReg review producer does not name a trusted producer in the Casework project.",
            "Set producer to a trusted producer defined by the Casework project.",
        )?;
    }
    if let Some(binding) = &bindings.casework_context_provider {
        plan::require(
            facts.context_providers.contains_key(&binding.id),
            "/bindings/caseworkContextProvider/id",
            "The Casework context provider ID does not name a context provider in the Casework project.",
            "Set id to a context provider defined by the Casework project.",
        )?;
        // The run writes the identity's BReg grant profile as the provider's
        // status profile, and Casework refuses a provider whose binding and
        // policy disagree. Refusing here keeps that from surfacing at start.
        let policy_profile = facts.context_providers[&binding.id].as_deref();
        plan::require(
            policy_profile == status_profile,
            &format!(
                "/people/{}/roles",
                registry_platform_yaml::escape_pointer_segment(&binding.identity)
            ),
            "The BReg grant profile is not the service-status profile the Casework context provider names.",
            "Assign a role that references the service-status profile in the Casework context provider's serviceProfiles.",
        )?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CaseworkProducerAuthority {
    issuer: String,
    profile: String,
    subject: String,
    trusted_initiator_issuer: Option<String>,
    trusted_initiator_principal_claim: Option<String>,
}

fn validate_automatic_review_producer(
    plan: &Plan,
    facts: &CaseworkFacts,
    breg: Option<&BregAuthority>,
    policy: &Value,
) -> plan::SemanticResult<()> {
    if !plan.automatic_review {
        return Ok(());
    }
    const PRODUCER: &str = "/bindings/bregReviewAuthority/producer";
    const IDENTITY: &str = "/bindings/bregReviewAuthority/identity";
    let binding = plan
        .bindings
        .breg_review_authority
        .as_ref()
        .expect("automatic review resolves a BReg review authority binding");
    let producer = facts
        .trusted_producers
        .get(&binding.producer)
        .and_then(|entry| CaseworkProducerAuthority::deserialize(entry).ok())
        .ok_or_else(|| {
            plan::SemanticRefusal::new(
                PRODUCER,
                "The Casework explanation does not describe the selected producer's authority.",
                "Check the trusted producer with the matching Casework tool.",
            )
        })?;
    let person = &plan.people[&binding.identity];
    let grant = &person.grants[&Product::Casework];
    let run_issuer = plan.issuer == "run";
    plan::require(
        run_issuer || producer.issuer == plan.issuer,
        "/issuer",
        "The fixed development issuer must match the selected Casework producer's issuer.",
        "Set issuer to the issuer pinned by the selected trustedProducers entry.",
    )?;
    // BReg explicitly requests the grant's primary profile. The issuer puts
    // the same person subject in sub and any Casework-selected principal claim.
    plan::require(
        producer.profile == grant.profile,
        IDENTITY,
        "The identity's Casework grant profile must match the selected trusted producer's profile.",
        "Assign a role that selects the producer's Casework profile for this identity.",
    )?;
    plan::require(
        producer.subject == person.subject,
        IDENTITY,
        "The identity's subject must match the selected trusted producer's subject.",
        "Use a test identity whose subject matches the Casework trusted producer.",
    )?;
    check_casework_producer_scopes(&binding.identity, grant, policy)?;
    // Casework drops untrusted initiator identities when the policy permits it.
    if producer.trusted_initiator_issuer.is_none()
        && producer.trusted_initiator_principal_claim.is_none()
    {
        return Ok(());
    }
    if run_issuer {
        plan::require(
            binding
                .run_issuer_binding
                .as_ref()
                .is_some_and(|guard| guard.initiator.is_some()),
            "/bindings/bregReviewAuthority/runIssuerBinding",
            "The selected producer's trusted initiator issuer must follow the run issuer.",
            "Set an initiator guard matching the issuer pinned by the selected trusted producer.",
        )?;
    } else {
        plan::require(
            producer.trusted_initiator_issuer.as_deref() == Some(plan.issuer.as_str()),
            "/issuer",
            "The fixed development issuer must match the selected producer's trusted initiator issuer.",
            "Align issuer and the selected trusted producer's trustedInitiatorIssuer for this development pair.",
        )?;
    }
    plan::require(
        breg.is_some_and(|authority| {
            producer.trusted_initiator_principal_claim.as_deref()
                == Some(authority.principal.as_str())
        }),
        PRODUCER,
        "The selected producer's trusted initiator claim must match the BReg principal claim.",
        "Align trustedInitiatorPrincipalClaim with the principal claim selected by the BReg project.",
    )
}

fn check_casework_producer_scopes(
    identity: &str,
    grant: &plan::Grant,
    policy: &Value,
) -> plan::SemanticResult<()> {
    let mut required = policy["accessProfiles"][&grant.profile]["requiredScopes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    plan::require(
        required.all(|scope| grant.scopes.iter().any(|granted| granted == scope)),
        &super::bindings::roles_field(identity),
        "The identity's Casework grant lacks required scopes for the producer's profile.",
        "Assign a role that supplies the required Casework scopes.",
    )
}

impl Drop for ProductRunner<'_> {
    fn drop(&mut self) {
        // The normal exit reports stop failures explicitly.
        for (_, child) in &mut self.children {
            let _ = child.stop();
        }
    }
}

pub(super) fn child_command(binary: &Path) -> Command {
    let mut command = Command::new(binary);
    command
        .env(super::POSTURE_ENV, super::DEVELOPMENT)
        .env_remove("RSTACK_DEV_DATABASE_URL")
        .process_group(0)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    command
}

pub(super) fn wait_for_tool(
    child: &mut Child,
    active: impl Fn() -> Result<()>,
) -> Result<ExitStatus> {
    loop {
        if let Err(error) = active() {
            guard::stop_direct_child(child)?;
            return Err(error);
        }
        if guard::direct_child_exited(child)? {
            return guard::stop_direct_child(child);
        }
        thread::sleep(POLL);
    }
}

fn wait_for_guarded_tool(
    child: &mut guard::Child,
    mut active: impl FnMut() -> Result<()>,
) -> Result<ExitStatus> {
    loop {
        if let Err(error) = active() {
            child.stop()?;
            return Err(error);
        }
        if child.exited()? {
            return child.stop();
        }
        thread::sleep(POLL);
    }
}

fn only_refusal(report: &Value, code: &str) -> bool {
    let mut errors = report["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item["severity"] == "error");
    errors.next().is_some_and(|item| item["code"] == code) && errors.next().is_none()
}

fn report_codes(output: impl Read) -> Result<String> {
    let mut bytes = Vec::new();
    output.take(256 * 1024).read_to_end(&mut bytes)?;
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return Ok(String::new());
    };
    let diagnostics: Vec<&Value> = value["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    // The errors are why the command failed. Warnings stand beside them.
    let has_errors = diagnostics.iter().any(|item| item["severity"] == "error");
    let codes: BTreeSet<_> = diagnostics
        .into_iter()
        .filter(|item| !has_errors || item["severity"] == "error")
        .filter_map(|item| {
            let code = item["code"].as_str().filter(|code| {
                code.len() <= 128
                    && code
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            })?;
            let path = item["path"]
                .as_str()
                .or_else(|| item["pointer"].as_str())
                .filter(|path| {
                    !path.is_empty()
                        && path.len() <= 128
                        && path
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./~".contains(&byte))
                });
            Some(path.map_or_else(|| code.to_owned(), |path| format!("{code} at {path}")))
        })
        .take(6)
        .collect();
    if codes.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!(
            " ({})",
            codes.into_iter().collect::<Vec<_>>().join(", ")
        ))
    }
}

#[derive(serde::Deserialize, Serialize)]
pub(super) struct SchemaPerson {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project: Option<LocalId>,
    journey: String,
    step: String,
    person: String,
    #[serde(default)]
    named: bool,
}

fn breg_entry(plan: &Plan) -> Option<(usize, &plan::ProductPlan)> {
    plan.products
        .iter()
        .enumerate()
        .find(|(_, entry)| entry.product == Product::Breg)
}

fn schema_assignment_pointer(journey: &str, step: &str) -> String {
    format!(
        "/schemaTestPeople/{}/{}",
        registry_platform_yaml::escape_pointer_segment(journey),
        registry_platform_yaml::escape_pointer_segment(step)
    )
}

fn fixture_file_refusal<T, Person>(plan: &Plan<Person>, field: &str) -> plan::SemanticResult<T> {
    if plan.schema_test_people.is_empty() {
        plan::refuse(
            field,
            "The BReg fixture journeys file must be a readable regular file inside the BReg product project.",
            "Place tests/journeys.yaml inside the BReg product project without linking it outside that project.",
        )
    } else {
        plan::refuse(
            "/schemaTestPeople",
            "The BReg fixture journeys file is missing, unreadable, or outside the BReg product project.",
            "Create a readable tests/journeys.yaml inside the BReg product project, or remove schemaTestPeople.",
        )
    }
}

/// Keep the fixture path diagnostic ahead of the owning product compiler.
pub(super) fn preflight_schema_file<Person>(
    root: &Path,
    plan: &Plan<Person>,
) -> plan::SemanticResult<()> {
    for (index, entry) in plan.products.iter().enumerate() {
        if entry.product != Product::Breg {
            continue;
        }
        let project = root.join(&entry.project);
        let fixture = project.join("tests/journeys.yaml");
        if fixture.symlink_metadata().is_ok()
            && plan::resolve_file_inside(
                &project,
                Path::new("tests/journeys.yaml"),
                "",
                "BReg fixture journeys file",
            )
            .is_err()
        {
            return fixture_file_refusal(plan, &format!("/products/{index}/project"));
        }
    }
    Ok(())
}

/// One step of `tests/journeys.yaml`, with the members the runner uses to bind
/// the step to a test person. The owning `bregctl test` validates the file.
struct JourneyStep {
    journey_id: String,
    step_id: String,
    actor: Option<String>,
    access_profile: String,
    /// The step's `claims.scopes`, or `None` when it writes no `scopes`.
    scopes: Option<Vec<String>>,
    purpose: Option<String>,
}

impl JourneyStep {
    /// What the step writes that differs from a person's grant. An external
    /// issuer sets the scopes and purpose, so only the profile is compared.
    fn differences(&self, plan: &Plan, grant: &plan::Grant) -> Vec<StepDifference> {
        let mut differences = Vec::new();
        if !grant.holds(&self.access_profile) {
            differences.push(StepDifference::Profile);
        }
        if plan.jwks_uri().is_some() {
            return differences;
        }
        if self.scopes.as_ref().is_some_and(|scopes| {
            scopes.iter().collect::<BTreeSet<_>>() != grant.scopes.iter().collect()
        }) {
            differences.push(StepDifference::Scopes);
        }
        if self.purpose.as_ref().is_some_and(|purpose| {
            grant.claims.get("registry_purpose").and_then(Value::as_str) != Some(purpose)
        }) {
            differences.push(StepDifference::Purpose);
        }
        differences
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum StepDifference {
    Profile,
    Scopes,
    Purpose,
}

/// Says why a BReg journey step has no single test person: several match, no
/// one holds its profile, or its holders carry other scopes or another purpose.
fn unresolved_step(
    plan: &Plan,
    entry: &plan::ProductPlan,
    step: &JourneyStep,
    named: Option<&String>,
    matching: &[&String],
    field: String,
) -> plan::SemanticRefusal {
    let subject = format!(
        "Step `{}` of journey `{}` in the BReg project's tests/journeys.yaml",
        step.step_id, step.journey_id
    );
    let profile = &step.access_profile;
    if let [first, ..] = matching {
        let people: Vec<_> = matching.iter().map(|name| format!("`{name}`")).collect();
        return plan::SemanticRefusal::new(
            field,
            format!(
                "{subject} matches several test people: {}.",
                people.join(", ")
            ),
            format!("Name the person the step acts as, for example `actor: {first}` on the step."),
        );
    }
    if let Some(named) = named.filter(|named| !plan.people.contains_key(*named)) {
        return plan::SemanticRefusal::new(
            field,
            format!("{subject} names the test person `{named}`, which dev.yaml does not declare."),
            format!("Declare `{named}` under people in dev.yaml, or name a declared person in the step's actor."),
        );
    }
    let holders: Vec<_> = plan
        .people
        .iter()
        .filter(|(name, _)| named.is_none_or(|named| named == *name))
        .filter_map(|(name, person)| {
            let grant = person.grant_for(entry)?;
            let differences = step.differences(plan, grant);
            (!differences.contains(&StepDifference::Profile)).then_some((name, grant, differences))
        })
        .collect();
    if holders.is_empty() {
        let (who, remedy) = named.map_or_else(
            || {
                (
                    "no test person in dev.yaml holds".to_owned(),
                    format!("Give a test person in dev.yaml a role that maps to `{profile}`, or correct the step's accessProfile."),
                )
            },
            |named| {
                (
                    format!("its person `{named}` does not hold"),
                    format!("Name a person who holds `{profile}`, or correct the step's accessProfile."),
                )
            },
        );
        return plan::SemanticRefusal::new(
            field,
            format!("{subject} uses access profile `{profile}`, which {who}."),
            remedy,
        );
    }
    let mut reasons = Vec::new();
    let mut remedies = BTreeSet::new();
    for (name, grant, differences) in holders {
        let mut parts = Vec::new();
        let mut steps = Vec::new();
        if differences.contains(&StepDifference::Scopes) {
            parts.push("claims.scopes");
            steps.push(if grant.additional_profiles.is_empty() {
                format!("Set the step's claims.scopes to exactly the scopes `{profile}` requires.")
            } else {
                format!("`{name}` holds several access profiles and carries the scopes of all of them. Add a test person whose only role maps to `{profile}`, and name that person in the step's actor.")
            });
        }
        if differences.contains(&StepDifference::Purpose) {
            parts.push("claims.purpose");
            steps.push(if grant.claims.contains_key("registry_purpose") {
                format!("Set the step's claims.purpose and `people.{name}.purposes.breg` in dev.yaml to the same purpose.")
            } else {
                format!("Remove claims.purpose from the step, because no access profile of `{name}` uses a purpose.")
            });
        }
        reasons.push(format!("{} from `{name}`", parts.join(" and ")));
        remedies.insert(steps.join(" "));
    }
    plan::SemanticRefusal::new(
        field,
        format!(
            "{subject} uses access profile `{profile}`, but differs in {}.",
            reasons.join(", and in ")
        ),
        remedies.into_iter().collect::<Vec<_>>().join(" Or: "),
    )
}

fn journey_steps(path: &Path, bytes: &[u8]) -> Result<Vec<JourneyStep>> {
    let document = registry_platform_yaml::Reader::new(path.display().to_string())
        .scan(bytes)
        .map_err(|_| anyhow::anyhow!("the journeys file is not valid YAML"))?
        .context("the journeys file is empty")?
        .to_json_value();
    let text = |value: &Value, member: &str| {
        value[member]
            .as_str()
            .map(str::to_owned)
            .with_context(|| format!("a journeys entry has no {member}"))
    };
    // A later refusal names these, so free text sends the author to `bregctl
    // check`, which locates the mistake without repeating it.
    let identifier = |name: String| {
        LocalId::new(name)
            .map(String::from)
            .map_err(|_| anyhow::anyhow!("a journeys entry has an invalid identifier"))
    };
    let mut steps = Vec::new();
    for journey in document["journeys"]
        .as_array()
        .context("the journeys file has no journeys")?
    {
        for step in journey["steps"]
            .as_array()
            .context("a journey has no steps")?
        {
            let scopes = match step["claims"].get("scopes") {
                Some(scopes) => Some(
                    scopes
                        .as_array()
                        .context("a step's claims.scopes is not a list")?
                        .iter()
                        .map(|scope| {
                            scope
                                .as_str()
                                .map(str::to_owned)
                                .context("a step scope is not text")
                        })
                        .collect::<Result<_>>()?,
                ),
                None => None,
            };
            steps.push(JourneyStep {
                journey_id: identifier(text(journey, "id")?)?,
                step_id: identifier(text(step, "id")?)?,
                actor: step["actor"]
                    .as_str()
                    .map(|actor| identifier(actor.to_owned()))
                    .transpose()?,
                access_profile: identifier(text(step, "accessProfile")?)?,
                scopes,
                purpose: step["claims"]["purpose"].as_str().map(str::to_owned),
            });
        }
    }
    Ok(steps)
}

pub(super) fn schema_people(
    root: &Path,
    plan: &Plan,
    required: bool,
) -> plan::SemanticResult<Vec<SchemaPerson>> {
    let Some((product_index, entry)) = breg_entry(plan) else {
        if !plan.schema_test_people.is_empty() {
            return plan::refuse(
                "/schemaTestPeople",
                "Schema test assignments require a BReg product.",
                "Add BReg to products, or remove schemaTestPeople.",
            );
        }
        return Ok(Vec::new());
    };
    if !plan.has_named_projects() {
        return schema_people_for(root, plan, required, product_index, entry);
    }
    let mut bindings = Vec::new();
    for (index, entry) in plan
        .products
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.product == Product::Breg)
    {
        bindings.extend(schema_people_for(root, plan, required, index, entry)?);
    }
    Ok(bindings)
}

fn schema_people_for(
    root: &Path,
    plan: &Plan,
    required: bool,
    product_index: usize,
    entry: &plan::ProductPlan,
) -> plan::SemanticResult<Vec<SchemaPerson>> {
    let field = format!("/products/{product_index}/project");
    let product_root = match root.join(&entry.project).canonicalize() {
        Ok(path) if path.starts_with(root) && path.is_dir() => path,
        Ok(_) | Err(_) => return fixture_file_refusal(plan, &field),
    };
    let path = product_root.join("tests/journeys.yaml");
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && !required
                && plan.schema_test_people.is_empty() =>
        {
            return Ok(Vec::new());
        }
        Err(_) => return fixture_file_refusal(plan, &field),
    }
    let canonical = match path.canonicalize() {
        Ok(path) if path.starts_with(&product_root) && path.is_file() => path,
        Ok(_) | Err(_) => return fixture_file_refusal(plan, &field),
    };
    let bytes = match plan::read(
        &canonical,
        registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64,
    ) {
        Ok(bytes) => bytes,
        Err(_) => {
            return plan::refuse(
                if plan.schema_test_people.is_empty() {
                    &field
                } else {
                    "/schemaTestPeople"
                },
                "The BReg fixture journeys file is unreadable or exceeds the 1 MiB limit.",
                "Make tests/journeys.yaml readable and no larger than 1 MiB, then run the check again.",
            );
        }
    };
    let steps = match journey_steps(&canonical, &bytes) {
        Ok(steps) => steps,
        Err(_) => {
            return plan::refuse(
                if plan.schema_test_people.is_empty() {
                    &field
                } else {
                    "/schemaTestPeople"
                },
                "The BReg fixture journeys file is not valid.",
                "Run `rstack breg check` for authored diagnostics, then correct tests/journeys.yaml.",
            );
        }
    };
    let mut fixture_steps = BTreeMap::<&str, BTreeSet<&str>>::new();
    for step in &steps {
        fixture_steps
            .entry(&step.journey_id)
            .or_default()
            .insert(&step.step_id);
    }
    for (journey, assignments) in &plan.schema_test_people {
        for step in assignments.keys() {
            let field = schema_assignment_pointer(journey, step);
            if !fixture_steps.contains_key(journey.as_str()) {
                return plan::refuse(
                    &field,
                    "The schema test assignment names a BReg fixture journey that does not exist.",
                    "Set the journey key to a journey defined in tests/journeys.yaml, or remove this assignment.",
                );
            }
            if !fixture_steps[journey.as_str()].contains(step.as_str()) {
                return plan::refuse(
                    &field,
                    "The schema test assignment names a BReg fixture step that does not exist in the named journey.",
                    "Set the step key to a step defined in that fixture journey, or remove this assignment.",
                );
            }
        }
    }
    let mut bindings = Vec::new();
    for step in steps {
        let authored = plan
            .schema_test_people
            .get(&step.journey_id)
            .and_then(|steps| steps.get(&step.step_id));
        if authored
            .zip(step.actor.as_ref())
            .is_some_and(|(first, second)| first != second)
        {
            return plan::refuse(
                &schema_assignment_pointer(&step.journey_id, &step.step_id),
                "The BReg journey actor differs from the development plan's assignment.",
                "Choose the same actor in both places, or remove the development plan's assignment.",
            );
        }
        let explicit = step.actor.as_ref().or(authored);
        let aliases: Vec<_> = plan
            .people
            .iter()
            .filter(|(name, person)| {
                explicit.is_none_or(|selected| selected == *name)
                    && person
                        .grant_for(entry)
                        .is_some_and(|grant| step.differences(plan, grant).is_empty())
            })
            .map(|(name, _)| name)
            .collect();
        let [person] = aliases.as_slice() else {
            let field = schema_assignment_pointer(&step.journey_id, &step.step_id);
            return Err(unresolved_step(
                plan, entry, &step, explicit, &aliases, field,
            ));
        };
        bindings.push(SchemaPerson {
            project: entry.id.clone(),
            journey: step.journey_id,
            step: step.step_id,
            named: step.actor.is_some(),
            person: (*person).clone(),
        });
    }
    Ok(bindings)
}

/// One Casework producer a run binds to its issuer: the dev.yaml binding
/// that names it, the producer, the test person whose grant and subject it
/// uses, and the exact guards.
struct GuardedProducer<'a> {
    binding: &'static str,
    producer: &'a str,
    identity: &'a str,
    guard: &'a RunProducer,
    initiator: Option<&'a RunInitiator>,
}

/// Every producer the plan binds to the run issuer.
fn guarded_producers(plan: &Plan) -> Vec<GuardedProducer<'_>> {
    let mut producers = Vec::new();
    if let Some(binding) = &plan.bindings.breg_review_authority {
        if let Some(guard) = &binding.run_issuer_binding {
            producers.push(GuardedProducer {
                binding: "/bindings/bregReviewAuthority",
                producer: &binding.producer,
                identity: &binding.identity,
                guard: &guard.producer,
                initiator: guard.initiator.as_ref(),
            });
        }
    }
    if let Some(binding) = &plan.bindings.coordinator_review_producer {
        producers.push(GuardedProducer {
            binding: "/bindings/coordinatorReviewProducer",
            producer: &binding.producer,
            identity: &binding.identity,
            guard: &binding.run_issuer_binding.producer,
            initiator: None,
        });
    }
    producers
}

/// Writes the run's loopback issuer into a copy of the Casework project at
/// `bound`. The source project is never edited. The copy changes only each
/// bound producer's `issuer`, and its `trustedInitiatorIssuer` when the
/// binding names an initiator. The caller then runs the public `caseworkctl
/// check` and `package` on the copy, which refuse every other policy error.
fn bind_casework_run_issuer(plan: &Plan, project: &Path, bound: &Path) -> Result<()> {
    let document = checked_casework_run_issuer(plan, project)?;
    ensure!(
        is_loopback_run_issuer(&plan.issuer),
        "the run issuer is not a loopback URL of the form http://127.0.0.1:<port>"
    );
    write_bound_casework_project(plan, project, bound, document, &plan.issuer)
}

fn write_bound_casework_project(
    plan: &Plan,
    project: &Path,
    bound: &Path,
    mut document: Value,
    issuer: &str,
) -> Result<()> {
    for bound_producer in guarded_producers(plan) {
        let entry = &mut document["trustedProducers"][bound_producer.producer];
        entry["issuer"] = json!(issuer);
        if bound_producer.initiator.is_some() {
            entry["trustedInitiatorIssuer"] = json!(issuer);
        }
    }
    copy_project(project, bound)?;
    write_private(
        &bound.join("casework.yaml"),
        serde_norway::to_string(&document)?.as_bytes(),
    )
}

/// Avoid a collision caused only by a stand-in. Startup checks the allocated
/// issuer on the private copy it will pair and package.
fn casework_projection_issuer(policy: &Value) -> Result<String> {
    let authored_issuers: BTreeSet<_> = policy["trustedProducers"]
        .as_object()
        .into_iter()
        .flat_map(serde_json::Map::values)
        .filter_map(|producer| producer["issuer"].as_str())
        .collect();
    (1..=u16::MAX)
        .map(|port| format!("http://127.0.0.1:{port}"))
        .find(|issuer| !authored_issuers.contains(issuer.as_str()))
        .context("no unused stand-in issuer for Casework review inspection")
}

fn inspect_projected_casework(
    tool: &Path,
    project: &SelectedProduct,
    terminate: &AtomicBool,
) -> Result<()> {
    let report = strict_tool_report(
        tool,
        "caseworkctl",
        "check",
        &[project.root.as_os_str()],
        terminate,
    );
    check_prepared_casework(project, report, terminate.load(Ordering::Relaxed), false)
}

/// Report the Casework refusal class at its plan field without carrying
/// authored paths or producer values from the owner report.
fn check_prepared_casework(
    project: &SelectedProduct,
    report: Result<(ExitStatus, Value)>,
    interrupted: bool,
    package: bool,
) -> Result<()> {
    let unavailable = |error| {
        if interrupted {
            return error;
        }
        inspection_unavailable(
            Product::Casework,
            &project.field,
            if package {
                "check the prospective Casework review package"
            } else {
                "check the Casework project with the run issuer"
            },
            error,
        )
    };
    let (status, report) = report.map_err(unavailable)?;
    if status.success()
        && report["apiVersion"] == CASEWORK_REPORT_API_VERSION
        && report["kind"] == "CaseworkReport"
        && report["command"] == "check"
        && report["status"] == "complete"
        && report["ok"] == true
    {
        return Ok(());
    }
    if status.code() == Some(1) && casework_domain_refusal(&report, "check") {
        if package {
            return Err(plan::SemanticRefusal::new(
                &project.field,
                "Casework refused the prospective review package.",
                "Correct the Casework package inputs and retry the development run.",
            )
            .into());
        }
        let duplicate = report["diagnostics"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|finding| {
                finding["severity"] == "error"
                    && finding["code"] == "casework.review-producer.duplicate-principal"
            });
        if duplicate {
            return Err(plan::SemanticRefusal::new(
                "/bindings/bregReviewAuthority/runIssuerBinding",
                "The run issuer gives two Casework producers the same profile, issuer and subject.",
                "Give each producer a distinct profile or subject and align its development binding.",
            ).into());
        }
        return Err(plan::SemanticRefusal::new(
            &project.field,
            "Casework refused the project with the projected run issuer.",
            "Correct the Casework producer bindings and run the development check again.",
        )
        .into());
    }
    Err(unavailable(anyhow::anyhow!(
        "caseworkctl check did not report a project result"
    )))
}

/// Reads the Casework project's `casework.yaml` and refuses, at the dev.yaml
/// pointer, a run issuer binding that does not match the trusted producer it
/// names. `check` runs this before any product starts; `start` runs it again
/// before binding the run issuer.
fn checked_casework_run_issuer(plan: &Plan, project: &Path) -> Result<Value> {
    let refuse = |pointer: String, message: &str, action: &str| {
        anyhow::Error::from(plan::SemanticRefusal::new(&pointer, message, action))
    };
    let producers = guarded_producers(plan);
    ensure!(
        !producers.is_empty(),
        "the plan binds no producer to the run issuer"
    );
    let source = project.join("casework.yaml");
    let bytes = fs::read(&source).with_context(|| format!("cannot read {}", source.display()))?;
    let document = registry_platform_yaml::Reader::new(source.display().to_string())
        .scan(&bytes)
        .map_err(|_| anyhow::anyhow!("{} is not valid YAML", source.display()))?
        .with_context(|| format!("{} is empty", source.display()))?
        .to_json_value();
    for GuardedProducer {
        binding,
        producer: id,
        identity: alias,
        guard: expected,
        initiator,
    } in producers
    {
        let run_issuer_binding = format!("{binding}/runIssuerBinding");
        let identity = &plan.people[alias];
        let grant = &identity.grants[&Product::Casework];
        let producer = document["trustedProducers"][id].clone();
        if !producer.is_object() {
            return Err(refuse(
                format!("{binding}/producer"),
                "The Casework project has no trusted producer with this ID.",
                "Set producer to a trustedProducers entry in casework.yaml.",
            ));
        }
        let text = |member: &str| producer[member].as_str().unwrap_or_default();
        if text("issuer") != expected.expected_issuer {
            return Err(refuse(
                format!("{run_issuer_binding}/producer/expectedIssuer"),
                "The producer's issuer in casework.yaml is not the issuer the binding expects.",
                "Set expectedIssuer to the issuer the Casework project pins for this producer.",
            ));
        }
        if text("profile") != expected.expected_profile
            || grant.profile != expected.expected_profile
        {
            return Err(refuse(
                format!("{run_issuer_binding}/producer/expectedProfile"),
                "The producer's profile in casework.yaml, the binding and the identity's Casework grant must be the same profile.",
                "Set expectedProfile and the identity's Casework grant profile to the producer's profile.",
            ));
        }
        if text("subject") != expected.expected_subject
            || identity.subject != expected.expected_subject
        {
            return Err(refuse(
                format!("{run_issuer_binding}/producer/expectedSubject"),
                "The producer's subject in casework.yaml, the binding and the identity's subject must be the same subject.",
                "Set expectedSubject and the identity's subject to the producer's subject.",
            ));
        }
        check_casework_producer_scopes(alias, grant, &document)?;
        if let Some(initiator) = initiator {
            if producer["trustedInitiatorIssuer"].as_str()
                != Some(initiator.expected_issuer.as_str())
            {
                return Err(refuse(
                    format!("{run_issuer_binding}/initiator/expectedIssuer"),
                    "The producer's trustedInitiatorIssuer in casework.yaml is not the issuer the binding expects.",
                    "Set expectedIssuer to the trustedInitiatorIssuer the Casework project pins for this producer.",
                ));
            }
        }
    }
    Ok(document)
}

/// Refuses, at the authored field, a Coordinator review producer the run
/// cannot bind exactly: a `casework-review-producer` connection without the
/// binding, a binding whose connection, producer, profile or completion does
/// not match the Coordinator runtime and `casework.yaml`, or a producer whose
/// guards do not match. `check` runs this before any product starts and
/// `start` again before rendering the Coordinator.
fn checked_coordinator_review_producer(
    plan: &Plan,
    casework: &Path,
    coordinator: &Path,
) -> Result<()> {
    let runtime = authored_document(&coordinator.join("runtime.yaml"))?;
    checked_coordinator_review_runtime(plan, casework, &runtime)
}

/// The same check over a Coordinator runtime document already read, so
/// `start` checks exactly the document it renders.
fn checked_coordinator_review_runtime(plan: &Plan, casework: &Path, runtime: &Value) -> Result<()> {
    const BINDING: &str = "/bindings/coordinatorReviewProducer";
    let refuse = |pointer: String, message: &str, action: &str| {
        anyhow::Error::from(plan::SemanticRefusal::new(&pointer, message, action))
    };
    let Some(binding) = &plan.bindings.coordinator_review_producer else {
        let producers = runtime["connections"]
            .as_object()
            .is_some_and(|connections| {
                connections
                    .values()
                    .any(|connection| connection["type"] == "casework-review-producer")
            });
        if producers
            && plan
                .products
                .iter()
                .any(|entry| entry.product == Product::Casework)
        {
            return Err(refuse(
                "/bindings".to_owned(),
                "A Coordinator casework-review-producer connection needs bindings.coordinatorReviewProducer before Casework trusts it in this run.",
                "Add bindings.coordinatorReviewProducer naming the connection, producer, identity, completion destination and run issuer guards.",
            ));
        }
        return Ok(());
    };
    let unbound = runtime["connections"]
        .as_object()
        .is_some_and(|connections| {
            connections.iter().any(|(name, connection)| {
                name != &binding.connection && connection["type"] == "casework-review-producer"
            })
        });
    if unbound {
        return Err(refuse(
            format!("{BINDING}/connection"),
            "Another Coordinator casework-review-producer connection has no binding, so Casework would not trust it in this run.",
            "Keep one casework-review-producer connection, the one this binding names.",
        ));
    }
    let connection = &runtime["connections"][&binding.connection];
    if connection["type"] != "casework-review-producer" {
        return Err(refuse(
            format!("{BINDING}/connection"),
            "The Coordinator runtime.yaml has no casework-review-producer connection with this name.",
            "Set connection to the Coordinator connection that submits review requests to Casework.",
        ));
    }
    if connection["producer"].as_str() != Some(binding.producer.as_str()) {
        return Err(refuse(
            format!("{BINDING}/producer"),
            "The Coordinator connection names another Casework producer.",
            "Set producer to the producer the Coordinator connection names.",
        ));
    }
    let grant = &plan.people[&binding.identity].grants[&Product::Casework];
    if connection["profile"].as_str() != Some(grant.profile.as_str()) {
        return Err(refuse(
            format!("{BINDING}/connection"),
            "The Coordinator connection's profile is not the identity's Casework grant profile.",
            "Set the connection's profile to the producer's Casework profile.",
        ));
    }
    let Some(recipient) = connection["completion"]["recipientBinding"].as_str() else {
        return Err(refuse(
            format!("{BINDING}/connection"),
            "The Coordinator connection has no completion, so Casework could not wake the waiting run.",
            "Add completion with the recipientBinding casework.yaml names; the run supplies its key.",
        ));
    };
    let document = checked_casework_run_issuer(plan, casework)?;
    let completion = &document["trustedProducers"][&binding.producer]["completion"];
    if completion["destinationId"].as_str() != Some(binding.completion_destination.as_str()) {
        return Err(refuse(
            format!("{BINDING}/completionDestination"),
            "The producer's completion destination in casework.yaml is not the binding's.",
            "Set completionDestination to the producer's completion destinationId in casework.yaml.",
        ));
    }
    if completion["recipientBinding"].as_str() != Some(recipient) {
        if plan.automatic_review {
            let source = casework.join("casework.yaml");
            let tree = authored_tree(&source)?;
            return Err(Report::new(vec![casework_completion_diagnostic(
                &source,
                &tree,
                &binding.producer,
                "recipientBinding",
                "The completion recipientBinding must match the bound Coordinator connection.",
                "Use the same recipientBinding in the producer's completion and the Coordinator connection.",
            )])
            .into());
        }
        return Err(refuse(
            format!("{BINDING}/connection"),
            "The Coordinator connection's completion recipientBinding is not the one casework.yaml names for this producer.",
            "Use the same recipientBinding in the Coordinator connection and the producer's completion.",
        ));
    }
    Ok(())
}

fn preview_profile(product: Product, profile: &str) -> Option<&str> {
    matches!(
        product,
        Product::Breg | Product::Casework | Product::Scheduling
    )
    .then_some(profile)
}

/// Refuses, at the dev.yaml pointer, a Coordinator BReg client binding whose
/// connection is not a `breg` connection without task authority, using the
/// identity's BReg grant profile. `check` runs this before any product starts
/// and `start` again before rendering the Coordinator.
fn checked_coordinator_breg_client(plan: &Plan, coordinator: &Path) -> Result<()> {
    if plan.bindings.coordinator_breg_client.is_none() {
        return Ok(());
    }
    let runtime = authored_document(&coordinator.join("runtime.yaml"))?;
    checked_coordinator_breg_runtime(plan, &runtime)
}

/// The same check over a Coordinator runtime document already read, so
/// `start` checks exactly the document it renders.
fn checked_coordinator_breg_runtime(plan: &Plan, runtime: &Value) -> Result<()> {
    const CONNECTION: &str = "/bindings/coordinatorBregClient/connection";
    let Some(binding) = &plan.bindings.coordinator_breg_client else {
        return Ok(());
    };
    let refuse = |message: &str, action: &str| {
        Err(anyhow::Error::from(plan::SemanticRefusal::new(
            CONNECTION, message, action,
        )))
    };
    let connection = &runtime["connections"][&binding.connection];
    if connection["type"] != "breg" {
        return refuse(
            "The Coordinator runtime.yaml has no breg connection with this name.",
            "Set connection to the Coordinator connection that invokes BReg Actions.",
        );
    }
    if !connection["authorization"]["taskAuthority"].is_null() {
        return refuse(
            "The connection delegates to task authority, which this binding never supplies.",
            "Remove taskAuthority from the bound connection.",
        );
    }
    let grant = &plan.people[&binding.identity].grants[&Product::Breg];
    if connection["profile"].as_str() != Some(grant.profile.as_str()) {
        return refuse(
            "The connection's profile is not the identity's BReg grant profile.",
            "Set the connection's profile to the identity's BReg grant profile.",
        );
    }
    Ok(())
}

/// Only a reserved loopback run URL is bound, never a remote issuer.
pub(super) fn is_loopback_run_issuer(issuer: &str) -> bool {
    issuer
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| issuer.strip_prefix("http://[::1]:"))
        .map(|rest| rest.strip_suffix('/').unwrap_or(rest))
        .is_some_and(|port| {
            !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port > 1)
        })
}

fn has_run_source(plan: &Plan) -> bool {
    plan.bindings.binds_run_issuer()
}

fn session_pages_run_config(document: &Value) -> Vec<Value> {
    document["pages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|page| {
            let prefix = page["prefix"].as_str()?;
            let public = page["public"].as_bool().unwrap_or(false);
            let match_mode = page["match"].as_str().unwrap_or("prefix");
            let sign_in = if public {
                Value::Null
            } else {
                page["signIn"]
                    .as_str()
                    .map(Value::from)
                    .unwrap_or(Value::Null)
            };
            Some(json!({
                "prefix": prefix,
                "match": match_mode,
                "signIn": sign_in,
                "public": public,
            }))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bindings::{Bindings, BregReviewAuthority, CaseworkContextProvider};
    use registry_platform_config::service_compiler::development_plan;
    use registry_platform_config::service_roles::{assign_roles, decode_role_document};
    use registry_platform_testing::RefusingPort;
    use registry_platform_yaml::{Expect, Reader};
    use std::{
        io::{BufRead, BufReader},
        os::unix::fs::PermissionsExt,
        sync::mpsc,
    };

    #[test]
    fn external_sign_in_report_uses_the_globally_selected_page_for_each_kind() {
        let document = json!({
            "pages": [
                {"prefix": "/", "signIn": "applicant"},
                {"prefix": "/apply/", "signIn": "applicant"},
                {"prefix": "/review.html", "signIn": "reviewer"}
            ],
            "modules": [
                {"prefix": "/apply/source/"}
            ],
            "functions": {"entries": {
                "lookup": {"prefix": "/api/functions/lookup"}
            }}
        });
        assert_eq!(
            sign_in_return_path(&document, "/review.html", "applicant", false).as_deref(),
            Some("/")
        );
        assert_eq!(
            sign_in_return_path(&document, "/review.html", "reviewer", false).as_deref(),
            Some("/review.html")
        );
        assert_eq!(
            sign_in_return_path(&document, "/apply/source/form.html", "applicant", false)
                .as_deref(),
            Some("/")
        );
        assert_eq!(
            sign_in_return_path(&document, "/api/functions/lookup", "applicant", false).as_deref(),
            Some("/")
        );
        for reserved in [
            "/session/guide.html",
            "/api/functions/undeclared.html",
            "/api/machine/functions/guide.html",
            "/registry-call-pass/guide.html",
        ] {
            assert_eq!(
                sign_in_return_path(&document, reserved, "applicant", false).as_deref(),
                Some("/"),
                "Session reserves {reserved}"
            );
        }
    }

    #[test]
    fn external_sign_in_report_avoids_the_private_casework_source_relay() {
        let document = json!({
            "pages": [
                {"prefix": "/", "signIn": "applicant"},
                {"prefix": "/source/v1/", "signIn": "reviewer"},
                {"prefix": "/review/", "signIn": "reviewer"}
            ]
        });
        assert_eq!(
            sign_in_return_path(&document, "/source/v1/example.html", "reviewer", true).as_deref(),
            Some("/review/")
        );
        assert_eq!(
            sign_in_return_path(&document, "/source/v1/example.html", "reviewer", false).as_deref(),
            Some("/source/v1/example.html")
        );
    }

    #[test]
    fn projected_service_only_modules_follow_authored_module_ids() {
        let mut document = json!({
            "modules": [
                {"id": "registration-records", "product": "breg"},
                {"id": "taxes", "product": "breg", "signIns": ["citizen"]},
                {"id": "permits", "product": "breg", "signIns": ["citizen"]}
            ],
            "functions": {"entries": {"lookup": {
                "asService": {"products": [
                    {"product": "records", "module": "registration-records"}
                ]}
            }}}
        });
        restrict_service_only_module_sign_ins(
            &mut document,
            &BTreeSet::from(["registration-records".to_owned(), "taxes".to_owned()]),
        )
        .unwrap();

        assert_eq!(document["modules"][0]["signIns"], json!([]));
        assert_eq!(document["modules"][1]["id"], json!("permits"));
        assert_eq!(document["modules"][1]["signIns"], json!(["citizen"]));
    }

    #[test]
    fn startup_journey_selects_only_person_admitting_casework() {
        let service_only = [session_run::SessionModule {
            id: "service-reviews",
            product: Product::Casework.name(),
            audience: "urn:service-reviews",
            admits_people: false,
        }];
        assert_eq!(person_casework_module(&service_only), None);

        let person = [session_run::SessionModule {
            id: "reviews",
            product: Product::Casework.name(),
            audience: "urn:reviews",
            admits_people: true,
        }];
        assert_eq!(person_casework_module(&person), Some("reviews"));
    }

    #[test]
    #[ignore = "requires a built Registry Session executable in RSTACK_SESSION_BIN"]
    fn generated_session_keeps_only_referenced_service_only_aliases() {
        let root = tempfile::tempdir().unwrap();
        let functions = serde_json::from_value(json!({
            "serviceId": "preview",
            "declarationDigest": format!("sha256:{}", "a".repeat(64)),
            "entries": {"lookup": {
                "prefix": "/api/functions/lookup",
                "callers": {"page": {"signIns": [session_run::SIGN_IN]}},
                "asService": {
                    "role": "reader",
                    "products": [{"product": "archive", "module": "archive-records"}]
                },
                "timeoutSeconds": 10
            }},
            "serviceIdentities": [{
                "role": "reader",
                "clientId": "preview-functions-reader",
                "signingKeyRef": "secret:file/reader-key",
                "productSigningKeys": {
                    "archive": {"signingKeyRef": "secret:file/archive-key"}
                },
                "requiredScopes": {"archive": ["registry.read"]}
            }]
        }))
        .unwrap();
        let modules = [
            session_run::SessionModule {
                id: "archive-records",
                product: "breg",
                audience: "urn:archive",
                admits_people: false,
            },
            session_run::SessionModule {
                id: "archive-admin",
                product: "breg",
                audience: "urn:archive",
                admits_people: false,
            },
        ];
        let mut document = SessionRuntime {
            run_id: "00000000000040008000000000000123",
            call_context: &session_run::PreviewCallContext::prepare(
                root.path(),
                &format!("http://{}:41000", Ipv4Addr::LOCALHOST),
            )
            .unwrap(),
            issuer: "http://127.0.0.1:41001",
            public: "127.0.0.1:41002".parse().unwrap(),
            check: "127.0.0.1:41003".parse().unwrap(),
            pass: Some("127.0.0.1:41004".parse().unwrap()),
            webhook: None,
            store: DatabaseTransport::LoopbackPlaintext,
            person_audience: "urn:person",
            modules: &modules,
            scopes: &[],
            functions: Some(&functions),
            review: None,
            function_gateway: None,
        }
        .document(root.path());
        restrict_service_only_module_sign_ins(
            &mut document,
            &BTreeSet::from(["archive-records".to_owned(), "archive-admin".to_owned()]),
        )
        .unwrap();
        assert_eq!(document["modules"].as_array().unwrap().len(), 1);
        assert_eq!(document["modules"][0]["id"], json!("archive-records"));
        assert_eq!(document["modules"][0]["signIns"], json!([]));
        let path = root.path().canonicalize().unwrap().join("session.json");
        fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
        let session_binary = std::env::var_os("RSTACK_SESSION_BIN")
            .expect("set RSTACK_SESSION_BIN to a built Registry Session executable");
        let output = Command::new(session_binary)
            .args(["--posture", "development", "--runtime-config"])
            .arg(&path)
            .args(["check", "--format", "json"])
            .output()
            .expect("run the Registry Session configuration checker");
        assert!(
            output.status.success(),
            "Registry Session refused the projected runtime: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn canonical_facility_schema_people_require_exact_scopes_and_assignments() {
        const JOURNEY: &str = "bounded-facility-and-batch-validation";
        const NORTH: &str = "facility-operator";
        const SOUTH: &str = "facility-south-operator";
        const FIRST: &str = "create-north-district-facility";
        const CONCEALED: &str = "south-district-claim-cannot-see-north-record";
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/acceptance/facility")
            .canonicalize()
            .unwrap();
        let mut plan = facility_schema_plan(&root);

        let bindings = schema_people(&root, &plan, true).unwrap();
        assert_eq!(
            bindings
                .iter()
                .map(|binding| (
                    binding.journey.as_str(),
                    binding.step.as_str(),
                    binding.person.as_str(),
                ))
                .collect::<Vec<_>>(),
            [
                (JOURNEY, FIRST, NORTH),
                (JOURNEY, "get-north-district-facility", NORTH),
                (JOURNEY, "rename-north-district-facility", NORTH),
                (JOURNEY, "list-north-district-facilities", NORTH),
                (JOURNEY, CONCEALED, SOUTH),
                (JOURNEY, "batch-refuses-out-of-bounds-installation", NORTH),
            ],
        );
        for (alias, district) in [(NORTH, "north-district"), (SOUTH, "south-district")] {
            let person = &plan.people[alias];
            assert_eq!(person.subject, "synthetic-facility-operator");
            assert_eq!(person.client, "facility-operator");
            let grant = &person.grants[&Product::Breg];
            assert_eq!(grant.scopes, ["registry:facility:operate"]);
            assert_eq!(grant.claims["administrative_boundaries"], json!([district]));
        }

        let assert_refused = |root: &Path, plan: &Plan, step, why: &str| {
            let Err(refusal) = schema_people(root, plan, true) else {
                panic!("expected the facility schema assignment to fail for {step}");
            };
            assert_eq!(
                refusal.to_string(),
                format!(
                    "dev.yaml /schemaTestPeople/{JOURNEY}/{step}: Step `{step}` of journey `{JOURNEY}` in the BReg project's tests/journeys.yaml {why}"
                )
            );
        };
        let profile = plan.people[NORTH].grants[&Product::Breg].profile.clone();
        for (alias, step) in [(NORTH, FIRST), (SOUTH, CONCEALED)] {
            let scopes_differ = format!(
                "uses access profile `{profile}`, but differs in claims.scopes from `{alias}`. Next: Set the step's claims.scopes to exactly the scopes `{profile}` requires."
            );
            let mut plan = facility_schema_plan(&root);
            let grant = plan
                .people
                .get_mut(alias)
                .unwrap()
                .grants
                .get_mut(&Product::Breg)
                .unwrap();
            let scopes = std::mem::take(&mut grant.scopes);
            assert_refused(&root, &plan, step, &scopes_differ);

            let grant = plan
                .people
                .get_mut(alias)
                .unwrap()
                .grants
                .get_mut(&Product::Breg)
                .unwrap();
            grant.scopes = scopes;
            grant.scopes.push("registry:facility:extra".to_owned());
            assert_refused(&root, &plan, step, &scopes_differ);

            let grant = plan
                .people
                .get_mut(alias)
                .unwrap()
                .grants
                .get_mut(&Product::Breg)
                .unwrap();
            grant.additional_profiles.push("another".to_owned());
            assert_refused(&root, &plan, step, &format!(
                "uses access profile `{profile}`, but differs in claims.scopes from `{alias}`. Next: `{alias}` holds several access profiles and carries the scopes of all of them. Add a test person whose only role maps to `{profile}`, and name that person in the step's actor."
            ));

            let grant = plan
                .people
                .get_mut(alias)
                .unwrap()
                .grants
                .get_mut(&Product::Breg)
                .unwrap();
            grant.scopes.pop();
            grant.additional_profiles.clear();
            grant
                .claims
                .insert("registry_purpose".to_owned(), json!("elsewhere"));
            assert_refused(&root, &plan, step, &format!(
                "uses access profile `{profile}`, but differs in claims.purpose from `{alias}`. Next: Set the step's claims.purpose and `people.{alias}.purposes.breg` in dev.yaml to the same purpose."
            ));

            let grant = plan
                .people
                .get_mut(alias)
                .unwrap()
                .grants
                .get_mut(&Product::Breg)
                .unwrap();
            grant.profile = "another".to_owned();
            assert_refused(&root, &plan, step, &format!(
                "uses access profile `{profile}`, which its person `{alias}` does not hold. Next: Name a person who holds `{profile}`, or correct the step's accessProfile."
            ));
        }

        // The canonical journey names its actors. Remove one actor in a copy
        // so the test can exercise the plan assignment and its absence.
        let scratch = tempfile::tempdir().unwrap();
        let unassigned = scratch.path().canonicalize().unwrap();
        fs::create_dir(unassigned.join("tests")).unwrap();
        let mut journeys = authored_document(&root.join("tests/journeys.yaml")).unwrap();
        let journey = journeys["journeys"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|journey| journey["id"] == JOURNEY)
            .unwrap();
        let step = journey["steps"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|step| step["id"] == CONCEALED)
            .unwrap();
        assert_eq!(
            step.as_object_mut().unwrap().remove("actor"),
            Some(json!(SOUTH))
        );
        fs::write(
            unassigned.join("tests/journeys.yaml"),
            serde_json::to_vec(&journeys).unwrap(),
        )
        .unwrap();
        assert_refused(&unassigned, &plan, CONCEALED, &format!(
            "matches several test people: `{NORTH}`, `{SOUTH}`. Next: Name the person the step acts as, for example `actor: {NORTH}` on the step."
        ));
        let mut nobody = facility_schema_plan(&root);
        for person in nobody.people.values_mut() {
            person.grants.get_mut(&Product::Breg).unwrap().profile = "another".to_owned();
        }
        assert_refused(&unassigned, &nobody, FIRST, &format!(
            "uses access profile `{profile}`, which its person `{NORTH}` does not hold. Next: Name a person who holds `{profile}`, or correct the step's accessProfile."
        ));

        let mut undeclared = facility_schema_plan(&root);
        let person = undeclared.people.remove(NORTH).unwrap();
        assert_refused(&root, &undeclared, FIRST, &format!(
            "names the test person `{NORTH}`, which dev.yaml does not declare. Next: Declare `{NORTH}` under people in dev.yaml, or name a declared person in the step's actor."
        ));
        undeclared.people.insert(NORTH.to_owned(), person);
        let grant = undeclared
            .people
            .get_mut(NORTH)
            .unwrap()
            .grants
            .get_mut(&Product::Breg)
            .unwrap();
        grant.claims.remove("registry_purpose").unwrap();
        assert_refused(&root, &undeclared, FIRST, &format!(
            "uses access profile `{profile}`, but differs in claims.purpose from `{NORTH}`. Next: Remove claims.purpose from the step, because no access profile of `{NORTH}` uses a purpose."
        ));

        // These names come from a file that no identifier rule has read yet.
        let written = serde_json::to_string(&journeys).unwrap();
        for member in ["accessProfile", "actor", "id"] {
            let mut free_text: Value = serde_json::from_str(&written).unwrap();
            let journey = free_text["journeys"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|journey| journey["id"] == JOURNEY)
                .unwrap();
            journey["steps"][0][member] = json!("Bearer SECRET-1 Maria Perez");
            fs::write(
                unassigned.join("tests/journeys.yaml"),
                serde_json::to_vec(&free_text).unwrap(),
            )
            .unwrap();
            let Err(refusal) = schema_people(&unassigned, &plan, true) else {
                panic!("expected {member} to be refused");
            };
            let refusal = refusal.to_string();
            assert!(!refusal.contains("SECRET"), "{member}: {refusal}");
            assert!(refusal.contains("rstack breg check"), "{member}: {refusal}");
        }
        fs::write(unassigned.join("tests/journeys.yaml"), written).unwrap();

        plan.schema_test_people.insert(
            JOURNEY.to_owned(),
            BTreeMap::from([(CONCEALED.to_owned(), SOUTH.to_owned())]),
        );
        let bindings = schema_people(&unassigned, &plan, true).unwrap();
        let binding = bindings
            .iter()
            .find(|binding| binding.step == CONCEALED)
            .unwrap();
        assert_eq!(binding.person, SOUTH);
    }

    fn facility_schema_plan(root: &Path) -> Plan {
        let dev_path = root.join("dev.yaml");
        let settings = Reader::new(dev_path.to_string_lossy())
            .read(&fs::read(&dev_path).unwrap(), &Expect::one(&plan::FORMAT))
            .unwrap();
        let mut document = development_plan(root, &settings).unwrap().native;
        let registry = authored_document(&root.join("registry.yaml")).unwrap();
        let service = root.join("service.yaml");
        let service =
            decode_role_document(&service.to_string_lossy(), &fs::read(&service).unwrap()).unwrap();
        let dev = document.as_object_mut().unwrap();
        dev.remove("apiVersion").unwrap();
        dev.remove("kind").unwrap();

        // Supply the resolved grants consumed by schema_people using the
        // facility's role declarations and BReg profile scopes.
        for person in dev
            .get_mut("people")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            let roles: Vec<String> = serde_json::from_value(person["roles"].clone()).unwrap();
            let assignment = assign_roles(&service.roles, &roles).unwrap();
            let profiles = &assignment.profiles["breg"];
            assert_eq!(profiles.len(), 1);
            let profile = *profiles.first().unwrap();
            let scopes = &registry["accessProfiles"][profile]["requiredScopes"];
            let mut claims = person["claims"]["breg"]
                .as_object()
                .cloned()
                .unwrap_or_default();
            if let Some(purpose) = person["tokenFixtures"]["breg"]["purpose"]
                .as_str()
                .or_else(|| person["purposes"]["breg"].as_str())
            {
                claims.insert("registry_purpose".to_owned(), json!(purpose));
            }
            *person = json!({
                "subject": person["subject"], "client": person["client"],
                "grants": {"breg": {"profile": profile, "scopes": scopes, "claims": claims}}
            });
        }
        serde_json::from_value(document).unwrap()
    }

    #[test]
    fn the_project_copy_is_private_to_the_owner() {
        let scratch = tempfile::tempdir().unwrap();
        let source = scratch.path().join("source");
        fs::create_dir_all(source.join("keys")).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(source.join("keys"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(source.join("keys/signing.key"), "secret").unwrap();
        fs::set_permissions(
            source.join("keys/signing.key"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        fs::write(source.join("run.sh"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(source.join("run.sh"), fs::Permissions::from_mode(0o555)).unwrap();
        let target = scratch.path().join("copy");
        copy_project(&source, &target).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&target), 0o700);
        assert_eq!(mode(&target.join("keys")), 0o700);
        assert_eq!(mode(&target.join("keys/signing.key")), 0o600);
        assert_eq!(mode(&target.join("run.sh")), 0o700);
        fs::write(target.join("keys/signing.key"), "replacement").unwrap();
        assert_eq!(mode(&source.join("keys/signing.key")), 0o444);
        assert_eq!(mode(&source.join("run.sh")), 0o555);
        assert_eq!(
            fs::read_to_string(source.join("keys/signing.key")).unwrap(),
            "secret"
        );
    }

    #[test]
    fn breg_validation_refusal_carries_the_tool_diagnostics() {
        let invalid = InvalidBregProject {
            findings: "registry.yaml project.apiVersion[1]: the document ends".to_owned(),
            actions: "correct-source".to_owned(),
        };
        let refusal = breg_validation_refusal("/products/0/project", &invalid).to_string();
        assert!(
            refusal.contains("registry.yaml project.apiVersion[1]: the document ends"),
            "the refusal must name the file: {refusal}"
        );
        assert!(
            !refusal.contains(".."),
            "each sentence ends once: {refusal}"
        );
        assert!(
            !refusal.contains("rstack breg check"),
            "the refusal must not send the adopter to a second command"
        );
    }

    #[test]
    fn casework_findings_keep_the_owning_tool_error_diagnostics() {
        let report = json!({"diagnostics":[
            {"severity":"error","path":"casework.yaml#/forms/0","message":"unknown form field"},
            {"severity":"warning","path":"casework.yaml#/x","message":"ignored warning"}]});
        assert_eq!(
            casework_findings(&report),
            "casework.yaml#/forms/0: unknown form field"
        );
    }

    #[test]
    fn a_failed_schema_test_keeps_the_tools_report_and_its_codes() {
        use std::io::Write as _;
        use std::os::unix::process::ExitStatusExt as _;
        let scratch = tempfile::tempdir().unwrap();
        let id = "0123456789abcdef0123456789abcdef";
        let root = scratch.path().join(id);
        private_directory(&root).unwrap();
        drop(open_log(&root, "breg-test").unwrap());
        let mut output = tempfile::tempfile_in(&root).unwrap();
        let report = br#"{"ok":false,"command":"test","diagnostics":[{"severity":"error","code":"test.step.failed","path":"journeys[0].steps[0]","message":"the tool's own words"}]}"#;
        output.write_all(report).unwrap();
        let error = logged_tool_result(
            ExitStatus::from_raw(256),
            &mut output,
            &root,
            ("breg", "test"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("test.step.failed"));
        let path = root.join("logs/breg-test-report.json");
        assert!(fs::metadata(&path).unwrap().permissions().mode() & 0o777 == 0o600);
        let kept = crate::keep_logs(&root, id).unwrap().unwrap();
        fs::remove_dir(&root).unwrap();
        assert_eq!(
            fs::read(kept.join("breg-test-report.json")).unwrap(),
            report
        );
    }

    #[test]
    fn minimal_schema_tokens_preserve_exact_client_and_fixture_claims() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        // The shapes a BReg development project declares for its clients and
        // journey steps, written out so the test needs no product library.
        let clients = json!({"clients": [{
            "id": "registry-editor",
            "accessProfiles": ["editor"],
            "scopes": ["registry.read", "registry.write"],
            "claims": {"registry_principal": "editor-1", "registry_purpose": "intake"}
        }]});
        let fixtures = json!({"journeys": [{"steps": [{
            "accessProfile": "editor",
            "claims": {
                "principal": "editor-1",
                "purpose": "intake",
                "directClaims": {"registry_purpose": "intake"},
                "scopes": ["registry.read", "registry.write"]
            }
        }]}]});
        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let mut input = breg_input(false);
        input.breg_authority.as_mut().unwrap().principal = "registry_principal".into();
        input.breg_authority.as_mut().unwrap().purpose = true;
        for client in clients["clients"].as_array().unwrap() {
            let raw = client["claims"].as_object().unwrap();
            assert!(!raw.contains_key("registry_actor_kind"));
            let mut claims = raw.clone();
            let subject = claims.remove("registry_principal").unwrap();
            let mut person:plan::TestPerson=serde_json::from_value(json!({"subject":subject,"client":client["id"],
                "grants":{"breg":{"profile":client["accessProfiles"][0],"scopes":client["scopes"],"claims":claims}}})).unwrap();
            let payload = |person: &plan::TestPerson| -> Value {
                let token = issuer
                    .token(&input, person, Product::Breg, clock().unwrap() + 300)
                    .unwrap();
                serde_json::from_slice(
                    &URL_SAFE_NO_PAD
                        .decode(token.split('.').nth(1).unwrap())
                        .unwrap(),
                )
                .unwrap()
            };
            // Reproduce the old test adapter's omission without a product run.
            assert!(payload(&person).get("registry_actor_kind").is_none());
            // Existing dev/config::client_token_claims makes this ordinary
            // machine default explicit; no issuer or verifier default changes.
            person
                .grants
                .get_mut(&Product::Breg)
                .unwrap()
                .claims
                .insert("registry_actor_kind".into(), json!("service"));
            let minted = payload(&person);
            assert!(minted["registry_actor_kind"] == "service");
            let mut expected_names: BTreeSet<_> = raw.keys().map(String::as_str).collect();
            expected_names.extend([
                "registry_actor_kind",
                "registry_posture",
                "iss",
                "aud",
                "sub",
                "client_id",
                "scope",
                "iat",
                "exp",
                "jti",
            ]);
            assert_eq!(minted["registry_posture"], "development");
            assert!(
                minted
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect::<BTreeSet<_>>()
                    == expected_names
            );
            assert!(raw
                .iter()
                .all(|(name, value)| minted.get(name) == Some(value)));
            assert!(minted["sub"] == subject && minted["client_id"] == client["id"]);
            assert!(
                minted["iss"] == input.plan.issuer
                    && minted["aud"] == input.plan.product(Product::Breg).audience
            );
            let scopes: BTreeSet<_> = minted["scope"].as_str().unwrap().split(' ').collect();
            let registered: BTreeSet<_> = client["scopes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap())
                .collect();
            assert!(scopes == registered);
            for step in fixtures["journeys"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|j| j["steps"].as_array().unwrap())
                .filter(|step| step["claims"]["principal"] == subject)
            {
                assert!(person.grants[&Product::Breg].profile == step["accessProfile"]);
                assert!(minted["registry_purpose"] == step["claims"]["purpose"]);
                assert!(step["claims"]["directClaims"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .all(|(name, value)| minted.get(name) == Some(value)));
                let expected: BTreeSet<_> = step["claims"]["scopes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap())
                    .collect();
                assert!(scopes == expected);
            }
        }
    }

    #[test]
    fn the_casework_cli_report_owns_profile_principals() {
        let mut report = json!({
            "apiVersion": "id.registrystack.org/formats/casework/report/v1",
            "kind": "CaseworkReport", "command": "explain", "status": "complete", "ok": true,
            "reviewPolicies": [],
            "accessProfiles": [
                {"id": "producer", "principalClaim": "producer_identity"},
                {"id": "reviewer", "principalClaim": "sub"}
            ],
            "trustedProducers": [],
            "contextProviders": []
        });
        assert_eq!(
            casework_report_facts(&report).unwrap().profiles,
            BTreeMap::from([
                ("producer".to_owned(), "producer_identity".to_owned()),
                ("reviewer".to_owned(), "sub".to_owned()),
            ])
        );
        report["accessProfiles"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "reviewer", "principalClaim": "different"}));
        assert!(casework_report_facts(&report)
            .err()
            .expect("duplicate profiles are refused")
            .to_string()
            .contains("duplicate"));
        report["command"] = json!("check");
        assert!(casework_report_facts(&report)
            .err()
            .expect("a different report command is refused")
            .to_string()
            .contains("incompatible report"));
    }

    fn authority_plan(breg_claims: Value, casework_claims: Value) -> Plan {
        serde_json::from_value(json!({
            "issuer": "https://issuer.example.invalid",
            "products": [
                {"product": "breg", "project": "breg", "audience": "registry"},
                {"product": "casework", "project": "casework", "audience": "review"}
            ],
            "people": {"operator": {
                "subject": "operator", "client": "operator-client",
                "grants": {
                    "breg": {"profile": "operator", "scopes": [], "claims": breg_claims},
                    "casework": {"profile": "reviewer", "scopes": [], "claims": casework_claims}
                }
            }},
            "journeyFile": "dev-journeys.yaml"
        }))
        .unwrap()
    }

    #[test]
    fn breg_authority_restrictions_are_typed_and_located() {
        let plan = authority_plan(
            json!({"registry_principal": "private-claim-marker"}),
            json!({}),
        );
        let error = breg_principal(&plan, &BTreeSet::from(["registry_principal".to_owned()]))
            .unwrap_err()
            .to_string();
        assert!(error.contains("/people/operator/claims/breg"), "{error}");
        assert!(
            error.contains("cannot replace the principal claim"),
            "{error}"
        );
        assert!(!error.contains("private-claim-marker"), "{error}");
    }

    #[test]
    fn casework_authority_restrictions_are_typed_and_located() {
        let facts = |principal: &str| CaseworkFacts {
            profiles: BTreeMap::from([("reviewer".to_owned(), principal.to_owned())]),
            trusted_producers: BTreeMap::new(),
            context_providers: BTreeMap::new(),
        };

        let plan = authority_plan(json!({}), json!({}));
        let error = casework_principals_from_facts(&plan, &facts("registry_actor_kind"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("/people/operator/roles"), "{error}");
        assert!(error.contains("incompatible principal claim"), "{error}");

        let plan = authority_plan(json!({}), json!({"sub": "private-claim-marker"}));
        let error = casework_principals_from_facts(&plan, &facts("sub"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("/people/operator/claims/casework"),
            "{error}"
        );
        assert!(
            error.contains("cannot replace the principal claim"),
            "{error}"
        );
        assert!(!error.contains("private-claim-marker"), "{error}");
    }

    #[test]
    fn ambiguous_human_review_profiles_do_not_assert_display_disclosure() {
        let plan = plan::paired_test_plan();
        let facts = BregFacts {
            review_context_fields: BTreeMap::from([
                (
                    ("correct-status".to_owned(), "reviewer-a".to_owned()),
                    BTreeSet::new(),
                ),
                (
                    ("correct-status".to_owned(), "reviewer-b".to_owned()),
                    BTreeSet::new(),
                ),
            ]),
            ..Default::default()
        };
        let project = SelectedProduct {
            field: "/products/0/project".to_owned(),
            root: PathBuf::from("unused-ambiguous-project"),
        };
        assert!(selected_review_context_grant(&plan, &project, None, &facts).is_none());
    }

    #[test]
    fn complete_display_disclosure_does_not_read_authored_paths() {
        let plan = plan::paired_test_plan();
        let binding = plan.bindings.casework_context_provider.as_ref().unwrap();
        let required = BTreeSet::from(["summary".to_owned()]);
        let displays = [CaseworkReviewDisplay {
            policy: "paired-review".to_owned(),
            provider: binding.id.clone(),
            action: Some(binding.action.clone()),
            required: required.clone(),
        }];
        let grant = ReviewContextGrant {
            action: binding.action.clone(),
            profile: "proposal-reviewer".to_owned(),
            readable_fields: required,
            project: PathBuf::from("missing-breg-project"),
        };
        check_review_display_fields(
            Path::new("missing-casework-project"),
            &plan,
            &displays,
            Some(&grant),
        )
        .unwrap();
    }

    #[test]
    fn display_required_fields_are_checked_at_inline_and_referenced_authored_paths() {
        for referenced in [false, true] {
            let scratch = tempfile::tempdir().unwrap();
            let casework = scratch.path().join("casework");
            let breg = scratch.path().join("breg");
            fs::create_dir_all(casework.join("schemas")).unwrap();
            fs::create_dir(&breg).unwrap();
            let schema = json!({
                "type": "object",
                "required": ["changes", "currentAddressLine", "facilityId", "supportingDocument"]
            });
            let display = if referenced {
                fs::write(
                    casework.join("schemas/context.schema.json"),
                    serde_json::to_vec(&schema).unwrap(),
                )
                .unwrap();
                json!({"$ref": "schemas/context.schema.json"})
            } else {
                schema
            };
            fs::write(
                casework.join("casework.yaml"),
                serde_norway::to_string(&json!({
                    "reviewPolicies": {
                        "paired-review": {"displaySchema": display.clone()},
                        "paired-review-two": {"displaySchema": display}
                    }
                }))
                .unwrap(),
            )
            .unwrap();
            fs::write(
                breg.join("registry.yaml"),
                serde_norway::to_string(&json!({
                    "accessProfiles": {"proposal-reviewer": {"permissions": {"proposals": [{
                        "action": "correct-status",
                        "operations": ["get-review-context"],
                        "readableContextFields": ["changes", "facilityId"]
                    }]}}}
                }))
                .unwrap(),
            )
            .unwrap();
            let plan = plan::paired_test_plan();
            let binding = plan.bindings.casework_context_provider.as_ref().unwrap();
            let displays = ["paired-review", "paired-review-two"]
                .into_iter()
                .map(|policy| CaseworkReviewDisplay {
                    policy: policy.to_owned(),
                    provider: binding.id.clone(),
                    action: Some(binding.action.clone()),
                    required: BTreeSet::from([
                        "changes".to_owned(),
                        "currentAddressLine".to_owned(),
                        "facilityId".to_owned(),
                        "supportingDocument".to_owned(),
                    ]),
                })
                .collect::<Vec<_>>();
            let grant = ReviewContextGrant {
                action: binding.action.clone(),
                profile: "proposal-reviewer".to_owned(),
                readable_fields: BTreeSet::from(["changes".to_owned(), "facilityId".to_owned()]),
                project: breg,
            };
            let error =
                check_review_display_fields(&casework, &plan, &displays, Some(&grant)).unwrap_err();
            let report = error.downcast_ref::<Report>().unwrap();
            assert_eq!(report.diagnostics().len(), 2);
            for (index, diagnostic) in report.diagnostics().iter().enumerate() {
                assert_eq!(diagnostic.code, "rstack.dev.invalid-plan");
                assert_eq!(
                    diagnostic.artifact.as_deref(),
                    (!referenced).then_some("CaseworkProject")
                );
                assert_eq!(
                    diagnostic.message,
                    "BReg profile proposal-reviewer cannot read required display fields for Action correct-status: currentAddressLine, supportingDocument"
                );
                assert_eq!(
                    diagnostic.path,
                    if referenced {
                        "/required".to_owned()
                    } else {
                        format!(
                            "/reviewPolicies/paired-review{}/displaySchema/required",
                            if index == 0 { "" } else { "-two" }
                        )
                    }
                );
                assert_eq!(diagnostic.related.len(), 1);
                assert_eq!(
                    diagnostic.related[0].path,
                    "/accessProfiles/proposal-reviewer/permissions/proposals/0/readableContextFields"
                );
            }
        }
    }

    fn product_bindings() -> Bindings {
        Bindings {
            breg_review_authority: Some(BregReviewAuthority {
                id: "review-authority".to_owned(),
                producer: "review-producer".to_owned(),
                identity: "reviewer".to_owned(),
                run_issuer_binding: None,
            }),
            casework_context_provider: Some(CaseworkContextProvider {
                id: "proposal-context".to_owned(),
                identity: "context-reader".to_owned(),
                action: "review-action".to_owned(),
                deployment_ref: None,
            }),
            coordinator_review_producer: None,
            coordinator_breg_client: None,
            evidence_source: None,
        }
    }

    #[test]
    fn automatic_review_agrees_with_the_machine_grant_and_breg_initiator() {
        let mut plan = authority_plan(json!({}), json!({}));
        plan.automatic_review = true;
        plan.bindings = product_bindings();
        plan.bindings
            .breg_review_authority
            .as_mut()
            .unwrap()
            .identity = "operator".to_owned();
        plan.bindings
            .casework_context_provider
            .as_mut()
            .unwrap()
            .identity = "operator".to_owned();
        let breg = BregAuthority {
            principal: breg_principal(&plan, &BTreeSet::from(["person_handle".to_owned()]))
                .unwrap(),
            purpose: false,
            named_clients: BTreeSet::new(),
            requires_postgis: false,
            encrypts_fields: false,
            access_profiles: BTreeSet::new(),
        };
        let mut report = json!({
            "apiVersion": CASEWORK_REPORT_API_VERSION,
            "kind": "CaseworkReport", "command": "explain", "status": "complete", "ok": true,
            "accessProfiles": [{"id": "reviewer", "principalClaim": "machine_handle"}],
            "trustedProducers": [{
                "id": "review-producer", "issuer": plan.issuer, "profile": "reviewer",
                "subject": "operator", "trustedInitiatorIssuer": plan.issuer,
                "trustedInitiatorPrincipalClaim": "person_handle"
            }],
            "contextProviders": []
        });
        let policy = json!({
            "accessProfiles": {"reviewer": {"requiredScopes": ["casework:staff"]}}
        });
        plan.people
            .get_mut("operator")
            .unwrap()
            .grants
            .get_mut(&Product::Casework)
            .unwrap()
            .scopes
            .push("casework:staff".to_owned());
        let validate = |plan: &Plan, report: &Value| {
            validate_automatic_review_producer(
                plan,
                &casework_report_facts(report).unwrap(),
                Some(&breg),
                &policy,
            )
        };
        validate(&plan, &report).unwrap();
        let grant = plan
            .people
            .get_mut("operator")
            .unwrap()
            .grants
            .get_mut(&Product::Casework)
            .unwrap();
        grant.scopes.clear();
        let missing_scope = validate(&plan, &report).unwrap_err().to_string();
        assert!(
            missing_scope.contains("/people/operator/roles"),
            "{missing_scope}"
        );
        assert!(!missing_scope.contains("casework:staff"), "{missing_scope}");
        plan.automatic_review = false;
        validate(&plan, &report).unwrap();
        plan.automatic_review = true;
        plan.people
            .get_mut("operator")
            .unwrap()
            .grants
            .get_mut(&Product::Casework)
            .unwrap()
            .scopes
            .push("casework:staff".to_owned());

        // A held secondary profile is never the profile BReg writes into the request.
        plan.people
            .get_mut("operator")
            .unwrap()
            .grants
            .get_mut(&Product::Casework)
            .unwrap()
            .additional_profiles
            .push("profile-canary".to_owned());
        for (member, value, pointer, reason) in [
            (
                "profile",
                "profile-canary",
                "/bindings/bregReviewAuthority/identity",
                "Casework grant profile",
            ),
            (
                "subject",
                "subject-canary",
                "/bindings/bregReviewAuthority/identity",
                "subject",
            ),
            (
                "issuer",
                "https://producer-canary.example.invalid",
                "/issuer",
                "producer's issuer",
            ),
            (
                "trustedInitiatorIssuer",
                "https://initiator-canary.example.invalid",
                "/issuer",
                "initiator issuer",
            ),
            (
                "trustedInitiatorPrincipalClaim",
                "claim-canary",
                "/bindings/bregReviewAuthority/producer",
                "BReg principal claim",
            ),
        ] {
            let mut mismatch = report.clone();
            mismatch["trustedProducers"][0][member] = json!(value);
            let error = validate(&plan, &mismatch).unwrap_err().to_string();
            assert!(
                error.starts_with(&format!("dev.yaml {pointer}: ")),
                "{error}"
            );
            assert!(error.contains(reason) && !error.contains(value), "{error}");

            plan.automatic_review = false;
            validate(&plan, &mismatch).unwrap();
            plan.automatic_review = true;
        }

        plan.issuer = "run".to_owned();
        let missing_guard = validate(&plan, &report).unwrap_err().to_string();
        assert!(missing_guard.contains("/bindings/bregReviewAuthority/runIssuerBinding"));
        let issuer = &report["trustedProducers"][0]["issuer"];
        plan.bindings.breg_review_authority.as_mut().unwrap().run_issuer_binding =
            Some(serde_json::from_value(json!({
                "producer": {"expectedIssuer": issuer, "expectedProfile": "reviewer", "expectedSubject": "operator"},
                "initiator": {"expectedIssuer": issuer, "trust": "run-test-people"}
            })).unwrap());
        validate(&plan, &report).unwrap();

        let producer = report["trustedProducers"][0].as_object_mut().unwrap();
        producer.remove("trustedInitiatorIssuer");
        producer.remove("trustedInitiatorPrincipalClaim");
        plan.bindings
            .breg_review_authority
            .as_mut()
            .unwrap()
            .run_issuer_binding
            .as_mut()
            .unwrap()
            .initiator = None;
        validate(&plan, &report).unwrap();
    }

    /// A Casework and Coordinator plan whose Coordinator `review` connection is
    /// bound as the `coordinator` producer, with its casework.yaml and the
    /// Coordinator runtime.yaml.
    fn coordinator_producer_fixture() -> (Value, Value, Value) {
        let plan = json!({
            "issuer": "http://127.0.0.1:41000/",
            "products": [
                {"product": "casework", "project": "casework", "audience": "review"},
                {"product": "coordinator", "project": "coordinator", "audience": "urn:coordinator"}
            ],
            "people": {"coordinator": {
                "subject": "coordinator-producer", "client": "coordinator-client",
                "grants": {"casework": {"profile": "coordinator-producer", "scopes": ["review.write"]}}
            }},
            "journeyFile": "dev-journeys.yaml",
            "bindings": {"coordinatorReviewProducer": {
                "connection": "review", "producer": "coordinator", "identity": "coordinator",
                "completionDestination": "coordinator-wake",
                "runIssuerBinding": {"producer": {
                    "expectedIssuer": PRODUCER_ISSUER,
                    "expectedProfile": "coordinator-producer",
                    "expectedSubject": "coordinator-producer"
                }}
            }}
        });
        let casework = json!({
            "name": "synthetic-project",
            "accessProfiles": {"coordinator-producer": {"requiredScopes": ["review.write"]}},
            "trustedProducers": {
                "coordinator": {
                    "issuer": PRODUCER_ISSUER, "profile": "coordinator-producer",
                    "subject": "coordinator-producer",
                    "completion": {"destinationId": "coordinator-wake", "recipientBinding": "coordinator-v1"}
                },
                "other-producer": {"issuer": "https://other.example.invalid/"}
            }
        });
        let coordinator = json!({"connections": {"review": {
            "type": "casework-review-producer", "baseUrl": "http://127.0.0.1:1",
            "profile": "coordinator-producer", "producer": "coordinator",
            "completion": {"recipientBinding": "coordinator-v1", "hmacSha256KeyRef": "secret:file/authored"}
        }}});
        (plan, casework, coordinator)
    }

    fn coordinator_producer_projects(
        root: &Path,
        casework: &Value,
        coordinator: &Value,
    ) -> (PathBuf, PathBuf) {
        let casework = write_casework_project(root, casework);
        let project = root.join("coordinator");
        fs::create_dir(&project).unwrap();
        fs::write(
            project.join("runtime.yaml"),
            serde_norway::to_string(coordinator).unwrap(),
        )
        .unwrap();
        (casework, project)
    }

    #[test]
    fn automatic_review_accepts_the_rendered_coordinator_hook_and_breg_polling() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let (plan, mut policy, mut runtime) = coordinator_producer_fixture();
        let mut plan: Plan = serde_json::from_value(plan).unwrap();
        plan.automatic_review = true;
        plan.products[0].project = PathBuf::from("project");
        policy["trustedProducers"]["breg-producer"] = json!({});
        let (casework, coordinator) = coordinator_producer_projects(&root, &policy, &runtime);

        check_automatic_review_completions(&root, &plan).unwrap();
        checked_coordinator_review_producer(&plan, &casework, &coordinator).unwrap();
        let mut sender = json!({});
        super::super::bindings::render_for_check(&plan, Product::Casework, &mut sender);
        super::super::bindings::render_for_check(&plan, Product::Coordinator, &mut runtime);
        let completion = &policy["trustedProducers"]["coordinator"]["completion"];
        let destination = completion["destinationId"].as_str().unwrap();
        let hook = &sender["destinations"]["hooks"][destination];
        let receiver = &runtime["connections"]["review"]["completion"];
        assert_eq!(
            sender["destinations"]["hooks"].as_object().unwrap().len(),
            1
        );
        assert_eq!(
            hook["url"],
            format!(
                "{}{}",
                super::super::bindings::CHECK_ORIGIN,
                super::super::bindings::REVIEW_COMPLETIONS_PATH
            )
        );
        assert!(hook["hmacSha256KeyRef"].is_string());
        assert_eq!(hook["hmacSha256KeyRef"], receiver["hmacSha256KeyRef"]);
        assert_eq!(completion["recipientBinding"], receiver["recipientBinding"]);

        // A shared producer ID must not divert BReg's review results to the
        // Coordinator even if the configured destination and recipient match.
        let mut breg = product_bindings().breg_review_authority.unwrap();
        breg.producer = plan
            .bindings
            .coordinator_review_producer
            .as_ref()
            .unwrap()
            .producer
            .clone();
        plan.bindings.breg_review_authority = Some(breg);
        let error = check_automatic_review_completions(&root, &plan).unwrap_err();
        let report = error.downcast_ref::<Report>().unwrap();
        assert_eq!(
            report.diagnostics()[0].path,
            "/trustedProducers/coordinator/completion/destinationId"
        );
        assert!(report.diagnostics()[0]
            .message
            .contains("BReg review producer uses polling"));
    }

    #[test]
    fn automatic_review_without_coordinator_has_no_completion_destination() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let mut plan = plan::paired_test_plan();
        plan.automatic_review = true;
        plan.products[1].project = PathBuf::from("project");
        let policy = json!({"trustedProducers": {"registry": {}}});
        let project = write_casework_project(&root, &policy);
        check_automatic_review_completions(&root, &plan).unwrap();
        let mut config = json!({});
        super::super::bindings::render_for_check(&plan, Product::Casework, &mut config);
        assert!(config.get("destinations").is_none());

        let source = project.join("casework.yaml");
        let mut policy = policy;
        policy["trustedProducers"]["registry"]["completion"] = json!({
            "destinationId": "unserved-canary", "recipientBinding": "recipient-canary"
        });
        fs::write(&source, serde_norway::to_string(&policy).unwrap()).unwrap();
        let error = check_automatic_review_completions(&root, &plan).unwrap_err();
        let report = error.downcast_ref::<Report>().unwrap();
        assert_eq!(
            report.diagnostics()[0].path,
            "/trustedProducers/registry/completion/destinationId"
        );
        assert!(!error.to_string().contains("-canary"));
        plan.automatic_review = false;
        check_automatic_review_completions(&root, &plan).unwrap();
    }

    #[test]
    fn automatic_review_refuses_all_unserved_completion_declarations_at_the_policy() {
        for (producer, destination, recipient, member) in [
            (
                "other-producer",
                "unserved-canary",
                "coordinator-v1",
                "destinationId",
            ),
            (
                "breg-producer",
                "coordinator-wake",
                "coordinator-v1",
                "destinationId",
            ),
            (
                "coordinator",
                "coordinator-wake",
                "recipient-canary",
                "recipientBinding",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let root = root.path().canonicalize().unwrap();
            let (plan, mut policy, runtime) = coordinator_producer_fixture();
            let mut plan: Plan = serde_json::from_value(plan).unwrap();
            plan.automatic_review = true;
            plan.products[0].project = PathBuf::from("project");
            policy["trustedProducers"][producer]["completion"] = json!({
                "destinationId": destination, "recipientBinding": recipient
            });
            let (casework, coordinator) = coordinator_producer_projects(&root, &policy, &runtime);

            let error = check_automatic_review_completions(&root, &plan)
                .and_then(|()| checked_coordinator_review_producer(&plan, &casework, &coordinator))
                .unwrap_err();
            let report = error
                .downcast_ref::<registry_platform_yaml::Report>()
                .unwrap();
            let finding = &report.diagnostics()[0];
            assert_eq!(
                finding.path,
                format!("/trustedProducers/{producer}/completion/{member}")
            );
            let source = finding.source.as_ref().unwrap();
            assert!(source.file.ends_with("casework.yaml"));
            assert!(source.line.is_some() && source.column.is_some());
            assert!(!error.to_string().contains("-canary"));
        }
    }

    #[test]
    fn a_coordinator_review_producer_refuses_each_mismatch_at_its_pointer() {
        type Break = fn(&mut Value, &mut Value, &mut Value);
        // Each case names its pointer and a fragment of its own refusal, so
        // two refusals at one pointer cannot stand in for each other.
        const BINDING: &str = "/bindings/coordinatorReviewProducer";
        let cases: [(&str, String, &str, Break); 13] = [
            (
                "the producer issuer differs from the binding",
                format!("{BINDING}/runIssuerBinding/producer/expectedIssuer"),
                "issuer in casework.yaml",
                |_, casework, _| {
                    casework["trustedProducers"]["coordinator"]["issuer"] =
                        json!("https://elsewhere.example.invalid/")
                },
            ),
            (
                "casework.yaml profile differs from the binding",
                format!("{BINDING}/runIssuerBinding/producer/expectedProfile"),
                "profile in casework.yaml",
                |_, casework, _| {
                    casework["trustedProducers"]["coordinator"]["profile"] = json!("other-profile")
                },
            ),
            (
                "the identity subject differs from the binding",
                format!("{BINDING}/runIssuerBinding/producer/expectedSubject"),
                "subject in casework.yaml",
                |plan, _, _| plan["people"]["coordinator"]["subject"] = json!("someone-else"),
            ),
            (
                "the producer is not in casework.yaml",
                format!("{BINDING}/producer"),
                "no trusted producer",
                |_, casework, _| {
                    casework["trustedProducers"]
                        .as_object_mut()
                        .unwrap()
                        .remove("coordinator");
                },
            ),
            (
                "the connection is missing",
                format!("{BINDING}/connection"),
                "no casework-review-producer connection",
                |_, _, coordinator| {
                    coordinator["connections"]
                        .as_object_mut()
                        .unwrap()
                        .remove("review");
                },
            ),
            (
                "the connection is of another type",
                format!("{BINDING}/connection"),
                "no casework-review-producer connection",
                |_, _, coordinator| coordinator["connections"]["review"]["type"] = json!("breg"),
            ),
            (
                "the connection names another producer",
                format!("{BINDING}/producer"),
                "names another Casework producer",
                |_, _, coordinator| {
                    coordinator["connections"]["review"]["producer"] = json!("other-producer")
                },
            ),
            (
                "the connection profile differs from the grant",
                format!("{BINDING}/connection"),
                "profile is not the identity",
                |_, _, coordinator| {
                    coordinator["connections"]["review"]["profile"] = json!("other-profile")
                },
            ),
            (
                "the producer has no completion destination",
                format!("{BINDING}/completionDestination"),
                "completion destination in casework.yaml",
                |_, casework, _| {
                    casework["trustedProducers"]["coordinator"]
                        .as_object_mut()
                        .unwrap()
                        .remove("completion");
                },
            ),
            (
                "the completion destination differs",
                format!("{BINDING}/completionDestination"),
                "completion destination in casework.yaml",
                |_, casework, _| {
                    casework["trustedProducers"]["coordinator"]["completion"]["destinationId"] =
                        json!("elsewhere")
                },
            ),
            (
                "the recipient binding differs",
                format!("{BINDING}/connection"),
                "recipientBinding is not",
                |_, _, coordinator| {
                    coordinator["connections"]["review"]["completion"]["recipientBinding"] =
                        json!("other-v1")
                },
            ),
            (
                "the connection has no completion key",
                format!("{BINDING}/connection"),
                "has no completion",
                |_, _, coordinator| {
                    coordinator["connections"]["review"]
                        .as_object_mut()
                        .unwrap()
                        .remove("completion");
                },
            ),
            (
                "a second casework-review-producer connection is unbound",
                format!("{BINDING}/connection"),
                "Another Coordinator",
                |_, _, coordinator| {
                    let second = coordinator["connections"]["review"].clone();
                    coordinator["connections"]["second-review"] = second;
                },
            ),
        ];
        let root = tempfile::tempdir().unwrap();
        for (index, (name, pointer, fragment, break_it)) in cases.into_iter().enumerate() {
            let (mut plan, mut casework, mut coordinator) = coordinator_producer_fixture();
            break_it(&mut plan, &mut casework, &mut coordinator);
            let case_root = root.path().join(index.to_string());
            fs::create_dir(&case_root).unwrap();
            let (casework, coordinator) =
                coordinator_producer_projects(&case_root, &casework, &coordinator);
            let plan: Plan = serde_json::from_value(plan).unwrap();
            let error =
                checked_coordinator_review_producer(&plan, &casework, &coordinator).unwrap_err();
            let refusal = error
                .downcast_ref::<plan::SemanticRefusal>()
                .unwrap_or_else(|| panic!("{name}: not a semantic refusal: {error}"));
            assert!(
                refusal
                    .to_string()
                    .starts_with(&format!("dev.yaml {pointer}: "))
                    && refusal.to_string().contains(fragment),
                "{name}: {refusal}"
            );
        }
    }

    #[test]
    fn a_coordinator_casework_producer_without_its_binding_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let (mut plan, casework, coordinator) = coordinator_producer_fixture();
        plan.as_object_mut().unwrap().remove("bindings");
        let (casework, coordinator) =
            coordinator_producer_projects(root.path(), &casework, &coordinator);
        let plan: Plan = serde_json::from_value(plan).unwrap();
        let error =
            checked_coordinator_review_producer(&plan, &casework, &coordinator).unwrap_err();
        let refusal = error.downcast_ref::<plan::SemanticRefusal>().unwrap();
        assert!(
            refusal.to_string().starts_with("dev.yaml /bindings: "),
            "{refusal}"
        );
        assert!(
            refusal.to_string().contains("coordinatorReviewProducer"),
            "{refusal}"
        );
    }

    #[test]
    fn a_bound_coordinator_producer_trusts_only_the_run_issuer_for_that_producer() {
        let root = tempfile::tempdir().unwrap();
        let (plan, casework, coordinator) = coordinator_producer_fixture();
        let (project, coordinator_project) =
            coordinator_producer_projects(root.path(), &casework, &coordinator);
        let plan: Plan = serde_json::from_value(plan).unwrap();
        checked_coordinator_review_producer(&plan, &project, &coordinator_project).unwrap();
        assert!(has_run_source(&plan));
        let bound = root.path().join("bound");
        bind_casework_run_issuer(&plan, &project, &bound).unwrap();
        // Only the bound producer's issuer changes; every other member of the
        // document stays exactly as written.
        let mut expected = casework.clone();
        expected["trustedProducers"]["coordinator"]["issuer"] = json!(plan.issuer);
        let document = authored_document(&bound.join("casework.yaml")).unwrap();
        assert_eq!(document, expected);
    }

    #[test]
    fn both_bound_producers_are_checked_and_rebound() {
        let (breg_plan, breg_casework) = run_issuer_fixture(false);
        let (mut plan, mut casework, _) = coordinator_producer_fixture();
        plan["products"]
            .as_array_mut()
            .unwrap()
            .push(json!({"product": "breg", "project": "breg", "audience": "registry"}));
        plan["people"]["authority"] = breg_plan["people"]["authority"].clone();
        plan["bindings"]["bregReviewAuthority"] =
            breg_plan["bindings"]["bregReviewAuthority"].clone();
        casework["accessProfiles"]["review-producer"] =
            breg_casework["accessProfiles"]["review-producer"].clone();
        casework["trustedProducers"]["producer"] =
            breg_casework["trustedProducers"]["producer"].clone();
        let root = tempfile::tempdir().unwrap();
        let project = write_casework_project(root.path(), &casework);
        let checked: Plan = serde_json::from_value(plan.clone()).unwrap();
        let bound = root.path().join("bound");
        bind_casework_run_issuer(&checked, &project, &bound).unwrap();
        let mut expected = casework.clone();
        expected["trustedProducers"]["producer"]["issuer"] = json!(checked.issuer);
        expected["trustedProducers"]["coordinator"]["issuer"] = json!(checked.issuer);
        assert_eq!(
            authored_document(&bound.join("casework.yaml")).unwrap(),
            expected
        );

        // The second producer's guards are checked as well as the first's.
        let mut broken = casework.clone();
        broken["trustedProducers"]["coordinator"]["issuer"] =
            json!("https://elsewhere.example.invalid/");
        let other = root.path().join("broken");
        fs::create_dir(&other).unwrap();
        let project = write_casework_project(&other, &broken);
        let error = checked_casework_run_issuer(&checked, &project).unwrap_err();
        assert!(
            error.to_string().contains(
                "/bindings/coordinatorReviewProducer/runIssuerBinding/producer/expectedIssuer"
            ),
            "{error}"
        );
    }

    #[test]
    fn a_coordinator_breg_client_refuses_each_mismatch_at_its_connection() {
        const CONNECTION: &str = "/bindings/coordinatorBregClient/connection";
        let plan: Plan = serde_json::from_value(json!({
            "issuer": "http://127.0.0.1:41000/",
            "products": [
                {"product": "breg", "project": "breg", "audience": "registry"},
                {"product": "coordinator", "project": "coordinator", "audience": "urn:coordinator"}
            ],
            "people": {"coordinator": {
                "subject": "coordinator-service", "client": "coordinator-client",
                "grants": {"breg": {"profile": "permit-coordinator", "scopes": ["registry:actions:invoke"]}}
            }},
            "journeyFile": "dev-journeys.yaml",
            "bindings": {"coordinatorBregClient": {"connection": "registry", "identity": "coordinator"}}
        }))
        .unwrap();
        let connection = json!({
            "type": "breg", "baseUrl": "http://127.0.0.1:1", "profile": "permit-coordinator"
        });
        type Break = fn(&mut Value);
        // Each case names a fragment of its own refusal.
        let cases: [(&str, &str, Break); 4] = [
            (
                "the connection is missing",
                "no breg connection",
                |runtime| {
                    runtime["connections"]
                        .as_object_mut()
                        .unwrap()
                        .remove("registry");
                },
            ),
            (
                "the connection is of another type",
                "no breg connection",
                |runtime| {
                    runtime["connections"]["registry"]["type"] = json!("messaging");
                },
            ),
            (
                "the connection names another profile",
                "grant profile",
                |runtime| {
                    runtime["connections"]["registry"]["profile"] = json!("permit-reader");
                },
            ),
            (
                "the connection delegates to task authority",
                "task authority",
                |runtime| {
                    runtime["connections"]["registry"]["authorization"] =
                        json!({"taskAuthority": {"issuer": "https://casework.example"}});
                },
            ),
        ];
        let root = tempfile::tempdir().unwrap();
        for (index, (name, fragment, break_it)) in cases.into_iter().enumerate() {
            let mut runtime = json!({"connections": {"registry": connection.clone()}});
            break_it(&mut runtime);
            let project = root.path().join(index.to_string());
            fs::create_dir(&project).unwrap();
            fs::write(
                project.join("runtime.yaml"),
                serde_norway::to_string(&runtime).unwrap(),
            )
            .unwrap();
            let error = checked_coordinator_breg_client(&plan, &project).unwrap_err();
            let refusal = error
                .downcast_ref::<plan::SemanticRefusal>()
                .unwrap_or_else(|| panic!("{name}: not a semantic refusal: {error}"));
            assert!(
                refusal
                    .to_string()
                    .starts_with(&format!("dev.yaml {CONNECTION}: "))
                    && refusal.to_string().contains(fragment),
                "{name}: {refusal}"
            );
        }
        let project = root.path().join("accepted");
        fs::create_dir(&project).unwrap();
        fs::write(
            project.join("runtime.yaml"),
            serde_norway::to_string(&json!({"connections": {"registry": connection}})).unwrap(),
        )
        .unwrap();
        checked_coordinator_breg_client(&plan, &project).unwrap();
    }

    #[test]
    fn breg_binding_ids_are_resolved_with_typed_value_free_refusals() {
        let bindings = product_bindings();
        let authorities = BTreeSet::from(["review-authority".to_owned()]);
        let actions = BTreeSet::from(["review-action".to_owned()]);
        let facts = |review_authorities: &BTreeSet<String>, actions: &BTreeSet<String>| BregFacts {
            review_authorities: review_authorities.clone(),
            actions: actions.clone(),
            ..BregFacts::default()
        };
        validate_breg_binding_ids(&bindings, &facts(&authorities, &actions)).unwrap();

        for (authorities, actions, field, reason, action) in [
            (
                BTreeSet::new(),
                actions.clone(),
                "/bindings/bregReviewAuthority/id",
                "The BReg review authority ID does not name a review authority in the BReg project.",
                "Set id to a review authority defined by the BReg project.",
            ),
            (
                authorities.clone(),
                BTreeSet::new(),
                "/bindings/caseworkContextProvider/action",
                "The Casework context provider action does not name an action in the BReg project.",
                "Set action to an action defined by the BReg project.",
            ),
        ] {
            let error = validate_breg_binding_ids(&bindings, &facts(&authorities, &actions))
                .unwrap_err()
                .to_string();
            assert!(error.contains(field), "{error}");
            assert!(error.contains(reason), "{error}");
            assert!(error.contains(action), "{error}");
            assert!(!error.contains("review-authority"), "{error}");
            assert!(!error.contains("review-action"), "{error}");
        }
    }

    #[test]
    fn automatic_review_requires_the_selected_breg_status_grant() {
        let mut plan = plan::paired_test_plan();
        plan.automatic_review = true;
        let mut facts = BregFacts::default();
        for key in [
            ("another-action", "casework", "review-status"),
            ("correct-status", "another-authority", "review-status"),
            ("correct-status", "casework", "another-profile"),
        ] {
            facts.review_status_scopes.insert(
                (key.0.to_owned(), key.1.to_owned(), key.2.to_owned()),
                BTreeSet::new(),
            );
        }
        let error = validate_automatic_review_status(&plan, &facts)
            .unwrap_err()
            .to_string();
        assert!(error.contains("/people/context-status/roles"), "{error}");
        assert!(error.contains("get-review-status"), "{error}");
        assert!(!error.contains("correct-status"), "{error}");
        plan.automatic_review = false;
        validate_automatic_review_status(&plan, &facts).unwrap();
        plan.automatic_review = true;

        let key = (
            "correct-status".to_owned(),
            "casework".to_owned(),
            "review-status".to_owned(),
        );
        facts
            .review_status_scopes
            .insert(key.clone(), BTreeSet::from(["scope-canary".to_owned()]));
        let error = validate_automatic_review_status(&plan, &facts)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("required scopes") && !error.contains("scope-canary"),
            "{error}"
        );
        facts
            .review_status_scopes
            .insert(key, BTreeSet::from(["registry:review-status".to_owned()]));
        validate_automatic_review_status(&plan, &facts).unwrap();

        let grant = plan
            .people
            .get_mut("context-status")
            .unwrap()
            .grants
            .get_mut(&Product::Breg)
            .unwrap();
        // A BReg synthetic token fixture can omit this claim from the final grant.
        grant.claims.remove(ACTOR_KIND_CLAIM).unwrap();
        let error = validate_automatic_review_status(&plan, &facts)
            .unwrap_err()
            .to_string();
        assert!(error.contains("/people/context-status/roles"), "{error}");
        assert!(error.contains("service actor kind"), "{error}");
        plan.automatic_review = false;
        validate_automatic_review_status(&plan, &facts).unwrap();
    }

    #[test]
    fn casework_binding_ids_use_the_existing_explain_facts() {
        let bindings = product_bindings();
        let mut report = json!({
            "apiVersion": "id.registrystack.org/formats/casework/report/v1",
            "kind": "CaseworkReport", "command": "explain", "status": "complete", "ok": true,
            "reviewPolicies": [],
            "accessProfiles": [{"id": "reviewer", "principalClaim": "sub"}],
            "trustedProducers": [{"id": "review-producer"}],
            "contextProviders": [{
                "id": "proposal-context",
                "serviceProfiles": {"service-status": "status-reader"}
            }]
        });
        let facts = casework_report_facts(&report).unwrap();
        validate_casework_binding_ids(&bindings, &facts, Some("status-reader")).unwrap();

        for (member, field, reason, action) in [
            (
                "trustedProducers",
                "/bindings/bregReviewAuthority/producer",
                "The BReg review producer does not name a trusted producer in the Casework project.",
                "Set producer to a trusted producer defined by the Casework project.",
            ),
            (
                "contextProviders",
                "/bindings/caseworkContextProvider/id",
                "The Casework context provider ID does not name a context provider in the Casework project.",
                "Set id to a context provider defined by the Casework project.",
            ),
        ] {
            report[member] = json!([]);
            let facts = casework_report_facts(&report).unwrap();
            let error = validate_casework_binding_ids(&bindings, &facts, Some("status-reader"))
                .unwrap_err()
                .to_string();
            assert!(error.contains(field), "{error}");
            assert!(error.contains(reason), "{error}");
            assert!(error.contains(action), "{error}");
            assert!(!error.contains("review-producer"), "{error}");
            assert!(!error.contains("proposal-context"), "{error}");
            report[member] = match member {
                "trustedProducers" => json!([{"id": "review-producer"}]),
                "contextProviders" => json!([{
                    "id": "proposal-context",
                    "serviceProfiles": {"service-status": "status-reader"}
                }]),
                _ => unreachable!(),
            };
        }
    }

    #[test]
    fn the_status_profile_the_run_writes_must_match_the_context_provider_policy() {
        let bindings = product_bindings();
        let report = |service_profiles: Value| {
            json!({
                "apiVersion": "id.registrystack.org/formats/casework/report/v1",
                "kind": "CaseworkReport", "command": "explain", "status": "complete", "ok": true,
                "accessProfiles": [], "trustedProducers": [{"id": "review-producer"}],
                "contextProviders": [{"id": "proposal-context", "serviceProfiles": service_profiles}]
            })
        };
        for (profiles, written) in [
            (json!({"service-status": "other-profile"}), "status-reader"),
            (json!({}), "status-reader"),
            (json!({"service-status": "status-reader"}), "other-profile"),
        ] {
            let facts = casework_report_facts(&report(profiles)).unwrap();
            let error = validate_casework_binding_ids(&bindings, &facts, Some(written))
                .unwrap_err()
                .to_string();
            assert!(error.contains("/people/context-reader/roles"), "{error}");
            assert!(error.contains("service-status profile"), "{error}");
            assert!(!error.contains("other-profile"), "{error}");
        }
    }

    #[test]
    fn casework_binding_check_distinguishes_task_authority_from_deferred_refusals() {
        let report = |status: &str, diagnostics: Value| {
            json!({
                "apiVersion": "id.registrystack.org/formats/casework/report/v1",
                "kind": "CaseworkReport", "command": "check", "status": status,
                "ok": status == "complete", "diagnostics": diagnostics
            })
        };
        let diagnostic = |artifact: &str, code: &str, path: &str| {
            json!({
                "severity": "error", "code": code, "artifact": artifact, "path": path,
                "message": "the rule", "suggestedAction": "Correct it."
            })
        };
        let runtime = "CaseworkRuntimeConfig";
        let refused = |member: &str| BindingCheck::Refused {
            member: member.to_owned(),
            message: "the rule".to_owned(),
        };
        for (code, diagnostics, expected) in [
            (Some(0), json!([]), BindingCheck::Accepted),
            (
                Some(1),
                json!([diagnostic(
                    runtime,
                    "casework.runtime.invalid-context-provider",
                    "/contextProviders/registry/resource"
                )]),
                refused("/resource"),
            ),
            (
                Some(1),
                json!([diagnostic(
                    runtime,
                    "config.invalid-value",
                    "/contextProviders/registry/baseUrl"
                )]),
                refused("/baseUrl"),
            ),
            (
                Some(1),
                json!([diagnostic(
                    runtime,
                    "casework.runtime.unknown",
                    "/contextProviders/registry"
                )]),
                refused(""),
            ),
            (
                Some(1),
                json!([diagnostic(
                    runtime,
                    "casework.runtime.invalid-task-authority",
                    "/taskAuthority"
                )]),
                BindingCheck::TaskAuthorityRequired,
            ),
            // Another provider, Casework rules about the stand-in files or
            // the unpaired project, and project diagnostics are not this
            // binding's.
            (
                Some(1),
                json!([
                    diagnostic(
                        runtime,
                        "casework.runtime.invalid-context-provider",
                        "/contextProviders/registry-other/resource"
                    ),
                    diagnostic(
                        runtime,
                        "casework.runtime.context-providers-mismatch",
                        "/contextProviders"
                    ),
                    diagnostic(runtime, "casework.runtime.invalid-audit", "/audit/path"),
                    diagnostic(
                        "CaseworkProject",
                        "casework.project.invalid",
                        "/reviewPolicies"
                    ),
                ]),
                BindingCheck::Accepted,
            ),
            // The loader refused the file elsewhere, so Casework never read
            // the binding.
            (
                Some(1),
                json!([diagnostic(runtime, "config.unknown-key", "/listener/port")]),
                BindingCheck::Unchecked,
            ),
            (
                Some(3),
                json!([diagnostic(
                    runtime,
                    "casework.runtime.unknown",
                    "/contextProviders/registry"
                )]),
                BindingCheck::Unchecked,
            ),
            (None, json!([]), BindingCheck::Unchecked),
        ] {
            let status = if code == Some(0) {
                "complete"
            } else {
                "domain-refusal"
            };
            assert_eq!(
                casework_binding_check(code, &report(status, diagnostics.clone()), "registry"),
                expected,
                "{code:?} {diagnostics}"
            );
        }
        let explain = json!({
            "apiVersion": "id.registrystack.org/formats/casework/report/v1",
            "kind": "CaseworkReport", "command": "explain", "status": "complete", "ok": true
        });
        assert_eq!(
            casework_binding_check(Some(0), &explain, "registry"),
            BindingCheck::Unchecked
        );
    }

    #[test]
    fn run_issuer_runtime_configs_keep_authentication_and_both_bindings_on_the_allocated_url() {
        let scratch = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let mut input = breg_input(false);
        input.plan = plan::paired_test_plan();
        let fixed_issuer = input.plan.issuer.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let allocated_issuer = format!("http://{}", listener.local_addr().unwrap());
        for (name, expected, application) in [
            ("fixed", fixed_issuer.clone(), false),
            ("browser", allocated_issuer.clone(), true),
            ("product-only", allocated_issuer, false),
        ] {
            let root = scratch.path().join(name);
            super::super::private_directory(&root).unwrap();
            let mut captured: RunInput =
                serde_json::from_value(serde_json::to_value(&input).unwrap()).unwrap();
            captured.plan.issuer = expected.clone();
            if expected.starts_with("http:") {
                captured.plan.bindings.breg_review_authority.as_mut().unwrap().run_issuer_binding=Some(serde_json::from_value(json!({"producer":{"expectedIssuer":fixed_issuer,"expectedProfile":"requester","expectedSubject":"producer"}})).unwrap());
            }
            if application {
                captured.plan.application = Some(serde_json::from_value(json!({
                    "client": "browser-client", "callbackPath": "/callback", "healthPath": "/health",
                    "entry": "dist/main.js", "prepare": "dist/prepare.js", "checker": "dist/check.js",
                    "deployment": "deployment.json", "configSchema": "example/host-run/v1",
                    "configEnvironment": "HOST_CONFIG", "prepareVersion": "example-prepare 1.0"
                })).unwrap());
            }
            let captured = Arc::new(captured);
            let issuer = Arc::new(Issuer::create(&root).unwrap());
            let origins = BTreeMap::from([
                ("breg".to_owned(), "http://127.0.0.1:31001".to_owned()),
                ("casework".to_owned(), "http://127.0.0.1:31002".to_owned()),
            ]);
            let mut runner = runner_with_context(captured.clone(), &root, &terminate);
            runner.bindings =
                Some(RuntimeBindings::prepare(&root, captured, issuer, &origins).unwrap());
            let (breg, _) = breg_config(&runner, &root, "breg");
            let path = runner
                .config(
                    Product::Casework,
                    "casework",
                    "127.0.0.1:0",
                    &root.join("casework-package"),
                    DatabaseUrls {
                        runtime: "postgresql://runtime:password@127.0.0.1:5432/run".to_owned(),
                        migration: "postgresql://migration:password@127.0.0.1:5432/run".to_owned(),
                        transport: DatabaseTransport::VerifiedTls,
                    },
                )
                .unwrap();
            let casework =
                crate::read_generated_yaml(&path, crate::MAXIMUM_RUN_REPORT_BYTES).unwrap();
            let breg_issuer = &breg["authentication"]["oidc"]["issuers"]["main"];
            assert_eq!(breg_issuer["issuer"], expected);
            assert_eq!(
                breg["authentication"]["oidc"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                ["issuers"]
            );
            let casework_issuer = &casework["authentication"]["oidc"]["issuers"]["main"];
            assert_eq!(casework_issuer["issuer"], expected);
            for oidc in [breg_issuer, casework_issuer] {
                assert_eq!(oidc["jwksSource"]["type"], "test-issuer");
            }
            for config in [&breg, &casework] {
                assert_eq!(config["audit"]["hashKeyCustody"], "development-generated");
            }
            assert_eq!(casework["listener"]["tlsTermination"], "loopback-plaintext");
            if !application {
                for clients in [
                    &breg_issuer["allowedClients"],
                    &casework_issuer["allowedClients"],
                ] {
                    assert!(!clients
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|client| client == "browser-client"));
                }
                assert_eq!(breg_issuer["maximumTokenLifetimeSeconds"], 3600);
            }

            assert_eq!(
                breg["reviewAuthorities"]["casework"]["privateKeyJwt"]["assertionAudience"],
                expected
            );
            assert_eq!(
                casework["contextProviders"]["registry"]["clientAssertionAudience"],
                expected
            );
            assert_eq!(
                breg["reviewAuthorities"]["casework"]["privateKeyJwt"]["resource"],
                "urn:journey:casework"
            );
            assert_eq!(
                casework["contextProviders"]["registry"]["resource"],
                "urn:journey:breg"
            );
        }
    }

    #[test]
    fn breg_package_arguments_declare_development() {
        let args = breg_package_arguments(
            Path::new("project"),
            Path::new("receipt.json"),
            Path::new("build"),
        );
        assert!(args
            .windows(2)
            .any(|pair| pair[0] == "--posture" && pair[1] == "development"));
        assert!(!args.contains(&std::ffi::OsStr::new("--local")));
    }

    #[test]
    fn coordinator_check_and_package_arguments_are_positional() {
        use std::ffi::OsStr;

        let project = Path::new("coordinator-project");
        let package = Path::new("coordinator-package");
        assert_eq!(
            product_check_arguments(Product::Coordinator, project),
            vec![OsStr::new("coordinator-project")]
        );
        assert_eq!(
            additional_package_arguments(Product::Coordinator, project, package),
            vec![
                OsStr::new("coordinator-project"),
                OsStr::new("--output"),
                OsStr::new("coordinator-package"),
            ]
        );
        // Preserve other products' current check and package flags.
        assert_eq!(
            product_check_arguments(Product::Discovery, project),
            vec![OsStr::new("coordinator-project")]
        );
        assert_eq!(
            product_check_arguments(Product::Messaging, project),
            vec![OsStr::new("coordinator-project")]
        );
        assert_eq!(
            product_check_arguments(Product::Documents, project),
            vec![OsStr::new("coordinator-project")]
        );
        assert_eq!(
            product_check_arguments(Product::Render, project),
            vec![OsStr::new("--bundle"), OsStr::new("coordinator-project")]
        );
        assert_eq!(
            additional_package_arguments(Product::Discovery, project, package),
            vec![
                OsStr::new("coordinator-project"),
                OsStr::new("--output"),
                OsStr::new("coordinator-package"),
            ]
        );
        assert_eq!(
            additional_package_arguments(Product::Render, project, package),
            vec![
                OsStr::new("--bundle"),
                OsStr::new("coordinator-project"),
                OsStr::new("--output"),
                OsStr::new("coordinator-package"),
            ]
        );
    }

    #[test]
    fn direct_product_tools_declare_development() {
        use registry_platform_config::{DEVELOPMENT, POSTURE_ENV};
        use std::ffi::OsStr;

        let command = child_command(Path::new("/bin/sh"));
        assert!(command
            .get_envs()
            .any(|(key, value)| key == POSTURE_ENV && value == Some(OsStr::new(DEVELOPMENT))));
    }

    #[test]
    fn the_review_door_indexes_an_actor_who_only_reaches_casework_through_a_function() {
        let mut input = breg_input(false);
        input.plan = serde_json::from_value(json!({
            "issuer": "run",
            "products": [
                {"product": "breg", "project": ".", "audience": "urn:registry"},
                {"product": "casework", "project": "casework", "audience": "urn:review"}
            ],
            "people": {"reviewer": {
                "subject": "reviewer", "client": "reviewer-client",
                "grants": {
                    "breg": {"profile": "reviewer", "scopes": ["read"], "claims": {"registry_actor_kind": "human"}},
                    "casework": {"profile": "staff", "scopes": ["casework:staff"], "claims": {"registry_actor_kind": "human"}}
                }
            }},
            "bindings": {"caseworkContextProvider": {"id": "registry", "identity": "reviewer", "action": "review"}},
            "preview": {"page": "/", "actors": {"reviewer": {}}},
            "journeyFile": "dev-journeys.yaml"
        }))
        .unwrap();
        let mut build =
            serde_json::to_value(super::super::preview::BuildPlan::serving(&["review"], &[]))
                .unwrap();
        build["preview"]["functionActors"] = json!({"review": ["reviewer"]});
        build["functionProducts"] = json!({"review": ["casework"]});
        build["routeProducts"] =
            json!([{"id": "casework", "kind": "casework", "audience": "urn:review"}]);
        input.preview = Some(super::super::preview::Build {
            helper: PathBuf::from("registry-preview"),
            plan: serde_json::from_value(build).unwrap(),
        });
        let facts = BregFacts {
            review_context_profiles: BTreeMap::from([(
                "review".to_owned(),
                BTreeSet::from(["reviewer".to_owned()]),
            )]),
            ..BregFacts::default()
        };
        input.preview_review_source =
            PreviewReviewSource::select(&input.plan, &input.preview.as_ref().unwrap().plan, &facts)
                .unwrap();
        assert_eq!(
            input.preview_review_source.as_ref().unwrap().actors,
            BTreeSet::from(["reviewer".to_owned()])
        );
        assert!(PreviewReviewDoor::reserve(&input).unwrap().is_none());
        input.session_binary = Some(PathBuf::from("registry-session"));
        let door = PreviewReviewDoor::reserve(&input).unwrap().unwrap();
        assert_eq!(door.profile, "reviewer");
    }

    #[test]
    fn documents_check_passes_the_project_positionally() {
        let root = tempfile::tempdir().unwrap();
        let tool = root.path().join("documentsctl");
        crate::write_executable_fixture(
            &tool,
            r#"#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > "$0.args"
"#,
        )
        .unwrap();
        let mut input = breg_input(false);
        input.project = root.path().to_owned();
        input.plan.products[0].product = Product::Documents;
        input.plan.products[0].project = "documents".into();
        input.binaries.insert(
            Product::Documents,
            crate::Binaries {
                tool: tool.clone(),
                runtime: tool,
            },
        );
        let terminate = AtomicBool::new(false);
        let runner = ProductRunner::new(Arc::new(input), root.path(), &terminate).unwrap();
        runner.check().unwrap();
        assert!(runner.call_context.is_none());
        assert_eq!(
            fs::read_to_string(root.path().join("documentsctl.args")).unwrap(),
            format!(
                "check\n{}\n--format\njson\n",
                root.path().join("documents").display()
            )
        );
    }

    #[test]
    fn check_renders_the_casework_configuration_start_writes() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("run");
        super::super::private_directory(&root).unwrap();
        let terminate = AtomicBool::new(false);
        let mut input = breg_input(false);
        input.plan = serde_json::from_value(json!({
            "issuer": "https://issuer.example.invalid",
            "products": [
                {"product": "breg", "project": ".", "audience": "urn:example:registry"},
                {"product": "casework", "project": "casework", "audience": "urn:example:review"}
            ],
            "people": {"reviewer": {
                "subject": "reviewer", "client": "reviewer-client",
                "grants": {"casework": {"profile": "reviewer", "scopes": ["casework:review"]}}
            }},
            "journeyFile": "dev-journeys.yaml"
        }))
        .unwrap();
        let identity = format!("dev-{}-casework", input.run_id);
        let runner = runner_with_context(Arc::new(input), &root, &terminate);
        let urls = DatabaseUrls {
            runtime: "postgresql://runtime:password@127.0.0.1:5432/run".to_owned(),
            migration: "postgresql://migration:password@127.0.0.1:5432/run".to_owned(),
            transport: DatabaseTransport::VerifiedTls,
        };
        let package = root.join("casework-package");
        let path = runner
            .config(Product::Casework, "casework", "127.0.0.1:0", &package, urls)
            .unwrap();
        let written = crate::read_generated_yaml(&path, crate::MAXIMUM_RUN_REPORT_BYTES).unwrap();

        let mut rendered = casework_config(
            &runner.input.plan,
            "casework",
            &root,
            &package,
            &identity,
            "127.0.0.1:0",
            DatabaseTransport::VerifiedTls,
        );
        assert_eq!(
            rendered["authentication"]["oidc"]["issuers"]["main"]["maximumTokenLifetimeSeconds"],
            3600
        );
        // Only start has a run verifier. The offline binding check needs no keys.
        rendered["authentication"]["callContext"] = runner.call_context().unwrap().verifier();
        assert_eq!(written, rendered);
        assert_eq!(
            written["authentication"]["oidc"]["issuers"]["main"]["allowedClients"],
            json!(["reviewer-client"])
        );
        assert!(written["database"].get("transport").is_none());
        assert!(!written.to_string().contains("password"), "{written}");

        super::super::write_private(&root.join("postgres-ca"), b"test-ca-pem").unwrap();
        let tls_with_ca = casework_config(
            &runner.input.plan,
            "casework",
            &root,
            &package,
            &identity,
            "127.0.0.1:0",
            DatabaseTransport::VerifiedTls,
        );
        assert_eq!(
            tls_with_ca["database"]["caBundleRef"],
            "secret:file/postgres-ca"
        );

        let plaintext = casework_config(
            &runner.input.plan,
            "casework",
            &root,
            &package,
            &identity,
            "127.0.0.1:0",
            DatabaseTransport::LoopbackPlaintext,
        );
        assert_eq!(plaintext["database"]["transport"], "loopback-plaintext");
        assert!(plaintext["database"].get("caBundleRef").is_none());

        let private = casework_config(
            &runner.input.plan,
            "casework",
            &root,
            &package,
            &identity,
            "127.0.0.1:0",
            DatabaseTransport::PrivateNetworkPlaintext,
        );
        assert_eq!(
            private["database"]["transport"],
            "private-network-plaintext"
        );
        assert!(private["database"].get("caBundleRef").is_none());
    }

    #[test]
    fn a_report_without_the_access_profile_list_is_refused() {
        let report = json!({
            "apiVersion": "id.registrystack.org/formats/casework/report/v1",
            "kind": "CaseworkReport", "command": "explain", "status": "complete", "ok": true,
            "reviewPolicies": [{"dependencies": {"accessProfiles": [
                {"id": "reviewer", "principalClaim": "sub"}
            ]}}]
        });
        assert!(casework_report_facts(&report)
            .err()
            .expect("an absent profile list is refused")
            .to_string()
            .contains("did not report access profiles"));
    }

    #[test]
    fn run_package_receipts_are_exact_and_a_write_failure_stops_the_step() {
        use std::io::Write;
        let root = tempfile::tempdir().unwrap();
        let mut output = tempfile::tempfile().unwrap();
        let bytes=br#"{"ok":true,"command":"package","status":"complete","kind":"CaseworkReport","apiVersion":"id.registrystack.org/formats/casework/report/v1","packageDigest":"sha256:synthetic"}"#;
        output.write_all(bytes).unwrap();
        retain_tool_receipt(&mut output, root.path(), "casework", "package").unwrap();
        assert_eq!(
            fs::read(root.path().join("casework-package-receipt.json")).unwrap(),
            bytes
        );
        assert!(retain_tool_receipt(&mut output, root.path(), "casework", "apply").is_err());
        let blocked = tempfile::tempdir().unwrap();
        fs::create_dir(blocked.path().join("casework-package-receipt.json")).unwrap();
        assert!(retain_tool_receipt(&mut output, blocked.path(), "casework", "package").is_err());
    }

    #[test]
    fn a_failed_tool_leaves_its_stderr_in_an_owner_only_log_and_the_error() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        let error = run_logged_tool_direct(
            Path::new("/bin/sh"),
            &["-c".as_ref(), "echo boom >&2; exit 3".as_ref()],
            root,
            ("breg", "test"),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("breg test failed"), "{error}");
        assert!(error.contains("boom"), "{error}");
        let logs = root.join("logs");
        let log = logs.join("breg-test.log");
        assert_eq!(fs::read_to_string(&log).unwrap(), "boom\n");
        assert!(error.contains(&log.display().to_string()), "{error}");
        assert_eq!(
            fs::metadata(&logs).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&log).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn a_failed_tool_leaves_its_report_in_the_owner_only_log() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        let report = r#"{"ok":false,"diagnostics":[{"severity":"error","code":"casework.project.refused","message":"the tool's own words"}]}"#;
        let error = run_logged_tool_direct(
            Path::new("/bin/sh"),
            &[
                "-c".as_ref(),
                r#"echo boom >&2; printf '%s' "$1"; exit 1"#.as_ref(),
                "sh".as_ref(),
                report.as_ref(),
            ],
            root,
            ("casework", "check"),
        )
        .unwrap_err()
        .to_string();
        let log = root.join("logs/casework-check.log");
        assert_eq!(fs::read_to_string(&log).unwrap(), format!("boom\n{report}"));
        assert_eq!(
            fs::metadata(&log).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(error.contains("casework.project.refused"), "{error}");
        assert!(error.ends_with("last lines:\nboom"), "{error}");
    }

    #[test]
    fn a_successful_tool_leaves_no_failure_text() {
        let scratch = tempfile::tempdir().unwrap();
        run_logged_tool_direct(
            Path::new("/bin/sh"),
            &["-c".as_ref(), "echo fine >&2".as_ref()],
            scratch.path(),
            ("breg", "test"),
        )
        .unwrap();
    }

    #[test]
    fn the_log_tail_keeps_the_last_twenty_lines_within_four_kib() {
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("log");
        let lines: Vec<_> = (1..=30).map(|number| format!("line {number}")).collect();
        fs::write(&path, lines.join("\n")).unwrap();
        let tail = log_tail(&path);
        assert_eq!(tail.lines().count(), 20);
        assert!(tail.starts_with("line 11") && tail.ends_with("line 30"));

        fs::write(&path, format!("{}\nlast", "x".repeat(10_000))).unwrap();
        let tail = log_tail(&path);
        assert!(tail.len() <= 4096 && tail.ends_with("last"));

        fs::write(&path, [b'a', 0xff, b'\n', b'b']).unwrap();
        assert_eq!(log_tail(&path), "a\u{fffd}\nb");
    }

    #[test]
    fn source_mock_report_pairs_bound_addresses_with_declared_config_files() {
        let scratch = tempfile::tempdir().unwrap();
        let mut input = breg_input(false);
        input.plan = serde_json::from_value(json!({
            "issuer": "https://issuer.example.invalid",
            "products": [{"product": "evidence", "project": "project", "audience": "registry"}],
            "people": {},
            "journeyFile": "dev-journeys.yaml",
            "sourceMocks": {
                "first": {"configFile": "project/mocks/a.yaml"},
                "second": {"configFile": "project/mocks/b.yaml"}
            }
        }))
        .unwrap();
        let terminate = AtomicBool::new(false);
        let mut runner = ProductRunner::new(Arc::new(input), scratch.path(), &terminate).unwrap();
        let mut report = json!({});
        runner.report_source_mocks(&mut report);
        assert!(report.get("sourceMocks").is_none());

        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for (name, listener) in [("second", &second), ("first", &first)] {
            let kind = RuntimeKind::SourceMock {
                connection: LocalId::new(name).unwrap(),
                authenticated: name == "first",
                address: listener.local_addr().unwrap(),
            };
            let child = guard::Command::new(scratch.path(), &kind.name(), Path::new("/bin/sleep"))
                .unwrap()
                .arg("30")
                .spawn()
                .unwrap();
            runner.children.push((kind, child));
        }
        runner.report_source_mocks(&mut report);
        assert_eq!(
            report,
            json!({"sourceMocks": {
                "first": {"configFile": "project/mocks/a.yaml", "origin": format!("http://{}", first.local_addr().unwrap())},
                "second": {"configFile": "project/mocks/b.yaml", "origin": format!("http://{}", second.local_addr().unwrap())}
            }})
        );
    }

    #[test]
    fn source_mock_readiness_requires_the_expected_unauthenticated_response() {
        use reqwest::StatusCode;

        let mock = |authenticated| RuntimeKind::SourceMock {
            connection: LocalId::new("register").unwrap(),
            authenticated,
            address: (Ipv4Addr::LOCALHOST, 8081).into(),
        };
        for status in [
            StatusCode::OK,
            StatusCode::NO_CONTENT,
            StatusCode::UNAUTHORIZED,
            StatusCode::NOT_FOUND,
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::NOT_IMPLEMENTED,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert_eq!(
                mock(true).accepts_readiness(status),
                status == StatusCode::UNAUTHORIZED
            );
            // A mock with no bearer token may declare a route at `/`, so the
            // probe can meet any answer of a served route, not only "no route".
            assert_eq!(
                mock(false).accepts_readiness(status),
                status != StatusCode::UNAUTHORIZED && status != StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(
                RuntimeKind::Product(Product::Evidence).accepts_readiness(status),
                status.is_success()
            );
        }
    }

    #[test]
    fn spawned_processes_record_products_and_application_groups() {
        let scratch = tempfile::tempdir().unwrap();
        write_processes(
            scratch.path(),
            &[
                (RuntimeKind::Product(Product::Breg), 4242),
                (RuntimeKind::Product(Product::Casework), 4343),
                (RuntimeKind::Application, 4444),
                (
                    RuntimeKind::SourceMock {
                        connection: LocalId::new("register").unwrap(),
                        authenticated: true,
                        address: (Ipv4Addr::LOCALHOST, 8081).into(),
                    },
                    4545,
                ),
            ],
        )
        .unwrap();
        let path = scratch.path().join("processes.json");
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
            json!([
                {"product": "breg", "pid": 4242, "pgid": 4242},
                {"product": "casework", "pid": 4343, "pgid": 4343},
                {"application": "application", "pid": 4444, "pgid": 4444},
                {"application": "source-mock-register", "pid": 4545, "pgid": 4545}
            ])
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn application_health_path_cannot_change_request_authority() {
        assert!(valid_health_path("/health"));
        for path in [
            "//other.invalid",
            "/\\other.invalid",
            "/health?next=other",
            "/health#part",
            "health",
        ] {
            assert!(!valid_health_path(path), "{path}");
        }
    }

    #[test]
    fn application_run_input_binds_each_service_and_references_secrets() {
        let mut input = breg_input(false);
        let mut plan = serde_json::to_value(&input.plan).unwrap();
        plan["issuer"] = json!("http://127.0.0.1:4200");
        plan["application"] = json!({
            "client": "browser-client", "callbackPath": "/callback", "healthPath": "/health",
            "entry": "dist/main.js", "prepare": "dist/prepare.js", "checker": "dist/check.js",
            "deployment": "deployment.json", "configSchema": "example/host-run/v1",
            "configEnvironment": "HOST_CONFIG", "prepareVersion": "example-prepare 1.0"
        });
        input.plan = serde_json::from_value(plan.clone()).unwrap();
        let urls = BTreeMap::from([(Product::Breg, "http://127.0.0.1:4201".to_owned())]);
        let run = application_run_input(
            &input,
            &urls,
            "http://127.0.0.1:4202",
            4202,
            Path::new("/private/client-secret"),
            None,
        );
        assert_eq!(run["schema"], "example/host-run/v1");
        assert_eq!(run["origin"], "http://127.0.0.1:4202");
        assert_eq!(run["port"], 4202);
        assert_eq!(run["oidc"]["issuer"], "http://127.0.0.1:4200");
        assert_eq!(run["oidc"]["accessTokenSigningAlgorithm"], "ES256");
        assert_eq!(run["oidc"]["clientSecretFile"], "/private/client-secret");
        assert!(run["oidc"].get("recoveryKeyFile").is_none());
        assert!(run["oidc"].get("separateResourceGrants").is_none());
        assert_eq!(run["breg"]["audience"], "registry");
        assert!(run.get("casework").is_none());
        assert!(!run.to_string().contains("browser-client"));

        plan["products"].as_array_mut().unwrap().push(json!({
            "product": "casework", "project": "casework", "audience": "review"
        }));
        plan["application"]["caseworkSourceCredentialRoles"] = json!(["reviewer"]);
        input.plan = serde_json::from_value(plan).unwrap();
        let urls = BTreeMap::from([
            (Product::Breg, "http://127.0.0.1:4201".to_owned()),
            (Product::Casework, "http://127.0.0.1:4203".to_owned()),
        ]);
        let run = application_run_input(
            &input,
            &urls,
            "http://127.0.0.1:4202",
            4202,
            Path::new("/private/client-secret"),
            Some(Path::new("/private/recovery-key")),
        );
        assert_eq!(run["casework"]["baseUrl"], "http://127.0.0.1:4203");
        assert_eq!(run["casework"]["audience"], "review");
        assert_eq!(run["oidc"]["recoveryKeyFile"], "/private/recovery-key");
        assert_eq!(run["oidc"]["separateResourceGrants"], true);
        assert_eq!(
            run["casework"]["sourceCredentialRoles"],
            json!(["reviewer"])
        );
    }

    #[test]
    fn built_application_file_cannot_escape_its_root_through_a_symlink() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(root.path().join("entry.js"), "entry").unwrap();
        fs::write(outside.path().join("other.js"), "other").unwrap();
        assert_eq!(
            application_file(root.path(), Path::new("entry.js")).unwrap(),
            root.path().join("entry.js").canonicalize().unwrap()
        );
        std::os::unix::fs::symlink(
            outside.path().join("other.js"),
            root.path().join("linked.js"),
        )
        .unwrap();
        assert!(application_file(root.path(), Path::new("linked.js")).is_err());
    }

    fn fixture_node(root: &Path, node_version: &str) -> (PathBuf, ApplicationPlan) {
        for name in ["entry.js", "prepare.js", "check.js"] {
            fs::write(root.join(name), "fixture").unwrap();
        }
        let node = root.join("node");
        crate::write_executable_fixture(
            &node,
            &format!("#!/usr/bin/env bash\nset -euo pipefail\nif [[ $1 == --version ]]; then\n  printf '{node_version}\\n'\nelif [[ $1 == -p ]]; then\n  printf '%s\\n' \"$0\"\nelse\n  printf 'fixture-prepare 1.0\\n'\nfi\n"),
        )
        .unwrap();
        let plan: ApplicationPlan = serde_json::from_value(json!({
            "client": "browser-client", "callbackPath": "/callback",
            "healthPath": "/health", "entry": "entry.js", "prepare": "prepare.js",
            "checker": "check.js", "deployment": "deployment.json",
            "configSchema": "fixture/run/v1", "configEnvironment": "FIXTURE_CONFIG",
            "prepareVersion": "fixture-prepare 1.0"
        }))
        .unwrap();
        (node, plan)
    }

    #[test]
    fn application_preflight_checks_the_node_floor_and_warns_on_a_prepare_version_change() {
        let root = tempfile::tempdir().unwrap();
        let (node, mut plan) = fixture_node(root.path(), "v24.11.0");
        let preflight = preflight_application_with_node(root.path(), &plan, &node).unwrap();
        assert_eq!(preflight.node, node.canonicalize().unwrap());
        assert!(preflight.warnings.is_empty(), "{:?}", preflight.warnings);
        plan.prepare_version = "fixture-prepare 2.0".to_owned();
        let preflight = preflight_application_with_node(root.path(), &plan, &node).unwrap();
        assert_eq!(preflight.warnings.len(), 1);
        assert!(
            preflight.warnings[0].contains("/application/prepareVersion")
                && preflight.warnings[0].contains("fixture-prepare 1.0"),
            "{:?}",
            preflight.warnings
        );
    }

    #[test]
    fn a_version_manager_shim_resolves_to_the_node_it_runs() {
        let root = tempfile::tempdir().unwrap();
        let (node, plan) = fixture_node(root.path(), "v24.11.0");
        // Like mise: `node` is a link to the manager, which runs the selected
        // Node only when it is called by the name `node`.
        let manager = root.path().join("manager");
        crate::write_executable_fixture(
            &manager,
            &format!(
                "#!/usr/bin/env bash\nif [[ ${{0##*/}} == node ]]; then\n  exec {} \"$@\"\nfi\nprintf 'manager 1.0\\n'\n",
                node.display()
            ),
        )
        .unwrap();
        let shims = root.path().join("shims");
        fs::create_dir(&shims).unwrap();
        let shim = shims.join("node");
        std::os::unix::fs::symlink(&manager, &shim).unwrap();
        let preflight = preflight_application_with_node(root.path(), &plan, &shim).unwrap();
        assert_eq!(preflight.node, node.canonicalize().unwrap());
        assert!(preflight.warnings.is_empty(), "{:?}", preflight.warnings);
    }

    #[test]
    fn a_node_command_that_is_not_node_is_refused_by_its_path() {
        let root = tempfile::tempdir().unwrap();
        let (_, plan) = fixture_node(root.path(), "v24.11.0");
        let other = root.path().join("shim");
        for script in [
            "printf 'manager 1.0\\n'",
            "printf '/\\n'",
            "printf '%s/missing\\n' \"$PWD\"",
            "exit 1",
        ] {
            crate::write_executable_fixture(&other, &format!("#!/usr/bin/env bash\n{script}\n"))
                .unwrap();
            let error = preflight_application_with_node(root.path(), &plan, &other)
                .err()
                .unwrap()
                .to_string();
            assert!(
                error.contains(other.to_str().unwrap()) && error.contains("did not run as Node.js"),
                "{script}: {error}"
            );
        }
    }

    #[test]
    fn node_newer_than_24_is_accepted_with_a_warning() {
        let root = tempfile::tempdir().unwrap();
        let (node, plan) = fixture_node(root.path(), "v26.1.0");
        let preflight = preflight_application_with_node(root.path(), &plan, &node).unwrap();
        assert_eq!(preflight.warnings.len(), 1);
        assert!(preflight.warnings[0].contains("v26.1.0"));
    }

    #[test]
    fn the_schema_credentials_document_matches_the_published_schema() {
        let schema: Value = serde_json::from_slice(
            &fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(
                "../../products/breg/generated/tools/schema-test-credentials.v1.schema.json",
            ))
            .unwrap(),
        )
        .unwrap();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let document = serde_json::to_value(SchemaCredentials {
            api_version: SCHEMA_CREDENTIALS_API_VERSION,
            kind: SCHEMA_CREDENTIALS_KIND,
            bindings: vec![SchemaCredentialBinding {
                journey_id: "smoke",
                step_id: "read",
                credential: SchemaCredential {
                    kind: "bearer",
                    token_ref: secret_ref("schema-token-0"),
                },
            }],
        })
        .unwrap();
        let errors: Vec<_> = validator
            .validate(&document)
            .err()
            .into_iter()
            .flatten()
            .map(|error| format!("{} at {}", error.instance_path, error.schema_path))
            .collect();
        assert!(errors.is_empty(), "{errors:?}");
        let mut wrong = document;
        wrong["kind"] = json!("Other");
        assert!(validator.validate(&wrong).is_err());
    }

    #[test]
    fn the_run_issuer_is_bound_only_when_it_is_a_loopback_url() {
        assert!(is_loopback_run_issuer("http://127.0.0.1:41000/"));
        assert!(is_loopback_run_issuer("http://127.0.0.1:41000"));
        for refused in [
            "http://127.0.0.1:1/",
            "https://127.0.0.1:41000/",
            "http://localhost:41000/",
            "http://127.0.0.1:41000/x/",
            "http://127.0.0.1:abc/",
        ] {
            assert!(!is_loopback_run_issuer(refused), "{refused}");
        }
    }

    const PRODUCER_ISSUER: &str = "https://issuer.example.invalid/";

    /// A dev.yaml plan and a Casework project document that agree on one
    /// producer with an initiator pin. Each case breaks one agreement.
    fn run_issuer_fixture(with_initiator: bool) -> (Value, Value) {
        let mut guard = json!({"producer": {
            "expectedIssuer": PRODUCER_ISSUER,
            "expectedProfile": "review-producer",
            "expectedSubject": "breg-producer"
        }});
        if with_initiator {
            guard["initiator"] = json!({"expectedIssuer": "https://initiator.example.invalid/", "trust": "run-test-people"});
        }
        let plan = json!({
            "issuer": "http://127.0.0.1:41000/",
            "products": [
                {"product": "breg", "project": "breg", "audience": "registry"},
                {"product": "casework", "project": "casework", "audience": "review"}
            ],
            "people": {"authority": {
                "subject": "breg-producer", "client": "authority-client",
                "grants": {"casework": {
                    "profile": "review-producer", "scopes": ["review.write"]
                }}
            }},
            "journeyFile": "dev-journeys.yaml",
            "bindings": {"bregReviewAuthority": {
                "id": "authority", "producer": "producer", "identity": "authority",
                "runIssuerBinding": guard
            }}
        });
        let mut producer = json!({
            "issuer": PRODUCER_ISSUER,
            "profile": "review-producer",
            "subject": "breg-producer",
            "audience": "unrelated-member"
        });
        if with_initiator {
            producer["trustedInitiatorIssuer"] = json!("https://initiator.example.invalid/");
            producer["trustedInitiatorPrincipalClaim"] = json!("sub");
        }
        let casework = json!({
            "name": "synthetic-project",
            "accessProfiles": {"review-producer": {"requiredScopes": ["review.write"]}},
            "trustedProducers": {
                "producer": producer,
                "other-producer": {"issuer": "https://other.example.invalid/"}
            }
        });
        (plan, casework)
    }

    fn write_casework_project(root: &Path, casework: &Value) -> PathBuf {
        let project = root.join("project");
        fs::create_dir(&project).unwrap();
        fs::write(
            project.join("casework.yaml"),
            serde_norway::to_string(casework).unwrap(),
        )
        .unwrap();
        fs::write(project.join("notes.txt"), "kept as written").unwrap();
        project
    }

    #[test]
    fn projected_casework_uses_the_native_principal_uniqueness_check() {
        let (plan, mut casework) = run_issuer_fixture(false);
        let mut plan: Plan = serde_json::from_value(plan).unwrap();
        plan.products[1].project = PathBuf::from("project");
        casework["trustedProducers"]["other-producer"] = json!({
            "issuer": plan.issuer, "profile": "review-producer", "subject": "breg-producer"
        });
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let project = write_casework_project(&root, &casework);
        let tool = root.join("caseworkctl");
        crate::write_executable_fixture(&tool, r#"#!/usr/bin/env bash
set -euo pipefail
[[ "$1 $2 $3" == '--format json check' ]]
[[ "$4" == */casework-bound ]]
cat <<'EOF'
{"apiVersion":"id.registrystack.org/formats/casework/report/v1","kind":"CaseworkReport","command":"check","status":"domain-refusal","ok":false,"diagnostics":[{"severity":"error","code":"casework.review-producer.duplicate-principal","path":"/trustedProducers/other-producer","message":"diagnostic-canary","suggestedAction":"Correct it."}]}
EOF
exit 1
"#).unwrap();
        let run = root.join("run");
        private_directory(&run).unwrap();
        let bound = SelectedProduct {
            field: "/products/1/project".to_owned(),
            root: run.join("casework-bound"),
        };
        bind_casework_run_issuer(&plan, &project, &bound.root).unwrap();
        let terminate = AtomicBool::new(false);
        let error = inspect_projected_casework(&tool, &bound, &terminate)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("/bindings/bregReviewAuthority/runIssuerBinding"),
            "{error}"
        );
        assert!(
            error.contains("same profile, issuer and subject"),
            "{error}"
        );
        assert!(!error.contains("diagnostic-canary"), "{error}");
        assert_eq!(
            authored_document(&project.join("casework.yaml")).unwrap(),
            casework
        );
        let projected = authored_document(&run.join("casework-bound/casework.yaml")).unwrap();
        assert_eq!(
            projected["trustedProducers"]["producer"]["issuer"],
            casework["trustedProducers"]["other-producer"]["issuer"]
        );
    }

    #[test]
    fn casework_run_issuer_binding_refuses_each_mismatch_at_its_pointer() {
        type Break = fn(&mut Value, &mut Value);
        const BINDING: &str = "/bindings/bregReviewAuthority/runIssuerBinding";
        let cases: [(&str, String, Break); 9] = [
            (
                "the producer is not in casework.yaml",
                "/bindings/bregReviewAuthority/producer".to_owned(),
                |_, casework| {
                    casework["trustedProducers"]
                        .as_object_mut()
                        .unwrap()
                        .remove("producer");
                },
            ),
            (
                "the producer issuer differs from the binding",
                format!("{BINDING}/producer/expectedIssuer"),
                |_, casework| {
                    casework["trustedProducers"]["producer"]["issuer"] =
                        json!("https://elsewhere.example.invalid/");
                },
            ),
            (
                "casework.yaml profile differs from the binding",
                format!("{BINDING}/producer/expectedProfile"),
                |_, casework| {
                    casework["trustedProducers"]["producer"]["profile"] = json!("other-profile");
                },
            ),
            (
                "the grant profile differs from the binding",
                format!("{BINDING}/producer/expectedProfile"),
                |plan, _| {
                    plan["people"]["authority"]["grants"]["casework"]["profile"] =
                        json!("other-profile");
                },
            ),
            (
                "casework.yaml subject differs from the binding",
                format!("{BINDING}/producer/expectedSubject"),
                |_, casework| {
                    casework["trustedProducers"]["producer"]["subject"] = json!("other-subject");
                },
            ),
            (
                "the identity subject differs from the binding",
                format!("{BINDING}/producer/expectedSubject"),
                |plan, _| {
                    plan["people"]["authority"]["subject"] = json!("not-the-producer");
                },
            ),
            (
                "a required scope is missing from the grant",
                "/people/authority/roles".to_owned(),
                |plan, _| {
                    plan["people"]["authority"]["grants"]["casework"]["scopes"] =
                        json!(["review.read"]);
                },
            ),
            (
                "the producer has no initiator pin",
                format!("{BINDING}/initiator/expectedIssuer"),
                |_, casework| {
                    casework["trustedProducers"]["producer"]
                        .as_object_mut()
                        .unwrap()
                        .remove("trustedInitiatorIssuer");
                },
            ),
            (
                "the initiator pin differs from the binding",
                format!("{BINDING}/initiator/expectedIssuer"),
                |_, casework| {
                    casework["trustedProducers"]["producer"]["trustedInitiatorIssuer"] =
                        json!("https://elsewhere.example.invalid/");
                },
            ),
        ];
        let root = tempfile::tempdir().unwrap();
        for (index, (name, pointer, break_it)) in cases.into_iter().enumerate() {
            let (mut plan, mut casework) = run_issuer_fixture(true);
            break_it(&mut plan, &mut casework);
            let case_root = root.path().join(index.to_string());
            fs::create_dir(&case_root).unwrap();
            let project = write_casework_project(&case_root, &casework);
            let plan: Plan = serde_json::from_value(plan).unwrap();
            let error = checked_casework_run_issuer(&plan, &project).unwrap_err();
            let refusal = error
                .downcast_ref::<plan::SemanticRefusal>()
                .unwrap_or_else(|| panic!("{name}: not a semantic refusal: {error}"));
            assert!(
                refusal
                    .to_string()
                    .starts_with(&format!("dev.yaml {pointer}: ")),
                "{name}: {refusal}"
            );
        }
        let (plan, casework) = run_issuer_fixture(true);
        let project = write_casework_project(root.path(), &casework);
        let plan: Plan = serde_json::from_value(plan).unwrap();
        checked_casework_run_issuer(&plan, &project).unwrap();
    }

    #[test]
    fn binding_the_run_issuer_changes_only_the_producer_issuer_members() {
        for with_initiator in [false, true] {
            let (plan, casework) = run_issuer_fixture(with_initiator);
            let plan: Plan = serde_json::from_value(plan).unwrap();
            let root = tempfile::tempdir().unwrap();
            let project = write_casework_project(root.path(), &casework);
            let before = fs::read(project.join("casework.yaml")).unwrap();
            let bound = root.path().join("bound");
            bind_casework_run_issuer(&plan, &project, &bound).unwrap();

            assert_eq!(fs::read(project.join("casework.yaml")).unwrap(), before);
            assert_eq!(
                fs::read(bound.join("notes.txt")).unwrap(),
                b"kept as written"
            );
            let parse = |path: PathBuf| -> Value {
                registry_platform_yaml::Reader::new(path.display().to_string())
                    .scan(&fs::read(&path).unwrap())
                    .unwrap()
                    .unwrap()
                    .to_json_value()
            };
            let source = parse(project.join("casework.yaml"));
            let mut expected = source.clone();
            expected["trustedProducers"]["producer"]["issuer"] = json!(plan.issuer);
            if with_initiator {
                expected["trustedProducers"]["producer"]["trustedInitiatorIssuer"] =
                    json!(plan.issuer);
            }
            assert_ne!(expected, source);
            assert_eq!(parse(bound.join("casework.yaml")), expected);
        }
    }

    #[test]
    fn node_older_than_24_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let (node, plan) = fixture_node(root.path(), "v22.4.0");
        let error = preflight_application_with_node(root.path(), &plan, &node)
            .err()
            .unwrap();
        assert!(error.to_string().contains("Node 24 or newer"), "{error:#}");
    }

    const APPLICATION_FIXTURE_PORT: &str = "APPLICATION_FIXTURE_PORT";
    const APPLICATION_FIXTURE_EXIT: &str = "APPLICATION_FIXTURE_EXIT";
    const APPLICATION_FIXTURE_IGNORE_TERM: &str = "APPLICATION_FIXTURE_IGNORE_TERM";

    /// The guarded child used by `a_guarded_application_exit_stops_restarts_and_reaps`.
    /// An ordinary unit-test run has no fixture environment and returns at once.
    #[test]
    fn guarded_application_fixture() {
        let Some(port) = std::env::var_os(APPLICATION_FIXTURE_PORT) else {
            return;
        };
        let term_received = Arc::new(AtomicBool::new(false));
        if std::env::var_os(APPLICATION_FIXTURE_IGNORE_TERM).is_some() {
            signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&term_received))
                .unwrap();
        }
        let exit = PathBuf::from(std::env::var_os(APPLICATION_FIXTURE_EXIT).unwrap());
        let listener = TcpListener::bind((
            Ipv4Addr::LOCALHOST,
            port.to_string_lossy().parse::<u16>().unwrap(),
        ))
        .unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            request.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
        }
        use std::io::Write as _;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
        while !exit.exists() {
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn application_fixture_launch(
        root: &Path,
        exit: &Path,
        ignore_term: bool,
    ) -> (ApplicationLaunch, u16) {
        let reservation = ReservedListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = reservation.local_addr().unwrap().port();
        let mut environment = BTreeMap::from([
            (APPLICATION_FIXTURE_PORT.to_owned(), port.to_string()),
            (
                APPLICATION_FIXTURE_EXIT.to_owned(),
                exit.to_string_lossy().into_owned(),
            ),
        ]);
        if ignore_term {
            environment.insert(APPLICATION_FIXTURE_IGNORE_TERM.to_owned(), "1".to_owned());
        }
        for name in ["DYLD_FALLBACK_LIBRARY_PATH", "LD_LIBRARY_PATH"] {
            if let Ok(value) = std::env::var(name) {
                environment.insert(name.to_owned(), value);
            }
        }
        (
            ApplicationLaunch {
                program: std::env::current_exe().unwrap(),
                arguments: vec![
                    "products::tests::guarded_application_fixture".into(),
                    "--exact".into(),
                    "--nocapture".into(),
                ],
                workdir: root.to_path_buf(),
                environment,
                reservation: LaunchListener::held(reservation).unwrap(),
                review_listener: None,
                held: Vec::new(),
                health_path: "/health".to_owned(),
                frontend: None,
            },
            port,
        )
    }

    /// The application here ends before it listens, so only the run can keep
    /// the port from another program.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_applications_ports_stay_claimed_from_its_start_until_the_run_stops() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("run");
        super::super::private_directory(&root).unwrap();
        let terminate = AtomicBool::new(false);
        let mut runner =
            ProductRunner::new(Arc::new(breg_input(false)), &root, &terminate).unwrap();
        let (mut launch, port) = application_fixture_launch(&root, &root.join("exit"), false);
        launch.program = "/bin/sh".into();
        launch.arguments = vec!["-c".into(), "exit 0".into()];
        let private = ReservedListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let ports = [port, private.local_addr().unwrap().port()];
        launch.held.push(LaunchListener::held(private).unwrap());
        // A socket without `SO_REUSEADDR` shares its port with no other socket.
        let free = |port: u16| {
            let probe = tokio::net::TcpSocket::new_v4().unwrap();
            probe.set_reuseaddr(false).unwrap();
            probe.bind((Ipv4Addr::LOCALHOST, port).into()).is_ok()
        };

        let refused = runner.start_application(launch).unwrap_err();
        assert!(
            refused.to_string().contains("exited before readiness"),
            "{refused:#}"
        );
        for port in ports {
            assert!(!free(port), "port {port} was free for another program");
            // The application itself can still listen on it.
            drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
        }
        runner.stop().unwrap();
    }

    #[test]
    fn a_guarded_application_exit_stops_restarts_and_reaps() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("run");
        super::super::private_directory(&root).unwrap();
        let terminate = AtomicBool::new(false);
        let mut runner =
            ProductRunner::new(Arc::new(breg_input(false)), &root, &terminate).unwrap();
        let first_exit = root.join("application-exit-first");
        let (first_launch, first_port) = application_fixture_launch(&root, &first_exit, false);

        let origin = runner.start_application(first_launch).unwrap();
        assert_eq!(origin, format!("http://127.0.0.1:{first_port}"));
        assert!(runner.services_alive().unwrap());

        fs::write(&first_exit, "stop").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while runner.services_alive().unwrap() {
            assert!(
                Instant::now() < deadline,
                "the guarded application did not exit"
            );
            thread::sleep(POLL);
        }

        runner.stop().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(root.join("processes.json")).unwrap())
                .unwrap(),
            json!([])
        );
        assert!(guard::incomplete_launches(&root).unwrap().is_empty());
        let first_states: Vec<_> = fs::read_dir(root.join(guard::DIRECTORY))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "state")
            })
            .collect();
        assert_eq!(first_states.len(), 1, "{first_states:?}");
        assert_eq!(fs::read(&first_states[0]).unwrap(), b"complete\n");

        let second_exit = root.join("application-exit-second");
        let (second_launch, second_port) = application_fixture_launch(&root, &second_exit, true);
        let origin = runner.start_application(second_launch).unwrap();
        assert_eq!(origin, format!("http://127.0.0.1:{second_port}"));
        assert!(runner.services_alive().unwrap());

        let stop_started = Instant::now();
        runner.stop().unwrap();
        let stop_elapsed = stop_started.elapsed();
        assert!(
            stop_elapsed >= Duration::from_secs(2) && stop_elapsed < Duration::from_secs(10),
            "TERM-ignoring application stop took {stop_elapsed:?}"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(root.join("processes.json")).unwrap())
                .unwrap(),
            json!([])
        );
        assert!(guard::incomplete_launches(&root).unwrap().is_empty());
        let states: Vec<_> = fs::read_dir(root.join(guard::DIRECTORY))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "state")
            })
            .collect();
        assert_eq!(states.len(), 2, "{states:?}");
        assert!(
            states
                .iter()
                .all(|state| fs::read(state).unwrap() == b"complete\n"),
            "{states:?}"
        );
    }

    fn breg_person(profile: &str) -> plan::TestPerson {
        serde_json::from_value(json!({
            "subject": "someone", "client": "client",
            "grants": {"breg": {"profile": profile, "scopes": []}}
        }))
        .unwrap()
    }

    #[test]
    fn a_breg_grant_naming_an_unknown_profile_is_refused_at_its_pointer() {
        let facts = BregFacts {
            access_profiles: BTreeSet::from(["directory-editor".to_owned()]),
            ..BregFacts::default()
        };
        let people = BTreeMap::from([
            ("editor".to_owned(), breg_person("directory-editor")),
            ("typo".to_owned(), breg_person("directory-edtor")),
        ]);
        let error = check_breg_grants(&facts, &people).unwrap_err().to_string();
        assert!(error.contains("/people/typo/roles"), "{error}");
        assert!(
            error.ends_with("Next: Assign a role that references an access profile defined by the BReg project."),
            "{error}"
        );
        assert!(!error.contains("directory-edtor"), "{error}");
        let valid = BTreeMap::from([("editor".to_owned(), breg_person("directory-editor"))]);
        check_breg_grants(&facts, &valid).unwrap();
    }

    #[test]
    fn coordinator_retains_an_issuer_port_only_for_local_authenticated_connections() {
        let unauthenticated = json!({"connections": {"target": {}}});
        assert!(!needs_stable_issuer(&unauthenticated, None));
        for field in ["authorization", "observationAuthorization"] {
            let authenticated = json!({"connections": {"target": {(field): {}}}});
            assert!(needs_stable_issuer(&authenticated, None));
            assert!(!needs_stable_issuer(
                &authenticated,
                Some("http://127.0.0.1:41000/keys")
            ));
        }
    }

    #[test]
    fn coordinator_names_the_occupied_issuer_port_and_the_fix() {
        let state = tempfile::tempdir().unwrap();
        let retained = coordinator_issuer_listener(Some(state.path()), "coordinator").unwrap();
        let port = retained.local_addr().unwrap().port();
        let error = coordinator_issuer_listener(Some(state.path()), "coordinator")
            .unwrap_err()
            .to_string();
        assert!(error.contains(&port.to_string()));
        assert!(error.contains("resumable workflow connections") && error.contains("--clean"));
        let ephemeral = coordinator_issuer_listener(None, "coordinator").unwrap();
        assert_ne!(ephemeral.local_addr().unwrap().port(), port);
    }

    #[test]
    fn coordinator_reopens_the_same_managed_development_issuer() {
        let state = tempfile::tempdir().unwrap();
        let listener = coordinator_issuer_listener(Some(state.path()), "coordinator").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let restarted = rebind(|| coordinator_issuer_listener(Some(state.path()), "coordinator"));
        assert_eq!(restarted.local_addr().unwrap(), address);
    }

    /// A live run is bound to the product addresses, so a project with a
    /// Coordinator keeps them for as long as it keeps its data.
    #[test]
    fn a_project_with_a_coordinator_keeps_its_product_addresses() {
        let scratch = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let project = |key: &str, mut input: RunInput| {
            input.project_key = Some(key.to_owned());
            let state = scratch.path().join(format!("development-project-{key}"));
            if !state.exists() {
                super::super::private_directory(&state).unwrap();
            }
            (Arc::new(input), state)
        };
        let reserve = |input: &Arc<RunInput>| {
            let root = scratch.path().join(&input.run_id);
            let runner = ProductRunner::new(input.clone(), &root, &terminate).unwrap();
            runner.reserve_product_listeners()
        };
        let addresses = |listeners: &[ReservedListener]| {
            listeners
                .iter()
                .map(|listener| listener.local_addr().unwrap())
                .collect::<Vec<_>>()
        };

        let (input, _) = project("a", function_runner_input(None));
        let first = reserve(&input).unwrap();
        let kept = addresses(&first);
        assert!(kept.iter().all(|address| address.ip().is_loopback()));

        // The port is in use: the start refuses at once and says what to do.
        let refused = reserve(&input).unwrap_err();
        assert!(crate::is_operational(&refused));
        let text = format!("{refused:#}");
        for part in [
            "breg",
            &kept[0].port().to_string(),
            "Free the port",
            CLEAN_START_HINT,
        ] {
            assert!(text.contains(part), "{text}");
        }

        // A copy of the project has its own state and runs beside it.
        let (copy, copy_state) = project("b", function_runner_input(None));
        let beside = reserve(&copy).unwrap();
        assert!(addresses(&beside)
            .iter()
            .all(|address| !kept.contains(address)));
        assert!(copy_state.join("coordinator-listener-port").exists());

        drop(first);
        let resumed = rebind(|| reserve(&input));
        assert_eq!(addresses(&resumed), kept);

        // Nothing resumes without a Coordinator, so no port is kept.
        let (alone, alone_state) = project("c", breg_input(false));
        reserve(&alone).unwrap();
        assert_eq!(fs::read_dir(alone_state).unwrap().count(), 0);
    }

    #[test]
    fn a_port_chosen_for_the_first_time_is_none_that_the_project_keeps() {
        let state = tempfile::tempdir().unwrap();
        let free = || ReservedListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = |listener: &ReservedListener| listener.local_addr().unwrap().port();
        let (kept, other) = (free(), free());
        let expected = port(&other);
        // The port of a listener that a run starts later, or not at all yet.
        write_private(
            &state.path().join("client-credentials-port"),
            port(&kept).to_string().as_bytes(),
        )
        .unwrap();
        let ports = kept_loopback_ports(state.path()).unwrap();
        assert_eq!(ports, BTreeSet::from([port(&kept)]));

        let mut offered = [kept, other].into_iter();
        let chosen = unkept_listener(&ports, || Ok(offered.next().unwrap())).unwrap();
        assert_eq!(port(&chosen), expected);
    }

    /// A project whose Coordinator runtime declares two functions of the
    /// preview and connections to other products. Answers its workflow package.
    fn connected_project(project: &Path) -> PathBuf {
        fs::create_dir(project).unwrap();
        let package = function_project(project);
        let authorization = json!({
            "tokenEndpoint": "http://127.0.0.1:1/token",
            "clientAssertionAudience": "http://127.0.0.1:1", "clientId": "authored",
            "signingKeyRef": "secret:file/authored-key",
            "resource": "urn:example:authored", "scopes": ["x"],
        });
        let function = |name: &str| {
            json!({
                "type": "service-function", "baseUrl": "http://127.0.0.1:1/", "function": name,
                "authorization": authorization, "responseSchema": {"type": "object"},
            })
        };
        let product = |kind: &str, profile: &str| {
            json!({
                "type": kind, "baseUrl": "http://127.0.0.1:1", "profile": profile,
                "authorization": authorization,
            })
        };
        let mut payments = product("payments", "payment-requester");
        payments["paymentConnection"] = json!("synthetic");
        let (_, casework, coordinator) = coordinator_producer_fixture();
        fs::create_dir(project.join("casework")).unwrap();
        fs::write(
            project.join("casework/casework.yaml"),
            super::super::generated_yaml(&casework).unwrap(),
        )
        .unwrap();
        let runtime = json!({"connections": {
            "drafts": function("draft-notice"),
            "publication": function("publish-notice"),
            "registry": product("breg", "permit-coordinator"),
            "messages": product("messaging", "notice-sender"),
            "payments": payments,
            "review": coordinator["connections"]["review"],
            "findings": {
                "type": "evidence", "baseUrl": "http://127.0.0.1:1",
                "issuedBy": "urn:example:issuer", "providedBy": "urn:example:provider",
                "audience": "urn:example:findings", "trustedKeyId": "synthetic-key",
                "trustedJwksRef": "secret:file/findings-jwks",
                "tokenRef": "secret:file/findings-token",
                "enrollmentsRef": "secret:file/findings-enrollments",
            },
        }});
        fs::write(
            project.join("runtime.yaml"),
            super::super::generated_yaml(&runtime).unwrap(),
        )
        .unwrap();
        package
    }

    /// One start and its stop, of the kept project `a` in `scratch`: every
    /// address is free again on return. Answers the runtime file of each
    /// Coordinator project, where only the run directory is replaced.
    fn start_kept(
        scratch: &Path,
        mut input: RunInput,
        package: &Path,
    ) -> Result<BTreeMap<String, Value>> {
        // Every start is a run with its own directory.
        let run = tempfile::Builder::new()
            .prefix("run-")
            .tempdir_in(scratch)?;
        let root = run.path();
        let project = scratch.join("project");
        input.project = project.clone();
        input.project_key = Some("a".to_owned());
        let terminate = AtomicBool::new(false);
        let mut runner = ProductRunner::new(Arc::new(input), root, &terminate)?;
        let issuer = Arc::new(Issuer::create(root)?);
        runner.issuer = Some(issuer.clone());
        runner.prepare_preview_gateway()?;
        let (_ports, urls) = runner.reserve_addresses(&issuer)?;
        let database = DatabaseUrls {
            runtime: "postgresql://runtime@localhost/database".to_owned(),
            migration: "postgresql://migration@localhost/database".to_owned(),
            transport: DatabaseTransport::VerifiedTls,
        };
        let configs = runner
            .input
            .plan
            .products
            .iter()
            .filter(|entry| entry.product == Product::Coordinator)
            .map(|entry| {
                let bind = urls[entry.key()].strip_prefix("http://").unwrap();
                let config = runner
                    .additional_project_config(entry, &project, bind, package, Some(&database))?
                    .to_string()
                    .replace(root.to_str().unwrap(), "RUN");
                Ok((entry.key().to_owned(), serde_json::from_str(&config)?))
            })
            .collect::<Result<_>>()?;
        Ok(configs)
    }

    /// The ports that a project state keeps, by file name.
    fn kept_ports(state: &Path) -> BTreeMap<String, u16> {
        fs::read_dir(state)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter_map(|entry| {
                let name = entry.file_name().into_string().unwrap();
                name.ends_with("-port").then(|| {
                    let port = fs::read_to_string(entry.path()).unwrap();
                    (name, port.parse().unwrap())
                })
            })
            .collect()
    }

    /// A live run is bound to the addresses of its connections. The whole
    /// runtime file is compared, so any address in it that changes fails, for
    /// each kind of connection in `connected_project`. The run issuer is
    /// reserved before this and has its own test.
    #[test]
    fn a_kept_project_gives_its_coordinator_the_same_runtime_file_at_every_start() {
        const TOKEN_PORT: &str = "preview-function-token-port";
        let scratch = tempfile::tempdir().unwrap();
        let package = connected_project(&scratch.path().join("project"));
        let state = scratch.path().join("development-project-a");
        super::super::private_directory(&state).unwrap();
        let start = || {
            let mut input = function_preview_input(Some(
                crate::preview::BuildPlan::serving(&[], &["draft-notice", "publish-notice"])
                    .called_by_coordinator("permits"),
            ));
            input.plan.people.insert(
                "coordinator".to_owned(),
                serde_json::from_value(json!({
                    "subject": "coordinator-service", "client": "coordinator-breg-client",
                    "grants": {"breg": {"profile": "permit-coordinator", "scopes": ["registry:actions:invoke"]}}
                }))
                .unwrap(),
            );
            let (review, _, _) = coordinator_producer_fixture();
            input.plan.products.insert(
                0,
                serde_json::from_value(review["products"][0].clone()).unwrap(),
            );
            input.plan.people.insert(
                "producer".to_owned(),
                serde_json::from_value(review["people"]["coordinator"].clone()).unwrap(),
            );
            let mut producer = review["bindings"]["coordinatorReviewProducer"].clone();
            producer["identity"] = json!("producer");
            input.plan.bindings = serde_json::from_value(json!({
                "coordinatorBregClient": {"connection": "registry", "identity": "coordinator"},
                "coordinatorReviewProducer": producer,
            }))
            .unwrap();
            start_kept(scratch.path(), input, &package)
        };

        let first = start().unwrap();
        assert_eq!(rebind(start), first);
        let ports = kept_ports(&state);
        for connection in ["drafts", "publication"] {
            assert_eq!(
                first["coordinator"]["connections"][connection]["authorization"]["tokenEndpoint"],
                format!("http://127.0.0.1:{}/oauth2/token", ports[TOKEN_PORT])
            );
        }
        assert_eq!(
            first["coordinator"]["connections"]["review"]["baseUrl"],
            format!("http://127.0.0.1:{}", ports["casework-listener-port"])
        );

        // Any kept port in use: the start refuses at once and says what to do.
        assert_eq!(
            ports.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "breg-listener-port",
                "casework-listener-port",
                "client-credentials-port",
                "coordinator-issuer-port",
                "coordinator-listener-port",
                "preview-function-gateway-port",
                "preview-function-host-port",
                TOKEN_PORT,
            ]
        );
        let hold = |port: u16| rebind(|| Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, port))?));
        for (name, port) in &ports {
            let _held = hold(*port);
            let names = |text: &str, port: &u16| text.contains(&format!("port {port},"));
            // Another kept port can still be busy for a moment after the start
            // before, see `rebind`. Only that refusal is tried again.
            let deadline = Instant::now() + REBIND_WAIT;
            let refused = loop {
                let refused = start().unwrap_err();
                let text = refused.to_string();
                if names(&text, port) {
                    break refused;
                }
                assert!(
                    Instant::now() < deadline && ports.values().any(|other| names(&text, other)),
                    "{name}: {refused:#}"
                );
                thread::sleep(Duration::from_millis(20));
            };
            assert!(crate::is_operational(&refused), "{name}: {refused:#}");
            let text = refused.to_string();
            for part in ["Free the port", CLEAN_START_HINT] {
                assert!(text.contains(part), "{name}: {text}");
            }
        }

        // A clean start removes the project state, and so chooses a new port.
        let _held = hold(ports[TOKEN_PORT]);
        fs::remove_dir_all(&state).unwrap();
        super::super::private_directory(&state).unwrap();
        start().unwrap();
        assert_ne!(kept_ports(&state)[TOKEN_PORT], ports[TOKEN_PORT]);
    }

    /// Each Coordinator project has a listener and an issuer of its own. The
    /// preview has one gateway and one token endpoint for all of them.
    #[test]
    fn a_kept_project_with_two_coordinators_keeps_the_addresses_of_each() {
        let scratch = tempfile::tempdir().unwrap();
        let package = connected_project(&scratch.path().join("project"));
        let state = scratch.path().join("development-project-a");
        super::super::private_directory(&state).unwrap();
        let start = || {
            let mut input = function_preview_input(Some(
                crate::preview::BuildPlan::serving(&[], &["draft-notice", "publish-notice"])
                    .called_by_coordinator("permits")
                    .called_by_coordinator("renewals"),
            ));
            input.plan.products = serde_json::from_value(json!([
                {"product": "breg", "project": ".", "audience": "registry"},
                {"id": "permits", "product": "coordinator", "project": ".", "audience": "urn:example:permits"},
                {"id": "renewals", "product": "coordinator", "project": ".", "audience": "urn:example:renewals"}
            ]))
            .unwrap();
            start_kept(scratch.path(), input, &package)
        };

        let first = start().unwrap();
        assert_eq!(rebind(start), first);
        let ports = kept_ports(&state);
        assert_eq!(
            ports.values().collect::<BTreeSet<_>>().len(),
            ports.len(),
            "{ports:?}"
        );
        for id in ["permits", "renewals"] {
            let config = &first[id];
            assert_eq!(
                config["connections"]["messages"]["authorization"]["tokenEndpoint"],
                format!(
                    "http://127.0.0.1:{}/token",
                    ports[&format!("project-{id}-issuer-port")]
                )
            );
            assert_eq!(
                config["deployment"]["listener"]["bind"],
                format!(
                    "127.0.0.1:{}",
                    ports[&format!("project-{id}-listener-port")]
                )
            );
            let function = &config["connections"]["drafts"]["authorization"];
            assert_eq!(function["clientId"], format!("coordinator-{id}"));
            assert_eq!(
                function["tokenEndpoint"],
                format!(
                    "http://127.0.0.1:{}/oauth2/token",
                    ports["preview-function-token-port"]
                )
            );
        }
    }

    /// A Coordinator project whose runtime declares one service function
    /// connection, run with a preview serving `served` to Coordinator.
    fn function_runner_input(served: Option<&[&str]>) -> RunInput {
        function_preview_input(
            served.map(|machine| crate::preview::BuildPlan::serving(&[], machine)),
        )
    }

    /// The same project, run with a preview that serves as `build` does.
    fn function_preview_input(build: Option<crate::preview::BuildPlan>) -> RunInput {
        let mut input = breg_input(false);
        input.plan.products = serde_json::from_value(json!([
            {"product": "breg", "project": ".", "audience": "registry"},
            {"product": "coordinator", "project": ".", "audience": "urn:example:local"}
        ]))
        .unwrap();
        input.plan.people.clear();
        input.plan.people.insert(
            "tester".to_owned(),
            serde_json::from_value(json!({
                "subject": "tester", "client": "console",
                "grants": {"coordinator": {"profile": "local-console", "scopes": ["read"]}}
            }))
            .unwrap(),
        );
        input.plan.preview = build.as_ref().map(|_| {
            serde_json::from_value(json!({"actor": "tester", "page": "/", "breg": {}})).unwrap()
        });
        input.preview = build.map(|plan| crate::preview::Build {
            helper: PathBuf::from("/tmp/project/node_modules/.bin/registry-preview"),
            plan,
        });
        input
    }

    fn function_project(root: &Path) -> PathBuf {
        let package = root.join("package");
        fs::create_dir(&package).unwrap();
        fs::write(package.join("SHA256SUMS"), b"test checksum file").unwrap();
        fs::write(root.join("workflow.yaml"), "project: {id: notices}").unwrap();
        fs::write(
            root.join("runtime.yaml"),
            "connections:\n  drafts:\n    type: service-function\n    baseUrl: http://127.0.0.1:1/\n    function: draft-notice\n    authorization: {tokenEndpoint: 'http://127.0.0.1:1/token', clientAssertionAudience: 'http://127.0.0.1:1', clientId: authored, signingKeyRef: 'secret:file/authored-key', resource: 'urn:example:authored', scopes: [x]}\n    responseSchema: {type: object}\n",
        )
        .unwrap();
        package
    }

    fn coordinator_config(runner: &ProductRunner, root: &Path, package: &Path) -> Result<Value> {
        let database = DatabaseUrls {
            runtime: "postgresql://runtime@localhost/database".to_owned(),
            migration: "postgresql://migration@localhost/database".to_owned(),
            transport: DatabaseTransport::VerifiedTls,
        };
        runner.additional_config(
            Product::Coordinator,
            root,
            "127.0.0.1:34567",
            package,
            Some(&database),
        )
    }

    #[test]
    fn start_rechecks_the_bound_breg_connection_it_renders() {
        // check passed earlier; the runtime.yaml start renders has since
        // changed the bound connection's profile.
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("package");
        fs::create_dir(&package).unwrap();
        fs::write(package.join("SHA256SUMS"), b"test checksum file").unwrap();
        fs::write(root.path().join("workflow.yaml"), "project: {id: permits}").unwrap();
        fs::write(
            root.path().join("runtime.yaml"),
            "connections:\n  registry:\n    type: breg\n    baseUrl: http://127.0.0.1:1\n    profile: changed-profile\n",
        )
        .unwrap();
        let mut input = breg_input(false);
        input.plan.products = serde_json::from_value(json!([
            {"product": "breg", "project": ".", "audience": "registry"},
            {"product": "coordinator", "project": ".", "audience": "urn:example:local"}
        ]))
        .unwrap();
        input.plan.people.clear();
        input.plan.people.insert(
            "coordinator".to_owned(),
            serde_json::from_value(json!({
                "subject": "coordinator-service", "client": "coordinator-client",
                "grants": {"breg": {"profile": "permit-coordinator", "scopes": ["registry:actions:invoke"]}}
            }))
            .unwrap(),
        );
        input.plan.bindings = serde_json::from_value(json!({"coordinatorBregClient": {
            "connection": "registry", "identity": "coordinator"
        }}))
        .unwrap();
        let terminate = AtomicBool::new(false);
        let runner = ProductRunner::new(Arc::new(input), root.path(), &terminate).unwrap();
        let database = DatabaseUrls {
            runtime: "postgresql://runtime@localhost/database".to_owned(),
            migration: "postgresql://migration@localhost/database".to_owned(),
            transport: DatabaseTransport::VerifiedTls,
        };
        let error = runner
            .additional_config(
                Product::Coordinator,
                root.path(),
                "127.0.0.1:34567",
                &package,
                Some(&database),
            )
            .unwrap_err();
        let refusal = error
            .downcast_ref::<plan::SemanticRefusal>()
            .unwrap_or_else(|| panic!("not a semantic refusal: {error:#}"));
        assert!(
            refusal
                .to_string()
                .starts_with("dev.yaml /bindings/coordinatorBregClient/connection: ")
                && refusal.to_string().contains("grant profile"),
            "{refusal}"
        );
    }

    #[test]
    fn a_service_function_connection_names_the_preview_host_and_its_run_key() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let package = function_project(root.path());
        let terminate = AtomicBool::new(false);
        let mut runner = runner_with_context(
            Arc::new(function_runner_input(Some(&[
                "draft-notice",
                "publish-notice",
            ]))),
            root.path(),
            &terminate,
        );
        runner.reserve_function_host().unwrap();
        let host = runner.function_host.as_ref().unwrap();
        let port = host.port;
        let config = coordinator_config(&runner, root.path(), &package).unwrap();
        let drafts = &config["connections"]["drafts"];
        assert_eq!(drafts["baseUrl"], format!("http://127.0.0.1:{port}/"));
        assert_eq!(drafts["hostKeyRef"], secret_ref(FUNCTION_HOST_KEY));
        assert!(drafts.get("authorization").is_none(), "{drafts}");

        // The key is an owner-only bearer-safe secret in the run directory,
        // the same file the preview host reads.
        let key_file = root.path().join(FUNCTION_HOST_KEY);
        let key = fs::read_to_string(&key_file).unwrap();
        assert!(
            key.len() >= 32
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_eq!(
            fs::metadata(&key_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            runner.function_host_input().unwrap(),
            json!({"port": port, "keyFile": key_file})
        );
        // The port stays reserved until the preview host starts.
        assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err());
    }

    #[test]
    fn a_coordinator_only_preview_reserves_the_host_and_binds_the_connection() {
        let root = tempfile::tempdir().unwrap();
        let package = function_project(root.path());
        let terminate = AtomicBool::new(false);
        let input = function_runner_input(Some(&["draft-notice"]));
        let mut runner = runner_with_context(Arc::new(input), root.path(), &terminate);
        runner.reserve_function_host().unwrap();
        let host = runner.function_host.as_ref().unwrap();
        let mut run_preview = json!({});
        runner
            .add_preview_function_host(
                &mut run_preview,
                &runner.input.preview.as_ref().unwrap().plan,
            )
            .unwrap();
        assert_eq!(
            run_preview["functionHost"],
            json!({"port": host.port, "keyFile": root.path().join(FUNCTION_HOST_KEY)})
        );
        let config = coordinator_config(&runner, root.path(), &package).unwrap();
        let drafts = &config["connections"]["drafts"];
        assert_eq!(
            drafts["baseUrl"],
            format!("http://127.0.0.1:{}/", host.port)
        );
        assert_eq!(drafts["hostKeyRef"], secret_ref(FUNCTION_HOST_KEY));
        assert!(drafts.get("authorization").is_none());
    }

    #[test]
    fn a_function_free_preview_skips_host_reservation_and_refuses_a_coordinator_binding() {
        let root = tempfile::tempdir().unwrap();
        let package = function_project(root.path());
        let terminate = AtomicBool::new(false);
        let mut runner = ProductRunner::new(
            Arc::new(function_runner_input(Some(&[]))),
            root.path(),
            &terminate,
        )
        .unwrap();
        runner.reserve_function_host().unwrap();
        let mut run_preview = json!({});
        runner
            .add_preview_function_host(
                &mut run_preview,
                &runner.input.preview.as_ref().unwrap().plan,
            )
            .unwrap();
        assert!(run_preview.get("functionHost").is_none());
        assert!(runner.function_host.is_none());
        assert!(!root.path().join(FUNCTION_HOST_KEY).exists());
        let error = coordinator_config(&runner, root.path(), &package)
            .unwrap_err()
            .to_string();
        assert!(error.contains("callers.coordinator"), "{error}");
    }

    #[test]
    fn a_service_function_the_preview_does_not_serve_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let package = function_project(root.path());
        let terminate = AtomicBool::new(false);
        let mut runner = ProductRunner::new(
            Arc::new(function_runner_input(Some(&["publish-notice"]))),
            root.path(),
            &terminate,
        )
        .unwrap();
        runner.reserve_function_host().unwrap();
        let error = coordinator_config(&runner, root.path(), &package)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("draft-notice") && error.contains("callers.coordinator"),
            "{error}"
        );

        // A function only the page may call is not Coordinator's to call.
        let root = tempfile::tempdir().unwrap();
        let package = function_project(root.path());
        let mut runner = ProductRunner::new(
            Arc::new(function_preview_input(Some(
                crate::preview::BuildPlan::serving(&["draft-notice"], &[]),
            ))),
            root.path(),
            &terminate,
        )
        .unwrap();
        runner.reserve_function_host().unwrap();
        assert!(runner.function_host.is_some());
        let error = coordinator_config(&runner, root.path(), &package)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("draft-notice") && error.contains("callers.coordinator"),
            "{error}"
        );

        let root = tempfile::tempdir().unwrap();
        let package = function_project(root.path());
        let mut runner = ProductRunner::new(
            Arc::new(function_runner_input(None)),
            root.path(),
            &terminate,
        )
        .unwrap();
        runner.reserve_function_host().unwrap();
        assert!(runner.function_host.is_none());
        let error = coordinator_config(&runner, root.path(), &package)
            .unwrap_err()
            .to_string();
        assert!(error.contains("callers.coordinator"), "{error}");
    }

    #[test]
    fn each_served_function_receives_owner_only_copies_of_its_own_secrets() {
        use std::os::unix::fs::PermissionsExt;
        let project = tempfile::tempdir().unwrap();
        let project_root = project.path().canonicalize().unwrap();
        fs::create_dir(project_root.join("fixture")).unwrap();
        for (name, value) in [("sms-api-key", "sms-value\n"), ("mapkey", "map-value")] {
            let file = project_root.join("fixture").join(name);
            fs::write(&file, value).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let build = crate::preview::BuildPlan::serving(&["lookup", "plain"], &["notify"])
            .declaring_secrets("notify", &["sms-api-key"])
            .declaring_secrets("lookup", &["sms-api-key", "mapkey"]);
        let mut input = function_preview_input(Some(build));
        input.project = project_root;
        input.plan.preview = Some(
            serde_json::from_value(json!({
                "actor": "tester", "page": "/", "breg": {},
                "secrets": {"sms-api-key": "secret:file/sms-api-key", "mapkey": "secret:file/mapkey"}
            }))
            .unwrap(),
        );
        let run = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let runner = ProductRunner::new(Arc::new(input), run.path(), &terminate).unwrap();
        let mut run_preview = json!({});
        runner
            .add_preview_function_secrets(
                &mut run_preview,
                &runner.input.preview.as_ref().unwrap().plan,
                runner.input.plan.preview.as_ref().unwrap().secrets.as_ref(),
                "",
            )
            .unwrap();
        let file = |name: &str| {
            run.path()
                .join(format!("{}{name}", crate::preview::SECRET_FILE_PREFIX))
        };
        assert_eq!(
            run_preview["functionSecrets"],
            json!({
                "lookup": {"mapkey": file("mapkey"), "sms-api-key": file("sms-api-key")},
                "notify": {"sms-api-key": file("sms-api-key")}
            })
        );
        for (name, value) in [("sms-api-key", "sms-value\n"), ("mapkey", "map-value")] {
            assert_eq!(fs::read_to_string(file(name)).unwrap(), value);
            assert_eq!(
                fs::metadata(file(name)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // Without declared secrets, the run names none.
        let runner = ProductRunner::new(
            Arc::new(function_runner_input(Some(&["notify"]))),
            run.path(),
            &terminate,
        )
        .unwrap();
        let mut run_preview = json!({});
        runner
            .add_preview_function_secrets(
                &mut run_preview,
                &runner.input.preview.as_ref().unwrap().plan,
                None,
                "",
            )
            .unwrap();
        assert!(run_preview.get("functionSecrets").is_none());
    }

    #[test]
    fn a_webhook_secret_is_staged_owner_only_for_session_and_never_named_to_a_function() {
        use std::os::unix::fs::PermissionsExt;
        let project = tempfile::tempdir().unwrap();
        let project_root = project.path().canonicalize().unwrap();
        fs::create_dir(project_root.join("fixture")).unwrap();
        for (name, value) in [("hookkey", "synthetic-hook\n"), ("mapkey", "map-value")] {
            let file = project_root.join("fixture").join(name);
            fs::write(&file, value).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let preview = |secrets: Value| {
            Some(
                serde_json::from_value(json!({
                    "actor": "tester", "page": "/", "breg": {}, "secrets": secrets
                }))
                .unwrap(),
            )
        };
        let run = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let file = |name: &str| {
            run.path()
                .join(format!("{}{name}", crate::preview::SECRET_FILE_PREFIX))
        };
        let stage = |build: crate::preview::BuildPlan, secrets: Value| {
            let mut input = function_preview_input(Some(build));
            input.project = project_root.clone();
            input.plan.preview = preview(secrets);
            let runner = ProductRunner::new(Arc::new(input), run.path(), &terminate).unwrap();
            let mut run_preview = json!({});
            runner
                .add_preview_function_secrets(
                    &mut run_preview,
                    &runner.input.preview.as_ref().unwrap().plan,
                    runner.input.plan.preview.as_ref().unwrap().secrets.as_ref(),
                    "",
                )
                .unwrap();
            run_preview
        };

        // A webhook secret alone is staged, and no function host input
        // names it.
        let run_preview = stage(
            crate::preview::BuildPlan::serving(&[], &["receive"])
                .naming_webhook_secret("receive", "hookkey"),
            json!({"hookkey": "secret:file/hookkey"}),
        );
        assert!(run_preview.get("functionSecrets").is_none());
        assert_eq!(
            fs::read_to_string(file("hookkey")).unwrap(),
            "synthetic-hook\n"
        );
        assert_eq!(
            fs::metadata(file("hookkey")).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Beside a function secret, functionSecrets names only the
        // function's own.
        let run_preview = stage(
            crate::preview::BuildPlan::serving(&["lookup"], &["receive"])
                .declaring_secrets("lookup", &["mapkey"])
                .naming_webhook_secret("receive", "hookkey"),
            json!({"hookkey": "secret:file/hookkey", "mapkey": "secret:file/mapkey"}),
        );
        assert_eq!(
            run_preview["functionSecrets"],
            json!({"lookup": {"mapkey": file("mapkey")}})
        );
        assert!(!run_preview.to_string().contains("hookkey"));
        assert_eq!(
            fs::read_to_string(file("hookkey")).unwrap(),
            "synthetic-hook\n"
        );
    }

    #[test]
    fn a_served_webhook_gets_its_own_session_check_listener_only_when_declared() {
        let plan = |webhook: bool| -> crate::preview::BuildPlan {
            let function = |id: &str| {
                json!({
                    "id": id, "entry": format!("functions/{id}.mjs"), "secrets": [],
                    "timeoutSeconds": 10, "bodyBytes": 65536,
                    "concurrency": {"perCaller": 4, "total": 16}
                })
            };
            let mut plan = json!({
                "file": "/tmp/project/service.yaml",
                "workspaceRoot": "/tmp/project",
                "ui": {"project": "/tmp/project/web", "output": "/tmp/project/web/dist"},
                "functions": {"lookup": "/tmp/project/functions/lookup/index.ts"},
                "functionProducts": {"lookup": []},
                "preview": {"actor": "tester", "page": "/", "breg": {}, "functions": ["lookup"]},
                "machineFunctions": [],
                "product": {"id": "registry", "member": "registry", "project": "/tmp/project",
                    "audience": "registry", "profile": "reader"},
                "declarationDigest": "0".repeat(64),
                "manifestFunctions": [function("lookup")],
            });
            if webhook {
                plan["functions"]["receive"] = json!("/tmp/project/functions/receive/index.ts");
                plan["functionProducts"]["receive"] = json!([]);
                plan["webhookSchemes"] = json!({"receive": "standard-webhooks"});
                plan["webhookSecrets"] = json!({"receive": "hookkey"});
                plan["manifestFunctions"]
                    .as_array_mut()
                    .unwrap()
                    .push(function("receive"));
            }
            serde_json::from_value(plan).unwrap()
        };
        let terminate = AtomicBool::new(false);
        let prepare = |webhook: bool| {
            let run = tempfile::tempdir().unwrap();
            let input = function_preview_input(Some(plan(webhook)));
            let urls = input
                .plan
                .products
                .iter()
                .map(|entry| (entry.key().to_owned(), "http://127.0.0.1:1".to_owned()))
                .collect::<BTreeMap<_, _>>();
            let mut runner = ProductRunner::new(Arc::new(input), run.path(), &terminate).unwrap();
            let origin = "http://127.0.0.1:2";
            // The preview gateway prepares the run's call-context keys
            // before Session, as `prepare_preview_gateway` does.
            runner.call_context =
                Some(session_run::PreviewCallContext::prepare(run.path(), origin).unwrap());
            // `start` stages the run's Session store before any Session file.
            runner.session_store = Some(DatabaseTransport::LoopbackPlaintext);
            let build = &runner.input.preview.as_ref().unwrap().plan;
            let (session, run_config, _) = runner
                .prepare_preview_session(build, origin, &urls, None)
                .unwrap();
            let document: Value =
                serde_json::from_slice(&fs::read(&session.config).unwrap()).unwrap();
            drop(runner);
            (run, session, run_config, document)
        };

        // A page function alone: no webhook listener anywhere.
        let (_run, session, run_config, document) = prepare(false);
        assert!(session.webhook.is_none());
        assert!(run_config.get("webhookCheckOrigin").is_none());
        assert!(document.get("webhookCheckListener").is_none());
        assert!(document["passCheckListener"].is_string());
        // Session keeps its sessions in the store the run staged.
        assert_eq!(
            document["session"]["store"]["database"]["transport"],
            "loopback-plaintext"
        );

        // A served webhook: its own loopback listener, named to Session and
        // to the gateway.
        let (_run, session, run_config, document) = prepare(true);
        let webhook = session.webhook.as_ref().expect("webhook listener").address;
        assert!(webhook.ip().is_loopback());
        let others = [
            session.public.address,
            session.check.address,
            session.pass.as_ref().expect("pass listener").address,
        ];
        assert!(!others.contains(&webhook));
        assert_eq!(document["webhookCheckListener"], webhook.to_string());
        assert_eq!(
            run_config["webhookCheckOrigin"],
            format!("http://{webhook}")
        );
        // Without the review gateway, no gateway service block names it.
        assert!(document.get("gateway").is_none());

        // A restart reuses the same address without holding it.
        let rebound = session.rebind();
        let rebound = rebound.webhook.as_ref().expect("rebound webhook listener");
        assert_eq!(rebound.address, webhook);
        assert!(rebound.reservation.is_none());
    }

    fn additional_runtime_fixture(root: &Path) -> (PathBuf, DatabaseUrls) {
        let package = root.join("package");
        fs::create_dir(&package).unwrap();
        fs::write(package.join("SHA256SUMS"), b"test checksum file").unwrap();
        fs::write(root.join("workflow.yaml"), "project: {id: standalone}").unwrap();
        fs::write(root.join("runtime.yaml"), "connections: {}").unwrap();
        fs::write(
            root.join("runtime.example.yaml"),
            "endpoints: [{endpoint: example, baseUrl: 'http://127.0.0.1:1'}]",
        )
        .unwrap();
        let database = DatabaseUrls {
            runtime: "postgresql://runtime@localhost/database".to_owned(),
            migration: "postgresql://migration@localhost/database".to_owned(),
            transport: DatabaseTransport::VerifiedTls,
        };
        (package, database)
    }

    #[test]
    fn additional_runtime_configuration_uses_run_authority_and_loopback() {
        let root = tempfile::tempdir().unwrap();
        let (package, database) = additional_runtime_fixture(root.path());
        for product in [
            Product::Scheduling,
            Product::Documents,
            Product::Coordinator,
            Product::Adapter,
            Product::Render,
            Product::Discovery,
        ] {
            let mut input = breg_input(false);
            input.plan.products = serde_json::from_value(json!([{
                "product": product, "project": ".", "audience": "urn:example:local"
            }]))
            .unwrap();
            input.plan.people.clear();
            if product.verifies_tokens() {
                let profile = if product == Product::Coordinator {
                    "local-console"
                } else {
                    "console"
                };
                input.plan.people.insert(
                    "tester".to_owned(),
                    serde_json::from_value(json!({
                        "subject": "tester", "client": "console",
                        "grants": {product.name(): {"profile": profile, "scopes": ["read"]}}
                    }))
                    .unwrap(),
                );
            }
            let terminate = AtomicBool::new(false);
            let runner = runner_with_context(Arc::new(input), root.path(), &terminate);
            let config = runner
                .additional_config(
                    product,
                    root.path(),
                    "127.0.0.1:34567",
                    &package,
                    Some(&database),
                )
                .unwrap();
            let version = match product {
                Product::Coordinator | Product::Discovery => "v1",
                _ => "v1alpha1",
            };
            assert_eq!(
                config["apiVersion"],
                format!(
                    "id.registrystack.org/formats/{}/runtime/{version}",
                    product.name()
                )
            );
            // Every product that verifies tokens reads one issuer set: the
            // run issuer is its only entry, and nothing sits at the flat place.
            let (listener, issuer_set) = match product {
                Product::Coordinator => (
                    &config["deployment"]["listener"],
                    &config["deployment"]["authentication"],
                ),
                Product::Adapter => (&config["listener"], &config["oidc"]),
                _ => (&config["listener"], &config["authentication"]["oidc"]),
            };
            let auth = &issuer_set["issuers"]["main"];
            let clients = match product {
                Product::Coordinator => {
                    assert_eq!(auth["allowedClients"], "from-access-profiles");
                    let profiles = issuer_set["accessProfiles"].as_object().unwrap();
                    assert_eq!(profiles.len(), 1);
                    assert_eq!(profiles["local-console"]["subjects"], json!(["tester"]));
                    assert_eq!(profiles["local-console"]["requiredScopes"], json!(["read"]));
                    profiles["local-console"]["requesterClients"].clone()
                }
                _ => auth["allowedClients"].clone(),
            };
            match product {
                Product::Scheduling => assert_eq!(config["retention"], json!({})),
                Product::Documents => {
                    assert_eq!(config["cleanup"], json!({"erasure": "active"}));
                    assert!(config.get("mandateChecks").is_none());
                }
                Product::Adapter => {
                    assert_eq!(config["allowedPrivateCidrs"], json!(["10.0.0.1/32"]))
                }
                Product::Discovery => assert_eq!(listener["requestTimeoutMilliseconds"], 10_000),
                _ => {}
            }
            assert_eq!(listener["bind"], "127.0.0.1:34567");
            if product.verifies_tokens() {
                assert!(issuer_set.get("issuer").is_none(), "{issuer_set}");
                assert!(config.get("allowedClients").is_none(), "{config}");
                assert_eq!(auth["issuer"], runner.input.plan.issuer);
                assert_eq!(auth["audience"], "urn:example:local");
                assert_eq!(auth["jwksSource"]["documentRef"], secret_ref("jwks"));
                assert_eq!(clients, json!(["console"]));
            } else {
                assert!(config.get("authentication").is_none());
            }
        }
    }

    const EVIDENCE_SECRETS: &str = "evidence-project/.generated/secrets";
    const EVIDENCE_TARGET: &str = "evidence-target/target.yaml";
    const SESSION_JWKS: &str = "session-call-context-jwks";

    fn evidence_target_fixture(root: &Path) {
        private_directory(&root.join("evidence-project")).unwrap();
        private_directory(&root.join("evidence-target")).unwrap();
        write_private(
            &root.join(EVIDENCE_TARGET),
            include_bytes!("../../../products/evidence/examples/standalone/local-target.yaml"),
        )
        .unwrap();
    }

    fn evidence_runner<'a>(root: &'a Path, terminate: &'a AtomicBool) -> ProductRunner<'a> {
        evidence_target_fixture(root);
        private_directory(&root.join("evidence-project/.generated")).unwrap();
        private_directory(&root.join(EVIDENCE_SECRETS)).unwrap();
        let mut input = breg_input(false);
        input.plan.products = serde_json::from_value(json!([{
            "id": "licences", "product": "evidence", "project": ".", "audience": "urn:test:evidence"
        }]))
        .unwrap();
        input.plan.people.clear();
        runner_with_context(Arc::new(input), root, terminate)
    }

    fn prepare_evidence_target(
        runner: &ProductRunner<'_>,
        entry: &plan::ProductPlan,
    ) -> Result<Value> {
        let target = runner.root.join(EVIDENCE_TARGET);
        let issuer = &runner.input.plan.issuer;
        runner.point_target_at_run(
            &target,
            (CHECK_BIND, &format!("{issuer}/keys")),
            &runner.root.join(EVIDENCE_SECRETS),
            &runner.root.join("evidence-package"),
            entry,
        )?;
        evidence::read_yaml(&target)
    }

    #[test]
    fn the_evidence_provider_root_gets_only_the_public_key_set() {
        let run = tempfile::tempdir().unwrap();
        let root = run.path();
        let terminate = AtomicBool::new(false);
        let runner = evidence_runner(root, &terminate);
        assert!(!runner.input.needs_database());
        assert!(!needs_mailpit(root, &runner.input.plan).unwrap());
        let secrets = root.join(EVIDENCE_SECRETS);
        let token = secrets.join("synthetic-source-token");
        write_private(&token, b"fixture").unwrap();
        // Preparing Evidence must work even when Session's signing key is unavailable.
        fs::rename(
            root.join(session_run::CALL_CONTEXT_KEY),
            root.join("held-key"),
        )
        .unwrap();
        let target = prepare_evidence_target(&runner, &runner.input.plan.products[0]).unwrap();
        assert_eq!(target["secretProviders"]["file"]["root"], json!(secrets));
        assert!(fs::read(token).unwrap() == b"fixture");
        let jwks = secrets.join(SESSION_JWKS);
        assert!(fs::read(&jwks).unwrap() == fs::read(root.join(SESSION_JWKS)).unwrap());
        assert_eq!(
            fs::metadata(jwks).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(secrets).unwrap().count(), 2);
        assert!(!root.join("evidence-candidate").try_exists().unwrap());
    }

    #[test]
    fn the_evidence_target_admits_the_run_s_external_exchange_clients() {
        let run = tempfile::tempdir().unwrap();
        let root = run.path();
        let terminate = AtomicBool::new(false);
        let mut runner = evidence_runner(root, &terminate);
        let input = Arc::clone(&runner.input);
        let entry = &input.plan.products[0];
        let without = prepare_evidence_target(&runner, entry).unwrap();
        let issuer = |target: &Value| {
            target["authentication"]["oidc"]["issuers"]
                .as_object()
                .unwrap()
                .values()
                .next()
                .unwrap()
                .clone()
        };
        assert_eq!(issuer(&without).get("assertionIssuers"), None);

        let stand_in = "http://127.0.0.1:34568";
        let exchanges = BTreeMap::from([(
            "evidence-exchange".to_owned(),
            BTreeSet::from([stand_in.to_owned()]),
        )]);
        runner.external_preview_session = Some(ExternalPreviewSession {
            providers: Vec::new(),
            lease: None,
            shared_identity: None,
            provider_bindings: BTreeMap::new(),
            product_exchanges: BTreeMap::from([(entry.key().to_owned(), exchanges)]),
            secret_references: BTreeMap::new(),
            routes: Vec::new(),
            service_only_module_ids: BTreeSet::new(),
            facts: Vec::new(),
            caller_actors: Vec::new(),
            sign_in_subjects: Default::default(),
        });
        // An authored client list gains the exchange client and keeps its own.
        let path = root.join(EVIDENCE_TARGET);
        let mut target = evidence::read_yaml(&path).unwrap();
        let entries = target["authentication"]["oidc"]["issuers"]
            .as_object_mut()
            .unwrap();
        entries.values_mut().next().unwrap()["allowedClients"] = json!(["console"]);
        write_private(&path, &generated_yaml(&target).unwrap()).unwrap();

        let prepared = issuer(&prepare_evidence_target(&runner, entry).unwrap());
        assert_eq!(
            prepared["assertionIssuers"],
            json!({"evidence-exchange": [stand_in]})
        );
        assert_eq!(
            prepared["allowedClients"],
            json!(["console", "evidence-exchange"])
        );
    }

    #[test]
    fn an_existing_session_key_set_file_in_the_evidence_project_is_refused_and_kept() {
        use std::os::unix::fs::symlink;

        for linked in [false, true] {
            let run = tempfile::tempdir().unwrap();
            let root = run.path();
            let terminate = AtomicBool::new(false);
            let runner = evidence_runner(root, &terminate);
            let path = root.join(EVIDENCE_SECRETS).join(SESSION_JWKS);
            if linked {
                symlink(root.join(SESSION_JWKS), &path).unwrap();
            } else {
                write_private(&path, b"project file").unwrap();
            }
            let Err(error) = prepare_evidence_target(&runner, &runner.input.plan.products[0])
            else {
                panic!("Evidence accepted an existing project file");
            };
            assert_eq!(
                error.to_string(),
                "Evidence project licences already has .generated/secrets/session-call-context-jwks. \
                 rstack dev writes Session's public key set under that name. \
                 Rename or delete that file in the project."
            );
            if linked {
                assert_eq!(fs::read_link(path).unwrap(), root.join(SESSION_JWKS));
            } else {
                assert!(fs::read(path).unwrap() == b"project file");
            }
        }
    }

    #[test]
    fn preparing_the_evidence_target_twice_in_one_run_keeps_the_key_set_and_does_not_refuse() {
        use std::os::unix::fs::MetadataExt;

        let run = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let runner = evidence_runner(run.path(), &terminate);
        let prepare = || prepare_evidence_target(&runner, &runner.input.plan.products[0]).unwrap();
        prepare();
        let path = run.path().join(EVIDENCE_SECRETS).join(SESSION_JWKS);
        let before = fs::metadata(&path).unwrap();
        prepare();
        assert_eq!(fs::metadata(&path).unwrap().ino(), before.ino());
        assert!(fs::read(path).unwrap() == fs::read(run.path().join(SESSION_JWKS)).unwrap());
    }

    #[test]
    fn an_authored_evidence_target_call_context_is_replaced_by_the_run_verifier() {
        let run = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let runner = evidence_runner(run.path(), &terminate);
        let path = run.path().join(EVIDENCE_TARGET);
        let mut target = evidence::read_yaml(&path).unwrap();
        target["authentication"]["callContext"] = json!({
            "trustDomain": "https://session.example.test",
            "jwksSource": {"type": "static", "documentRef": "secret:file/authored-jwks"}
        });
        write_private(&path, &generated_yaml(&target).unwrap()).unwrap();
        let prepared = prepare_evidence_target(&runner, &runner.input.plan.products[0]).unwrap();
        assert_eq!(
            prepared["authentication"]["callContext"],
            runner.call_context().unwrap().verifier()
        );
    }

    #[test]
    fn every_product_that_reads_a_call_context_gets_the_run_trust_domain_and_key_set() {
        use registry_platform_config::{
            CallContextVerifierConfig, SecretProvider, SecretProvidersConfig, SecretResolver,
        };
        use registry_platform_crypto::PrivateJwk;
        use registry_platform_oidc::call_context::{CallContextSigner, CallContextVerifier};

        let run = tempfile::tempdir().unwrap();
        let root = run.path();
        let terminate = AtomicBool::new(false);
        let mut input = breg_input(false);
        let (package, database) = additional_runtime_fixture(root);
        input.project = root.canonicalize().unwrap();
        fs::write(root.join("casework.yaml"), "{}").unwrap();
        // An external bearer key source keeps Coordinator's issuer server out of startup.
        input.plan.issuer = format!("http://{CHECK_BIND}");
        input.plan.external_jwks_uri = Some(format!("{}/keys", input.plan.issuer));
        input.plan.products = serde_json::from_value(json!([
            {"product": "breg", "project": "registry", "audience": "urn:test:register"},
            {"product": "evidence", "project": ".", "audience": "urn:test:evidence"},
            {"product": "documents", "project": "documents", "audience": "urn:test:documents"},
            {"product": "scheduling", "project": "scheduling", "audience": "urn:test:appointments"},
            {"product": "casework", "project": ".", "audience": "urn:test:casework"},
            {"product": "messaging", "project": ".", "audience": "urn:test:messaging"},
            {"product": "coordinator", "project": ".", "audience": "urn:test:coordinator"},
            {"product": "adapter", "project": ".", "audience": "urn:test:adapter"},
            {"product": "render", "project": ".", "audience": "urn:test:render"}
        ]))
        .unwrap();
        let mut runner = ProductRunner::new(Arc::new(input), root, &terminate).unwrap();
        let issuer = Arc::new(Issuer::create(root).unwrap());
        // Stop at the first product's database boundary, before any service starts.
        let error = runner.start(None, &mut None, issuer).unwrap_err();
        assert_eq!(error.to_string(), NEEDS_DATABASE);
        let context = runner.call_context().unwrap();
        let address: SocketAddr = context
            .origin
            .strip_prefix("http://")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(
            TcpListener::bind(address).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        let secrets = SecretResolver::new([SecretProvider::File], root).unwrap();
        let key = secrets
            .resolve(&secret_ref(session_run::CALL_CONTEXT_KEY))
            .unwrap();
        let key = PrivateJwk::parse(std::str::from_utf8(key.expose_secret()).unwrap()).unwrap();
        let signer = CallContextSigner::from_private_jwk(&context.origin, key).unwrap();
        let shared = context.verifier();
        let public_keys = json!({"keys": [signer.public_jwk()]});
        for entry in &runner.input.plan.products {
            let product = entry.product;
            let config = match product {
                Product::Evidence => {
                    // Evidence packages its runtime from the generated target.
                    evidence_target_fixture(root);
                    prepare_evidence_target(&runner, entry).unwrap()
                }
                Product::Breg | Product::Casework | Product::Messaging => {
                    let path = runner
                        .project_config(
                            entry,
                            product.name(),
                            CHECK_BIND,
                            &package,
                            database.clone(),
                        )
                        .unwrap();
                    crate::read_generated_yaml(&path, crate::MAXIMUM_RUN_REPORT_BYTES).unwrap()
                }
                _ => runner
                    .additional_project_config(entry, root, CHECK_BIND, &package, Some(&database))
                    .unwrap(),
            };
            let runtime = if product == Product::Coordinator {
                &config["deployment"]
            } else {
                &config
            };
            let block = &runtime["authentication"]["callContext"];
            assert!(block == &shared, "different verifier for {product:?}");
            let provider_root = if product == Product::Evidence {
                root.join(EVIDENCE_SECRETS)
            } else {
                root.to_owned()
            };
            assert!(config["secretProviders"]["file"]["root"] == json!(provider_root));
            let providers: SecretProvidersConfig =
                serde_json::from_value(config["secretProviders"].clone()).unwrap();
            let secrets = providers.resolver(None).unwrap();
            let settings: CallContextVerifierConfig =
                serde_json::from_value(block.clone()).unwrap();
            let verifier = CallContextVerifier::from_config(&settings, &secrets).unwrap();
            assert!(verifier.trust_domain() == signer.trust_domain());
            // The run keeps even its public key set in an owner-only file.
            let jwks = secrets.resolve_reference(settings.document_ref()).unwrap();
            assert!(
                registry_platform_oidc::public_jwks_document(jwks.expose_secret()).unwrap()
                    == public_keys,
                "different public keys for {product:?}"
            );
        }
        // The port is free again after the run, and no other test can take it.
        let claim = context._reservation.as_ref().unwrap().claim();
        drop(runner);
        rebind(|| Ok(claim.listen()?));
    }

    #[test]
    fn starting_products_keeps_the_preview_call_context() {
        for public_origin in [None, Some("https://preview.example.test")] {
            let run = tempfile::tempdir().unwrap();
            let root = run.path();
            let terminate = AtomicBool::new(false);
            let mut input = breg_input(false);
            input.public_origin = public_origin.map(str::to_owned);
            let mut runner = ProductRunner::new(Arc::new(input), root, &terminate).unwrap();
            let origin = runner.prepare_preview_gateway().unwrap();
            let expected = public_origin.unwrap_or(&origin);
            let settings: registry_platform_config::CallContextVerifierConfig =
                serde_json::from_value(runner.call_context().unwrap().verifier()).unwrap();
            let path = root.join(settings.document_ref().name());
            let jwks = fs::read(&path).unwrap();
            let issuer = Arc::new(Issuer::create(root).unwrap());
            let error = runner.start(None, &mut None, issuer).unwrap_err();
            assert_eq!(error.to_string(), NEEDS_DATABASE);
            let (breg, _) = breg_config(&runner, root, "breg");
            let verifier = &breg["authentication"]["callContext"];
            assert!(verifier["trustDomain"] == expected);
            assert!(verifier["jwksSource"]["documentRef"] == settings.document_ref().as_str());
            assert!(fs::read(path).unwrap() == jwks);
        }
    }

    #[test]
    fn a_product_whose_format_has_no_call_context_member_still_reads_its_runtime_file() {
        let run = tempfile::tempdir().unwrap();
        let root = run.path();
        let terminate = AtomicBool::new(false);
        let mut input = breg_input(false);
        input.plan.products[0].product = Product::Discovery;
        input.plan.people.clear();
        let runner = runner_with_context(Arc::new(input), root, &terminate);
        let config = runner
            .additional_config(Product::Discovery, root, CHECK_BIND, root, None)
            .unwrap();
        let path = root.join("discovery-runtime.yaml");
        write_private(&path, &generated_yaml(&config).unwrap()).unwrap();
        let written = crate::read_generated_yaml(&path, crate::MAXIMUM_RUN_REPORT_BYTES).unwrap();
        let schema: Value = serde_json::from_slice(include_bytes!(
            "../../../products/discovery/schemas/runtime.schema.json"
        ))
        .unwrap();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        assert!(validator.is_valid(&written));
        assert!(written.get("authentication").is_none());
    }

    // Runtime fixtures bypass startup and its reservation of the unserved origin.
    fn runner_with_context<'a>(
        input: Arc<RunInput>,
        root: &'a Path,
        terminate: &'a AtomicBool,
    ) -> ProductRunner<'a> {
        let mut runner = ProductRunner::new(input, root, terminate).unwrap();
        runner.call_context = Some(session_run::PreviewCallContext::unserved(root).unwrap());
        runner
    }

    fn mandate_input() -> RunInput {
        let mut input = breg_input(false);
        input.plan = serde_json::from_value(json!({
            "issuer": "http://127.0.0.1:31000",
            "products": [
                {"product": "breg", "project": "registry", "audience": "urn:test:register"},
                {"product": "documents", "project": "documents", "audience": "urn:test:documents"}
            ],
            "people": {
                "checker": {"subject": "service", "client": "check-client", "grants": {"breg": {
                    "profile": "checker", "scopes": ["mandates:verify"],
                    "claims": {"registry_actor_kind": "service"},
                    "breg_role": {"kind": "service", "scope_free_profiles": [], "mandate_register": "civil-register"}
                }}},
                "reader": {"subject": "reader", "client": "reader-client",
                    "grants": {"documents": {"profile": "reader", "scopes": ["documents:read"]}}}
            },
            "journeyFile": "dev-journeys.yaml"
        }))
        .unwrap();
        input
    }

    fn mandate_runner<'a>(
        root: &'a Path,
        terminate: &'a AtomicBool,
        input: RunInput,
    ) -> (ProductRunner<'a>, Value) {
        let origins = input
            .plan
            .products
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                (
                    entry.key().to_owned(),
                    format!("http://127.0.0.1:{}", 31001 + index),
                )
            })
            .collect();
        let input = Arc::new(input);
        let issuer = Arc::new(Issuer::create(root).unwrap());
        let mut runner = runner_with_context(input.clone(), root, terminate);
        runner.bindings = Some(RuntimeBindings::prepare(root, input, issuer, &origins).unwrap());
        let config = runner
            .additional_config(Product::Documents, root, "127.0.0.1:0", root, None)
            .unwrap();
        (runner, config)
    }

    #[test]
    fn mandate_checks_bind_the_run_register_and_the_one_service_identity() {
        use base64::Engine as _;
        use registry_platform_crypto::PrivateJwk;
        use registry_platform_httputil::{PrivateKeyJwt, PrivateKeyJwtConfig, TokenProvider};

        let root = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        // The selected project is the second BReg in this run.
        let mut input = mandate_input();
        let register = LocalId::new("civil-register").unwrap();
        input.plan.products[0].id = Some(register.clone());
        input.plan.products.insert(
            0,
            serde_json::from_value(json!({
                "id": "births", "product": "breg", "project": "births", "audience": "urn:test:births"
            }))
            .unwrap(),
        );
        let checker = input.plan.people.get_mut("checker").unwrap();
        let grant = checker.grants.remove(&Product::Breg).unwrap();
        checker.project_grants.insert(register.clone(), grant);
        input
            .breg_projects
            .insert(register, input.breg_authority.take().unwrap());
        let (runner, config) = mandate_runner(root.path(), &terminate, input);
        let checks = &config["mandateChecks"];
        registry_platform_oidc::mandate::MandateCheckRegistry::validate_configuration(
            &serde_json::from_value(checks.clone()).unwrap(),
        )
        .unwrap();
        assert!(checks.get("civil-register").is_some());
        assert_eq!(checks.as_object().unwrap().len(), 1);
        let binding = &checks["civil-register"];
        assert_eq!(binding["audience"], "urn:test:register");
        assert_eq!(binding["baseUrl"], "http://127.0.0.1:31002");
        assert_eq!(binding["clientAssertionAudience"], runner.input.plan.issuer);
        assert_eq!(binding["clientId"], "check-client");
        assert_eq!(binding["scope"], "mandates:verify");
        let filename = binding["privateKeyRef"]
            .as_str()
            .unwrap()
            .strip_prefix("secret:file/")
            .unwrap();
        let bytes = zeroize::Zeroizing::new(
            crate::read_private(&root.path().join(filename))
                .unwrap()
                .unwrap(),
        );
        let key = PrivateJwk::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
        let provider = PrivateKeyJwt::new(
            PrivateKeyJwtConfig::new(
                binding["tokenEndpoint"].as_str().unwrap().parse().unwrap(),
                binding["clientId"].as_str().unwrap(),
                key,
            )
            .with_audience(binding["clientAssertionAudience"].as_str().unwrap())
            .with_resource(binding["audience"].as_str().unwrap())
            .with_scopes([binding["scope"].as_str().unwrap()]),
        )
        .unwrap();
        let token = runner.runtime.block_on(provider.bearer_token()).unwrap();
        let header = token.authorization_header_value();
        let claims: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(header.to_str().unwrap().split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["aud"], binding["audience"]);
        assert_eq!(claims["client_id"], binding["clientId"]);
        assert_eq!(claims["scope"], binding["scope"]);
        assert_eq!(claims["sub"], "service");
        let mut report = json!({});
        runner.report_client_credentials(&mut report, clock().unwrap() + 60);
        assert!(report == json!({}));
    }

    #[test]
    fn the_start_report_carries_no_call_context_or_mandate_check_key() {
        let root = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let mut input = mandate_input();
        input
            .plan
            .people
            .get_mut("reader")
            .unwrap()
            .client_credentials = true;
        let (runner, config) = mandate_runner(root.path(), &terminate, input);
        let binding = &config["mandateChecks"]["civil-register"];
        assert!(binding["privateKeyRef"].is_string());
        assert_eq!(binding["baseUrl"], "http://127.0.0.1:31001");
        let mut report = json!({});
        runner.report_client_credentials(&mut report, clock().unwrap() + 60);
        assert!(runner.created_kept_keys().is_empty());
        assert!(
            report
                == json!({
                    "issuer": runner.input.plan.issuer,
                    "token_endpoint": binding["tokenEndpoint"],
                    "clients": {"reader-client": {
                        "key_file": root.path().join("client-credentials/reader"),
                        "resources": ["urn:test:documents"]
                    }}
                })
        );
    }

    #[test]
    fn documents_runtime_configuration_binds_external_exchange_clients_and_assertion_issuers() {
        let scratch = tempfile::tempdir().unwrap();
        let package = scratch.path().join("package");
        fs::create_dir(&package).unwrap();
        let database = DatabaseUrls {
            runtime: "postgresql://runtime@localhost/database".to_owned(),
            migration: "postgresql://migration@localhost/database".to_owned(),
            transport: DatabaseTransport::VerifiedTls,
        };
        let terminate = AtomicBool::new(false);
        fn start_case<'a>(
            root: &'a Path,
            terminate: &'a AtomicBool,
            session_yaml: &str,
            extra_products: Value,
            extra_route_products: Value,
            function_products: Value,
            citizen_grants: Value,
        ) -> (ProductRunner<'a>, BrowserServer) {
            super::super::private_directory(root).unwrap();
            let session_path = root.join("session.yaml");
            fs::write(&session_path, session_yaml).unwrap();
            let session_digest = registry_platform_config::sha256_uri(session_yaml.as_bytes());
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let issuer_origin = format!("http://{}", listener.local_addr().unwrap());

            let mut products = vec![json!({
                "product": "breg", "project": ".", "audience": "urn:example:registry"
            })];
            products.extend(extra_products.as_array().unwrap().iter().cloned());

            let mut input = breg_input(false);
            input.plan = serde_json::from_value(json!({
                "issuer": issuer_origin,
                "products": products,
                "people": {
                    "citizen": {
                        "subject": "synthetic-citizen",
                        "client": "console",
                        "grants": citizen_grants,
                    }
                },
                "journeyFile": "dev-journeys.yaml",
                "preview": {
                    "page": "/",
                    "actors": {
                        "citizen": {
                            "breg": {"get": ["/v1/records/items"]}
                        }
                    }
                }
            }))
            .unwrap();
            input.preview = Some(super::super::preview::Build {
                helper: root.join("helper.mjs"),
                plan: serde_json::from_value(json!({
                    "file": root.join("service.yaml"),
                    "workspaceRoot": root,
                    "ui": {"project": root.join("web"), "output": "dist"},
                    "functions": {"list-docs": root.join("functions/list-docs/index.ts")},
                    "functionProducts": function_products,
                    "preview": {"functions": ["list-docs"]},
                    "machineFunctions": [],
                    "product": {
                        "id": "registry",
                        "member": "registry",
                        "project": root,
                        "audience": "urn:example:registry"
                    },
                    "declarationDigest": format!("sha256:{}", "a".repeat(64)),
                    "authoredSession": {
                        "file": session_path,
                        "digest": session_digest
                    },
                    "routeProducts": extra_route_products,
                    "manifestFunctions": [{
                        "id": "list-docs",
                        "entry": "functions/list-docs.mjs",
                        "secrets": [],
                        "timeoutSeconds": 10,
                        "bodyBytes": 65536,
                        "concurrency": {"perCaller": 4, "total": 16}
                    }]
                }))
                .unwrap(),
            });
            let issuer = Arc::new(Issuer::create(root).unwrap());
            let mut runner = ProductRunner::new(Arc::new(input), root, terminate).unwrap();
            let browser = runner.prepare_preview_browser(listener, issuer).unwrap();
            (runner, browser)
        }

        // Case 1: external-docs targets documents; external-breg targets only breg.
        let session_targeting_documents = concat!(
            "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\n",
            "kind: PlatformSessionRuntimeConfig\n",
            "personAudience: urn:example:registry\n",
            "modules:\n",
            "  - id: registry-records\n",
            "    product: breg\n",
            "    prefix: /records/\n",
            "    audience: person\n",
            "    signIns: [external-breg]\n",
            "  - id: citizen-docs\n",
            "    product: documents\n",
            "    prefix: /docs/\n",
            "    audience: urn:example:documents\n",
            "    signIns: [external-docs]\n",
            "pages:\n",
            "  - prefix: /\n",
            "    signIn: external-docs\n",
            "signIns:\n",
            "  external-breg:\n",
            "    clientId: breg-pages\n",
            "    clientSigningKeyRef: secret:file/breg-idp-key\n",
            "    scopes: []\n",
            "    identityProvider:\n",
            "      id: https://breg-idp.example.invalid\n",
            "      authorization: https://breg-idp.example.invalid/authorize\n",
            "      token: https://breg-idp.example.invalid/token\n",
            "      jwks: https://breg-idp.example.invalid/jwks\n",
            "    productTokens:\n",
            "      clientId: breg-exchange\n",
            "      signingKeyRef: secret:file/breg-exchange-key\n",
            "      scopes: [registry:read]\n",
            "  external-docs:\n",
            "    clientId: docs-pages\n",
            "    clientSigningKeyRef: secret:file/docs-idp-key\n",
            "    scopes: []\n",
            "    identityProvider:\n",
            "      id: https://docs-idp.example.invalid\n",
            "      authorization: https://docs-idp.example.invalid/authorize\n",
            "      token: https://docs-idp.example.invalid/token\n",
            "      jwks: https://docs-idp.example.invalid/jwks\n",
            "    productTokens:\n",
            "      clientId: documents-exchange\n",
            "      signingKeyRef: secret:file/docs-exchange-key\n",
            "      scopes: [documents:own]\n",
        );
        let root_targets_docs = scratch.path().join("targets-documents");
        let (runner, _browser) = start_case(
            &root_targets_docs,
            &terminate,
            session_targeting_documents,
            json!([{"product": "documents", "project": ".", "audience": "urn:example:documents"}]),
            json!([{"id": "documents", "kind": "documents", "audience": "urn:example:documents"}]),
            json!({"list-docs": ["documents"]}),
            json!({
                "breg": {"profile": "reader", "scopes": ["registry:read"], "claims": {"registry_actor_kind": "human"}},
                "documents": {"profile": "citizen", "scopes": ["documents:own"], "claims": {"registry_actor_kind": "human"}}
            }),
        );
        let stand_in_issuer = runner
            .external_preview_session
            .as_ref()
            .expect("external preview session")
            .provider_bindings["external-docs"]
            .issuer
            .clone();
        let config = runner
            .additional_config(
                Product::Documents,
                scratch.path(),
                "127.0.0.1:34567",
                &package,
                Some(&database),
            )
            .unwrap();
        assert_eq!(config["kind"], "DocumentsRuntimeConfig");
        let auth = &config["authentication"]["oidc"]["issuers"]["main"];
        assert_eq!(
            auth["allowedClients"],
            json!(["console", "documents-exchange"])
        );
        assert_eq!(
            auth["assertionIssuers"],
            json!({"documents-exchange": [stand_in_issuer]}),
        );

        // Case 2: external exchange targets only breg; documents runtime config is unchanged.
        let session_targeting_breg_only = concat!(
            "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\n",
            "kind: PlatformSessionRuntimeConfig\n",
            "personAudience: urn:example:registry\n",
            "modules:\n",
            "  - id: registry-records\n",
            "    product: breg\n",
            "    prefix: /records/\n",
            "    audience: person\n",
            "    signIns: [external-breg]\n",
            "pages:\n",
            "  - prefix: /\n",
            "    signIn: external-breg\n",
            "signIns:\n",
            "  external-breg:\n",
            "    clientId: breg-pages\n",
            "    clientSigningKeyRef: secret:file/breg-idp-key\n",
            "    scopes: []\n",
            "    identityProvider:\n",
            "      id: https://breg-idp.example.invalid\n",
            "      authorization: https://breg-idp.example.invalid/authorize\n",
            "      token: https://breg-idp.example.invalid/token\n",
            "      jwks: https://breg-idp.example.invalid/jwks\n",
            "    productTokens:\n",
            "      clientId: breg-exchange\n",
            "      signingKeyRef: secret:file/breg-exchange-key\n",
            "      scopes: [registry:read]\n",
        );
        let root_breg_only = scratch.path().join("targets-breg-only");
        let (runner_breg_only, _browser_breg_only) = start_case(
            &root_breg_only,
            &terminate,
            session_targeting_breg_only,
            json!([{"product": "documents", "project": ".", "audience": "urn:example:documents"}]),
            json!([{"id": "documents", "kind": "documents", "audience": "urn:example:documents"}]),
            json!({"list-docs": ["documents"]}),
            json!({
                "breg": {"profile": "reader", "scopes": ["registry:read"], "claims": {"registry_actor_kind": "human"}},
                "documents": {"profile": "citizen", "scopes": ["documents:own"], "claims": {"registry_actor_kind": "human"}}
            }),
        );
        let unchanged = runner_breg_only
            .additional_config(
                Product::Documents,
                scratch.path(),
                "127.0.0.1:34567",
                &package,
                Some(&database),
            )
            .unwrap();
        let unchanged_auth = &unchanged["authentication"]["oidc"]["issuers"]["main"];
        assert_eq!(unchanged_auth["allowedClients"], json!(["console"]));
        assert!(
            unchanged_auth.get("assertionIssuers").is_none(),
            "unexpected assertionIssuers when no exchange targets documents: {unchanged_auth}"
        );
    }

    fn breg_input(encrypts_fields: bool) -> RunInput {
        RunInput {
            authored_digests: None,
            run_id: "0123456789abcdef0123456789abcdef".to_owned(),
            project: PathBuf::from("/tmp/project"),
            application_root: None,
            application_node: None,
            preview: None,
            preview_review_source: None,
            session_binary: None,
            public_origin: None,
            automatic_review: false,
            plan: serde_json::from_value(json!({
                "issuer": "https://issuer.example.invalid",
                "products": [{"product": "breg", "project": ".", "audience": "registry"}],
                "people": {"reader": {
                    "subject": "reader", "client": "reader-client",
                    "grants": {"breg": {"profile": "reader", "scopes": []}}
                }},
                "journeyFile": "dev-journeys.yaml"
            }))
            .unwrap(),
            scenarios: Vec::new(),
            scenario_digest: String::new(),
            ttl_seconds: 300,
            schema_people: Vec::new(),
            breg_projects: Default::default(),
            breg_authority: Some(BregAuthority {
                principal: "sub".to_owned(),
                purpose: false,
                requires_postgis: false,
                encrypts_fields,
                named_clients: BTreeSet::new(),
                access_profiles: BTreeSet::new(),
            }),
            casework_principals: BTreeMap::new(),
            binaries: BTreeMap::new(),
            managed_database: false,
            project_key: None,
            clean: false,
            no_watch: false,
            strict: false,
            issuer_only: false,
        }
    }

    fn scopeless_breg_input() -> RunInput {
        let mut input = breg_input(false);
        input.plan.issuer = "http://127.0.0.1:31000".to_owned();
        input.plan.application = Some(
            serde_json::from_value(json!({
                "client": "browser-client", "callbackPath": "/callback", "healthPath": "/health",
                "entry": "dist/main.js", "prepare": "dist/prepare.js", "checker": "dist/check.js",
                "deployment": "deployment.json", "configSchema": "example/host-run/v1",
                "configEnvironment": "HOST_CONFIG", "prepareVersion": "example-prepare 1.0"
            }))
            .unwrap(),
        );
        input.plan.people = serde_json::from_value(json!({
            "reader": {"subject": "reader", "client": "reader-client", "grants": {"breg": {
                "profile": "reader", "scopes": [], "claims": {"registry_actor_kind": "human"},
                "breg_role": {"kind": "human", "scope_free_profiles": ["reader"]}
            }}}
        }))
        .unwrap();
        input
    }

    #[test]
    fn scopeless_breg_runtime_declares_the_person_and_browser_clients() {
        let scratch = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let runner =
            runner_with_context(Arc::new(scopeless_breg_input()), scratch.path(), &terminate);
        let (config, _) = breg_config(&runner, scratch.path(), "breg");
        assert_eq!(
            config["authentication"]["oidc"]["issuers"]["main"]["clientActorKinds"],
            json!({"reader-client": "human", "browser-client": "human"})
        );
    }

    #[test]
    fn scopeless_breg_runtime_declares_the_generated_function_client() {
        let scratch = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let mut input = scopeless_breg_input();
        input.plan.function_identities = serde_json::from_value(json!({
            "read-record": {"subject": "read-record", "client": "function-reader", "grants": {"breg": {
                "profile": "function-read", "scopes": [],
                "breg_role": {"kind": "service", "scope_free_profiles": ["function-read"]}
            }}},
            "claim": {"subject": "claim", "client": "function-claim", "grants": {"breg": {
                "profile": "function-claim", "scopes": ["records:claim"],
                "breg_role": {"kind": "service", "scope_free_profiles": []}
            }}}
        }))
        .unwrap();
        let runner = runner_with_context(Arc::new(input), scratch.path(), &terminate);
        let (config, _) = breg_config(&runner, scratch.path(), "breg");
        assert_eq!(
            config["authentication"]["oidc"]["issuers"]["main"]["clientActorKinds"],
            json!({"reader-client": "human", "browser-client": "human", "function-reader": "service"})
        );
    }

    #[test]
    fn scopeless_breg_declares_only_the_own_client_for_machine_people() {
        let mut input = scopeless_breg_input();
        let machine = serde_json::from_value(json!({
            "subject": "machine", "client": "machine-client", "client_credentials": true,
            "grants": {"breg": {
                "profile": "machine", "scopes": [], "claims": {},
                "breg_role": {"kind": "service", "scope_free_profiles": ["machine"]}
            }}
        }))
        .unwrap();
        input.plan.people.insert("machine".to_owned(), machine);
        let bound = serde_json::from_value(json!({
            "subject": "bound", "client": "bound-client",
            "grants": {"breg": {
                "profile": "lookup", "scopes": ["read"], "claims": {},
                "breg_role": {"kind": "service", "scope_free_profiles": []}
            }}
        }))
        .unwrap();
        input.plan.people.insert("bound".to_owned(), bound);
        input.plan.bindings = serde_json::from_value(json!({"caseworkContextProvider": {
            "id": "local-context", "identity": "bound", "action": "review-action"
        }}))
        .unwrap();
        // Exercise projection from resolved grants. Authored marked grants
        // still need scopes to be eligible for the assertion endpoint.
        assert_eq!(
            serde_json::to_value(input.plan.breg_client_declarations().unwrap()).unwrap(),
            json!({"breg": {
                "reader-client": {"kind": "human", "profiles": ["reader"]},
                "browser-client": {"kind": "human", "profiles": ["reader"]},
                "machine-client": {"kind": "service", "profiles": ["machine"]}
            }})
        );
    }

    #[test]
    fn scopeless_breg_run_refuses_incompatible_browser_client_kinds() {
        let scratch = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let mut input = scopeless_breg_input();
        let other = serde_json::from_value(json!({
            "subject": "other", "client": "other-client", "grants": {"breg": {
                "profile": "other", "scopes": [], "claims": {},
                "breg_role": {"kind": "service", "scope_free_profiles": []}
            }}
        }))
        .unwrap();
        input.plan.people.insert("other".to_owned(), other);
        let error = ProductRunner::new(Arc::new(input), scratch.path(), &terminate)
            .err()
            .expect("the browser client cannot carry both kinds");
        assert!(
            format!("{error:#}").contains(BREG_CLIENT_KIND_CONFLICT),
            "{error:#}"
        );
    }

    #[test]
    fn preview_identity_is_detected_in_both_forms_of_client_declaration() {
        let identity = super::super::issuer::preview_identity_client("test-run");
        assert!(names_client(
            &json!({"allowedClients": [identity]}),
            &identity
        ));
        assert!(names_client(
            &json!({"clientActorKinds": {(&identity): "human"}}),
            &identity
        ));
        assert!(names_client(
            &json!({"accessProfiles": {"viewer": {"requesterClients": [identity]}}}),
            &identity
        ));
        assert!(!names_client(
            &json!({"allowedClients": ["rstack-preview", "viewer"]}),
            &identity
        ));
    }

    const SESSION_STORE_FILES: [&str; 3] = [
        "session-runtime-url",
        "session-migration-url",
        "session-sealing-key",
    ];

    #[test]
    fn only_a_run_that_launches_session_stages_its_store() {
        let scratch = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let runner =
            ProductRunner::new(Arc::new(breg_input(false)), scratch.path(), &terminate).unwrap();
        runner.stage_session_store(None).unwrap();
        for name in SESSION_STORE_FILES {
            assert!(!scratch.path().join(name).exists(), "{name} was staged");
        }

        let mut input = breg_input(false);
        input.session_binary = Some(scratch.path().join("registry-session"));
        let runner = ProductRunner::new(Arc::new(input), scratch.path(), &terminate).unwrap();
        let error = runner.stage_session_store(None).unwrap_err();
        assert_eq!(error.to_string(), NEEDS_DATABASE);
        for name in SESSION_STORE_FILES {
            assert!(!scratch.path().join(name).exists(), "{name} was staged");
        }
    }

    /// `RSTACK_DEV_TEST_PLAINTEXT_DATABASE_URL` names a disposable loopback
    /// PostgreSQL administrator URL with `?sslmode=disable`.
    #[cfg(feature = "postgres-test")]
    #[test]
    fn a_run_that_launches_session_stages_private_per_run_store_files() {
        let admin_url = std::env::var("RSTACK_DEV_TEST_PLAINTEXT_DATABASE_URL")
            .expect("RSTACK_DEV_TEST_PLAINTEXT_DATABASE_URL names a plain loopback PostgreSQL URL");
        let scratch = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let mut input = breg_input(false);
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).unwrap();
        input.run_id = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        input.session_binary = Some(scratch.path().join("registry-session"));
        let run_id = input.run_id.clone();
        let runner = ProductRunner::new(Arc::new(input), scratch.path(), &terminate).unwrap();
        let mut database = Database::connect(&admin_url, None, &run_id).unwrap();
        // A kept volume names its retained databases by the project key.
        database.set_project_key(Some("f".repeat(32)));

        let staged = runner.stage_session_store(Some(&mut database));
        let pending = database.pending_names();
        let cleanup = database.cleanup();
        // Session reaches it as every product of the run does.
        assert_eq!(staged.unwrap(), Some(DatabaseTransport::LoopbackPlaintext));
        cleanup.unwrap();

        let prefix = format!("rstack_{run_id}_session");
        assert_eq!(
            pending,
            [
                format!("{prefix}_migration"),
                format!("{prefix}_runtime"),
                prefix.clone()
            ]
        );
        for name in SESSION_STORE_FILES {
            let mode = fs::metadata(scratch.path().join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
        for (name, role) in [
            ("session-runtime-url", format!("{prefix}_runtime")),
            ("session-migration-url", format!("{prefix}_migration")),
        ] {
            let url = fs::read_to_string(scratch.path().join(name)).unwrap();
            assert_eq!(url::Url::parse(&url).unwrap().username(), role);
        }
        assert_eq!(
            fs::read(scratch.path().join("session-sealing-key"))
                .unwrap()
                .len(),
            32
        );
    }

    #[test]
    fn session_preview_startup_refuses_its_reserved_breg_requester() {
        let scratch = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let mut input = scopeless_breg_input();
        let reserved = super::super::issuer::preview_identity_client(&input.run_id);
        input
            .breg_authority
            .as_mut()
            .unwrap()
            .named_clients
            .insert(reserved);
        input.session_binary = Some(scratch.path().join("registry-session"));
        let error = ProductRunner::new(Arc::new(input), scratch.path(), &terminate)
            .err()
            .expect("a configured requester must never overlap with the preview identity");
        assert!(error
            .to_string()
            .contains("breg declares the reserved preview identity client"));
    }

    #[test]
    fn scopeless_breg_runtime_declares_only_clients_with_scope_free_authority() {
        let scratch = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let mut input = scopeless_breg_input();
        for (alias, scopes) in [("scoped", json!(["read"])), ("fixture", json!([]))] {
            let person = serde_json::from_value(json!({
                "subject": alias, "client": format!("{alias}-client"), "grants": {"breg": {
                    "profile": "staff", "scopes": scopes, "claims": {"registry_actor_kind": "human"},
                    "breg_role": {"kind": "human", "scope_free_profiles": []}
                }}
            })).unwrap();
            input.plan.people.insert(alias.to_owned(), person);
        }
        let runner = runner_with_context(Arc::new(input), scratch.path(), &terminate);
        let (config, _) = breg_config(&runner, scratch.path(), "breg");
        assert_eq!(
            config["authentication"]["oidc"]["issuers"]["main"]["clientActorKinds"],
            json!({"reader-client": "human", "browser-client": "human"})
        );
    }

    #[test]
    fn breg_config_binds_two_url_hook_destinations_from_the_inventory() {
        let root = tempfile::tempdir().unwrap();
        let tool = root.path().join("bregctl");
        crate::write_executable_fixture(&tool, r#"#!/bin/sh
[ "$1 $2 $3 $4" = "--format json explain events" ] || exit 9
cat <<'INVENTORY'
{"ok":true,"explanation":{"deliveries":[
    {"destinationId":"first","classificationCeiling":"public","attemptTimeoutMs":2000,"maximumAttempts":4},
    {"destinationId":"first","classificationCeiling":"restricted","attemptTimeoutMs":3000,"maximumAttempts":2},
    {"destinationId":"second","classificationCeiling":"internal","attemptTimeoutMs":1500,"maximumAttempts":3}
]}}
INVENTORY
"#).unwrap();
        let mut input = breg_input(false);
        input.binaries.insert(
            Product::Breg,
            crate::Binaries {
                tool: tool.clone(),
                runtime: tool,
            },
        );
        let terminate = AtomicBool::new(false);
        let mut runner = runner_with_context(Arc::new(input), root.path(), &terminate);
        runner.prepare_breg_hooks(root.path()).unwrap();
        let (config, _) = breg_config(&runner, root.path(), "breg");
        let hooks = config["destinations"]["hooks"].as_object().unwrap();
        assert_eq!(hooks.len(), 2);
        let report = runner.breg_hook_report().unwrap();
        let origin = report["origin"].as_str().unwrap();
        assert!(origin.starts_with("http://127.0.0.1:"));
        assert_eq!(report["receivedUrl"], format!("{origin}/received"));
        for (id, ceiling, timeout, attempts) in [
            ("first", "restricted", 2000, 2),
            ("second", "internal", 1500, 3),
        ] {
            let binding = &hooks[id];
            assert_eq!(binding["origin"], origin);
            assert_eq!(binding["path"], format!("/captured/{id}"));
            assert_eq!(binding["networkProfile"], "loopback-http");
            assert_eq!(binding["classificationCeiling"], ceiling);
            assert_eq!(
                binding["hmacSha256KeyRef"],
                format!("secret:file/breg-hook-{id}")
            );
            assert!(root.path().join(format!("breg-hook-{id}")).is_file());
            assert_eq!(
                binding["deliveryCeilings"],
                json!({
                    "attemptTimeoutMilliseconds": timeout,
                    "maximumAttempts": attempts,
                })
            );
        }
    }

    #[test]
    fn signed_observer_hooks_connect_only_declared_destinations_to_the_run_sink() {
        let root = tempfile::tempdir().unwrap();
        let terminate = AtomicBool::new(false);
        let mut runner =
            ProductRunner::new(Arc::new(breg_input(false)), root.path(), &terminate).unwrap();
        for (product, name) in [
            (Product::Documents, "documents.yaml"),
            (Product::Scheduling, "scheduling.yaml"),
        ] {
            let entry = plan::ProductPlan {
                id: None,
                product,
                project: PathBuf::from("."),
                audience: "urn:example:local".to_owned(),
            };
            let policy = root.path().join(name);
            let (empty, declared) = match product {
                Product::Documents => (
                    "hooks: []\n",
                    "hooks:\n  - handler: {type: url, destinationId: events}\n  - handler: {type: url, destinationId: events}\n",
                ),
                Product::Scheduling => (
                    "hooks: {}\n",
                    "hooks:\n  booking: {handler: {type: url, destinationId: events}}\n  cancellation: {handler: {type: url, destinationId: events}}\n",
                ),
                _ => unreachable!(),
            };
            fs::write(&policy, empty).unwrap();
            let mut config = json!({});
            runner
                .bind_signed_hooks(&entry, root.path(), &mut config)
                .unwrap();
            assert_eq!(config, json!({}));
            assert!(!runner.signed_hook_reports().contains_key(product.name()));

            fs::write(&policy, declared).unwrap();
            runner
                .bind_signed_hooks(&entry, root.path(), &mut config)
                .unwrap();
            let hooks = config["destinations"]["hooks"].as_object().unwrap();
            assert_eq!(hooks.len(), 1);
            let report = runner.signed_hook_reports();
            let received = report[product.name()]["receivedUrl"].as_str().unwrap();
            let origin = received.strip_suffix("/received").unwrap();
            assert!(origin.starts_with("http://127.0.0.1:"));
            assert_eq!(hooks["events"]["url"], format!("{origin}/events/events"));
            let file = format!("{}-hook-events", product.name());
            assert_eq!(
                hooks["events"]["hmacSha256KeyRef"],
                format!("secret:file/{file}")
            );
            assert_eq!(fs::metadata(runner.root.join(file)).unwrap().len(), 32);
        }
    }

    const PROPOSAL_EVENT: &str = "https://id.registrystack.org/contracts/breg/proposal-event/v1";

    /// A BReg and a Coordinator project in `root`, whose bregctl reports the
    /// `deliveries` and whose workflow declares the event `triggers`.
    fn event_trigger_input(root: &Path, deliveries: &Value, triggers: &Value) -> RunInput {
        let tool = root.join("bregctl");
        crate::write_executable_fixture(
            &tool,
            &format!(
                "#!/bin/sh\n[ \"$1 $2 $3 $4\" = \"--format json explain events\" ] || exit 9\ncat <<'INVENTORY'\n{}\nINVENTORY\n",
                json!({"ok": true, "explanation": {"deliveries": deliveries}})
            ),
        )
        .unwrap();
        fs::write(root.join("registry.yaml"), "project: {id: licences}\n").unwrap();
        fs::write(
            root.join("workflow.yaml"),
            serde_json::to_vec(
                &json!({"project": {"id": "notices"}, "workflow": {"eventTriggers": triggers}}),
            )
            .unwrap(),
        )
        .unwrap();
        fs::write(root.join("runtime.yaml"), "connections: {}\n").unwrap();
        let package = root.join("package");
        fs::create_dir_all(&package).unwrap();
        fs::write(package.join("SHA256SUMS"), b"test checksum file").unwrap();
        let mut input = breg_input(false);
        input.project = root.to_owned();
        input.plan.products = serde_json::from_value(json!([
            {"product": "breg", "project": ".", "audience": "registry"},
            {"product": "coordinator", "project": ".", "audience": "urn:example:local"}
        ]))
        .unwrap();
        input.binaries.insert(
            Product::Breg,
            crate::Binaries {
                tool: tool.clone(),
                runtime: tool,
            },
        );
        input
    }

    fn event_trigger_origins() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("breg".to_owned(), "http://127.0.0.1:31001".to_owned()),
            (
                "coordinator".to_owned(),
                "http://127.0.0.1:31006".to_owned(),
            ),
        ])
    }

    #[test]
    fn a_record_event_and_a_proposal_transition_each_reach_their_coordinator_trigger() {
        for (hook, trigger, event, schema) in [
            (
                json!({"destinationId": "licence-events", "owner": {"type": "record-type", "recordType": "licence", "trigger": "created"},
                    "eventId": "licence-created-v1", "dataSchema": "urn:breg:event-schema:licence-created-v1"}),
                "licence-created",
                "licence-created-v1",
                "urn:breg:event-schema:licence-created-v1",
            ),
            (
                json!({"destinationId": "applications", "owner": {"type": "proposal-action", "action": "apply"},
                    "eventId": "application-submitted", "dataSchema": PROPOSAL_EVENT, "transitions": ["submitted"]}),
                "application-submitted",
                "proposal.submitted",
                PROPOSAL_EVENT,
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let mut hook = hook;
            hook["classificationCeiling"] = json!("internal");
            hook["attemptTimeoutMs"] = json!(2000);
            hook["maximumAttempts"] = json!(4);
            let destination = hook["destinationId"].as_str().unwrap().to_owned();
            let input = event_trigger_input(
                root.path(),
                &json!([hook]),
                &json!({trigger: {"source": "registry", "eventType": event, "dataSchema": schema}}),
            );
            let terminate = AtomicBool::new(false);
            let mut runner = runner_with_context(Arc::new(input), root.path(), &terminate);
            runner
                .plan_breg_event_triggers(&event_trigger_origins())
                .unwrap();
            runner.prepare_breg_hooks(root.path()).unwrap();
            let (breg, _) = breg_config(&runner, root.path(), "breg");
            // BReg stamps its source from this identity, which the trigger's
            // source names.
            assert_eq!(
                breg["identity"]["instanceId"],
                "dev-0123456789abcdef0123456789abcdef-breg"
            );
            let binding = &breg["destinations"]["hooks"][&destination];
            // BReg sends to the run's hook receiver, never to a trigger's own
            // URL, so a changed trigger leaves the binding as it was.
            assert_ne!(binding["origin"], "http://127.0.0.1:31006", "{destination}");
            assert_eq!(binding["path"], format!("/events/{destination}"));
            assert!(runner.breg_hook_report().is_none(), "nothing is captured");
            let coordinator =
                coordinator_config(&runner, root.path(), &root.path().join("package")).unwrap();
            assert_eq!(
                coordinator["eventSources"],
                json!({"registry": {
                    "source": "urn:registrystack:registry:licences:instance:dev-0123456789abcdef0123456789abcdef-breg",
                    "triggers": {"notices": {trigger: {"hmacSha256KeyRef": binding["hmacSha256KeyRef"]}}},
                }})
            );
            assert_eq!(
                runner.breg_hook_bindings_report().unwrap(),
                json!({
                    "destinations": {destination.as_str(): {
                        "workflow": "notices", "trigger": trigger,
                        "url": format!("http://127.0.0.1:31006/v1/events/notices/{trigger}"),
                    }},
                    "unboundTriggers": [],
                    "nearMisses": {},
                })
            );
            let source = coordinator["eventSources"]["registry"]["source"]
                .as_str()
                .unwrap();
            assert_eq!(
                source
                    .rsplit_once(":instance:")
                    .map(|(_, instance)| instance),
                breg["identity"]["instanceId"].as_str(),
                "the trigger's source is the URI BReg stamps"
            );
        }
    }

    #[test]
    fn a_named_breg_or_coordinator_project_takes_no_part_in_hook_matching() {
        for named in ["breg", "coordinator"] {
            let root = tempfile::tempdir().unwrap();
            let mut input = event_trigger_input(
                root.path(),
                &json!([{"destinationId": "licence-events", "owner": {"type": "record-type"},
                    "eventId": "licence-created-v1", "dataSchema": "urn:breg:event-schema:licence-created-v1"}]),
                &json!({"licence-created": {"source": "registry", "eventType": "licence-created-v1",
                    "dataSchema": "urn:breg:event-schema:licence-created-v1"}}),
            );
            let entry = input
                .plan
                .products
                .iter_mut()
                .find(|entry| entry.product.name() == named)
                .unwrap();
            entry.id = Some(LocalId::new("licensing").unwrap());
            let terminate = AtomicBool::new(false);
            let mut runner = runner_with_context(Arc::new(input), root.path(), &terminate);
            runner
                .plan_breg_event_triggers(&BTreeMap::from([
                    ("breg".to_owned(), "http://127.0.0.1:31001".to_owned()),
                    (
                        "coordinator".to_owned(),
                        "http://127.0.0.1:31006".to_owned(),
                    ),
                    ("licensing".to_owned(), "http://127.0.0.1:31007".to_owned()),
                ]))
                .unwrap();
            assert_eq!(runner.breg_hook_bindings_report(), None, "named {named}");
        }
    }

    /// The authored runtime.yaml of a Coordinator the run's BReg feeds, which
    /// declares no `eventSources` of its own.
    const AUTHORED_COORDINATOR_RUNTIME: &str = "\
apiVersion: id.registrystack.org/formats/coordinator/runtime/v1
kind: CoordinatorRuntimeConfig
# Offline check reads references, never their secret values.
secretProviders:
  file:
    root: /run/registry-coordinator/secrets
database:
  runtimeUrlRef: secret:file/runtime-database-url
  migrationUrlRef: secret:file/migration-database-url
namespace: coordinator_notices
connections: {}
";

    /// Records each stage's arguments, and the runtime.yaml and file list of
    /// the project `check` was given.
    const RECORDING_CTL: &str = "#!/bin/sh
stage=\"$1\"
printf '%s\\n' \"$@\" > \"$0.$stage.args\"
if [ \"$stage\" = check ] && [ -f \"$2/runtime.yaml\" ]; then
  cp \"$2/runtime.yaml\" \"$0.checked-runtime.yaml\"
  (cd \"$2\" && find . -type f | sort) > \"$0.checked-files\"
fi
";

    /// The check refuses a directory inside `fixtures/` and a `fixtures` that
    /// is none, and only warns about a directory beside it.
    #[test]
    fn the_checked_copy_keeps_what_the_check_refuses() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        for directory in ["fixtures/nested", "fixtures/named.yaml", "notes.yaml"] {
            fs::create_dir_all(project.join(directory)).unwrap();
        }
        fs::write(project.join("workflow.yaml"), "{}\n").unwrap();
        fs::write(project.join("fixtures/notice.yaml"), "{}\n").unwrap();
        fs::write(project.join("fixtures/nested/notice.yaml"), "{}\n").unwrap();
        let copy = root.path().join("copy");
        copy_coordinator_check_files(&project, &json!({}), &copy).unwrap();
        for directory in ["fixtures/nested", "fixtures/named.yaml"] {
            assert!(copy.join(directory).is_dir(), "{directory}");
        }
        assert!(copy.join("fixtures/notice.yaml").is_file());
        assert!(!copy.join("notes.yaml").exists());

        let linked = root.path().join("linked");
        private_directory(&linked).unwrap();
        std::os::unix::fs::symlink(project.join("fixtures"), linked.join("fixtures")).unwrap();
        let refusal =
            copy_coordinator_check_files(&linked, &json!({}), &root.path().join("linked-copy"))
                .unwrap_err()
                .to_string();
        assert!(refusal.contains("is not a directory"), "{refusal}");
    }

    /// The check refuses a drawing that no workflow names, and it reads no link.
    #[test]
    fn the_checked_copy_keeps_the_drawing_and_refuses_links_by_their_path() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        fs::create_dir_all(project.join("packs/org.example/reader/1")).unwrap();
        fs::write(project.join("procedure.bpmn"), "<definitions/>\n").unwrap();
        let copy = root.path().join("copy");
        copy_coordinator_check_files(&project, &json!({}), &copy).unwrap();
        assert!(copy.join("procedure.bpmn").is_file());

        let elsewhere = root.path().join("elsewhere");
        fs::write(&elsewhere, "text\n").unwrap();
        for (case, name) in ["packs/org.example/reader/1/pack.yaml", "procedure.bpmn"]
            .into_iter()
            .enumerate()
        {
            let link = project.join(name);
            if link.exists() {
                fs::remove_file(&link).unwrap();
            }
            std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
            let refusal = copy_coordinator_check_files(
                &project,
                &json!({}),
                &root.path().join(format!("linked-{case}")),
            )
            .unwrap_err()
            .to_string();
            assert!(
                refusal.contains(link.to_str().unwrap())
                    && refusal.contains("Replace it with a regular file"),
                "{refusal}"
            );
            fs::remove_file(&link).unwrap();
        }
    }

    #[test]
    fn a_coordinator_fed_by_the_run_breg_is_checked_with_a_key_entry_for_every_trigger() {
        let partner = "eventSources:
  partner:
    source: urn:example:partner
    triggers:
      notices:
        partner-notice:
          hmacSha256KeyRef: secret:file/partner-key
";
        for (case, authored) in [
            ("no eventSources", AUTHORED_COORDINATOR_RUNTIME.to_owned()),
            (
                "one authored entry",
                format!("{AUTHORED_COORDINATOR_RUNTIME}{partner}"),
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let run = root.path().join("run");
            private_directory(&run).unwrap();
            let mut input = event_trigger_input(
                root.path(),
                &json!([{"destinationId": "licence-events", "owner": {"type": "record-type"},
                    "eventId": "licence-created-v1", "dataSchema": "urn:breg:event-schema:licence-created-v1"}]),
                &json!({
                    "licence-created": {"source": "registry", "eventType": "licence-created-v1",
                        "dataSchema": "urn:breg:event-schema:licence-created-v1"},
                    "renewed": {"source": "registry", "eventType": "licence-renewed-v1",
                        "dataSchema": "urn:breg:event-schema:licence-renewed-v1"},
                    "partner-notice": {"source": "partner", "eventType": "notice-v1",
                        "dataSchema": "urn:example:notice-v1"},
                }),
            );
            fs::write(root.path().join("runtime.yaml"), &authored).unwrap();
            // The check reads the Transform source the workflow names and the
            // fixtures, and skips other child directories.
            let mut workflow: Value =
                serde_json::from_slice(&fs::read(root.path().join("workflow.yaml")).unwrap())
                    .unwrap();
            workflow["transforms"] = json!({"route": {"source": "transforms/route.rhai"}});
            workflow["contracts"] = json!({"licence": {"source": "contracts/licence.json"}});
            workflow["workflow"]["procedure"] = json!("procedure.bpmn");
            workflow["workflow"]["steps"] =
                json!({"finished": {"type": "finish", "outcome": "sent"}});
            fs::write(
                root.path().join("workflow.yaml"),
                serde_json::to_vec(&workflow).unwrap(),
            )
            .unwrap();
            for (path, bytes) in [
                ("transforms/route.rhai", "fn route() { \"send\" }\n"),
                ("contracts/licence.json", "{}\n"),
                ("procedure.bpmn", "<definitions/>\n"),
                ("fixtures/notice.yaml", "kind: CoordinatorFixture\n"),
                (
                    "packs/org.example/reader/1/pack.yaml",
                    "kind: ActivityPack\n",
                ),
                (".coordinator/state", "runtime custody\n"),
                // Neither a trigger's source alias nor an outcome names a
                // file, and no asset names the rest.
                ("registry/export.csv", "a,b\n"),
                ("sent/archive.csv", "a,b\n"),
                ("transforms/node_modules/readme.md", "unread\n"),
                ("export.csv", "a,b\n"),
            ] {
                let path = root.path().join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, bytes).unwrap();
            }
            std::os::unix::fs::symlink(
                root.path().join("export.csv"),
                root.path().join("registry/latest.csv"),
            )
            .unwrap();
            for product in [Product::Breg, Product::Coordinator] {
                let tool = root.path().join(format!("{}-ctl", product.name()));
                crate::write_executable_fixture(&tool, RECORDING_CTL).unwrap();
                input.binaries.insert(
                    product,
                    crate::Binaries {
                        tool: tool.clone(),
                        runtime: tool,
                    },
                );
            }
            let terminate = AtomicBool::new(false);
            let runner = runner_with_context(Arc::new(input), &run, &terminate);
            runner.check().unwrap();

            let args = fs::read_to_string(root.path().join("coordinator-ctl.check.args")).unwrap();
            let checked = PathBuf::from(args.lines().nth(1).unwrap());
            assert_ne!(
                checked,
                root.path(),
                "{case}: the authored project is untouched"
            );
            assert!(checked.starts_with(&run), "{case}: {}", checked.display());
            assert_eq!(
                fs::read_to_string(root.path().join("runtime.yaml")).unwrap(),
                authored,
                "{case}"
            );
            let files =
                fs::read_to_string(root.path().join("coordinator-ctl.checked-files")).unwrap();
            for file in [
                "./workflow.yaml",
                "./runtime.yaml",
                "./registry.yaml",
                "./transforms/route.rhai",
                "./contracts/licence.json",
                "./procedure.bpmn",
                "./fixtures/notice.yaml",
                "./packs/org.example/reader/1/pack.yaml",
            ] {
                assert!(
                    files.lines().any(|line| line == file),
                    "{case}: {file}\n{files}"
                );
            }
            for skipped in [
                "./.coordinator/",
                "./package/",
                "./run/",
                "./registry/",
                "./sent/",
                "./transforms/node_modules/",
                "./export.csv",
            ] {
                assert!(
                    !files.lines().any(|line| line.starts_with(skipped)),
                    "{case}: {skipped}\n{files}"
                );
            }
            assert!(
                !checked.exists(),
                "{case}: the copy is removed after its check"
            );
            let text = fs::read_to_string(root.path().join("coordinator-ctl.checked-runtime.yaml"))
                .unwrap();
            if case == "no eventSources" {
                assert!(
                    text.starts_with(&authored),
                    "{case}: authored lines keep their place\n{text}"
                );
            }
            // The rule `coordinatorctl check` applies: every trigger names a
            // key under its own source alias, from an enabled provider.
            let runtime =
                authored_document(&root.path().join("coordinator-ctl.checked-runtime.yaml"))
                    .unwrap();
            for (alias, trigger) in [
                ("registry", "licence-created"),
                ("registry", "renewed"),
                ("partner", "partner-notice"),
            ] {
                let key = runtime["eventSources"][alias]["triggers"]["notices"][trigger]
                    ["hmacSha256KeyRef"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{case}: {trigger} has a key entry\n{text}"));
                assert!(key.starts_with("secret:file/"), "{case}: {key}");
            }
            assert!(
                runtime["eventSources"]["registry"]["source"]
                    .as_str()
                    .is_some_and(|source| source.starts_with("urn:")),
                "{case}"
            );
            let expected_partner = if case == "no eventSources" {
                json!({"source": "urn:registrystack:rstack-dev:check:partner",
                    "triggers": {"notices": {"partner-notice": {"hmacSha256KeyRef": "secret:file/coordinator-trigger-partner-notice"}}}})
            } else {
                json!({"source": "urn:example:partner",
                    "triggers": {"notices": {"partner-notice": {"hmacSha256KeyRef": "secret:file/partner-key"}}}})
            };
            assert_eq!(
                runtime["eventSources"]["partner"], expected_partner,
                "{case}"
            );
            assert_eq!(runtime["namespace"], "coordinator_notices", "{case}");
        }
    }

    #[test]
    fn a_coordinator_whose_triggers_all_have_key_entries_is_checked_in_place() {
        let root = tempfile::tempdir().unwrap();
        let run = root.path().join("run");
        private_directory(&run).unwrap();
        let mut input = event_trigger_input(
            root.path(),
            &json!([]),
            &json!({"partner-notice": {"source": "partner", "eventType": "notice-v1",
                "dataSchema": "urn:example:notice-v1"}}),
        );
        fs::write(
            root.path().join("runtime.yaml"),
            format!(
                "{AUTHORED_COORDINATOR_RUNTIME}eventSources:
  partner:
    source: urn:example:partner
    triggers:
      notices:
        partner-notice:
          hmacSha256KeyRef: secret:file/partner-key
"
            ),
        )
        .unwrap();
        for product in [Product::Breg, Product::Coordinator] {
            let tool = root.path().join(format!("{}-ctl", product.name()));
            crate::write_executable_fixture(&tool, RECORDING_CTL).unwrap();
            input.binaries.insert(
                product,
                crate::Binaries {
                    tool: tool.clone(),
                    runtime: tool,
                },
            );
        }
        let terminate = AtomicBool::new(false);
        let runner = runner_with_context(Arc::new(input), &run, &terminate);
        runner.check().unwrap();
        let args = fs::read_to_string(root.path().join("coordinator-ctl.check.args")).unwrap();
        assert_eq!(PathBuf::from(args.lines().nth(1).unwrap()), root.path());
    }

    #[test]
    fn unmatched_hooks_stay_captured_and_two_bindings_get_distinct_keys() {
        let root = tempfile::tempdir().unwrap();
        let limits = |mut hook: Value| {
            hook["classificationCeiling"] = json!("internal");
            hook["attemptTimeoutMs"] = json!(2000);
            hook["maximumAttempts"] = json!(4);
            hook
        };
        let input = event_trigger_input(
            root.path(),
            &json!([
                limits(
                    json!({"destinationId": "licence-events", "owner": {"type": "record-type"},
                    "eventId": "licence-created-v1", "dataSchema": "urn:breg:event-schema:licence-created-v1"})
                ),
                limits(
                    json!({"destinationId": "applications", "owner": {"type": "proposal-action"},
                    "eventId": "application-submitted", "dataSchema": PROPOSAL_EVENT, "transitions": ["submitted"]})
                ),
                limits(
                    json!({"destinationId": "audit", "owner": {"type": "record-type"},
                    "eventId": "licence-revoked-v1", "dataSchema": "urn:breg:event-schema:licence-revoked-v1"})
                ),
            ]),
            &json!({
                "licence-created": {"source": "registry", "eventType": "licence-created-v1", "dataSchema": "urn:breg:event-schema:licence-created-v1"},
                "applications": {"source": "registry", "eventType": "proposal.submitted", "dataSchema": PROPOSAL_EVENT},
                "renewed": {"source": "registry", "eventType": "licence-renewed-v1", "dataSchema": "urn:breg:event-schema:licence-renewed-v1"},
                "partner-notice": {"source": "partner", "eventType": "notice-v1", "dataSchema": "urn:example:notice-v1"},
            }),
        );
        let terminate = AtomicBool::new(false);
        let mut runner = runner_with_context(Arc::new(input), root.path(), &terminate);
        runner
            .plan_breg_event_triggers(&event_trigger_origins())
            .unwrap();
        runner.prepare_breg_hooks(root.path()).unwrap();
        let (breg, _) = breg_config(&runner, root.path(), "breg");
        let hooks = &breg["destinations"]["hooks"];
        let sink = runner
            .breg_hook_report()
            .expect("the unmatched hook is captured");
        assert_eq!(hooks["audit"]["origin"], sink["origin"]);
        assert_eq!(hooks["audit"]["path"], "/captured/audit");
        let first = fs::read(root.path().join("breg-hook-licence-events")).unwrap();
        let second = fs::read(root.path().join("breg-hook-applications")).unwrap();
        assert!(first.len() >= 32 && second.len() >= 32);
        assert_ne!(first, second, "each binding has its own key");
        let report = runner.breg_hook_bindings_report().unwrap();
        assert_eq!(
            report["destinations"]["audit"],
            json!({"captured": sink["receivedUrl"]})
        );
        assert_eq!(
            report["unboundTriggers"],
            json!(["notices/partner-notice", "notices/renewed"])
        );
        // Coordinator refuses to start without a key for every trigger, so an
        // unbound trigger gets its own fresh key that no sender holds, under
        // a source no producer stamps when no BReg trigger shares its alias.
        let coordinator =
            coordinator_config(&runner, root.path(), &root.path().join("package")).unwrap();
        let sources = &coordinator["eventSources"];
        let mut keys = BTreeSet::new();
        for (alias, trigger) in [
            ("registry", "licence-created"),
            ("registry", "applications"),
            ("registry", "renewed"),
            ("partner", "partner-notice"),
        ] {
            let key = sources[alias]["triggers"]["notices"][trigger]["hmacSha256KeyRef"]
                .as_str()
                .unwrap_or_else(|| panic!("{trigger} has a key: {sources}"));
            let file = root.path().join(key.strip_prefix("secret:file/").unwrap());
            let bytes = fs::read(&file).unwrap_or_else(|_| panic!("{key} is written"));
            assert!(bytes.len() >= 32, "{key}");
            assert!(keys.insert(bytes), "{trigger} has its own key");
        }
        assert_eq!(
            sources["registry"]["source"],
            "urn:registrystack:registry:licences:instance:dev-0123456789abcdef0123456789abcdef-breg"
        );
        assert_eq!(
            sources["partner"]["source"],
            "urn:registrystack:rstack-dev:unbound:partner"
        );
    }

    /// BReg binds each retained delivery to its destination's address and
    /// refuses to start while one waits on an address the run no longer
    /// writes. A kept project therefore writes the same binding for a renamed
    /// trigger, and another one when the destination loses its trigger, so an
    /// event kept for that trigger is not captured instead.
    #[test]
    fn a_kept_project_keeps_its_hook_bindings_when_its_triggers_change() {
        let scratch = tempfile::tempdir().unwrap();
        let project_key = crate::project_key(scratch.path(), scratch.path());
        let hook = json!([{"destinationId": "licence-events", "owner": {"type": "record-type"},
            "eventId": "licence-created-v1", "dataSchema": "urn:breg:event-schema:licence-created-v1",
            "classificationCeiling": "internal", "attemptTimeoutMs": 2000, "maximumAttempts": 4}]);
        let matching = json!({"source": "registry", "eventType": "licence-created-v1",
            "dataSchema": "urn:breg:event-schema:licence-created-v1"});
        let other = json!({"source": "registry", "eventType": "licence-renewed-v1",
            "dataSchema": "urn:breg:event-schema:licence-renewed-v1"});
        let bindings = |run: &str, triggers: &Value, kept: bool| {
            let root = scratch.path().join(run);
            private_directory(&root).unwrap();
            let mut input = event_trigger_input(&root, &hook, triggers);
            if kept {
                input.project_key = Some(project_key.clone());
                crate::ensure_private(input.project_state(&root).as_ref().unwrap(), true).unwrap();
            }
            let terminate = AtomicBool::new(false);
            let mut runner = runner_with_context(Arc::new(input), &root, &terminate);
            runner
                .plan_breg_event_triggers(&event_trigger_origins())
                .unwrap();
            rebind(|| runner.prepare_breg_hooks(&root));
            let bindings: Value =
                serde_json::from_slice(&fs::read(root.join("breg-hook-bindings.json")).unwrap())
                    .unwrap();
            let report = runner.breg_hook_bindings_report();
            (
                bindings,
                report,
                fs::read(root.join("breg-hook-licence-events")).unwrap(),
            )
        };
        let (first, report, key) = bindings("first", &json!({"licence-created": matching}), true);
        assert_eq!(
            report.unwrap()["destinations"]["licence-events"]["trigger"],
            "licence-created"
        );
        for (run, triggers, delivered) in [
            ("renamed", json!({"issued": matching}), json!("issued")),
            ("unmatched", json!({"renewed": other}), Value::Null),
            ("removed", json!({}), Value::Null),
        ] {
            let (kept, report, kept_key) = bindings(run, &triggers, true);
            if delivered.is_string() {
                assert_eq!(kept, first, "{run}");
            } else {
                let mut captured = first.clone();
                captured["licence-events"]["path"] = json!("/captured/licence-events");
                assert_eq!(kept, captured, "{run}");
            }
            assert_eq!(kept_key, key, "{run}");
            assert_eq!(
                report.unwrap_or_default()["destinations"]["licence-events"]["trigger"],
                delivered,
                "{run}"
            );
        }

        // A run that keeps nothing records no port.
        let recorded = |root: &Path| {
            walk_files(root)
                .into_iter()
                .filter(|path| path.ends_with("breg-hook-port"))
                .count()
        };
        assert_eq!(recorded(scratch.path()), 1);
        bindings("unkept", &json!({"licence-created": matching}), false);
        assert_eq!(recorded(scratch.path()), 1);
    }

    #[test]
    fn each_kept_breg_project_keeps_its_own_hook_address() {
        let scratch = tempfile::tempdir().unwrap();
        let project_key = crate::project_key(scratch.path(), scratch.path());
        let hook = json!([{"destinationId": "licence-events", "owner": {"type": "record-type"},
            "eventId": "licence-created-v1", "dataSchema": "urn:breg:event-schema:licence-created-v1",
            "classificationCeiling": "internal", "attemptTimeoutMs": 2000, "maximumAttempts": 4}]);
        let origins = |run: &str| {
            let root = scratch.path().join(run);
            private_directory(&root).unwrap();
            let mut input = event_trigger_input(&root, &hook, &json!({}));
            input.plan.products = serde_json::from_value(json!([
                {"product": "breg", "id": "land", "project": ".", "audience": "land"},
                {"product": "breg", "id": "water", "project": ".", "audience": "water"}
            ]))
            .unwrap();
            input.project_key = Some(project_key.clone());
            crate::ensure_private(input.project_state(&root).as_ref().unwrap(), true).unwrap();
            let input = Arc::new(input);
            let terminate = AtomicBool::new(false);
            let mut runner = runner_with_context(input.clone(), &root, &terminate);
            for entry in &input.plan.products {
                rebind(|| runner.prepare_breg_project_hooks(entry, &root));
            }
            runner
                .project_breg_hooks
                .values()
                .map(|receiver| receiver.origin.clone())
                .collect::<Vec<_>>()
        };
        let first = origins("first");
        assert_eq!(first.len(), 2);
        assert_ne!(first[0], first[1]);
        assert_eq!(origins("second"), first);
    }

    /// A project may keep a delivery this run cannot bind, because a trigger or
    /// a hook changed. BReg refuses it as the run applies the changed package. No
    /// other failure gets the advice.
    #[test]
    fn a_refused_start_names_the_recovery_for_kept_hook_deliveries() {
        use std::os::unix::process::ExitStatusExt as _;

        let root = tempfile::tempdir().unwrap();
        let apply_refusal = |code: &str| {
            let mut output = tempfile::tempfile_in(root.path()).unwrap();
            serde_json::to_writer(
                &mut output,
                &json!({"diagnostics": [{"code": code, "severity": "error"}]}),
            )
            .unwrap();
            logged_tool_result(
                ExitStatus::from_raw(1 << 8),
                &mut output,
                root.path(),
                ("breg", "apply"),
            )
            .unwrap_err()
        };
        let explain = |refused| {
            format!(
                "{:#}",
                explain_kept_hooks(Err::<(), _>(refused)).unwrap_err()
            )
        };
        let refusal = explain(apply_refusal(KEPT_HOOKS_CODE));
        for part in [
            "dataSchema",
            "Restore the trigger",
            "--posture development --runtime-config",
            "runtimeConfigs.breg",
            CLEAN_START_HINT,
            "apply.hooks.retained-bindings",
        ] {
            assert!(refusal.contains(part), "{refusal}");
        }
        assert_eq!(explain(anyhow::anyhow!("not ready")), "not ready");
        for code in ["apply.migration.failed", "apply.hooks.local-retained"] {
            let refused = apply_refusal(code);
            let message = format!("{refused:#}");
            assert!(message.contains(code), "{message}");
            assert_eq!(explain(refused), message);
        }
    }

    fn walk_files(root: &Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        for entry in fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if fs::symlink_metadata(&path).unwrap().is_dir() {
                files.extend(walk_files(&path));
            } else {
                files.push(path);
            }
        }
        files
    }

    #[test]
    fn an_ambiguous_hook_match_is_refused_before_any_product_starts() {
        let root = tempfile::tempdir().unwrap();
        let input = event_trigger_input(
            root.path(),
            &json!([
                {"destinationId": "applications", "owner": {"type": "proposal-action"}, "eventId": "a",
                    "dataSchema": PROPOSAL_EVENT, "transitions": ["submitted"], "classificationCeiling": "internal",
                    "attemptTimeoutMs": 2000, "maximumAttempts": 4},
                {"destinationId": "renewals", "owner": {"type": "proposal-action"}, "eventId": "r",
                    "dataSchema": PROPOSAL_EVENT, "transitions": ["submitted"], "classificationCeiling": "internal",
                    "attemptTimeoutMs": 2000, "maximumAttempts": 4},
            ]),
            &json!({"submitted": {"source": "registry", "eventType": "proposal.submitted", "dataSchema": PROPOSAL_EVENT}}),
        );
        let terminate = AtomicBool::new(false);
        let mut runner = runner_with_context(Arc::new(input), root.path(), &terminate);
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        // Without a database the first product to start would fail on it, so
        // the refusal proves the match is decided before any product starts.
        let error = runner
            .start(None, &mut None, issuer)
            .expect_err("an ambiguous match starts nothing")
            .to_string();
        assert!(
            error.contains(
                "notices/submitted matches the BReg hook destinations applications, renewals"
            ),
            "{error}"
        );
        assert!(!root.path().join("breg-hook-bindings.json").exists());
        assert_eq!(runner.runtime_configs(), json!({}));
    }

    #[test]
    fn external_hook_ids_must_match_the_inventory_exactly() {
        let root = tempfile::tempdir().unwrap();
        let tool = root.path().join("bregctl");
        crate::write_executable_fixture(&tool, r#"#!/bin/sh
printf '%s' '{"ok":true,"explanation":{"deliveries":[{"destinationId":"declared","classificationCeiling":"public","attemptTimeoutMs":2000,"maximumAttempts":4}]}}'
"#).unwrap();
        let mut input = breg_input(false);
        input.binaries.insert(
            Product::Breg,
            crate::Binaries {
                tool: tool.clone(),
                runtime: tool,
            },
        );
        input.plan.external_breg = Some(serde_json::from_value(json!({"hooks": {
            "extra": {"origin": "http://127.0.0.1:42000", "path": "/events", "keyRef": "secret:file/key"}
        }})).unwrap());
        let terminate = AtomicBool::new(false);
        let mut runner = ProductRunner::new(Arc::new(input), root.path(), &terminate).unwrap();
        let error = runner
            .prepare_breg_hooks(root.path())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("must name exactly the BReg destinations"),
            "{error}"
        );
        assert!(runner.breg_hook_report().is_none());
    }

    #[test]
    fn messaging_metrics_use_a_separate_numeric_loopback_listener() {
        let root = tempfile::tempdir().unwrap();
        let mut input = breg_input(false);
        input.plan.products = serde_json::from_value(json!([{
            "product": "messaging", "project": ".", "audience": "messaging"
        }]))
        .unwrap();
        input.plan.people = serde_json::from_value(json!({"sender": {
            "subject": "sender", "client": "client",
            "grants": {"messaging": {"profile": "sender", "scopes": []}}
        }}))
        .unwrap();
        let terminate = AtomicBool::new(false);
        let runner = runner_with_context(Arc::new(input), root.path(), &terminate);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let bind = listener.local_addr().unwrap();
        let database = DatabaseUrls {
            runtime: "postgresql://runtime@localhost/fixture".to_owned(),
            migration: "postgresql://migration@localhost/fixture".to_owned(),
            transport: DatabaseTransport::VerifiedTls,
        };
        let config = runner
            .config(
                Product::Messaging,
                "messaging",
                &bind.to_string(),
                root.path(),
                database,
            )
            .unwrap();
        let config = crate::read_generated_yaml(&config, crate::MAXIMUM_RUN_REPORT_BYTES).unwrap();
        let metrics: std::net::SocketAddr = config["metricsListener"]["bind"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(metrics.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(metrics.port(), 0);
        assert_ne!(metrics, bind);
        // The port stays reserved until Messaging starts.
        assert!(TcpListener::bind(metrics).is_err());
        assert!(runner.messaging_metrics.borrow().is_some());
    }

    #[test]
    fn check_passes_expected_project_arguments_per_product() {
        let scratch = tempfile::tempdir().unwrap();
        let project_root = scratch.path().join("workspace");
        let run_root = scratch.path().join("run");
        super::super::private_directory(&run_root).unwrap();
        let terminate = AtomicBool::new(false);

        for product in [
            Product::Breg,
            Product::Casework,
            Product::Evidence,
            Product::Messaging,
            Product::Scheduling,
            Product::Documents,
            Product::Coordinator,
            Product::Adapter,
            Product::Render,
            Product::Discovery,
        ] {
            let name = product.name();
            let tool = scratch.path().join(format!("{name}-ctl"));
            let check_args_file = scratch.path().join(format!("{name}-ctl.check.args"));
            let package_args_file = scratch.path().join(format!("{name}-ctl.package.args"));
            crate::write_executable_fixture(
                &tool,
                "#!/bin/sh\nstage=\"$1\"\nprintf '%s\\n' \"$@\" > \"$0.$stage.args\"\n",
            )
            .unwrap();
            let mut input = breg_input(false);
            input.project = project_root.clone();
            input.plan.products = serde_json::from_value(json!([{
                "product": product,
                "project": name,
                "audience": "urn:example:local"
            }]))
            .unwrap();
            input.plan.people.clear();
            input.binaries.insert(
                product,
                crate::Binaries {
                    tool: tool.clone(),
                    runtime: tool,
                },
            );

            let input = Arc::new(input);
            let mut runner = runner_with_context(Arc::clone(&input), &run_root, &terminate);
            runner.check().unwrap();

            let recorded: Vec<String> = fs::read_to_string(&check_args_file)
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect();
            let project_dir = project_root.join(name);
            let project_str = project_dir.display().to_string();
            let expected = match product {
                Product::Evidence => vec![
                    "check".to_owned(),
                    project_str.clone(),
                    "--target".to_owned(),
                    project_dir.join("local-target.yaml").display().to_string(),
                    "--format".to_owned(),
                    "json".to_owned(),
                ],
                Product::Render => vec![
                    "check".to_owned(),
                    "--bundle".to_owned(),
                    project_str.clone(),
                    "--format".to_owned(),
                    "json".to_owned(),
                ],
                Product::Breg
                | Product::Casework
                | Product::Messaging
                | Product::Scheduling
                | Product::Adapter
                | Product::Coordinator
                | Product::Documents
                | Product::Discovery => vec![
                    "check".to_owned(),
                    project_str.clone(),
                    "--format".to_owned(),
                    "json".to_owned(),
                ],
            };
            assert_eq!(recorded, expected, "unexpected check arguments for {name}");

            if matches!(
                product,
                Product::Scheduling
                    | Product::Documents
                    | Product::Coordinator
                    | Product::Render
                    | Product::Discovery
            ) {
                let entry = &input.plan.products[0];
                let bind = format!("{}:0", Ipv4Addr::LOCALHOST);
                let activation = runner.activate_additional(entry, None, &project_dir, &bind);
                if product.needs_database() {
                    let error = activation.expect_err("database products stop before provisioning");
                    assert!(
                        error.to_string().contains(NEEDS_DATABASE),
                        "unexpected activate_additional error for {name}: {error:#}"
                    );
                } else {
                    activation.unwrap();
                }
                let recorded_package: Vec<String> = fs::read_to_string(&package_args_file)
                    .unwrap()
                    .lines()
                    .map(str::to_owned)
                    .collect();
                let package_str = run_root
                    .join(format!("{name}-package"))
                    .display()
                    .to_string();
                let expected_package = match product {
                    Product::Render => vec![
                        "package".to_owned(),
                        "--bundle".to_owned(),
                        project_str,
                        "--output".to_owned(),
                        package_str,
                    ],
                    Product::Discovery => vec![
                        "package".to_owned(),
                        project_str,
                        "--output".to_owned(),
                        package_str,
                    ],
                    Product::Scheduling | Product::Documents | Product::Coordinator => vec![
                        "package".to_owned(),
                        project_str,
                        "--output".to_owned(),
                        package_str,
                        "--format".to_owned(),
                        "json".to_owned(),
                    ],
                    _ => unreachable!(),
                };
                assert_eq!(
                    recorded_package, expected_package,
                    "unexpected package arguments for {name}"
                );
            }
        }
    }

    fn breg_config(runner: &ProductRunner<'_>, root: &Path, name: &str) -> (Value, String) {
        let urls = DatabaseUrls {
            runtime: "postgresql://runtime:password@127.0.0.1:5432/run".to_owned(),
            migration: "postgresql://migration:password@127.0.0.1:5432/run".to_owned(),
            transport: DatabaseTransport::VerifiedTls,
        };
        let path = runner
            .config(
                Product::Breg,
                name,
                "127.0.0.1:0",
                &root.join("package"),
                urls,
            )
            .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        (
            crate::read_generated_yaml(&path, crate::MAXIMUM_RUN_REPORT_BYTES).unwrap(),
            text,
        )
    }

    #[test]
    fn managed_breg_runs_write_the_same_database_identity_and_audit_path() {
        let scratch = tempfile::tempdir().unwrap();
        let mut configs = Vec::new();
        let mut keys = Vec::new();
        for run_id in ["first", "second"] {
            let root = scratch.path().join(run_id);
            private_directory(&root).unwrap();
            let mut input = breg_input(false);
            input.run_id = run_id.into();
            input.project_key = Some(crate::project_key(scratch.path(), scratch.path()));
            crate::ensure_private(&input.project_state(&root).unwrap(), true).unwrap();
            let terminate = AtomicBool::new(false);
            let runner = runner_with_context(Arc::new(input), &root, &terminate);
            let (config, _) = breg_config(&runner, &root, "breg");
            configs.push(config);
            keys.push(fs::read(root.join("breg-audit-key")).unwrap());
        }
        assert_eq!(
            configs[0]["identity"]["databaseId"],
            configs[1]["identity"]["databaseId"]
        );
        assert_eq!(configs[0]["audit"]["path"], configs[1]["audit"]["path"]);
        assert!(keys[0] == keys[1], "the audit key changed on restart");
    }

    #[test]
    fn named_breg_run_identities_fit_the_runtime_and_keep_retained_ids() {
        let scratch = tempfile::tempdir().unwrap();
        let project_key = crate::project_key(scratch.path(), scratch.path());
        let boundary = "archive-012345";
        let shared_prefix = "a".repeat(63);
        let names = [
            "vault".to_owned(),
            boundary.to_owned(),
            "secondary-archive".to_owned(),
            format!("{shared_prefix}0"),
            format!("{shared_prefix}1"),
        ];
        let mut runs = Vec::new();
        for run in ['0', '1'] {
            let root = scratch.path().join(run.to_string());
            private_directory(&root).unwrap();
            let mut input = breg_input(false);
            input.run_id = run.to_string().repeat(32);
            input.project_key = Some(project_key.clone());
            crate::ensure_private(&input.project_state(&root).unwrap(), true).unwrap();
            input.plan.products.clear();
            input.plan.people.clear();
            for name in &names {
                let id = registry_platform_yaml::LocalId::new(name.as_str()).unwrap();
                input.plan.products.push(plan::ProductPlan {
                    id: Some(id.clone()),
                    product: Product::Breg,
                    project: PathBuf::from(name),
                    audience: format!("urn:example:{name}"),
                });
                input
                    .breg_projects
                    .insert(id, breg_input(false).breg_authority.unwrap());
            }
            let input = Arc::new(input);
            let terminate = AtomicBool::new(false);
            let runner = runner_with_context(Arc::clone(&input), &root, &terminate);
            let mut identities = BTreeMap::new();
            for entry in &input.plan.products {
                let resource = entry.resource_name();
                for name in [resource.clone(), format!("{resource}-test")] {
                    let config = runner
                        .project_config(
                            entry,
                            &name,
                            "127.0.0.1:0",
                            &root.join("package"),
                            DatabaseUrls {
                                runtime: "postgresql://runtime@127.0.0.1:5432/run".to_owned(),
                                migration: "postgresql://migration@127.0.0.1:5432/run".to_owned(),
                                transport: DatabaseTransport::VerifiedTls,
                            },
                        )
                        .unwrap();
                    let config =
                        crate::read_generated_yaml(&config, crate::MAXIMUM_RUN_REPORT_BYTES)
                            .unwrap();
                    let identity = &config["identity"];
                    let instance = identity["instanceId"].as_str().unwrap();
                    assert!(
                        registry_platform_yaml::LocalId::new(instance).is_ok(),
                        "invalid instance ID for {name}"
                    );
                    assert_eq!(identity["databaseId"], instance);
                    let legacy = format!("dev-{project_key}-{name}");
                    if legacy.len() <= 64 {
                        assert_eq!(instance, legacy);
                    }
                    identities.insert(name, instance.to_owned());
                }
            }
            assert_eq!(
                identities.values().collect::<BTreeSet<_>>().len(),
                identities.len()
            );
            runs.push(identities);
        }
        assert_eq!(runs[0], runs[1]);
    }

    #[test]
    fn an_encrypting_run_configures_local_file_custody_with_an_owner_only_run_key() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("run");
        super::super::private_directory(&root).unwrap();
        let terminate = AtomicBool::new(false);
        let runner = runner_with_context(Arc::new(breg_input(true)), &root, &terminate);

        // `bregctl field-encryption keygen` writes the key; the config only
        // names it.
        let key = root.join(FIELD_KEY);
        write_private(&key, STANDARD.encode([7u8; 32]).as_bytes()).unwrap();
        assert_eq!(field_key_file(&root), Some(key.clone()));
        let encoded = fs::read_to_string(&key).unwrap();

        // The rehearsal and the served database read the same run key, by
        // reference only. Local-file custody requires the development posture.
        for name in ["breg-test", "breg"] {
            let (config, text) = breg_config(&runner, &root, name);
            assert_eq!(
                config["fieldEncryption"],
                json!({"provider": {"type": "local-file", "dekRef": format!("secret:file/{FIELD_KEY}")}}),
                "{name}"
            );
            assert_eq!(config["secretProviders"]["file"]["root"], json!(root));
            assert_eq!(config["identity"]["environment"], "local");
            assert!(!text.contains(encoded.trim()), "{name}");
        }
    }

    #[test]
    fn an_unavailable_inspection_is_operational_and_names_its_cause() {
        let class =
            |error: &anyhow::Error| super::super::error_report(error).0["error"]["class"].clone();
        let unavailable = anyhow::Error::new(InspectionUnavailable::new(
            "products[0]",
            "The Casework project cannot be inspected.",
            "Install the tools.",
        ));
        assert_eq!(class(&unavailable), "operational");

        let terminate = AtomicBool::new(false);
        let missing = Path::new("/nonexistent/caseworkctl");
        let error = explain_casework_facts(missing, Path::new("."), false, &terminate)
            .err()
            .expect("the owning tool is absent");
        let failed = inspection_failed(
            Product::Casework,
            "products[0]",
            "inspect the Casework project",
            error,
            &terminate,
        );
        assert_eq!(class(&failed), "operational");
        let reason = failed
            .downcast_ref::<InspectionUnavailable>()
            .expect("an unavailable inspection")
            .reason();
        assert!(
            reason.contains(
                "could not inspect the Casework project: cannot start caseworkctl explain"
            ),
            "{reason}"
        );
    }

    #[test]
    fn an_interrupted_inspection_stays_the_operators_request() {
        let class =
            |error: &anyhow::Error| super::super::error_report(error).0["error"]["class"].clone();
        let terminate = AtomicBool::new(true);
        let interrupted = anyhow::anyhow!("development product inspection was interrupted");
        let failed = inspection_failed(
            Product::Casework,
            "products[0]",
            "inspect the Casework project",
            interrupted,
            &terminate,
        );
        assert!(!failed.is::<InspectionUnavailable>());
        assert_eq!(class(&failed), "domain");
        assert_eq!(
            failed.to_string(),
            "development product inspection was interrupted"
        );
    }

    #[test]
    fn an_exit_during_the_last_readiness_probe_is_reported_as_an_exit() {
        use std::io::Write as _;

        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("run");
        super::super::private_directory(&root).unwrap();
        let terminate = AtomicBool::new(false);
        let mut runner =
            ProductRunner::new(Arc::new(breg_input(false)), &root, &terminate).unwrap();

        // The workload exits only once the readiness probe has connected.
        let release = scratch.path().join("release");
        let mut command = guard::Command::new(&root, "breg", Path::new("/bin/sh")).unwrap();
        command.args([
            "-c",
            &format!(
                "while [ ! -e '{}' ]; do sleep 0.01; done",
                release.display()
            ),
        ]);
        let child = command.spawn().unwrap();
        let exited = child.guard_exit_waiter();
        runner
            .children
            .push((RuntimeKind::Product(Product::Breg), child));

        // The probe is answered with a failure only after the child has exited,
        // and the readiness deadline has already passed by then.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            fs::write(&release, "").unwrap();
            exited();
            stream
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .unwrap();
        });

        let failed = runner
            .ready(
                RuntimeKind::Product(Product::Breg),
                &format!("http://127.0.0.1:{port}"),
                "/ready",
                Duration::ZERO,
            )
            .unwrap_err();
        server.join().unwrap();
        assert!(
            failed
                .to_string()
                .starts_with("breg exited before readiness"),
            "{failed:#}"
        );
    }

    #[test]
    fn missed_readiness_and_start_deadlines_are_operational() {
        let class =
            |error: &anyhow::Error| super::super::error_report(error).0["error"]["class"].clone();
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("run");
        super::super::private_directory(&root).unwrap();
        let terminate = AtomicBool::new(false);
        let mut runner =
            ProductRunner::new(Arc::new(breg_input(false)), &root, &terminate).unwrap();
        let unused = RefusingPort::new();

        let not_ready = runner
            .ready(
                RuntimeKind::Product(Product::Breg),
                &unused.origin(),
                "/ready",
                Duration::ZERO,
            )
            .unwrap_err();
        assert_eq!(class(&not_ready), "operational", "{not_ready:#}");
        assert!(
            not_ready
                .to_string()
                .starts_with("breg did not become ready"),
            "{not_ready:#}"
        );

        runner.deadline = Instant::now();
        let late = runner.ensure_active().unwrap_err();
        assert_eq!(class(&late), "operational", "{late:#}");
        assert_eq!(
            late.to_string(),
            "development run did not start within five minutes"
        );

        // A stop requested during startup stays a refusal.
        terminate.store(true, Ordering::Relaxed);
        let stopped = runner.ensure_active().unwrap_err();
        assert_eq!(class(&stopped), "domain", "{stopped:#}");
    }

    /// A kept Coordinator database of another version has no upgrade in place,
    /// so the refusal names the only start that works.
    #[test]
    fn a_refused_kept_coordinator_database_names_the_clean_start() {
        use std::os::unix::process::ExitStatusExt as _;

        let root = tempfile::tempdir().unwrap();
        for (code, expected) in [("deployment.refused", true), ("package.refused", false)] {
            let mut output = tempfile::tempfile_in(root.path()).unwrap();
            serde_json::to_writer(
                &mut output,
                &json!({"diagnostics": [{"code": code, "severity": "error"}]}),
            )
            .unwrap();
            let source = logged_tool_result(
                ExitStatus::from_raw(1 << 8),
                &mut output,
                root.path(),
                ("coordinator", "apply"),
            )
            .unwrap_err();
            let refusal = retained_coordinator_refusal(source);
            let text = format!("{refusal:#}");
            for part in ["no upgrade in place", CLEAN_START_HINT] {
                assert_eq!(text.contains(part), expected, "{text}");
            }
            assert!(text.contains(code), "{text}");
            assert!(refusal.downcast_ref::<LoggedToolFailure>().is_some());
        }
    }

    #[test]
    fn a_live_run_bound_to_other_connections_is_named_with_both_ways_out() {
        use std::os::unix::process::ExitStatusExt as _;

        let root = tempfile::tempdir().unwrap();
        for count in [1_usize, 6] {
            let runs: Vec<_> = (0..count)
                .map(|run| format!("00000000-0000-7000-8000-00000000000{run}"))
                .collect();
            let mut output = tempfile::tempfile_in(root.path()).unwrap();
            serde_json::to_writer(
                &mut output,
                &json!({
                    "diagnostics": [{
                        "code": "coordinator.command.live-binding-conflict",
                        "severity": "error",
                    }],
                    "conflictingRuns": {"total": count, "runIds": runs},
                }),
            )
            .unwrap();
            let refusal = retained_coordinator_refusal(
                logged_tool_result(
                    ExitStatus::from_raw(1 << 8),
                    &mut output,
                    root.path(),
                    ("coordinator", "apply"),
                )
                .unwrap_err(),
            );
            let text = format!("{refusal:#}");
            for run in runs.iter().take(5) {
                assert!(text.contains(run), "{text}");
            }
            assert_eq!(text.contains("and 1 more"), count > 5, "{text}");
            assert_eq!(text.contains(&runs[count - 1]), count <= 5, "{text}");
            for part in ["change it back", CLEAN_START_HINT, "coordinator-apply.log"] {
                assert!(text.contains(part), "{text}");
            }
            let log = fs::read_to_string(root.path().join("logs/coordinator-apply.log")).unwrap();
            assert!(log.contains(&runs[count - 1]), "{log}");
        }
    }

    #[test]
    fn a_refused_tool_names_its_errors_and_not_its_warnings() {
        let warnings = (0..7)
            .map(|index| json!({"code": format!("breg.a-warning-{index}"), "severity": "warning"}));
        let error = json!({"code": "breg.journeys.claims-principal", "severity": "error"});
        let report = json!({"diagnostics": warnings.clone().chain([error]).collect::<Vec<_>>()});
        assert_eq!(
            report_codes(report.to_string().as_bytes()).unwrap(),
            " (breg.journeys.claims-principal)"
        );
        let report = json!({"diagnostics": warnings.take(1).collect::<Vec<_>>()});
        assert_eq!(
            report_codes(report.to_string().as_bytes()).unwrap(),
            " (breg.a-warning-0)"
        );
    }

    #[test]
    fn a_migration_refusal_keeps_the_tool_source_and_exit_class() {
        use std::os::unix::process::ExitStatusExt as _;

        let root = tempfile::tempdir().unwrap();
        for (code, expected) in [
            ("migration.review.required", true),
            ("migration.change.unsupported", true),
            ("test.step.failed", false),
        ] {
            let mut output = tempfile::tempfile_in(root.path()).unwrap();
            serde_json::to_writer(
                &mut output,
                &json!({
                    "diagnostics": [{"code": code, "severity": "error"}]
                }),
            )
            .unwrap();
            let source = logged_tool_result(
                ExitStatus::from_raw(3 << 8),
                &mut output,
                root.path(),
                ("breg", "apply"),
            )
            .unwrap_err();
            let refusal = retained_breg_refusal(source, true, &["seven more".into()]);
            assert_eq!(refusal.to_string().contains("--clean"), expected);
            assert_eq!(refusal.to_string().contains(CLEAN_START_HINT), expected);
            assert_eq!(
                refusal.to_string().contains(KEEP_DATA_HINT),
                code == "migration.review.required"
            );
            assert!(format!("{refusal:#}").contains(code));
            assert!(crate::is_operational(&refusal));
            assert_eq!(
                refusal
                    .downcast_ref::<LoggedToolFailure>()
                    .unwrap()
                    .status
                    .code(),
                Some(3)
            );
        }
    }

    #[test]
    fn a_retained_activation_reports_what_it_blocked_and_why() {
        // The counts before the activation are an estimate and not what it blocked.
        let applied = |proposals: Value, runs: u64| {
            json!({
                "openProposals": [
                    {"actionId": "a", "blocked": 0, "blockedByDetail": {}, "mayBeBlocked": 9}
                ],
                "openImportRuns": {"continues": 4, "blocked": 0},
                "blockedOpenWork": {"proposals": proposals, "importRuns": runs}
            })
        };
        assert_eq!(
            blocked_open_work(
                "breg",
                &applied(json!({"shape-changed": 3, "target-changed": 1}), 3)
            )
            .unwrap(),
            Some(json!({
                "project": "breg",
                "blocked": 7,
                "proposals": {"shape-changed": 3, "target-changed": 1},
                "importRuns": 3
            }))
        );
        let nothing = applied(json!({}), 0);
        assert_eq!(blocked_open_work("breg", &nothing).unwrap(), None);
        // A report without the counts is refused, never read as nothing blocked.
        assert!(blocked_open_work("breg", &json!({"ok": true})).is_err());
    }

    #[test]
    fn a_retained_casework_activation_reports_what_it_blocked() {
        let applied = |reviews: u64, deliveries: u64| {
            json!({"effects": {"openWork": {
                "reviews": {"continues": 2, "blocked": reviews},
                "completionDeliveries": {"continues": 0, "blocked": deliveries}
            }}})
        };
        assert_eq!(
            blocked_casework(&applied(2, 1)).unwrap(),
            Some(json!({
                "project": "casework", "blocked": 3,
                "reviews": 2, "completionDeliveries": 1
            }))
        );
        assert_eq!(blocked_casework(&applied(0, 0)).unwrap(), None);
        // A report without the counts is refused, never read as nothing blocked.
        assert!(blocked_casework(&json!({"effects": {}})).is_err());
        // An unchanged project blocks nothing new, so the run does not repeat
        // the work the database already holds back at every start.
        let mut unchanged = applied(2, 1);
        unchanged["change"] = json!("none");
        assert_eq!(blocked_casework(&unchanged).unwrap(), None);
        let refused = json!({"ok": false, "diagnostics": [
            {"severity": "error", "code": "casework.activation.already-active"}
        ]});
        assert!(blocked_casework(&refused).is_err());
    }

    #[test]
    fn a_kept_project_can_add_a_key_and_refuses_its_later_loss() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("run");
        super::super::private_directory(&root).unwrap();
        let mut input = breg_input(false);
        input.project_key = Some("project".into());
        let input = Arc::new(input);
        let state = input.project_state(&root).unwrap();
        super::super::private_directory(&state).unwrap();
        let terminate = AtomicBool::new(false);
        let runner = ProductRunner::new(input.clone(), &root, &terminate).unwrap();
        let name = "breg-hook-new-key";
        runner.retained_secret("breg", name, b"first").unwrap();
        assert_eq!(runner.created_kept_keys().as_slice(), &[state.join(name)]);
        drop(runner);

        let restarted = ProductRunner::new(input, &root, &terminate).unwrap();
        restarted.retained_secret("breg", name, b"second").unwrap();
        assert!(restarted.created_kept_keys().is_empty());
        let path = state.join(name);
        assert_eq!(fs::read(&path).unwrap(), b"first");
        fs::remove_file(&path).unwrap();
        let error = restarted
            .retained_secret("breg", name, b"third")
            .unwrap_err();
        assert!(error.to_string().contains(path.to_str().unwrap()));
        assert!(error.to_string().contains("--clean"));
        assert!(!path.exists());
    }

    #[test]
    fn retained_runs_refuse_missing_field_and_audit_keys_at_their_paths() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("run");
        super::super::private_directory(&root).unwrap();
        let mut input = breg_input(true);
        input.project_key = Some("project".into());
        let state = input.project_state(&root).unwrap();
        super::super::private_directory(&state).unwrap();
        let terminate = AtomicBool::new(false);
        let runner = ProductRunner::new(Arc::new(input), &root, &terminate).unwrap();
        for name in [FIELD_KEY, "breg-audit-key"] {
            let path = state.join(name);
            write_private(&path, b"test").unwrap();
            runner
                .kept_key(&state, name, |_| panic!("existing key"))
                .unwrap();
            fs::remove_file(&path).unwrap();
        }
        let field = runner.write_field_key().unwrap_err().to_string();
        let audit = runner
            .retained_secret("breg", "breg-audit-key", b"test")
            .unwrap_err()
            .to_string();
        for (name, error) in [(FIELD_KEY, field), ("breg-audit-key", audit)] {
            let path = state.join(name);
            assert!(
                error.contains(path.to_str().unwrap()) && error.contains("--clean"),
                "{error}"
            );
            assert!(!path.exists());
        }
    }

    #[test]
    fn a_run_without_encrypted_fields_writes_no_key_and_no_provider() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("run");
        super::super::private_directory(&root).unwrap();
        let terminate = AtomicBool::new(false);
        let runner = runner_with_context(Arc::new(breg_input(false)), &root, &terminate);
        runner.write_field_key().unwrap();
        assert_eq!(field_key_file(&root), None);
        let (config, _) = breg_config(&runner, &root, "breg");
        assert!(config.get("fieldEncryption").is_none(), "{config}");
        assert_eq!(config["identity"]["environment"], "local");
    }

    #[test]
    fn cancellation_closes_the_pipe_of_a_nested_tool() {
        closes_nested_tool_pipe(false);
    }

    #[test]
    fn cancellation_cleans_up_a_nested_tool_after_its_leader_exits() {
        closes_nested_tool_pipe(true);
    }

    #[test]
    fn completed_tool_without_descendants_keeps_its_exit_status() {
        let mut child = child_command(Path::new("/bin/sh"))
            .args(["-c", "exit 7"])
            .spawn()
            .unwrap();
        wait_for_leader(&child);
        assert_eq!(
            guard::stop_direct_child(&mut child).unwrap().code(),
            Some(7)
        );
    }

    fn wait_for_leader(child: &Child) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !guard::direct_child_exited(child).unwrap() {
            assert!(Instant::now() < deadline, "the tool leader did not exit");
            thread::sleep(POLL);
        }
    }

    fn closes_nested_tool_pipe(leader_exits: bool) {
        let leader_end = if leader_exits { "exit 0" } else { "wait" };
        let mut child = child_command(Path::new("/bin/sh"))
            .arg("-c")
            .arg(format!(
                "sh -c 'trap \"\" TERM; printf \"ready\\n\"; exec sleep 60' & {leader_end}"
            ))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = guard::direct_child_pid(&child).unwrap();
        assert_eq!(rustix::process::getpgid(Some(pid)).unwrap(), pid);
        let mut pipe = BufReader::new(child.stdout.take().unwrap());
        let mut ready = String::new();
        pipe.read_line(&mut ready).unwrap();
        assert_eq!(ready, "ready\n");
        if leader_exits {
            wait_for_leader(&child);
        }
        guard::stop_direct_child(&mut child).unwrap();

        let (sender, receiver) = mpsc::sync_channel(1);
        let reader = thread::spawn(move || {
            let _ = sender.send(pipe.read(&mut [0]));
        });
        let eof = receiver.recv_timeout(Duration::from_secs(3));
        if eof.is_err() {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        reader.join().unwrap();
        assert_eq!(eof.unwrap().unwrap(), 0);
    }

    #[test]
    fn session_pages_run_config_projects_match_kind_and_public_mode() {
        let document = json!({
            "pages": [
                {"prefix": "/", "match": "exact", "signIn": "applicant"},
                {"prefix": "/review/", "signIn": "reviewer"},
                {"prefix": "/public/", "public": true}
            ]
        });
        assert_eq!(
            session_pages_run_config(&document),
            vec![
                json!({"prefix": "/", "match": "exact", "signIn": "applicant", "public": false}),
                json!({"prefix": "/review/", "match": "prefix", "signIn": "reviewer", "public": false}),
                json!({"prefix": "/public/", "match": "prefix", "signIn": null, "public": true}),
            ]
        );
    }
}
