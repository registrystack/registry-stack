// SPDX-License-Identifier: Apache-2.0
//! Serve several products from one process, each on a runtime of its own, with
//! its own listener, authentication, storage and audit. Sharing the process
//! trades isolation for memory. Under production, the default, every product
//! refuses what its own server refuses.
mod instance;
mod log;
mod packages;
mod process;
mod refusal;
mod supervisor;

use packages::{Audit, Member, Verified};
use registry_platform_config::logging::{operational_targets, POSTURE_LOG_TARGET};
use registry_platform_config::{sha256_uri, DeclaredPosture};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use supervisor::{drain_bound, supervise, Restarts, Stop};
use tokio::sync::oneshot;
use tracing_subscriber::{
    filter::{dynamic_filter_fn, LevelFilter, Targets},
    layer::Context,
    prelude::*,
    Layer,
};

const PRODUCTS: [&str; 9] = [
    "breg",
    "casework",
    "coordinator",
    "messaging",
    "evidence",
    "scheduling",
    "documents",
    "discovery",
    "adapter",
];
/// The products that send or retry without being asked.
/// [`Member::without_sending`] holds each of them back. The others send nothing
/// on their own. The Adapter only erases expired stored answers.
const SENDING: [&str; 6] = [
    "breg",
    "casework",
    "coordinator",
    "messaging",
    "scheduling",
    "documents",
];
/// Names every served product of [`SENDING`].
const HOLD_ALL: &str = "all";
/// How often the log repeats which products are held.
const HOLD_REMINDER: Duration = Duration::from_secs(5 * 60);
type Status = Result<(), &'static str>;

const USAGE: &str = "\
Usage: registry-compact [--inspect] [--posture production|development] SERVICE_YAML [OPTIONS]
Serve the products that service.yaml declares from one process.

  --inspect                      Check the inputs, print a JSON report and exit
  --posture POSTURE              production (default) or development
  --development                  The same as --posture development
  --workspace-root DIR           Common directory of projects outside the service directory
  --only PRODUCT                 Serve only this product, repeat for more
  --runtime PRODUCT FILE         Absolute runtime file of a product, instead of the one in its project
  --process SERVICE BINARY FILE  Run a supporting service beside the products, with absolute paths
  --restore-hold PRODUCT         After a restore, serve this product without letting it send, retry
                                 or erase on its own, or all, repeat for more. Coordinator also
                                 places the hold in its database, where a person has to release it
  --external-functions           Confirm that the declared Functions host runs elsewhere
  --version                      Print the version
  --help                         Print this text

Exit status: 0 after a requested stop, 1 after a refusal or failure, 2 for invalid arguments.";

/// Why the host ends with an error.
enum Failure {
    /// The arguments are wrong, whatever the files hold.
    Usage(String),
    Stopped(String),
}

impl<T: Into<String>> From<T> for Failure {
    fn from(reason: T) -> Self {
        Self::Stopped(reason.into())
    }
}

#[derive(Default)]
struct Resources {
    sockets: BTreeSet<SocketAddr>,
    paths: BTreeSet<PathBuf>,
    files: BTreeSet<(u64, u64)>,
    stdout: bool,
}

impl Resources {
    fn bind(&mut self, addr: SocketAddr) -> Status {
        if !addr.ip().is_loopback() || addr.port() == 0 || !self.sockets.insert(addr) {
            return Err("use distinct fixed loopback listeners for APIs and metrics");
        }
        Ok(())
    }

    /// Entries on standard output name their product in `schema`, but every
    /// writer there waits on the same reader: one that stalls or closes would
    /// make all of them refuse requests at once.
    fn audit_to_stdout(&mut self) -> Status {
        if std::mem::replace(&mut self.stdout, true) {
            return Err("only one product per process can audit to standard output, use a file");
        }
        Ok(())
    }

    fn audit(&mut self, path: &Path) -> Status {
        let invalid = "use a distinct absolute audit file per process and product";
        if !path.is_absolute() {
            return Err(invalid);
        }
        let directory = path
            .parent()
            .ok_or(invalid)?
            .canonicalize()
            .map_err(|_| invalid)?;
        if !self
            .paths
            .insert(directory.join(path.file_name().ok_or(invalid)?))
        {
            return Err(invalid);
        }
        match path.symlink_metadata() {
            Ok(info) if info.is_file() && self.files.insert((info.dev(), info.ino())) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(invalid),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Placement {
    runtimes: BTreeMap<&'static str, PathBuf>,
    projects: BTreeMap<&'static str, BTreeMap<String, PathBuf>>,
    declaration: String,
    functions: Vec<String>,
    workflows: Vec<PathBuf>,
    processes: BTreeMap<&'static str, process::Placed>,
    /// The products that start without sending, now and after a failure.
    held: BTreeSet<&'static str>,
}

impl Placement {
    /// The served products of [`SENDING`] that a hold on others leaves out.
    /// Empty without a hold.
    fn sending_beside_hold(&self) -> BTreeSet<&'static str> {
        SENDING
            .into_iter()
            .filter(|_| !self.held.is_empty())
            .filter(|name| self.runtimes.contains_key(name) && !self.held.contains(name))
            .collect()
    }
}

/// What the arguments say, before any file is read.
struct Arguments {
    file: PathBuf,
    only: BTreeSet<String>,
    overrides: BTreeMap<String, PathBuf>,
    processes: BTreeMap<&'static str, process::Placed>,
    holds: BTreeSet<String>,
    external_functions: bool,
    workspace: Option<PathBuf>,
}

fn arguments(mut args: impl Iterator<Item = String>) -> Result<Arguments, &'static str> {
    let file = PathBuf::from(args.next().ok_or("expected service.yaml")?);
    if !file.ends_with("service.yaml") {
        return Err("expected service.yaml");
    }
    let mut only = BTreeSet::new();
    let mut overrides = BTreeMap::new();
    let mut processes = BTreeMap::new();
    let mut holds = BTreeSet::new();
    let mut external_functions = false;
    let mut workspace = None;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--only" => {
                if !only.insert(args.next().ok_or("missing product")?) {
                    return Err("duplicate selection");
                }
            }
            "--runtime" => {
                let name = args.next().ok_or("missing product")?;
                let path = PathBuf::from(args.next().ok_or("missing runtime file")?);
                if !path.is_absolute() || overrides.insert(name, path).is_some() {
                    return Err("expected one absolute runtime file per product");
                }
            }
            "--process" => {
                let name = args.next().ok_or("missing service")?;
                let service = process::service(&name)
                    .ok_or("this service cannot run as a process of this host")?;
                let placed = process::Placed {
                    binary: args.next().ok_or("missing service binary")?.into(),
                    runtime: args.next().ok_or("missing service runtime file")?.into(),
                };
                if !placed.binary.is_absolute()
                    || !placed.runtime.is_absolute()
                    || processes.insert(service.name, placed).is_some()
                {
                    return Err("expected one absolute binary and runtime file per service");
                }
            }
            "--restore-hold" => {
                let name = args.next().ok_or("missing product")?;
                if name != HOLD_ALL && !SENDING.contains(&name.as_str()) {
                    return Err(
                        "--restore-hold takes all, breg, casework, coordinator, messaging, \
                         scheduling or documents",
                    );
                }
                if !holds.insert(name) {
                    return Err("duplicate selection");
                }
            }
            "--workspace-root" if workspace.is_none() => {
                workspace = Some(PathBuf::from(args.next().ok_or("missing workspace root")?));
            }
            "--external-functions" if !external_functions => external_functions = true,
            _ => return Err("unknown or repeated placement option"),
        }
    }
    Ok(Arguments {
        file,
        only,
        overrides,
        processes,
        holds,
        external_functions,
        workspace,
    })
}

fn assignments(arguments: Arguments, inspecting: bool) -> Result<Placement, &'static str> {
    use registry_platform_config::service_compiler::{plan, Options};
    let Arguments {
        file,
        only,
        overrides,
        processes,
        holds,
        external_functions,
        workspace,
    } = arguments;
    let service = plan(
        &file,
        Options {
            workspace_root: workspace.as_deref(),
            ..Default::default()
        },
    )
    .map_err(|_| "invalid service.yaml or missing project inputs")?;
    if service.products.is_empty() {
        return Err("declare products in service.yaml");
    }
    if !service.functions.is_empty() && !external_functions && !inspecting {
        return Err("run the separate Functions host and specify --external-functions");
    }
    if service.functions.is_empty() && external_functions {
        return Err("no functions declared in service.yaml");
    }
    let declaration = service.declaration_digest().to_owned();
    let functions = service.functions.keys().map(ToString::to_string).collect();
    let filter = !only.is_empty();
    let mut members = BTreeMap::new();
    let mut projects = BTreeMap::<_, BTreeMap<_, _>>::new();
    let mut workflows = Vec::new();
    for project in service.products {
        let name = project.product;
        if filter && !only.contains(name) {
            continue;
        }
        if !PRODUCTS.contains(&name) && processes.contains_key(name) {
            continue;
        }
        if !PRODUCTS.contains(&name) {
            return Err("unsupported product, select local products with --only");
        }
        if projects
            .entry(name)
            .or_default()
            .insert(project.id.to_string(), project.project.clone())
            .is_some()
        {
            return Err("duplicate project assignment");
        }
        if name == "coordinator" {
            workflows.push(project.project.clone());
        }
        if members.contains_key(name) {
            // A single prepared Coordinator runtime may bind multiple workflows.
            if name == "coordinator" {
                if !overrides.contains_key(name) {
                    return Err("multiple workflows need one explicit Coordinator runtime");
                }
                continue;
            }
            return Err("multiple instances need separate hosts");
        }
        let runtime = overrides
            .get(name)
            .cloned()
            .unwrap_or_else(|| project.project.join("runtime.yaml"));
        members.insert(name, runtime);
    }
    if only
        .iter()
        .chain(overrides.keys())
        .any(|name| !members.contains_key(name.as_str()))
    {
        return Err("product is not declared or selected");
    }
    if members.is_empty() {
        return Err("no products selected");
    }
    if processes.keys().any(|name| members.contains_key(name)) {
        return Err("a product already runs in the shared process, select the others with --only");
    }
    let held = SENDING
        .into_iter()
        .filter(|name| members.contains_key(name))
        .filter(|name| holds.contains(HOLD_ALL) || holds.contains(*name))
        .collect::<BTreeSet<_>>();
    if holds.iter().any(|name| match name.as_str() {
        HOLD_ALL => held.is_empty(),
        name => !held.contains(name),
    }) {
        return Err("--restore-hold names a product that this host does not serve");
    }
    Ok(Placement {
        runtimes: members,
        projects,
        declaration,
        functions,
        workflows,
        processes,
        held,
    })
}

// The operator prepares these files and keeps them unchanged while the host runs.
// Check the native definitions, since service project names may be aliases.
fn verify_coordinator(
    path: &Path,
    workflows: &[PathBuf],
    posture: DeclaredPosture,
) -> Result<Verified, String> {
    use registry_coordinator::{definition::Definition, service::StartupInputs};
    let inputs = StartupInputs::load(path, posture).map_err(|error| error.to_string())?;
    let deployment = inputs.deployment().map_err(|error| error.to_string())?;
    let prepared = inputs.workflows();
    let differs = |id: &str| format!("workflows differ from service.yaml: {id}");
    let mut seen = BTreeSet::new();
    for path in workflows {
        let expected = Definition::load_installed(path).map_err(|error| error.to_string())?;
        let id = &expected.workflow.id;
        let package = prepared.get(id).ok_or_else(|| differs(id))?;
        // The semantic revision can stay the same across authored versions.
        // Compare the complete canonical definition that packaging stores.
        if !seen.insert(id.clone())
            || package.definition.snapshot().map_err(|_| differs(id))?
                != expected.snapshot().map_err(|_| differs(id))?
        {
            return Err(differs(id));
        }
    }
    if let Some((undeclared, _)) = prepared.iter().find(|(id, _)| !seen.contains(*id)) {
        return Err(differs(undeclared));
    }
    Ok(Verified {
        package: prepared.digest().to_owned(),
        listeners: std::iter::once(deployment.listener.bind.socket_addr())
            .chain(
                deployment
                    .metrics_listener
                    .as_ref()
                    .map(|metrics| metrics.bind.socket_addr()),
            )
            .collect(),
        audit: Audit::File(deployment.audit_path.clone()),
        stop_within: Some(inputs.shutdown_grace()),
        log_level: LevelFilter::INFO,
        member: Member::Coordinator(Box::new(inputs)),
    })
}

// Only the permit example has a local Functions adapter. Other hosts may
// implement different authentication. Never infer that this one supports it.
fn function_port(binding: &Value) -> Option<u16> {
    if binding["type"] != "service-function"
        || binding["function"] != "digest-application"
        || !binding["hostKeyRef"].is_string()
        || binding.get("authorization").is_some()
    {
        return None;
    }
    binding["baseUrl"]
        .as_str()?
        .strip_prefix("http://127.0.0.1:")?
        .strip_suffix('/')?
        .parse()
        .ok()
}

/// A product whose package matched its declared project.
struct Checked {
    verified: Verified,
    runtime_digest: String,
}

/// Which file this is and when it last changed.
fn identity(path: &Path) -> Result<impl PartialEq, String> {
    let info = path
        .metadata()
        .map_err(|error| format!("cannot read its runtime.yaml: {error}"))?;
    let changed = (info.ctime(), info.ctime_nsec());
    Ok((info.dev(), info.ino(), info.size(), changed))
}

/// Verify one selected product. The first start and every restart go through
/// here, so a package that no longer matches its project never serves.
fn check(
    name: &'static str,
    placement: &Placement,
    posture: DeclaredPosture,
) -> Result<Checked, String> {
    let path = &placement.runtimes[name];
    // The product reads the file itself. Unchanged in between, it read the
    // bytes this digest names.
    let before = identity(path)?;
    let runtime_digest = std::fs::read(path)
        .map(|bytes| sha256_uri(&bytes))
        .map_err(|error| format!("cannot read its runtime.yaml: {error}"))?;
    let verified = if name == "coordinator" {
        verify_coordinator(path, &placement.workflows, posture)?
    } else {
        let project = placement.projects[name].values().next();
        packages::verify(name, project.ok_or("missing project")?, path, posture)?
    };
    if identity(path)? != before {
        return Err("its runtime.yaml changed while the host checked it".to_owned());
    }
    Ok(Checked {
        verified,
        runtime_digest,
    })
}

/// Verify a failed product again. Its listeners and audit file were checked
/// against its peers once, so its runtime file must still be the same one.
fn check_again(
    name: &'static str,
    placement: &Placement,
    posture: DeclaredPosture,
    runtime_digest: &str,
    package: &str,
) -> Result<Member, String> {
    let current = check(name, placement, posture)?;
    if current.runtime_digest != runtime_digest {
        return Err(
            "its runtime.yaml changed after the host checked it, restart the host".to_owned(),
        );
    }
    if current.verified.package != package {
        // The other products take a changed package only from a prepared,
        // verified directory. The Adapter reads the project being edited.
        if name == "adapter" {
            return Err(
                "its project changed after the host checked it, restart the host".to_owned(),
            );
        }
        tracing::info!(
            product = name,
            started_with = package,
            package_digest = %current.verified.package,
            "restarting with another package that matches its project"
        );
    }
    Ok(current.verified.member)
}

fn local_function_port(
    placement: &Placement,
    coordinator: Option<&Checked>,
) -> Result<Option<u16>, &'static str> {
    let (Some(path), Some(checked)) = (placement.runtimes.get("coordinator"), coordinator) else {
        return Ok(None);
    };
    if placement.functions != ["digest-application"] {
        return Ok(None);
    }
    let unreadable = "coordinator: cannot read its function binding";
    let bytes = std::fs::read(path).map_err(|_| unreadable)?;
    if sha256_uri(&bytes) != checked.runtime_digest {
        return Err("coordinator: its runtime.yaml changed while the host checked it");
    }
    let document = registry_platform_yaml::Reader::new("runtime.yaml")
        .scan(&bytes)
        .map_err(|_| unreadable)?
        .ok_or(unreadable)?
        .to_json_value();
    Ok(function_port(&document["connections"]["digester"]))
}

/// Evidence signs and publishes status lists from its ledger, and a restored
/// ledger can show a revoked credential as valid. No hold reaches that.
fn status_refusal(name: &str, remedy: &str) -> String {
    format!(
        "{name}: it publishes credential status, which --restore-hold does not hold back. Keep it \
         stopped until its database is recovered through the last change: {remedy}"
    )
}

/// What `--inspect` prints, and what the host starts.
type Inspected = (
    Value,
    BTreeMap<&'static str, Checked>,
    Vec<process::Checked>,
);

// All files are operator-prepared and kept read-only for the lifetime of the
// installation. Validate native packages before collecting placement metadata.
// Never serialize a runtime, a secret reference or a private filesystem path.
fn inspect(placement: &Placement, posture: DeclaredPosture) -> Result<Inspected, String> {
    let mut members = BTreeMap::new();
    let mut products = BTreeMap::new();
    let mut resources = Resources::default();
    for &name in placement.runtimes.keys() {
        let checked =
            check(name, placement, posture).map_err(|reason| format!("{name}: {reason}"))?;
        let verified = &checked.verified;
        if !placement.held.is_empty() && verified.member.publishes_credential_status() {
            return Err(status_refusal(
                name,
                "select the other products with --only",
            ));
        }
        verified
            .listeners
            .iter()
            .try_for_each(|listener| resources.bind(*listener))
            .and_then(|()| match &verified.audit {
                Audit::File(path) => resources.audit(path),
                Audit::Stdout => resources.audit_to_stdout(),
                Audit::Absent => Ok(()),
            })
            .map_err(|reason| format!("{name}: {reason}"))?;
        products.insert(
            name,
            json!({
                "projects": placement.projects[name].keys().collect::<Vec<_>>(),
                "runtimeDigest": checked.runtime_digest,
                "packageDigest": verified.package,
                "listeners": verified.listeners,
            }),
        );
        members.insert(name, checked);
    }
    let mut services = Vec::new();
    let mut processes = BTreeMap::new();
    for (&name, placed) in &placement.processes {
        let checked = process::service(name)
            .ok_or_else(|| "unknown service".to_owned())
            .and_then(|service| process::check(service, placed))
            .map_err(|reason| format!("{name}: {reason}"))?;
        if !placement.held.is_empty() && checked.publishes_credential_status {
            return Err(status_refusal(name, "leave out --process evidence"));
        }
        checked
            .listeners
            .iter()
            .try_for_each(|listener| resources.bind(*listener))
            .and_then(|()| match &checked.audit {
                Some(path) => resources.audit(path),
                None => Ok(()),
            })
            .map_err(|reason| format!("{name}: {reason}"))?;
        processes.insert(
            name,
            json!({
                "runtimeDigest": checked.runtime_digest,
                "listeners": checked.listeners,
            }),
        );
        services.push(checked);
    }
    let port = local_function_port(placement, members.get("coordinator"))?;
    if let Some(port) = port {
        resources.bind(([127, 0, 0, 1], port).into())?;
    }
    let stops = members
        .iter()
        .map(|(name, member)| (*name, member.verified.stop_within))
        .chain(
            services
                .iter()
                .map(|service| (service.service.name, service.stop_within)),
        )
        .collect::<Vec<_>>();
    let without_limit = stops
        .iter()
        .filter(|(_, limit)| limit.is_none())
        .map(|(name, _)| *name)
        .collect::<Vec<_>>();
    // The longest the host itself takes. There is no such number while it
    // waits without a limit for one of its members.
    let stop_seconds = without_limit
        .is_empty()
        .then(|| drain_bound(stops.iter().filter_map(|(_, limit)| *limit)) + log::FLUSH)
        .map(|bound| bound.as_secs_f64().ceil() as u64);
    let report = json!({
        "declarationDigest": placement.declaration,
        "functions": placement.functions,
        "functionPort": port,
        "products": products,
        "processes": processes,
        "posture": posture.posture.as_str(),
        "restoreHold": placement.held,
        "sendingBesideHold": placement.sending_beside_hold(),
        "stopSeconds": stop_seconds,
        "stopsWithoutLimit": without_limit,
    });
    Ok((report, members, services))
}

async fn stopped(mut stop: Stop) {
    let _ = stop.wait_for(|requested| *requested).await;
}

async fn run_register(
    inputs: registry_breg::startup::StartupInputs,
    path: &Path,
    stop: Stop,
) -> Result<(), String> {
    use registry_breg::startup::{serve_until_shutdown, OperationalEvent};
    OperationalEvent::StartupBegan.emit();
    let clients_unrestricted = inputs
        .config()
        .authentication()
        .oidc()
        .admits_every_client();
    let prepared = inputs
        .prepare()
        .await
        .map_err(|error| refusal::breg(error, path))?;
    OperationalEvent::RoleMode(prepared.role_mode()).emit();
    if clients_unrestricted {
        OperationalEvent::ClientsUnrestricted.emit();
    }
    for advisory in prepared.postgres_advisories() {
        OperationalEvent::PostgresBaselineAdvisory(advisory.clone()).emit();
    }
    if !prepared.blocked_hook_deliveries().is_empty() {
        OperationalEvent::HookDeliveriesBlocked.emit();
    }
    serve_until_shutdown(prepared, async move {
        stopped(stop).await;
        Ok(())
    })
    .await
    .map_err(|error| refusal::breg(error, path))
}

async fn run_evidence(
    inputs: registry_evidence::bundle::DeploymentInputs,
    path: &Path,
    stop: Stop,
) -> Result<(), String> {
    use registry_evidence::{runtime::EvidenceRuntime, server};
    inputs.runtime().posture.log_startup();
    let runtime = EvidenceRuntime::initialize_from(inputs)
        .await
        .map_err(|error| refusal::evidence_start(error, path))?;
    server::serve(Arc::new(runtime), stopped(stop))
        .await
        .map_err(|error| refusal::evidence_service(&error))
}

/// Two worker threads per product, unless `TOKIO_WORKER_THREADS` sets a total
/// for the process to share.
fn workers(total: Option<usize>, products: usize) -> usize {
    total.map_or(2, |total| (total / products).max(1))
}

/// What the next start of a product serves: what the host verified, or after a
/// failure what it verifies again. A held product is held every time.
fn next_start(
    name: &'static str,
    first: Option<Member>,
    placement: &Placement,
    posture: DeclaredPosture,
    (runtime_digest, package): &(String, String),
) -> Result<Member, String> {
    let member = match first {
        Some(member) => member,
        None => check_again(name, placement, posture, runtime_digest, package)?,
    };
    if placement.held.contains(name) {
        return member.without_sending();
    }
    Ok(member)
}

/// How the supervisor starts and restarts one checked product.
fn member(
    name: &'static str,
    checked: Checked,
    placement: Arc<Placement>,
    posture: DeclaredPosture,
    workers: usize,
) -> supervisor::Member {
    let Verified {
        package,
        listeners,
        stop_within,
        member,
        ..
    } = checked.verified;
    let reviewed = Arc::new((checked.runtime_digest, package));
    let mut first = Some(member);
    let start = move |stop: Stop| {
        let (first, placement, reviewed) = (first.take(), placement.clone(), reviewed.clone());
        let patience = instance::Patience::of(stop_within, &stop);
        instance::start(
            name,
            workers,
            listeners.clone(),
            patience,
            move || async move {
                match next_start(name, first, &placement, posture, &reviewed)? {
                    Member::Register(inputs) => {
                        Box::pin(run_register(*inputs, &placement.runtimes[name], stop)).await
                    }
                    Member::Casework(inputs) => Box::pin((*inputs).serve_until(stopped(stop)))
                        .await
                        .map_err(|error| refusal::casework(&error)),
                    Member::Coordinator(inputs) => Box::pin((*inputs).serve_until(stopped(stop)))
                        .await
                        .map_err(|error| error.to_string()),
                    Member::Messaging(inputs) => {
                        let transports = registry_messaging::dispatch::Transports::new();
                        Box::pin((*inputs).serve_until(transports, stopped(stop)))
                            .await
                            .map_err(refusal::messaging)
                    }
                    Member::Evidence(inputs) => {
                        Box::pin(run_evidence(*inputs, &placement.runtimes[name], stop)).await
                    }
                    Member::Scheduling(inputs) => Box::pin((*inputs).serve_until(stopped(stop)))
                        .await
                        .map_err(|error| refusal::scheduling(&error)),
                    Member::Documents(inputs) => Box::pin((*inputs).serve_until(stopped(stop)))
                        .await
                        .map_err(|error| error.to_string()),
                    Member::Discovery(inputs) => Box::pin((*inputs).serve_until(stopped(stop)))
                        .await
                        .map_err(|error| error.to_string()),
                    Member::Adapter(inputs) => Box::pin((*inputs).serve_until(stopped(stop)))
                        .await
                        .map_err(|error| error.to_string()),
                }
            },
        )
    };
    supervisor::Member {
        name,
        stop_within,
        start: Box::new(start),
    }
}

/// Take the posture out of the arguments, wherever it stands as in the native
/// servers. `--development` means `--posture development`.
fn take_posture(
    args: impl IntoIterator<Item = String>,
) -> Result<(Option<String>, Vec<String>), &'static str> {
    let mut posture = None;
    let mut rest = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let value = if arg == "--development" {
            "development".to_owned()
        } else if arg == "--posture" {
            args.next().ok_or("missing posture")?
        } else if let Some(value) = arg.strip_prefix("--posture=") {
            value.to_owned()
        } else {
            rest.push(arg);
            continue;
        };
        if posture.replace(value).is_some() {
            return Err("declare the posture only once");
        }
    }
    Ok((posture, rest))
}

/// Say which products are held, and which beside them send as usual, now and
/// again for as long as the host runs, so that neither is overlooked.
async fn remind_of_hold(
    held: &BTreeSet<&'static str>,
    not_held: &BTreeSet<&'static str>,
) -> std::convert::Infallible {
    if held.is_empty() {
        return std::future::pending().await;
    }
    // The others are held by this process alone.
    let coordinator = if held.contains("coordinator") {
        ". Coordinator then stays held by its own database, until a person releases that hold with \
         coordinatorctl"
    } else {
        ""
    };
    let mut interval = tokio::time::interval(HOLD_REMINDER);
    loop {
        interval.tick().await;
        tracing::warn!(
            products = ?held,
            "HELD AFTER A RESTORE: these products answer requests, but send, retry and erase \
             nothing on their own. Start without --restore-hold to end this{coordinator}"
        );
        if !not_held.is_empty() {
            tracing::warn!(
                products = ?not_held,
                "NOT HELD: these products send, retry and erase on their own as usual. If the \
                 database of one was restored, stop now and hold it too, or leave it out"
            );
        }
    }
}

/// The products a start will serve, once verified.
type Verification = oneshot::Receiver<Result<(Placement, Inspected), String>>;

/// Verify the products on a thread of their own, so that a stop request is
/// answered meanwhile.
fn verify_aside(arguments: Arguments, posture: DeclaredPosture) -> Result<Verification, String> {
    let (report, verified) = oneshot::channel();
    let verify = move || -> Result<(Placement, Inspected), String> {
        let placement = assignments(arguments, false)?;
        let inspected = inspect(&placement, posture)?;
        Ok((placement, inspected))
    };
    std::thread::Builder::new()
        .name("verification".to_owned())
        .stack_size(instance::STACK_BYTES)
        .spawn(move || {
            let _ = report.send(verify());
        })
        .map_err(|error| format!("could not start a thread to verify the products: {error}"))?;
    Ok(verified)
}

/// The products whose own servers log every crate at their level, not only
/// their own.
const LOG_EVERY_CRATE: [&str; 2] = ["evidence", "scheduling"];

/// What is shown whichever thread writes it.
fn log_targets() -> Targets {
    Targets::from_iter(operational_targets(&[module_path!()], LevelFilter::INFO))
}

/// What one product's own server would show.
fn product_log_targets(product: &str, level: LevelFilter) -> Targets {
    let own = format!("registry_{product}");
    let targets = Targets::from_iter(operational_targets(&[&own], level))
        .with_target(module_path!(), LevelFilter::INFO);
    if LOG_EVERY_CRATE.contains(&product) {
        return targets.with_default(level);
    }
    match product {
        // Discovery declares its posture at any level of its own.
        "discovery" => targets.with_target(POSTURE_LOG_TARGET, LevelFilter::INFO),
        _ => targets,
    }
}

/// Each product at the level and with the crates its own server would show. A
/// crate that several products use is told apart by the thread, which has the
/// name of its product. On a thread without such a name, each product's own
/// crate still counts. All lines go to standard error, which keeps standard
/// output for audit entries.
fn log_filter<S: tracing::Subscriber>(
    levels: BTreeMap<&'static str, LevelFilter>,
) -> impl Layer<S> {
    let elsewhere = levels.iter().fold(log_targets(), |targets, (name, level)| {
        targets.with_target(format!("registry_{name}"), *level)
    });
    let most = levels
        .values()
        .copied()
        .fold(LevelFilter::INFO, LevelFilter::max);
    let products = levels
        .into_iter()
        .map(|(name, level)| (name, product_log_targets(name, level)))
        .collect::<BTreeMap<_, _>>();
    let shows = move |metadata: &tracing::Metadata<'_>, _: &Context<'_, S>| {
        let thread = std::thread::current();
        let product = thread.name().and_then(|thread| products.get(thread));
        product
            .unwrap_or(&elsewhere)
            .would_enable(metadata.target(), metadata.level())
    };
    // Dynamic, because one line in a shared crate is shown for one product and
    // not for another.
    dynamic_filter_fn(shows).with_max_level_hint(most)
}

/// A dump of this process would hold the secrets of every product in it. The
/// limit covers dumps to a file. A system collector ignores it.
fn refuse_core_dumps() -> Status {
    use rustix::process::{setrlimit, Resource, Rlimit};
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none).map_err(|_| "could not turn off core dumps")
}

async fn start() -> Result<(), Failure> {
    // Before any input is read, because a check reads secrets too.
    refuse_core_dumps()?;
    let usage = |reason: &str| Failure::Usage(reason.to_owned());
    let (flag, args) = take_posture(std::env::args().skip(1)).map_err(usage)?;
    let mut args = args.into_iter().peekable();
    let inspect_only = args.next_if(|flag| flag == "--inspect").is_some();
    let posture = registry_platform_config::declared(flag.as_deref()).map_err(|error| {
        Failure::Usage(format!(
            "{}: {} {}",
            error.code(),
            error.message(),
            error.suggested_action()
        ))
    })?;
    let arguments = arguments(args).map_err(usage)?;
    if inspect_only {
        let (report, ..) = inspect(&assignments(arguments, true)?, posture)?;
        println!("{report}");
        return Ok(());
    }
    // Before anything that takes time: as the first process of a container, a
    // program without a handler never sees the request. Once installed, the
    // handlers stay, so a repeated request ends nothing early.
    let mut requested = Box::pin(
        registry_platform_httpsec::shutdown_signal()
            .map_err(|_| "stop signal handlers are unavailable")?,
    );
    let verified = verify_aside(arguments, posture)?;
    let (placement, (_, checked, services)) = tokio::select! {
        biased;
        () = &mut requested => {
            log::line("registry-compact: asked to stop before any product started");
            return Ok(());
        }
        verified = verified => verified
            .map_err(|_| "panicked while verifying; its message is on standard error")??,
    };
    // A listener that another program holds is a mistake of placement, like a
    // refused file. Once started, a product that finds its listener taken is
    // tried again like after any other failure.
    let shared = checked
        .iter()
        .map(|(name, checked)| (*name, &checked.verified.listeners));
    let beside = services
        .iter()
        .map(|service| (service.service.name, &service.listeners));
    for (name, listeners) in shared.chain(beside) {
        instance::unused(listeners).map_err(|reason| format!("{name}: {reason}"))?;
    }
    let placement = Arc::new(placement);
    let levels = checked
        .iter()
        .map(|(name, checked)| (*name, checked.verified.log_level))
        .collect::<BTreeMap<_, _>>();
    tracing_subscriber::registry()
        .with(log_filter(levels))
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_thread_names(true)
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(|| log::Lines),
        )
        .init();
    let total = std::env::var("TOKIO_WORKER_THREADS")
        .ok()
        .and_then(|total| total.parse().ok());
    let workers = workers(total, checked.len());
    tracing::info!(
        products = ?checked.keys().collect::<Vec<_>>(),
        processes = ?placement.processes.keys().collect::<Vec<_>>(),
        posture = posture.posture.as_str(),
        "starting the products that share this process and the services beside it"
    );
    let members = checked
        .into_iter()
        .map(|(name, checked)| member(name, checked, placement.clone(), posture, workers))
        .chain(services.into_iter().map(|service| supervisor::Member {
            name: service.service.name,
            stop_within: service.stop_within,
            start: Box::new(move |stop| process::start(&service, posture, stop)),
        }))
        .collect();
    let not_held = placement.sending_beside_hold();
    tokio::select! {
        ended = supervise(members, Restarts::HOST, requested) => ended.map_err(Failure::Stopped),
        never = remind_of_hold(&placement.held, &not_held) => match never {},
    }
}

// This runtime only supervises. Each product brings its own. It polls every
// task on the main thread, which services beside this process depend on.
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    if first.as_ref().is_some_and(|first| first == process::LAUNCH) {
        eprintln!("{}", process::become_service(args));
        return ExitCode::FAILURE;
    }
    if let (Some(flag), None) = (first, args.next()) {
        if flag == "--version" {
            let version = registry_platform_buildinfo::DISPLAY_VERSION;
            println!("registry-compact {version}");
            return ExitCode::SUCCESS;
        }
        if flag == "--help" {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
    }
    if let Err(error) = log::start() {
        eprintln!("registry-compact stopped: could not start a thread for its log: {error}");
        return ExitCode::FAILURE;
    }
    let code = match start().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(reason)) => {
            log::line(&format!("registry-compact stopped: {reason} (see --help)"));
            ExitCode::from(2)
        }
        Err(Failure::Stopped(reason)) => {
            log::line(&format!("registry-compact stopped: {reason}"));
            ExitCode::FAILURE
        }
    };
    log::flush();
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assignments(
        args: impl Iterator<Item = String>,
        inspecting: bool,
    ) -> Result<Placement, &'static str> {
        super::assignments(arguments(args)?, inspecting)
    }

    #[test]
    fn the_development_host_requires_a_direct_key_for_its_coordinator_binding() {
        let mut binding = json!({
            "type": "service-function", "function": "digest-application",
            "baseUrl": "http://127.0.0.1:8900/",
            "authorization": {},
        });
        assert_eq!(function_port(&binding), None);
        binding.as_object_mut().unwrap().remove("authorization");
        binding["hostKeyRef"] = json!("secret:file/function-host-key");
        assert_eq!(function_port(&binding), Some(8900));
        binding["baseUrl"] = json!("http://192.0.2.1:8900/");
        assert_eq!(function_port(&binding), None);
    }

    #[test]
    fn planning_refuses_unsafe_bindings_before_starting_any_worker() {
        let mut resources = Resources::default();
        let mut bind = |address: &str| resources.bind(address.parse().unwrap());
        assert!(bind("0.0.0.0:9000").is_err());
        assert!(bind("127.0.0.1:0").is_err());
        assert!(bind("127.0.0.1:9000").is_ok());
        assert!(bind("127.0.0.1:9000").is_err());
    }

    #[test]
    fn only_one_product_can_audit_to_standard_output() {
        let mut resources = Resources::default();
        assert!(resources.audit_to_stdout().is_ok());
        assert!(resources.audit_to_stdout().is_err());
    }

    #[test]
    fn production_is_the_posture_unless_development_is_declared() {
        use registry_platform_config::{declared_from, Posture, PostureSource};
        let read = |args: &[&str]| {
            let (flag, rest) = take_posture(args.iter().map(ToString::to_string))?;
            assert_eq!(rest, ["service.yaml"]);
            Ok::<_, &'static str>(declared_from(flag.as_deref(), None).unwrap())
        };
        let default = read(&["service.yaml"]).unwrap();
        assert_eq!(default.posture, Posture::Production);
        assert_eq!(default.source, PostureSource::Default);
        for development in [
            &["--development", "service.yaml"][..],
            &["service.yaml", "--posture", "development"],
            &["--posture=development", "service.yaml"],
        ] {
            assert_eq!(read(development).unwrap().posture, Posture::Development);
        }
        assert!(read(&["--development", "--posture", "production", "service.yaml"]).is_err());
        assert!(read(&["service.yaml", "--posture"]).is_err());
    }

    #[test]
    fn production_refuses_a_development_setting_and_names_its_product() {
        use std::os::unix::fs::PermissionsExt;
        let project = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/messaging/examples/starter")
            .canonicalize()
            .unwrap();
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().canonicalize().unwrap().join("runtime.yaml");
        let example = std::fs::read_to_string(project.join("runtime.example.yaml")).unwrap();
        let document = example.replace(
            "\ndatabase:\n",
            "\ndatabase:\n  transport: private-network-plaintext\n",
        );
        assert_ne!(document, example);
        std::fs::write(&runtime, document).unwrap();
        for (path, mode) in [(temp.path(), 0o700), (&runtime, 0o600)] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let placement = Placement {
            runtimes: BTreeMap::from([("messaging", runtime)]),
            projects: BTreeMap::from([(
                "messaging",
                BTreeMap::from([("starter".to_owned(), project)]),
            )]),
            ..Default::default()
        };
        let refusal = |flag| {
            let posture = registry_platform_config::declared_from(flag, None).unwrap();
            inspect(&placement, posture).err().unwrap()
        };
        let code = "platform.posture.database-private-plaintext";
        let production = refusal(None);
        assert!(production.starts_with("messaging: "), "{production}");
        assert!(production.contains(code), "{production}");
        // Development gets past the setting to the package that is not there.
        let development = refusal(Some("development"));
        assert!(development.starts_with("messaging: "), "{development}");
        assert!(!development.contains(code), "{development}");
    }

    #[test]
    fn the_shared_process_leaves_no_core_file() {
        refuse_core_dumps().unwrap();
        let limit = rustix::process::getrlimit(rustix::process::Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
    }

    #[test]
    fn workers_share_an_explicit_total_and_are_bounded_without_one() {
        assert_eq!(workers(None, 5), 2);
        assert_eq!(workers(Some(10), 5), 2);
        assert_eq!(workers(Some(3), 5), 1);
    }

    #[test]
    fn each_product_keeps_its_own_log_level_and_audit_warnings_always_show() {
        use tracing_subscriber::filter::LevelFilter as Level;
        let breg = product_log_targets("breg", Level::ERROR);
        let evidence = product_log_targets("evidence", Level::WARN);
        let shows = |targets: &Targets, target, level| targets.would_enable(target, &level);
        assert!(!shows(
            &breg,
            "registry_breg::startup",
            tracing::Level::WARN
        ));
        assert!(shows(
            &evidence,
            "registry_evidence::server",
            tracing::Level::WARN
        ));
        assert!(!shows(
            &evidence,
            "registry_evidence::server",
            tracing::Level::INFO
        ));
        assert!(!shows(&breg, "registry_casework", tracing::Level::ERROR));
        assert!(!shows(&breg, "hyper", tracing::Level::ERROR));
        for targets in [&breg, &evidence, &log_targets()] {
            assert!(shows(
                targets,
                registry_platform_audit::AUDIT_WRITER_LOG_TARGET,
                tracing::Level::WARN
            ));
            assert!(shows(
                targets,
                "registry_platform_hooks::delivery::binding",
                tracing::Level::WARN
            ));
            assert!(shows(targets, module_path!(), tracing::Level::INFO));
        }
    }

    #[test]
    fn a_shared_crate_logs_as_the_product_whose_thread_runs_it() {
        use std::sync::Mutex;
        #[derive(Clone, Default)]
        struct Lines(Arc<Mutex<Vec<String>>>);
        impl<S: tracing::Subscriber> Layer<S> for Lines {
            fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
                let thread = std::thread::current().name().unwrap().to_owned();
                let metadata = event.metadata();
                let line = format!("{thread} {} {}", metadata.target(), metadata.level());
                self.0.lock().unwrap().push(line);
            }
        }
        let lines = Lines::default();
        let logs = tracing::Dispatch::new(
            tracing_subscriber::registry()
                .with(log_filter(BTreeMap::from([
                    ("breg", LevelFilter::ERROR),
                    ("casework", LevelFilter::INFO),
                    ("evidence", LevelFilter::WARN),
                    ("scheduling", LevelFilter::INFO),
                    ("discovery", LevelFilter::WARN),
                    ("adapter", LevelFilter::INFO),
                ])))
                .with(lines.clone()),
        );
        // The same statements on every thread, so that an answer remembered
        // for one product would show for the next.
        let products = [
            "breg",
            "casework",
            "evidence",
            "scheduling",
            "discovery",
            "adapter",
            "breg",
            "other",
        ];
        for product in products {
            let logs = logs.clone();
            let write = move || {
                tracing::dispatcher::with_default(&logs, || {
                    tracing::warn!(target: "registry_adapter_engine::route", "engine");
                    tracing::error!(target: "registry_breg_client", "client");
                    tracing::info!(target: "registry_platform_hooks", "platform");
                    tracing::info!(target: POSTURE_LOG_TARGET, "posture");
                    tracing::warn!(
                        target: registry_platform_audit::AUDIT_WRITER_LOG_TARGET,
                        "audit"
                    );
                });
            };
            let thread = std::thread::Builder::new().name(product.to_owned());
            thread.spawn(write).unwrap().join().unwrap();
        }
        assert_eq!(
            *lines.0.lock().unwrap(),
            [
                "breg registry_breg_client ERROR",
                "breg registry_platform_audit::writer WARN",
                "casework registry_platform_hooks INFO",
                "casework registry_platform_config::posture INFO",
                "casework registry_platform_audit::writer WARN",
                "evidence registry_adapter_engine::route WARN",
                "evidence registry_breg_client ERROR",
                "evidence registry_platform_audit::writer WARN",
                "scheduling registry_adapter_engine::route WARN",
                "scheduling registry_breg_client ERROR",
                "scheduling registry_platform_hooks INFO",
                "scheduling registry_platform_config::posture INFO",
                "scheduling registry_platform_audit::writer WARN",
                "discovery registry_platform_config::posture INFO",
                "discovery registry_platform_audit::writer WARN",
                "adapter registry_adapter_engine::route WARN",
                "adapter registry_platform_hooks INFO",
                "adapter registry_platform_config::posture INFO",
                "adapter registry_platform_audit::writer WARN",
                "breg registry_breg_client ERROR",
                "breg registry_platform_audit::writer WARN",
                "other registry_adapter_engine::route WARN",
                "other registry_breg_client ERROR",
                "other registry_platform_hooks INFO",
                "other registry_platform_config::posture INFO",
                "other registry_platform_audit::writer WARN",
            ]
        );
    }

    #[test]
    fn two_writers_must_not_share_an_audit_file_even_through_an_alias() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("events");
        let alias = temp.path().join("other");
        std::fs::write(&file, b"").unwrap();
        std::fs::hard_link(&file, &alias).unwrap();
        let mut resources = Resources::default();
        assert!(resources.audit(&file).is_ok());
        assert!(resources.audit(&alias).is_err());
        let future = temp.path().join("new");
        assert!(resources.audit(&future).is_ok());
        assert!(resources.audit(&temp.path().join("./new")).is_err());
        assert!(!future.exists());
    }

    #[test]
    fn service_owns_the_inventory_and_placement_only_narrows_it() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/platform/examples/service-previews/permit-review");
        let input = |args: &[&str]| {
            assignments(
                std::iter::once(root.join("service.yaml").display().to_string())
                    .chain(args.iter().map(|s| s.to_string())),
                false,
            )
        };
        assert!(
            input(&[]).is_err(),
            "functions must be explicitly hosted elsewhere"
        );
        let all = input(&["--external-functions"]).unwrap();
        assert_eq!(
            all.runtimes.keys().copied().collect::<Vec<_>>(),
            ["breg", "casework", "coordinator"]
        );
        assert!(all.runtimes["breg"].ends_with("project/runtime.yaml"));
        assert_eq!(all.workflows.len(), 1);
        let subset = input(&[
            "--external-functions",
            "--only",
            "breg",
            "--runtime",
            "breg",
            "/prepared",
        ])
        .unwrap();
        assert_eq!(subset.runtimes.len(), 1);
        assert!(subset.workflows.is_empty());
        assert_eq!(subset.runtimes["breg"], PathBuf::from("/prepared"));
        for options in [
            "--only evidence",
            "--only breg --only breg",
            "--runtime evidence /extra",
            "--only breg --runtime casework /extra",
            "--runtime breg relative",
            "--runtime breg /one --runtime breg /two",
        ] {
            let args: Vec<_> = std::iter::once("--external-functions")
                .chain(options.split_whitespace())
                .collect();
            assert!(input(&args).is_err(), "{options}");
        }
    }

    #[test]
    fn a_process_is_a_known_service_that_does_not_also_share_this_process() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/platform/examples/service-previews/permit-review");
        let input = |options: &str| {
            let service = root.join("service.yaml").display().to_string();
            assignments(
                [service, "--external-functions".to_owned()]
                    .into_iter()
                    .chain(options.split_whitespace().map(str::to_owned)),
                false,
            )
        };
        let placed = input("--process session /bin/s /s.yaml --process evidence /bin/e /e.yaml");
        assert_eq!(
            placed.unwrap().processes.into_keys().collect::<Vec<_>>(),
            ["evidence", "session"]
        );
        for options in [
            "--process functions /bin/f /f.yaml",
            "--process breg /bin/b /b.yaml",
            "--process session bin/s /s.yaml",
            "--process session /bin/s s.yaml",
            "--process session /bin/s",
            "--process session /bin/s /s.yaml --process session /bin/s /t.yaml",
        ] {
            assert!(input(options).is_err(), "{options}");
        }
    }

    #[test]
    fn a_hold_reaches_only_products_that_are_served_and_send() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/platform/examples/service-previews/permit-review");
        let input = |options: &str| {
            let service = root.join("service.yaml").display().to_string();
            assignments(
                [service, "--external-functions".to_owned()]
                    .into_iter()
                    .chain(options.split_whitespace().map(str::to_owned)),
                false,
            )
        };
        let held = |options| input(options).unwrap().held.into_iter().collect::<Vec<_>>();
        assert!(held("").is_empty());
        assert_eq!(held("--restore-hold casework"), ["casework"]);
        assert_eq!(
            held("--restore-hold all"),
            ["breg", "casework", "coordinator"]
        );
        assert_eq!(held("--only casework --restore-hold all"), ["casework"]);
        let beside = |options| {
            let placement = input(options).unwrap();
            placement
                .sending_beside_hold()
                .into_iter()
                .collect::<Vec<_>>()
        };
        assert_eq!(beside("--restore-hold casework"), ["breg", "coordinator"]);
        // Nothing to point out without a hold, or when all are held.
        for options in [
            "",
            "--restore-hold all",
            "--only casework --restore-hold casework",
        ] {
            assert!(beside(options).is_empty(), "{options}");
        }
        for options in [
            "--restore-hold",
            "--restore-hold unknown",
            "--restore-hold evidence",
            "--restore-hold casework --restore-hold casework",
            // Known, and not served here.
            "--restore-hold messaging",
            "--only casework --restore-hold breg",
            "--restore-hold all --restore-hold messaging",
        ] {
            assert!(input(options).is_err(), "{options}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_hold_is_said_at_the_start_and_every_five_minutes() {
        #[derive(Clone, Default)]
        struct Text(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Text {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let text = Text::default();
        let writer = text.clone();
        let _logs = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .json()
                .with_writer(move || writer.clone())
                .finish(),
        );
        let said_of = |product: &str, start: &str| {
            let text = String::from_utf8(text.0.lock().unwrap().clone()).unwrap();
            let products = format!("{{\"{product}\"}}");
            let held = |line: &&str| {
                let line = serde_json::from_str::<Value>(line).unwrap();
                line["level"] == "WARN"
                    && line["fields"]["products"] == products.as_str()
                    && line["fields"]["message"]
                        .as_str()
                        .unwrap()
                        .starts_with(start)
            };
            text.lines().filter(held).count()
        };
        let said = || said_of("messaging", "HELD AFTER A RESTORE");
        let wait_beside = |held: BTreeSet<_>, not_held: BTreeSet<_>, seconds| async move {
            let reminding = remind_of_hold(&held, &not_held);
            let ended = tokio::time::timeout(Duration::from_secs(seconds), reminding).await;
            assert!(ended.is_err());
        };
        let wait = |held, seconds| wait_beside(held, BTreeSet::new(), seconds);
        wait(BTreeSet::new(), 601).await;
        assert_eq!(said(), 0);
        wait(BTreeSet::from(["messaging"]), 1).await;
        assert_eq!(said(), 1);
        wait(BTreeSet::from(["messaging"]), 601).await;
        assert_eq!(said(), 1 + 3);
        assert_eq!(said_of("scheduling", "NOT HELD"), 0);
        wait_beside(
            BTreeSet::from(["messaging"]),
            BTreeSet::from(["scheduling"]),
            1,
        )
        .await;
        assert_eq!(said_of("scheduling", "NOT HELD"), 1);

        // Only Coordinator stays held after a start without the option.
        let stays = "Coordinator then stays held by its own database";
        let told = || String::from_utf8(text.0.lock().unwrap().clone()).unwrap();
        assert!(!told().contains(stays));
        wait(BTreeSet::from(["coordinator"]), 1).await;
        assert!(told().lines().last().unwrap().contains(stays));
    }

    #[test]
    fn evidence_cannot_run_in_both_places() {
        let directory = tempfile::tempdir().unwrap();
        let service = directory.path().join("service.yaml");
        std::fs::write(
            &service,
            "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\n\
             kind: RStackService\nproducts:\n  evidence:\n    projects:\n      \
             one:\n        path: evidence\n",
        )
        .unwrap();
        std::fs::create_dir(directory.path().join("evidence")).unwrap();
        std::fs::write(directory.path().join("evidence/evidence.yaml"), "").unwrap();
        let args = ["--process", "evidence", "/bin/e", "/e.yaml"].map(str::to_owned);
        let result = assignments(
            std::iter::once(service.display().to_string()).chain(args),
            false,
        );
        assert!(result
            .unwrap_err()
            .contains("already runs in the shared process"));
    }

    #[test]
    fn only_service_yaml_can_select_products() {
        for input in ["dev.yaml", "runtime.yaml", "breg", "another-service.yaml"] {
            assert_eq!(
                assignments(std::iter::once(input.to_owned()), false),
                Err("expected service.yaml")
            );
        }
    }

    /// Restart real products in this process. The arguments are those of the
    /// host, separated by newlines, for databases that are already prepared.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs COMPACT_TEST_ARGS and the prepared runtimes it names"]
    async fn real_products_restart_without_leaving_threads_or_descriptors() {
        const CYCLES: usize = 6;
        let count = |kind: &str| {
            std::fs::read_dir(format!("/proc/self/{kind}"))
                .unwrap()
                .count()
        };
        let args = std::env::var("COMPACT_TEST_ARGS").unwrap();
        let (flag, args) = take_posture(args.lines().map(str::to_owned)).unwrap();
        let posture = registry_platform_config::declared(flag.as_deref()).unwrap();
        let placement = Arc::new(assignments(args.into_iter(), false).unwrap());
        let (_, checked, _) = inspect(&placement, posture).unwrap();
        for (name, checked) in checked {
            let listener = checked.verified.listeners[0];
            let mut member = member(name, checked, placement.clone(), posture, 2);
            let mut settled = None;
            for cycle in 0..CYCLES {
                let (stop, stopping) = tokio::sync::watch::channel(false);
                let mut instance = (member.start)(stopping);
                tokio::select! {
                    () = &mut instance.served => {}
                    ended = &mut instance.ended => panic!("{name}: {:?}", ended.result),
                }
                // An idle connection is a task the server detached.
                let _idle = tokio::net::TcpStream::connect(listener).await.unwrap();
                // Leave time for callers from outside to use this instance.
                tokio::time::sleep(Duration::from_millis(500)).await;
                stop.send_replace(true);
                let ended = instance.ended.await;
                assert_eq!(ended.result, Ok(()), "{name}");
                assert!(ended.clean, "{name}");
                drop(_idle);
                tokio::time::sleep(Duration::from_millis(200)).await;
                let now = (count("task"), count("fd"));
                println!(
                    "{name} cycle {cycle}: {} threads, {} descriptors",
                    now.0, now.1
                );
                // The first cycles fill caches that belong to the process.
                if cycle == 1 {
                    settled = Some(now);
                } else if let Some(settled) = settled {
                    assert!(now.0 <= settled.0 && now.1 <= settled.1, "{name}");
                }
            }
        }
    }
}
