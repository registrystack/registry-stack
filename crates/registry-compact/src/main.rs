// SPDX-License-Identifier: Apache-2.0
//! Serve several products from one process, each on a runtime of its own, with
//! its own listener, authentication, storage and audit. Sharing the process
//! trades isolation for memory. Under production, the default, every product
//! refuses what its own server refuses.
mod instance;
mod packages;
mod refusal;
mod supervisor;

use packages::{Member, Verified};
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
use tokio::sync::mpsc;
use tracing_subscriber::{
    filter::{LevelFilter, Targets},
    prelude::*,
};

const PRODUCTS: [&str; 5] = ["breg", "casework", "coordinator", "messaging", "evidence"];
type Status = Result<(), &'static str>;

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
}

fn assignments(
    mut args: impl Iterator<Item = String>,
    inspecting: bool,
) -> Result<Placement, &'static str> {
    use registry_platform_config::service_compiler::{plan, Options};
    let file = PathBuf::from(args.next().ok_or("expected service.yaml")?);
    if !file.ends_with("service.yaml") {
        return Err("expected service.yaml");
    }
    let mut only = BTreeSet::new();
    let mut overrides = BTreeMap::new();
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
            "--workspace-root" if workspace.is_none() => {
                workspace = Some(PathBuf::from(args.next().ok_or("missing workspace root")?));
            }
            "--external-functions" if !external_functions => external_functions = true,
            _ => return Err("unknown or repeated placement option"),
        }
    }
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
    Ok(Placement {
        runtimes: members,
        projects,
        declaration,
        functions,
        workflows,
    })
}

// In this laboratory the prepared files are private and fixed for the run.
// Check the native definitions, since service project names may be aliases.
fn verify_coordinator(
    path: &Path,
    workflows: &[PathBuf],
    posture: DeclaredPosture,
) -> Result<Verified, String> {
    use registry_coordinator::{definition::Definition, deployment, runtime::RuntimeConfig};
    let runtime =
        RuntimeConfig::load_with_posture(path, posture).map_err(|error| error.to_string())?;
    let deployment = deployment::config(&runtime).map_err(|error| error.to_string())?;
    let prepared = deployment::load_workflows(deployment).map_err(|error| error.to_string())?;
    let mismatch = "workflows differ from service.yaml";
    if workflows.len() != prepared.len() {
        return Err(mismatch.to_owned());
    }
    let mut seen = BTreeSet::new();
    for path in workflows {
        let expected = Definition::load(path).map_err(|error| error.to_string())?;
        let id = &expected.workflow.id;
        let package = prepared.get(id).ok_or(mismatch)?;
        // The semantic revision can stay the same across authored versions.
        // Compare the complete canonical definition that packaging stores.
        if !seen.insert(id.clone())
            || package.definition.snapshot().map_err(|_| mismatch)?
                != expected.snapshot().map_err(|_| mismatch)?
        {
            return Err(mismatch.to_owned());
        }
    }
    prepared
        .validate(&runtime)
        .map_err(|error| error.to_string())?;
    Ok(Verified {
        package: prepared.digest().to_owned(),
        listeners: std::iter::once(deployment.listener.bind.socket_addr())
            .chain(
                deployment
                    .metrics_listener
                    .map(|metrics| metrics.bind.socket_addr()),
            )
            .collect(),
        audit: Some(deployment.audit_path.clone()),
        stop_within: COORDINATOR_STOP,
        log_level: LevelFilter::INFO,
        member: Member::FromPath(path.to_owned()),
    })
}

/// One attempt of ten seconds and the five its lease grants to record it.
const COORDINATOR_STOP: Duration = Duration::from_secs(15);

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

/// Verify one selected product. The first start and every restart go through
/// here, so a package that no longer matches its project never serves.
fn check(
    name: &'static str,
    placement: &Placement,
    posture: DeclaredPosture,
) -> Result<Checked, String> {
    let path = &placement.runtimes[name];
    let runtime_digest = std::fs::read(path)
        .map(|bytes| sha256_uri(&bytes))
        .map_err(|error| format!("cannot read its runtime.yaml: {error}"))?;
    let verified = if name == "coordinator" {
        verify_coordinator(path, &placement.workflows, posture)?
    } else {
        let project = placement.projects[name].values().next();
        packages::verify(name, project.ok_or("missing project")?, path, posture)?
    };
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
        tracing::info!(
            product = name,
            started_with = package,
            package_digest = %current.verified.package,
            "restarting with another package that matches its project"
        );
    }
    Ok(current.verified.member)
}

fn local_function_port(placement: &Placement) -> Result<Option<u16>, &'static str> {
    let Some(path) = placement.runtimes.get("coordinator") else {
        return Ok(None);
    };
    if placement.functions != ["digest-application"] {
        return Ok(None);
    }
    let unreadable = "coordinator: cannot read its function binding";
    let bytes = std::fs::read(path).map_err(|_| unreadable)?;
    let document = registry_platform_yaml::Reader::new("runtime.yaml")
        .scan(&bytes)
        .map_err(|_| unreadable)?
        .ok_or(unreadable)?
        .to_json_value();
    Ok(function_port(&document["connections"]["digester"]))
}

// All files are operator-prepared and kept read-only for the lifetime of the
// installation. Validate native packages before collecting placement metadata.
// Never serialize a runtime, a secret reference or a private filesystem path.
fn inspect(
    placement: &Placement,
    posture: DeclaredPosture,
) -> Result<(Value, BTreeMap<&'static str, Checked>), String> {
    let mut members = BTreeMap::new();
    let mut products = BTreeMap::new();
    let mut resources = Resources::default();
    for &name in placement.runtimes.keys() {
        let checked =
            check(name, placement, posture).map_err(|reason| format!("{name}: {reason}"))?;
        let verified = &checked.verified;
        verified
            .listeners
            .iter()
            .try_for_each(|listener| resources.bind(*listener))
            .and_then(|()| match &verified.audit {
                Some(path) => resources.audit(path),
                None => resources.audit_to_stdout(),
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
    let port = local_function_port(placement)?;
    if let Some(port) = port {
        resources.bind(([127, 0, 0, 1], port).into())?;
    }
    let stop_within = drain_bound(members.values().map(|member| member.verified.stop_within));
    let report = json!({
        "declarationDigest": placement.declaration,
        "functions": placement.functions,
        "functionPort": port,
        "products": products,
        "posture": posture.posture.as_str(),
        "stopSeconds": stop_within.as_secs_f64().ceil() as u64,
    });
    Ok((report, members))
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
    serve_until_shutdown(prepared, async move {
        stopped(stop).await;
        Ok(())
    })
    .await
    .map_err(|error| refusal::breg(error, path))
}

async fn run_evidence(
    inputs: registry_evidence::bundle::DeploymentInputs,
    stop: Stop,
) -> Result<(), String> {
    use registry_evidence::{runtime::EvidenceRuntime, server};
    inputs.runtime().posture.log_startup();
    let runtime = EvidenceRuntime::initialize_from(inputs)
        .await
        .map_err(|error| error.to_string())?;
    server::serve(Arc::new(runtime), stopped(stop))
        .await
        .map_err(|error| error.to_string())
}

async fn run_product(
    name: &'static str,
    path: PathBuf,
    posture: DeclaredPosture,
    stop: Stop,
) -> Result<(), String> {
    let shutdown = stopped(stop);
    match name {
        "breg" | "evidence" => Err("verified startup inputs required".to_owned()),
        "coordinator" => {
            registry_coordinator::service::serve_from_path_until(path, posture, shutdown)
                .await
                .map_err(|error| error.to_string())
        }
        "casework" => registry_casework::serve_from_path_until(path, posture, shutdown)
            .await
            .map_err(|error| refusal::casework(&error)),
        "messaging" => registry_messaging::runtime::serve_from_path_until(
            path,
            posture,
            registry_messaging::dispatch::Transports::new(),
            shutdown,
        )
        .await
        .map_err(refusal::messaging),
        _ => Err("unknown product".to_owned()),
    }
}

/// Two worker threads per product, unless `TOKIO_WORKER_THREADS` sets a total
/// for the process to share.
fn workers(total: Option<usize>, products: usize) -> usize {
    total.map_or(2, |total| (total / products).max(1))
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
        instance::start(name, workers, listeners[0], move || async move {
            let member = match first {
                Some(member) => member,
                None => check_again(name, &placement, posture, &reviewed.0, &reviewed.1)?,
            };
            match member {
                Member::Register(inputs) => {
                    Box::pin(run_register(*inputs, &placement.runtimes[name], stop)).await
                }
                Member::Evidence(inputs) => Box::pin(run_evidence(*inputs, stop)).await,
                Member::FromPath(path) => Box::pin(run_product(name, path, posture, stop)).await,
            }
        })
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

/// Pass every stop request on. The handlers are installed before anything
/// starts, and again for the next request once one has arrived.
fn stop_requests() -> Result<mpsc::Receiver<()>, &'static str> {
    let unavailable = "stop signal handlers are unavailable";
    let mut next = Box::pin(registry_platform_httpsec::shutdown_signal().map_err(|_| unavailable)?);
    let (request, requests) = mpsc::channel(1);
    tokio::spawn(async move {
        loop {
            next.as_mut().await;
            let following = registry_platform_httpsec::shutdown_signal();
            if request.send(()).await.is_err() {
                return;
            }
            match following {
                Ok(signal) => next.set(signal),
                Err(_) => return,
            }
        }
    });
    Ok(requests)
}

/// Each product at the level its own server would use. All lines go to
/// standard error, which keeps standard output for audit entries. The thread
/// name tells which product wrote a line, also for shared crates.
fn log_targets(levels: &BTreeMap<&'static str, LevelFilter>) -> Targets {
    let shared = levels.values().max().copied().unwrap_or(LevelFilter::INFO);
    levels
        .iter()
        .map(|(name, level)| (format!("registry_{name}"), *level))
        .collect::<Targets>()
        .with_target(module_path!(), LevelFilter::INFO)
        .with_target("registry_platform_config::posture", shared)
        .with_target(
            registry_platform_audit::AUDIT_WRITER_LOG_TARGET,
            LevelFilter::WARN,
        )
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

async fn start() -> Result<(), String> {
    let (flag, args) = take_posture(std::env::args().skip(1))?;
    let mut args = args.into_iter().peekable();
    let inspect_only = args.next_if(|flag| flag == "--inspect").is_some();
    let posture = registry_platform_config::declared(flag.as_deref()).map_err(|error| {
        format!(
            "{}: {} {}",
            error.code(),
            error.message(),
            error.suggested_action()
        )
    })?;
    let placement = Arc::new(assignments(args, inspect_only)?);
    let (report, checked) = inspect(&placement, posture)?;
    if inspect_only {
        println!("{report}");
        return Ok(());
    }
    refuse_core_dumps()?;
    let levels = checked
        .iter()
        .map(|(name, checked)| (*name, checked.verified.log_level))
        .collect();
    tracing_subscriber::registry()
        .with(log_targets(&levels))
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_thread_names(true)
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(std::io::stderr),
        )
        .init();
    let signals = stop_requests()?;
    // Whatever already holds a listener would answer in the product's place.
    for (name, checked) in &checked {
        for listener in &checked.verified.listeners {
            std::net::TcpListener::bind(listener)
                .map_err(|error| format!("{name}: could not bind {listener}: {error}"))?;
        }
    }
    let total = std::env::var("TOKIO_WORKER_THREADS")
        .ok()
        .and_then(|total| total.parse().ok());
    let workers = workers(total, checked.len());
    tracing::info!(
        products = ?levels.keys().collect::<Vec<_>>(),
        posture = posture.posture.as_str(),
        "starting the products that share this process"
    );
    let members = checked
        .into_iter()
        .map(|(name, checked)| member(name, checked, placement.clone(), posture, workers))
        .collect();
    supervise(members, Restarts::HOST, signals).await
}

// This runtime only supervises. Each product brings its own.
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match start().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("registry-compact stopped: {reason}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn inspected_packages_cannot_be_reopened_through_the_path_only_runner() {
        let posture = registry_platform_config::declared(Some("development")).unwrap();
        for product in ["breg", "evidence"] {
            let (_sender, stop) = tokio::sync::watch::channel(false);
            assert_eq!(
                run_product(product, PathBuf::from("untrusted"), posture, stop).await,
                Err("verified startup inputs required".to_owned())
            );
        }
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
        let targets = log_targets(&BTreeMap::from([
            ("breg", Level::ERROR),
            ("evidence", Level::WARN),
        ]));
        let shows = |target, level| targets.would_enable(target, &level);
        assert!(!shows("registry_breg::startup", tracing::Level::WARN));
        assert!(shows("registry_evidence::server", tracing::Level::WARN));
        assert!(!shows("registry_evidence::server", tracing::Level::INFO));
        assert!(!shows("registry_casework", tracing::Level::ERROR));
        assert!(!shows("hyper", tracing::Level::ERROR));
        assert!(shows(
            registry_platform_audit::AUDIT_WRITER_LOG_TARGET,
            tracing::Level::WARN
        ));
        assert!(shows(module_path!(), tracing::Level::INFO));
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
        let (_, checked) = inspect(&placement, posture).unwrap();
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
