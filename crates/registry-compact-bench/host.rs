// SPDX-License-Identifier: Apache-2.0
//! Development-only process comparison for the five backend services.
mod packages;

use packages::Member;
use registry_platform_config::{sha256_uri, DeclaredPosture};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use tokio::{sync::watch, task::JoinSet};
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
}

impl Resources {
    fn bind(&mut self, value: &str) -> Status {
        let addr = value
            .parse::<SocketAddr>()
            .map_err(|_| "invalid listener")?;
        if !addr.ip().is_loopback() || addr.port() == 0 || !self.sockets.insert(addr) {
            return Err("use distinct fixed loopback listeners for APIs and metrics");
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
fn check_workflows(
    placement: &Placement,
    posture: DeclaredPosture,
) -> Result<Option<String>, &'static str> {
    use registry_coordinator::{definition::Definition, deployment, runtime::RuntimeConfig};
    let Some(path) = placement.runtimes.get("coordinator") else {
        return Ok(None);
    };
    let runtime = RuntimeConfig::load_with_posture(path, posture).map_err(|_| "coordinator")?;
    let prepared = deployment::config(&runtime)
        .and_then(deployment::load_workflows)
        .map_err(|_| "coordinator")?;
    let mismatch = "Coordinator workflows differ from service.yaml";
    if placement.workflows.len() != prepared.len() {
        return Err(mismatch);
    }
    let mut seen = BTreeSet::new();
    for path in &placement.workflows {
        let expected = Definition::load(path).map_err(|_| "invalid Coordinator project")?;
        let id = &expected.workflow.id;
        let package = prepared.get(id).ok_or(mismatch)?;
        // The semantic revision can stay the same across authored versions.
        // Compare the complete canonical definition that packaging stores.
        if !seen.insert(id.clone())
            || package.definition.snapshot().map_err(|_| mismatch)?
                != expected.snapshot().map_err(|_| mismatch)?
        {
            return Err(mismatch);
        }
    }
    prepared
        .validate(&runtime)
        .map_err(|_| "invalid Coordinator binding for a packaged workflow")?;
    Ok(Some(prepared.digest().to_owned()))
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

// All files are operator-prepared and kept read-only for the lifetime of the
// installation. Validate native packages before collecting placement metadata.
// Never serialize a runtime, a secret reference or a private filesystem path.
fn inspect(
    placement: &Placement,
    posture: DeclaredPosture,
) -> Result<(Value, Vec<Member>), &'static str> {
    let coordinator = check_workflows(placement, posture)?;
    let mut checked = Vec::new();
    let mut products = BTreeMap::new();
    let mut resources = Resources::default();
    let mut port = None;
    for (&name, path) in &placement.runtimes {
        let projects = &placement.projects[name];
        let (package, member) = if name == "coordinator" {
            (
                coordinator.clone().ok_or(name)?,
                Member::FromPath(name, path.clone()),
            )
        } else {
            packages::verify(name, projects.values().next().ok_or(name)?, path, posture)?
        };
        checked.push(member);
        let bytes = std::fs::read(path).map_err(|_| name)?;
        let document = registry_platform_yaml::Reader::new("runtime.yaml")
            .scan(&bytes)
            .map_err(|_| name)?
            .ok_or(name)?
            .to_json_value();
        let config = if name == "coordinator" {
            &document["deployment"]
        } else {
            &document
        };
        let bind = config["listener"]["bind"]
            .as_str()
            .ok_or("missing listener")?;
        resources.bind(bind)?;
        let mut listeners = vec![bind];
        if let Some(metrics) = config.get("metricsListener") {
            let address = metrics["bind"].as_str().ok_or("invalid metrics listener")?;
            resources.bind(address)?;
            listeners.push(address);
        }
        if name == "coordinator" {
            resources.audit(Path::new(
                config["auditFile"].as_str().ok_or("missing audit file")?,
            ))?;
            if placement.functions == ["digest-application"] {
                port = function_port(&document["connections"]["digester"]);
                if let Some(port) = port {
                    resources.bind(&format!("127.0.0.1:{port}"))?;
                }
            }
        } else if let Some(path) = config["audit"]["path"].as_str() {
            resources.audit(Path::new(path))?;
        } else if config["audit"]["destination"].as_str() != Some("stdout") {
            return Err("missing audit destination");
        }
        products.insert(
            name,
            json!({
                "projects": projects.keys().collect::<Vec<_>>(),
                "runtimeDigest": sha256_uri(&bytes),
                "packageDigest": package,
                "listeners": listeners,
            }),
        );
    }
    let report = json!({
        "declarationDigest": placement.declaration,
        "functions": placement.functions,
        "functionPort": port,
        "products": products,
        "posture": "development",
    });
    Ok((report, checked))
}

async fn stopped(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|requested| *requested).await;
}

async fn run_register(
    inputs: registry_breg::startup::StartupInputs,
    stop: watch::Receiver<bool>,
) -> Status {
    let prepared = inputs.prepare().await.map_err(|_| "breg")?;
    registry_breg::startup::serve_until_shutdown(prepared, async move {
        stopped(stop).await;
        Ok(())
    })
    .await
    .map_err(|_| "breg")
}

async fn run_evidence(
    inputs: registry_evidence::bundle::DeploymentInputs,
    stop: watch::Receiver<bool>,
) -> Status {
    use registry_evidence::{runtime::EvidenceRuntime, server};
    inputs.runtime().posture.log_startup();
    let runtime = EvidenceRuntime::initialize_from(inputs)
        .await
        .map_err(|_| "evidence")?;
    server::serve(Arc::new(runtime), stopped(stop))
        .await
        .map_err(|_| "evidence")
}

async fn run_product(
    name: &'static str,
    path: PathBuf,
    posture: DeclaredPosture,
    stop: watch::Receiver<bool>,
) -> Status {
    let shutdown = stopped(stop);
    match name {
        "breg" | "evidence" => Err("verified startup inputs required"),
        "coordinator" => {
            registry_coordinator::service::serve_from_path_until(path, posture, shutdown)
                .await
                .map_err(|_| name)
        }
        "casework" => registry_casework::serve_from_path_until(path, posture, shutdown)
            .await
            .map_err(|_| name),
        "messaging" => registry_messaging::runtime::serve_from_path_until(
            path,
            posture,
            registry_messaging::dispatch::Transports::new(),
            shutdown,
        )
        .await
        .map_err(|_| name),
        _ => Err("unknown product"),
    }
}

/// A clean exit before a stop request is also a lost service.
async fn supervise(
    mut members: JoinSet<Status>,
    stop: watch::Sender<bool>,
    signal: impl Future<Output = ()>,
) -> Status {
    let mut outcome = tokio::select! {
        result = members.join_next() => match result {
            Some(Ok(Err(name))) => Err(name),
            _ => Err("unexpected service exit"),
        },
        () = signal => Ok(()),
    };
    stop.send_replace(true);
    let drain = async {
        while let Some(result) = members.join_next().await {
            outcome = outcome.and(result.unwrap_or(Err("service task failed")));
        }
        outcome
    };
    tokio::time::timeout(Duration::from_secs(25), drain)
        .await
        .unwrap_or(Err("shutdown timeout"))
}

async fn start() -> Status {
    let mut args = std::env::args().skip(1).peekable();
    let inspect_only = args.next_if(|flag| flag == "--inspect").is_some();
    if args.next().as_deref() != Some("--development") {
        return Err("benchmark requires explicit --development");
    }
    let posture =
        registry_platform_config::declared(Some("development")).map_err(|_| "posture conflict")?;
    let placement = assignments(args, inspect_only)?;
    for (name, path) in &placement.runtimes {
        if !path.is_file() {
            return Err(name);
        }
    }
    let (report, checked) = inspect(&placement, posture)?;
    if inspect_only {
        println!("{report}");
        return Ok(());
    }
    let config = placement.runtimes;
    let mut targets = Targets::new()
        .with_target(
            registry_platform_audit::AUDIT_WRITER_LOG_TARGET,
            LevelFilter::WARN,
        )
        .with_target("registry_platform_config::posture", LevelFilter::INFO);
    for name in config.keys() {
        targets = targets.with_target(format!("registry_{name}"), LevelFilter::INFO);
    }
    tracing_subscriber::registry()
        .with(targets)
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(std::io::stderr),
        )
        .init();
    let signal = registry_platform_httpsec::shutdown_signal().map_err(|_| "signal unavailable")?;
    let (stop, listener) = watch::channel(false);
    let mut members = JoinSet::new();
    for member in checked {
        let stop = listener.clone();
        match member {
            Member::Register(inputs) => members.spawn(Box::pin(run_register(*inputs, stop))),
            Member::Evidence(inputs) => members.spawn(Box::pin(run_evidence(*inputs, stop))),
            Member::FromPath(name, path) => {
                members.spawn(Box::pin(run_product(name, path, posture, stop)))
            }
        };
    }
    supervise(members, stop, signal).await
}

#[tokio::main]
async fn main() -> ExitCode {
    match start().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("compact benchmark stopped: {reason}");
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
            let (_sender, stop) = watch::channel(false);
            assert_eq!(
                run_product(product, PathBuf::from("untrusted"), posture, stop).await,
                Err("verified startup inputs required")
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
        assert!(resources.bind("0.0.0.0:9000").is_err());
        assert!(resources.bind("127.0.0.1:0").is_err());
        assert!(resources.bind("127.0.0.1:9000").is_ok());
        assert!(resources.bind("127.0.0.1:9000").is_err());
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

    #[tokio::test]
    async fn losing_a_member_stops_its_peers_and_fails_the_run() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (stop, listener) = tokio::sync::watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            stopped(listener).await;
            tx.send(()).unwrap();
            Ok(())
        });
        tasks.spawn(async { Err("casework") });
        assert_eq!(
            supervise(tasks, stop, std::future::pending()).await,
            Err("casework")
        );
        rx.await.unwrap();
    }
}
