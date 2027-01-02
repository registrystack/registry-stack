// SPDX-License-Identifier: Apache-2.0
//! The development runner behind `rstack dev`. The launcher stays a plain
//! bootstrap binary that links no database, HTTP server, or signing library,
//! so each product CLI that `rstack dev` supports links this crate behind the
//! hidden [`COMMAND`] subcommand and the launcher execs that host. `check`
//! and `start` run in the CLI of the plan's first product in the order breg,
//! casework, evidence, notifications, because the plan needs that CLI anyway. `status`, `token`, and
//! `stop` run in the first host available: a run keeps its state in its run
//! directory, so any host of the same release serves a run another host
//! started. This crate links no product crate; it drives each product through
//! that product's own CLI and runtime binaries.

mod bindings;
mod breg_contract;
mod breg_run;
pub use breg_run::{breg_test_actor_token, BregRun};
mod browser;
mod connections;
mod database;
mod dev_facts;
mod docker;
mod esignet_preview;
mod esignet_run;
mod explain;
mod external_breg;
mod function_host;
pub(crate) mod guard;
mod issuer;
mod journey;
mod journey_session;
mod locks;
mod migrations;
mod owner_report;
pub(crate) mod plan;
mod ports;
mod preview;
mod preview_export;
mod products;
mod recovery;
mod refusal_steps;
mod reload;
mod retained_proof;
mod roles;
#[cfg(feature = "schema")]
pub mod schema;
pub mod selected_binary;
mod service_provision;
mod session_run;
mod shared_sign_in;
mod sinks;

use anyhow::{ensure, Context, Result};
use registry_platform_config::service_projects::UnstartedFlow;
use registry_platform_config::{
    declared, DeclaredPosture, Posture, PostureError, PostureSource, DEVELOPMENT, POSTURE_ENV,
};
use registry_platform_yaml::{Diagnostic, Report};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use zeroize::Zeroizing;

use self::{
    browser::BrowserServer,
    database::{Database, RecoveryIdentity},
    docker::{Docker, Image},
    issuer::Issuer,
    locks::FileLock,
    plan::{Plan, Product},
    products::{ProductRunner, SchemaPerson},
};

/// Exit codes of the `rstack` launcher: a domain refusal, a malformed
/// invocation, and an operational failure.
const DOMAIN_REFUSAL_EXIT: u8 = 1;
const USAGE_EXIT: u8 = 2;
const OPERATIONAL_FAILURE_EXIT: u8 = 3;
/// The `apiVersion` and `kind` a `--format json` check report opens with.
const CHECK_REPORT_API_VERSION: &str = "id.registrystack.org/formats/breg/ctl-report/v1alpha1";
const CHECK_REPORT_KIND: &str = "BRegCtlReport";
const SCHEMA: &str = "registry.rstack.dev.v1";
const ERROR_SCHEMA: &str = "registry.rstack.error.v1";
const DATABASE_URL: &str = "RSTACK_DEV_DATABASE_URL";
const RECOVERY_SLOT: &str = "RSTACK_DEV_RECOVERY_SLOT";

fn recovery_slot() -> Result<Option<String>> {
    let Some(slot) = env::var_os(RECOVERY_SLOT) else {
        return Ok(None);
    };
    let slot = slot
        .into_string()
        .map_err(|_private_slot_value| anyhow::anyhow!("invalid {RECOVERY_SLOT}"))?;
    ensure!(
        run_dir_name(&slot),
        "{RECOVERY_SLOT} must be a fresh 32-digit lower-case hexadecimal identifier"
    );
    Ok(Some(slot))
}

/// The run-directory file recording that the run began starting a Mailpit
/// container, so recovery knows to ask Docker for it.
const MAILPIT_MARKER: &str = "mailpit";
const CA_FILE: &str = "RSTACK_DEV_DATABASE_CA";
const REPORT: &str = "report.json";
const POSTGRES_IDENTITY: &str = "postgres-identity.json";
const ASK_VERIFIED: &str = "ask-verified";
/// How long the supervisor retries releasing a run's resources before it
/// leaves them for `rstack dev stop --recover`.
const CLEANUP_BUDGET: Duration = Duration::from_secs(60);
const CLEANUP_PAUSE: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(100);
/// How long a command waits for a run that has ended to release its project.
const PROJECT_RELEASE_WAIT: Duration = Duration::from_secs(10);
// A capture can contain the 1 MiB development plan after JSON escaping,
// selections derived from a second 1 MiB journeys document, facts selected
// from the bounded 4 MiB Casework authoring report, and the remaining paths
// and authority metadata. Keep headroom for those representations while
// retaining one hard bound for both writing and restoring the private input.
const MAXIMUM_CAPTURED_INPUT_BYTES: u64 =
    16 * registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64;
const MAXIMUM_RUN_REPORT_BYTES: u64 = 512 * 1024;

/// The hidden subcommand under which each hosting product CLI runs this
/// runner. `rstack dev` execs `<host CLI> rstack-dev <action> [options] --
/// <project or run ID>`, and the supervisor and guard re-enter the same host
/// under it.
pub const COMMAND: &str = "rstack-dev";

/// The arguments of the hidden `rstack-dev` subcommand a hosting product CLI
/// adds. Pass them to [`run`].
#[derive(clap::Args, Debug)]
pub struct Args {
    #[command(subcommand)]
    entry: Entry,
}

#[derive(clap::Subcommand, Debug)]
enum Entry {
    #[command(hide = true)]
    HostedFunctionCall(function_host::FunctionCall),
    #[command(hide = true)]
    HostedFunctionIdentity(function_host::FunctionIdentity),
    #[command(hide = true)]
    HostedServiceProvision(registry_platform_provision::cli::FunctionProvisionArgs),
    Check {
        /// Refuse unaccepted warnings. Development posture listings do not count.
        #[arg(long)]
        deny_warnings: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum)]
        owner_report_format: Option<owner_report::Format>,
        /// Plan directory, or the saved JSON file when an owner report format is selected.
        project: PathBuf,
    },
    Start {
        #[arg(long)]
        public_origin: Option<String>,
        #[arg(long)]
        application_root: Option<PathBuf>,
        #[arg(long)]
        ttl: Option<String>,
        #[arg(long)]
        clean: bool,
        #[arg(long)]
        no_watch: bool,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        json: bool,
        project: PathBuf,
    },
    Issuer {
        #[arg(long)]
        ttl: Option<String>,
        #[arg(long)]
        json: bool,
        project: PathBuf,
    },
    ExportPreview {
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        json: bool,
        project: PathBuf,
    },
    Status {
        #[arg(long)]
        json: bool,
        target: PathBuf,
    },
    Flow {
        project: String,
        #[arg(long, requires = "key")]
        process: Option<String>,
        #[arg(long, requires = "process")]
        key: Option<String>,
        #[arg(long, conflicts_with = "process", required_unless_present = "process")]
        flow_run_id: Option<Uuid>,
        #[arg(long)]
        json: bool,
        run_id: String,
    },
    Token {
        #[arg(long = "as")]
        person: String,
        #[arg(long)]
        json: bool,
        run_id: String,
    },
    Stop {
        #[arg(long)]
        recover: bool,
        #[arg(long, conflicts_with = "recover")]
        clean: bool,
        #[arg(long)]
        json: bool,
        run_id: String,
    },
    /// The run supervisor `start` spawns; it owns the run until it stops.
    Supervisor { root: PathBuf },
    /// The process guard the supervisor spawns around each workload.
    Guard(guard::Args),
}

#[derive(Deserialize, Serialize)]
struct RunInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authored_digests: Option<plan::AuthoredDigests>,
    run_id: String,
    project: PathBuf,
    #[serde(default)]
    application_root: Option<PathBuf>,
    #[serde(default)]
    application_node: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preview: Option<preview::Build>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preview_review_source: Option<products::PreviewReviewSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_binary: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_origin: Option<String>,
    /// Captured from the service projection for the supervisor's preflight.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    automatic_review: bool,
    /// The Flow projects the run leaves out, for its reports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unstarted_flows: Vec<UnstartedFlow>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    flows: BTreeMap<String, PathBuf>,
    #[serde(deserialize_with = "deserialize_captured_plan")]
    plan: Plan,
    #[serde(default)]
    scenarios: Vec<plan::Journey>,
    #[serde(default)]
    scenario_digest: String,
    ttl_seconds: u64,
    schema_people: Vec<SchemaPerson>,
    breg_authority: Option<BregAuthority>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    breg_projects: BTreeMap<registry_platform_yaml::LocalId, BregAuthority>,
    casework_principals: BTreeMap<String, String>,
    binaries: BTreeMap<Product, Binaries>,
    /// No administrator URL was given, so the run starts its own PostgreSQL
    /// server in a Docker container labelled with the run ID and removes it
    /// when the run ends.
    #[serde(default)]
    managed_database: bool,
    #[serde(default)]
    project_key: Option<String>,
    #[serde(default)]
    clean: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    no_watch: bool,
    #[serde(default)]
    strict: bool,
    /// When true, the supervisor runs only the loopback development issuer
    /// (JWKS + OAuth token endpoint with RFC 8693 token exchange) and starts
    /// no products or databases.
    #[serde(default)]
    issuer_only: bool,
}

impl RunInput {
    fn breg_authority_for(&self, entry: &plan::ProductPlan) -> Option<&BregAuthority> {
        entry.id.as_ref().map_or_else(
            || self.breg_authority.as_ref(),
            |id| self.breg_projects.get(id),
        )
    }

    fn project_state(&self, root: &Path) -> Option<PathBuf> {
        self.project_key
            .as_ref()
            .map(|key| root.with_file_name(format!("development-project-{key}")))
    }

    /// Whether any product in the plan keeps its data in PostgreSQL. Evidence
    /// holds no database, so a plan of Evidence alone needs neither a server
    /// nor Docker.
    fn needs_database(&self) -> bool {
        !self.flows.is_empty()
            || self
                .plan
                .products
                .iter()
                .any(|entry| entry.product.needs_database())
    }

    fn requires_postgis(&self) -> bool {
        self.breg_authority
            .iter()
            .chain(self.breg_projects.values())
            .any(|authority| authority.requires_postgis)
    }
}

#[derive(Deserialize, Serialize)]
struct BregAuthority {
    principal: String,
    purpose: bool,
    requires_postgis: bool,
    /// The compiled project declares encrypted fields, so the run draws its
    /// own development data key.
    encrypts_fields: bool,
    named_clients: BTreeSet<String>,
    #[serde(default)]
    access_profiles: BTreeSet<String>,
}

#[derive(Deserialize, Serialize)]
struct Binaries {
    tool: PathBuf,
    runtime: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum WorkerReply {
    Ready {
        report: Value,
    },
    Failed {
        error: String,
        /// The environment failed rather than the project or plan, so the
        /// supervisor reports the operational class.
        #[serde(default)]
        operational: bool,
    },
}

impl WorkerReply {
    fn failed(error: &anyhow::Error) -> Self {
        Self::failure(format!("{error:#}"), is_operational(error))
    }

    fn failure(error: String, operational: bool) -> Self {
        Self::Failed { error, operational }
    }
}

/// The supervisor's error for a failure its worker reported, in the class the
/// worker gave it.
fn restore_failure(error: String, operational: bool) -> anyhow::Error {
    if operational {
        Operational(error).into()
    } else {
        anyhow::anyhow!(error)
    }
}

/// A run that cannot finish by itself: its supervisor is gone, or cleanup
/// gave up. `facts` carries what an operator needs to release it by hand.
#[derive(Debug, thiserror::Error)]
#[error("{}", recovery_message(run_id, facts))]
struct RecoveryNeeded {
    run_id: String,
    facts: Value,
}

fn clean_after_recovery_hint(run_id: &str) -> String {
    format!("After recovery, run rstack dev stop {run_id} --clean only if you want to delete this project's retained development data.")
}

fn recovery_message(run_id: &str, facts: &Value) -> String {
    let mut text = if let Some(reason) = facts["reason"].as_str() {
        format!("run {run_id} could not be recovered: {reason}; release these resources by hand")
    } else if let Some(detail) = facts["detail"].as_str() {
        format!(
            "run {run_id} gave up cleanup after {} seconds ({detail}). Run rstack dev stop {run_id} --recover, or release these resources by hand. {}",
            CLEANUP_BUDGET.as_secs(),
            clean_after_recovery_hint(run_id)
        )
    } else {
        format!(
            "run {run_id} lost its supervisor before cleanup; run rstack dev stop {run_id} --recover or release these resources by hand"
        )
    };
    let mut line = |entry: String| {
        text.push_str("\n  ");
        text.push_str(&entry);
    };
    if let Some(directory) = facts["run_directory"].as_str() {
        line(format!("run directory {directory}"));
    }
    if let Some(container) = facts["container"].as_str() {
        line(format!(
            "PostgreSQL container {container}, label {}={run_id}",
            docker::LABEL
        ));
    }
    if let Some(container) = facts["mailpit"].as_str() {
        line(format!(
            "Mailpit container {container}, label {}={run_id}",
            docker::LABEL
        ));
    }
    for process in facts["processes"].as_array().into_iter().flatten() {
        let name = process["product"]
            .as_str()
            .map(|name| format!("{name:?}"))
            .or_else(|| process["application"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "?".to_owned());
        line(format!(
            "process {} pid {} pgid {}",
            name, process["pid"], process["pgid"]
        ));
    }
    for object in facts["objects"].as_array().into_iter().flatten() {
        let roles: Vec<_> = object["roles"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        line(format!(
            "{} database {} roles {}",
            object["label"].as_str().unwrap_or("?"),
            object["database"].as_str().unwrap_or("?"),
            roles.join(", ")
        ));
    }
    for name in facts["databases_and_roles"]
        .as_array()
        .into_iter()
        .flatten()
    {
        line(format!("database or role {}", name.as_str().unwrap_or("?")));
    }
    if let Some(key) = facts["field_encryption_key"].as_str() {
        line(format!("development field-encryption key {key}"));
    }
    if let Some(reason) = facts["unavailable"].as_str() {
        line(format!("some facts are unavailable: {reason}"));
    }
    text
}

/// Recovery facts include the guarded processes and either the attached
/// database objects or the managed container name. The managed volume
/// belongs to the project and survives the run.
fn lost_supervisor_facts(root: &Path, run_id: &str) -> Value {
    let mut facts = json!({
        "kind": "lost-supervisor",
        "run_directory": root,
        "processes": recorded_processes(root),
        "objects": [],
    });
    match captured_input(root).map(|input| input.managed_database) {
        Ok(true) => facts["container"] = json!(docker::container_name(run_id)),
        Ok(false) => match provisioned_objects(root, run_id) {
            Ok(objects) => facts["objects"] = json!(objects),
            Err(error) => facts["unavailable"] = json!(format!("{error:#}")),
        },
        Err(error) => facts["unavailable"] = json!(format!("{error:#}")),
    }
    if root.join(MAILPIT_MARKER).exists() {
        facts["mailpit"] = json!(docker::mailpit_name(run_id));
    }
    name_field_key(root, &mut facts);
    facts
}

fn captured_input(root: &Path) -> Result<RunInput> {
    read_run_input(root).context("cannot read the captured development plan")
}

/// Name, never read, the development data key a run left behind.
fn name_field_key(root: &Path, facts: &mut Value) {
    if let Some(key) = products::field_key_file(root) {
        facts["field_encryption_key"] = json!(key);
    }
}

fn recorded_processes(root: &Path) -> Value {
    read_json::<Value>(&root.join("processes.json"), MAXIMUM_RUN_REPORT_BYTES)
        .ok()
        .filter(Value::is_array)
        .unwrap_or_else(|| json!([]))
}

/// Each database the run's plan provisions.
fn provisioned_databases(root: &Path) -> Result<Vec<database::RunDatabase>> {
    let input = captured_input(root)?;
    let mut databases = Vec::new();
    for entry in &input.plan.products {
        match entry.product {
            Product::Breg => {
                let authority = input.breg_authority_for(entry);
                for rehearsal in [true, false] {
                    databases.push(database::RunDatabase {
                        label: entry.database_label(rehearsal),
                        spatial: authority.is_some_and(|authority| authority.requires_postgis),
                        access_profiles: Some(
                            authority
                                .map(|authority| authority.access_profiles.clone())
                                .unwrap_or_default(),
                        ),
                    });
                }
            }
            product if product.needs_database() => databases.push(
                database::RunDatabase::without_policy_roles(entry.database_label(false)),
            ),
            _ => {}
        }
    }
    if input.session_binary.is_some() {
        databases.push(database::RunDatabase::without_policy_roles(
            database::SESSION_LABEL,
        ));
    }
    for id in input.flows.keys() {
        databases.push(database::RunDatabase::without_policy_roles(
            products::flow::label(id),
        ));
    }
    Ok(databases)
}

/// The names of each database a lost managed run created for itself alone.
/// The kept volume retains the others.
fn per_run_object_names(root: &Path, run_id: &str) -> Result<Vec<Vec<String>>> {
    provisioned_databases(root)?
        .iter()
        .filter(|provisioned| database::is_rehearsal_label(&provisioned.label))
        .map(|provisioned| database::run_object_names(run_id, provisioned))
        .collect()
}

fn provisioned_objects(root: &Path, run_id: &str) -> Result<Vec<Value>> {
    provisioned_databases(root)?
        .iter()
        .map(|provisioned| {
            let mut names = database::run_object_names(run_id, provisioned)?;
            let database = names.pop().context("run has no database name")?;
            Ok(json!({"label": provisioned.label, "database": database, "roles": names}))
        })
        .collect()
}

#[derive(Default)]
struct LiveRuns {
    ids: Vec<String>,
    error: Option<anyhow::Error>,
}

/// Collect live supervisors even if one candidate cannot be inspected.
fn live_run_ids(base: &Path) -> Result<LiveRuns> {
    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(LiveRuns::default()),
        Err(error) => return Err(error).context("cannot inspect development state"),
    };
    let mut runs = LiveRuns::default();
    for entry in entries {
        match live_run_id(entry) {
            Ok(Some(id)) => runs.ids.push(id),
            Ok(None) => {}
            Err(error) => {
                runs.error.get_or_insert(error);
            }
        }
    }
    runs.ids.sort();
    Ok(runs)
}

fn live_run_id(entry: io::Result<fs::DirEntry>) -> Result<Option<String>> {
    let entry = entry.context("cannot read a development state entry")?;
    let Ok(id) = entry.file_name().into_string() else {
        return Ok(None);
    };
    if !run_dir_name(&id) || !entry.file_type()?.is_dir() {
        return Ok(None);
    }
    let root = entry.path();
    match fs::symlink_metadata(root.join("worker.lock")) {
        Ok(lock) => ensure!(lock.is_file(), "run supervisor lock is not a regular file"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("cannot inspect the run supervisor lock"),
    }
    match supervisor_running(&root) {
        Ok(running) => Ok(running.then_some(id)),
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|cause| cause.kind() == io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// One line telling an operator who starts a run that others are live.
fn live_run_notice(ids: &[String]) -> Option<String> {
    let (first, rest) = ids.split_first()?;
    Some(if rest.is_empty() {
        format!("rstack dev: run {first} is still live; stop it with rstack dev stop {first}")
    } else {
        format!(
            "rstack dev: {} runs are still live ({}); stop one with rstack dev stop {first}",
            ids.len(),
            ids.join(", ")
        )
    })
}

/// The supervisor's log line for a panic: its message and where it happened.
fn panic_line(
    payload: &(dyn std::any::Any + Send),
    location: Option<&std::panic::Location<'_>>,
) -> String {
    let message = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("a non-text payload");
    let message = message.replace('\n', " ");
    match location {
        Some(at) => format!(
            "rstack dev: supervisor panicked at {}:{}: {message}",
            at.file(),
            at.line()
        ),
        None => format!("rstack dev: supervisor panicked: {message}"),
    }
}

/// Name the variable that fixes a PostgreSQL server certificate the run does
/// not trust.
fn with_ca_hint(error: anyhow::Error) -> anyhow::Error {
    let unknown_issuer = error
        .chain()
        .any(|cause| format!("{cause} {cause:?}").contains("UnknownIssuer"));
    if unknown_issuer {
        operational(anyhow::anyhow!(
            "{error:#}; the server's certificate is not signed by a CA this run trusts, so set {CA_FILE} to the file holding the server's CA certificate"
        ))
    } else {
        error
    }
}

/// Run `attempt` until it succeeds or `budget` has passed, pausing between
/// failures and calling `failed` after each. Returns the last failure.
fn retry_cleanup(
    budget: Duration,
    pause: Duration,
    mut attempt: impl FnMut() -> Result<()>,
    mut failed: impl FnMut(),
) -> Result<()> {
    let deadline = Instant::now() + budget;
    loop {
        match attempt() {
            Ok(()) => return Ok(()),
            Err(error) => {
                failed();
                if Instant::now() >= deadline {
                    return Err(error);
                }
            }
        }
        thread::sleep(pause);
    }
}

/// The failure left when cleanup cannot finish: the run's resources stay
/// behind for `rstack dev stop --recover`.
fn cleanup_gave_up(root: &Path, run_id: &str, cause: &anyhow::Error) -> RecoveryNeeded {
    let mut facts = lost_supervisor_facts(root, run_id);
    facts["detail"] = json!(format!("{cause:#}"));
    RecoveryNeeded {
        run_id: run_id.to_owned(),
        facts,
    }
}

/// The wall clock decides expiry, because the monotonic clock stops while a
/// laptop sleeps.
fn expired(now_unix: u64, expires_at: u64) -> bool {
    now_unix >= expires_at
}

fn startup_error(root: &Path, run_id: &str, error: anyhow::Error) -> anyhow::Error {
    if root.exists() {
        let mut facts = lost_supervisor_facts(root, run_id);
        facts["detail"] = json!(format!("{error:#}"));
        RecoveryNeeded {
            run_id: run_id.to_owned(),
            facts,
        }
        .into()
    } else {
        error
    }
}

fn require_development(
    declaration: Result<DeclaredPosture, PostureError>,
) -> std::result::Result<(), (&'static str, &'static str, &'static str)> {
    match declaration {
        Err(error) => Err((
            error.code(),
            error.message(),
            "Unset REGISTRY_STACK_POSTURE, or set it to development.",
        )),
        Ok(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Environment,
        }) => Err((
            "platform.posture.conflict",
            "rstack dev runs development processes",
            "Unset REGISTRY_STACK_POSTURE, or set it to development.",
        )),
        Ok(_) => Ok(()),
    }
}

/// Run one `rstack-dev` entry inside its hosting product CLI.
pub fn run(args: Args, stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    let (machine, outcome) = match args.entry {
        Entry::HostedFunctionCall(args) => return function_host::call(args, stdout, stderr),
        Entry::HostedFunctionIdentity(args) => {
            return function_host::identity(args, stdout, stderr)
        }
        Entry::HostedServiceProvision(args) => return service_provision::run(args, stdout, stderr),
        Entry::Supervisor { root } => {
            // The CLI panic hook exits immediately. In the supervisor, unwind
            // so its startup boundary can release the run, and record the
            // panic in the supervisor log, which is its stderr.
            std::panic::set_hook(Box::new(|info| {
                eprintln!("{}", panic_line(info.payload(), info.location()));
            }));
            return match worker(&root, stdout) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("rstack dev: supervisor failed: {error:#}");
                    let _ = reply(stdout, &WorkerReply::failed(&error));
                    ExitCode::from(OPERATIONAL_FAILURE_EXIT)
                }
            };
        }
        Entry::Guard(args) => return guard::run(args),
        Entry::Check {
            project,
            deny_warnings,
            json,
            owner_report_format,
        } => {
            if let Some(format) = owner_report_format {
                let (report, mut exit) = owner_report::check_file(&project, format);
                if exit == 0
                    && deny_warnings
                    && registry_platform_config::has_denied_warnings(report.diagnostics())
                {
                    exit = DOMAIN_REFUSAL_EXIT;
                }
                return ExitCode::from(write_check_report(
                    report,
                    exit,
                    json,
                    stdout,
                    stderr,
                    true,
                    &plan::CheckedService::default(),
                ));
            }
            if let Err((code, message, action)) = require_development(declared(None)) {
                let report = Report::new(vec![Diagnostic::error(code, "", message, action)]);
                return ExitCode::from(write_check_report(
                    report,
                    USAGE_EXIT,
                    json,
                    stdout,
                    stderr,
                    false,
                    &plan::CheckedService::default(),
                ));
            }
            return ExitCode::from(check(&project, deny_warnings, json, stdout, stderr));
        }
        Entry::Start {
            public_origin,
            project,
            application_root,
            ttl,
            clean,
            no_watch,
            strict,
            json,
        } => {
            let outcome = require_development(declared(None))
                .map_err(|(code, message, action)| {
                    Usage(format!("{code}: {message}. {action}")).into()
                })
                .and_then(|()| {
                    match live_run_ids(&state_dir()?) {
                        Ok(runs) => {
                            if let Some(notice) = live_run_notice(&runs.ids) {
                                let _ = writeln!(stderr, "{notice}");
                            }
                            if let Some(error) = runs.error {
                                let _ = writeln!(stderr, "rstack dev: {error:#}");
                            }
                        }
                        Err(error) => {
                            let _ = writeln!(stderr, "rstack dev: {error:#}");
                        }
                    }
                    start(
                        &project,
                        public_origin.as_deref(),
                        application_root.as_deref(),
                        ttl.as_deref(),
                        clean,
                        no_watch,
                        strict,
                    )
                });
            (json, outcome)
        }
        Entry::Issuer { project, ttl, json } => {
            let outcome = require_development(declared(None))
                .map_err(|(code, message, action)| {
                    Usage(format!("{code}: {message}. {action}")).into()
                })
                .and_then(|()| issuer_start(&project, ttl.as_deref()));
            (json, outcome.map(|value| (value, 0)))
        }
        Entry::ExportPreview {
            output,
            project,
            json,
        } => {
            let outcome = require_development(declared(None))
                .map_err(|(code, message, action)| {
                    Usage(format!("{code}: {message}. {action}")).into()
                })
                .and_then(|()| export_preview(&project, &output));
            (json, outcome.map(|value| (value, 0)))
        }
        Entry::Status { target, json } => (json, status_target(&target).map(|value| (value, 0))),
        Entry::Flow {
            run_id,
            project,
            process,
            key,
            flow_run_id,
            json,
        } => {
            let result = products::flow::call(&run_id, &project, process.zip(key), flow_run_id);
            (json, result.map(|value| (value, 0)))
        }
        Entry::Token {
            run_id,
            person,
            json,
        } => (json, token(&run_id, &person).map(|value| (value, 0))),
        Entry::Stop {
            run_id,
            recover,
            clean,
            json,
        } => {
            let outcome = if (recover || clean) && !run_dir_name(&run_id) {
                let option = if recover { "--recover" } else { "--clean" };
                Err(Usage(format!(
                    "{option} needs the run ID printed by rstack dev start. Find it with rstack dev status {run_id}"
                ))
                .into())
            } else if recover {
                recover_run(&run_id)
            } else {
                stop_with_clean(&run_id, clean)
            };
            (json, outcome.map(|value| (value, 0)))
        }
    };
    let (result, code) = match outcome {
        Ok((value, code)) => (emit(stdout, &value, machine), code),
        Err(error) => {
            let (report, code) = error_report(&error);
            if machine {
                (writeln!(stdout, "{report}"), code)
            } else {
                (writeln!(stderr, "rstack dev: {error:#}"), code)
            }
        }
    };
    ExitCode::from(if result.is_ok() {
        code
    } else {
        OPERATIONAL_FAILURE_EXIT
    })
}

/// The failure of an environment or of a run's resources, as opposed to a
/// request the operator can correct.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Operational(String);

/// Classify `error` as an environment failure, such as an unreachable
/// PostgreSQL server, a product binary that cannot be started, or no free
/// loopback port. The message is unchanged.
fn operational(error: anyhow::Error) -> anyhow::Error {
    Operational(format!("{error:#}")).into()
}

/// A malformed argument, refused before any project or run state is read.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Usage(String);

/// The error envelope and exit code for a failed command. It is the launcher's
/// `registry.rstack.error.v1` object, plus `run_id` and `recovery` when a run
/// still has resources to release.
fn is_operational(error: &anyhow::Error) -> bool {
    error.is::<Operational>()
        || error.is::<RecoveryNeeded>()
        || error.is::<products::InspectionUnavailable>()
        || error
            .downcast_ref::<products::LoggedToolFailure>()
            .is_some_and(products::LoggedToolFailure::operational)
}

fn error_report(error: &anyhow::Error) -> (Value, u8) {
    let (class, code) = if is_operational(error) {
        ("operational", OPERATIONAL_FAILURE_EXIT)
    } else if error.is::<Usage>() {
        ("usage", USAGE_EXIT)
    } else {
        ("domain", DOMAIN_REFUSAL_EXIT)
    };
    let mut report = json!({
        "schema_version": ERROR_SCHEMA,
        "status": "refused",
        "error": {"class": class, "message": format!("{error:#}")},
    });
    if let Some(recovery) = error.downcast_ref::<RecoveryNeeded>() {
        report["run_id"] = json!(recovery.run_id);
        report["recovery"] = recovery.facts.clone();
    }
    (report, code)
}

const PREVIEW_CONNECTION_SUBSTITUTION: &str =
    "direct function connections in the developer network (development)";
const PREVIEW_SANDBOX_SUBSTITUTION: &str =
    "preview functions run without a sandbox on this host and can read this run's local credentials.";

fn add_substitution(report: &mut Value, description: &str) {
    match report["substitutions"].as_array_mut() {
        Some(substitutions) => substitutions.push(json!(description)),
        None => report["substitutions"] = json!([description]),
    }
}

fn add_preview_sandbox_notice(root: &Path, report: &mut Value) -> Result<()> {
    if preview_runs_without_sandbox(root)? {
        add_substitution(report, PREVIEW_SANDBOX_SUBSTITUTION);
    }
    Ok(())
}

fn preview_runs_without_sandbox(root: &Path) -> Result<bool> {
    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum Availability {
        Bubblewrap,
        RequiresLinux,
        BubblewrapMissing,
        BubblewrapUnavailable,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receipt {
        availability: Availability,
    }

    const LIMIT: u64 = 256;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(root.join("function-sandbox.json"))
        .map_err(|error| {
            let remedy = if error.kind() == std::io::ErrorKind::NotFound {
                "Restart the preview to regenerate the missing sandbox status."
            } else if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                "Replace the linked sandbox status by restarting the preview."
            } else {
                "Check the permissions of the run directory and restart the preview."
            };
            anyhow::Error::new(error).context(remedy)
        })?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o077 == 0,
        "The sandbox status must be a regular owner-only file. Use an owner-only run directory and restart the preview."
    );
    ensure!(
        metadata.nlink() == 1,
        "Replace the linked sandbox status by restarting the preview."
    );
    ensure!(
        metadata.len() <= LIMIT,
        "Restart the preview to regenerate the oversized sandbox status."
    );
    let receipt: Receipt = serde_json::from_reader(file.take(LIMIT)).context(
        "The sandbox status is invalid. Rebuild the preview runner with matching tools and restart.",
    )?;
    Ok(!matches!(receipt.availability, Availability::Bubblewrap))
}

fn emit(output: &mut dyn Write, report: &Value, machine: bool) -> std::io::Result<()> {
    if machine || report.get("run").is_some() {
        return writeln!(output, "{report}");
    }
    if let Some(runs) = report["runs"].as_array() {
        writeln!(
            output,
            "Development runs for {}",
            report["project"].as_str().unwrap_or("?")
        )?;
        if runs.is_empty() {
            writeln!(output, "  No active runs")?;
        }
        for run in runs {
            writeln!(
                output,
                "  Run {} {}",
                run["run_id"].as_str().expect("run ID"),
                run["status"].as_str().expect("run status"),
            )?;
        }
        return Ok(());
    }
    if report["status"] == "exported" {
        writeln!(
            output,
            "Preview bundle exported to {}",
            report["output"].as_str().unwrap_or("?")
        )?;
        writeln!(
            output,
            "  bundle digest {}",
            report["bundleDigest"].as_str().unwrap_or("?")
        )?;
        writeln!(
            output,
            "  declaration digest {}",
            report["declarationDigest"].as_str().unwrap_or("?")
        )?;
        for file in report["files"].as_array().into_iter().flatten() {
            writeln!(output, "  {}", file.as_str().unwrap_or("?"))?;
        }
        if let Some(warning) = report["warning"].as_str() {
            writeln!(output, "  warning: {warning}")?;
        }
        return Ok(());
    }
    let run = report["run_id"].as_str().expect("run report");
    let status = report["status"].as_str().expect("run status");
    if status == "ready" && report["serviceReady"] == false {
        writeln!(output, "Run {run} supervisor ready, service incomplete")?;
    } else {
        writeln!(output, "Run {run} {status}")?;
    }
    if let Some(untested) = retained_proof::untested_journeys(report) {
        writeln!(output, "  {untested}")?;
    }
    if let Some(reload) = report.get("functionReload") {
        if reload["watching"] == false {
            writeln!(output, "  Build reload disabled")?;
        } else {
            writeln!(output, "  Build generation {}", reload["generation"])?;
        }
        if let Some(at) = reload["lastReload"].as_u64() {
            writeln!(output, "  Last build reload at Unix time {at}")?;
        }
        if let Some(message) = reload["restartNeeded"].as_str() {
            writeln!(output, "  {message}")?;
        }
        if let Some(error) = reload
            .get("buildError")
            .or_else(|| reload.get("startupError"))
        {
            writeln!(
                output,
                "  Build reload failed at {}:{} {}",
                error["file"].as_str().unwrap_or("service.yaml"),
                error["line"],
                error["message"].as_str().unwrap_or("Build failed")
            )?;
        }
    }
    if let Some(message) = report["message"].as_str() {
        writeln!(output, "  {message}")?;
    }
    if let Some(recovered) = report.get("recovered") {
        for group in recovered["stopped_process_groups"]
            .as_array()
            .into_iter()
            .flatten()
        {
            writeln!(output, "  stopped process group {group}")?;
        }
        for name in recovered["databases_and_roles"]
            .as_array()
            .into_iter()
            .flatten()
        {
            writeln!(
                output,
                "  released database or role {}",
                name.as_str().unwrap_or("?")
            )?;
        }
        for name in recovered["notDropped"].as_array().into_iter().flatten() {
            writeln!(
                output,
                "  could not release database or role {}",
                name.as_str().unwrap_or("?")
            )?;
        }
        if let Some(action) = recovered["action"].as_str() {
            writeln!(output, "  {action}")?;
        }
        for container in recovered["containers"].as_array().into_iter().flatten() {
            writeln!(
                output,
                "  removed container {}",
                container.as_str().unwrap_or("?")
            )?;
        }
    }
    if let Some(path) = report["database"]["orphanedState"].as_str() {
        writeln!(
            output,
            "  The development volume was missing. Previous project state moved to {path}."
        )?;
    }
    if let Some(retention) = report["database"]["retention"].as_str() {
        writeln!(output, "  {retention}")?;
    }
    if let Some(products) = report["products"].as_object() {
        for (product, url) in products {
            writeln!(output, "  {product} {}", url.as_str().expect("product URL"))?;
        }
    }
    if let Some(hosts) = report["flows"].as_object() {
        for (project, host) in hosts {
            writeln!(
                output,
                "  Flow {project} {}",
                host["origin"].as_str().unwrap_or("?")
            )?;
            if host.get("role").is_some() {
                writeln!(
                    output,
                    "    rstack dev flow start {} {project} PROCESS --key KEY < input.json",
                    report["run_id"].as_str().unwrap_or("?")
                )?;
            }
        }
    }
    for flow in report["unstartedFlows"].as_array().into_iter().flatten() {
        writeln!(output, "  {}", flow["message"].as_str().unwrap_or("?"))?;
    }
    for path in report["createdKeptKeys"].as_array().into_iter().flatten() {
        if let Some(path) = path.as_str() {
            writeln!(output, "  Created kept key {path}")?;
        }
    }
    for blocked in report["blockedOpenWork"].as_array().into_iter().flatten() {
        let mut reasons = blocked["proposals"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(reason, count)| format!("{count} Proposal(s) {reason}"))
            .collect::<Vec<_>>();
        for (kind, label) in [
            ("importRuns", "import run(s)"),
            ("reviews", "review(s)"),
            ("completionDeliveries", "completion delivery(s)"),
        ] {
            if let Some(count) = blocked[kind].as_u64().filter(|count| *count > 0) {
                reasons.push(format!("{count} {label}"));
            }
        }
        writeln!(
            output,
            "  {} blocked {} open item(s) this change does not fit: {}",
            blocked["project"].as_str().expect("blocked project"),
            blocked["blocked"],
            reasons.join(", ")
        )?;
    }
    if let Some(configs) = report["runtimeConfigs"].as_object() {
        for (product, path) in configs {
            writeln!(
                output,
                "  Runtime config {product} {}",
                path.as_str().expect("runtime config path")
            )?;
        }
    }
    if let Some(sinks) = report["sinks"].as_object() {
        for (provider, sink) in sinks {
            let kind = sink["type"].as_str().expect("sink type");
            let url = sink["url"].as_str().expect("sink URL");
            match kind {
                "smtp" => writeln!(
                    output,
                    "  Notifications provider {provider} sends to Mailpit at {} (messages at {url})",
                    sink["smtp"].as_str().expect("sink SMTP address")
                )?,
                _ => writeln!(
                    output,
                    "  Notifications provider {provider} sends to the mock gateway (messages at {url})"
                )?,
            }
        }
    }
    for (connection, mock) in report["sourceMocks"].as_object().into_iter().flatten() {
        let config = mock["configFile"]
            .as_str()
            .expect("source mock config file");
        let origin = mock["origin"].as_str().expect("source mock origin");
        writeln!(
            output,
            "  Evidence connection {connection} calls the source mock in {config} at {origin}"
        )?;
    }
    if let Some(ask) = report.get("askOnStart") {
        if has_failed_journey(report) {
            writeln!(output, "  Skipped askOnStart because a journey failed.")?;
        } else {
            let command = ask["command"].as_str().expect("repeat command");
            let member = |name: &str| ask[name].as_str().expect("askOnStart member");
            let (definition, subject, person) =
                (member("definition"), member("subject"), member("as"));
            write!(output, "  Asked {definition} about {subject} as {person}: ")?;
            if let Some(answer) = ask["answer"].as_str() {
                let purpose = ask["purpose"].as_str().expect("verified purpose");
                writeln!(
                    output,
                    "{answer} (purpose {purpose}, signature and request binding verified)"
                )?;
                writeln!(output, "  Repeat it with {command}")?;
            } else {
                writeln!(output, "no verified answer")?;
                for diagnostic in ask["diagnostics"].as_array().into_iter().flatten() {
                    let message = diagnostic["message"].as_str().expect("diagnostic message");
                    let action = diagnostic["suggestedAction"]
                        .as_str()
                        .expect("diagnostic action");
                    writeln!(output, "    {message} {action}")?;
                }
            }
        }
    }
    if let Some(received) = report["bregHookSink"]["receivedUrl"].as_str() {
        writeln!(output, "  BReg hook deliveries at {received}")?;
    }
    if let Some(issuer) = report["issuer"].as_str() {
        writeln!(output, "  Issuer {issuer}")?;
    }
    if let Some(jwks) = report["jwks_uri"].as_str() {
        writeln!(output, "  JWKS {jwks}")?;
    }
    if let Some(token_endpoint) = report["token_endpoint"].as_str() {
        writeln!(output, "  Token endpoint {token_endpoint}")?;
    }
    for (client, entry) in report["clients"].as_object().into_iter().flatten() {
        let resources = entry["resources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let key = entry["key_file"].as_str().unwrap_or_default();
        writeln!(output, "  Client {client} key file {key} for {resources}")?;
    }
    if let Some(application) = report["application"].as_str() {
        writeln!(output, "  Application {application}")?;
    }
    if let Some(upstream) = report["previewUpstream"].as_str() {
        writeln!(output, "  TLS proxy upstream {upstream}")?;
    }
    if let Some(people) = report["signInAs"].as_array() {
        let names = people.iter().filter_map(Value::as_str).collect::<Vec<_>>();
        writeln!(output, "  Sign in as {}", names.join(", "))?;
    }
    for sign_in in report["externalSignIns"].as_array().into_iter().flatten() {
        let kind = sign_in["kind"].as_str().expect("external sign-in kind");
        let replaces = sign_in["replaces"].as_str().expect("original provider ID");
        let address = sign_in["signIn"]
            .as_str()
            .unwrap_or("no page declares this kind");
        writeln!(
            output,
            "  Sign in as {kind} at {address} (local eSignet stand-in for {replaces})"
        )?;
    }
    for failure in report["externalSignInFailures"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let phase = failure["phase"].as_str().expect("sign-in failure phase");
        let log = failure["log"].as_str().expect("sign-in failure log");
        if let Some(message) = failure["message"].as_str() {
            writeln!(output, "  Sign-in failure at {phase}: {message} ({log})")?;
        } else {
            writeln!(output, "  Sign-in failure at {phase} ({log})")?;
        }
    }
    if let Some(projects) = report["bregClientDeclarations"].as_object() {
        let clients = projects
            .iter()
            .flat_map(|(project, clients)| {
                clients
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(move |(client, declaration)| {
                        let kind = declaration["kind"].as_str().expect("BReg role kind");
                        let profiles = declaration["profiles"]
                            .as_array()
                            .expect("BReg profiles")
                            .iter()
                            .map(|profile| profile.as_str().expect("BReg profile ID"))
                            .collect::<Vec<_>>()
                            .join(", ");
                        format!("{project}/{client} ({kind}, {profiles})")
                    })
            })
            .collect::<Vec<_>>();
        writeln!(output, "  Scope-free BReg clients {}", clients.join(", "))?;
    }
    for substitution in report["substitutions"].as_array().into_iter().flatten() {
        writeln!(
            output,
            "  Substitution {}",
            substitution.as_str().unwrap_or_default()
        )?;
    }
    for journey in report["scenarios"].as_array().into_iter().flatten() {
        let Some(result) = journey["result"].as_str() else {
            continue;
        };
        writeln!(
            output,
            "  Journey {} {result}",
            journey["id"].as_str().expect("journey ID")
        )?;
        if let Some(action) = journey["action"]
            .as_str()
            .filter(|_| !retained_proof::is_untested(journey))
        {
            writeln!(output, "    {action}")?;
        }
        if let Some(steps) = journey["steps"].as_array() {
            for step in steps.iter().filter(|step| step["result"] == "failed") {
                writeln!(
                    output,
                    "    {} expected HTTP {}, observed {}",
                    step["id"], step["expected_status"], step["status"]
                )?;
                if let Some(reason) = step["reason"].as_str() {
                    writeln!(output, "      {reason}")?;
                }
            }
        }
    }
    if let Some(logs) = report["logs"].as_str() {
        writeln!(output, "  Logs {logs}")?;
    }
    if let Some(people) = report["people"].as_array() {
        for name in people {
            writeln!(
                output,
                "  rstack dev token {run} --as {}",
                name.as_str().expect("person name")
            )?;
        }
    }
    if let Some(credentials) = report["credentials"].as_array() {
        for credential in credentials {
            writeln!(
                output,
                "  {} headers {}",
                credential["product"].as_str().expect("product"),
                credential["header_file"].as_str().expect("header path")
            )?;
        }
    }
    if let Some(recovery) = report["recovery"].as_str() {
        writeln!(output, "  {recovery}")?;
    }
    Ok(())
}

fn check(
    project: &Path,
    deny_warnings: bool,
    machine: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let outcome = project
        .canonicalize()
        .with_context(|| {
            format!(
                "cannot open the development project directory {}",
                project.display()
            )
        })
        .and_then(|project| {
            let terminate = signals()?;
            plan::check(&project, &terminate)
        });
    let (report, exit, service) = match outcome {
        Ok((report, service)) => {
            let refused = report.has_errors()
                || (deny_warnings
                    && registry_platform_config::has_denied_warnings(report.diagnostics()));
            (report, u8::from(refused), service)
        }
        Err(error) => match error.downcast::<Report>() {
            Ok(report) => (report, DOMAIN_REFUSAL_EXIT, plan::CheckedService::default()),
            Err(error) => {
                if let Some(unavailable) = error.downcast_ref::<products::InspectionUnavailable>() {
                    let mut diagnostic = Diagnostic::error(
                        "rstack.dev.check-unavailable",
                        unavailable.field(),
                        unavailable.reason(),
                        unavailable.remedy(),
                    );
                    diagnostic.source = unavailable.location().cloned();
                    let report = Report::new(vec![diagnostic]);
                    return write_check_report(
                        report,
                        OPERATIONAL_FAILURE_EXIT,
                        machine,
                        stdout,
                        stderr,
                        false,
                        &plan::CheckedService::default(),
                    );
                }
                let (code, action, exit) = if error.is::<io::Error>() {
                    (
                        "rstack.dev.check-unavailable",
                        "Name a project directory containing a readable dev.yaml.",
                        OPERATIONAL_FAILURE_EXIT,
                    )
                } else {
                    (
                        "rstack.dev.invalid-plan",
                        "Correct the development plan at the reported field.",
                        DOMAIN_REFUSAL_EXIT,
                    )
                };
                (
                    Report::new(vec![Diagnostic::error(code, "", error.to_string(), action)]),
                    exit,
                    plan::CheckedService::default(),
                )
            }
        },
    };
    write_check_report(report, exit, machine, stdout, stderr, false, &service)
}

fn write_check_report(
    report: Report,
    exit: u8,
    machine: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    structure_only: bool,
    service: &plan::CheckedService,
) -> u8 {
    let result = if machine {
        let mut payload = json!({
            "ok": exit == 0,
            "command": "dev-check",
            "status": registry_cli_report::Status::from_exit(exit).as_str(),
            "diagnostics": report.to_json_value(),
        });
        if structure_only {
            payload["assessment"] = json!("owner-report-structure");
        }
        if let Some(mode) = service.preview_mode {
            payload["previewMode"] = json!(mode);
            payload["developmentProducts"] = json!(service.products);
            payload["signInPeople"] = json!(service.sign_in_people);
        }
        if let Some(source) = &service.review_source {
            payload["previewReviewSources"] = json!(source
                .actors
                .iter()
                .flat_map(|actor| source.actions.iter().map(move |action| json!({
                    "actor": actor,
                    "action": action,
                    "profile": source.profile,
                })))
                .collect::<Vec<_>>());
        }
        if let Some(access) = &service.access_report {
            payload["functionAccess"] = json!(access.functions());
        }
        if let Some(rules) = &service.rules_without_refusal_step {
            payload["rulesWithoutRefusalStep"] = json!(rules);
        }
        if !service.unstarted_flows.is_empty() {
            payload["unstartedFlows"] = json!(service.unstarted_flows);
        }
        if service.booking_without_grants {
            payload["bookingTaskGrants"] = json!("none-issued");
        }
        write_check_json(stdout, payload)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else if exit == 0 {
        let message = if structure_only {
            "Owner report structure is valid"
        } else {
            "Development plan is valid"
        };
        (|| {
            writeln!(stdout, "{message}")?;
            if let Some(source) = &service.review_source {
                for actor in &source.actors {
                    for action in &source.actions {
                        writeln!(
                            stdout,
                            "  Actor {actor} reads review context for Action {action} using BReg profile {}.",
                            source.profile
                        )?;
                    }
                }
            }
            if let Some(access) = &service.access_report {
                for function in access.functions() {
                    writeln!(stdout, "  {}", function.summary())?;
                }
            }
            for flow in &service.unstarted_flows {
                writeln!(
                    stdout,
                    "  rstack dev start does not start Flow project {}.",
                    flow.as_str()
                )?;
            }
            write!(stdout, "{}", report.render_human())?;
            if let Some(rules) = &service.rules_without_refusal_step {
                refusal_steps::write_human(rules, stdout)?;
            }
            if service.booking_without_grants {
                writeln!(
                    stdout,
                    "Nothing in this project issues a task grant, so the run shows free times but cannot hold or book one. {}",
                    plan::BOOKING_NEEDS_GRANTS
                )?;
            }
            Ok(())
        })()
    } else {
        write!(stderr, "{}", report.render_human())
    };
    if result.is_ok() {
        exit
    } else {
        let _ = writeln!(stderr, "rstack dev check: output could not be written");
        OPERATIONAL_FAILURE_EXIT
    }
}

/// Writes the machine-readable check report: the payload under the report
/// header, inside the shared CLI report envelope.
fn write_check_json(stdout: &mut dyn Write, mut payload: Value) -> Result<()> {
    let members = payload
        .as_object_mut()
        .context("a check report must be an object")?;
    members.insert("apiVersion".to_owned(), json!(CHECK_REPORT_API_VERSION));
    members.insert("kind".to_owned(), json!(CHECK_REPORT_KIND));
    let report =
        registry_cli_report::Report::new(&payload, registry_platform_buildinfo::DISPLAY_VERSION)?;
    serde_json::to_writer_pretty(stdout, &report)?;
    Ok(())
}

fn project_key(canonical_project: &Path, canonical_state_root: &Path) -> String {
    let mut hash = Sha256::new();
    hash.update(canonical_project.as_os_str().as_encoded_bytes());
    hash.update([0]);
    hash.update(canonical_state_root.as_os_str().as_encoded_bytes());
    let digest = hash.finalize();
    digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

const PROJECT_HELD: &str = "a live development run holds this project; stop that run first";

fn lock_project(root: &Path, key: &str) -> Result<FileLock> {
    try_lock_project(root, key)?.context(PROJECT_HELD)
}

/// The project lock once its holder releases it, or `None` when it is still
/// held after `wait`. A run removes its directory before it releases its
/// project, so an ended run can hold the project for a moment longer.
fn lock_released_project(root: &Path, key: &str, wait: Duration) -> Result<Option<FileLock>> {
    let deadline = Instant::now() + wait;
    loop {
        let lock = try_lock_project(root, key)?;
        if lock.is_some() || Instant::now() >= deadline {
            return Ok(lock);
        }
        thread::sleep(POLL);
    }
}

fn try_lock_project(root: &Path, key: &str) -> Result<Option<FileLock>> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(root.with_file_name(format!("development-project-{key}.lock")))?;
    FileLock::try_exclusive(file).context("cannot acquire the development project lock")
}

fn start(
    project: &Path,
    public_origin: Option<&str>,
    application_root: Option<&Path>,
    ttl: Option<&str>,
    clean: bool,
    no_watch: bool,
    strict: bool,
) -> Result<(Value, u8)> {
    let public_origin = public_origin.map(parse_public_origin).transpose()?;
    let ttl_seconds = parse_ttl(ttl.unwrap_or(DEFAULT_TTL))?;
    let project = project.canonicalize().with_context(|| {
        format!(
            "cannot open the development project directory {}",
            project.display()
        )
    })?;
    let signals = signals()?;
    let loaded = plan::load_for_start(&project, &signals, strict)?;
    if let Some(sharing) = shared_sign_in::Selection::read()? {
        let session = loaded
            .preview
            .as_ref()
            .and_then(|preview| preview.authored_session.as_ref())
            .filter(|_| public_origin.is_none())
            .ok_or_else(|| {
                Usage(
                    concat!(
                        "RSTACK_DEV_SHARED_SIGN_IN requires a local service preview ",
                        "with an authored Session file. Unset it for other runs."
                    )
                    .to_owned(),
                )
            })?;
        ensure!(
            esignet_run::external_sign_in_kinds(session)?.contains(&sharing.kind),
            Usage(
                concat!(
                    "Choose an external Session sign-in kind in RSTACK_DEV_SHARED_SIGN_IN, ",
                    "or unset it for isolation."
                )
                .to_owned()
            )
        );
    }
    let mut plan = loaded.plan;
    if public_origin.is_some() {
        check_public_preview_mode(
            loaded
                .preview
                .as_ref()
                .map(|preview| preview.authored_session.is_some()),
        )?;
    }
    products::require_canonical_review_pair(&project, &plan)?;
    ensure!(
        plan.application.is_some() == application_root.is_some(),
        "supply --application-root exactly when dev.yaml declares application"
    );
    let application_root = application_root
        .map(|path| {
            let root = path.canonicalize().with_context(|| {
                format!("cannot open the built application root {}", path.display())
            })?;
            ensure!(root.is_dir(), "built application root must be a directory");
            Ok::<_, anyhow::Error>(root)
        })
        .transpose()?;
    let preview = loaded
        .preview
        .map(|plan| {
            Ok::<_, anyhow::Error>(preview::Build {
                helper: preview::helper(&project)?,
                plan,
            })
        })
        .transpose()?;
    let application_node = match (&application_root, &plan.application) {
        _ if preview.is_some() => Some(products::preflight_preview()?),
        (Some(root), Some(application)) => {
            Some(products::preflight_application(root, application)?)
        }
        _ => None,
    };
    if !strict && plan::application_ui(&project, &plan, &loaded.authored_digests)?.is_some() {
        preview::helper(&project)?;
    }
    let schema_people = products::schema_people(&project, &plan)?;
    let inspection = products::inspect(
        &project,
        &plan,
        preview.as_ref().map(|build| &build.plan),
        loaded.review_access.as_ref(),
        &signals,
    );
    if let Some(preview) = &preview {
        loaded
            .authored_digests
            .verify_preview_projects(&preview.plan)?;
    }
    let inspection = inspection?;
    plan::check_steps(&plan, &loaded.scenarios, &inspection)
        .with_context(|| format!("{} is not valid", plan.journey_file.display()))?;
    if let Some(preview) = &preview {
        preview
            .plan
            .check_authored_review_source(inspection.preview_review_source.is_some())?;
    }
    plan::validate_application_authority(&plan, &inspection)?;
    plan.order_products_for_start();
    let named = |variable| env::var_os(variable).is_some_and(|value| !value.is_empty());
    let mut unstarted_flows = plan::unstarted_flows(loaded.flows.as_ref(), &signals)?;
    let flows = products::flow::select(loaded.flows.as_ref(), &mut unstarted_flows, &plan)?;
    let needs_database = !flows.is_empty()
        || plan
            .products
            .iter()
            .any(|entry| entry.product.needs_database());
    let managed_database = needs_database && !named(DATABASE_URL);
    ensure!(
        recovery_slot()?.is_none() || !managed_database,
        "{RECOVERY_SLOT} requires an attached PostgreSQL server"
    );
    ensure!(
        !clean || managed_database,
        "--clean requires a project using managed development PostgreSQL"
    );
    if managed_database {
        ensure!(
            !named(CA_FILE),
            "{CA_FILE} names the CA of a PostgreSQL server, but no administrator URL names the server; pass --database-url as well, or unset {CA_FILE} to let the run start its own server"
        );
        // Pull before the supervisor starts, so a slow first pull does not
        // count against the startup deadline.
        let requires_postgis = inspection
            .breg_authority
            .iter()
            .chain(inspection.breg_projects.values())
            .any(|authority| authority.requires_postgis);
        Docker::connect()?.ensure_image(Image::for_plan(requires_postgis))?;
    }
    if products::needs_mailpit(&project, &plan)? {
        Docker::connect()?.ensure_image(Image::mailpit())?;
    }
    if preview
        .as_ref()
        .is_some_and(|preview| preview.plan.has_postgres_connections())
    {
        Docker::connect()?.ensure_image(Image::for_plan(false))?;
    }
    let binaries = plan
        .products
        .iter()
        .map(|entry| Ok((entry.product, binaries(entry.product)?)))
        .collect::<Result<_>>()?;
    let session_binary = preview
        .as_ref()
        .map(|preview| {
            session_run::check_audiences(&preview.plan.session_modules(&plan)?)?;
            session_run::binary()
        })
        .transpose()?;
    let run_id = Uuid::new_v4().simple().to_string();
    let base = state_dir()?;
    if let Some(parent) = base.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    ensure_private(&base, true)?;
    let base = base.canonicalize()?;
    let project_key = managed_database.then(|| project_key(&project, &base));
    let root = base.join(&run_id);
    private_directory(&root)?;
    let input = RunInput {
        authored_digests: Some(loaded.authored_digests),
        run_id,
        project,
        application_root,
        application_node,
        preview,
        preview_review_source: inspection.preview_review_source,
        session_binary,
        public_origin,
        automatic_review: plan.automatic_review,
        unstarted_flows,
        flows,
        plan,
        scenarios: loaded.scenarios,
        scenario_digest: loaded.scenario_digest,
        ttl_seconds,
        schema_people,
        breg_authority: inspection.breg_authority,
        breg_projects: inspection.breg_projects,
        casework_principals: inspection.casework_principals,
        binaries,
        managed_database,
        project_key,
        clean,
        no_watch,
        strict,
        issuer_only: false,
    };
    let ready = spawn_supervisor(&base, &root, &input, &signals)?;
    Ok(finish_start(&input, &base, ready, &signals))
}

/// Only the starting process reports this first request. The supervisor's
/// ready report stays usable for subsequent requests, even if this one fails.
fn finish_start(
    input: &RunInput,
    state: &Path,
    mut report: Value,
    terminate: &AtomicBool,
) -> (Value, u8) {
    let journey_failed = has_failed_journey(&report);
    let mut failed = journey_failed;
    let run = &input.run_id;
    if let Some(ask) = &input.plan.ask_on_start {
        let mut result = if journey_failed {
            json!({"ok": false, "diagnostics": []})
        } else {
            products::ask_on_start(input, ask, terminate).unwrap_or_else(|error| {
                json!({"ok": false, "diagnostics": [{
                    "message": error.to_string(),
                    "suggestedAction": "Check the Evidence installation and the development run."
                }]})
            })
        };
        let command = format!(
            "rstack evidence ask {} --subject {} --as {}",
            ask.definition,
            quote_shell_word(&ask.subject),
            ask.person
        );
        result["definition"] = json!(ask.definition);
        result["subject"] = json!(ask.subject);
        result["as"] = json!(ask.person);
        result["command"] = json!(command);
        failed = result["ok"] == false;
        report["askOnStart"] = result;
        if !failed
            && report["requiresVerifiedAnswer"] == true
            && write_private(&state.join(run).join(ASK_VERIFIED), b"yes").is_err()
        {
            failed = true;
        }
        report["serviceReady"] = json!(!failed && service_ready(&report));
        // Only the ask uses the project shortcut. Keep run-specific recovery
        // unless we can confirm that more than one run is live.
        if failed
            && !journey_failed
            && live_project_runs(&input.project, state).is_ok_and(|(_, runs)| runs.len() > 1)
        {
            report["recovery"] = json!(format!(
                "Run {run} is still running and this project has more than one live run. List them with rstack dev status . and stop each run you do not want with rstack dev stop RUN_ID. When one is left, run: {command}"
            ));
            return (report, 1);
        }
    }
    if failed {
        report["recovery"] = json!(format!(
            "Run {run} is still running. Inspect it with rstack dev status {run}, stop it with rstack dev stop {run}, then fix the problem and run rstack dev start."
        ));
    }
    (report, u8::from(failed))
}

/// Builds the project's service preview and copies the bundle a host serves
/// outside `rstack dev` into `output`, a new directory. It runs the checks and
/// the build `start` runs, in a private directory under the state directory,
/// and starts no service.
fn export_preview(project: &Path, output: &Path) -> Result<Value> {
    let output = env::current_dir()?.join(output);
    let report_output = output
        .to_str()
        .context("the preview bundle output path must be UTF-8")?;
    preview_export::require_new_output(&output)?;
    let project = project.canonicalize().with_context(|| {
        format!(
            "cannot open the development project directory {}",
            project.display()
        )
    })?;
    let signals = signals()?;
    let loaded = plan::load_with_signals(&project, &signals)?;
    let plan = loaded.plan;
    let mut build = loaded
        .preview
        .context("dev.yaml declares no preview; add preview to export a preview bundle")?;
    let access_report = build
        .access_report
        .take()
        .context("missing checked function access")?;
    access_report.check_kept(&build.file)?;
    products::require_canonical_review_pair(&project, &plan)?;
    let preview = preview::Build {
        helper: preview::helper(&project)?,
        plan: build,
    };
    let application_node = Some(products::preflight_preview()?);
    let inspection = products::inspect(
        &project,
        &plan,
        Some(&preview.plan),
        loaded.review_access.as_ref(),
        &signals,
    );
    loaded
        .authored_digests
        .verify_preview_projects(&preview.plan)?;
    let inspection = inspection?;
    plan::validate_application_authority(&plan, &inspection)?;
    // An export runs only each product's tool; no runtime is started.
    let binaries = plan
        .products
        .iter()
        .map(|entry| {
            let tool = product_tool(entry.product)?;
            Ok((
                entry.product,
                Binaries {
                    runtime: tool.clone(),
                    tool,
                },
            ))
        })
        .collect::<Result<_>>()?;
    let base = state_dir()?;
    if let Some(parent) = base.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    ensure_private(&base, true)?;
    let run_id = Uuid::new_v4().simple().to_string();
    let root = base
        .canonicalize()?
        .join(format!("preview-export-{run_id}"));
    private_directory(&root)?;
    let input = Arc::new(RunInput {
        authored_digests: Some(loaded.authored_digests),
        run_id,
        project,
        application_root: None,
        application_node,
        preview: Some(preview),
        preview_review_source: inspection.preview_review_source,
        session_binary: None,
        public_origin: None,
        automatic_review: false,
        unstarted_flows: Vec::new(),
        flows: Default::default(),
        plan,
        scenarios: Vec::new(),
        scenario_digest: loaded.scenario_digest,
        ttl_seconds: 0,
        schema_people: Vec::new(),
        breg_authority: inspection.breg_authority,
        breg_projects: inspection.breg_projects,
        casework_principals: inspection.casework_principals,
        binaries,
        managed_database: false,
        project_key: None,
        clean: false,
        no_watch: false,
        strict: false,
        issuer_only: false,
    });
    let built = root.join("application-preview");
    let exported = (|| {
        let mut runner = products::ProductRunner::new(input, &root, &signals)?;
        runner.capture_preview_project()?;
        runner.check()?;
        runner.build_preview(&built, true)?;
        preview_export::write_access_report(&built, access_report)?;
        preview_export::export_bundle(&built, &output)
    })()
    .with_context(|| {
        format!(
            "the preview export failed; its owner-only logs are kept in {}",
            root.display()
        )
    })?;
    let cleanup = fs::remove_dir_all(&root);
    Ok(export_report(report_output, exported, &root, cleanup))
}

/// The export report. The bundle is complete once written, so a build
/// directory that cannot be removed is reported beside the digest rather than
/// as a failure that hides it.
fn export_report(
    output: &str,
    exported: preview_export::Exported,
    root: &Path,
    cleanup: std::io::Result<()>,
) -> Value {
    let mut report = json!({
        "status": "exported",
        "output": output,
        "bundleDigest": exported.digest,
        "declarationDigest": exported.declaration_digest,
        "files": exported.files,
    });
    if let Err(error) = cleanup {
        report["warning"] = json!(format!(
            "cannot remove the export build directory {}: {error}; remove it yourself",
            root.display()
        ));
    }
    report
}

fn prepare_issuer_input(
    project: &Path,
    ttl: Option<&str>,
    signals: &AtomicBool,
    resolve_tool: impl Fn(Product) -> Result<PathBuf>,
) -> Result<RunInput> {
    let ttl_seconds = parse_ttl(ttl.unwrap_or(DEFAULT_TTL))?;
    let project = project.canonicalize().with_context(|| {
        format!(
            "cannot open the development project directory {}",
            project.display()
        )
    })?;
    let loaded = plan::load_with_signals(&project, signals)?;
    capture_issuer_input(project, ttl_seconds, signals, resolve_tool, loaded)
}

fn capture_issuer_input(
    project: PathBuf,
    ttl_seconds: u64,
    signals: &AtomicBool,
    resolve_tool: impl Fn(Product) -> Result<PathBuf>,
    loaded: plan::LoadedPlan,
) -> Result<RunInput> {
    let plan = loaded.plan;
    ensure!(
        plan.jwks_uri().is_none(),
        "rstack dev issuer manages its own signing key; remove externalJwksUri from dev.yaml"
    );
    bindings::validate_issuer_clients(&plan)?;
    let inspection = products::inspect_with(&project, &plan, None, None, signals, resolve_tool)?;
    let run_id = Uuid::new_v4().simple().to_string();
    Ok(RunInput {
        authored_digests: Some(loaded.authored_digests),
        run_id,
        project,
        application_root: None,
        application_node: None,
        preview: None,
        preview_review_source: None,
        session_binary: None,
        public_origin: None,
        automatic_review: false,
        unstarted_flows: Vec::new(),
        flows: Default::default(),
        plan,
        scenarios: Vec::new(),
        scenario_digest: loaded.scenario_digest,
        ttl_seconds,
        schema_people: Vec::new(),
        breg_authority: inspection.breg_authority,
        breg_projects: inspection.breg_projects,
        casework_principals: inspection.casework_principals,
        binaries: BTreeMap::new(),
        managed_database: false,
        project_key: None,
        clean: false,
        no_watch: false,
        strict: false,
        issuer_only: true,
    })
}

fn issuer_start(project: &Path, ttl: Option<&str>) -> Result<Value> {
    let signals = signals()?;
    let input = prepare_issuer_input(project, ttl, &signals, product_tool)?;
    let base = state_dir()?;
    if let Some(parent) = base.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    ensure_private(&base, true)?;
    let base = base.canonicalize()?;
    let root = base.join(&input.run_id);
    private_directory(&root)?;
    spawn_supervisor(&base, &root, &input, &signals)
}

fn spawn_supervisor(
    base: &Path,
    root: &Path,
    input: &RunInput,
    signals: &AtomicBool,
) -> Result<Value> {
    let preparation = (|| {
        write_private(&root.join("input.json"), &capture_input(input)?)?;
        private_directory(&root.join(guard::DIRECTORY))?;
        write_private(&root.join(POSTGRES_IDENTITY), b"null")?;
        let supervisor_log = open_supervisor_log(root)?;
        Command::new(env::current_exe()?)
            .env(POSTURE_ENV, DEVELOPMENT)
            .arg(COMMAND)
            .arg("supervisor")
            .arg(root)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(supervisor_log))
            .spawn()
            .context("cannot start the development run supervisor")
    })();
    let mut child = match preparation {
        Ok(child) => child,
        Err(error) => {
            let kept = remove_failed_run(root, &input.run_id)
                .context("cannot remove unstarted run directory")?;
            return Err(note_kept_logs(error, kept));
        }
    };
    let stream = child.stdout.take().expect("startup channel");
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stream)
            .take(MAXIMUM_RUN_REPORT_BYTES)
            .read_line(&mut line)
            .context("cannot read startup report")
            .and_then(|_| {
                serde_json::from_str::<WorkerReply>(&line)
                    .context("missing or invalid startup report")
            });
        let _ = sender.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(360);
    loop {
        match receiver.recv_timeout(POLL) {
            Ok(Ok(WorkerReply::Ready { report })) => return Ok(report),
            Ok(Ok(WorkerReply::Failed { error, operational })) => {
                let error = restore_failure(error, operational);
                let kept_logs = failed_logs_dir(base, &input.run_id);
                if root.join("worker.lock").exists() {
                    if let Err(cleanup) = stop(&input.run_id) {
                        return Err(startup_error(
                            root,
                            &input.run_id,
                            error.context(format!(
                                "automatic cleanup could not finish: {cleanup:#}"
                            )),
                        ));
                    }
                } else if root.exists() {
                    remove_failed_run(root, &input.run_id)
                        .context("cannot remove unstarted run directory")?;
                }
                return Err(note_kept_logs(
                    error,
                    kept_logs.exists().then_some(kept_logs),
                ));
            }
            Ok(Err(error)) => {
                if child.try_wait()?.is_some()
                    && root.exists()
                    && !root.join("worker.lock").exists()
                {
                    remove_failed_run(root, &input.run_id)
                        .context("cannot remove unstarted run directory")?;
                }
                return Err(startup_error(root, &input.run_id, error));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(startup_error(
                    root,
                    &input.run_id,
                    anyhow::anyhow!("the supervisor lost its startup report"),
                ));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if let Some(error) = start_abandoned(signals, deadline) {
            stop(&input.run_id).map_err(|error| startup_error(root, &input.run_id, error))?;
            return Err(error);
        }
    }
}

/// Why `start` stops waiting for the supervisor's startup report, if it does.
/// An interrupt is the operator's request; a missed deadline means the host or
/// the supervisor failed.
fn start_abandoned(signals: &AtomicBool, deadline: Instant) -> Option<anyhow::Error> {
    if signals.load(Ordering::Relaxed) {
        Some(anyhow::anyhow!("development run start was interrupted"))
    } else if Instant::now() >= deadline {
        Some(operational(anyhow::anyhow!(
            "development run did not start within six minutes"
        )))
    } else {
        None
    }
}

const CLEAN_START_HINT: &str = "In the project directory, use rstack dev start . --clean only if you want to delete this project's retained development data.";

fn add_kept_scenario_action(report: &mut Value) {
    if report["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|step| {
            step["result"] == "failed"
                && step["status"] == 409
                && matches!(
                    step["problem"]["code"].as_str(),
                    Some("mutation.conflict" | "idempotency.key-reused")
                )
        })
    {
        report["action"] = json!(format!("Stop the run before retrying. {CLEAN_START_HINT}"));
    }
}

/// Runs the supervisor's startup, turning a panic into an operational failure
/// that carries no panic payload.
fn catch_startup<T>(startup: impl FnOnce() -> Result<T>) -> Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(startup)).unwrap_or_else(|_| {
        Err(operational(anyhow::anyhow!(
            "development run startup failed internally"
        )))
    })
}

fn add_run_addresses(report: &mut Value, plan: &plan::Plan, application: Option<(String, &str)>) {
    if let Some((url, issuer)) = application {
        report["issuer"] = json!(issuer);
        report["application"] = json!(url);
    } else if plan.paired_run_binding() || plan.jwks_uri().is_some() {
        report["issuer"] = json!(plan.issuer);
    }
}

const RUN_ISSUER_PORT: &str = "run-issuer-port";

/// Read a saved loopback port using the same custody rules as retained keys.
fn retained_loopback_port(file: &Path, what: &str) -> Result<Option<u16>> {
    read_private(file)?
        .map(|saved| {
            let port = std::str::from_utf8(&saved)?
                .parse::<std::num::NonZeroU16>()
                .with_context(|| format!("the retained port of {what} is invalid"))?;
            Ok(port.get())
        })
        .transpose()
}

/// Resolve the authored sentinel once. A product-only paired run has no
/// browser server; its static JWKS and separate machine endpoint retain the
/// existing product-only signing path while this reservation owns its URI.
fn reserve_project_issuer(
    plan: &mut plan::Plan,
    state: Option<&Path>,
    clean: bool,
) -> Result<Option<TcpListener>> {
    let has_mandate_checks = plan.people.values().any(plan::TestPerson::checks_mandates);
    if plan.issuer != "run" {
        ensure!(
            plan.application.is_none()
                && plan.preview.is_none()
                && !plan.bindings.binds_run_issuer()
                && !has_mandate_checks,
            "captured run issuer was already resolved"
        );
        return Ok(None);
    }
    plan.validate_run_issuer(plan.has_marked_clients(), has_mandate_checks)?;
    let port = match state.filter(|_| !clean) {
        Some(state) if state.try_exists()? => {
            ensure_private(state, false)?;
            retained_loopback_port(&state.join(RUN_ISSUER_PORT), "the run issuer")
                .with_context(|| format!("cannot read the saved run issuer port. A clean start chooses a new port. {CLEAN_START_HINT}"))?
                .unwrap_or_default()
        }
        _ => 0,
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .with_context(|| {
            if port == 0 {
                "reserve run issuer loopback listener".to_owned()
            } else {
                format!("cannot bind the saved run issuer on loopback port {port}. Free the port and start again. A clean start chooses a new port. {CLEAN_START_HINT}")
            }
        })
        .map_err(operational)?;
    plan.issuer = format!("http://{}", listener.local_addr()?);
    Ok(Some(listener))
}

fn check_daemon(state: &Path, daemon: &str) -> Result<()> {
    if daemon.is_empty() {
        return Ok(());
    }
    if let Some(saved) = read_private(&state.join("docker-daemon"))? {
        let saved = std::str::from_utf8(&saved).with_context(|| {
            format!("cannot read the retained Docker daemon ID. {CLEAN_START_HINT}")
        })?;
        ensure!(
            saved == daemon,
            "Development state belongs to Docker daemon {saved}, but the current daemon is {daemon}. Switch back to {saved} to keep using its volume. {CLEAN_START_HINT}"
        );
    }
    Ok(())
}

fn orphan_project_state(state: &Path) -> Result<PathBuf> {
    let now = time::OffsetDateTime::now_utc();
    let timestamp = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}.{:09}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.nanosecond()
    );
    let mut orphan = state.as_os_str().to_owned();
    orphan.push(format!(".orphaned-{timestamp}"));
    let orphan = PathBuf::from(orphan);
    ensure!(
        !orphan.exists(),
        "orphaned development state already exists at {}",
        orphan.display()
    );
    fs::rename(state, &orphan).with_context(|| {
        format!(
            "cannot move development state {} to {}",
            state.display(),
            orphan.display()
        )
    })?;
    Ok(orphan)
}

fn worker(root: &Path, output: &mut dyn Write) -> Result<()> {
    let name = root
        .file_name()
        .and_then(|value| value.to_str())
        .context("invalid worker run directory")?;
    let expected = run_dir(name)?;
    ensure!(
        expected.canonicalize()? == root,
        "worker run directory differs from the allocated run"
    );
    ensure_private(root, false)?;
    let mut restored =
        read_run_input(root).context("cannot restore the captured development plan")?;
    ensure!(
        restored.run_id == name,
        "captured development plan has a different run ID"
    );
    if restored.issuer_only {
        return issuer_worker(root, restored, output);
    }
    if let Some(key) = &restored.project_key {
        ensure!(
            restored.managed_database
                && *key
                    == project_key(
                        &restored.project,
                        root.parent().context("missing development state root")?
                    ),
            "captured development plan has an invalid project key"
        );
    }
    let project_state = restored.project_state(root);
    let project_lock = restored
        .project_key
        .as_deref()
        .map(|key| lock_project(root, key))
        .transpose()?;
    let mut issuer_listener =
        reserve_project_issuer(&mut restored.plan, project_state.as_deref(), restored.clean)?;
    let run_issuer_port = issuer_listener
        .as_ref()
        .map(|listener| listener.local_addr().map(|address| address.port()))
        .transpose()?;
    let input = Arc::new(restored);
    let signals = signals()?;
    let mut products = ProductRunner::new(input.clone(), root, &signals)?;
    let clean_gate = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(CLEAN_GATE))?;
    let lock = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("worker.lock"))?;
    let lock = FileLock::exclusive(lock)?;
    ensure_private(root, false)?;
    if issuer_listener.is_some() {
        write_private(&root.join("input.json"), &capture_input(&input)?)?;
    }
    if input.session_binary.is_none() && input.plan.runs_evidence() {
        if let Some(listener) = issuer_listener.take() {
            products.hold_issuer_listener(listener);
        }
    }
    let mut database = None;
    let mut docker = None;
    let mut expiry = None;
    let mut browser = None;
    let image = Image::for_plan(input.requires_postgis());
    let mut orphaned_state = None;
    let mut retained_volume = false;
    let mut fresh_generation = None;
    let preview_artifact = input
        .preview
        .as_ref()
        .map(|_| root.join("application-preview"));
    let mut preview_signer = None;
    let mut function_reload = None;
    let prepared = catch_startup(|| {
        function_reload = reload::Watcher::start(root, &input)?;
        products.capture_preview_project()?;
        products.check()?;
        products.prepare_casework()?;
        if !input.strict {
            if let Some(digests) = &input.authored_digests {
                if let Some(ui) = plan::application_ui(&input.project, &input.plan, digests)? {
                    products.start_dev_ui(&ui)?;
                }
            }
        }
        if let Some(artifact) = &preview_artifact {
            if !input.strict {
                if let Some(preview) = &input.preview {
                    products.start_dev_ui(&preview.plan.ui)?;
                }
            }
            products.build_preview(artifact, false)?;
            if let Some(watcher) = &mut function_reload {
                watcher.capture_initial_inputs(artifact, &input.project)?;
            }
        }
        // Before activation, so an edit made while the run starts counts as a
        // change at the next start.
        let authored_sources = project_state
            .is_some()
            .then(|| retained_proof::authored_sources(&input, root, preview_artifact.as_deref()))
            .transpose()?;
        products.ensure_active()?;
        let issuer = Arc::new(Issuer::create(root)?);
        if input.needs_database() {
            let (admin, ca) = if input.managed_database {
                // The run's own server hands the by-address path its URL and the
                // CA the run drew, as an operator's server would.
                let key = input
                    .project_key
                    .as_deref()
                    .context("missing development project key")?;
                let state = project_state
                    .as_deref()
                    .context("missing development project state")?;
                let engine = docker.insert(Docker::connect()?);
                let daemon = engine.daemon_id()?;
                let state_exists = match fs::symlink_metadata(state) {
                    Ok(_) => {
                        ensure_private(state, false)?;
                        true
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                    Err(error) => return Err(error.into()),
                };
                if state_exists && !input.clean {
                    check_daemon(state, &daemon)?;
                }
                engine.require_free_volume(key, run_is_live)?;
                let volume_exists = engine.has_project_volume(key)?;
                products.ensure_active()?;
                retained_volume = !input.clean && volume_exists;
                if input.clean {
                    engine.remove_project_volume(key)?;
                }
                if state_exists && input.clean {
                    fs::remove_dir_all(state).with_context(|| {
                        format!("cannot remove development state {}", state.display())
                    })?;
                } else if state_exists && !volume_exists {
                    orphaned_state = Some(orphan_project_state(state)?);
                }
                if retained_volume {
                    ensure!(
                        state_exists,
                        "volume {} has no development state directory {}. {CLEAN_START_HINT}",
                        docker::volume_name(key),
                        state.display()
                    );
                }
                ensure_private(state, true)?;
                let generation_path = state.join("generation");
                let generation = if retained_volume {
                    let saved = read_private(&generation_path)?;
                    let generation = engine.volume_generation(key)?;
                    ensure!(
                        !generation.is_empty() && saved.as_deref() == Some(generation.as_bytes()),
                        "volume {} and development state directory {} have different generations. {CLEAN_START_HINT}",
                        docker::volume_name(key),
                        state.display()
                    );
                    generation
                } else {
                    let generation = Uuid::new_v4().simple().to_string();
                    write_private(&generation_path, generation.as_bytes())?;
                    fresh_generation = Some(generation.clone());
                    generation
                };
                if !daemon.is_empty() {
                    write_private(&state.join("docker-daemon"), daemon.as_bytes())?;
                }
                if let Some(port) = run_issuer_port {
                    write_private(&state.join(RUN_ISSUER_PORT), port.to_string().as_bytes())?;
                }
                let server = engine.start_server(
                    root,
                    &input.project,
                    &input.run_id,
                    image,
                    key,
                    &generation,
                )?;
                write_private(&root.join("postgres-ca"), &server.ca_pem)?;
                (server.admin_url, Some(server.ca_pem))
            } else {
                let ca = env::var_os(CA_FILE)
                    .map(|path| {
                        let bytes = plan::read(Path::new(&path), 1024 * 1024)
                            .context("cannot read the PostgreSQL CA file")
                            .map_err(operational)?;
                        write_private(&root.join("postgres-ca"), &bytes)?;
                        Ok::<_, anyhow::Error>(bytes)
                    })
                    .transpose()?;
                let admin = Zeroizing::new(
                    env::var(DATABASE_URL)
                        .map_err(|_| anyhow::anyhow!("missing PostgreSQL administrator URL"))?,
                );
                (admin, ca)
            };
            let mut connected =
                Database::connect(&admin, ca.as_deref(), &input.run_id).map_err(with_ca_hint)?;
            connected.set_project_key(input.project_key.clone());
            // Recovery of a hosted attachment must never fall back to adopting
            // names alone, even on an interrupted or refused reservation.
            let slot = recovery_slot()?;
            if let Some(value) = &slot {
                write_private(&root.join("recovery-slot"), value.as_bytes())?;
            }
            // Bind recovery to this cluster before making even a reservation.
            write_private(
                &root.join(POSTGRES_IDENTITY),
                &serde_json::to_vec(connected.recovery_identity())?,
            )
            .context("cannot record the PostgreSQL cluster for recovery")
            .map_err(operational)?;
            let connected = database.insert(connected);
            if let Some(slot) = slot {
                connected
                    .record_recovery(&slot, &provisioned_databases(root)?)
                    .map_err(operational)?;
            }
        }
        if input.session_binary.is_some() {
            let listener = issuer_listener
                .take()
                .context("missing preview issuer reservation")?;
            browser = Some(products.prepare_preview_browser(listener, issuer.clone())?);
        }
        if let Some(state) = &project_state {
            shared_sign_in::check_retained(state, retained_volume, products.shared_identity())?;
        }
        let urls = products.start(database.as_mut(), &mut docker, issuer.clone())?;
        let mut skipped_flows = input.unstarted_flows.clone();
        let flows = products.start_flows(database.as_mut(), &issuer, &urls, &mut skipped_flows)?;
        let early_preview = if let Some(artifact) = preview_artifact
            .as_deref()
            .filter(|_| input.session_binary.is_some() && products.has_review_door())
        {
            let authorization =
                products.preview_authorization(&issuer, clock()? + input.ttl_seconds)?;
            let prepared = products.prepare_application(&urls, Some((artifact, &authorization)))?;
            Some(products.start_session_preview(prepared, &urls)?)
        } else {
            None
        };
        if early_preview.is_some() {
            let expires_at = clock()? + input.ttl_seconds;
            if let Some(browser) = &browser {
                browser.activate(expires_at);
            }
            products.activate_preview_identity(expires_at)?;
        }
        let scenario_state = project_state
            .as_ref()
            .map(|state| state.join("scenarios.json"));
        let mut applied: BTreeMap<String, String> = match scenario_state.as_deref() {
            Some(path) => read_private(path)?
                .map(|bytes| serde_json::from_slice(&bytes))
                .transpose()
                .with_context(|| format!("cannot read retained journeys. {CLEAN_START_HINT}"))?
                .unwrap_or_default(),
            None => BTreeMap::new(),
        };
        let mut passes = project_state
            .as_deref()
            .zip(authored_sources.as_deref())
            .map(|(state, sources)| {
                retained_proof::JourneyPasses::load(
                    state,
                    &input,
                    products.breg_revisions(),
                    sources,
                )
            })
            .transpose()?;
        let mut journey_reports = Vec::new();
        for journey in &input.scenarios {
            let digest = registry_platform_config::sha256_uri(&serde_json::to_vec(journey)?);
            if applied.get(&journey.id) == Some(&digest) {
                journey_reports.push(retained_proof::skipped_journey(
                    &journey.id,
                    &input.run_id,
                    passes
                        .as_ref()
                        .is_some_and(|passes| passes.covers(&journey.id, &digest)),
                ));
                continue;
            }
            let mut report = serde_json::to_value(
                products
                    .journey(
                        &issuer,
                        &urls,
                        journey,
                        early_preview
                            .as_ref()
                            .map(|running| running.origin.as_str()),
                    )
                    .context("cannot run the journey")?,
            )?;
            if report["result"] == "passed" {
                if let Some(path) = &scenario_state {
                    if let Some(passes) = &mut passes {
                        passes.record(&journey.id, &digest)?;
                    }
                    applied.insert(journey.id.clone(), digest);
                    write_private(path, &serde_json::to_vec(&applied)?)?;
                }
            } else if retained_volume {
                add_kept_scenario_action(&mut report);
            }
            journey_reports.push(report);
        }
        ensure!(
            products.services_alive()?,
            "a product exited during the journey"
        );
        let mut application_url = None;
        let mut preview_upstream = None;
        if input.plan.application.is_some() {
            let listener = issuer_listener
                .take()
                .context("missing application issuer reservation")?;
            let prepared = products.prepare_application(&urls, None)?;
            browser = Some(BrowserServer::start(
                listener,
                input.clone(),
                issuer.clone(),
                prepared
                    .client
                    .context("missing application browser client")?,
            )?);
            application_url = Some(products.start_application(prepared.launch)?);
        }
        if let Some(artifact) = &preview_artifact {
            let preview = input
                .plan
                .preview
                .as_ref()
                .context("missing preview page")?;
            let products::RunningPreview { origin } = match early_preview {
                Some(running) => running,
                None => {
                    let authorization =
                        products.preview_authorization(&issuer, clock()? + input.ttl_seconds)?;
                    let prepared =
                        products.prepare_application(&urls, Some((artifact, &authorization)))?;
                    products.start_session_preview(prepared, &urls)?
                }
            };
            let page = &preview.page;
            let browser_origin = input.public_origin.as_deref().unwrap_or(&origin);
            application_url = Some(format!("{browser_origin}{page}"));
            if input.public_origin.is_some() {
                preview_upstream = Some(origin);
            }
            if input
                .preview
                .as_ref()
                .is_some_and(|build| build.plan.local_service_authorities().next().is_some())
            {
                preview_signer = Some(issuer);
            }
        }
        let expires_at = clock()? + input.ttl_seconds;
        // Host setup can take longer than a short run. Align worker tokens
        // with the final deadline before advertising readiness.
        products.refresh_flow_tokens(expires_at)?;
        if let Some(signer) = &preview_signer {
            products.preview_authorization(signer, expires_at)?;
        }
        if let Some(browser) = &browser {
            browser.activate(expires_at);
        }
        products.activate_preview_identity(expires_at)?;
        expiry = Some(expires_at);
        let mut report = json!({
            "schema_version": SCHEMA, "run_id": input.run_id, "status": "ready",
            "products": urls, "people": input.plan.people.keys().collect::<Vec<_>>(),
            "expires_at": expires_at, "logs": root.join("logs"),
        });
        report["database"] = if !input.needs_database() {
            json!({"mode": "none"})
        } else if input.managed_database {
            json!({
                "mode": "managed", "image": image.reference,
                "developmentState": project_state,
                "replacedMissingVolume": orphaned_state.is_some(),
                "orphanedState": orphaned_state,
                "volume": docker::volume_name(input.project_key.as_deref().expect("managed key")),
                "retention": format!("Development data is kept after stop in {}. {CLEAN_START_HINT}", project_state.as_ref().expect("managed state").display())
            })
        } else {
            json!({"mode": "address", "retention": "Databases and roles on the supplied PostgreSQL server are run-scoped and dropped at stop."})
        };
        if !flows.is_empty() {
            report["flows"] = json!(flows);
        }
        if !skipped_flows.is_empty() {
            report["unstartedFlows"] = json!(skipped_flows);
        }
        let sinks = products.sinks();
        if sinks.as_object().is_some_and(|sinks| !sinks.is_empty()) {
            report["sinks"] = sinks;
        }
        products.report_source_mocks(&mut report);
        if let Some(hook_sink) = products.breg_hook_report() {
            report["bregHookSink"] = hook_sink;
        }
        let hook_sinks = products.signed_hook_reports();
        if !hook_sinks.is_empty() {
            report["hookSinks"] = json!(hook_sinks);
        }
        let created_keys = products.created_kept_keys();
        if !created_keys.is_empty() {
            report["createdKeptKeys"] = json!(created_keys.as_slice());
        }
        if !products.blocked_open_work().is_empty() {
            report["blockedOpenWork"] = json!(products.blocked_open_work());
        }
        report["runtimeConfigs"] = products.runtime_configs();
        if let Some(declarations) = products.breg_client_declaration_report() {
            report["bregClientDeclarations"] = declarations;
        }
        report["scenarios"] = json!(journey_reports);
        // A running supervisor can be useful for local diagnosis even
        // when the whole declared service is not available.
        if input.plan.ask_on_start.is_some() {
            // The initiating process performs this request. The supervisor
            // records no subject, question or answer in the status report.
            report["requiresVerifiedAnswer"] = json!(true);
        }
        report["serviceReady"] = json!(input.plan.ask_on_start.is_none() && service_ready(&report));
        report["scenarioDigest"] = json!(input.scenario_digest);
        if let Some(url) = &application_url {
            if let Some(sign_ins) = products.preview_identity_report(url)? {
                report["externalSignIns"] = sign_ins;
            }
        }
        let application = application_url.map(|url| {
            let issuer = browser
                .as_ref()
                .map_or(input.plan.issuer.as_str(), |server| server.origin.as_str());
            (url, issuer)
        });
        add_run_addresses(&mut report, &input.plan, application);
        if let Some(upstream) = preview_upstream {
            report["previewUpstream"] = json!(upstream);
        }
        products.report_client_credentials(&mut report, expires_at);
        if input.session_binary.is_some() {
            let preview = input
                .plan
                .preview
                .as_ref()
                .context("missing preview people")?;
            report["signInAs"] = json!(preview.browser_actors(&input.plan).collect::<Vec<_>>());
        }
        if input
            .preview
            .as_ref()
            .is_some_and(|preview| preview.plan.serves_functions())
        {
            add_preview_sandbox_notice(root, &mut report)?;
        }
        if input
            .preview
            .as_ref()
            .is_some_and(|preview| !preview.plan.function_connection_names().is_empty())
        {
            add_substitution(&mut report, PREVIEW_CONNECTION_SUBSTITUTION);
        }

        if let (Some(state), Some(key)) = (&project_state, &input.project_key) {
            write_private(&state.join(format!("run-{}", input.run_id)), key.as_bytes())?;
        }
        write_private(&root.join(REPORT), &capture_report(&report)?)?;
        reload::add_status(root, &mut report)?;
        Ok::<_, anyhow::Error>(report)
    });

    let mut failure = None;
    let mut told_parent = false;
    match prepared {
        Ok(report) => {
            if let Err(error) = reply(output, &WorkerReply::Ready { report }) {
                failure = Some(WorkerReply::failure(
                    format!("cannot report development run readiness: {error}"),
                    true,
                ));
            } else {
                told_parent = true;
                let deadline = Instant::now() + Duration::from_secs(input.ttl_seconds);
                let mut refresh = Instant::now() + Duration::from_secs(30 * 60);
                while Instant::now() < deadline
                    && !stopping(root, &signals)
                    && !expiry.is_some_and(|at| clock().map_or(true, |now| expired(now, at)))
                {
                    match products.services_alive() {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(error) => {
                            eprintln!("rstack dev: {error:#}");
                            failure = Some(WorkerReply::failed(&error));
                            break;
                        }
                    }
                    if browser
                        .as_ref()
                        .is_some_and(|server: &BrowserServer| !server.alive())
                        || !products.preview_identity_alive()
                    {
                        break;
                    }
                    if Instant::now() >= refresh {
                        if let Some(expires_at) = expiry {
                            if let Err(error) = products.refresh_flow_tokens(expires_at) {
                                failure = Some(WorkerReply::failed(&error));
                                break;
                            }
                        }
                        if let (Some(signer), Some(expires_at)) = (&preview_signer, expiry) {
                            if let Err(error) = products.preview_authorization(signer, expires_at) {
                                failure = Some(WorkerReply::failed(&error));
                                break;
                            }
                        }
                        refresh = Instant::now() + Duration::from_secs(30 * 60);
                    }
                    if let Some(watcher) = &mut function_reload {
                        if let Err(error) =
                            watcher.poll(&input, &mut products, browser.as_ref(), deadline)
                        {
                            if error.is::<reload::SessionRestartFailed>() {
                                failure = Some(WorkerReply::failed(&error));
                                break;
                            }
                            eprintln!("rstack dev: function reload status unavailable: {error}");
                            function_reload = None;
                        }
                    }
                    thread::sleep(POLL);
                }
            }
        }
        Err(error) => failure = Some(WorkerReply::failed(&error)),
    }
    let stopped = simple_report(&input.run_id, "stopping");
    drop(browser.take());
    products.stop_preview_identity();
    let mark_stopping = write_private(&root.join(REPORT), &serde_json::to_vec(&stopped)?);
    // Keep the exact ownership list until both the supervised processes and
    // their database resources have been released. Drop the run-scoped
    // objects before removing any managed server. Docker keeps named volumes
    // when the run's containers are removed by label.
    let ready_reported = told_parent;
    let cleanup = retry_cleanup(
        CLEANUP_BUDGET,
        CLEANUP_PAUSE,
        || {
            products.stop().and_then(|()| {
                database.as_mut().map_or(Ok(()), Database::cleanup)?;
                drop(database.take());
                if let Some(engine) = &docker {
                    engine.remove(&input.run_id)?;
                    // An unsuccessful first start has no run ID the caller can
                    // use for stop --clean. Discard only the generation it made.
                    if let (Some(_), Some(generation), Some(state), Some(key)) = (
                        failure.as_ref().filter(|_| !ready_reported),
                        &fresh_generation,
                        &project_state,
                        &input.project_key,
                    ) {
                        ensure_private(state, false)?;
                        if engine.has_project_volume(key)?
                            && engine.volume_generation(key)? == *generation
                        {
                            engine.remove_project_volume(key)?;
                        }
                        fs::remove_dir_all(state).with_context(|| {
                            format!("cannot remove development state {}", state.display())
                        })?;
                    }
                }
                Ok(())
            })
        },
        || {
            if let Some(failed) = failure.as_ref().filter(|_| !told_parent) {
                let _ = reply(output, failed);
                told_parent = true;
            }
        },
    );
    if let Err(error) = cleanup {
        return Err(cleanup_gave_up(root, &input.run_id, &error).into());
    }
    // On acceptance the supervisor owns cleaning through directory removal.
    // A caller that arrives after removal uses the ended run's project record.
    let clean_gate = FileLock::exclusive(clean_gate)?;
    let request = root.join(CLEAN_REQUEST);
    if request.exists() {
        let clean = (|| -> Result<()> {
            let state = project_state
                .as_deref()
                .context("missing development project state")?;
            let key = input
                .project_key
                .as_deref()
                .context("missing development project key")?;
            let engine = docker
                .as_ref()
                .context("missing managed Docker connection")?;
            clean_project(engine, state, key)
        })();
        let failure = clean.err().map(|error| format!("{error:#}"));
        fs::write(&request, serde_json::to_vec(&failure)?)?;
    }
    // A failed run keeps its logs outside the run directory.
    let removed = if failure.is_some() {
        keep_logs(root, &input.run_id).map(drop)
    } else {
        Ok(())
    }
    .and_then(|()| remove_run_dir(root));
    if let Some(WorkerReply::Failed { error, operational }) = failure.filter(|_| !told_parent) {
        let error = match removed.as_ref() {
            Ok(()) => error,
            Err(cleanup) => format!("{error}; run {} {cleanup}", input.run_id),
        };
        reply(output, &WorkerReply::failure(error, operational))?;
    }
    removed?;
    // Product-only runs keep the logical issuer port reserved until cleanup.
    drop(issuer_listener);
    // If the root is gone, no stale ready report could have survived.
    mark_stopping?;
    drop(products);
    drop(clean_gate);
    drop(lock);
    drop(project_lock);
    Ok(())
}

fn issuer_worker(root: &Path, restored: RunInput, output: &mut dyn Write) -> Result<()> {
    issuer_worker_with(
        root,
        restored,
        output,
        bindings::DevelopmentIssuerServer::start,
    )
}

fn issuer_worker_with<F>(
    root: &Path,
    mut restored: RunInput,
    output: &mut dyn Write,
    start_server: F,
) -> Result<()>
where
    F: FnOnce(
        TcpListener,
        &Path,
        Arc<RunInput>,
        Arc<Issuer>,
        u64,
    ) -> Result<bindings::DevelopmentIssuerServer>,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .context("reserve development issuer loopback listener")
        .map_err(operational)?;
    restored.plan.issuer = format!("http://{}", listener.local_addr()?);
    let input = Arc::new(restored);
    let signals = signals()?;
    let clean_gate = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(CLEAN_GATE))?;
    let lock = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("worker.lock"))?;
    let lock = FileLock::exclusive(lock)?;
    ensure_private(root, false)?;
    write_private(&root.join("input.json"), &capture_input(&input)?)?;

    let mut server = None;
    let mut expiry = None;
    let prepared = catch_startup(|| {
        let issuer = Arc::new(Issuer::create(root)?);
        let expires_at = clock()? + input.ttl_seconds;
        let started = start_server(listener, root, input.clone(), issuer, expires_at)?;
        let report = json!({
            "schema_version": SCHEMA,
            "run_id": input.run_id,
            "status": "ready",
            "issuer": started.origin,
            "jwks_uri": started.jwks_uri,
            "token_endpoint": started.token_endpoint,
            "clients": started.clients_report,
            "people": input.plan.people.keys().collect::<Vec<_>>(),
            "expires_at": expires_at,
            "logs": root.join("logs"),
        });
        server = Some(started);
        expiry = Some(expires_at);
        write_private(&root.join(REPORT), &capture_report(&report)?)?;
        Ok::<_, anyhow::Error>(report)
    });

    let mut failure = None;
    let mut server_failure: Option<String> = None;
    match prepared {
        Ok(report) => {
            if let Err(error) = reply(output, &WorkerReply::Ready { report }) {
                failure = Some(WorkerReply::failure(
                    format!("cannot report development issuer readiness: {error}"),
                    true,
                ));
            } else {
                let deadline = Instant::now() + Duration::from_secs(input.ttl_seconds);
                while Instant::now() < deadline
                    && !stopping(root, &signals)
                    && !expiry.is_some_and(|at| clock().map_or(true, |now| expired(now, at)))
                {
                    if let Some(issuer_server) = server.as_ref() {
                        if !issuer_server.alive() {
                            let reason = issuer_server.error().unwrap_or_else(|| {
                                "development issuer server stopped unexpectedly".to_owned()
                            });
                            eprintln!("rstack dev issuer failed: {reason}");
                            server_failure = Some(reason);
                            break;
                        }
                    }
                    thread::sleep(POLL);
                }
            }
        }
        Err(error) => failure = Some(WorkerReply::failed(&error)),
    }
    drop(server.take());
    let stopped = simple_report(&input.run_id, "stopping");
    let mark_stopping = write_private(&root.join(REPORT), &serde_json::to_vec(&stopped)?);
    let removed = if failure.is_some() || server_failure.is_some() {
        keep_logs(root, &input.run_id).map(drop)
    } else {
        Ok(())
    }
    .and_then(|()| remove_run_dir(root));
    if let Some(WorkerReply::Failed { error, operational }) = failure {
        let error = match removed.as_ref() {
            Ok(()) => error,
            Err(cleanup) => format!("{error}; run {} {cleanup}", input.run_id),
        };
        reply(output, &WorkerReply::failure(error, operational))?;
    }
    removed?;
    mark_stopping?;
    drop(clean_gate);
    drop(lock);
    if let Some(reason) = server_failure {
        return Err(operational(anyhow::anyhow!(
            "development issuer failed: {reason}"
        )));
    }
    Ok(())
}

fn reply(output: &mut dyn Write, message: &WorkerReply) -> Result<()> {
    serde_json::to_writer(&mut *output, message)?;
    writeln!(output)?;
    output.flush()?;
    Ok(())
}

fn status(run_id: &str) -> Result<Value> {
    let root = run_dir(run_id)?;
    let mut report = status_at(&root, run_id)?;
    reload::add_status(&root, &mut report)?;
    esignet_preview::add_status(&root, &mut report)?;
    Ok(report)
}

fn status_target(target: &Path) -> Result<Value> {
    if let Some(run_id) = target.to_str().filter(|value| run_dir_name(value)) {
        status(run_id)
    } else {
        status_project_at(target, &state_dir()?)
    }
}

fn status_project_at(project: &Path, state: &Path) -> Result<Value> {
    let (project, runs) = live_project_runs(project, state)?;
    Ok(json!({
        "schema_version": SCHEMA,
        "status": "complete",
        "project": project.to_string_lossy(),
        "runs": runs,
    }))
}

#[derive(Serialize)]
struct ProjectRun {
    run_id: String,
    status: String,
}

fn live_project_runs(project: &Path, state: &Path) -> Result<(PathBuf, Vec<ProjectRun>)> {
    let project = project.canonicalize().map_err(|error| {
        Usage(format!(
            "cannot open development project {}: {error}",
            project.display()
        ))
    })?;
    ensure!(
        project.is_dir(),
        Usage(format!(
            "{} is not a development project directory",
            project.display()
        ))
    );
    let live = match ensure_private(state, false) {
        Ok(()) => live_run_ids(state)?,
        Err(error) if missing_run_file(&error) => LiveRuns::default(),
        Err(error) => return Err(error),
    };
    if let Some(error) = live.error {
        return Err(error);
    }
    let mut runs = Vec::new();
    for run_id in live.ids {
        let root = state.join(&run_id);
        match live_project_run(&root, &run_id, &project) {
            Ok(Some(status)) => runs.push(ProjectRun { run_id, status }),
            Ok(None) => {}
            Err(error)
                if error.is::<RecoveryNeeded>() || missing_run_file(&error) || !root.exists() => {}
            Err(error) => return Err(error),
        }
    }
    Ok((project, runs))
}

/// A project shortcut could not select one live run.
#[derive(Debug, thiserror::Error)]
#[error("This project has multiple live runs ({0}). The shortcut needs exactly one. Check rstack dev status . and stop each unwanted run with rstack dev stop RUN_ID.")]
pub struct MultipleProjectRuns(String);

fn project_run_id(project: &Path, state: &Path) -> Result<String> {
    let (_, runs) = live_project_runs(project, state)?;
    match runs.as_slice() {
        [run] => Ok(run.run_id.clone()),
        [] => anyhow::bail!(
            "There is no live run for this project. The shortcut needs exactly one. Check rstack dev status . or start a run with rstack dev start."
        ),
        _ => anyhow::bail!(MultipleProjectRuns(
            runs.iter().map(|run| run.run_id.as_str()).collect::<Vec<_>>().join(", ")
        )),
    }
}

fn missing_run_file(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
}

fn live_project_run(root: &Path, run_id: &str, project: &Path) -> Result<Option<String>> {
    if read_run_input(root)?.project != project {
        return Ok(None);
    }
    let report = status_at(root, run_id)?;
    Ok(report["status"]
        .as_str()
        .filter(|status| matches!(*status, "ready" | "stopping"))
        .map(str::to_owned))
}

fn status_at(root: &Path, run_id: &str) -> Result<Value> {
    if !root.exists() {
        return Err(Usage(format!(
            "no development run {run_id} in {}; it never started, or it has stopped and been cleaned up",
            root.parent().expect("run directory has a state root").display()
        ))
        .into());
    }
    let observed = (|| {
        if supervisor_gone(root)? {
            return Err(RecoveryNeeded {
                run_id: run_id.to_owned(),
                facts: lost_supervisor_facts(root, run_id),
            }
            .into());
        }
        let mut report: Value = read_json(&root.join(REPORT), MAXIMUM_RUN_REPORT_BYTES)
            .context("the development run has not reported readiness")?;
        if report["expires_at"]
            .as_u64()
            .is_some_and(|expiry| clock().is_ok_and(|now| now >= expiry))
        {
            return Ok(simple_report(run_id, "stopping"));
        }
        if report["requiresVerifiedAnswer"] == true {
            report["serviceReady"] = json!(
                service_ready(&report)
                    && read_private(&root.join(ASK_VERIFIED))?.as_deref() == Some(b"yes")
            );
        }
        Ok(report)
    })();
    if observed.is_err() && !root.exists() {
        return Ok(simple_report(run_id, "stopped"));
    }
    observed
}

fn service_ready(report: &Value) -> bool {
    report["status"] == "ready"
        && !has_failed_journey(report)
        && retained_proof::untested_journeys(report).is_none()
        && report
            .get("unstartedFlows")
            .is_none_or(|flows| flows.as_array().is_some_and(Vec::is_empty))
        && report.get("askOnStart").is_none_or(|ask| ask["ok"] == true)
        && ["products", "flows"].iter().any(|key| {
            report[*key]
                .as_object()
                .is_some_and(|entries| !entries.is_empty())
        })
}

fn has_failed_journey(report: &Value) -> bool {
    report["scenarios"]
        .as_array()
        .is_some_and(|scenarios| scenarios.iter().any(|item| item["result"] == "failed"))
}

/// One local test identity and the running product its bearer is for.
/// Resolve before entering the caller's async runtime. Keep the token in memory.
pub struct LocalIdentity {
    pub origin: String,
    pub runtime_config: PathBuf,
    pub profile: String,
    pub token: Zeroizing<String>,
}

impl LocalIdentity {
    /// Select an exact BReg test person in the current development project.
    pub fn breg(alias: &str) -> Result<Self> {
        Self::at(Path::new("."), &state_dir()?, Product::Breg, alias)
    }

    /// Select an exact Evidence test person in the current development project.
    pub fn evidence(alias: &str) -> Result<Self> {
        Self::at(Path::new("."), &state_dir()?, Product::Evidence, alias)
    }

    fn at(project: &Path, state: &Path, product: Product, alias: &str) -> Result<Self> {
        let run_id = project_run_id(project, state)?;
        let root = state.join(&run_id);
        let report = status_at(&root, &run_id)?;
        if report["status"] == "stopping" {
            anyhow::bail!(
                "Run {run_id} is stopping and is not ready. Wait until it disappears from rstack dev status . before running rstack dev start."
            );
        }
        ensure!(
            report["status"] == "ready",
            "The development run is not ready. Check rstack dev status ."
        );
        ensure!(
            !has_failed_journey(&report),
            "A journey failed in run {run_id}. Check rstack dev status {run_id}, stop it with rstack dev stop {run_id}, then fix the failure before running rstack dev start."
        );
        let expires = report["expires_at"]
            .as_u64()
            .context("run expiry is missing")?;
        let input = captured_input(&root)?;
        ensure!(
            input.run_id == run_id && report["run_id"] == run_id,
            "The development run does not match its report."
        );
        ensure!(
            !input.issuer_only,
            "Run {run_id} is issuer-only and serves no products. Run rstack dev stop {run_id}, then rstack dev start."
        );
        check_person_issuance(&input, alias)?;

        let name = product.name();
        let explicit = match product {
            Product::Breg => "rstack breg api '/v1/records/TYPE?accessProfile=PROFILE' --url URL --header @FILE",
            Product::Evidence => "rstack evidence request prepare --definition ID --purpose PURPOSE --subject ROLE:FIELD=VALUE --name NAME --evidence-url URL --header @HEADER_FILE --runtime-config RUNTIME_FILE --posture development",
            _ => unreachable!("local identities are only requested for BReg and Evidence"),
        };
        let entries: Vec<_> = input
            .plan
            .products
            .iter()
            .filter(|entry| entry.product == product)
            .collect();
        let entry = match entries.as_slice() {
            [entry] => *entry,
            [] => anyhow::bail!(
                "This run has no {name} project. The shortcut needs exactly one. Check the directory and the products in service.yaml or, for a standalone development plan, dev.yaml."
            ),
            _ => anyhow::bail!(
                "This run has multiple {name} projects ({}). The shortcut needs exactly one. Use the chosen project's local settings with {explicit}",
                entries.iter().map(|entry| entry.key()).collect::<Vec<_>>().join(", ")
            ),
        };
        let origin = report["products"][entry.key()]
            .as_str()
            .with_context(|| format!("{name} is not running in this project."))?;
        ensure!(
            products::is_loopback_run_issuer(origin),
            "The {name} URL must be a loopback HTTP origin."
        );
        let runtime_config = report["runtimeConfigs"][entry.key()]
            .as_str()
            .context("The run has no runtime configuration for this project.")?;
        let runtime_config = Path::new(runtime_config)
            .canonicalize()
            .context("The project's runtime configuration is unavailable.")?;
        ensure!(
            runtime_config.starts_with(root.canonicalize()?) && runtime_config.is_file(),
            "The runtime configuration must be a file in this run."
        );

        let person = input.plan.people.get(alias).context(
            "The test person is not in this run's plan. Choose a name from people in dev.yaml.",
        )?;
        let grant = person
            .grant_for(entry)
            .context("The test person has no grant for this project. The shortcut needs exactly one profile. Check the roles in dev.yaml.")?;
        if !grant.additional_profiles.is_empty() {
            let profiles = std::iter::once(&grant.profile)
                .chain(&grant.additional_profiles)
                .filter(|profile| plan::identifier(profile))
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            anyhow::bail!(
                "The test person has multiple profiles ({profiles}). The shortcut needs exactly one. Use the local URL and header file with {explicit}"
            );
        }
        ensure!(
            product != Product::Breg || input.breg_authority_for(entry).is_some(),
            "The run is missing its BReg authority."
        );
        let token = Issuer::load(&root)?.token_for_project(
            &input,
            person,
            entry,
            issuer::token_expiry(expires, clock()?),
        )?;
        Ok(Self {
            origin: origin.to_owned(),
            runtime_config,
            profile: grant.profile.clone(),
            token,
        })
    }
}

/// The refusal for a test person the run's plan does not name.
fn unknown_person<V>(person: &str, people: &BTreeMap<String, V>) -> anyhow::Error {
    let names: Vec<_> = people.keys().map(String::as_str).collect();
    anyhow::anyhow!(
        "test person \"{person}\" is not in the run's plan; the plan names {}",
        names.join(", ")
    )
}

fn token(run_id: &str, person: &str) -> Result<Value> {
    ensure!(
        plan::identifier(person),
        Usage(format!(
            "invalid test person name \"{person}\"; start with a lowercase letter and use lowercase letters, digits, underscores, and hyphens"
        ))
    );
    let root = run_dir(run_id)?;
    let report = status_at(&root, run_id)?;
    token_from_report(&root, run_id, person, &report)
}

fn check_person_issuance(input: &RunInput, person: &str) -> Result<()> {
    ensure!(
        input.plan.jwks_uri().is_none(),
        "This run uses an external issuer. Obtain tokens from that issuer."
    );
    ensure!(
        input
            .plan
            .bindings
            .evidence_source
            .as_ref()
            .is_none_or(|binding| binding.identity != person),
        "The Evidence source identity obtains its token through the run-local token endpoint."
    );
    Ok(())
}

fn token_from_report(root: &Path, run_id: &str, person: &str, report: &Value) -> Result<Value> {
    ensure!(
        report["status"] == "ready",
        "development run {run_id} is not ready"
    );
    let input = read_run_input(root)?;
    check_person_issuance(&input, person)?;
    let signer = Issuer::load(root)?;
    let run_expires = report["expires_at"]
        .as_u64()
        .context("run expiry is missing")?;
    // Report the expiry the tokens carry, which is earlier than the run's.
    let expires = issuer::token_expiry(run_expires, clock()?);
    let subject = input
        .plan
        .people
        .get(person)
        .ok_or_else(|| unknown_person(person, &input.plan.people))?;
    let mut credentials = Vec::new();
    for entry in &input.plan.products {
        let Some(grant) = subject.grant_for(entry) else {
            continue;
        };
        let token = signer.token_for_project(&input, subject, entry, expires)?;
        let path = root.join(format!(
            "headers-{}-{person}-{}",
            entry.resource_name(),
            Uuid::new_v4().simple()
        ));
        let headers = format!("Authorization: Bearer {}\n", &*token);
        write_private(&path, Zeroizing::new(headers).as_bytes())?;
        credentials
            .push(json!({"product": entry.key(), "profile": grant.profile, "header_file": path}));
    }
    if input.plan.bindings.has_context_provider() {
        if let (Some(breg_grant), Some(_)) = (
            subject.grants.get(&Product::Breg),
            subject.grants.get(&Product::Casework),
        ) {
            let source_token = signer.token(&input, subject, Product::Breg, expires)?;
            let path = root.join(format!(
                "headers-casework-source-{person}-{}",
                Uuid::new_v4().simple()
            ));
            let headers = format!(
                "Registry-Source-Authorization: Bearer {}\nRegistry-Source-Profile: {}\n",
                &*source_token, breg_grant.profile
            );
            write_private(&path, Zeroizing::new(headers).as_bytes())?;
            credentials.push(json!({
                "product": "casework-source",
                "profile": breg_grant.profile,
                "header_file": path
            }));
        }
    }
    Ok(json!({
        "schema_version": SCHEMA, "run_id": run_id, "status": "token",
        "alias": person, "credentials": credentials, "expires_at": expires,
    }))
}

const CLEAN_GATE: &str = "stop-clean.lock";
const CLEAN_REQUEST: &str = "stop-clean.request";

fn clean_project(engine: &Docker, state: &Path, key: &str) -> Result<()> {
    ensure_private(state, false)?;
    let generation = read_private(&state.join("generation"))?
        .with_context(|| format!("missing project generation. {CLEAN_START_HINT}"))?;
    check_daemon(state, &engine.daemon_id()?)?;
    engine.require_free_volume(key, run_is_live)?;
    if engine.has_project_volume(key)? {
        ensure!(
            engine.volume_generation(key)?.as_bytes() == generation,
            "volume {} and development state directory {} have different generations. {CLEAN_START_HINT}",
            docker::volume_name(key),
            state.display()
        );
        engine.remove_project_volume(key)?;
    }
    fs::remove_dir_all(state)
        .with_context(|| format!("cannot remove development state {}", state.display()))
}

fn request_clean(root: &Path, run_id: &str) -> Result<Option<File>> {
    let gate = match File::open(root.join(CLEAN_GATE)) {
        Ok(gate) => gate,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if !root.exists() {
                return Ok(None);
            }
            return Err(Operational(format!(
                "run {run_id} is still starting. Retry when it reports ready, or run rstack dev stop {run_id} without --clean."
            )).into());
        }
        Err(error) => return Err(error).context("cannot open the supervisor's stop --clean lock"),
    };
    let _gate = FileLock::exclusive(gate)?;
    if !root.exists() {
        return Ok(None);
    }
    ensure!(
        captured_input(root)?.project_key.is_some(),
        "--clean requires a run using managed development PostgreSQL"
    );
    let result = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(root.join(CLEAN_REQUEST))?;
    Ok(Some(result))
}

fn project_for_ended_run(root: &Path, run_id: &str) -> Result<Option<(String, PathBuf)>> {
    let Some(base) = root.parent().filter(|base| base.exists()) else {
        return Ok(None);
    };
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(key) = name
            .to_str()
            .and_then(|name| name.strip_prefix("development-project-"))
            .filter(|key| run_dir_name(key))
        else {
            continue;
        };
        if entry.file_type()?.is_dir() && entry.path().join(format!("run-{run_id}")).is_file() {
            return Ok(Some((key.to_owned(), entry.path())));
        }
    }
    Ok(None)
}

fn stop_with_clean(run_id: &str, clean: bool) -> Result<Value> {
    if !clean {
        // Like status, anything that is not a run ID names a project.
        if !run_dir_name(run_id) {
            let id = project_run_id(Path::new(run_id), &state_dir()?)?;
            return stop(&id);
        }
        return stop(run_id);
    }
    let root = run_dir(run_id)?;
    if root.exists() {
        match ensure_private(&root, false) {
            Ok(()) => {}
            Err(error) if root.exists() => return Err(error),
            Err(_) => {}
        }
        if let Some(mut result) = request_clean(&root, run_id)? {
            let recovery = || {
                format!(
                    "Run rstack dev stop {run_id} --recover. {}",
                    clean_after_recovery_hint(run_id)
                )
            };
            let mut report = stop(run_id).map_err(|error| {
                if error.is::<RecoveryNeeded>() {
                    error.context(recovery())
                } else {
                    error
                }
            })?;
            let mut bytes = Vec::new();
            result.read_to_end(&mut bytes)?;
            let failure: Option<String> = serde_json::from_slice(&bytes).with_context(|| {
                format!(
                    "The supervisor did not report the clean result. {}",
                    recovery()
                )
            })?;
            if let Some(failure) = failure {
                return Err(anyhow::anyhow!("{failure}"));
            }
            report["cleaned"] = json!(true);
            return Ok(report);
        }
    }
    let nothing_to_clean = || {
        let mut report = simple_report(run_id, "stopped");
        report["message"] = json!("Nothing left to clean for this run ID.");
        report
    };
    let Some((key, state)) = project_for_ended_run(&root, run_id)? else {
        return Ok(nothing_to_clean());
    };
    let _project_lock =
        lock_released_project(&root, &key, PROJECT_RELEASE_WAIT)?.context(PROJECT_HELD)?;
    if !state.exists() {
        return Ok(nothing_to_clean());
    }
    ensure_private(&state, false)?;
    ensure!(
        read_private(&state.join(format!("run-{run_id}")))?.as_deref() == Some(key.as_bytes()),
        "development state for run {run_id} changed. {CLEAN_START_HINT}"
    );
    clean_project(&Docker::connect()?, &state, &key)?;
    let mut report = simple_report(run_id, "stopped");
    report["cleaned"] = json!(true);
    Ok(report)
}

fn stop(run_id: &str) -> Result<Value> {
    stop_at(&run_dir(run_id)?, run_id, PROJECT_RELEASE_WAIT)
}

fn stop_at(root: &Path, run_id: &str, release_wait: Duration) -> Result<Value> {
    if !root.exists() {
        return finish_stop(root, run_id);
    }
    if let Err(error) = ensure_private(root, false) {
        // The supervisor can finish and remove the run between the checks.
        if !root.exists() {
            return finish_stop(root, run_id);
        }
        return Err(error);
    }
    // Read before the run removes it. A run that is still starting may have none.
    let project_key = captured_input(root)
        .ok()
        .and_then(|input| input.project_key);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("stop"))
    {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !root.exists() => {
            return finish_stop(root, run_id);
        }
        Err(error) => return Err(error).context("cannot signal the run to stop"),
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while root.exists() {
        if Instant::now() >= deadline {
            return Err(Operational(format!(
                "run {run_id} is still cleaning up or its cleanup has stalled; run rstack dev status {run_id} to see its state"
            ))
            .into());
        }
        thread::sleep(POLL);
        if !root.exists() {
            break;
        }
        let gone = supervisor_gone(root);
        if root.exists() && gone? {
            return Err(RecoveryNeeded {
                run_id: run_id.to_owned(),
                facts: lost_supervisor_facts(root, run_id),
            }
            .into());
        }
    }
    // The next command on this project needs the lock. A run that started
    // meanwhile may hold it, and this one has stopped either way.
    if let Some(key) = project_key {
        drop(lock_released_project(root, &key, release_wait)?);
    }
    finish_stop(root, run_id)
}

fn recovery_connection(run_id: &str, identity: Option<&RecoveryIdentity>) -> Result<Database> {
    let admin = Zeroizing::new(env::var(DATABASE_URL).context(
        "no PostgreSQL administrator URL; pass --database-url or set RSTACK_DEV_DATABASE_URL",
    )?);
    let ca = env::var_os(CA_FILE)
        .map(|path| plan::read(Path::new(&path), 1024 * 1024))
        .transpose()
        .context("cannot read the PostgreSQL CA file")?;
    match identity {
        Some(expected) => Database::connect_for_recovery(&admin, ca.as_deref(), run_id, expected),
        None => Database::connect(&admin, ca.as_deref(), run_id),
    }
    .map_err(with_ca_hint)
}

/// Wait for the lost supervisor's process guards to finish, then release the
/// databases and roles on the original PostgreSQL cluster and remove the run
/// directory. Hold the local lock across recovery to serialize retries.
fn recover_run(run_id: &str) -> Result<Value> {
    let root = run_dir(run_id)?;
    let slot = recovery_slot()?;
    if !root.try_exists()? {
        if let Some(slot) = slot {
            // Replacement hosts have no process authority in the old namespace.
            // Only the original, fenced PostgreSQL inventory may be released.
            let mut database = recovery_connection(run_id, None).map_err(operational)?;
            let dropped = database.recover_recorded(&slot).map_err(operational)?;
            let mut report = finish_stop(&root, run_id)?;
            report["recovered"] = json!({"databases_and_roles": dropped});
            return Ok(report);
        }
        return finish_stop(&root, run_id);
    }
    ensure_private(&root, false)?;
    ensure!(
        root.join("worker.lock").exists(),
        "run {run_id} has no supervisor lock, so it is still starting or never started; run rstack dev stop {run_id}, or delete {} if the run never started",
        root.display()
    );
    let lock = match try_run_lock(&root) {
        Ok(lock) => lock,
        Err(_) if !root.exists() => return finish_stop(&root, run_id),
        Err(error) => return Err(error),
    };
    let _lock = lock.with_context(|| {
        format!("run {run_id} still has a running supervisor or recovery; use plain stop for a live supervisor")
    })?;
    let unrecovered = |reason: String| -> anyhow::Error {
        let mut facts = lost_supervisor_facts(&root, run_id);
        facts["reason"] = json!(reason);
        RecoveryNeeded {
            run_id: run_id.to_owned(),
            facts,
        }
        .into()
    };
    let (stopped_groups, dropped, containers, not_dropped, project) = (|| -> Result<_> {
        // Status can read the last report while recovery holds the worker lock.
        write_private(
            &root.join(REPORT),
            &serde_json::to_vec(&simple_report(run_id, "stopping"))?,
        )
        .context("cannot mark the run as stopping")?;
        let auxiliary_containers =
            root.join(MAILPIT_MARKER).exists() || root.join(connections::DATABASES_MARKER).exists();
        let input = captured_input(&root)?;
        if input.managed_database {
            // The container's local administrator socket needs no supplied
            // URL. Release only the lost run's rehearsal objects, then remove
            // its containers by label.
            let docker = Docker::connect()?;
            let stopped_groups = recovery::wait_for_guards(&root)?;
            let provisioned = input.project_key.is_some()
                && read_json::<Option<RecoveryIdentity>>(&root.join(POSTGRES_IDENTITY), 1024)?
                    .is_some();
            let (dropped, not_dropped) = if provisioned {
                let names = per_run_object_names(&root, run_id)?;
                match docker.drop_rehearsals(run_id, names)? {
                    docker::RehearsalCleanup::Dropped(names) => (names, Vec::new()),
                    docker::RehearsalCleanup::NotDropped(names) => (Vec::new(), names),
                }
            } else {
                (Vec::new(), Vec::new())
            };
            let containers = docker.remove(run_id)?;
            remove_run_dir(&root)?;
            return Ok((
                stopped_groups,
                dropped,
                containers,
                not_dropped,
                Some(input.project),
            ));
        }
        // A null identity means the worker never began provisioning. Missing
        // or invalid metadata cannot prove that there is nothing to release.
        let identity = read_json::<Option<RecoveryIdentity>>(&root.join(POSTGRES_IDENTITY), 1024)
            .context("cannot read the recorded PostgreSQL cluster for this run")?;
        let recorded = read_private(&root.join("recovery-slot"))?;
        if identity.is_some() {
            ensure!(
                recorded.as_deref() == slot.as_deref().map(str::as_bytes),
                "the recovery slot does not match this development run"
            );
        }
        let mut database = identity
            .map(|expected| recovery_connection(run_id, Some(&expected)))
            .transpose()?;
        let stopped_groups = recovery::wait_for_guards(&root)?;
        let mut dropped = Vec::new();
        if let Some(database) = database.as_mut() {
            if let Some(slot) = slot {
                dropped = database.recover_local(&slot, &provisioned_databases(&root)?)?;
            } else {
                for provisioned in provisioned_databases(&root)? {
                    database.adopt(&provisioned)?;
                }
                dropped = database.pending_names();
                database.cleanup()?;
            }
        }
        let containers = if auxiliary_containers {
            Docker::connect()?.remove(run_id)?
        } else {
            Vec::new()
        };
        remove_run_dir(&root)?;
        Ok((stopped_groups, dropped, containers, Vec::new(), None))
    })()
    .map_err(|error| unrecovered(format!("{error:#}")))?;
    let mut report = simple_report(run_id, "stopped");
    report["recovered"] = json!({
        "stopped_process_groups": stopped_groups,
        "databases_and_roles": dropped,
        "containers": containers,
    });
    if let Some(project) = project.filter(|_| !not_dropped.is_empty()) {
        report["recovered"]["notDropped"] = json!(not_dropped);
        report["recovered"]["action"] = json!(format!(
            "To clear the remaining rehearsal objects, run rstack dev start {} --clean only if you want to delete this project's retained development data.",
            quote_shell_path(&project)
        ));
    }
    Ok(report)
}

fn simple_report(run_id: &str, status: &str) -> Value {
    json!({"schema_version": SCHEMA, "run_id": run_id, "status": status})
}

/// Whether a run still has its supervisor, including one that is still starting.
fn run_is_live(run_id: &str) -> bool {
    run_dir(run_id)
        .is_ok_and(|root| root.exists() && supervisor_gone(&root).is_ok_and(|gone| !gone))
}

/// Whether a supervisor that took its lock has since vanished. The lock file
/// appears just before the lock is taken, so a first sighting is confirmed
/// after one poll before it counts.
fn supervisor_gone(root: &Path) -> Result<bool> {
    for attempt in 0..2 {
        if !root.join("worker.lock").exists() || supervisor_running(root)? {
            return Ok(false);
        }
        if attempt == 0 {
            thread::sleep(POLL);
        }
    }
    Ok(true)
}

/// Whether a supervisor, or a recovery in its place, holds the run's lock.
/// The check takes the lock shared, so that it never looks like a supervisor
/// to another check at the same moment.
fn supervisor_running(root: &Path) -> Result<bool> {
    let lock =
        FileLock::try_shared(open_run_lock(root)?).context("cannot check run supervisor lock")?;
    Ok(lock.is_none())
}

/// The run's lock in place of its lost supervisor, or `None` while a
/// supervisor or another recovery holds it. A check that holds the lock for a
/// moment is waited out.
fn try_run_lock(root: &Path) -> Result<Option<FileLock>> {
    loop {
        let lock = FileLock::try_exclusive(open_run_lock(root)?)
            .context("cannot check run supervisor lock")?;
        if lock.is_some() || supervisor_running(root)? {
            return Ok(lock);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn open_run_lock(root: &Path) -> Result<File> {
    ensure_private(root, false)?;
    File::open(root.join("worker.lock")).context("run supervisor lock is unavailable")
}

fn signals() -> Result<Arc<AtomicBool>> {
    let terminate = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(signal, terminate.clone())?;
    }
    Ok(terminate)
}

fn stopping(root: &Path, signals: &AtomicBool) -> bool {
    signals.load(Ordering::Relaxed)
        || root.join("stop").exists()
        || root.join(CLEAN_REQUEST).exists()
}

fn binary(product: Product, name: &str) -> Result<PathBuf> {
    component_binary(product.name(), name)
}

fn component_binary(component: &str, name: &str) -> Result<PathBuf> {
    let path = env::var_os(name).map(PathBuf::from).with_context(|| {
        format!("{name} is not set; run rstack install {component} or set {name}")
    })?;
    let path = path
        .canonicalize()
        .with_context(|| format!("cannot resolve {name}"))?;
    ensure!(path.is_file(), "{name} must be a binary file");
    Ok(path)
}

fn product_tool(product: Product) -> Result<PathBuf> {
    binary(product, product_tool_info(product).1)
}

fn product_tool_info(product: Product) -> (&'static str, &'static str) {
    match product {
        Product::Breg => ("bregctl", "RSTACK_BREGCTL_BIN"),
        Product::Casework => ("caseworkctl", "RSTACK_CASEWORKCTL_BIN"),
        Product::Evidence => ("evidencectl", "RSTACK_EVIDENCECTL_BIN"),
        Product::Notifications => ("notificationsctl", "RSTACK_NOTIFICATIONSCTL_BIN"),
        Product::Booking => ("bookingctl", "RSTACK_BOOKINGCTL_BIN"),
        Product::Documents => ("documentsctl", "RSTACK_DOCUMENTSCTL_BIN"),
        Product::Adapter => ("adapterctl", "RSTACK_ADAPTERCTL_BIN"),
        Product::DocumentGeneration => (
            "registry-document-generation",
            "RSTACK_DOCUMENT_GENERATION_BIN",
        ),
        Product::Discovery => ("discoveryctl", "RSTACK_DISCOVERYCTL_BIN"),
    }
}

fn binaries(product: Product) -> Result<Binaries> {
    let tool = product_tool(product)?;
    let runtime = match product {
        Product::Breg => binary(product, "RSTACK_BREG_BIN")?,
        Product::Casework => binary(product, "RSTACK_CASEWORK_BIN")?,
        Product::Evidence => binary(product, "RSTACK_EVIDENCE_BIN")?,
        Product::Notifications => binary(product, "RSTACK_NOTIFICATIONS_BIN")?,
        Product::Booking => binary(product, "RSTACK_BOOKING_BIN")?,
        Product::Documents => binary(product, "RSTACK_DOCUMENTS_BIN")?,
        Product::Adapter => binary(product, "RSTACK_ADAPTER_BIN")?,
        Product::Discovery => binary(product, "RSTACK_DISCOVERY_BIN")?,
        Product::DocumentGeneration => tool.clone(),
    };
    Ok(Binaries { tool, runtime })
}

const DEFAULT_TTL: &str = "8h";

#[cfg(test)]
#[test]
fn public_origin_requires_an_https_authority_only() {
    for (input, expected) in [
        (
            "https://preview.example.test",
            "https://preview.example.test",
        ),
        (
            "https://preview.example.test:8443",
            "https://preview.example.test:8443",
        ),
        (
            "https://preview.example.test:443",
            "https://preview.example.test",
        ),
    ] {
        assert_eq!(parse_public_origin(input).unwrap(), expected);
    }
    for input in [
        "",
        "http://preview.example.test",
        "https://",
        "https:///preview.example.test",
        "https://preview.example.test/",
        "https://preview.example.test/path",
        "https://preview.example.test?",
        "https://preview.example.test#",
        "https://@preview.example.test",
        "https://user:password@preview.example.test",
        " https://preview.example.test",
        "https://preview.example.test:65536",
        "https://preview.example.test:0",
        "https://preview.example.test:",
        "https://preview.example.test\\path",
    ] {
        assert!(parse_public_origin(input).is_err(), "{input}");
    }
}

#[cfg(test)]
#[test]
fn public_preview_requires_a_shared_session_with_the_development_issuer() {
    assert!(check_public_preview_mode(Some(false)).is_ok());
    for mode in [None, Some(true)] {
        assert!(check_public_preview_mode(mode)
            .unwrap_err()
            .to_string()
            .contains("--public-origin"));
    }
}

#[cfg(test)]
#[test]
fn public_preview_authored_session_names_the_file() {
    let message = check_public_preview_mode(Some(true))
        .unwrap_err()
        .to_string();
    assert!(
        message.contains("authored Session file"),
        "message should mention the authored Session file: {message}"
    );
}

fn check_public_preview_mode(authored_session: Option<bool>) -> Result<()> {
    if authored_session != Some(false) {
        return Err(Usage(
            "--public-origin requires a shared Session preview using the built-in development issuer. Services with an authored Session file (public pages, public functions or an external sign-in) are unsupported.".into(),
        ).into());
    }
    Ok(())
}

fn parse_public_origin(value: &str) -> Result<String> {
    let invalid = || {
        Usage("--public-origin expects an HTTPS origin such as https://preview.example.test or https://preview.example.test:8443".into())
    };
    let authority = value.strip_prefix("https://").ok_or_else(invalid)?;
    if authority.is_empty()
        || authority.ends_with(':')
        || authority.contains(['/', '\\', '?', '#', '@', '%'])
        || authority
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(invalid().into());
    }
    let url = url::Url::parse(value).map_err(|_| invalid())?;
    if url.port() == Some(0) {
        return Err(invalid().into());
    }
    Ok(url.origin().ascii_serialization())
}

fn parse_ttl(value: &str) -> Result<u64> {
    let error = || {
        anyhow::Error::new(Usage(format!(
            "--ttl must be between 1s and 24h, with an s, m, or h suffix, got \"{value}\""
        )))
    };
    let (number, unit) = value
        .split_at_checked(value.len().saturating_sub(1))
        .ok_or_else(error)?;
    let seconds = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return Err(error()),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|value| value.checked_mul(seconds))
        .filter(|seconds| (1..=86400).contains(seconds))
        .ok_or_else(error)
}

fn state_dir() -> Result<PathBuf> {
    select_state_dir(
        env::var_os("RSTACK_DEV_STATE_DIR").map(PathBuf::from),
        env::var_os("XDG_STATE_HOME").map(PathBuf::from),
        env::home_dir(),
    )
}

fn select_state_dir(
    override_dir: Option<PathBuf>,
    xdg: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Result<PathBuf> {
    let path = override_dir.unwrap_or_else(|| {
        let home = home.unwrap_or_default();
        let base = xdg
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(".local/state"));
        base.join("registry-stack/rstack-dev")
    });
    ensure!(
        path.is_absolute(),
        Usage("development state requires an absolute path. Set RSTACK_DEV_STATE_DIR to an absolute directory".to_owned())
    );
    Ok(path)
}

fn run_dir_name(run_id: &str) -> bool {
    run_id.len() == 32
        && run_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn run_dir(run_id: &str) -> Result<PathBuf> {
    ensure!(
        run_dir_name(run_id),
        Usage(format!(
            "invalid run ID \"{run_id}\"; use the 32-character ID printed by rstack dev start"
        ))
    );
    Ok(state_dir()?.join(run_id))
}

fn private_directory(path: &Path) -> std::io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)
}

fn ensure_private(path: &Path, create: bool) -> Result<()> {
    if create {
        match private_directory(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(error).context("cannot create the development state directory")
            }
        }
    }
    let info = fs::symlink_metadata(path).with_context(|| {
        format!(
            "cannot inspect the development state directory {}",
            path.display()
        )
    })?;
    ensure!(
        info.is_dir() && info.uid() == rustix::process::geteuid().as_raw(),
        "development state path {} must be a directory you own. Move the existing entry aside",
        path.display()
    );
    ensure!(
        info.mode() & 0o077 == 0,
        "development state directory {} allows group or other access. Run chmod 700 {}",
        path.display(),
        quote_shell_path(path)
    );
    Ok(())
}

fn capture_input(input: &RunInput) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(input)?;
    ensure!(
        bytes.len() as u64 <= MAXIMUM_CAPTURED_INPUT_BYTES,
        "captured development input exceeds the internal size limit"
    );
    Ok(bytes)
}

fn capture_report(report: &Value) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(report)?;
    ensure!(
        bytes.len() as u64 <= MAXIMUM_RUN_REPORT_BYTES,
        "development run report exceeds the internal size limit"
    );
    Ok(bytes)
}

/// Create `<run>/logs` and the owner-only supervisor log inside it.
fn open_supervisor_log(root: &Path) -> Result<File> {
    match private_directory(&root.join("logs")) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("cannot create the development log directory"),
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(root.join("logs").join("supervisor.log"))
        .context("cannot open the supervisor log")
}

fn failed_logs_dir(base: &Path, run_id: &str) -> PathBuf {
    base.join("failed").join(run_id).join("logs")
}

fn has_log_content(logs: &Path) -> Result<bool> {
    let entries = match fs::read_dir(logs) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("cannot read the development log directory"),
    };
    for entry in entries {
        if entry?.metadata()?.len() > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Move a failed run's non-empty logs to `<state>/failed/<run_id>/logs`.
fn keep_logs(root: &Path, run_id: &str) -> Result<Option<PathBuf>> {
    let logs = root.join("logs");
    if !has_log_content(&logs)? {
        return Ok(None);
    }
    let base = root.parent().context("run directory has no parent")?;
    let target = failed_logs_dir(base, run_id);
    let run = target.parent().expect("failed run directory");
    let failed = run.parent().expect("failed directory");
    ensure_private(failed, true)?;
    match private_directory(run) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("cannot create the failed run log directory"),
    }
    ensure_private(run, false)?;
    fs::rename(&logs, &target).context("cannot keep the failed run logs")?;
    Ok(Some(target))
}

fn remove_failed_run(root: &Path, run_id: &str) -> Result<Option<PathBuf>> {
    let kept = keep_logs(root, run_id)?;
    remove_run_dir(root)?;
    Ok(kept)
}

/// Serialize removal with the supervisor on the directory itself. The worker
/// lock and plan may already have gone. A retry can only finish the exact
/// private scratch directory renamed by this run, never a retained volume.
fn finish_stop(root: &Path, run_id: &str) -> Result<Value> {
    let doomed = removing_dir(root)?;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::DIRECTORY;
    if let Some(lock) = match OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(&doomed)
    {
        Ok(directory) => Some(FileLock::exclusive(directory)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    } {
        if doomed.try_exists()? {
            ensure_private(&doomed, false)?;
            let locked = lock.metadata()?;
            let current = fs::symlink_metadata(&doomed)?;
            ensure!(
                (locked.dev(), locked.ino()) == (current.dev(), current.ino()),
                "the run directory changed during removal"
            );
            products::unlock_package(&doomed)?;
            fs::remove_dir_all(&doomed).context("cannot finish removing run scratch files")?;
        }
    }
    Ok(simple_report(run_id, "stopped"))
}

/// Where a run directory goes while it is deleted. The name is not a run ID,
/// so `status` and `stop` never read it as a run.
fn removing_dir(root: &Path) -> Result<PathBuf> {
    let name = root.file_name().context("run directory has no name")?;
    Ok(root.with_file_name(format!(".{}.removing", name.to_string_lossy())))
}

/// Renames the run directory away before deleting it, so `status` sees either
/// the whole run or no run, never a run whose report is already deleted. The
/// run's field-encryption key goes first, so an interrupted deletion never
/// leaves key material behind.
fn remove_run_dir(root: &Path) -> Result<()> {
    let doomed = removing_dir(root)?;
    products::unlock_package(root).context("cannot unlock the run's Evidence package")?;
    match fs::remove_file(root.join(products::FIELD_KEY)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error).context("cannot remove the run's field-encryption key");
        }
        _ => {}
    }
    for entry in fs::read_dir(root).context("cannot read the run directory")? {
        let entry = entry.context("cannot read the run directory")?;
        if entry.file_name().to_str().is_some_and(|name| {
            name.starts_with(preview::AUTHORIZATION_FILE)
                || name.starts_with(preview::SECRET_FILE_PREFIX)
                || name == session_run::CALL_CONTEXT_KEY
                // Older runs also staged a review completion key.
                || name == "coordinator-review-completion-key"
                || (name.starts_with("project-") && name.ends_with("-field-key"))
        }) {
            match fs::remove_file(entry.path()) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error).context("cannot remove the run's authorization or secret");
                }
                _ => {}
            }
        }
    }
    match fs::remove_file(root.join(products::FUNCTION_HOST_KEY)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error).context("cannot remove the run's preview function host key");
        }
        _ => {}
    }
    let _removal_lock = FileLock::exclusive(File::open(root)?)?;
    fs::rename(root, &doomed).context("cannot remove run scratch files")?;
    fs::remove_dir_all(&doomed)
        .with_context(|| format!("cannot remove run scratch files at {}", doomed.display()))
}

fn note_kept_logs(error: anyhow::Error, kept: Option<PathBuf>) -> anyhow::Error {
    match kept {
        Some(path) => restore_failure(
            format!("{error:#}; logs kept at {}", path.display()),
            error.is::<Operational>(),
        ),
        None => error,
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path, limit: u64) -> Result<T> {
    Ok(serde_json::from_slice(&plan::read(path, limit)?)?)
}

fn read_generated_yaml(path: &Path, limit: u64) -> Result<Value> {
    registry_platform_yaml::Reader::new(path.display().to_string())
        .scan(&plan::read(path, limit)?)?
        .map(|node| node.to_json_value())
        .context("generated YAML document is empty")
}

fn read_run_input(root: &Path) -> Result<RunInput> {
    read_json(&root.join("input.json"), MAXIMUM_CAPTURED_INPUT_BYTES)
}

/// Translate the old path key only inside a captured plan. Feed both spellings
/// to Plan as the same field so its typed decoder still refuses duplicates.
fn deserialize_captured_plan<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Plan, D::Error> {
    use serde::de::{
        value::{MapAccessDeserializer, SeqAccessDeserializer, StrDeserializer},
        DeserializeSeed, MapAccess, SeqAccess, Visitor,
    };

    struct CapturedPlanFields<M>(M);

    impl<'de, M: MapAccess<'de>> MapAccess<'de> for CapturedPlanFields<M> {
        type Error = M::Error;

        fn next_key_seed<K: DeserializeSeed<'de>>(
            &mut self,
            seed: K,
        ) -> Result<Option<K::Value>, Self::Error> {
            let Some(key) = self.0.next_key::<String>()? else {
                return Ok(None);
            };
            let field = if key == "scenarioFile" {
                "journeyFile"
            } else {
                &key
            };
            seed.deserialize(StrDeserializer::new(field)).map(Some)
        }

        fn next_value_seed<V: DeserializeSeed<'de>>(
            &mut self,
            seed: V,
        ) -> Result<V::Value, Self::Error> {
            self.0.next_value_seed(seed)
        }
    }

    struct CapturedPlanVisitor;

    impl<'de> Visitor<'de> for CapturedPlanVisitor {
        type Value = Plan;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("struct Plan")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Plan, M::Error> {
            Plan::deserialize(MapAccessDeserializer::new(CapturedPlanFields(map)))
        }

        fn visit_seq<S: SeqAccess<'de>>(self, seq: S) -> Result<Plan, S::Error> {
            Plan::deserialize(SeqAccessDeserializer::new(seq))
        }
    }

    deserializer.deserialize_struct("Plan", &[], CapturedPlanVisitor)
}

/// Whether an authored document is a runner companion. Product checkers use
/// this to leave plan and journey validation to `rstack dev check`.
pub fn is_development_companion(document: &registry_platform_yaml::Node) -> bool {
    let text = |name| match &document.get(name)?.value.value {
        registry_platform_yaml::NodeValue::String(value) => Some(value.text.as_str()),
        _ => None,
    };
    matches!(
        (text("apiVersion"), text("kind")),
        (Some(plan::API_VERSION), Some(plan::KIND))
            | (Some(plan::JOURNEYS_API_VERSION), Some(plan::JOURNEYS_KIND))
            | (
                Some(registry_platform_config::service_roles::API_VERSION),
                Some(registry_platform_config::service_roles::KIND),
            )
    )
}

/// Create a fresh project from a host's embedded starter assets.
pub fn write_starter(directory: &Path, files: &[(&str, &[u8])]) -> Result<()> {
    let mut private = fs::DirBuilder::new();
    private.mode(0o700);
    private
        .create(directory)
        .context("choose a new starter directory under an existing parent")?;
    private.recursive(true);
    for (relative, bytes) in files {
        let path = directory.join(relative);
        private.create(path.parent().expect("embedded starter file has a parent"))?;
        write_private(&path, bytes)?;
    }
    Ok(())
}

fn quote_shell_path(path: &Path) -> String {
    quote_shell_word(&path.display().to_string())
}

fn quote_shell_word(word: &str) -> String {
    if !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
    {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\"'\"'"))
    }
}

fn read_private(path: &Path) -> Result<Option<Vec<u8>>> {
    let fix = || {
        format!(
            "cannot read retained file {}. {CLEAN_START_HINT}",
            path.display()
        )
    };
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(fix),
    };
    let metadata = file.metadata().with_context(fix)?;
    ensure!(
        metadata.is_file() && metadata.uid() == rustix::process::geteuid().as_raw(),
        "{}",
        fix()
    );
    ensure!(
        metadata.mode() & 0o077 == 0,
        "retained file {} allows group or other access. Run chmod 600 {}",
        path.display(),
        quote_shell_path(path)
    );
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).with_context(fix)?;
    Ok(Some(bytes))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().context("file has no directory")?)?;
    file.write_all(bytes)?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

/// Render generated configuration as block YAML. Empty collections remain
/// compact and typed scalars round-trip through the same shared reader the
/// product runtimes use.
fn generated_yaml<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(serde_norway::to_string(value)
        .context("cannot render generated YAML")?
        .into_bytes())
}

/// Write the stub in a separate process so sibling forks cannot inherit its writable handle.
#[cfg(test)]
fn write_executable_fixture(path: &Path, contents: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let directory =
        tempfile::tempdir_in(path.parent().context("fixture has no parent directory")?)?;
    let temporary = directory.path().join("stub");
    let writer = Command::new("/bin/sh")
        .args([
            "-c",
            r#"printf '%s' "$2" > "$1""#,
            "write-executable-fixture",
        ])
        .arg(&temporary)
        .arg(contents)
        .output()?;
    ensure!(
        writer.status.success(),
        "cannot write fixture: {}",
        String::from_utf8_lossy(&writer.stderr)
    );
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o700))?;
    fs::rename(&temporary, path)?;
    Ok(())
}

fn clock() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_testing::ReservedPort;

    #[test]
    fn generated_yaml_uses_block_mappings_and_preserves_typed_values() {
        let value = json!({
            "apiVersion": "example/v1",
            "kind": "ExampleRuntimeConfig",
            "listener": {"bind": "127.0.0.1:8080", "enabled": true},
            "limits": {"attempts": 3},
            "clients": ["reader", "writer"],
            "empty": {},
            "note": "path: /tmp/runtime\n- keep this literal\nnext: value",
        });
        let rendered = generated_yaml(&value).expect("render generated YAML");
        let text = std::str::from_utf8(&rendered).unwrap();
        assert!(text.starts_with("apiVersion: example/v1\n"), "{text}");
        assert!(
            text.contains("listener:\n  bind: 127.0.0.1:8080\n  enabled: true\n"),
            "{text}"
        );
        assert!(!text.contains("listener: {"), "{text}");
        assert!(text.contains("empty: {}"), "{text}");
        let parsed = registry_platform_yaml::Reader::new("runtime.yaml")
            .scan(&rendered)
            .unwrap()
            .unwrap()
            .to_json_value();
        assert_eq!(parsed, value);
    }

    #[test]
    fn state_directory_defaults_and_override() {
        let home = Some(PathBuf::from("/home/developer"));
        assert_eq!(
            select_state_dir(None, None, home.clone()).unwrap(),
            Path::new("/home/developer/.local/state/registry-stack/rstack-dev")
        );
        assert_eq!(
            select_state_dir(None, Some("relative".into()), home.clone()).unwrap(),
            Path::new("/home/developer/.local/state/registry-stack/rstack-dev")
        );
        assert_eq!(
            select_state_dir(None, Some("/state with spaces".into()), home.clone()).unwrap(),
            Path::new("/state with spaces/registry-stack/rstack-dev")
        );
        let override_dir = Some("/override with spaces".into());
        assert_eq!(
            select_state_dir(override_dir, Some("/state".into()), home).unwrap(),
            Path::new("/override with spaces")
        );
    }

    #[test]
    fn only_a_failed_kept_data_conflict_suggests_clearing_scenario_state() {
        let action = |status, result, code| {
            let mut report = json!({
                "steps": [{"status": status, "result": result, "problem": {"code": code}}]
            });
            add_kept_scenario_action(&mut report);
            report["action"].clone()
        };
        for code in ["mutation.conflict", "idempotency.key-reused"] {
            assert_eq!(
                action(409, "failed", code),
                "Stop the run before retrying. In the project directory, use rstack dev start . --clean only if you want to delete this project's retained development data."
            );
        }
        assert!(action(409, "passed", "mutation.conflict").is_null());
        assert!(action(403, "failed", "access.denied").is_null());
    }

    #[test]
    fn missing_volume_preserves_owner_only_state_at_a_timestamped_path() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("development-project");
        ensure_private(&state, true).unwrap();
        write_private(&state.join("audit"), b"fixture").unwrap();
        let orphan = orphan_project_state(&state).unwrap();
        assert!(!state.exists());
        assert!(orphan
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("development-project.orphaned-"));
        ensure_private(&orphan, false).unwrap();
        assert_eq!(fs::read(orphan.join("audit")).unwrap(), b"fixture");
    }

    #[test]
    fn clean_before_the_supervisor_gate_names_both_options() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join(RUN_ID);
        private_directory(&root).unwrap();
        let error = request_clean(&root, RUN_ID).unwrap_err().to_string();
        assert!(error.contains("still starting"), "{error}");
        assert!(error.contains("Retry when it reports ready"), "{error}");
        assert!(
            error.contains(&format!("rstack dev stop {RUN_ID}")),
            "{error}"
        );
    }

    #[test]
    fn docker_daemon_mismatch_names_both_engines_and_remedies() {
        let root = tempfile::tempdir().unwrap();
        write_private(&root.path().join("docker-daemon"), b"engine-one").unwrap();
        check_daemon(root.path(), "engine-one").unwrap();
        check_daemon(root.path(), "").unwrap();
        let error = check_daemon(root.path(), "engine-two")
            .unwrap_err()
            .to_string();
        for expected in ["engine-one", "engine-two", "Switch back", CLEAN_START_HINT] {
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn relative_state_directory_names_the_absolute_override() {
        for path in [None, Some(PathBuf::from("relative"))] {
            let error = select_state_dir(path, None, None).unwrap_err().to_string();
            assert!(error.contains("absolute") && error.contains("RSTACK_DEV_STATE_DIR"));
        }
    }

    #[test]
    fn retained_file_requires_private_regular_file() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        let key = temp.path().join("key");
        write_private(&key, b"fixture").unwrap();
        assert_eq!(read_private(&key).unwrap().unwrap(), b"fixture");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        let error = read_private(&key).unwrap_err().to_string();
        assert!(error.contains(&format!("chmod 600 {}", key.display())));
        assert!(!error.contains("--clean"), "{error}");
        let link = temp.path().join("link");
        symlink(&key, &link).unwrap();
        let error = read_private(&link).unwrap_err().to_string();
        assert!(error.contains(&link.display().to_string()) && error.contains("--clean"));
        assert!(!error.contains("chmod"), "{error}");
    }

    #[test]
    fn dev_accepts_unset_and_development_and_refuses_other_declarations() {
        use registry_platform_config::declared_from;
        use std::ffi::OsStr;

        let posture =
            |value: Option<&str>| require_development(declared_from(None, value.map(OsStr::new)));
        assert_eq!(posture(None), Ok(()));
        assert_eq!(posture(Some(DEVELOPMENT)), Ok(()));
        assert_eq!(
            posture(Some("production")).unwrap_err().0,
            "platform.posture.conflict"
        );
        assert_eq!(
            posture(Some("staging")).unwrap_err().0,
            "platform.posture.invalid-value"
        );
        assert_eq!(
            posture(Some("staging")).unwrap_err().2,
            "Unset REGISTRY_STACK_POSTURE, or set it to development."
        );
    }

    const RUN_ID: &str = "0123456789abcdef0123456789abcdef";

    fn paired_run_issuer_plan() -> plan::Plan {
        let mut value = serde_json::to_value(plan::paired_test_plan()).unwrap();
        value["issuer"] = json!("run");
        value["bindings"]["bregReviewAuthority"]["runIssuerBinding"] = json!({"producer":{"expectedIssuer":"https://issuer.example.test","expectedProfile":"requester","expectedSubject":"producer"}});
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn paired_product_only_reservation_report_and_release_need_no_application() {
        let mut plan = paired_run_issuer_plan();
        assert!(plan.application.is_none());
        // The project keeps a port that no other test can take once the run
        // releases it.
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("project");
        private_directory(&state).unwrap();
        let kept = ReservedPort::new();
        write_private(
            &state.join(RUN_ISSUER_PORT),
            kept.port().to_string().as_bytes(),
        )
        .unwrap();
        let listener = reserve_project_issuer(&mut plan, Some(&state), false)
            .unwrap()
            .unwrap();
        let address = listener.local_addr().unwrap();
        assert_eq!(address, kept.address());
        assert_eq!(plan.issuer, format!("http://{address}"));
        assert!(TcpListener::bind(address).is_err());
        let mut second = paired_run_issuer_plan();
        let other = reserve_project_issuer(&mut second, None, false)
            .unwrap()
            .unwrap();
        assert_ne!(listener.local_addr().unwrap(), other.local_addr().unwrap());
        assert!(reserve_project_issuer(&mut plan, None, false).is_err());
        let mut report = json!({"schema_version":SCHEMA,"status":"ready"});
        add_run_addresses(&mut report, &plan, None);
        let captured: Value = serde_json::from_slice(&capture_report(&report).unwrap()).unwrap();
        assert_eq!(captured["issuer"], plan.issuer);
        assert!(captured.get("application").is_none());
        assert!(serde_json::to_value(&plan).unwrap()["application"].is_null());
        drop(listener);
        products::rebind(|| Ok(TcpListener::bind(address)?));
        let mut missing = paired_run_issuer_plan();
        missing.bindings.breg_review_authority = None;
        assert!(reserve_project_issuer(&mut missing, None, false).is_err());
        let mut single = paired_run_issuer_plan();
        single.products.retain(|p| p.product == Product::Breg);
        assert!(reserve_project_issuer(&mut single, None, false).is_err());
    }

    #[test]
    fn a_run_issuer_retains_its_occupied_port_until_a_clean_start() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("project-a");
        private_directory(&state).unwrap();
        let path = state.join(RUN_ISSUER_PORT);
        // No other test can take the kept port between the two starts.
        let kept = ReservedPort::new();
        let address = kept.address();
        write_private(&path, address.port().to_string().as_bytes()).unwrap();
        let mut first = paired_run_issuer_plan();
        let first = reserve_project_issuer(&mut first, Some(&state), false)
            .unwrap()
            .unwrap();
        assert_eq!(first.local_addr().unwrap(), address);
        drop(first);

        let restarted = products::rebind(|| {
            reserve_project_issuer(&mut paired_run_issuer_plan(), Some(&state), false)
        })
        .unwrap();
        assert_eq!(restarted.local_addr().unwrap(), address);

        let refusal =
            reserve_project_issuer(&mut paired_run_issuer_plan(), Some(&state), false).unwrap_err();
        let message = format!("{refusal:#}");
        assert!(message.contains(&address.port().to_string()), "{message}");
        assert!(message.contains("Free the port"), "{message}");
        assert!(message.contains(CLEAN_START_HINT), "{message}");
        assert!(message.contains("new port"), "{message}");

        let fresh = reserve_project_issuer(&mut paired_run_issuer_plan(), Some(&state), true)
            .unwrap()
            .unwrap();
        assert_ne!(fresh.local_addr().unwrap(), address);

        let other_state = root.path().join("project-b");
        private_directory(&other_state).unwrap();
        let other =
            reserve_project_issuer(&mut paired_run_issuer_plan(), Some(&other_state), false)
                .unwrap()
                .unwrap();
        assert_ne!(other.local_addr().unwrap(), address);
        assert_ne!(other.local_addr().unwrap(), fresh.local_addr().unwrap());
    }

    #[test]
    fn public_preview_report_names_the_browser_address_and_proxy_upstream() {
        let report = json!({
            "run_id": RUN_ID, "status": "ready",
            "application": "https://preview.example.test/",
            "previewUpstream": "http://127.0.0.1:4201",
        });
        let saved: Value = serde_json::from_slice(&capture_report(&report).unwrap()).unwrap();
        let mut bytes = Vec::new();
        emit(&mut bytes, &saved, false).unwrap();
        let output = String::from_utf8(bytes).unwrap();
        assert!(output.contains("Application https://preview.example.test/\n"));
        assert!(output.contains("TLS proxy upstream http://127.0.0.1:4201\n"));
    }

    #[test]
    fn human_run_report_names_its_browser_and_application_addresses() {
        let mut output = Vec::new();
        emit(
            &mut output,
            &json!({
                "run_id": RUN_ID, "status": "ready",
                "issuer": "http://127.0.0.1:4200",
                "application": "http://127.0.0.1:4201"
            }),
            false,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("Issuer http://127.0.0.1:4200"), "{text}");
        assert!(text.contains("Application http://127.0.0.1:4201"), "{text}");
    }

    #[test]
    fn preview_without_a_sandbox_reports_local_credential_access_once() {
        let run = tempfile::tempdir().unwrap();
        for availability in [
            "requires-linux",
            "bubblewrap-missing",
            "bubblewrap-unavailable",
        ] {
            let mut report = json!({
                "run_id": RUN_ID, "status": "ready", "substitutions": ["other substitution"]
            });
            write_private(
                &run.path().join("function-sandbox.json"),
                &serde_json::to_vec(&json!({"availability": availability})).unwrap(),
            )
            .unwrap();
            add_preview_sandbox_notice(run.path(), &mut report).unwrap();
            let saved = capture_report(&report).unwrap();
            let status = serde_json::from_slice(&saved).unwrap();
            for value in [&report, &status] {
                assert_eq!(value["substitutions"].as_array().unwrap().len(), 2);
                let mut output = Vec::new();
                emit(&mut output, value, false).unwrap();
                let text = String::from_utf8(output).unwrap();
                assert_eq!(
                    text.matches("can read this run's local credentials")
                        .count(),
                    1
                );
            }
        }
    }

    #[test]
    fn using_bubblewrap_adds_no_preview_sandbox_notice() {
        let run = tempfile::tempdir().unwrap();
        write_private(
            &run.path().join("function-sandbox.json"),
            br#"{"availability":"bubblewrap"}"#,
        )
        .unwrap();
        let mut report = json!({"run_id": RUN_ID, "status": "ready"});
        add_preview_sandbox_notice(run.path(), &mut report).unwrap();
        assert!(report.get("substitutions").is_none());
    }

    #[test]
    fn invalid_preview_sandbox_status_gives_a_remedy_before_readiness() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let run = tempfile::tempdir().unwrap();
        let path = run.path().join("function-sandbox.json");
        let intact = run.path().join("sandbox-receipt");
        let valid = br#"{"availability":"bubblewrap"}"#;
        write_private(&intact, valid).unwrap();
        let assert_refusal = |expected: &str| {
            let mut report = json!({"run_id": RUN_ID});
            let error = add_preview_sandbox_notice(run.path(), &mut report).unwrap_err();
            assert!(error.to_string().contains(expected), "{error:#}");
            assert!(report.get("substitutions").is_none());
        };

        assert_refusal("Restart the preview to regenerate the missing sandbox status");
        symlink(&intact, &path).unwrap();
        assert_refusal("Replace the linked sandbox status by restarting the preview");
        fs::remove_file(&path).unwrap();
        fs::hard_link(&intact, &path).unwrap();
        assert_refusal("Replace the linked sandbox status by restarting the preview");
        fs::remove_file(&path).unwrap();

        write_private(&path, valid).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_refusal("Use an owner-only run directory and restart the preview");
        fs::remove_file(&path).unwrap();
        write_private(&path, br#"{"availability":false}"#).unwrap();
        assert_refusal("Rebuild the preview runner with matching tools and restart");
        write_private(&path, &[b' '; 257]).unwrap();
        assert_refusal("Restart the preview to regenerate the oversized sandbox status");
    }

    #[test]
    fn human_run_report_gives_each_product_one_line_that_starts_with_its_name() {
        // The tutorials read a product's address with
        // `awk '$1 == "breg" {print $2}'`, so no other line may start with it.
        let mut output = Vec::new();
        emit(
            &mut output,
            &json!({
                "run_id": RUN_ID, "status": "ready",
                "products": {"breg": "http://127.0.0.1:43883"},
                "runtimeConfigs": {"breg": "/run/breg-runtime.yaml"}
            }),
            false,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        let breg_lines: Vec<&str> = text
            .lines()
            .filter(|line| line.split_whitespace().next() == Some("breg"))
            .collect();
        assert_eq!(breg_lines, ["  breg http://127.0.0.1:43883"], "{text}");
        assert!(
            text.contains("Runtime config breg /run/breg-runtime.yaml"),
            "{text}"
        );
    }

    #[test]
    fn human_run_report_lists_declared_breg_clients_on_one_line() {
        let mut output = Vec::new();
        emit(
            &mut output,
            &json!({
                "run_id": RUN_ID, "status": "ready",
                "bregClientDeclarations": {"breg": {
                    "app": {"kind": "human", "profiles": ["reader"]},
                    "cli": {"kind": "human", "profiles": ["reader", "resident"]},
                }},
            }),
            false,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains(
            "  Scope-free BReg clients breg/app (human, reader), breg/cli (human, reader, resident)\n"
        ), "{text}");
    }

    #[test]
    fn human_run_report_names_runtime_configs_and_sinks() {
        let mut output = Vec::new();
        emit(
            &mut output,
            &json!({
                "run_id": RUN_ID, "status": "ready",
                "runtimeConfigs": {"evidence": "/run/evidence-candidate/runtime.yaml"},
                "blockedOpenWork": [{
                    "project": "breg", "blocked": 4,
                    "proposals": {"field-changed": 1, "shape-changed": 2}, "importRuns": 1
                }, {
                    "project": "casework", "blocked": 2,
                    "reviews": 2, "completionDeliveries": 0
                }],
                "sinks": {
                    "mail-relay": {"type": "smtp", "smtp": "127.0.0.1:1025", "url": "http://127.0.0.1:8025"},
                    "sms-gateway": {"type": "http", "url": "http://127.0.0.1:9000/sent"}
                }
            }),
            false,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(
            text.contains("Runtime config evidence /run/evidence-candidate/runtime.yaml"),
            "{text}"
        );
        assert!(
            text.contains(
                "  breg blocked 4 open item(s) this change does not fit: \
                 1 Proposal(s) field-changed, 2 Proposal(s) shape-changed, 1 import run(s)\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "  casework blocked 2 open item(s) this change does not fit: 2 review(s)\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "mail-relay sends to Mailpit at 127.0.0.1:1025 (messages at http://127.0.0.1:8025)"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "sms-gateway sends to the mock gateway (messages at http://127.0.0.1:9000/sent)"
            ),
            "{text}"
        );
    }

    #[test]
    fn human_run_report_lists_source_mocks_after_notifications_sinks() {
        let mut output = Vec::new();
        let host = Ipv4Addr::LOCALHOST;
        emit(
            &mut output,
            &json!({
                "run_id": RUN_ID, "status": "ready",
                "sinks": {"sms": {"type": "http", "url": format!("http://{host}:9000/sent")}},
                "sourceMocks": {
                    "first": {"configFile": "project/mocks/a.yaml", "origin": format!("http://{host}:53817")},
                    "second": {"configFile": "project/mocks/b.yaml", "origin": format!("http://{host}:53818")}
                },
                "bregHookSink": {"receivedUrl": format!("http://{host}:9001/received")}
            }),
            false,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!(
                "Run {RUN_ID} ready
  Notifications provider sms sends to the mock gateway (messages at http://{host}:9000/sent)
  Evidence connection first calls the source mock in project/mocks/a.yaml at http://{host}:53817
  Evidence connection second calls the source mock in project/mocks/b.yaml at http://{host}:53818
  BReg hook deliveries at http://{host}:9001/received
"
            )
        );
    }

    #[test]
    fn human_run_report_calls_authored_journeys() {
        let mut output = Vec::new();
        emit(
            &mut output,
            &json!({
                "run_id": RUN_ID, "status": "ready",
                "scenarios": [{"id": "apply-and-read", "result": "passed"}]
            }),
            false,
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("Journey apply-and-read passed"), "{text}");
        assert!(!text.contains("Scenario"), "{text}");
    }

    fn evidence_start_input(project: &Path, subject: Option<&str>) -> RunInput {
        let ask = subject.map(
            |subject| json!({"definition": "adult-status", "subject": subject, "as": "caller"}),
        );
        serde_json::from_value(json!({
            "run_id": RUN_ID, "project": project, "ttl_seconds": 300,
            "plan": {
                "issuer": format!("http://{}:41000", Ipv4Addr::LOCALHOST),
                "products": [{"product": "evidence", "project": ".", "audience": "urn:dev:evidence"}],
                "people": {"caller": {
                    "subject": "service", "client": "example-caller",
                    "grants": {"evidence": {"profile": "standalone-service", "scopes": []}}
                }},
                "journeyFile": "dev-journeys.yaml", "askOnStart": ask
            },
            "schema_people": [], "casework_principals": {},
            "binaries": {"evidence": {
                "tool": project.parent().unwrap().join("evidencectl"),
                "runtime": project.parent().unwrap().join("evidence")
            }}
        }))
        .unwrap()
    }

    fn ready_start(subject: Option<&str>, journey: &str, reply: Value) -> (Value, String, u8) {
        ready_start_with_runs(1, subject, journey, reply)
    }

    fn ready_start_with_runs(
        live_runs: usize,
        subject: Option<&str>,
        journey: &str,
        mut reply: Value,
    ) -> (Value, String, u8) {
        let scratch = tempfile::tempdir().unwrap();
        let (project, state, _locks) = project_runs(scratch.path(), live_runs);
        let input = evidence_start_input(&project, subject);
        let tool = &input.binaries[&Product::Evidence].tool;
        reply["apiVersion"] = json!("id.registrystack.org/formats/evidence/ctl-report/v1alpha1");
        reply["kind"] = json!("EvidenceCtlReport");
        reply["command"] = json!("ask");
        let exit = u8::from(reply["ok"] != true);
        write_private(&tool.with_extension("json"), reply.to_string().as_bytes()).unwrap();
        write_executable_fixture(
            tool,
            &format!(
                r#"#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$PWD" "$@" >> "$0.calls"
cat "$0.json"
exit {exit}
"#
            ),
        )
        .unwrap();
        let ready = json!({
            "run_id": RUN_ID, "status": "ready",
            "scenarios": [{"id": "adult-status-route", "result": journey}],
            "products": {"evidence": format!("http://{}:42000", Ipv4Addr::LOCALHOST)},
            "people": ["caller"]
        });
        let (report, code) = finish_start(&input, &state, ready, &AtomicBool::new(false));
        let calls = tool.with_extension("calls");
        if let Some(subject) = subject.filter(|_| journey == "passed") {
            assert_eq!(
                fs::read_to_string(calls).unwrap(),
                format!(
                    "{}\n--format\njson\nask\nadult-status\n--subject\n{subject}\n--as\ncaller\n",
                    input.project.display()
                )
            );
        } else {
            assert!(!calls.exists(), "Evidence ask must not run");
        }
        let mut machine = Vec::new();
        let mut human = Vec::new();
        emit(&mut machine, &report, true).unwrap();
        emit(&mut human, &report, false).unwrap();
        (
            serde_json::from_slice(&machine).unwrap(),
            String::from_utf8(human).unwrap(),
            code,
        )
    }

    #[test]
    fn ask_on_start_reports_verified_yes_and_no_and_the_repeat_command() {
        for (subject, answer) in [("adult", "yes"), ("minor", "no")] {
            let (report, human, exit) = ready_start(
                Some(subject),
                "passed",
                json!({
                    "ok": true, "status": "complete", "outcome": "verified",
                    "answer": answer, "value": answer == "yes", "purpose": "age-check",
                    "diagnostics": []
                }),
            );
            assert_eq!(exit, 0);
            let command =
                format!("rstack evidence ask adult-status --subject {subject} --as caller");
            assert_eq!(
                report["askOnStart"],
                json!({
                    "definition": "adult-status", "subject": subject, "as": "caller",
                    "command": command, "ok": true, "answer": answer, "purpose": "age-check"
                })
            );
            assert!(report.get("recovery").is_none());
            assert_eq!(
                human,
                format!(
                    "Run {RUN_ID} ready
  evidence http://{host}:42000
  Asked adult-status about {subject} as caller: {answer} (purpose age-check, signature and request binding verified)
  Repeat it with {command}
  Journey adult-status-route passed
  rstack dev token {RUN_ID} --as caller
",
                    host = Ipv4Addr::LOCALHOST,
                    command = command
                )
            );
        }
    }

    fn ordinary_recovery() -> String {
        format!(
            "Run {RUN_ID} is still running. Inspect it with rstack dev status {RUN_ID}, stop it with rstack dev stop {RUN_ID}, then fix the problem and run rstack dev start."
        )
    }

    #[test]
    fn a_failed_ask_with_one_live_run_keeps_the_ordinary_recovery_line() {
        let (report, human, exit) = ready_start(
            Some("adult"),
            "passed",
            json!({"ok": false, "status": "domain-refusal", "diagnostics": []}),
        );
        assert_eq!(exit, 1);
        assert_eq!(report["recovery"], ordinary_recovery());
        assert!(human.ends_with(&format!("  {}\n", ordinary_recovery())));
    }

    #[test]
    fn a_failed_journey_with_two_live_runs_keeps_the_ordinary_recovery_line() {
        let (report, human, exit) = ready_start_with_runs(2, Some("adult"), "failed", json!({}));
        assert_eq!(exit, 1);
        assert_eq!(report["recovery"], ordinary_recovery());
        assert!(human.ends_with(&format!("  {}\n", ordinary_recovery())));
    }

    #[test]
    fn the_json_recovery_member_equals_the_last_human_line_in_both_cases() {
        for count in [1, 2] {
            let (report, human, exit) = ready_start_with_runs(
                count,
                Some("two words"),
                "passed",
                json!({"ok": false, "status": "domain-refusal", "diagnostics": []}),
            );
            assert_eq!(exit, 1);
            let command = report["askOnStart"]["command"].as_str().unwrap();
            let recovery = report["recovery"].as_str().unwrap();
            assert_eq!(recovery.ends_with(command), count == 2);
            assert_eq!(human.lines().last().unwrap(), format!("  {recovery}"));
        }
    }

    #[test]
    fn start_exit_one_with_a_ready_run_prints_the_recovery_line() {
        let diagnostics = json!([{
            "severity": "error", "code": "evidencectl.domain-refusal", "artifact": "ask", "path": "$",
            "message": "Evidence unavailable. This says nothing about the subject.",
            "suggestedAction": "Check the test subject before asking again."
        }]);
        let recovery = ordinary_recovery();
        for (journey, expected_diagnostics, lines) in [
            (
                "passed",
                diagnostics.clone(),
                "  Asked adult-status about missing as caller: no verified answer
    Evidence unavailable. This says nothing about the subject. Check the test subject before asking again.",
            ),
            ("failed", json!([]), "  Skipped askOnStart because a journey failed."),
        ] {
            let (report, human, exit) = ready_start(
                Some("missing"),
                journey,
                json!({
                    "ok": false, "status": "domain-refusal", "outcome": "not-available",
                    "purpose": "age-check", "diagnostics": diagnostics
                }),
            );
            assert_eq!(exit, 1);
            assert_eq!(report["status"], "ready");
            assert_eq!(report["serviceReady"], false);
            assert_eq!(report["recovery"], recovery);
            assert_eq!(
                report["askOnStart"],
                json!({
                    "definition": "adult-status", "subject": "missing", "as": "caller",
                    "command": "rstack evidence ask adult-status --subject missing --as caller",
                    "ok": false, "diagnostics": expected_diagnostics
                })
            );
            assert_eq!(
                human,
                format!(
                    "Run {RUN_ID} supervisor ready, service incomplete
  evidence http://{host}:42000
{lines}
  Journey adult-status-route {journey}
  rstack dev token {RUN_ID} --as caller
  {recovery}
",
                    host = Ipv4Addr::LOCALHOST,
                    lines = lines
                )
            );
        }
    }

    #[test]
    fn ask_on_start_does_not_infer_an_answer_from_a_verified_value() {
        let (report, human, exit) = ready_start(
            Some("multiple"),
            "passed",
            json!({
                "ok": true, "status": "complete", "outcome": "verified", "purpose": "age-check",
                "value": [{"value": true}, {"value": false}], "diagnostics": []
            }),
        );
        assert_eq!(exit, 1);
        assert_eq!(report["askOnStart"]["ok"], false);
        assert!(report["askOnStart"].get("answer").is_none());
        assert!(report["askOnStart"].get("value").is_none());
        assert!(
            human.contains("  Asked adult-status about multiple as caller: no verified answer\n")
        );
        assert!(!human.contains("signature and request binding verified"));
    }

    #[test]
    fn ask_on_start_withholds_unverified_answers_and_private_error_details() {
        for reply in [
            json!({"ok": true, "status": "complete", "outcome": "unverified",
                "answer": "yes", "purpose": "age-check", "diagnostics": []}),
            json!({"ok": true, "status": "complete", "outcome": "verified",
                "answer": "private-detail", "purpose": "age-check", "diagnostics": []}),
            json!({"ok": false, "status": "domain-refusal", "answer": "yes",
                "diagnostics": [{"severity": "error", "code": "evidencectl.domain-refusal",
                    "artifact": "ask", "path": "$", "message": "Evidence denied the request.",
                    "suggestedAction": "Check the selected test identity and its grants.",
                    "cause": "private-detail"}]}),
        ] {
            let (report, human, exit) = ready_start(Some("adult"), "passed", reply);
            assert_eq!(exit, 1);
            assert_eq!(report["askOnStart"]["ok"], false);
            assert!(report["askOnStart"].get("answer").is_none());
            assert!(human.contains("no verified answer"));
            assert!(!human.contains("private-detail"));
            assert!(!report.to_string().contains("private-detail"));
        }
    }

    #[test]
    fn ask_on_start_passes_a_subject_as_one_argument_and_quotes_it_for_repeat() {
        let subject = "two words --as other";
        let (report, human, exit) = ready_start(
            Some(subject),
            "passed",
            json!({"ok": true, "status": "complete", "outcome": "verified",
                "answer": "no", "purpose": "age-check", "diagnostics": []}),
        );
        assert_eq!(exit, 0);
        let command =
            "rstack evidence ask adult-status --subject 'two words --as other' --as caller";
        assert_eq!(report["askOnStart"]["command"], command);
        assert_eq!(report["askOnStart"]["subject"], subject);
        // The human line comes from the members, never from parsing the command text.
        assert!(human.contains(&format!(
            "  Asked adult-status about {subject} as caller: no (purpose age-check"
        )));
        assert!(human.contains(&format!("  Repeat it with {command}\n")));
    }

    #[test]
    fn ask_on_start_keeps_the_run_ready_when_the_tool_fails() {
        let scratch = tempfile::tempdir().unwrap();
        let project = scratch.path().join("project");
        private_directory(&project).unwrap();
        let input = evidence_start_input(&project, Some("adult"));
        let tool = &input.binaries[&Product::Evidence].tool;
        let ready = json!({"run_id": RUN_ID, "status": "ready"});
        for (missing, expected) in [
            (true, "cannot start evidencectl ask"),
            (false, "evidencectl ask did not emit a JSON report"),
        ] {
            if !missing {
                write_executable_fixture(
                    tool,
                    "#!/usr/bin/env bash\nset -euo pipefail\nprintf private-detail\nprintf private-detail >&2\nexit 3\n",
                )
                .unwrap();
            }
            let (report, exit) = finish_start(
                &input,
                scratch.path(),
                ready.clone(),
                &AtomicBool::new(false),
            );
            assert_eq!(exit, 1);
            assert_eq!(report["status"], "ready");
            assert_eq!(report["askOnStart"]["ok"], false);
            assert!(report["askOnStart"].get("answer").is_none());
            assert!(report["recovery"].as_str().unwrap().contains(RUN_ID));
            let mut human = Vec::new();
            emit(&mut human, &report, false).unwrap();
            let human = String::from_utf8(human).unwrap();
            assert!(human.contains("no verified answer"));
            assert!(human.contains(expected));
            assert!(!human.contains("private-detail"));
            assert!(!report.to_string().contains("private-detail"));
        }
    }

    #[test]
    fn ask_on_start_is_absent_unless_configured() {
        for (journey, exit) in [("passed", 0), ("failed", 1)] {
            let (report, human, code) = ready_start(None, journey, json!({}));
            assert_eq!(code, exit);
            assert!(report.get("askOnStart").is_none());
            assert!(!human.contains("Asked ") && !human.contains("Skipped askOnStart"));
            assert!(!human.contains("rstack evidence ask"));
            assert_eq!(report.get("recovery").is_some(), exit == 1);
        }
    }

    fn fake_run(root: &Path, products: Value, postgis: bool) {
        let input = json!({
            "run_id": RUN_ID, "project": "/project", "ttl_seconds": 60,
            "plan": {
                "issuer": "https://issuer.example.invalid",
                "products": products,
                "people": {"operator": {
                    "subject": "operator", "client": "operator-client",
                    "grants": {"breg": {"profile": "operator", "scopes": []}}
                }},
                "journeyFile": "dev-journeys.yaml"
            },
            "schema_people": [],
            "breg_authority": {
                "principal": "p", "purpose": false,
                "requires_postgis": postgis, "encrypts_fields": false,
                "named_clients": [], "access_profiles": ["operator"]
            },
            "casework_principals": {},
            "binaries": {}
        });
        fs::write(root.join("input.json"), input.to_string()).unwrap();
    }

    #[test]
    fn captured_input_restores_both_plan_path_spellings_and_preserves_other_values() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        fake_run(
            root,
            json!([{"product": "breg", "project": ".", "audience": "registry"}]),
            false,
        );
        let path = root.join("input.json");
        let mut snapshot: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        snapshot["plan"]["journeyFile"] = json!("tests/scenarios.yaml");
        snapshot["plan"]["people"]["operator"]["grants"]["breg"]["claims"] =
            json!({"fixture": {"scenarioFile": "unrelated", "journeyFile": "also unrelated"}});
        let current = snapshot.to_string();
        let legacy = current.replace(
            r#""journeyFile":"tests/scenarios.yaml""#,
            r#""scenarioFile":"tests/scenarios.yaml""#,
        );
        assert_ne!(legacy, current);

        for bytes in [current, legacy] {
            fs::write(&path, bytes).unwrap();
            let restored = read_run_input(root).unwrap();
            assert_eq!(
                restored.plan.journey_file,
                Path::new("tests/scenarios.yaml")
            );
            assert_eq!(restored.plan.products[0].audience, "registry");
            assert_eq!(
                restored.plan.people["operator"].grants[&Product::Breg].claims["fixture"],
                snapshot["plan"]["people"]["operator"]["grants"]["breg"]["claims"]["fixture"]
            );
        }
    }

    #[test]
    fn captured_input_refuses_repeated_typed_members() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        fake_run(
            root,
            json!([{"product": "breg", "project": ".", "audience": "registry"}]),
            false,
        );
        let path = root.join("input.json");
        let current = fs::read_to_string(&path).unwrap();
        let plan_path = r#""journeyFile":"dev-journeys.yaml""#;
        let plan = &serde_json::from_str::<Value>(&current).unwrap()["plan"];
        let repeated_plan = format!(r#""plan":{plan},"plan":{{"#);
        for (member, replacement, field) in [
            (
                plan_path,
                r#""scenarioFile":"tests/first.yaml","scenarioFile":"tests/second.yaml""#,
                "journeyFile",
            ),
            (
                plan_path,
                r#""journeyFile":"dev-first.yaml","journeyFile":"dev-second.yaml""#,
                "journeyFile",
            ),
            (
                plan_path,
                r#""scenarioFile":"tests/first.yaml","journeyFile":"dev-journeys.yaml""#,
                "journeyFile",
            ),
            (
                plan_path,
                r#""journeyFile":"dev-journeys.yaml","scenarioFile":"tests/first.yaml""#,
                "journeyFile",
            ),
            (
                r#""ttl_seconds":60"#,
                r#""ttl_seconds":120,"ttl_seconds":60"#,
                "ttl_seconds",
            ),
            (r#""plan":{"#, repeated_plan.as_str(), "plan"),
            (
                r#""issuer":"https://issuer.example.invalid""#,
                r#""issuer":"https://other.example.invalid","issuer":"https://issuer.example.invalid""#,
                "issuer",
            ),
            (
                r#""audience":"registry""#,
                r#""audience":"other","audience":"registry""#,
                "audience",
            ),
            (
                r#""profile":"operator""#,
                r#""profile":"other","profile":"operator""#,
                "profile",
            ),
        ] {
            let malformed = current.replacen(member, replacement, 1);
            assert_ne!(malformed, current, "fixture for {field}");
            fs::write(&path, malformed).unwrap();
            let error = read_run_input(root)
                .err()
                .unwrap_or_else(|| panic!("accepted {replacement}"));
            assert!(
                error
                    .to_string()
                    .contains(&format!("duplicate field `{field}`")),
                "{replacement}: {error:#}"
            );
        }
    }

    #[test]
    fn a_pre_rename_run_snapshot_still_issues_tokens() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        fake_run(
            root,
            json!([{"product": "breg", "project": ".", "audience": "registry"}]),
            false,
        );
        let path = root.join("input.json");
        let mut snapshot: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let plan = snapshot["plan"].as_object_mut().unwrap();
        plan.remove("journeyFile");
        plan.insert("scenarioFile".to_owned(), json!("tests/scenarios.yaml"));
        snapshot["scenarios"] = json!([{"id": "smoke", "steps": [{
            "id": "read", "product": "breg", "as": "operator",
            "method": "GET", "path": "/v1/records", "expect": {"status": 200}
        }]}]);
        snapshot["scenario_digest"] = json!("sha256:retained");
        fs::write(&path, snapshot.to_string()).unwrap();

        let restored = captured_input(root).expect("pre-rename run snapshot loads");
        assert_eq!(
            restored.plan.journey_file,
            Path::new("tests/scenarios.yaml")
        );
        assert_eq!(restored.scenarios[0].id, "smoke");
        assert_eq!(restored.scenario_digest, "sha256:retained");
        Issuer::create(root).unwrap();
        let report = json!({"status": "ready", "expires_at": clock().unwrap() + 3600});
        let issued = token_from_report(root, RUN_ID, "operator", &report).unwrap();
        assert_eq!(issued["status"], "token");
        assert_eq!(issued["alias"], "operator");
        assert_eq!(issued["credentials"][0]["product"], "breg");

        snapshot["plan"]["journeyFile"] = json!("dev-journeys.yaml");
        fs::write(&path, snapshot.to_string()).unwrap();
        assert!(captured_input(root).is_err());
    }

    #[test]
    fn ttl_is_bounded_and_requires_a_unit() {
        assert_eq!(parse_ttl("1s").unwrap(), 1);
        assert_eq!(parse_ttl("30m").unwrap(), 1800);
        assert_eq!(parse_ttl(DEFAULT_TTL).unwrap(), 8 * 3600);
        assert_eq!(parse_ttl("24h").unwrap(), 86400);
        for invalid in ["", "0s", "3600", "25h", "18446744073709551615h", "é"] {
            assert!(parse_ttl(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn expiry_follows_the_wall_clock() {
        assert!(!expired(99, 100));
        assert!(expired(100, 100));
        assert!(expired(101, 100));
    }

    #[test]
    fn cleanup_gives_up_after_60_seconds_with_recovery_command() {
        assert_eq!(CLEANUP_BUDGET, Duration::from_secs(60));
        let mut attempts = 0;
        let mut failures = 0;
        let started = Instant::now();
        let outcome = retry_cleanup(
            Duration::from_millis(60),
            Duration::from_millis(10),
            || {
                attempts += 1;
                Err(anyhow::anyhow!("database unreachable"))
            },
            || failures += 1,
        );
        assert!(outcome
            .unwrap_err()
            .to_string()
            .contains("database unreachable"));
        assert!(attempts >= 2, "{attempts} attempts");
        assert_eq!(attempts, failures);
        assert!(started.elapsed() >= Duration::from_millis(60));
        let mut calls = 0;
        retry_cleanup(
            Duration::from_secs(60),
            Duration::from_secs(60),
            || {
                calls += 1;
                Ok(())
            },
            || panic!("a successful cleanup is not a failure"),
        )
        .unwrap();
        assert_eq!(calls, 1);

        let scratch = tempfile::tempdir().unwrap();
        fake_run(
            scratch.path(),
            json!([{"product": "breg", "project": ".", "audience": "registry"}]),
            false,
        );
        let gave_up = cleanup_gave_up(
            scratch.path(),
            RUN_ID,
            &anyhow::anyhow!("database unreachable"),
        );
        let message = gave_up.to_string();
        assert!(
            message.contains(&format!("rstack dev stop {RUN_ID} --recover")),
            "{message}"
        );
        assert!(
            message.contains(&format!("rstack dev stop {RUN_ID} --clean")),
            "{message}"
        );
        assert!(message.contains("database unreachable"), "{message}");
        assert!(
            message.contains("delete this project's retained development data"),
            "{message}"
        );
        assert!(!message.contains("30 minutes"), "{message}");
        assert_eq!(
            error_report(&gave_up.into()).0["recovery"]["kind"],
            "lost-supervisor"
        );
    }

    #[test]
    fn status_of_unknown_run_is_a_usage_error() {
        // Run IDs are random, so the all-zero ID is never a real run.
        let unknown = "0".repeat(32);
        let error = status(&unknown).unwrap_err();
        let text = format!("{error:#}");
        assert!(error.is::<Usage>(), "{text}");
        assert!(text.contains(&unknown), "{text}");
        let (_, code) = error_report(&error);
        assert_eq!(code, 2);
    }

    fn project_runs(scratch: &Path, live_matches: usize) -> (PathBuf, PathBuf, Vec<FileLock>) {
        let state = scratch.join("state");
        let project = scratch.join("project");
        let other = scratch.join("other");
        for path in [&state, &project, &other] {
            private_directory(path).unwrap();
        }
        let project = project.canonicalize().unwrap();
        let mut locks = Vec::new();
        for (prefix, source, live) in [
            ('1', &project, live_matches >= 1),
            ('2', &project, live_matches >= 2),
            ('3', &other, true),
            ('4', &project, false),
        ] {
            let run_id = prefix.to_string().repeat(32);
            let root = state.join(&run_id);
            private_directory(&root).unwrap();
            fake_run(
                &root,
                json!([{"product": "breg", "project": ".", "audience": "registry"}]),
                false,
            );
            let mut input: Value = read_json(&root.join("input.json"), 1024 * 1024).unwrap();
            input["run_id"] = json!(run_id);
            input["project"] = json!(source);
            write_private(&root.join("input.json"), input.to_string().as_bytes()).unwrap();
            write_private(
                &root.join(REPORT),
                simple_report(&run_id, "ready").to_string().as_bytes(),
            )
            .unwrap();
            let lock = File::create(root.join("worker.lock")).unwrap();
            if live {
                locks.push(FileLock::exclusive(lock).unwrap());
            }
        }
        File::create(state.join("5".repeat(32))).unwrap();
        (project, state, locks)
    }

    #[test]
    fn local_identity_requires_one_live_run_and_explains_recovery() {
        for (count, recovery) in [(0, "rstack dev start"), (2, "rstack dev stop RUN_ID")] {
            let scratch = tempfile::tempdir().unwrap();
            let (project, state, _locks) = project_runs(scratch.path(), count);
            let error = LocalIdentity::at(&project, &state, Product::Breg, "editor")
                .err()
                .unwrap();
            assert_eq!(error.is::<MultipleProjectRuns>(), count == 2);
            let message = error.to_string();
            assert!(message.contains(recovery), "{message}");
            assert!(message.contains("exactly one"), "{message}");
            assert!(message.contains("rstack dev status ."), "{message}");
            for id in ["1", "2"] {
                assert_eq!(message.contains(&id.repeat(32)), count == 2, "{message}");
            }
            assert!(!message.contains(&"3".repeat(32)));
            assert!(!message.contains(&"4".repeat(32)));
        }
    }

    fn local_product_report(root: &Path, key: &str, runtime: &str) -> Value {
        let path = root.join(runtime);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        write_private(&path, b"fixture: true").unwrap();
        json!({
            "run_id": "1".repeat(32), "status": "ready", "expires_at": clock().unwrap() + 300,
            "products": {(key): "http://127.0.0.1:42000"},
            "runtimeConfigs": {(key): path}
        })
    }

    #[test]
    fn local_identity_uses_the_captured_grant_and_run_expiry_without_header_files() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let scratch = tempfile::tempdir().unwrap();
        let (project, state, _locks) = project_runs(scratch.path(), 1);
        let root = state.join("1".repeat(32));
        Issuer::create(&root).unwrap();
        let mut input = read_run_input(&root).unwrap();
        input.authored_digests = Some(serde_json::from_value(json!({"dev": "fixture"})).unwrap());
        let editor = |zone: &str| {
            json!({
                "subject": zone, "client": "directory-editor",
                "grants": {"breg": {"profile": "directory-editor", "scopes": ["read"],
                    "claims": {"jurisdiction": zone}}}
            })
        };
        input.plan.people = serde_json::from_value(json!({
            "editor": editor("zone-a"), "foreign-editor": editor("zone-b")
        }))
        .unwrap();
        let select = |input: &RunInput, alias: &str, runtime: &str| {
            let entry = &input.plan.products[0];
            let report = local_product_report(&root, entry.key(), runtime);
            write_private(&root.join("input.json"), &capture_input(input).unwrap()).unwrap();
            write_private(&root.join(REPORT), &capture_report(&report).unwrap()).unwrap();
            let identity =
                LocalIdentity::at(&project.join("../project"), &state, entry.product, alias)
                    .unwrap();
            assert_eq!(identity.origin, "http://127.0.0.1:42000");
            assert_eq!(
                identity.runtime_config,
                root.join(runtime).canonicalize().unwrap()
            );
            assert_eq!(
                identity.profile,
                input.plan.people[alias].grant_for(entry).unwrap().profile
            );
            let payload = identity.token.split('.').nth(1).unwrap();
            let claims: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
            assert_eq!(claims["iss"], input.plan.issuer);
            assert_eq!(claims["aud"], entry.audience);
            assert_eq!(claims["exp"], report["expires_at"]);
            assert_eq!(claims["sub"], input.plan.people[alias].subject);
            claims
        };
        for (alias, zone) in [("editor", "zone-a"), ("foreign-editor", "zone-b")] {
            let claims = select(&input, alias, "breg-runtime.yaml");
            assert_eq!(claims["jurisdiction"], zone);
            assert_eq!(claims["scope"], "read");
        }

        input.plan.issuer = "http://127.0.0.1:41000".to_owned();
        input.plan.products = serde_json::from_value(json!([
            {"product": "evidence", "project": ".", "audience": "urn:dev:evidence"}
        ]))
        .unwrap();
        input.plan.people = serde_json::from_value(json!({"caller": {
            "subject": "service", "client": "example-caller",
            "grants": {"evidence": {"profile": "standalone-service", "scopes": [],
                "claims": {"evidence_audience": "urn:dev:app", "evidence_tags": ["requester"]}}}
        }}))
        .unwrap();
        let claims = select(&input, "caller", "evidence-candidate/runtime.yaml");
        assert_eq!(claims["evidence_audience"], "urn:dev:app");
        assert_eq!(claims["evidence_tags"], json!(["requester"]));
        let id = registry_platform_yaml::LocalId::new("proof").unwrap();
        input.plan.products[0].id = Some(id.clone());
        let caller = input.plan.people.get_mut("caller").unwrap();
        caller
            .project_grants
            .insert(id, caller.grants.remove(&Product::Evidence).unwrap());
        select(
            &input,
            "caller",
            "project-proof/evidence-candidate/runtime.yaml",
        );
        assert!(!fs::read_dir(&root).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("headers-")));
    }

    #[test]
    fn failed_ask_on_start_still_allows_the_caller_to_ask_again() {
        let scratch = tempfile::tempdir().unwrap();
        let (project, state, _locks) = project_runs(scratch.path(), 1);
        let root = state.join("1".repeat(32));
        Issuer::create(&root).unwrap();
        let mut input = evidence_start_input(&project, Some("missing"));
        let mut report = local_product_report(&root, "evidence", "evidence-candidate/runtime.yaml");
        input.run_id = report["run_id"].as_str().unwrap().to_owned();
        report["scenarios"] = json!([{"id": "adult-status-route", "result": "passed"}]);
        report["askOnStart"] = json!({
            "command": "rstack evidence ask adult-status --subject missing --as caller",
            "ok": false, "diagnostics": []
        });
        write_private(&root.join("input.json"), &capture_input(&input).unwrap()).unwrap();
        write_private(&root.join(REPORT), &capture_report(&report).unwrap()).unwrap();
        let identity = LocalIdentity::at(&project, &state, Product::Evidence, "caller").unwrap();
        assert_eq!(identity.profile, "standalone-service");
    }

    #[test]
    fn local_identity_refuses_a_failed_journey_even_when_ready() {
        let scratch = tempfile::tempdir().unwrap();
        let (project, state, _locks) = project_runs(scratch.path(), 1);
        let root = state.join("1".repeat(32));
        Issuer::create(&root).unwrap();
        let mut report = local_product_report(&root, "breg", "breg-runtime.yaml");
        report["scenarios"] =
            json!([{"result": "passed"}, {"result": "failed", "id": "private-detail"}]);
        write_private(&root.join(REPORT), &capture_report(&report).unwrap()).unwrap();
        let error = LocalIdentity::at(&project, &state, Product::Breg, "operator")
            .err()
            .expect("a failed journey must block issuance")
            .to_string();
        assert!(error.contains("journey failed"), "{error}");
        assert!(
            error.contains("rstack dev stop") && error.contains("rstack dev start"),
            "{error}"
        );
        assert!(!error.contains("private-detail"));
        assert_eq!(project_run_id(&project, &state).unwrap(), "1".repeat(32));
    }

    #[test]
    fn local_identity_requires_a_ready_product_and_its_own_loopback_runtime() {
        let scratch = tempfile::tempdir().unwrap();
        let (project, state, _locks) = project_runs(scratch.path(), 1);
        let root = state.join("1".repeat(32));
        let report = local_product_report(&root, "breg", "breg-runtime.yaml");
        for (field, value, reason) in [
            ("run_id", json!("2".repeat(32)), "does not match"),
            ("status", json!("stopping"), "not ready"),
            ("expires_at", json!(clock().unwrap()), "not ready"),
            ("expires_at", Value::Null, "expiry"),
            ("products", json!({}), "not running"),
            (
                "products",
                json!({"breg": "https://remote.invalid"}),
                "loopback",
            ),
            ("runtimeConfigs", json!({}), "runtime"),
            (
                "runtimeConfigs",
                json!({"breg": root.join("absent")}),
                "runtime",
            ),
            (
                "runtimeConfigs",
                json!({"breg": state.join("2".repeat(32)).join("input.json")}),
                "runtime",
            ),
        ] {
            let mut changed = report.clone();
            changed[field] = value;
            write_private(&root.join(REPORT), &capture_report(&changed).unwrap()).unwrap();
            let error = LocalIdentity::at(&project, &state, Product::Breg, "operator")
                .err()
                .unwrap();
            assert!(error.to_string().contains(reason), "{field}: {error}");
            if reason == "not ready" {
                assert!(error.to_string().contains("stopping"), "{error}");
                assert!(error.to_string().contains("rstack dev start"), "{error}");
            }
        }
    }

    #[test]
    fn local_identity_refuses_substitution_and_ambiguous_authority_before_signing() {
        let scratch = tempfile::tempdir().unwrap();
        let (project, state, _locks) = project_runs(scratch.path(), 1);
        let root = state.join("1".repeat(32));
        let mut report = local_product_report(&root, "breg", "breg-runtime.yaml");
        write_private(&root.join(REPORT), &capture_report(&report).unwrap()).unwrap();
        let input: Value =
            read_json(&root.join("input.json"), MAXIMUM_CAPTURED_INPUT_BYTES).unwrap();
        let refuse = |input: &Value, product, alias, reason: &str| {
            write_private(&root.join("input.json"), input.to_string().as_bytes()).unwrap();
            let error = LocalIdentity::at(&project, &state, product, alias)
                .err()
                .unwrap();
            assert!(error.to_string().contains(reason), "{reason}: {error}");
            error.to_string()
        };
        let error = refuse(&input, Product::Evidence, "operator", "no evidence");
        assert!(error.contains("exactly one"), "{error}");
        assert!(error.contains("service.yaml"), "{error}");
        assert!(error.contains("dev.yaml"), "{error}");
        refuse(&input, Product::Breg, "operator-client", "not in");

        let mut changed = input.clone();
        changed["issuer_only"] = json!(true);
        let error = refuse(&changed, Product::Breg, "operator", "issuer-only");
        assert!(
            error.contains("rstack dev stop") && error.contains("rstack dev start"),
            "{error}"
        );
        changed = input.clone();
        changed["breg_authority"] = Value::Null;
        refuse(&changed, Product::Breg, "operator", "BReg authority");
        changed = input.clone();
        changed["plan"]["externalJwksUri"] = json!("http://127.0.0.1:41000/keys");
        refuse(&changed, Product::Breg, "operator", "external issuer");
        changed = input.clone();
        changed["plan"]["bindings"]["evidenceSource"] = json!({
            "connection": "registry", "identity": "operator"
        });
        refuse(&changed, Product::Breg, "operator", "source identity");

        changed = input.clone();
        changed["plan"]["people"]["operator"]["grants"]["breg"]["additional_profiles"] =
            json!(["other", "private/detail", "reader"]);
        let error = refuse(&changed, Product::Breg, "operator", "multiple profiles");
        assert!(
            error.contains("exactly one") && error.contains("operator, other, reader"),
            "{error}"
        );
        assert!(!error.contains("private/detail") && !error.contains("operator-client"));
        assert!(
            error.contains("rstack breg api") && error.contains("accessProfile="),
            "{error}"
        );
        changed["plan"]["people"]["operator"]["grants"] = json!({});
        let error = refuse(&changed, Product::Breg, "operator", "no grant");
        assert!(error.contains("exactly one"), "{error}");

        report["products"]["second"] = json!("http://127.0.0.1:42001");
        report["runtimeConfigs"]["second"] = report["runtimeConfigs"]["breg"].clone();
        write_private(&root.join(REPORT), &capture_report(&report).unwrap()).unwrap();
        changed = input;
        changed["plan"]["products"] = json!([
            {"id": "breg", "product": "breg", "project": ".", "audience": "registry"},
            {"id": "second", "product": "breg", "project": "second", "audience": "other"}
        ]);
        let error = refuse(&changed, Product::Breg, "operator", "multiple breg");
        assert!(
            error.contains("exactly one") && error.contains("breg, second"),
            "{error}"
        );
        assert!(
            error.contains("rstack breg api") && error.contains("--url"),
            "{error}"
        );
        for entry in changed["plan"]["products"].as_array_mut().unwrap() {
            entry["product"] = json!("evidence");
        }
        let error = refuse(&changed, Product::Evidence, "operator", "multiple evidence");
        assert!(
            error.contains("breg, second") && error.contains("exactly one"),
            "{error}"
        );
        assert!(
            error.contains("rstack evidence request prepare --definition ID")
                && error.contains("--evidence-url"),
            "{error}"
        );
    }

    #[test]
    fn project_status_lists_live_runs_from_only_the_canonical_project() {
        let scratch = tempfile::tempdir().unwrap();
        let (project, state, _locks) = project_runs(scratch.path(), 2);

        let report = status_project_at(&project.join("../project"), &state).unwrap();
        assert_eq!(report["project"], json!(project));
        assert_eq!(
            report["runs"],
            json!([
                {"run_id": "1".repeat(32), "status": "ready"},
                {"run_id": "2".repeat(32), "status": "ready"}
            ])
        );
        let mut output = Vec::new();
        emit(&mut output, &report, false).unwrap();
        let human = String::from_utf8(output).unwrap();
        assert!(human.contains(&"1".repeat(32)) && human.contains(&"2".repeat(32)));
        assert!(!human.contains(&"3".repeat(32)) && !human.contains(&"4".repeat(32)));

        let empty = status_project_at(&project, &scratch.path().join("missing-state")).unwrap();
        assert_eq!(empty["runs"], json!([]));
    }

    #[test]
    fn project_stop_selects_only_the_live_run_of_the_canonical_project() {
        let scratch = tempfile::tempdir().unwrap();
        let (project, state, _locks) = project_runs(scratch.path(), 1);
        let run_id = project_run_id(&project.join("../project"), &state).unwrap();
        assert_eq!(run_id, "1".repeat(32));
    }

    #[test]
    fn project_stop_explains_how_to_start_when_no_run_matches() {
        let scratch = tempfile::tempdir().unwrap();
        let (project, state, _locks) = project_runs(scratch.path(), 0);
        let error = project_run_id(&project, &state).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("no live"), "{message}");
        assert!(message.contains("rstack dev start"), "{message}");
    }

    #[test]
    fn project_stop_requires_a_run_id_when_multiple_runs_match() {
        let scratch = tempfile::tempdir().unwrap();
        let (project, state, _locks) = project_runs(scratch.path(), 2);
        let error = project_run_id(&project, &state).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("rstack dev status ."), "{message}");
        assert!(message.contains("rstack dev stop RUN_ID"), "{message}");
    }

    #[test]
    fn bad_ttl_names_the_value() {
        let error = format!("{:#}", parse_ttl("45").unwrap_err());
        assert!(error.contains("\"45\""), "{error}");
        assert!(error.contains("1s and 24h"), "{error}");
    }

    #[test]
    fn bad_run_ids_person_names_and_paths_name_the_value() {
        let error = format!("{:#}", run_dir("../x").unwrap_err());
        assert!(error.contains("\"../x\""), "{error}");
        let error = format!("{:#}", token(RUN_ID, "Bad Name").unwrap_err());
        assert!(error.contains("\"Bad Name\""), "{error}");

        let missing = Path::new("/definitely/missing/project");
        let error = format!(
            "{:#}",
            start(missing, None, None, None, false, false, false).unwrap_err()
        );
        assert!(error.contains("/definitely/missing/project"), "{error}");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_ne!(check(missing, false, false, &mut out, &mut err), 0);
        let err = String::from_utf8(err).unwrap();
        assert!(err.contains("/definitely/missing/project"), "{err}");

        let scratch = tempfile::tempdir().unwrap();
        fake_run(
            scratch.path(),
            json!([{"product": "breg", "project": ".", "audience": "registry"}]),
            false,
        );
        let plan = captured_input(scratch.path()).unwrap().plan;
        let error = unknown_person("reviewer", &plan.people).to_string();
        assert!(error.contains("\"reviewer\""), "{error}");
        assert!(error.contains("operator"), "{error}");
    }

    #[test]
    fn project_keys_follow_canonical_paths_and_fit_postgresql_names() {
        let scratch = tempfile::tempdir().unwrap();
        let first = scratch.path().join("project");
        let second = scratch.path().join("other");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        let key = project_key(&first.canonicalize().unwrap(), scratch.path());
        assert_eq!(
            key,
            project_key(&first.join(".").canonicalize().unwrap(), scratch.path())
        );
        assert_ne!(
            key,
            project_key(&second.canonicalize().unwrap(), scratch.path())
        );
        assert_ne!(key, project_key(&first, &second));
        let names = database::run_object_names(
            &key,
            &database::RunDatabase::without_policy_roles("notifications"),
        )
        .unwrap();
        assert!(names
            .iter()
            .all(|name| name.contains(&key) && name.len() <= 63));
    }

    #[test]
    fn cleaning_cannot_acquire_a_held_project() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("run");
        let key = project_key(scratch.path(), scratch.path());
        let held = lock_project(&root, &key).unwrap();
        assert!(lock_project(&root, &key)
            .unwrap_err()
            .to_string()
            .contains("live development run"));
        drop(held);
        lock_project(&root, &key).unwrap();
    }

    #[test]
    fn an_ended_run_is_waited_for_until_it_releases_its_project() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join(RUN_ID);
        let key = project_key(scratch.path(), scratch.path());
        let held = lock_project(&root, &key).unwrap();
        let ending = thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            drop(held);
        });
        let lock = lock_released_project(&root, &key, Duration::from_secs(30)).unwrap();
        assert!(lock.is_some(), "the ended run released its project");
        ending.join().unwrap();

        // Held by a run that goes on, the project stays refused after the wait.
        let started = Instant::now();
        let wait = Duration::from_millis(300);
        assert!(lock_released_project(&root, &key, wait).unwrap().is_none());
        assert!(started.elapsed() >= wait);
        drop(lock);

        // Stop returns once the directory is gone and the project is free.
        fs::set_permissions(
            scratch.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        private_directory(&root).unwrap();
        fake_run(
            &root,
            json!([{"product": "breg", "project": ".", "audience": "registry"}]),
            false,
        );
        let input = root.join("input.json");
        let mut captured: Value = serde_json::from_slice(&fs::read(&input).unwrap()).unwrap();
        captured["project_key"] = json!(key);
        fs::write(&input, captured.to_string()).unwrap();
        let held = lock_project(&root, &key).unwrap();
        let run = root.clone();
        let released = Arc::new(AtomicBool::new(false));
        let releasing = released.clone();
        let ending = thread::spawn(move || {
            while !run.join("stop").exists() {
                thread::sleep(Duration::from_millis(10));
            }
            fs::remove_dir_all(&run).unwrap();
            thread::sleep(Duration::from_millis(400));
            releasing.store(true, Ordering::SeqCst);
            drop(held);
        });
        let report = stop_at(&root, RUN_ID, Duration::from_secs(30)).unwrap();
        assert_eq!(report["status"], "stopped");
        assert!(
            released.load(Ordering::SeqCst),
            "a stopped run holds its project no longer"
        );
        lock_project(&root, &key).unwrap();
        ending.join().unwrap();
    }

    #[test]
    fn second_start_prints_a_notice() {
        let scratch = tempfile::tempdir().unwrap();
        let base = scratch.path().canonicalize().unwrap();
        fs::set_permissions(&base, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let live = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let dead = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let starting = "cccccccccccccccccccccccccccccccc";
        for name in [live, dead, starting, "failed"] {
            private_directory(&base.join(name)).unwrap();
        }
        let held = File::create(base.join(live).join("worker.lock")).unwrap();
        let _held = FileLock::try_exclusive(held).unwrap().unwrap();
        File::create(base.join(dead).join("worker.lock")).unwrap();

        let ids = live_run_ids(&base).unwrap().ids;
        assert_eq!(ids, [live]);
        let notice = live_run_notice(&ids).unwrap();
        assert!(!notice.contains('\n'), "{notice}");
        assert!(notice.contains(live), "{notice}");
        assert!(
            notice.contains(&format!("rstack dev stop {live}")),
            "{notice}"
        );
        assert_eq!(live_run_notice(&[]), None);
        assert!(live_run_ids(&base.join("missing")).unwrap().ids.is_empty());
    }

    #[test]
    fn panic_is_logged_with_location() {
        let location = std::panic::Location::caller();
        let line = panic_line(&"boom", Some(location));
        assert!(line.contains("boom"), "{line}");
        assert!(
            line.contains(&format!("{}:{}", location.file(), location.line())),
            "{line}"
        );
        assert!(!line.contains('\n'), "{line}");
        let owned = panic_line(&String::from("owned boom"), None);
        assert!(owned.contains("owned boom"), "{owned}");
        let other = panic_line(&42_u8, None);
        assert!(other.contains("panicked"), "{other}");
    }

    #[test]
    fn an_unknown_ca_names_the_variable_that_fixes_it() {
        let error = with_ca_hint(operational(anyhow::anyhow!(
            "cannot connect: invalid peer certificate: UnknownIssuer"
        )));
        let text = format!("{error:#}");
        assert!(text.contains("UnknownIssuer"), "{text}");
        assert!(text.contains(CA_FILE), "{text}");
        assert!(error.is::<Operational>());
        let other = with_ca_hint(anyhow::anyhow!("connection refused"));
        assert_eq!(other.to_string(), "connection refused");
    }

    #[test]
    fn lost_supervisor_facts_name_processes_databases_and_roles() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        fake_run(
            root,
            json!([
                {"product": "breg", "project": ".", "audience": "registry"},
                {"product": "casework", "project": ".", "audience": "casework"}
            ]),
            true,
        );
        fs::write(
            root.join("processes.json"),
            json!([{"product": "breg", "pid": 4242, "pgid": 4242}]).to_string(),
        )
        .unwrap();
        let facts = lost_supervisor_facts(root, RUN_ID);
        assert_eq!(facts["kind"], "lost-supervisor");
        assert_eq!(facts["run_directory"], json!(root));
        assert_eq!(facts["processes"][0]["pgid"], 4242);
        let labels: Vec<_> = facts["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|object| object["label"].as_str().unwrap())
            .collect();
        assert_eq!(labels, ["breg_test", "breg", "casework"]);
        let breg = &facts["objects"][1];
        assert_eq!(breg["database"], format!("rstack_{RUN_ID}_breg"));
        // Migration, runtime, the spatial bbox role, the record, action and
        // proposal policy roles of the one profile, and the two system roles.
        assert_eq!(breg["roles"].as_array().unwrap().len(), 8);
        assert_eq!(facts["objects"][2]["roles"].as_array().unwrap().len(), 2);
        let text = recovery_message(RUN_ID, &facts);
        assert!(
            text.contains("process \"breg\" pid 4242 pgid 4242"),
            "{text}"
        );
        assert!(
            text.contains(&format!("breg database rstack_{RUN_ID}_breg")),
            "{text}"
        );
    }

    #[test]
    fn recovery_of_a_managed_run_names_its_container_not_its_databases() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        fake_run(
            root,
            json!([{"product": "breg", "project": ".", "audience": "registry"}]),
            false,
        );
        let mut input: Value =
            serde_json::from_slice(&fs::read(root.join("input.json")).unwrap()).unwrap();
        input["managed_database"] = json!(true);
        fs::write(root.join("input.json"), input.to_string()).unwrap();
        let container = format!("rstack-dev-{RUN_ID}");

        let facts = lost_supervisor_facts(root, RUN_ID);
        assert_eq!(facts["container"], container, "{facts}");
        assert_eq!(facts["objects"], json!([]), "{facts}");
        assert!(facts.get("unavailable").is_none(), "{facts}");
        let text = recovery_message(RUN_ID, &facts);
        assert!(
            text.contains(&format!(
                "PostgreSQL container {container}, label org.registrystack.rstack.dev-run={RUN_ID}"
            )),
            "{text}"
        );
    }

    #[test]
    fn recovery_message_names_a_guarded_application() {
        let facts = json!({"kind": "lost-supervisor", "processes": [
            {"application": "application", "pid": 4242, "pgid": 4242}
        ]});
        let message = recovery_message("run", &facts);
        assert!(
            message.contains("process application pid 4242 pgid 4242"),
            "{message}"
        );
    }

    #[test]
    fn recovery_names_a_field_key_left_in_the_run_directory() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        fake_run(
            root,
            json!([{"product": "breg", "project": ".", "audience": "registry"}]),
            false,
        );
        let facts = lost_supervisor_facts(root, RUN_ID);
        assert!(facts.get("field_encryption_key").is_none(), "{facts}");

        let canary = "field-key-canary-value";
        fs::write(root.join(products::FIELD_KEY), canary).unwrap();
        let key = root.join(products::FIELD_KEY);
        let facts = lost_supervisor_facts(root, RUN_ID);
        assert_eq!(facts["field_encryption_key"], json!(key), "{facts}");
        assert!(!facts.to_string().contains(canary), "{facts}");
        let text = recovery_message(RUN_ID, &facts);
        assert!(
            text.contains(&format!(
                "development field-encryption key {}",
                key.display()
            )),
            "{text}"
        );
        assert!(!text.contains(canary), "{text}");
    }

    #[test]
    fn errors_map_to_the_envelope_class_and_exit_code() {
        let (report, code) = error_report(&anyhow::anyhow!("invalid test person name"));
        assert_eq!(
            (report["error"]["class"].as_str(), code),
            (Some("domain"), 1)
        );
        assert_eq!(report["schema_version"], "registry.rstack.error.v1");
        assert_eq!(report["status"], "refused");
        assert!(report.get("run_id").is_none());

        for malformed in [run_dir("../x").unwrap_err(), parse_ttl("9").unwrap_err()] {
            let (report, code) = error_report(&malformed);
            assert_eq!(
                (report["error"]["class"].as_str(), code),
                (Some("usage"), 2),
                "{malformed:#}"
            );
        }

        let (report, code) = error_report(&anyhow::Error::new(Operational("stalled".into())));
        assert_eq!(
            (report["error"]["class"].as_str(), code),
            (Some("operational"), 3)
        );

        let scratch = tempfile::tempdir().unwrap();
        fake_run(
            scratch.path(),
            json!([{"product": "breg", "project": ".", "audience": "registry"}]),
            false,
        );
        let pending = startup_error(
            scratch.path(),
            RUN_ID,
            anyhow::anyhow!("database unreachable"),
        )
        .context("start failed");
        let (report, code) = error_report(&pending);
        assert_eq!(
            (report["error"]["class"].as_str(), code),
            (Some("operational"), 3)
        );
        assert_eq!(report["run_id"], RUN_ID);
        let message = report["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(&format!("stop {RUN_ID} --recover")),
            "{message}"
        );

        let facts = json!({"kind": "lost-supervisor", "run_directory": "/run", "reason": "no URL"});
        let recovery = anyhow::Error::new(RecoveryNeeded {
            run_id: RUN_ID.to_owned(),
            facts: facts.clone(),
        });
        let (report, code) = error_report(&recovery);
        assert_eq!(
            (report["error"]["class"].as_str(), code),
            (Some("operational"), 3)
        );
        assert_eq!(report["recovery"], facts);
        let message = report["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("could not be recovered: no URL"),
            "{message}"
        );
    }

    #[test]
    fn an_interrupted_start_is_refused_and_a_late_or_panicked_start_is_operational() {
        let class = |error: &anyhow::Error| error_report(error).0["error"]["class"].clone();
        let later = Instant::now() + Duration::from_secs(60);
        assert!(start_abandoned(&AtomicBool::new(false), later).is_none());

        let interrupted = start_abandoned(&AtomicBool::new(true), later).unwrap();
        assert_eq!(class(&interrupted), "domain");
        assert_eq!(
            interrupted.to_string(),
            "development run start was interrupted"
        );

        let late = start_abandoned(&AtomicBool::new(false), Instant::now()).unwrap();
        assert_eq!(class(&late), "operational");
        assert_eq!(
            late.to_string(),
            "development run did not start within six minutes"
        );

        let panicked = catch_startup(|| -> Result<()> { panic!("panic payload") }).unwrap_err();
        assert_eq!(class(&panicked), "operational");
        assert_eq!(
            panicked.to_string(),
            "development run startup failed internally"
        );
    }

    #[test]
    fn a_worker_failure_keeps_its_class_through_the_supervisor() {
        let class = |error: &anyhow::Error| error_report(error).0["error"]["class"].clone();
        for (failure, expected) in [
            (
                anyhow::Error::new(Operational("server unreachable".into())).context("start"),
                "operational",
            ),
            (anyhow::anyhow!("breg check failed"), "domain"),
        ] {
            let mut line = Vec::new();
            reply(&mut line, &WorkerReply::failed(&failure)).unwrap();
            let WorkerReply::Failed { error, operational } = serde_json::from_slice(&line).unwrap()
            else {
                panic!("the worker reported readiness");
            };
            let restored = restore_failure(error, operational);
            assert_eq!(restored.to_string(), format!("{failure:#}"));
            assert_eq!(class(&restored), expected);
            let noted = note_kept_logs(restored, Some(PathBuf::from("/kept/logs")));
            assert!(noted.to_string().ends_with("; logs kept at /kept/logs"));
            assert_eq!(class(&noted), expected);
        }
    }

    #[test]
    fn provisioned_databases_follow_the_plan() {
        let scratch = tempfile::tempdir().unwrap();
        fake_run(
            scratch.path(),
            json!([
                {"product": "breg", "project": ".", "audience": "registry"},
                {"product": "casework", "project": ".", "audience": "casework"}
            ]),
            true,
        );
        let breg = |label: &str| database::RunDatabase {
            label: label.to_owned(),
            spatial: true,
            access_profiles: Some(BTreeSet::from(["operator".to_owned()])),
        };
        assert_eq!(
            provisioned_databases(scratch.path()).unwrap(),
            [
                breg("breg_test"),
                breg("breg"),
                database::RunDatabase::without_policy_roles("casework")
            ]
        );
    }

    #[test]
    fn only_a_run_that_launches_session_lists_its_per_run_session_database() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        fake_run(
            root,
            json!([
                {"product": "breg", "project": ".", "audience": "registry"},
                {"product": "casework", "project": ".", "audience": "casework"}
            ]),
            false,
        );
        let breg_test = database::run_object_names(
            RUN_ID,
            &database::RunDatabase {
                label: "breg_test".to_owned(),
                spatial: false,
                access_profiles: Some(BTreeSet::from(["operator".to_owned()])),
            },
        )
        .unwrap();
        assert_eq!(breg_test.len(), 8, "the rehearsal owns five policy roles");
        let session_database = database::RunDatabase::without_policy_roles("session");
        let session = database::run_object_names(RUN_ID, &session_database).unwrap();
        assert!(!provisioned_databases(root)
            .unwrap()
            .contains(&session_database));
        assert_eq!(
            per_run_object_names(root, RUN_ID).unwrap(),
            std::slice::from_ref(&breg_test)
        );

        let path = root.join("input.json");
        let mut input: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        input["session_binary"] = json!("/bin/registry-session");
        fs::write(&path, input.to_string()).unwrap();
        assert_eq!(
            provisioned_databases(root).unwrap().last().unwrap(),
            &session_database
        );
        // A kept volume retains BReg and Casework. Session's database goes
        // with the lost run, as the BReg rehearsal does.
        assert_eq!(
            per_run_object_names(root, RUN_ID).unwrap(),
            [breg_test, session.clone()]
        );
        let facts = lost_supervisor_facts(root, RUN_ID);
        let listed = facts["objects"].as_array().unwrap().last().unwrap();
        assert_eq!(listed["label"], "session");
        assert_eq!(listed["database"], json!(session[2]));
        assert_eq!(listed["roles"], json!(session[..2]));
    }

    #[test]
    fn lost_supervisor_facts_survive_missing_files() {
        let scratch = tempfile::tempdir().unwrap();
        let facts = lost_supervisor_facts(scratch.path(), RUN_ID);
        assert_eq!(facts["processes"], json!([]));
        assert!(facts["unavailable"].is_string());
    }

    #[test]
    fn a_dead_supervisor_is_detected_only_once_its_lock_file_exists() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        assert!(!supervisor_gone(&root).unwrap());
        let lock = File::create(root.join("worker.lock")).unwrap();
        assert!(supervisor_gone(&root).unwrap());
        let lock = FileLock::try_exclusive(lock).unwrap().unwrap();
        assert!(!supervisor_gone(&root).unwrap());
        assert!(try_run_lock(&root).unwrap().is_none());
        drop(lock);

        // Another check of the same run is no supervisor, and a recovery
        // waits until that check is over.
        let check = FileLock::try_shared(open_run_lock(&root).unwrap())
            .unwrap()
            .unwrap();
        assert!(!supervisor_running(&root).unwrap());
        let checking = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            drop(check);
        });
        assert!(try_run_lock(&root).unwrap().is_some());
        checking.join().unwrap();
    }

    #[test]
    fn a_run_directory_disappears_in_one_step_and_leaves_nothing() {
        let scratch = tempfile::tempdir().unwrap();
        let base = scratch.path().canonicalize().unwrap();
        let root = base.join(RUN_ID);
        private_directory(&root).unwrap();
        fs::write(root.join(REPORT), "{}").unwrap();
        private_directory(&root.join("logs")).unwrap();
        fs::write(root.join("logs").join("breg-check.log"), "boom").unwrap();
        let doomed = removing_dir(&root).unwrap();
        assert_eq!(doomed.parent(), Some(base.as_path()));
        assert!(run_dir(&doomed.file_name().unwrap().to_string_lossy()).is_err());
        let original = base.join("original-casework.yaml");
        fs::write(&original, b"authored-source").unwrap();
        for name in ["casework-bound", "casework-paired"] {
            private_directory(&root.join(name)).unwrap();
            write_private(&root.join(name).join("casework.yaml"), b"private-run-copy").unwrap();
        }
        remove_run_dir(&root).unwrap();
        assert!(!root.exists());
        assert_eq!(fs::read(&original).unwrap(), b"authored-source");
        assert_eq!(fs::read_dir(&base).unwrap().count(), 1);
    }

    #[test]
    fn stop_finishes_named_evidence_cleanup_even_if_the_rename_was_interrupted() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join(RUN_ID);
        let doomed = removing_dir(&root).unwrap();
        let retained = base.path().join("unrelated");
        fs::write(&retained, "untouched").unwrap();
        for interrupted in [false, true] {
            private_directory(&root).unwrap();
            for project in ["blue", "amber"] {
                let project = root.join(format!("project-{project}"));
                private_directory(&project).unwrap();
                for name in ["evidence-package", "evidence-candidate"] {
                    let package = project.join(name);
                    private_directory(&package).unwrap();
                    fs::write(package.join("item"), "package").unwrap();
                    fs::set_permissions(&package, fs::Permissions::from_mode(0o555)).unwrap();
                }
            }
            if interrupted {
                fs::rename(&root, &doomed).unwrap();
            } else {
                remove_run_dir(&root).unwrap();
            }
            let report = stop_at(&root, RUN_ID, Duration::ZERO).unwrap();
            assert_eq!(report["status"], "stopped");
            assert!(!doomed.exists());
            assert_eq!(fs::read(&retained).unwrap(), b"untouched");
        }
    }

    #[test]
    fn stop_never_follows_a_removal_symlink() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join(RUN_ID);
        let other = base.path().join("other");
        private_directory(&other).unwrap();
        fs::write(other.join("keep"), "untouched").unwrap();
        std::os::unix::fs::symlink(&other, removing_dir(&root).unwrap()).unwrap();
        assert!(stop_at(&root, RUN_ID, Duration::ZERO).is_err());
        assert!(other.join("keep").exists());
    }

    #[test]
    fn a_run_directory_loses_its_field_key_before_it_is_renamed() {
        let scratch = tempfile::tempdir().unwrap();
        let base = scratch.path().canonicalize().unwrap();
        let root = base.join(RUN_ID);
        private_directory(&root).unwrap();
        fs::write(root.join(products::FIELD_KEY), "key").unwrap();
        fs::write(root.join(products::FUNCTION_HOST_KEY), "host-key").unwrap();
        fs::write(root.join(session_run::CALL_CONTEXT_KEY), "context-key").unwrap();
        fs::write(
            root.join("coordinator-review-completion-key"),
            "completion-key",
        )
        .unwrap();
        let actor_files = [
            format!("{}-applicant-breg", preview::AUTHORIZATION_FILE),
            format!("{}-officer-casework", preview::AUTHORIZATION_FILE),
            format!("{}smskey", preview::SECRET_FILE_PREFIX),
        ];
        for file in &actor_files {
            fs::write(root.join(file), "Authorization: Bearer token\n").unwrap();
        }
        fs::write(root.join(REPORT), "{}").unwrap();
        // A non-empty directory at the removal name makes the rename fail, as
        // an interrupted deletion would leave the run behind.
        let doomed = removing_dir(&root).unwrap();
        private_directory(&doomed).unwrap();
        fs::write(doomed.join("blocker"), "").unwrap();

        assert!(remove_run_dir(&root).is_err());
        assert!(!root.join(products::FIELD_KEY).exists());
        assert!(!root.join(products::FUNCTION_HOST_KEY).exists());
        assert!(!root.join(session_run::CALL_CONTEXT_KEY).exists());
        assert!(!root.join("coordinator-review-completion-key").exists());
        for file in &actor_files {
            assert!(!root.join(file).exists(), "{file}");
        }
        assert!(root.join(REPORT).exists());
    }

    #[test]
    fn failed_run_logs_move_out_of_the_run_directory() {
        let scratch = tempfile::tempdir().unwrap();
        let base = scratch.path().canonicalize().unwrap();
        let root = base.join(RUN_ID);
        private_directory(&root).unwrap();
        open_supervisor_log(&root).unwrap();
        assert_eq!(keep_logs(&root, RUN_ID).unwrap(), None, "empty logs stay");
        fs::write(root.join("logs").join("breg-check.log"), "boom").unwrap();
        let kept = remove_failed_run(&root, RUN_ID).unwrap().unwrap();
        assert_eq!(kept, failed_logs_dir(&base, RUN_ID));
        assert!(!root.exists());
        assert_eq!(
            fs::read_to_string(kept.join("breg-check.log")).unwrap(),
            "boom"
        );
        assert_eq!(
            fs::metadata(base.join("failed")).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(kept.join("supervisor.log")).unwrap().mode() & 0o777,
            0o600
        );
        // `failed` is not a run.
        assert!(run_dir("failed").is_err());
    }

    #[test]
    fn run_reports_are_bounded() {
        assert!(capture_report(&json!({"a": 1})).is_ok());
        let big = json!({"a": "x".repeat(MAXIMUM_RUN_REPORT_BYTES as usize)});
        assert!(capture_report(&big).is_err());
    }

    #[test]
    fn a_missing_binary_names_the_install_command() {
        let error = binary(Product::Casework, "RSTACK_DEV_TEST_UNSET_BIN")
            .unwrap_err()
            .to_string();
        assert!(error.contains("rstack install casework"), "{error}");
        assert!(error.contains("RSTACK_DEV_TEST_UNSET_BIN"), "{error}");
    }

    fn issuer_only_run_input(ttl_seconds: u64) -> RunInput {
        serde_json::from_value(json!({
            "run_id": RUN_ID,
            "project": "/project",
            "ttl_seconds": ttl_seconds,
            "plan": {
                "issuer": "https://placeholder.example.test",
                "products": [{"product": "breg", "project": ".", "audience": "urn:dev:breg"}],
                "people": {
                    "reader": {
                        "subject": "reader-1",
                        "client": "reader-client",
                        "grants": {
                            "breg": {
                                "profile": "reader",
                                "scopes": ["records:get"],
                                "claims": {"registry_actor_kind": "service"}
                            }
                        }
                    }
                },
                "journeyFile": "dev-journeys.yaml"
            },
            "schema_people": [],
            "breg_authority": {
                "principal": "registry_principal",
                "purpose": false,
                "requires_postgis": false,
                "encrypts_fields": false,
                "named_clients": []
            },
            "casework_principals": {},
            "binaries": {},
            "issuer_only": true
        }))
        .unwrap()
    }

    #[test]
    fn issuer_worker_reports_failure_and_keeps_logs_when_server_exits_with_error() {
        let scratch = tempfile::tempdir().unwrap();
        let base = scratch.path().canonicalize().unwrap();
        let root = base.join(RUN_ID);
        private_directory(&root).unwrap();
        private_directory(&root.join("logs")).unwrap();
        write_private(&root.join("logs").join("supervisor.log"), b"startup ok\n").unwrap();

        let mut output = Vec::new();
        let result = issuer_worker_with(
            &root,
            issuer_only_run_input(60),
            &mut output,
            |listener, _root, _input, issuer, _expires_at| {
                bindings::DevelopmentIssuerServer::start_with_blocking_listener_for_test(
                    listener, issuer,
                )
            },
        );
        let reply_text = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = reply_text.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "expected one worker reply line: {reply_text}"
        );
        let reply: WorkerReply = serde_json::from_str(lines[0]).unwrap();
        match reply {
            WorkerReply::Failed { error, operational } => {
                assert!(
                    error.contains("rstack-dev-issuer-test")
                        && (error.contains("server thread panicked")
                            || error.contains("cannot adopt loopback listener")),
                    "{error}"
                );
                assert!(operational, "startup server failure must be operational");
            }
            WorkerReply::Ready { report } => {
                panic!("failed issuer server must report Failed, not Ready: {report}");
            }
        }
        result.expect("supervisor reports startup failure over the reply channel");
        assert!(!root.exists(), "failed run directory must be removed");
        assert!(
            failed_logs_dir(&base, RUN_ID)
                .join("supervisor.log")
                .is_file(),
            "failed issuer run must keep its logs"
        );
    }

    struct ChannelWriter {
        tx: std::sync::mpsc::Sender<String>,
        buffer: Vec<u8>,
    }

    impl Write for ChannelWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.buffer.extend_from_slice(data);
            while let Some(pos) = self.buffer.iter().position(|&b| b == b'\n') {
                let line = self.buffer.drain(..=pos).collect::<Vec<_>>();
                let text = String::from_utf8_lossy(&line).trim().to_owned();
                let _ = self.tx.send(text);
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn issuer_worker_lifecycle_ready_report_stop_and_cleanup() {
        let scratch = tempfile::tempdir().unwrap();
        let base = scratch.path().canonicalize().unwrap();
        let root = base.join(RUN_ID);
        private_directory(&root).unwrap();
        private_directory(&root.join("logs")).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let worker_root = root.clone();
        let handle = thread::spawn(move || {
            let mut writer = ChannelWriter {
                tx,
                buffer: Vec::new(),
            };
            issuer_worker(&worker_root, issuer_only_run_input(60), &mut writer)
        });

        let line = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("issuer worker should report readiness");
        let WorkerReply::Ready { report } = serde_json::from_str(&line).unwrap() else {
            panic!("expected Ready reply, got {line}");
        };
        assert_eq!(report["status"], "ready");
        let origin = report["issuer"].as_str().unwrap();
        assert!(origin.starts_with("http://127.0.0.1:"), "{origin}");
        assert_eq!(report["jwks_uri"], format!("{origin}/oauth2/jwks"));
        assert_eq!(report["token_endpoint"], format!("{origin}/oauth2/token"));
        assert_eq!(report["people"], json!(["reader"]));
        assert!(Path::new(
            report["clients"]["reader-client"]["key_file"]
                .as_str()
                .unwrap()
        )
        .is_file());

        // The captured input records the bound origin instead of the placeholder issuer.
        let captured: Value =
            serde_json::from_slice(&fs::read(root.join("input.json")).unwrap()).unwrap();
        assert_eq!(captured["plan"]["issuer"], origin);

        // The bound JWKS endpoint answers while the worker is running.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let jwks: Value = runtime.block_on(async {
            registry_platform_httputil::reqwest_client()
                .get(report["jwks_uri"].as_str().unwrap())
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap()
        });
        assert_eq!(jwks["keys"][0]["alg"], "ES256");

        // Signalling stop ends the worker cleanly and removes the run directory.
        write_private(&root.join("stop"), b"").unwrap();
        handle
            .join()
            .expect("worker thread must not panic")
            .expect("stopping issuer worker cleanly must succeed");
        assert!(!root.exists(), "stopped run directory must be cleaned up");
    }

    #[test]
    fn issuer_worker_stops_and_cleans_up_on_ttl_expiry() {
        let scratch = tempfile::tempdir().unwrap();
        let base = scratch.path().canonicalize().unwrap();
        let root = base.join(RUN_ID);
        private_directory(&root).unwrap();
        private_directory(&root.join("logs")).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let worker_root = root.clone();
        let handle = thread::spawn(move || {
            let mut writer = ChannelWriter {
                tx,
                buffer: Vec::new(),
            };
            issuer_worker(&worker_root, issuer_only_run_input(1), &mut writer)
        });

        let line = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("issuer worker should report readiness");
        let WorkerReply::Ready { report } = serde_json::from_str(&line).unwrap() else {
            panic!("expected Ready reply, got {line}");
        };
        assert_eq!(report["status"], "ready");

        handle
            .join()
            .expect("worker thread must not panic")
            .expect("expired issuer worker must stop cleanly");
        assert!(!root.exists(), "expired run directory must be cleaned up");
    }

    #[test]
    fn issuer_only_token_for_default_breg_project_carries_registry_principal() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let scratch = tempfile::tempdir().unwrap();
        let project = scratch.path().join("project");
        fs::create_dir_all(project.join("breg")).unwrap();
        fs::create_dir_all(project.join("casework")).unwrap();
        fs::write(project.join("breg/registry.yaml"), "placeholder: true\n").unwrap();
        fs::write(
            project.join("casework/casework.yaml"),
            "placeholder: true\n",
        )
        .unwrap();
        fs::write(
            project.join("dev-journeys.yaml"),
            serde_json::to_string_pretty(&json!({
                "apiVersion": "id.registrystack.org/formats/rstack/journeys/v1alpha1",
                "kind": "RStackJourneys",
                "journeys": [{
                    "id": "read-records",
                    "steps": [{
                        "id": "list",
                        "product": "breg",
                        "as": "reader",
                        "method": "GET",
                        "path": "/v1/records/items",
                        "expect": {"status": 200}
                    }]
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            project.join("dev.yaml"),
            serde_json::to_string_pretty(&json!({
                "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1",
                "kind": "RStackDev",
                "issuer": "https://issuer.example.test",
                "journeyFile": "dev-journeys.yaml",
                "products": [
                    {"product": "breg", "project": "breg", "audience": "urn:dev:breg"},
                    {"product": "casework", "project": "casework", "audience": "urn:dev:casework"}
                ],
                "people": {
                    "reader": {
                        "subject": "reader-subject-1",
                        "client": "reader-client",
                        "grants": {
                            "breg": {
                                "profile": "reader",
                                "scopes": ["records:get"],
                                "claims": {"registry_actor_kind": "human"}
                            }
                        }
                    },
                    "staff": {
                        "subject": "staff-subject-1",
                        "client": "staff-client",
                        "grants": {
                            "casework": {
                                "profile": "staff",
                                "scopes": ["casework:staff"],
                                "claims": {"registry_actor_kind": "human"}
                            }
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let fake_bregctl = scratch.path().join("fake-bregctl");
        write_executable_fixture(
            &fake_bregctl,
            r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == *"explain access"* ]]; then
  cat <<'EOF'
{"ok":true,"command":"explain","status":"complete","explanation":{"claimContract":{"directClaims":{},"principalClaims":["registry_principal"],"purposeRequired":false,"requesterClients":["reader-client"]},"consent":null}}
EOF
elif [[ "$*" == *"generate openapi"* ]]; then
  mkdir -p "${@: -1}/generated"
  echo '{"paths":{}}' > "${@: -1}/generated/openapi.json"
  echo '{"ok":true,"command":"generate","status":"complete"}'
else
  cat <<'EOF'
{"ok":true,"command":"explain","status":"complete","explanation":{"requiresPostgis":false,"accessProfiles":[{"id":"reader"}],"actions":[],"reviewAuthorities":[],"recordTypes":[]}}
EOF
fi
"#,
        )
        .unwrap();

        let fake_caseworkctl = scratch.path().join("fake-caseworkctl");
        write_executable_fixture(
            &fake_caseworkctl,
            r#"#!/usr/bin/env bash
set -euo pipefail
cat <<'EOF'
{"apiVersion":"id.registrystack.org/formats/casework/report/v1","kind":"CaseworkReport","command":"explain","status":"complete","ok":true,"accessProfiles":[{"id":"staff","principalClaim":"casework_principal"}],"trustedProducers":[],"contextProviders":[]}
EOF
"#,
        )
        .unwrap();

        let terminate = AtomicBool::new(false);
        let loaded = plan::LoadedPlan {
            plan: plan::legacy_test_plan(&fs::read(project.join("dev.yaml")).unwrap()),
            scenarios: Vec::new(),
            scenario_digest: String::new(),
            preview: None,
            review_access: None,
            flows: None,
            authored_digests: plan::AuthoredDigests {
                dev: String::new(),
                service: None,
                preview_native: None,
                preview_projects: Default::default(),
            },
        };
        let input = capture_issuer_input(
            project,
            300,
            &terminate,
            |product| match product {
                Product::Breg => Ok(fake_bregctl.clone()),
                Product::Casework => Ok(fake_caseworkctl.clone()),
                other => anyhow::bail!("unexpected tool request for {}", other.name()),
            },
            loaded,
        )
        .unwrap();
        let issuer_dir = scratch.path().join("issuer");
        private_directory(&issuer_dir).unwrap();
        let issuer = Issuer::create(&issuer_dir).unwrap();
        let expires = clock().unwrap() + 300;

        let breg_token = issuer
            .token(&input, &input.plan.people["reader"], Product::Breg, expires)
            .unwrap();
        let breg_claims: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(breg_token.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(breg_claims["sub"], "reader-subject-1");
        assert_eq!(breg_claims["registry_principal"], "reader-subject-1");

        let casework_token = issuer
            .token(
                &input,
                &input.plan.people["staff"],
                Product::Casework,
                expires,
            )
            .unwrap();
        let casework_claims: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(casework_token.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(casework_claims["sub"], "staff-subject-1");
        assert_eq!(casework_claims["casework_principal"], "staff-subject-1");
    }

    #[test]
    fn token_from_report_emits_casework_source_companion_file_for_paired_reviewer() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap().join(RUN_ID);
        private_directory(&root).unwrap();
        let _issuer = Issuer::create(&root).unwrap();
        let plan: plan::Plan = serde_json::from_value(json!({
            "issuer": "https://issuer.example.test",
            "products": [
                {"product": "breg", "project": "registry", "audience": "urn:dev:breg"},
                {"product": "casework", "project": "casework", "audience": "urn:dev:casework"}
            ],
            "bindings": {
                "caseworkContextProvider": {"id": "registry", "identity": "context-reader", "action": "review"}
            },
            "people": {
                "context-reader": {
                    "subject": "context-reader",
                    "client": "context-client",
                    "grants": {"breg": {"profile": "status-reader", "scopes": ["registry:status"]}}
                },
                "reviewer": {
                    "subject": "staff-1",
                    "client": "staff-client",
                    "grants": {
                        "breg": {"profile": "proposal-reviewer", "scopes": ["registry:review"]},
                        "casework": {"profile": "staff", "scopes": ["casework:staff"]}
                    }
                }
            },
            "journeyFile": "dev-journeys.yaml"
        }))
        .unwrap();
        let input = RunInput {
            authored_digests: None,
            run_id: RUN_ID.to_owned(),
            project: root.clone(),
            application_root: None,
            application_node: None,
            preview: None,
            preview_review_source: None,
            session_binary: None,
            public_origin: None,
            automatic_review: false,
            unstarted_flows: Vec::new(),
            flows: Default::default(),
            no_watch: false,
            strict: false,
            issuer_only: false,
            plan,
            scenarios: Vec::new(),
            scenario_digest: String::new(),
            ttl_seconds: 1800,
            schema_people: Vec::new(),
            breg_projects: Default::default(),
            breg_authority: Some(BregAuthority {
                principal: "registry_principal".to_owned(),
                purpose: false,
                requires_postgis: false,
                encrypts_fields: false,
                named_clients: std::collections::BTreeSet::new(),
                access_profiles: std::collections::BTreeSet::new(),
            }),
            casework_principals: BTreeMap::from([("staff".to_owned(), "sub".to_owned())]),
            binaries: BTreeMap::new(),
            managed_database: false,
            project_key: None,
            clean: false,
        };
        write_private(
            &root.join("input.json"),
            &serde_json::to_vec(&input).unwrap(),
        )
        .unwrap();
        let report = json!({
            "status": "ready",
            "expires_at": clock().unwrap() + 1800
        });
        let output = token_from_report(&root, RUN_ID, "reviewer", &report).unwrap();
        let credentials = output["credentials"].as_array().unwrap();
        assert_eq!(credentials.len(), 3, "{output}");
        let by_product: BTreeMap<&str, &Value> = credentials
            .iter()
            .map(|entry| (entry["product"].as_str().unwrap(), entry))
            .collect();
        let cw_text =
            fs::read_to_string(by_product["casework"]["header_file"].as_str().unwrap()).unwrap();
        let src_entry = by_product["casework-source"];
        assert_eq!(src_entry["profile"], "proposal-reviewer");
        let src_path = Path::new(src_entry["header_file"].as_str().unwrap());
        assert_eq!(fs::metadata(src_path).unwrap().mode() & 0o777, 0o600);
        let src_text = fs::read_to_string(src_path).unwrap();
        assert!(src_text.contains("Registry-Source-Profile: proposal-reviewer\n"));
        let decode_aud = |line: &str, prefix: &str| {
            let token = line.strip_prefix(prefix).unwrap().trim();
            let payload_b64 = token.split('.').nth(1).unwrap();
            let payload: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).unwrap()).unwrap();
            payload["aud"].clone()
        };
        let cw_auth = cw_text
            .lines()
            .find(|l| l.starts_with("Authorization: Bearer "))
            .unwrap();
        let src_auth = src_text
            .lines()
            .find(|l| l.starts_with("Registry-Source-Authorization: Bearer "))
            .unwrap();
        assert_eq!(
            decode_aud(cw_auth, "Authorization: Bearer "),
            json!("urn:dev:casework")
        );
        assert_eq!(
            decode_aud(src_auth, "Registry-Source-Authorization: Bearer "),
            json!("urn:dev:breg")
        );
    }

    #[test]
    fn an_export_whose_build_directory_stays_still_reports_its_digest() {
        let exported = || preview_export::Exported {
            digest: "d".repeat(64),
            declaration_digest: "c".repeat(64),
            files: vec!["manifest.json".to_owned()],
        };
        let root = Path::new("/state/preview-export-run");
        let clean = export_report("/out/bundle", exported(), root, Ok(()));
        assert_eq!(clean["bundleDigest"], "d".repeat(64));
        assert_eq!(clean["output"], "/out/bundle");
        assert!(clean.get("warning").is_none());
        let kept = export_report(
            "/out/bundle",
            exported(),
            root,
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        );
        assert_eq!(kept["bundleDigest"], "d".repeat(64));
        assert_eq!(kept["status"], "exported");
        assert!(kept["warning"]
            .as_str()
            .unwrap()
            .contains("/state/preview-export-run"));
        let mut human = Vec::new();
        emit(&mut human, &kept, false).unwrap();
        let human = String::from_utf8(human).unwrap();
        assert!(human.contains(&"d".repeat(64)), "{human}");
        assert!(human.contains("warning:"), "{human}");
    }

    #[test]
    fn service_readiness_includes_the_entire_run() {
        let mut report = json!({"status":"ready","products":{},"scenarios":[]});
        assert!(!service_ready(&report));
        report["flows"] = json!({"filing":{}});
        assert!(service_ready(&report));
        report["unstartedFlows"] = json!([{"project":"intake"}]);
        assert!(!service_ready(&report));
        report["unstartedFlows"] = json!([]);
        report["scenarios"] = json!([{"result":"failed"}]);
        assert!(!service_ready(&report));
        report["scenarios"] = json!([]);
        report["askOnStart"] = json!({"ok":false});
        assert!(!service_ready(&report));
    }

    #[test]
    fn a_run_report_names_each_flow_it_does_not_start() {
        let mut report = simple_report("0123456789abcdef0123456789abcdef", "ready");
        report["serviceReady"] = json!(false);
        report["unstartedFlows"] = json!([UnstartedFlow {
            project: "permits".parse().unwrap(),
            check: registry_platform_config::service_projects::FlowCheck::Passed,
            message: "Flow project permits is checked, not started.".to_owned(),
        }]);
        let mut human = Vec::new();
        emit(&mut human, &report, false).unwrap();
        assert_eq!(
            String::from_utf8(human).unwrap(),
            "Run 0123456789abcdef0123456789abcdef supervisor ready, service incomplete\n  Flow project permits is checked, not started.\n"
        );
        assert_eq!(report["unstartedFlows"][0]["check"], "passed");
    }

    #[test]
    fn export_preview_refuses_a_non_utf8_output_before_reading_the_project() {
        use std::os::unix::ffi::OsStrExt;

        let scratch = tempfile::tempdir().unwrap();
        let output = scratch
            .path()
            .join(std::ffi::OsStr::from_bytes(b"bundle-\xff"));
        let error = export_preview(&scratch.path().join("missing-project"), &output).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the preview bundle output path must be UTF-8"
        );
        assert!(!output.exists());
    }

    /// The output is refused before the plan is read or any tool runs. The
    /// service preview end-to-end test covers a project without a preview,
    /// which needs the BReg tool to load its plan.
    #[test]
    fn export_preview_refuses_an_existing_output_before_reading_the_project() {
        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("bundle");
        fs::create_dir(&output).unwrap();
        let refused = format!(
            "{:#}",
            export_preview(&scratch.path().join("missing-project"), &output).unwrap_err()
        );
        assert!(refused.contains("already exists"), "{refused}");
        assert_eq!(fs::read_dir(&output).unwrap().count(), 0);
    }
}
