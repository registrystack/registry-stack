// SPDX-License-Identifier: Apache-2.0

//! `documentsctl`, the Document Store adopter and local operator tooling.
//!
//! - `init` writes the maintained starter project into a new directory.
//! - `check` reads a project's `documents.yaml`, a runtime configuration,
//!   or both, exactly as the runtime's reader does, offline: no secret is
//!   resolved and no database is reached.
//! - `package` builds the deployable package from a checked project.
//! - `plan`, `apply`, and `status` read and change the database's package
//!   activation ledger through the runtime configuration. Only `apply`
//!   writes, over the migration credential.
//! - `verification list` and `verification replay` read the dead-lettered
//!   content verification jobs and return one to pending under a new
//!   generation.
//! - `erasure status` reports the erasure setting and how many versions
//!   wait for erasure; `erasure list` and `erasure replay` do for the
//!   dead-lettered erasure jobs what the verification commands do for
//!   theirs.
//! - With `--url` and `--token-file` in place of `--runtime-config`, the
//!   `verification` and `erasure` commands call a running Document Store's
//!   operator routes instead of its database, as the operator the token
//!   names: `list`, `show`, `replay`, and `discard`. `hook list`, `show`,
//!   `replay`, and `discard` do the same for hook deliveries, over HTTP
//!   only. A replay or discard names the generation it read and a reason,
//!   under an idempotency key the operator gives or the command generates
//!   and reports.
//!
//! Exit codes: 0 when the command succeeds, 1 when the input or the
//! database state is refused, 2 for a usage error, and 3 when a file,
//! secret, database, or audit destination was unavailable or the report
//! could not be written.
//!
//! With `--format json` every report opens with `ok`, `command`, and
//! `status`, in that order, then names its format with `apiVersion` and
//! `kind`, followed by the binary's displayed `version` and a `diagnostics`
//! array (empty when there are no diagnostics). `status` is `complete` for a
//! success and `domain-refusal`, `usage-error`, or `operational-failure` by
//! exit class for a failure, whose `diagnostics` each name a
//! `suggestedAction`.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{ArgGroup, Args, CommandFactory, Parser, Subcommand, ValueEnum};
use registry_documents::config::check_runtime_file_with_posture;
use registry_documents::package::{load_package, package_limits, PACKAGE_COMMAND};
use registry_documents::replay::OperatorReason;
use registry_documents::runtime::RuntimeError;
use registry_documents::verification::MAXIMUM_DEAD_LETTER_LISTING;
use registry_documents_core::{
    DocumentsProject, OperatorReasonCode, OperatorReference, WorkState, DOCUMENTS_PROJECT_KIND,
    DOCUMENTS_RUNTIME_KIND, MAXIMUM_PAGE_SIZE, PROJECT_FILE,
};
use registry_platform_config::{declared_with_production_alias, DeclaredPosture};
use registry_platform_config::{plan_package, write_package, PackageErrorKind};
use registry_platform_yaml::{Diagnostic, Report, Source};
use serde_json::{json, Value};
use uuid::Uuid;

mod identity_facts;
mod operate;
mod provision;
mod remote;
mod report;
mod starter;

use report::{DOMAIN_REFUSAL_EXIT, OPERATIONAL_FAILURE_EXIT, USAGE_EXIT};

/// The largest `documents.yaml` file `check` and `package` read.
const MAXIMUM_PROJECT_BYTES: u64 = 1024 * 1024;

/// How many dead letters `verification list` and `erasure list` report
/// when `--limit` is not given.
const DEFAULT_DEAD_LETTER_LISTING: u16 = 50;

/// The next step for a command line clap refused.
const USAGE_ACTION: &str =
    "Run documentsctl --help, or the command with --help, and retry with the documented arguments.";

#[derive(Debug, Parser)]
#[command(
    name = "documentsctl",
    version = registry_platform_buildinfo::DISPLAY_VERSION,
    about = "Registry Stack Document Store adopter and local operator tooling"
)]
struct Cli {
    /// Emit the selected command's report in this format.
    #[arg(long, value_enum, global = true, default_value_t)]
    format: OutputFormat,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    #[command(name = registry_rstack_dev::COMMAND, hide = true)]
    RstackDev(registry_rstack_dev::Args),
    /// Write the starter project into a new directory.
    Init(InitArgs),
    /// Check a project, a runtime configuration, or both, offline.
    Check(CheckArgs),
    /// Build the deployable package from a checked project.
    Package(PackageArgs),
    /// Generate bounded contracts for another tool from a checked project.
    #[command(subcommand)]
    Generate(GenerateCommand),
    /// Report what apply would change in the database, writing nothing.
    Plan(ActivationArgs),
    /// Create the roles and the database the runtime file names, or print the SQL.
    Provision(registry_platform_provision::ProvisionArgs),
    /// Apply the schema and record the configured package as active.
    Apply(ApplyArgs),
    /// Report the active package and the activation history.
    Status(ActivationArgs),
    /// Inspect, replay, and discard content verification jobs.
    #[command(subcommand)]
    Verification(VerificationCommand),
    /// Report erasure, and inspect and replay erasure jobs.
    #[command(subcommand)]
    Erasure(ErasureCommand),
    /// Inspect, replay, and discard hook deliveries over HTTP.
    #[command(subcommand)]
    Hook(HookCommand),
}

#[derive(Debug, Subcommand)]
enum GenerateCommand {
    /// Write the identity facts this runtime states about one issuer.
    IdentityFacts(GenerateIdentityFactsArgs),
}

#[derive(Debug, Args)]
struct GenerateIdentityFactsArgs {
    /// A project directory holding documents.yaml. Omit it to read the package the runtime names.
    #[arg(value_name = "PROJECT")]
    project: Option<PathBuf>,
    /// Runtime configuration file: its authentication.oidc block and the
    /// access profiles in the project or package state the facts.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,
    /// New YAML file to create. Existing files are never overwritten.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
    /// The id under authentication.oidc.issuers to describe. Required when
    /// the runtime declares more than one issuer.
    #[arg(long, value_name = "ISSUER_ID")]
    issuer: Option<String>,
    #[arg(
        long,
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
}

#[derive(Debug, Subcommand)]
enum VerificationCommand {
    /// List the oldest dead-lettered content verification jobs, or over
    /// HTTP one page of the jobs in any state.
    List(ListArgs),
    /// Read one content verification job over HTTP.
    Show(ShowArgs),
    /// Return one dead-lettered content verification job to pending.
    Replay(ReplayArgs),
    /// End one dead-lettered content verification job for good, over HTTP.
    ///
    /// Irreversible: the job becomes expired and its version is never
    /// verified or released; its custodian may still remove the document.
    Discard(DiscardArgs),
}

#[derive(Debug, Subcommand)]
enum ErasureCommand {
    /// Report the erasure setting and how many versions wait for erasure.
    Status(ActivationArgs),
    /// List the oldest dead-lettered erasure jobs, or over HTTP one page of
    /// the jobs in any state.
    List(ListArgs),
    /// Read one erasure job over HTTP.
    Show(ShowArgs),
    /// Return one dead-lettered erasure job to pending.
    Replay(ReplayArgs),
    /// Ask to end one erasure job, over HTTP.
    ///
    /// Always refused: an owed erasure is never abandoned. Replay the job
    /// once its storage answers, or pause erasure while it does not.
    Discard(DiscardArgs),
}

#[derive(Debug, Subcommand)]
enum HookCommand {
    /// List one page of hook deliveries over HTTP.
    List(HookListArgs),
    /// Read one hook delivery over HTTP.
    Show(HookShowArgs),
    /// Return one dead-lettered hook delivery to pending, over HTTP.
    Replay(HookActionArgs),
    /// End one dead-lettered hook delivery for good, over HTTP.
    ///
    /// Irreversible: the delivery becomes expired, is never sent again, and
    /// its payload is erased; its attempt count is kept.
    Discard(HookActionArgs),
}

/// The kind of dead-lettered job a list or replay command reaches.
#[derive(Clone, Copy, Debug)]
enum Job {
    Verification,
    Erasure,
}

impl Job {
    /// The member a refusal about this job names.
    fn path(self) -> &'static str {
        match self {
            Self::Verification => "verification",
            Self::Erasure => "erasure",
        }
    }
}

#[derive(Debug, Args)]
struct InitArgs {
    /// The directory to create. It must not exist.
    #[arg(value_name = "DIRECTORY")]
    directory: PathBuf,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("input")
        .args(["project", "runtime_config"])
        .required(true)
        .multiple(true)
))]
struct CheckArgs {
    /// The project directory holding documents.yaml.
    #[arg(value_name = "PROJECT")]
    project: Option<PathBuf>,

    /// Runtime configuration file.
    #[arg(long, value_name = "FILE")]
    runtime_config: Option<PathBuf>,
    #[arg(
        long,
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    #[arg(long)]
    /// Check under the production posture.
    production: bool,

    /// Substitute `${VAR}` references in the runtime configuration from the
    /// environment instead of checking them as stand-ins.
    #[arg(long, requires = "runtime_config")]
    environment: bool,

    /// Refuse the check when it finds a warning.
    /// Development posture listings do not count.
    #[arg(long)]
    deny_warnings: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("package_output")
        .args(["output", "dry_run"])
        .required(true)
        .multiple(false)
))]
struct PackageArgs {
    /// The project directory holding documents.yaml.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,
    /// New directory to create for the package. Required unless --dry-run.
    #[arg(long, value_name = "DIRECTORY")]
    output: Option<PathBuf>,
    /// Optional source revision recorded in the package envelope.
    #[arg(long, value_name = "REVISION")]
    revision: Option<String>,
    /// Validate and report the digest without writing the package.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
struct ActivationArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "FILE")]
    runtime_config: PathBuf,
    #[arg(
        long,
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
}

#[derive(Debug, Args)]
struct ApplyArgs {
    #[command(flatten)]
    activation: ActivationArgs,
    /// Change or ticket reference; stored only as an activation-scoped keyed hash.
    #[arg(long, value_name = "TEXT")]
    operator_reference: Option<String>,
    /// Backup or snapshot reference recorded with this activation. Repeatable.
    #[arg(long = "backup", value_name = "REF")]
    backups: Vec<String>,
}

/// Where a job command reaches: the database through the runtime
/// configuration, or a running Document Store's operator routes over HTTP.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("target")
        .args(["runtime_config", "url"])
        .required(true)
))]
struct TargetArgs {
    /// Runtime configuration file: reach the database directly.
    #[arg(long, value_name = "FILE")]
    runtime_config: Option<PathBuf>,
    #[command(flatten)]
    service: ServiceArgs,
    #[arg(
        long,
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
}

/// The running service a job command calls in place of the database.
#[derive(Debug, Args)]
struct ServiceArgs {
    /// Document Store base URL, deployment prefix included: call its
    /// operator routes instead of reaching the database.
    #[arg(long, value_name = "URL")]
    url: Option<String>,
    /// File holding the operator's access token, with --url. Never printed.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with = "runtime_config",
        required_unless_present = "runtime_config"
    )]
    token_file: Option<PathBuf>,
    /// PEM certificate authority bundle for a service behind a private
    /// authority, with --url.
    #[arg(long, value_name = "FILE", conflicts_with = "runtime_config")]
    ca_file: Option<PathBuf>,
}

/// The running service an HTTP-only command calls.
#[derive(Debug, Args)]
struct ConnectionArgs {
    /// Document Store base URL, deployment prefix included.
    #[arg(long, value_name = "URL")]
    url: String,
    /// File holding the operator's access token. Never printed.
    #[arg(long, value_name = "FILE")]
    token_file: PathBuf,
    /// PEM certificate authority bundle for a service behind a private
    /// authority.
    #[arg(long, value_name = "FILE")]
    ca_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
}

impl ConnectionArgs {
    fn connection(&self) -> remote::Connection<'_> {
        remote::Connection {
            url: &self.url,
            token_file: &self.token_file,
            ca_file: self.ca_file.as_deref(),
        }
    }
}

/// The mode a job command runs in: exactly one, which clap enforces.
enum Target<'a> {
    Database(&'a Path),
    Service(remote::Connection<'a>),
}

impl TargetArgs {
    fn target(&self) -> Target<'_> {
        match (&self.runtime_config, &self.service.url) {
            (Some(path), _) => Target::Database(path),
            (None, Some(url)) => Target::Service(remote::Connection {
                url,
                token_file: self
                    .service
                    .token_file
                    .as_deref()
                    .expect("clap requires --token-file with --url"),
                ca_file: self.service.ca_file.as_deref(),
            }),
            (None, None) => unreachable!("clap requires --runtime-config or --url"),
        }
    }
}

#[derive(Debug, Args)]
struct ListArgs {
    #[command(flatten)]
    target: TargetArgs,
    /// The most items to report, oldest first: up to 500 dead letters from
    /// the database, or a page of up to 100 over HTTP.
    #[arg(
        long,
        value_name = "COUNT",
        default_value_t = DEFAULT_DEAD_LETTER_LISTING,
        value_parser = clap::value_parser!(u16).range(1..=i64::from(MAXIMUM_DEAD_LETTER_LISTING)),
    )]
    limit: u16,
    /// Only jobs in this state, with --url. The database mode lists
    /// dead-lettered jobs alone.
    #[arg(long, value_name = "STATE", conflicts_with = "runtime_config", value_parser = remote::work_state)]
    state: Option<WorkState>,
    /// The page after the one that reported this cursor, with --url.
    #[arg(long, value_name = "CURSOR", conflicts_with = "runtime_config")]
    cursor: Option<String>,
}

#[derive(Debug, Args)]
struct ReplayArgs {
    #[command(flatten)]
    target: TargetArgs,
    /// The document version whose job is replayed.
    #[arg(long, value_name = "UUID")]
    version_id: Uuid,
    /// The generation the list command reported for the job.
    #[arg(
        long,
        value_name = "GENERATION",
        value_parser = clap::value_parser!(i64).range(1..),
    )]
    expected_generation: i64,
    #[command(flatten)]
    reason: ReasonArgs,
    /// The action's idempotency key, with --url. Omitted, one is generated
    /// and reported: to retry a command whose outcome is unknown, rerun it
    /// with that key, which never acts twice.
    #[arg(long, value_name = "KEY", conflicts_with = "runtime_config", value_parser = remote::idempotency_key)]
    idempotency_key: Option<String>,
}

/// Why the operator acts. The journal records both in clear, so neither is
/// a free-text field.
#[derive(Debug, Args)]
struct ReasonArgs {
    /// Why the operator acts, from the closed list of reason codes.
    #[arg(long, value_name = "CODE", value_parser = remote::ReasonCodes)]
    reason_code: OperatorReasonCode,
    /// The identifier of the operator's change or incident record in an
    /// external tracker, such as OPS-1042: 1 to 64 ASCII letters, digits,
    /// and . _ : / # -, starting with a letter or a digit. Required with
    /// --reason-code incident and --reason-code other.
    #[arg(
        long,
        value_name = "REFERENCE",
        required_if_eq_any([("reason_code", "incident"), ("reason_code", "other")]),
        value_parser = remote::operator_reference
    )]
    operator_reference: Option<OperatorReference>,
}

impl ReasonArgs {
    fn reason(&self) -> OperatorReason {
        OperatorReason {
            reason_code: self.reason_code,
            operator_reference: self.operator_reference.clone(),
        }
    }
}

/// What a replay or discard over HTTP sends.
#[derive(Debug, Args)]
struct ActionArgs {
    /// The generation the list or show command reported for the item.
    #[arg(
        long,
        value_name = "GENERATION",
        value_parser = clap::value_parser!(u64).range(1..),
    )]
    expected_generation: u64,
    #[command(flatten)]
    reason: ReasonArgs,
    /// The action's idempotency key. Omitted, one is generated and
    /// reported: to retry a command whose outcome is unknown, rerun it with
    /// that key, which never acts twice.
    #[arg(long, value_name = "KEY", value_parser = remote::idempotency_key)]
    idempotency_key: Option<String>,
}

impl ActionArgs {
    fn request(&self) -> remote::ActionRequest {
        remote::ActionRequest {
            expected_generation: self.expected_generation,
            reason_code: self.reason.reason_code,
            operator_reference: self.reason.operator_reference.clone(),
            idempotency_key: self.idempotency_key.clone(),
        }
    }
}

#[derive(Debug, Args)]
struct ShowArgs {
    #[command(flatten)]
    connection: ConnectionArgs,
    /// The document version whose job is read.
    #[arg(long, value_name = "UUID")]
    version_id: Uuid,
}

#[derive(Debug, Args)]
struct DiscardArgs {
    #[command(flatten)]
    connection: ConnectionArgs,
    /// The document version whose job is discarded.
    #[arg(long, value_name = "UUID")]
    version_id: Uuid,
    #[command(flatten)]
    action: ActionArgs,
}

/// One hook delivery: the event and the hook it was captured for.
#[derive(Debug, Args)]
struct DeliveryArgs {
    /// The event id the delivery list reports.
    #[arg(long, value_name = "UUID")]
    event_id: Uuid,
    /// The delivery id the delivery list reports: a hook id.
    #[arg(long, value_name = "HOOK_ID", value_parser = remote::delivery_id)]
    delivery_id: String,
}

impl DeliveryArgs {
    fn item(&self) -> remote::Item {
        remote::Item::Delivery {
            event_id: self.event_id,
            delivery_id: self.delivery_id.clone(),
        }
    }
}

#[derive(Debug, Args)]
struct HookListArgs {
    #[command(flatten)]
    connection: ConnectionArgs,
    /// The most deliveries to report, in capture order.
    #[arg(
        long,
        value_name = "COUNT",
        default_value_t = DEFAULT_DEAD_LETTER_LISTING,
        value_parser = clap::value_parser!(u16).range(1..=i64::from(MAXIMUM_PAGE_SIZE)),
    )]
    limit: u16,
    /// Only deliveries in this state.
    #[arg(long, value_name = "STATE", value_parser = remote::work_state)]
    state: Option<WorkState>,
    /// The page after the one that reported this cursor.
    #[arg(long, value_name = "CURSOR")]
    cursor: Option<String>,
}

#[derive(Debug, Args)]
struct HookShowArgs {
    #[command(flatten)]
    connection: ConnectionArgs,
    #[command(flatten)]
    delivery: DeliveryArgs,
}

#[derive(Debug, Args)]
struct HookActionArgs {
    #[command(flatten)]
    connection: ConnectionArgs,
    #[command(flatten)]
    delivery: DeliveryArgs,
    #[command(flatten)]
    action: ActionArgs,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum OutputFormat {
    #[default]
    Human,
    Json,
}

/// The clap command tree, for the generated CLI reference.
#[must_use]
pub fn command() -> clap::Command {
    Cli::command()
}

pub fn main_entry() -> ExitCode {
    main_entry_from(
        std::env::args_os(),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}

/// One command's result: the report, its exit code, and how a person reads
/// it.
struct Outcome {
    report: Value,
    exit: u8,
    view: View,
}

#[derive(Clone, Copy)]
enum View {
    Check,
    /// A refusal whose diagnostics carry their positions, printed as the
    /// shared human report.
    Diagnostics,
    Init,
    Package,
    GenerateIdentityFacts,
    Activation,
    DeadLetters(Job),
    Replayed,
    Erasure,
    /// One page of operator work read over HTTP.
    WorkList(remote::Work),
    /// One item of operator work read over HTTP.
    WorkItem(remote::Work),
    /// An item as a replay or discard over HTTP left it.
    Acted(remote::Action),
}

impl Outcome {
    fn new(report: Value, view: View) -> Self {
        Self {
            report,
            exit: 0,
            view,
        }
    }

    /// A refusal carrying one diagnostic about something other than a
    /// position in a file the command read.
    fn refused(exit: u8, code: &str, path: &str, message: String) -> Self {
        let (artifact, action) = guidance(code, exit);
        Self {
            report: json!({
                "diagnostics": [{
                    "severity": "error",
                    "code": code,
                    "artifact": artifact,
                    "path": path,
                    "message": message,
                    "suggestedAction": action,
                }]
            }),
            exit,
            view: View::Check,
        }
    }

    /// A refusal reporting every diagnostic in `report`. A diagnostic that
    /// names no artifact is about the runtime configuration.
    fn diagnosed(exit: u8, report: &Report) -> Self {
        let mut diagnostics = report.to_json_value();
        for diagnostic in diagnostics.as_array_mut().into_iter().flatten() {
            if diagnostic.get("artifact").is_none() {
                diagnostic["artifact"] = json!(DOCUMENTS_RUNTIME_KIND);
            }
        }
        let mut refused = json!({"diagnostics": diagnostics});
        if let Some(files) = report.files_checked() {
            refused["filesChecked"] = json!(files);
        }
        Self {
            report: refused,
            exit,
            view: View::Diagnostics,
        }
    }
}

/// The artifact a refusal is about and the next step it suggests, by its
/// code, and by its exit class for a code without its own.
fn guidance(code: &str, exit: u8) -> (&'static str, &'static str) {
    match code {
        "usage.invalid" => ("command-arguments", USAGE_ACTION),
        "config.unresolvable" => (
            "command-arguments",
            "Name a runtime configuration path that resolves from the working directory, then retry.",
        ),
        "output.exists" => (
            "filesystem",
            "Name an --output file that does not exist yet, then rerun the command.",
        ),
        "output.failed" => (
            "filesystem",
            "Make the --output parent directory writable, then rerun the command.",
        ),
        identity_facts::ISSUER_REQUIRED_CODE | identity_facts::UNKNOWN_ISSUER_CODE => (
            "command-arguments",
            "Pass --issuer with the id of one entry under authentication.oidc.issuers.",
        ),
        "identity.facts.unstatable" => (
            "documents-project",
            "Correct the access profile or the issuer setting the message names, then rerun the command.",
        ),
        "init.exists" => (
            "filesystem",
            "Name a directory that does not exist yet, then rerun documentsctl init.",
        ),
        "init.write-failed" => (
            "filesystem",
            "Make the parent directory writable, then rerun documentsctl init.",
        ),
        "package.refused" if exit == OPERATIONAL_FAILURE_EXIT => (
            "package-output",
            "Make the --output parent directory writable, then rerun documentsctl package.",
        ),
        "package.refused" => (
            "package-output",
            "Correct the --output directory or --revision as the message names, then rerun documentsctl package.",
        ),
        "config.refused" if exit == OPERATIONAL_FAILURE_EXIT => (
            "runtime-configuration",
            "Restore the file or secret the message names, then retry.",
        ),
        "config.refused" => (
            "runtime-configuration",
            "Correct the member the path names, then rerun documentsctl check.",
        ),
        "documents.package.digest-mismatch"
        | "documents.package.invalid"
        | "documents.package.unexpected-contents"
        | "documents.package.file-changed"
        | "documents.package.project-refused"
        | "documents.package.policy-above-ceiling" => (
            "documents-package",
            "Rebuild the package with documentsctl package, deploy it at package.root, and pin its digest in package.expectedDigest.",
        ),
        "runtime.unavailable" => (
            "runtime-dependency",
            "Retry the command; if it fails again, report the message.",
        ),
        "package.outcome-unknown" => (
            "database",
            "Run documentsctl status to see which activation the ledger records before applying again.",
        ),
        "audit.unconfirmed" => (
            "audit",
            "The change stands, so do not repeat it; restore the audit destination and confirm with documentsctl status, documentsctl verification list, or documentsctl erasure list.",
        ),
        "documents.verification.outcome-unknown" => (
            "verification-job",
            "Run documentsctl verification list to see whether the job is still dead-lettered before replaying it again.",
        ),
        "audit.unavailable" => (
            "audit",
            "Restore the audit destination or its key, then retry; nothing was changed.",
        ),
        "documentsctl.activation.not-activated"
        | "documentsctl.activation.package-not-active"
        | "documentsctl.activation.grants-stale" => (
            "database-activation",
            "Run documentsctl plan with the runtime configuration, then apply with the migration credential.",
        ),
        "documentsctl.activation.database-id-mismatch" => (
            "database-activation",
            "Use the database belonging to this deployment, or restore the configured deployment identity.",
        ),
        "documentsctl.activation.policy-undeclared" => (
            "database-activation",
            "Declare the policy again under this id. Remove it only when its documents are erased.",
        ),
        "documentsctl.activation.role-mode-weakened" => (
            "database-activation",
            "Restore the split-role ownership and grants, then rerun documentsctl plan.",
        ),
        "documentsctl.activation.ledger-unreadable" => (
            "database-activation",
            "Restore the runtime role's grants: run documentsctl apply with the migration credential, which grants usage on the schema and read access to the activation ledger, then retry.",
        ),
        "documentsctl.activation.schema-unresolved" => (
            "database-activation",
            "Grant the credential's role usage on the schema the package was applied in, or correct its search_path, then retry.",
        ),
        "documentsctl.activation.schema-newer" => (
            "database-activation",
            "Use the Document Store release that owns the recorded schema version.",
        ),
        "documentsctl.activation.schema-invalid" => (
            "database-activation",
            "Restore a database whose migration history is an ordered prefix of this Document Store release.",
        ),
        "documentsctl.activation.invalid-reference" => (
            "command-arguments",
            "Correct the operator or backup reference bounds, then retry.",
        ),
        "database.unavailable" => (
            "database",
            "Restore the database or the credential the message names, then retry.",
        ),
        "documents.verification.not-found" => (
            "verification-job",
            "Find the version id with documentsctl verification list.",
        ),
        "documents.verification.not-dead-lettered" | "documents.verification.changed" => (
            "verification-job",
            "Run documentsctl verification list and replay only a job it reports.",
        ),
        "documents.verification.stale-generation" => (
            "verification-job",
            "Run documentsctl verification list and pass the generation it reports as --expected-generation.",
        ),
        "documents.verification.removal-requested" => (
            "verification-job",
            "Leave the job: content whose removal was requested is never verified again. See its erasure with documentsctl erasure status.",
        ),
        "documents.erasure.not-found" => (
            "erasure-job",
            "Find the version id with documentsctl erasure list.",
        ),
        "documents.erasure.not-dead-lettered" | "documents.erasure.changed" => (
            "erasure-job",
            "Run documentsctl erasure list and replay only a job it reports.",
        ),
        "documents.erasure.stale-generation" => (
            "erasure-job",
            "Run documentsctl erasure list and pass the generation it reports as --expected-generation.",
        ),
        "documents.erasure.outcome-unknown" => (
            "erasure-job",
            "Run documentsctl erasure list to see whether the job is still dead-lettered before replaying it again.",
        ),
        "operator.generation-mismatch" => (
            "operator-item",
            "Read the item with its show command, then rerun with its current generation as --expected-generation if it still needs the action.",
        ),
        "operator.not-dead-lettered" => (
            "operator-item",
            "Read the item with its show command: only a dead-lettered item can be replayed or discarded.",
        ),
        "operator.not-recoverable" => (
            "operator-item",
            "Leave the item: its document's removal was requested, its erasure has begun, or its hook delivery no longer holds its payload.",
        ),
        "operator.erasure-discard-refused" => (
            "erasure-job",
            "Replay the erasure job once its storage answers, or set cleanup.erasure to paused while it does not.",
        ),
        "profile.not-authorized" => (
            "access-profile",
            "Use a token whose access profile the item's policy lists in recoveryProfiles.",
        ),
        "authentication.refused" => (
            "access-token",
            "Write a current access token for an operator profile into the --token-file file, then retry.",
        ),
        "service.unavailable" => (
            "service",
            "Retry the command once the Document Store is ready; a replay or discard keeps its --idempotency-key.",
        ),
        "documentsctl.service.unreachable" => (
            "service",
            "Check that --url reaches the Document Store, then retry; a replay or discard keeps its --idempotency-key.",
        ),
        "documentsctl.service.protocol" => (
            "service",
            "Check that --url names the Document Store itself, not a proxy that changes its answers, then retry.",
        ),
        "documentsctl.service.development-peer" => (
            "service",
            "Pass --posture development to operate a development service, or name the production service in --url.",
        ),
        "documentsctl.connection.invalid" => (
            "command-arguments",
            "Pass the service's base URL, deployment prefix included, without credentials, query, or fragment, and a usable --ca-file.",
        ),
        "documentsctl.token.unreadable" => (
            "access-token",
            "Name a readable regular file holding the access token in --token-file.",
        ),
        "documentsctl.token.invalid" => (
            "access-token",
            "Write one access token, visible ASCII on one line, into the --token-file file.",
        ),
        "documentsctl.ca.unreadable" => (
            "certificate-authority",
            "Name a readable PEM bundle of at most 1 MiB in --ca-file.",
        ),
        _ if exit == OPERATIONAL_FAILURE_EXIT => (
            "runtime-dependency",
            "Restore the file, secret, database, or service the message names, then retry.",
        ),
        _ => (
            "documents-project",
            "Correct the input the message names, then retry.",
        ),
    }
}

fn main_entry_from<I, T>(
    args: I,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let args = args.into_iter().map(Into::into).collect::<Vec<_>>();
    let machine_mode = args
        .windows(2)
        .any(|pair| pair[0] == OsStr::new("--format") && pair[1] == OsStr::new("json"))
        || args.iter().any(|arg| arg == OsStr::new("--format=json"));
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            return match write!(stdout, "{error}") {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(OPERATIONAL_FAILURE_EXIT),
            };
        }
        Err(error) => {
            let message = registry_cli_report::usage_message(&error, &command(), &args);
            if machine_mode {
                let outcome = Outcome::refused(USAGE_EXIT, "usage.invalid", "arguments", message);
                return finish(&outcome, "usage", OutputFormat::Json, stdout, stderr);
            }
            // The exit code carries the refusal even when this line cannot
            // be written.
            let _ = writeln!(stderr, "error: {message}\n  next: {USAGE_ACTION}");
            return ExitCode::from(USAGE_EXIT);
        }
    };
    if let Command::RstackDev(args) = cli.command {
        return registry_rstack_dev::run(args, stdout, stderr);
    }
    let command = command_path(&cli.command);
    let (posture_flag, production) = match &cli.command {
        Command::Check(args) => (args.posture.as_deref(), args.production),
        Command::Provision(args) => (args.posture.as_deref(), false),
        Command::Plan(args)
        | Command::Status(args)
        | Command::Erasure(ErasureCommand::Status(args)) => (args.posture.as_deref(), false),
        Command::Apply(args) => (args.activation.posture.as_deref(), false),
        Command::Verification(VerificationCommand::List(args))
        | Command::Erasure(ErasureCommand::List(args)) => (args.target.posture.as_deref(), false),
        Command::Verification(VerificationCommand::Replay(args))
        | Command::Erasure(ErasureCommand::Replay(args)) => (args.target.posture.as_deref(), false),
        Command::Verification(VerificationCommand::Show(args))
        | Command::Erasure(ErasureCommand::Show(args)) => {
            (args.connection.posture.as_deref(), false)
        }
        Command::Verification(VerificationCommand::Discard(args))
        | Command::Erasure(ErasureCommand::Discard(args)) => {
            (args.connection.posture.as_deref(), false)
        }
        Command::Hook(HookCommand::List(args)) => (args.connection.posture.as_deref(), false),
        Command::Hook(HookCommand::Show(args)) => (args.connection.posture.as_deref(), false),
        Command::Hook(HookCommand::Replay(args) | HookCommand::Discard(args)) => {
            (args.connection.posture.as_deref(), false)
        }
        Command::Generate(GenerateCommand::IdentityFacts(args)) => (args.posture.as_deref(), false),
        Command::Init(_) | Command::Package(_) => (None, false),
        Command::RstackDev(_) => unreachable!("development runner handles its own output"),
    };
    let mut refusal = |code, message, action| {
        let mut outcome = Outcome::refused(USAGE_EXIT, code, "arguments", message);
        outcome.report["diagnostics"][0]["suggestedAction"] = json!(action);
        finish(&outcome, command, cli.format, stdout, stderr)
    };
    if production && posture_flag == Some("development") {
        return refusal(
            "platform.posture.conflict",
            "--production and --posture development contradict each other".to_owned(),
            "Use one of them.",
        );
    }
    let declared = match declared_with_production_alias(posture_flag, production) {
        Ok(declared) => declared,
        Err(error) => {
            return refusal(
                error.code(),
                error.message().to_owned(),
                error.suggested_action(),
            )
        }
    };
    let mut outcome = match &cli.command {
        Command::RstackDev(_) => unreachable!("development runner handles its own output"),
        Command::Provision(args) => return provision(args, cli.format, declared),
        Command::Init(args) => init(&args.directory),
        Command::Check(args) => check(args, declared),
        Command::Package(args) => package(args),
        Command::Generate(GenerateCommand::IdentityFacts(args)) => {
            generate_identity_facts(args, declared)
        }
        Command::Plan(args) => operate::plan(&args.runtime_config, declared),
        Command::Apply(args) => operate::apply(
            &args.activation.runtime_config,
            declared,
            args.operator_reference.as_deref(),
            &args.backups,
        ),
        Command::Status(args) => operate::status(&args.runtime_config, declared),
        Command::Verification(VerificationCommand::List(args)) => {
            list(Job::Verification, args, declared)
        }
        Command::Verification(VerificationCommand::Show(args)) => remote::show(
            remote::Work::Verification,
            &args.connection.connection(),
            declared,
            &remote::Item::Version(args.version_id),
        ),
        Command::Verification(VerificationCommand::Replay(args)) => {
            replay(Job::Verification, args, declared)
        }
        Command::Verification(VerificationCommand::Discard(args)) => {
            discard(remote::Work::Verification, args, declared)
        }
        Command::Erasure(ErasureCommand::Status(args)) => {
            operate::erasure_status(&args.runtime_config, declared)
        }
        Command::Erasure(ErasureCommand::List(args)) => list(Job::Erasure, args, declared),
        Command::Erasure(ErasureCommand::Show(args)) => remote::show(
            remote::Work::Erasure,
            &args.connection.connection(),
            declared,
            &remote::Item::Version(args.version_id),
        ),
        Command::Erasure(ErasureCommand::Replay(args)) => replay(Job::Erasure, args, declared),
        Command::Erasure(ErasureCommand::Discard(args)) => {
            discard(remote::Work::Erasure, args, declared)
        }
        Command::Hook(HookCommand::List(args)) => remote::list(
            remote::Work::Hook,
            &args.connection.connection(),
            declared,
            args.limit,
            args.state,
            args.cursor.clone(),
        ),
        Command::Hook(HookCommand::Show(args)) => remote::show(
            remote::Work::Hook,
            &args.connection.connection(),
            declared,
            &args.delivery.item(),
        ),
        Command::Hook(HookCommand::Replay(args)) => remote::act(
            remote::Work::Hook,
            &args.connection.connection(),
            declared,
            &args.delivery.item(),
            remote::Action::Replay,
            args.action.request(),
        ),
        Command::Hook(HookCommand::Discard(args)) => remote::act(
            remote::Work::Hook,
            &args.connection.connection(),
            declared,
            &args.delivery.item(),
            remote::Action::Discard,
            args.action.request(),
        ),
    };
    outcome.report["posture"] = json!({
        "value": declared.posture.as_str(),
        "source": declared.source.as_str(),
    });
    finish(&outcome, command, cli.format, stdout, stderr)
}

impl From<Job> for remote::Work {
    fn from(job: Job) -> Self {
        match job {
            Job::Verification => Self::Verification,
            Job::Erasure => Self::Erasure,
        }
    }
}

/// `verification list` or `erasure list`, in the mode the command line
/// chose.
fn list(job: Job, args: &ListArgs, declared: DeclaredPosture) -> Outcome {
    match args.target.target() {
        Target::Database(path) => operate::dead_letters(job, path, declared, args.limit),
        Target::Service(connection) => remote::list(
            job.into(),
            &connection,
            declared,
            args.limit,
            args.state,
            args.cursor.clone(),
        ),
    }
}

/// `verification replay` or `erasure replay`, in the mode the command line
/// chose.
fn replay(job: Job, args: &ReplayArgs, declared: DeclaredPosture) -> Outcome {
    match args.target.target() {
        Target::Database(path) => operate::replay(
            job,
            path,
            declared,
            args.version_id,
            args.expected_generation,
            args.reason.reason(),
        ),
        Target::Service(connection) => remote::act(
            job.into(),
            &connection,
            declared,
            &remote::Item::Version(args.version_id),
            remote::Action::Replay,
            remote::ActionRequest {
                expected_generation: u64::try_from(args.expected_generation)
                    .expect("clap admits a generation of 1 or more"),
                reason_code: args.reason.reason_code,
                operator_reference: args.reason.operator_reference.clone(),
                idempotency_key: args.idempotency_key.clone(),
            },
        ),
    }
}

fn discard(work: remote::Work, args: &DiscardArgs, declared: DeclaredPosture) -> Outcome {
    remote::act(
        work,
        &args.connection.connection(),
        declared,
        &remote::Item::Version(args.version_id),
        remote::Action::Discard,
        args.action.request(),
    )
}

/// The subcommand path a parsed invocation selected, as its report names it.
fn command_path(command: &Command) -> &'static str {
    match command {
        Command::Init(_) => "init",
        Command::Check(_) => "check",
        Command::Package(_) => "package",
        Command::Generate(GenerateCommand::IdentityFacts(_)) => "generate identity-facts",
        Command::Plan(_) => "plan",
        Command::RstackDev(_) => "rstack-dev",
        Command::Provision(_) => "provision",
        Command::Apply(_) => "apply",
        Command::Status(_) => "status",
        Command::Verification(VerificationCommand::List(_)) => "verification list",
        Command::Verification(VerificationCommand::Show(_)) => "verification show",
        Command::Verification(VerificationCommand::Replay(_)) => "verification replay",
        Command::Verification(VerificationCommand::Discard(_)) => "verification discard",
        Command::Erasure(ErasureCommand::Status(_)) => "erasure status",
        Command::Erasure(ErasureCommand::List(_)) => "erasure list",
        Command::Erasure(ErasureCommand::Show(_)) => "erasure show",
        Command::Erasure(ErasureCommand::Replay(_)) => "erasure replay",
        Command::Erasure(ErasureCommand::Discard(_)) => "erasure discard",
        Command::Hook(HookCommand::List(_)) => "hook list",
        Command::Hook(HookCommand::Show(_)) => "hook show",
        Command::Hook(HookCommand::Replay(_)) => "hook replay",
        Command::Hook(HookCommand::Discard(_)) => "hook discard",
    }
}

/// Runs the shared `provision` command, which writes its own report and sets
/// its own exit code. The global `--format` selects its report as it selects
/// every other command's.
fn provision(
    args: &registry_platform_provision::ProvisionArgs,
    format: OutputFormat,
    declared: DeclaredPosture,
) -> ExitCode {
    let shared = match format {
        OutputFormat::Human => registry_platform_provision::cli::OutputFormat::Human,
        OutputFormat::Json => registry_platform_provision::cli::OutputFormat::Json,
    };
    registry_platform_provision::run_provision(
        "documentsctl",
        registry_platform_buildinfo::DISPLAY_VERSION,
        args,
        shared,
        declared,
        |path| provision::load(path, declared),
    )
}

fn init(directory: &Path) -> Outcome {
    match starter::write(directory) {
        Ok(created) => {
            // The steps name the directory as the caller gave it, so they
            // can be pasted from where init ran.
            let package = starter::package_beside(directory);
            let (project, output) = (shell_word(directory), shell_word(&package));
            let runtime = shell_word(&directory.join("runtime.example.yaml"));
            let mut next = vec![
                format!("Run documentsctl check {project} --runtime-config {runtime}."),
                format!("Run documentsctl package {project} --output {output}, point runtime.yaml at {output} and pin its digest, run documentsctl plan, then documentsctl apply, then documents serve."),
            ];
            next.extend(
                starter::PRODUCT
                    .join_parent_service(directory)
                    .map(|note| format!("{note}.")),
            );
            Outcome::new(
                json!({
                    "directory": directory,
                    "created": created,
                    "package": package,
                    "next": next,
                }),
                View::Init,
            )
        }
        Err(starter::InitError::Exists) => Outcome::refused(
            DOMAIN_REFUSAL_EXIT,
            "init.exists",
            "/",
            format!(
                "the directory already exists; init never overwrites{}",
                starter::PRODUCT
                    .join_existing_service(directory)
                    .map_or_else(String::new, |note| format!("; {note}"))
            ),
        ),
        Err(starter::InitError::Io(error)) => Outcome::refused(
            OPERATIONAL_FAILURE_EXIT,
            "init.write-failed",
            "/",
            format!("the starter could not be written: {}", error.kind()),
        ),
    }
}

/// `path` as one shell word: bare when every character is safe unquoted,
/// otherwise single-quoted, so a step can be pasted as written.
fn shell_word(path: &Path) -> String {
    let text = path.to_string_lossy();
    let safe = !text.is_empty()
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "/._-+:@%,=".contains(character));
    if safe {
        text.into_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// Build the package from the project's `documents.yaml`, refusing a
/// project its reader refuses. The package holds that one file, which is
/// what `documents serve` accepts.
fn package(args: &PackageArgs) -> Outcome {
    let bytes = match read_project(&args.project) {
        Ok(bytes) => bytes,
        Err(report) => return Outcome::diagnosed(OPERATIONAL_FAILURE_EXIT, &report),
    };
    let file = args.project.join(PROJECT_FILE).display().to_string();
    let warnings = match DocumentsProject::decode(&file, &bytes) {
        Ok(decoded) => decoded.document.warnings(),
        Err(mut report) => {
            report.set_files_checked(1);
            return Outcome::diagnosed(DOMAIN_REFUSAL_EXIT, &report);
        }
    };
    let files = BTreeMap::from([(PROJECT_FILE.to_owned(), bytes)]);
    let revision = args.revision.as_deref();
    let built = match args.output.as_deref() {
        None => plan_package(
            &args.project,
            &files,
            revision,
            &package_limits(),
            PACKAGE_COMMAND,
        ),
        Some(output) => write_package(output, &files, revision, &package_limits(), PACKAGE_COMMAND)
            .map(|package| package.digest().to_owned()),
    };
    match built {
        Ok(digest) => {
            let mut report = json!({
                "project": args.project,
                "dryRun": args.dry_run,
                "revision": args.revision,
                "packageDigest": digest,
                "files": [PROJECT_FILE],
                "diagnostics": warnings.to_json_value(),
            });
            if let Some(output) = &args.output {
                report["output"] = json!(output);
            }
            Outcome::new(report, View::Package)
        }
        Err(error) => package_refusal(args, &error),
    }
}

fn package_refusal(args: &PackageArgs, error: &registry_platform_config::PackageError) -> Outcome {
    let exit = if matches!(error.kind(), PackageErrorKind::Io { .. }) {
        OPERATIONAL_FAILURE_EXIT
    } else {
        DOMAIN_REFUSAL_EXIT
    };
    let (path, action) = match error.kind() {
        PackageErrorKind::Revision { .. } => (
            "--revision",
            "Correct --revision as the message names, then rerun documentsctl package.",
        ),
        PackageErrorKind::Io { .. } if args.output.is_some() => (
            "--output",
            "Make the --output parent directory writable, then rerun documentsctl package.",
        ),
        PackageErrorKind::Io { .. } => (
            "project",
            "Restore the project directory or file the message names, then rerun documentsctl package.",
        ),
        _ if args.output.is_some() => (
            "--output",
            "Correct the --output directory as the message names, then rerun documentsctl package.",
        ),
        _ => (
            "project",
            "Correct the project input as the message names, then rerun documentsctl package.",
        ),
    };
    let mut outcome = Outcome::refused(exit, "package.refused", path, error.to_string());
    outcome.report["diagnostics"][0]["suggestedAction"] = json!(action);
    outcome
}

fn generate_identity_facts(args: &GenerateIdentityFactsArgs, declared: DeclaredPosture) -> Outcome {
    // Refuse before reading anything when the output cannot be created.
    if args.output.exists() {
        return Outcome::refused(
            DOMAIN_REFUSAL_EXIT,
            "output.exists",
            "--output",
            "the output file already exists, and generate never overwrites".to_owned(),
        );
    }
    let project = if let Some(path) = &args.project {
        let (report, unavailable, project) = check_project(path);
        if project.is_none() {
            let exit = if unavailable {
                OPERATIONAL_FAILURE_EXIT
            } else {
                DOMAIN_REFUSAL_EXIT
            };
            return Outcome::diagnosed(exit, &report);
        }
        project
    } else {
        None
    };
    let runtime = match operate::load(&args.runtime_config, declared) {
        Ok(runtime) => runtime,
        Err(refused) => return refused,
    };
    let project = match project {
        Some(project) => project,
        None => match load_package(&runtime.config) {
            Ok(loaded) => loaded.project,
            Err(error) => {
                return operate::failure(
                    &args.runtime_config,
                    declared,
                    RuntimeError::Package(error),
                )
            }
        },
    };
    let facts = match identity_facts::facts(&runtime.config, &project, args.issuer.as_deref()) {
        Ok(facts) => facts,
        Err(error) => {
            return match error.issuer_code() {
                Some(code) => {
                    Outcome::refused(DOMAIN_REFUSAL_EXIT, code, "--issuer", error.to_string())
                }
                None => Outcome::refused(
                    DOMAIN_REFUSAL_EXIT,
                    "identity.facts.unstatable",
                    "/",
                    error.to_string(),
                ),
            }
        }
    };
    match identity_facts::write(&facts, &args.output) {
        Ok(()) => Outcome::new(
            json!({
                "ok": true,
                "output": args.output,
                "accessProfiles": facts.access_profiles.len(),
                "claims": facts.claims.len(),
            }),
            View::GenerateIdentityFacts,
        ),
        Err(identity_facts::FactsError::Write(error))
            if error.kind() == io::ErrorKind::AlreadyExists =>
        {
            Outcome::refused(
                DOMAIN_REFUSAL_EXIT,
                "output.exists",
                "--output",
                "the output file already exists, and generate never overwrites".to_owned(),
            )
        }
        Err(error) => Outcome::refused(
            OPERATIONAL_FAILURE_EXIT,
            "output.failed",
            "--output",
            error.to_string(),
        ),
    }
}

fn check(args: &CheckArgs, declared: DeclaredPosture) -> Outcome {
    let mut combined = Report::new(Vec::new());
    combined.set_files_checked(0);
    let mut unavailable = false;
    let mut report = json!({});
    let mut project = None;
    let mut settings = None;
    if let Some(root) = &args.project {
        let (checked, project_unavailable, decoded) = check_project(root);
        unavailable |= project_unavailable;
        combined.extend(checked);
        project = decoded;
        report["project"] = json!(root);
    }
    if let Some(path) = &args.runtime_config {
        // The runtime reads only an absolute path; a relative one is
        // resolved against the working directory, as an operator means it.
        let Ok(absolute) = std::path::absolute(path) else {
            return Outcome::refused(
                OPERATIONAL_FAILURE_EXIT,
                "config.unresolvable",
                "arguments",
                "the --runtime-config path could not be resolved against the working directory"
                    .to_owned(),
            );
        };
        // With a project beside it, the runtime document is also checked
        // against the project it serves.
        let runtime = check_runtime_file_with_posture(
            &absolute,
            args.environment,
            project.as_ref(),
            declared,
        );
        unavailable |= runtime.unavailable;
        // The settings the operator stated on purpose are facts for a
        // reviewer, not findings, so they never change the verdict. A file
        // that never decoded reports no list, since an empty one would say
        // none were stated of a file nothing read. A file that was read
        // reports its list, empty or not, whether or not a rule refused it.
        if let Some(explicit) = &runtime.explicit_settings {
            let file = path.display().to_string();
            match explicit
                .iter()
                .map(|found| {
                    serde_json::to_value(registry_cli_report::ExplicitSettingLine::from_found(
                        found,
                        Some(&file),
                    ))
                })
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(lines) => settings = Some(lines),
                Err(error) => {
                    return Outcome::refused(
                        OPERATIONAL_FAILURE_EXIT,
                        "report.unreadable",
                        "/explicitProductionSettings",
                        format!("the explicit production settings could not be reported: {error}"),
                    )
                }
            }
        }
        combined.extend(runtime.report);
        report["runtimeConfig"] = json!(path);
    }
    if let Some(root) = &args.project {
        registry_platform_config::apply_check_acceptances(root, &mut combined);
    }
    report["filesChecked"] = json!(combined.files_checked().unwrap_or(0));
    report["diagnostics"] = combined.to_json_value();
    if let Some(lines) = settings {
        report["explicitProductionSettings"] = json!(lines);
    }
    let exit = check_exit(&combined, args.deny_warnings, unavailable);
    Outcome {
        report,
        exit,
        view: View::Check,
    }
}

/// The exit code of a check: an unreadable file outranks a refusal, and a
/// warning refuses only under `--deny-warnings`.
fn check_exit(report: &Report, deny_warnings: bool, unavailable: bool) -> u8 {
    if unavailable {
        OPERATIONAL_FAILURE_EXIT
    } else if report.has_errors()
        || (deny_warnings && registry_platform_config::has_denied_warnings(report.diagnostics()))
    {
        DOMAIN_REFUSAL_EXIT
    } else {
        0
    }
}

/// Read and decode one project's `documents.yaml`. The flag is set when the
/// file could not be read at all, as opposed to read and refused; the project
/// is present when it decoded.
fn check_project(root: &Path) -> (Report, bool, Option<DocumentsProject>) {
    let file = root.join(PROJECT_FILE).display().to_string();
    let bytes = match read_project(root) {
        Ok(bytes) => bytes,
        Err(report) => return (report, true, None),
    };
    let (mut report, project) = match DocumentsProject::decode(&file, &bytes) {
        Ok(decoded) => (decoded.document.warnings(), Some(decoded.value)),
        Err(report) => (report, None),
    };
    report.set_files_checked(1);
    (report, false, project)
}

/// The bytes of the project's `documents.yaml`, or the one diagnostic that
/// says it could not be read.
fn read_project(root: &Path) -> Result<Vec<u8>, Report> {
    let path = root.join(PROJECT_FILE);
    read_bounded(&path).map_err(|reason| {
        let mut diagnostic = Diagnostic::error(
            "project.unreadable",
            "",
            format!("the project file could not be read: {reason}"),
            "Name a project directory that holds a readable documents.yaml, then retry.",
        );
        diagnostic.artifact = Some(DOCUMENTS_PROJECT_KIND.to_owned());
        diagnostic.source = Some(Source {
            file: path.display().to_string(),
            line: None,
            column: None,
        });
        let mut report = Report::new(vec![diagnostic]);
        report.set_files_checked(0);
        report
    })
}

/// Read at most one byte past [`MAXIMUM_PROJECT_BYTES`], which is enough
/// for the shared reader to refuse a larger file as `yaml.too-large`. The
/// reason names the failure class and never the file's content.
fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|error| error.kind().to_string())?;
    let mut bytes = Vec::new();
    file.take(MAXIMUM_PROJECT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.kind().to_string())?;
    Ok(bytes)
}

/// Complete a command's own report into the shared envelope: `ok` agrees
/// with the exit code, `command` names the subcommand, and `status` names
/// what happened by exit class.
fn completed(report: &Value, command: &str, exit: u8) -> Value {
    let mut report = report.clone();
    report["ok"] = json!(exit == 0);
    report["command"] = json!(command);
    report["status"] = json!(if exit == 0 {
        "complete"
    } else {
        report::failure_status(exit)
    });
    report
}

fn finish(
    outcome: &Outcome,
    command: &str,
    format: OutputFormat,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> ExitCode {
    let written = match format {
        OutputFormat::Json => {
            report::write(&completed(&outcome.report, command, outcome.exit), stdout)
        }
        OutputFormat::Human => match shared_report(&outcome.report) {
            Ok(shared) => render_human(outcome, &shared, command, stdout, stderr),
            Err(error) => {
                return unreadable_report(&error, command, stderr);
            }
        },
    };
    match written {
        Ok(()) => ExitCode::from(outcome.exit),
        Err(_) => {
            // The report could not be written; this line may not land either,
            // and the exit code carries the failure regardless.
            let _ = writeln!(stderr, "documentsctl: output could not be written");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

/// The command's diagnostics did not have the shape the shared human
/// report reads, so a human report could print clean for a failing check.
/// The failure is reported in their place and the exit code says so.
fn unreadable_report(
    error: &serde_json::Error,
    command: &str,
    stderr: &mut dyn io::Write,
) -> ExitCode {
    let failure = Outcome::refused(
        OPERATIONAL_FAILURE_EXIT,
        "report.unreadable",
        "/diagnostics",
        format!("the command's diagnostics could not be read for the human report: {error}"),
    );
    let written = writeln!(
        stderr,
        "documentsctl {command} could not report its result."
    )
    .and_then(|()| write_diagnostics(&failure.report, stderr));
    if written.is_err() {
        // The exit code carries the failure even when this line cannot be
        // written.
        let _ = writeln!(stderr, "documentsctl: output could not be written");
    }
    ExitCode::from(OPERATIONAL_FAILURE_EXIT)
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

/// Human output: diagnostics on standard error, in the shared rendering
/// when they carry positions, and the command's result on standard output.
fn render_human(
    outcome: &Outcome,
    shared: &Report,
    command: &str,
    stdout: &mut dyn io::Write,
    stderr: &mut dyn io::Write,
) -> io::Result<()> {
    let report = &outcome.report;
    if outcome.exit != 0 {
        writeln!(stderr, "documentsctl {command} refused the input.")?;
        if matches!(outcome.view, View::Diagnostics) || command == "check" {
            return write!(stderr, "{}", shared.render_human());
        }
        return write_diagnostics(report, stderr);
    }
    if !shared.is_empty() {
        write!(stderr, "{}", shared.render_human())?;
    }
    match outcome.view {
        View::Check | View::Diagnostics => {
            for setting in report["explicitProductionSettings"]
                .as_array()
                .into_iter()
                .flatten()
            {
                writeln!(
                    stdout,
                    "explicit production setting: {} ({})",
                    text(&setting["summary"]),
                    text(&setting["pointer"]),
                )?;
            }
            writeln!(stdout, "checked: {}", shared.summary())
        }
        View::Init => {
            writeln!(stdout, "created: {}", text(&report["directory"]))?;
            for file in report["created"].as_array().into_iter().flatten() {
                writeln!(stdout, "  {}", text(file))?;
            }
            for next in report["next"].as_array().into_iter().flatten() {
                writeln!(stdout, "next: {}", text(next))?;
            }
            Ok(())
        }
        View::Package => {
            if report["dryRun"] == json!(true) {
                writeln!(stdout, "dry run: nothing written")?;
            } else {
                writeln!(stdout, "created: {}", text(&report["output"]))?;
            }
            writeln!(stdout, "package digest: {}", text(&report["packageDigest"]))
        }
        View::GenerateIdentityFacts => {
            writeln!(stdout, "created: {}", text(&report["output"]))?;
            writeln!(stdout, "access profiles: {}", report["accessProfiles"])?;
            writeln!(stdout, "claims: {}", report["claims"])
        }
        View::Activation => render_activation(report, stdout),
        View::DeadLetters(job) => {
            let letters = report["deadLetters"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if letters.is_empty() {
                return match job {
                    Job::Verification => {
                        writeln!(stdout, "no dead-lettered content verification jobs")
                    }
                    Job::Erasure => writeln!(stdout, "no dead-lettered erasure jobs"),
                };
            }
            for letter in &letters {
                writeln!(
                    stdout,
                    "{}  generation {}  attempt {}  dead-lettered {}",
                    text(&letter["versionId"]),
                    letter["generation"],
                    letter["attempt"],
                    text(&letter["deadLetteredAt"]),
                )?;
            }
            Ok(())
        }
        View::Replayed => writeln!(
            stdout,
            "replayed: {} is pending at generation {}",
            text(&report["versionId"]),
            report["generation"],
        ),
        View::Erasure => {
            writeln!(stdout, "erasure: {}", text(&report["erasure"]))?;
            writeln!(stdout, "awaiting grace: {}", report["awaitingGrace"])?;
            writeln!(stdout, "due: {}", report["due"])?;
            writeln!(stdout, "dead-lettered: {}", report["deadLettered"])
        }
        View::WorkList(work) => {
            let items = report["items"].as_array().cloned().unwrap_or_default();
            if items.is_empty() {
                writeln!(
                    stdout,
                    "{}",
                    remote::empty_page(work, report["state"].as_str())
                )?;
            }
            for item in &items {
                writeln!(stdout, "{}", remote::item_line(work, item))?;
            }
            if let Some(cursor) = report["nextCursor"].as_str() {
                writeln!(stdout, "next page: --cursor {cursor}")?;
            }
            Ok(())
        }
        View::WorkItem(work) => writeln!(stdout, "{}", remote::item_line(work, &report["item"])),
        View::Acted(action) => {
            let item = &report["item"];
            let verb = match action {
                remote::Action::Replay => "replayed",
                remote::Action::Discard => "discarded",
            };
            writeln!(
                stdout,
                "{verb}: {} is {} at generation {}",
                remote::item_key(item),
                text(&item["state"]),
                item["generation"],
            )?;
            let generated = if report["idempotencyKeyGenerated"] == json!(true) {
                " (generated; rerun with it as --idempotency-key to retry)"
            } else {
                ""
            };
            writeln!(
                stdout,
                "idempotency key: {}{generated}",
                text(&report["idempotencyKey"])
            )
        }
    }
}

fn render_activation(report: &Value, stdout: &mut dyn io::Write) -> io::Result<()> {
    if let Some(digest) = report.get("packageDigest").and_then(Value::as_str) {
        writeln!(stdout, "package digest: {digest}")?;
    }
    if let Some(change) = report.get("change").and_then(Value::as_str) {
        writeln!(stdout, "change: {change}")?;
    }
    if let Some(active) = report.get("active") {
        writeln!(
            stdout,
            "active: {}",
            active
                .get("packageDigest")
                .and_then(Value::as_str)
                .unwrap_or("none")
        )?;
    }
    if let Some(version) = report.get("schemaVersion").filter(|value| !value.is_null()) {
        writeln!(stdout, "schema version: {version}")?;
    }
    if let Some(mode) = report.get("runtimeRoleMode").and_then(Value::as_str) {
        writeln!(stdout, "runtime role mode: {mode}")?;
    }
    if report["restartRequired"] == json!(true) {
        writeln!(
            stdout,
            "restart documents serve to load the activated package"
        )?;
    }
    if let Some(id) = report.get("activeActivationId").and_then(Value::as_str) {
        writeln!(
            stdout,
            "active activation: {id} at {}",
            text(&report["activatedAt"])
        )?;
    }
    if let Some(next) = report.get("nextStep").and_then(Value::as_str) {
        writeln!(stdout, "next: {next}")?;
    }
    Ok(())
}

/// Each diagnostic of a report on one line, with its next step.
fn write_diagnostics(report: &Value, stderr: &mut dyn io::Write) -> io::Result<()> {
    for diagnostic in report["diagnostics"].as_array().into_iter().flatten() {
        writeln!(
            stderr,
            "{}[{}] {}: {}",
            diagnostic["severity"].as_str().unwrap_or("error"),
            text(&diagnostic["code"]),
            diagnostic["path"].as_str().unwrap_or("/"),
            text(&diagnostic["message"]),
        )?;
        if let Some(action) = diagnostic["suggestedAction"].as_str() {
            writeln!(stderr, "  next: {action}")?;
        }
    }
    Ok(())
}

/// The diagnostics of a report as the shared human report prints them. A
/// report without diagnostics has none; diagnostics of another shape are an
/// error, never an empty list.
fn shared_report(report: &Value) -> Result<Report, serde_json::Error> {
    let diagnostics: Vec<Diagnostic> = match report.get("diagnostics") {
        None | Some(Value::Null) => Vec::new(),
        Some(diagnostics) => serde_json::from_value(diagnostics.clone())?,
    };
    let mut shared = Report::new(diagnostics);
    if let Some(files) = report["filesChecked"].as_u64() {
        shared.set_files_checked(usize::try_from(files).unwrap_or(usize::MAX));
    }
    Ok(shared)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn starter() -> String {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/documents/examples/starter")
            .canonicalize()
            .unwrap()
            .display()
            .to_string()
    }

    fn run(arguments: &[&OsStr]) -> (ExitCode, String, String) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut all = vec![OsStr::new("documentsctl")];
        all.extend_from_slice(arguments);
        let code = main_entry_from(all, &mut stdout, &mut stderr);
        (
            code,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    fn json_report(arguments: &[&str]) -> (ExitCode, Value) {
        let mut all = vec![OsStr::new("--format"), OsStr::new("json")];
        all.extend(arguments.iter().map(OsStr::new));
        let (code, stdout, stderr) = run(&all);
        assert!(stderr.is_empty(), "{stderr}");
        (code, serde_json::from_str(&stdout).unwrap())
    }

    fn starter_runtime() -> String {
        format!("{}/runtime.example.yaml", starter())
    }

    #[test]
    fn the_starter_project_and_runtime_check_clean() {
        let (project, runtime) = (starter(), starter_runtime());
        let (code, report) = json_report(&["check", &project, "--runtime-config", &runtime]);
        assert_eq!(code, ExitCode::SUCCESS, "{report:#}");
        assert_eq!(report["ok"], true);
        assert_eq!(report["command"], "check");
        assert_eq!(report["status"], "complete");
        assert_eq!(report["kind"], "DocumentsCtlReport");
        assert_eq!(
            report["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert_eq!(report["filesChecked"], 2);
        assert_eq!(report["diagnostics"], json!([]));
    }

    /// The starter project and runtime copied into a scratch directory, with
    /// every hook pointed at `unbound-events`, a destination the runtime
    /// configuration does not bind.
    fn unbound_hook_destination() -> (tempfile::TempDir, String, String) {
        let directory = scratch();
        let starter = PathBuf::from(starter());
        let project = std::fs::read_to_string(starter.join(PROJECT_FILE))
            .unwrap()
            .replace(
                "destinationId: owning-system-events",
                "destinationId: unbound-events",
            );
        std::fs::write(directory.path().join(PROJECT_FILE), project).unwrap();
        let runtime = directory.path().join("runtime.example.yaml");
        std::fs::copy(starter.join("runtime.example.yaml"), &runtime).unwrap();
        let root = directory.path().display().to_string();
        let runtime = runtime.display().to_string();
        (directory, root, runtime)
    }

    #[test]
    fn check_refuses_a_hook_destination_the_runtime_does_not_bind() {
        let (_directory, project, runtime) = unbound_hook_destination();
        let (code, report) = json_report(&["check", &project, "--runtime-config", &runtime]);
        assert_eq!(code, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{report:#}");
        assert_eq!(report["status"], "domain-refusal");
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1, "{report:#}");
        assert_eq!(
            diagnostics[0]["code"],
            "documents.runtime.unbound-hook-destination"
        );
        assert_eq!(diagnostics[0]["path"], "/destinations/hooks");
        assert_eq!(diagnostics[0]["source"]["file"], runtime);

        // Each file alone holds no such rule: the project names a
        // destination, and the runtime binds one, but neither knows the other.
        let (code, report) = json_report(&["check", &project]);
        assert_eq!(code, ExitCode::SUCCESS, "{report:#}");
        let (code, report) = json_report(&["check", "--runtime-config", &runtime]);
        assert_eq!(code, ExitCode::SUCCESS, "{report:#}");
    }

    #[test]
    fn check_accepts_a_hook_destination_once_the_runtime_binds_it() {
        let (_directory, project, runtime) = unbound_hook_destination();
        let bound = std::fs::read_to_string(&runtime).unwrap().replacen(
            "  hooks:\n",
            "  hooks:\n    unbound-events:\n      url: https://civil-registry.example.test/unbound-events\n      hmacSha256KeyRef: secret:file/unbound-events-hmac\n",
            1,
        );
        std::fs::write(&runtime, bound).unwrap();
        let (code, report) = json_report(&["check", &project, "--runtime-config", &runtime]);
        assert_eq!(code, ExitCode::SUCCESS, "{report:#}");
        assert_eq!(report["diagnostics"], json!([]));
    }

    #[test]
    fn a_human_check_that_passes_prints_one_summary_line() {
        let project = starter();
        let (code, stdout, stderr) = run(&[OsStr::new("check"), OsStr::new(&project)]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(stdout, "checked: 0 errors, 0 warnings in 1 file\n");
        assert!(stderr.is_empty(), "{stderr}");
    }

    #[test]
    fn a_refused_project_is_reported_at_its_member_and_exits_one() {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let starter = std::fs::read_to_string(format!("{}/{PROJECT_FILE}", starter())).unwrap();
        let broken = starter.replacen(
            "kind: DocumentsProject",
            "kind: DocumentsProject\nunexpected: true",
            1,
        );
        assert_ne!(starter, broken);
        std::fs::write(directory.path().join(PROJECT_FILE), broken).unwrap();
        let root = directory.path().to_str().unwrap();
        let (code, report) = json_report(&["check", root]);
        assert_eq!(code, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert_eq!(report["ok"], false);
        assert_eq!(report["status"], "domain-refusal");
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert!(!diagnostics.is_empty());
        assert!(diagnostics
            .iter()
            .all(|diagnostic| diagnostic["suggestedAction"].is_string()));
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic["path"] == "/unexpected"));
    }

    #[test]
    fn a_refused_runtime_configuration_names_the_finding_without_the_value() {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let starter = std::fs::read_to_string(starter_runtime()).unwrap();
        let broken = starter.replacen(
            "https://scanner.example.test/v1/verify",
            "http://scanner.example.test/v1/verify",
            1,
        );
        assert_ne!(starter, broken);
        let path = directory.path().join("runtime.yaml");
        std::fs::write(&path, broken).unwrap();
        let (code, report) = json_report(&["check", "--runtime-config", path.to_str().unwrap()]);
        assert_eq!(code, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{report:#}");
        let text = report.to_string();
        assert!(!text.contains("scanner.example.test"), "{text}");
        assert_eq!(report["diagnostics"][0]["path"], "/contentVerification/url");
    }

    #[test]
    fn diagnostics_the_human_report_cannot_read_are_an_operational_failure() {
        let outcome = Outcome::new(
            json!({"diagnostics": [{"severity": 7}], "filesChecked": 1}),
            View::Check,
        );
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = finish(
            &outcome,
            "check",
            OutputFormat::Human,
            &mut stdout,
            &mut stderr,
        );
        let (stdout, stderr) = (
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        );
        assert_eq!(code, ExitCode::from(OPERATIONAL_FAILURE_EXIT), "{stdout}");
        assert!(stdout.is_empty(), "{stdout}");
        assert!(stderr.contains("[report.unreadable]"), "{stderr}");
    }

    #[test]
    fn a_missing_project_file_is_an_operational_failure() {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let root = directory.path().to_str().unwrap();
        let (code, report) = json_report(&["check", root]);
        assert_eq!(code, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
        assert_eq!(report["status"], "operational-failure");
        assert_eq!(report["diagnostics"][0]["code"], "project.unreadable");
    }

    #[test]
    fn check_needs_a_project_or_a_runtime_configuration() {
        let (code, report) = json_report(&["check"]);
        assert_eq!(code, ExitCode::from(USAGE_EXIT));
        assert_eq!(report["command"], "usage");
        assert_eq!(report["status"], "usage-error");
        assert_eq!(
            report["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
        let (code, _, stderr) = run(&[OsStr::new("check")]);
        assert_eq!(code, ExitCode::from(USAGE_EXIT));
        assert!(
            stderr.starts_with("error: missing required argument"),
            "{stderr}"
        );
    }

    #[test]
    fn check_refuses_the_retired_project_flag() {
        let canary = "canary-project-7f3a9c";
        let equals = format!("--project={canary}");
        for arguments in [
            &["check", "--project", canary][..],
            &["check", equals.as_str()][..],
        ] {
            let (code, report) = json_report(arguments);
            assert_eq!(
                code,
                ExitCode::from(USAGE_EXIT),
                "{arguments:?}: {report:#}"
            );
            assert_eq!(report["ok"], false);
            assert_eq!(report["command"], "usage");
            assert_eq!(report["status"], "usage-error");
            assert_eq!(
                report["version"],
                registry_platform_buildinfo::DISPLAY_VERSION
            );
            assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
            assert!(
                report["diagnostics"][0]["message"]
                    .as_str()
                    .is_some_and(|message| message.starts_with("unexpected argument --project")),
                "{report}"
            );
            assert!(
                !report.to_string().contains(canary),
                "refused argument value must not be echoed: {report:#}"
            );
        }

        let (code, stdout, stderr) = run(&[
            OsStr::new("check"),
            OsStr::new("--project"),
            OsStr::new(canary),
        ]);
        assert_eq!(code, ExitCode::from(USAGE_EXIT));
        assert!(stdout.is_empty(), "{stdout}");
        assert!(stderr.contains("unexpected argument --project"), "{stderr}");
        assert!(!stderr.contains(canary), "{stderr}");
    }

    #[test]
    fn the_environment_flag_needs_a_runtime_configuration() {
        let (code, report) = json_report(&["check", &starter(), "--environment"]);
        assert_eq!(code, ExitCode::from(USAGE_EXIT));
        assert_eq!(report["status"], "usage-error");
        assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
    }

    #[test]
    fn a_clean_check_passes_with_deny_warnings() {
        let (code, report) = json_report(&[
            "check",
            &starter(),
            "--runtime-config",
            &starter_runtime(),
            "--deny-warnings",
        ]);
        assert_eq!(code, ExitCode::SUCCESS, "{report:#}");
        assert_eq!(report["diagnostics"], json!([]));
    }

    #[test]
    fn malformed_project_acceptances_refuse_an_otherwise_clean_check() {
        let directory = scratch();
        let project = directory.path().join("project");
        let project_text = project.to_str().unwrap();
        assert_eq!(json_report(&["init", project_text]).0, ExitCode::SUCCESS);
        std::fs::write(
            project.join("check-acceptances.yaml"),
            "apiVersion: wrong\nkind: PlatformCheckAcceptances\nacceptances: []\n",
        )
        .unwrap();

        let (code, report) = json_report(&["check", project_text]);
        assert_eq!(code, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{report:#}");
        assert_eq!(
            report["filesChecked"], 2,
            "documents.yaml and the malformed acceptance file are each counted once"
        );
        assert!(report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| {
                item["source"]["file"]
                    .as_str()
                    .is_some_and(|file| file.ends_with("check-acceptances.yaml"))
            }));
    }

    #[test]
    fn deny_warnings_turns_a_warning_into_a_refusal() {
        let mut warning =
            Diagnostic::error("config.deprecated-api-version", "/apiVersion", "m", "a");
        warning.severity = registry_platform_yaml::Severity::Warning;
        let report = Report::new(vec![warning]);
        assert_eq!(check_exit(&report, false, false), 0);
        assert_eq!(check_exit(&report, true, false), DOMAIN_REFUSAL_EXIT);
        assert_eq!(check_exit(&report, true, true), OPERATIONAL_FAILURE_EXIT);
    }

    #[test]
    fn an_oversized_project_is_refused_by_the_reader_before_parsing() {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let oversized = format!("#{}\n", "x".repeat(1024 * 1024));
        std::fs::write(directory.path().join(PROJECT_FILE), oversized).unwrap();
        let root = directory.path().to_str().unwrap();
        let (code, report) = json_report(&["check", root]);
        assert_eq!(code, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{report:#}");
        assert_eq!(report["diagnostics"][0]["code"], "yaml.too-large");
        assert_eq!(report["diagnostics"][0]["path"], "");
    }

    #[test]
    fn the_command_tree_is_well_formed() {
        command().debug_assert();
    }

    fn scratch() -> tempfile::TempDir {
        tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
    }

    #[test]
    fn init_reports_the_files_it_wrote_and_refuses_an_existing_directory() {
        let parent = scratch();
        let directory = parent.path().join("project");
        let target = directory.to_str().unwrap();
        let (code, report) = json_report(&["init", target]);
        assert_eq!(code, ExitCode::SUCCESS, "{report:#}");
        assert_eq!(report["command"], "init");
        assert_eq!(report["status"], "complete");
        assert_eq!(
            report["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert_eq!(report["diagnostics"], json!([]));
        assert_eq!(
            report["created"],
            json!([
                "documents.yaml",
                "runtime.example.yaml",
                "service.yaml",
                "dev.yaml",
                "dev-journeys.yaml",
                "AGENTS.md"
            ])
        );
        let (code, _) = json_report(&["check", target]);
        assert_eq!(code, ExitCode::SUCCESS, "the starter checks clean");
        let (code, report) = json_report(&["init", target]);
        assert_eq!(code, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert_eq!(report["status"], "domain-refusal");
        assert_eq!(
            report["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert_eq!(report["diagnostics"][0]["code"], "init.exists");
        assert_eq!(report["diagnostics"][0]["artifact"], "filesystem");
    }

    #[test]
    fn init_beside_a_service_says_how_to_join_it_and_leaves_agent_rules() {
        let service = scratch();
        std::fs::write(service.path().join("service.yaml"), "").unwrap();
        let project = service.path().join("files");
        let target = project.to_str().unwrap();
        let (code, report) = json_report(&["init", target]);
        assert_eq!(code, ExitCode::SUCCESS, "{report:#}");
        let next = report["next"].to_string();
        assert!(
            next.contains("write `documents: {path: files}` under `products`"),
            "{next}"
        );
        let rules = std::fs::read_to_string(project.join("AGENTS.md")).unwrap();
        assert!(rules.contains("Run `documentsctl check .`"), "{rules}");

        let (code, report) = json_report(&["init", service.path().to_str().unwrap()]);
        assert_eq!(code, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        let message = report["diagnostics"][0]["message"].to_string();
        assert!(message.contains("a new directory inside"), "{message}");
    }

    #[test]
    fn init_names_the_directory_it_wrote_and_its_package_in_each_next_step() {
        let parent = scratch();
        let directory = parent.path().join("project");
        let target = directory.to_str().unwrap();
        let package = parent.path().join("project-package");
        let package = package.to_str().unwrap();
        let (code, report) = json_report(&["init", target]);
        assert_eq!(code, ExitCode::SUCCESS, "{report:#}");
        assert_eq!(report["package"], package);
        assert_eq!(
            report["next"],
            json!([
                format!("Run documentsctl check {target} --runtime-config {target}/runtime.example.yaml."),
                format!(
                    "Run documentsctl package {target} --output {package}, point runtime.yaml at {package} and pin its digest, run documentsctl plan, then documentsctl apply, then documents serve."
                ),
            ])
        );

        let other = parent.path().join("with space");
        let (code, stdout, _) = run(&[OsStr::new("init"), other.as_os_str()]);
        assert_eq!(code, ExitCode::SUCCESS);
        let quoted = format!("'{}'", other.display());
        assert!(
            stdout.contains(&format!(
                "next: Run documentsctl check {quoted} --runtime-config '{}/runtime.example.yaml'.\n",
                other.display()
            )),
            "{stdout}"
        );
        assert!(
            !stdout.contains("DIRECTORY") && !stdout.contains("PACKAGE"),
            "{stdout}"
        );
    }

    #[test]
    fn package_requires_exactly_one_of_output_or_dry_run() {
        let parent = scratch();
        let output = parent.path().join("package");
        let target = output.to_str().unwrap();
        let project = starter();

        for arguments in [
            &["package", project.as_str()][..],
            &["package", project.as_str(), "--output", target, "--dry-run"][..],
        ] {
            let (code, report) = json_report(arguments);
            assert_eq!(
                code,
                ExitCode::from(USAGE_EXIT),
                "{arguments:?}: {report:#}"
            );
            assert_eq!(report["ok"], false);
            assert_eq!(report["command"], "usage");
            assert_eq!(report["status"], "usage-error");
            assert_eq!(
                report["version"],
                registry_platform_buildinfo::DISPLAY_VERSION
            );
            assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
        }
        assert!(!output.exists(), "a refused package call writes nothing");

        let (code, stdout, stderr) = run(&[OsStr::new("package"), OsStr::new(&project)]);
        assert_eq!(code, ExitCode::from(USAGE_EXIT));
        assert!(stdout.is_empty(), "{stdout}");
        assert!(
            stderr.starts_with("error: missing required argument"),
            "{stderr}"
        );

        let (code, stdout, stderr) = run(&[
            OsStr::new("package"),
            OsStr::new(&project),
            OsStr::new("--output"),
            OsStr::new(target),
            OsStr::new("--dry-run"),
        ]);
        assert_eq!(code, ExitCode::from(USAGE_EXIT));
        assert!(stdout.is_empty(), "{stdout}");
        assert!(stderr.starts_with("error: conflicting use of"), "{stderr}");
        assert!(!output.exists());
    }

    #[test]
    fn package_writes_the_package_serve_verifies_and_dry_run_writes_nothing() {
        let parent = scratch();
        let project = parent.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let source_bytes = std::fs::read(format!("{}/{PROJECT_FILE}", starter())).unwrap();
        std::fs::write(project.join(PROJECT_FILE), &source_bytes).unwrap();
        let project_text = project.to_str().unwrap();

        let entries = |dir: &Path| {
            let mut names = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            names.sort();
            names
        };

        let output = parent.path().join("package");
        let target = output.to_str().unwrap();
        let (code, planned) =
            json_report(&["package", project_text, "--revision", "r1", "--dry-run"]);
        assert_eq!(code, ExitCode::SUCCESS, "{planned:#}");
        assert_eq!(planned["ok"], true);
        assert_eq!(planned["command"], "package");
        assert_eq!(planned["status"], "complete");
        assert_eq!(
            planned["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert_eq!(planned["dryRun"], true);
        assert!(planned.get("output").is_none(), "{planned:#}");
        assert_eq!(planned["revision"], "r1");
        assert_eq!(planned["files"], json!([PROJECT_FILE]));
        assert_eq!(planned["diagnostics"], json!([]));
        assert!(!output.exists(), "a dry run writes nothing");
        assert_eq!(entries(parent.path()), vec!["project"]);
        assert_eq!(entries(&project), vec![PROJECT_FILE]);
        assert_eq!(
            std::fs::read(project.join(PROJECT_FILE)).unwrap(),
            source_bytes
        );

        let (code, stdout, stderr) = run(&[
            OsStr::new("package"),
            OsStr::new(project_text),
            OsStr::new("--revision"),
            OsStr::new("r1"),
            OsStr::new("--dry-run"),
        ]);
        assert_eq!(code, ExitCode::SUCCESS, "{stderr}");
        assert!(stderr.is_empty(), "{stderr}");
        let digest = planned["packageDigest"].as_str().unwrap();
        assert!(
            stdout.contains(&format!("package digest: {digest}\n")),
            "{stdout}"
        );
        assert!(
            !stdout.contains("created:") && !stdout.contains("would create:"),
            "a dry run prints no created or blank output path: {stdout}"
        );
        assert!(
            stdout.lines().all(|line| !line.trim_end().ends_with(':')),
            "a dry run prints no blank path: {stdout}"
        );
        assert_eq!(entries(parent.path()), vec!["project"]);
        assert_eq!(entries(&project), vec![PROJECT_FILE]);

        let (code, report) = json_report(&[
            "package",
            project_text,
            "--output",
            target,
            "--revision",
            "r1",
        ]);
        assert_eq!(code, ExitCode::SUCCESS, "{report:#}");
        assert_eq!(report["command"], "package");
        assert_eq!(
            report["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert_eq!(report["dryRun"], false);
        assert_eq!(report["output"], target);
        assert_eq!(report["revision"], planned["revision"]);
        assert_eq!(report["files"], json!([PROJECT_FILE]));
        assert_eq!(report["packageDigest"], planned["packageDigest"]);
        let verified =
            registry_platform_config::verify_package(&output, &package_limits(), PACKAGE_COMMAND)
                .unwrap();
        assert_eq!(verified.digest(), report["packageDigest"]);
        assert_eq!(
            std::fs::read(output.join(PROJECT_FILE)).unwrap(),
            source_bytes
        );
        assert!(
            !output.join("runtime.example.yaml").exists(),
            "the package holds only the project file"
        );

        let unrevised_output = parent.path().join("package-unrevised");
        let (code, planned_unrevised) = json_report(&["package", project_text, "--dry-run"]);
        assert_eq!(code, ExitCode::SUCCESS, "{planned_unrevised:#}");
        assert_eq!(planned_unrevised["dryRun"], true);
        assert!(
            planned_unrevised.get("output").is_none(),
            "{planned_unrevised:#}"
        );
        let (code, written_unrevised) = json_report(&[
            "package",
            project_text,
            "--output",
            unrevised_output.to_str().unwrap(),
        ]);
        assert_eq!(code, ExitCode::SUCCESS, "{written_unrevised:#}");
        assert_eq!(written_unrevised["dryRun"], false);
        assert_eq!(
            written_unrevised.get("revision"),
            planned_unrevised.get("revision")
        );
        assert_eq!(
            written_unrevised["packageDigest"],
            planned_unrevised["packageDigest"]
        );
        assert_ne!(
            written_unrevised["packageDigest"], report["packageDigest"],
            "a revision changes the package digest"
        );

        let (code, report) = json_report(&["package", project_text, "--output", target]);
        assert_eq!(code, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert_eq!(report["diagnostics"][0]["code"], "package.refused");
        assert_eq!(report["diagnostics"][0]["path"], "--output");
        let output_action = report["diagnostics"][0]["suggestedAction"]
            .as_str()
            .unwrap();
        assert!(output_action.contains("--output"), "{output_action}");
        assert!(!output_action.contains("--revision"), "{output_action}");
    }

    #[test]
    fn package_refused_points_to_revision_output_or_project() {
        let parent = scratch();
        let project = starter();
        let output = parent.path().join("package");
        let target = output.to_str().unwrap();

        for arguments in [
            &["package", project.as_str(), "--dry-run", "--revision", ""][..],
            &[
                "package",
                project.as_str(),
                "--output",
                target,
                "--revision",
                " bad ",
            ][..],
        ] {
            let (code, report) = json_report(arguments);
            assert_eq!(
                code,
                ExitCode::from(DOMAIN_REFUSAL_EXIT),
                "{arguments:?}: {report:#}"
            );
            assert_eq!(report["diagnostics"][0]["code"], "package.refused");
            assert_eq!(report["diagnostics"][0]["path"], "--revision");
            let action = report["diagnostics"][0]["suggestedAction"]
                .as_str()
                .unwrap();
            assert!(action.contains("--revision"), "{action}");
            assert!(!action.contains("--output"), "{action}");
        }
        assert!(!output.exists(), "a refused revision writes nothing");

        let dry_run_args = PackageArgs {
            project: PathBuf::from(&project),
            output: None,
            revision: None,
            dry_run: true,
        };
        let empty_error = plan_package(
            &dry_run_args.project,
            &BTreeMap::new(),
            None,
            &package_limits(),
            PACKAGE_COMMAND,
        )
        .unwrap_err();
        let outcome = package_refusal(&dry_run_args, &empty_error);
        assert_eq!(outcome.exit, DOMAIN_REFUSAL_EXIT);
        assert_eq!(outcome.report["diagnostics"][0]["code"], "package.refused");
        assert_eq!(outcome.report["diagnostics"][0]["path"], "project");
        let action = outcome.report["diagnostics"][0]["suggestedAction"]
            .as_str()
            .unwrap();
        assert!(action.contains("project"), "{action}");
        assert!(!action.contains("--output"), "{action}");
        assert!(!action.contains("--revision"), "{action}");
    }

    #[test]
    fn version_prints_one_plain_line_in_human_and_json_modes() {
        let expected = format!(
            "documentsctl {}\n",
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        for arguments in [
            &[OsStr::new("--version")][..],
            &[OsStr::new("-V")][..],
            &[
                OsStr::new("--format"),
                OsStr::new("json"),
                OsStr::new("--version"),
            ][..],
            &[OsStr::new("--format=json"), OsStr::new("--version")][..],
        ] {
            let (code, stdout, stderr) = run(arguments);
            assert_eq!(code, ExitCode::SUCCESS, "{arguments:?}: {stderr}");
            assert_eq!(stdout, expected, "{arguments:?}");
            assert!(stderr.is_empty(), "{arguments:?}: {stderr}");
        }
    }

    #[test]
    fn json_reports_carry_ordered_envelope_version_and_diagnostics() {
        let parent = scratch();
        let init_dir = parent.path().join("project");
        let empty_dir = parent.path().join("empty");
        std::fs::create_dir(&empty_dir).unwrap();
        let init_target = init_dir.to_str().unwrap();
        let empty_target = empty_dir.to_str().unwrap();

        type ReportCase<'a> = (&'a str, ExitCode, bool, &'a str, &'a str, &'a [&'a str]);
        let cases: [ReportCase<'_>; 4] = [
            (
                "success without command diagnostics",
                ExitCode::SUCCESS,
                true,
                "init",
                "complete",
                &["init", init_target],
            ),
            (
                "domain refusal",
                ExitCode::from(DOMAIN_REFUSAL_EXIT),
                false,
                "init",
                "domain-refusal",
                &["init", init_target],
            ),
            (
                "usage error",
                ExitCode::from(USAGE_EXIT),
                false,
                "usage",
                "usage-error",
                &["check"],
            ),
            (
                "operational failure",
                ExitCode::from(OPERATIONAL_FAILURE_EXIT),
                false,
                "check",
                "operational-failure",
                &["check", empty_target],
            ),
        ];

        for (label, expected_exit, expected_ok, expected_command, expected_status, arguments) in
            cases
        {
            let mut all = vec![OsStr::new("--format"), OsStr::new("json")];
            all.extend(arguments.iter().map(OsStr::new));
            let (code, stdout, stderr) = run(&all);
            assert_eq!(code, expected_exit, "{label}: {stdout} {stderr}");
            assert!(stderr.is_empty(), "{label}: {stderr}");
            let expected_head = format!(
                concat!(
                    "{{\n  \"ok\": {},\n  \"command\": \"{}\",\n  \"status\": \"{}\",\n",
                    "  \"apiVersion\": \"{}\",\n",
                    "  \"kind\": \"{}\",\n",
                    "  \"version\": \"{}\","
                ),
                expected_ok,
                expected_command,
                expected_status,
                registry_documents_core::DOCUMENTS_CTL_REPORT_API_VERSION,
                registry_documents_core::DOCUMENTS_CTL_REPORT_KIND,
                registry_platform_buildinfo::DISPLAY_VERSION,
            );
            assert!(
                stdout.starts_with(&expected_head),
                "{label}: expected head:\n{expected_head}\nactual:\n{stdout}"
            );
            let report: Value = serde_json::from_str(&stdout).unwrap();
            let diagnostics = report["diagnostics"]
                .as_array()
                .expect("every JSON report carries a diagnostics array");
            if expected_ok {
                assert!(diagnostics.is_empty(), "{label}: {report:#}");
            } else {
                assert!(!diagnostics.is_empty(), "{label}: {report:#}");
            }
        }
    }

    #[test]
    fn package_refuses_a_project_its_reader_refuses() {
        let project = scratch();
        let starter = std::fs::read_to_string(format!("{}/{PROJECT_FILE}", starter())).unwrap();
        std::fs::write(
            project.path().join(PROJECT_FILE),
            starter.replacen(
                "kind: DocumentsProject",
                "kind: DocumentsProject\nunexpected: true",
                1,
            ),
        )
        .unwrap();
        let output = project.path().join("package");
        let (code, report) = json_report(&[
            "package",
            project.path().to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ]);
        assert_eq!(code, ExitCode::from(DOMAIN_REFUSAL_EXIT), "{report:#}");
        assert!(report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| diagnostic["path"] == "/unexpected"));
        assert!(!output.exists());
        let missing = scratch();
        let (code, report) = json_report(&[
            "package",
            missing.path().to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ]);
        assert_eq!(code, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
        assert_eq!(report["diagnostics"][0]["code"], "project.unreadable");
    }

    #[test]
    fn a_database_command_refuses_the_package_before_reaching_the_database() {
        // The starter runtime names a package root that does not exist on
        // this machine, so each command stops at the package, as serve does.
        for command in [
            vec!["plan"],
            vec!["apply"],
            vec!["status"],
            vec!["verification", "list"],
            vec![
                "verification",
                "replay",
                "--version-id",
                "00000000-0000-4000-8000-000000000001",
                "--expected-generation",
                "1",
                "--reason-code",
                "dependency-restored",
            ],
        ] {
            let runtime = starter_runtime();
            let mut arguments = command.clone();
            arguments.extend(["--runtime-config", runtime.as_str()]);
            let (code, report) = json_report(&arguments);
            assert_ne!(code, ExitCode::SUCCESS, "{command:?}: {report:#}");
            assert_eq!(
                report["command"],
                if command[0] == "verification" {
                    command[..2].join(" ")
                } else {
                    command[0].to_owned()
                }
            );
            assert_eq!(report["ok"], false);
            let diagnostics = report["diagnostics"].as_array().unwrap();
            assert!(!diagnostics.is_empty(), "{command:?}");
            assert!(diagnostics
                .iter()
                .all(|diagnostic| diagnostic["suggestedAction"].is_string()));
        }
    }

    #[test]
    fn a_missing_runtime_configuration_is_an_operational_failure() {
        let directory = scratch();
        let missing = directory.path().join("runtime.yaml");
        let (code, report) = json_report(&["plan", "--runtime-config", missing.to_str().unwrap()]);
        assert_eq!(code, ExitCode::from(OPERATIONAL_FAILURE_EXIT), "{report:#}");
        assert_eq!(report["command"], "plan");
        assert_eq!(report["status"], "operational-failure");
    }

    #[test]
    fn database_commands_need_a_runtime_configuration() {
        for command in [
            &["plan"][..],
            &["apply"],
            &["status"],
            &["verification", "list"],
        ] {
            let (code, report) = json_report(command);
            assert_eq!(code, ExitCode::from(USAGE_EXIT), "{command:?}");
            assert_eq!(report["status"], "usage-error");
            assert_eq!(report["diagnostics"][0]["code"], "usage.invalid");
        }
    }

    #[test]
    fn the_dead_letter_listing_is_bounded() {
        let runtime = starter_runtime();
        for limit in ["0", "501", "x"] {
            let (code, report) = json_report(&[
                "verification",
                "list",
                "--runtime-config",
                &runtime,
                "--limit",
                limit,
            ]);
            assert_eq!(code, ExitCode::from(USAGE_EXIT), "{limit}: {report:#}");
            assert!(
                report["diagnostics"][0]["message"]
                    .as_str()
                    .unwrap()
                    .contains("--limit"),
                "{report:#}"
            );
        }
        let parsed = Cli::try_parse_from([
            "documentsctl",
            "verification",
            "list",
            "--runtime-config",
            "r.yaml",
        ])
        .unwrap();
        let Command::Verification(VerificationCommand::List(args)) = parsed.command else {
            panic!("a listing");
        };
        assert_eq!(args.limit, DEFAULT_DEAD_LETTER_LISTING);
        assert!(Cli::try_parse_from([
            "documentsctl",
            "verification",
            "list",
            "--runtime-config",
            "r.yaml",
            "--limit",
            "500",
        ])
        .is_ok());
    }

    #[test]
    fn a_replay_names_one_version_and_the_generation_it_expects() {
        let runtime = starter_runtime();
        let version = "00000000-0000-4000-8000-000000000001";
        for arguments in [
            vec![
                "verification",
                "replay",
                "--runtime-config",
                &runtime,
                "--reason-code",
                "dependency-restored",
                "--expected-generation",
                "1",
            ],
            vec![
                "verification",
                "replay",
                "--runtime-config",
                &runtime,
                "--reason-code",
                "dependency-restored",
                "--version-id",
                version,
            ],
            vec![
                "verification",
                "replay",
                "--runtime-config",
                &runtime,
                "--reason-code",
                "dependency-restored",
                "--version-id",
                "not-a-uuid",
                "--expected-generation",
                "1",
            ],
            vec![
                "verification",
                "replay",
                "--runtime-config",
                &runtime,
                "--reason-code",
                "dependency-restored",
                "--version-id",
                version,
                "--expected-generation",
                "0",
            ],
        ] {
            let (code, report) = json_report(&arguments);
            assert_eq!(
                code,
                ExitCode::from(USAGE_EXIT),
                "{arguments:?}: {report:#}"
            );
            assert!(
                !report.to_string().contains("not-a-uuid"),
                "a refused value is not repeated"
            );
        }
    }

    #[test]
    fn every_refusal_code_names_its_own_next_step() {
        for code in [
            "documentsctl.activation.not-activated",
            "documentsctl.activation.package-not-active",
            "documentsctl.activation.database-id-mismatch",
            "documentsctl.activation.policy-undeclared",
            "documentsctl.activation.role-mode-weakened",
            "documentsctl.activation.grants-stale",
            "documentsctl.activation.ledger-unreadable",
            "documentsctl.activation.schema-newer",
            "documentsctl.activation.schema-invalid",
            "documentsctl.activation.schema-unresolved",
            "documentsctl.activation.invalid-reference",
            "documents.verification.not-found",
            "documents.verification.not-dead-lettered",
            "documents.verification.stale-generation",
            "documents.verification.changed",
            "documents.verification.outcome-unknown",
            "documents.verification.removal-requested",
            "documents.erasure.not-found",
            "documents.erasure.not-dead-lettered",
            "documents.erasure.stale-generation",
            "documents.erasure.changed",
            "documents.erasure.outcome-unknown",
            "audit.unconfirmed",
            "audit.unavailable",
            "package.outcome-unknown",
            "database.unavailable",
            "operator.generation-mismatch",
            "operator.not-dead-lettered",
            "operator.not-recoverable",
            "operator.erasure-discard-refused",
            "profile.not-authorized",
            "authentication.refused",
            "service.unavailable",
            "documentsctl.service.unreachable",
            "documentsctl.service.protocol",
            "documentsctl.service.development-peer",
            "documentsctl.connection.invalid",
            "documentsctl.token.unreadable",
            "documentsctl.token.invalid",
            "documentsctl.ca.unreadable",
        ] {
            let fallback = guidance("unlisted.code", DOMAIN_REFUSAL_EXIT);
            assert_ne!(guidance(code, DOMAIN_REFUSAL_EXIT), fallback, "{code}");
        }
    }

    #[test]
    fn human_output_prints_the_result_and_each_refusal_with_its_next_step() {
        let parent = scratch();
        let directory = parent.path().join("project");
        let target = directory.as_os_str();
        let (code, stdout, stderr) = run(&[OsStr::new("init"), target]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(stdout.starts_with("created: "), "{stdout}");
        assert!(stdout.contains("\n  documents.yaml\n"), "{stdout}");
        assert!(stderr.is_empty(), "{stderr}");
        let (code, stdout, stderr) = run(&[OsStr::new("init"), target]);
        assert_eq!(code, ExitCode::from(DOMAIN_REFUSAL_EXIT));
        assert!(stdout.is_empty(), "{stdout}");
        assert_eq!(
            stderr,
            "documentsctl init refused the input.\n\
             error[init.exists] /: the directory already exists; init never overwrites\n  \
             next: Name a directory that does not exist yet, then rerun documentsctl init.\n"
        );
    }
}
