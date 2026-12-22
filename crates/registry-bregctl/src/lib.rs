// SPDX-License-Identifier: Apache-2.0
//! Deterministic Base Registry Engine project checking and artifact generation.
//!
//! This crate owns filesystem orchestration and report rendering only. Model
//! parsing, validation, compilation, and artifact generation remain in
//! `breg`.

use anstream::AutoStream;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use clap::{ArgGroup, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use registry_breg::compiler::module_digest_with_assets;
use registry_breg::contract::{FieldTypeSource, ModuleAssetSource, ModuleLockSource};
use registry_breg::migration_plan::open_work::{
    classify_open_work, review_authority_absent_warning, OpenWorkDecision,
};
use registry_breg::migration_plan::{ReviewedMigrationError, ReviewedMigrationRecovery};
use registry_breg::open_work_report::OpenProposalImpact;
use registry_breg::package::{
    inspect_package_integrity_with_verified_envelope, load_predecessor_rehearsal_baseline,
    verify_shared_package, CompiledRegistryChangeClass, MigrationInspectionPlanKind,
    MigrationInspectionSummary, PackageBuildRequest, PackageError, PackageLoadContext,
    PackageMigrationPlanInput, PackageModuleSource, PackageSourceFile, PreparedPackage,
    FIXTURE_JOURNEYS_PATH, MAX_PACKAGE_SOURCE_FILE_BYTES, MAX_RHAI_PLANNER_PATH_BYTES,
    MAX_RHAI_PLANNER_SOURCE_BYTES,
};
use registry_breg::postgres::{BaselineFingerprintDrift, MigrationRehearsalError};
use registry_breg::runtime_config::RuntimeConfigError;
use registry_breg::timer_activation_preview::TimerActivationPreview;
use registry_breg::tooling::{classify_registry_diff, CompiledRegistryDiff, DiffClassification};
use registry_breg::{
    compile_project_with_assets, parse_module_yaml, parse_project_yaml, CompileFailure,
    CompileProfile, CompiledRegistry, Diagnostic, DiagnosticSeverity, GeneratedArtifact,
    GeneratedArtifacts, RegistryModule, RegistryProject,
};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use registry_platform_config::PackageDigestMismatch;
use registry_platform_hooks::HookHandlerSource;
use serde::Serialize;
use serde_json::{json, Value};

mod action_handler_test;
mod active_registry;
mod apply_lifecycle;
mod check;
mod consent_module;
mod data_lifecycle;
mod doctor;
mod examples;
mod explain_report;
mod field_encryption;
mod field_encryption_lifecycle;
mod file_check;
mod history_erasure_lifecycle;
mod history_rebaseline_lifecycle;
mod hook_lifecycle;
mod identity_facts;
mod import_authority_lifecycle;
mod init_from_model;
mod instance_claim_lifecycle;
mod junit;
mod local_files;
mod migration_draft;
mod module_lock_patch;
mod package_inspection;
mod package_lifecycle;
mod prepare_source;
mod proposal_retention;
mod provision;
mod reconcile_lifecycle;
mod report;
mod review_recovery;
mod reviewed_migrations;
mod safe_path;
mod selected_binary;
mod starters;
mod statistics_lifecycle;
mod status_extract;
mod test_lifecycle;
mod timer_operator_lifecycle;
#[cfg(feature = "schema")]
pub mod tool_schema;

use active_registry::ActiveRegistryError;
use apply_lifecycle::{
    ApplyLifecycleActivation, ApplyLifecycleError, ApplyLifecycleRequest, PlanLifecycleRequest,
};
use data_lifecycle::{
    DataExportRequest, DataImportRequest, DataLifecycleError, DataRunCancelOutcome,
    DataRunCancelRequest, DataRunListOutcome, DataRunListRequest, DataValidateRequest,
    ExportPairState,
};
use field_encryption_lifecycle::{
    FieldEncryptionEraseHistoryLifecycleError, FieldEncryptionEraseHistoryLifecycleOutcome,
    FieldEncryptionEraseHistoryLifecycleRequest, FieldEncryptionPreflightLifecycleError,
    FieldEncryptionPreflightLifecycleOutcome, FieldEncryptionPreflightLifecycleRequest,
};
use history_erasure_lifecycle::{
    HistoryErasureLifecycleError, HistoryErasureLifecycleOutcome, HistoryErasureLifecycleRequest,
};
use history_rebaseline_lifecycle::{
    HistoryRebaselineLifecycleError, HistoryRebaselineLifecycleOutcome,
    HistoryRebaselineLifecycleRequest,
};
use hook_lifecycle::{
    HookDiscardOutcome, HookLifecycleError, HookListOutcome, HookReplayOutcome, HookSampleOutcome,
};
use import_authority_lifecycle::ImportAuthorityCliError;
use instance_claim_lifecycle::InstanceClaimCliError;
use package_inspection::{
    inspect_baseline_package, inspect_baseline_rehearsal, inspect_runtime_package,
    inspect_runtime_predecessor_rehearsal_baseline, RuntimePackageInspectionError,
};
use package_lifecycle::PackageLifecycleError;
use proposal_retention::{
    ProposalRetentionCliError, ProposalRetentionDryRunOutcome, ProposalRetentionEraseOutcome,
    ProposalRetentionListOutcome,
};
use reconcile_lifecycle::{
    ReconcileLifecycleError, ReconcileLifecycleOutcome, ReconcileLifecycleRequest,
};
use registry_breg::data::DataError;
use registry_breg::migration_reconcile::{
    ReconcileError, ReconcileOutcome, UNRESOLVABLE_STEPS_COMMITTED,
    UNRESOLVABLE_TARGET_FIELD_KEY_BOUND,
};
use registry_breg_client::{
    BRegIngestionBlockedReason, BRegIngestionRunStatus, BRegReleaseStatus, BRegWithdrawalReason,
    RegistryRecordCollectionResponse,
};
use review_recovery::{
    ProposalCancellationOutcome, ReviewRecoveryCliError, ReviewRecoveryOperation,
    ReviewRecoveryOutcome,
};
use safe_path::{EntryStat, SafeDir, SafeEntry, SafePathError, MAX_REMOVE_TREE_DEPTH};
use statistics_lifecycle::{
    StatisticsLifecycleError, StatisticsPublishRequest, StatisticsWithdrawRequest,
};
use test_lifecycle::{TestLifecycleError, TestLifecycleRequest};

use registry_platform_config::{declared, DeclaredPosture, Posture, PostureSource};

fn peer_policy(posture: DeclaredPosture) -> registry_platform_httputil::PeerPolicy {
    match posture.posture {
        Posture::Production => registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        Posture::Development => registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer,
    }
}

const DEFAULT_POSTURE: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

#[derive(Debug, Default, Args)]
struct PostureArgs {
    /// Declared posture: development or production. Unset means production.
    #[arg(long = "posture", value_name = "POSTURE")]
    flag: Option<String>,
}

const DOMAIN_REFUSAL_EXIT: u8 = 1;
const USAGE_EXIT: u8 = 2;
const OPERATIONAL_FAILURE_EXIT: u8 = 3;

/// The `apiVersion` every `--format json` report opens with.
pub const CTL_REPORT_API_VERSION: &str = "id.registrystack.org/formats/breg/ctl-report/v1alpha1";
/// The `kind` every `--format json` report opens with.
pub const CTL_REPORT_KIND: &str = "BRegCtlReport";

/// Write one `--format json` report. Every command writes its report through
/// here, so no command names the format itself and none can leave it out.
fn write_ctl_report<T: Serialize + ?Sized>(
    format: OutputFormat,
    stdout: &mut dyn Write,
    report: &T,
) -> serde_json::Result<()> {
    write_ctl_report_with_settings(format, stdout, report, None)
}

/// [`write_ctl_report`] that also lists `explicit_settings`, the explicit
/// production settings a checked runtime file states, when given.
fn write_ctl_report_with_settings<T: Serialize + ?Sized>(
    format: OutputFormat,
    stdout: &mut dyn Write,
    report: &T,
    explicit_settings: Option<Vec<registry_cli_report::ExplicitSettingLine>>,
) -> serde_json::Result<()> {
    let mut value = serde_json::to_value(report)?;
    let members = value.as_object_mut().ok_or_else(|| {
        serde_json::Error::io(io::Error::other("a BReg command report must be an object"))
    })?;
    members.insert("apiVersion".to_owned(), json!(CTL_REPORT_API_VERSION));
    members.insert("kind".to_owned(), json!(CTL_REPORT_KIND));
    if let Some(diagnostics) = members.remove("findings") {
        if members
            .insert("diagnostics".to_owned(), diagnostics)
            .is_some()
        {
            return Err(serde_json::Error::io(io::Error::other(
                "a BReg command supplied two diagnostic arrays",
            )));
        }
    }
    let report =
        registry_cli_report::Report::new(&value, registry_platform_buildinfo::DISPLAY_VERSION)
            .map_err(|error| serde_json::Error::io(io::Error::other(error)))?;
    let mut report = match format {
        OutputFormat::JsonWithPosture(posture) => report.with_posture(posture),
        _ => report,
    };
    if let Some(settings) = explicit_settings {
        report = report.explicit_settings(settings);
    }
    serde_json::to_writer_pretty(stdout, &report)
}
// Keep ctl-authored project and module source capture aligned with the
// schema-test package rederivation ceiling so source-size refusals occur
// before runtime secret resolution or database rehearsal. Broader package-file
// limits still apply to fixture journeys and generated package artifacts.
const AUTHORED_SOURCE_REDERIVATION_MAX_BYTES: u64 = 1024 * 1024;
const MAX_DERIVED_SQL_ASSET_BYTES: u64 = 256 * 1024;
const MAX_PLANNER_TEST_REQUEST_BYTES: u64 = 64 * 1024;
const PLANNER_TEST_DEADLINE: Duration = Duration::from_secs(1);
/// The recovery `doctor` names for a database a pre-1.0 release installed,
/// which `plan`, `apply`, and the maintenance commands name too.
pub(crate) const PRE_1_0_SCHEMA_RECOVERY: &str = "the database uses the attachment verification schema of a pre-1.0 release, which this release cannot upgrade in place: keep the registry stopped, create a fresh database, rebuild the package with this release's bregctl test and bregctl package, and run bregctl apply --package DIR --initial against it; a backup of this database carries the same schema";
const UNRECOGNIZED_DATABASE_RECOVERY: &str = "the database does not match this BReg release's catalog and activation ledger; verify the binary, package and database pairing, or restore a verified backup. Retired registry models require a new database. Nothing was changed";
static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Parser)]
#[command(
    name = "bregctl",
    after_help = "Use rstack dev to run a local BReg project.",
    version = registry_platform_buildinfo::DISPLAY_VERSION,
    about = "Base Registry Engine project checking and deterministic generation"
)]
struct Cli {
    /// Emit the selected command's report in this format. Only test writes JUnit XML.
    #[arg(long, value_enum, global = true, default_value_t)]
    format: OutputFormat,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Send one raw HTTP request to a configured or ready local Base Registry Engine.
    Api(Box<registry_cli_api::ApiArgs>),
    /// List the first page of visible records in this project's local development run.
    List {
        /// Record type API route.
        route: String,
        /// Test person named in the run's dev.yaml.
        #[arg(long = "as")]
        person: String,
    },
    /// Manage named Base Registry Engine API connections.
    Connection {
        #[command(subcommand)]
        command: registry_cli_api::ConnectionCommand,
    },
    /// Run Base Registry Engine with the selected runtime.
    Serve(ServeArgs),
    /// Operate the optional citizen-facing MCP gateway.
    Mcp(McpArgs),
    /// Operate the optional citizen review page.
    Review(ReviewArgs),
    /// Create an authoring project in a new directory: a domain-neutral example,
    /// one derived from a local model or PublicSchema with `--from`, or a shipped
    /// starter with `--template`.
    Init(InitArgs),
    /// Check a Base Registry Engine authoring project, package, tool file, or runtime
    /// file without opening a database.
    Check(CheckArgs),
    /// Maintain deterministic authoring project metadata.
    Project(ProjectArgs),
    /// Add generated modules to an authoring project.
    Module(ModuleArgs),
    /// Write selected compiler artifacts to a new directory.
    Generate(GenerateArgs),
    /// List or explicitly run retained local teaching examples.
    Examples(examples::ExamplesArgs),
    /// Inspect or prepare an exact lookup-only Evidence source for an rstack dev project.
    PrepareSource(prepare_source::PrepareSourceArgs),
    #[command(name = "rstack-dev", hide = true)]
    RstackDev(registry_rstack_dev::Args),
    /// Explain compiled model, access, route, or event inventories.
    Explain(ExplainArgs),
    /// Compare an authoring candidate with a rederived closed package.
    Diff(DiffArgs),
    /// Build a deterministic production-profile package from a tested candidate.
    ///
    /// The package is the promotable unit `bregctl apply` activates: it is built from a project
    /// `bregctl test` passed, so it needs that run's --test-receipt. `caseworkctl package` is a
    /// different verb that writes a Casework project's checked policy to its own package.
    Package(PackageCommandArgs),
    /// Execute the production schema-test journey suite for one package candidate.
    Test(TestArgs),
    /// Apply one built package using the configured migration authority.
    Apply(ApplyArgs),
    /// Report what `bregctl apply` would activate for one package, running its checks without changing the database.
    ///
    /// A plan uses the migration credential, because apply's checks read what only the migration
    /// role may read. It rolls back every check it runs, appends no audit entry, and holds the
    /// apply lock while it checks. Pending changes exit 0; a refusal exits 1 and names the fix.
    Plan(PlanArgs),
    /// Report the active package and the activation ledger the database records.
    ///
    /// Status reads as the migration role in one read-only transaction and takes no apply lock,
    /// so it answers while an apply runs.
    Status(StatusArgs),
    /// Create the PostgreSQL roles, database and schemas a Registry needs, from its runtime file.
    ///
    /// The runtime file's two database URLs name both roles, the database and both passwords.
    /// The administrator URL comes from a file or an environment variable, never from the command
    /// line. The command grants the runtime role CONNECT on the database: apply grants the rest.
    /// With --package, a package that needs PostGIS also gets its schema, extension and
    /// bounding-box role, which CREATE EXTENSION postgis needs a superuser for, and both roles
    /// get USAGE on the PostGIS schema.
    Provision(ProvisionCommand),
    /// Inspect and operate native Record timers through bounded audited commands.
    Timer(timer_operator_lifecycle::TimerArgs),
    /// Verify configured startup dependencies without binding a listener.
    Doctor(DoctorArgs),
    /// Verify one configured package without opening runtime dependencies.
    Verify(VerifyArgs),
    /// Inspect configured migration lifecycle metadata.
    Migration(MigrationArgs),
    /// Run bounded, audited retained-history maintenance.
    History(HistoryArgs),
    /// Validate, import, or export data through authenticated Registry HTTP APIs.
    Data(DataArgs),
    /// Publish or withdraw statistical releases through authenticated Registry HTTP APIs.
    Statistics(StatisticsArgs),
    /// Inspect and operate configured hook deliveries.
    Hook(HookArgs),
    /// Inspect and erase eligible Proposal retention detail.
    ProposalRetention(ProposalRetentionArgs),
    /// Recover a lost review or retry a blocked automatic application.
    ReviewRecovery(ReviewRecoveryArgs),
    /// Preview or erase expired protected action Evidence using configured migration authority.
    EvidenceRetention(EvidenceRetentionArgs),
    /// Preview or drop expired idempotency responses using configured migration authority.
    IdempotencyRetention(IdempotencyRetentionArgs),
    /// Inspect or purge cached external projection values using configured migration authority.
    ExternalProjection(ExternalProjectionArgs),
    /// Open, close, and list the authorities that bound `import` runs.
    ImportAuthority(ImportAuthorityArgs),
    /// Inspect and adopt the claim naming the database the Registry serves from.
    InstanceClaim(InstanceClaimArgs),
    /// Maintain field-encryption key material.
    FieldEncryption(FieldEncryptionArgs),
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Runtime configuration file passed unchanged to the Base Registry Engine runtime.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// BReg runtime executable for an unmanaged installation.
    #[arg(long, hide = true, env = "BREG_BIN", value_name = "BINARY")]
    breg_bin: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct McpArgs {
    /// MCP gateway executable for an unmanaged installation.
    #[arg(long, hide = true, env = "BREG_MCP_BIN", value_name = "BINARY")]
    breg_mcp_bin: Option<PathBuf>,

    #[command(subcommand)]
    command: SupportingServiceCommand,
}

#[derive(Debug, Args)]
struct ReviewArgs {
    /// Review page executable for an unmanaged installation.
    #[arg(long, hide = true, env = "BREG_REVIEW_BIN", value_name = "BINARY")]
    breg_review_bin: Option<PathBuf>,

    #[command(subcommand)]
    command: SupportingServiceCommand,
}

#[derive(Debug, Subcommand)]
enum SupportingServiceCommand {
    /// Check the runtime file offline, reading no secret and opening no socket.
    Check(SupportingServiceCheckArgs),
    /// Serve until terminated.
    Serve(SupportingServiceServeArgs),
}

#[derive(Debug, Args)]
struct SupportingServiceCheckArgs {
    #[command(flatten)]
    posture: PostureArgs,

    /// Runtime configuration file to check.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    /// Exit 1 when a warning is reported.
    /// Development posture listings do not count.
    #[arg(long)]
    deny_warnings: bool,

    /// Fill environment expressions while checking the runtime file.
    #[arg(long)]
    environment: bool,
}

#[derive(Debug, Args)]
struct SupportingServiceServeArgs {
    #[command(flatten)]
    posture: PostureArgs,

    /// Runtime configuration file for the service.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,
}

#[derive(Debug, Args)]
struct FieldEncryptionArgs {
    #[command(subcommand)]
    command: FieldEncryptionCommand,
}

#[derive(Debug, Subcommand)]
enum FieldEncryptionCommand {
    /// Write one fresh base64 data key for the local-file provider. The key
    /// never reaches standard output and an existing file is never overwritten.
    Keygen(FieldEncryptionKeygenArgs),

    /// Report what one reviewed backfill apply would do, before running it:
    /// value-free counts per covered field, the descriptor's explicit history
    /// choice, and the record names a unique blind index would refuse.
    Preflight(FieldEncryptionPreflightArgs),

    /// Erase the retained plaintext history of flips that declared
    /// erase-and-rebaseline, then restore snapshot coverage with one
    /// rebaseline. Runs only after the flip's package is active.
    EraseHistory(FieldEncryptionEraseHistoryArgs),
}

#[derive(Debug, Args)]
struct FieldEncryptionKeygenArgs {
    /// Absolute output path for the base64 data key (written 0600, parents 0700).
    #[arg(long)]
    output: PathBuf,
}

#[derive(Debug, Args)]
struct FieldEncryptionPreflightArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Absolute directory of the verified successor package the operator
    /// plans to apply.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    package: PathBuf,
}

#[derive(Debug, Args)]
struct FieldEncryptionEraseHistoryArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Absolute owner-only JSON erase-history request file.
    ///
    /// Read through the parent directory this path resolves to, so a `..`
    /// component is refused. The file must carry no group or other permission
    /// bits, because it authorizes destroying retained history.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    request_file: PathBuf,
}

#[derive(Debug, Args)]
struct EvidenceRetentionArgs {
    #[command(subcommand)]
    command: EvidenceRetentionCommand,
}

#[derive(Debug, Subcommand)]
enum EvidenceRetentionCommand {
    /// Count expired Evidence uses, or delete their assertion bytes and verification context with --apply. Receipts remain replayable.
    EraseExpired(EvidenceRetentionEraseArgs),
}

#[derive(Debug, Args)]
struct EvidenceRetentionEraseArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,
    /// RFC 3339 expiry cutoff, no later than the current time.
    #[arg(long)]
    before: String,

    /// Erase expired Evidence. Without this flag, only report what would be erased.
    #[arg(long)]
    apply: bool,
}

#[derive(Debug, Args)]
struct IdempotencyRetentionArgs {
    #[command(subcommand)]
    command: IdempotencyRetentionCommand,
}

#[derive(Debug, Subcommand)]
enum IdempotencyRetentionCommand {
    /// Count receipts past their horizon, or drop their held responses with --apply. Every key stays spent and a retry is still refused.
    EraseExpired(IdempotencyRetentionEraseArgs),
}

#[derive(Debug, Args)]
struct IdempotencyRetentionEraseArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,
    /// RFC 3339 cutoff, no later than the current time. Includes responses whose horizon passed at or before it.
    #[arg(long)]
    before: String,

    /// Drop expired responses. Without this flag, only report what would be dropped.
    #[arg(long)]
    apply: bool,
}

#[derive(Debug, Args)]
struct ExternalProjectionArgs {
    #[command(subcommand)]
    command: ExternalProjectionCommand,
}

#[derive(Debug, Subcommand)]
enum ExternalProjectionCommand {
    /// Report one projection's scope, refresh outcome counts and snapshot counts; reads no source values.
    Inspect(ExternalProjectionTargetArgs),
    /// Report what purging the scope would erase, or with `--apply` end the scope and delete its cached rows; after `--apply`, the projection stays unavailable until each replica restarts and binds again.
    Purge(ExternalProjectionPurgeArgs),
}

#[derive(Debug, Args)]
struct ExternalProjectionTargetArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,
    /// Indexed external projection ID declared by the active package.
    #[arg(long, value_name = "ID")]
    projection: String,
}

#[derive(Debug, Args)]
struct ExternalProjectionPurgeArgs {
    #[command(flatten)]
    target: ExternalProjectionTargetArgs,
    /// End the scope and delete its cached rows. Without it, only report what would be purged.
    #[arg(long)]
    apply: bool,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// New directory that will receive the project closure.
    #[arg(value_name = "DESTINATION")]
    destination: PathBuf,
    /// Import a local LinkML file (.yaml, .yml, .linkml) or JSON Schema
    /// object (.json) with restricted fields. Use `publicschema` for the
    /// embedded model and choose its properties at the terminal or with a selection.
    #[arg(long, value_name = "MODEL")]
    from: Option<PathBuf>,
    /// A PublicSchema selection document naming the concepts and properties to derive;
    /// the written project echoes one under `model/selection.yaml`.
    #[arg(
        long,
        value_name = "FILE",
        requires = "from",
        conflicts_with = "selection_preset"
    )]
    selection: Option<PathBuf>,
    /// Use a selection shipped with the model, for example
    /// `--from publicschema --selection-preset household`.
    #[arg(long, value_name = "NAME", requires = "from")]
    selection_preset: Option<String>,
    /// Write one of the shipped starter registry projects verbatim instead
    /// of the plain example or a project derived from `--from`.
    #[arg(
        long,
        value_name = "ID",
        value_parser = starters::value_parser(),
        conflicts_with_all = ["from", "selection", "selection_preset"]
    )]
    template: Option<String>,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("checked")
        .required(true)
        .multiple(true)
        .args(["project", "package", "file"])
))]
struct CheckArgs {
    /// Base Registry Engine project directory.
    #[arg(value_name = "PROJECT")]
    project: Option<PathBuf>,

    /// Closed package to verify against its sums, reporting the registry revision it rederives.
    #[arg(
        long,
        value_name = "DIRECTORY",
        conflicts_with_all = ["project", "file", "production", "require_package_closure", "runtime_config"]
    )]
    package: Option<PathBuf>,

    /// One tool file to check on its own, read by its kind: journeys, schema-test
    /// credentials or receipt, a data checkpoint or import state, a migration descriptor,
    /// rehearsal receipt or backup binding, a model selection,
    /// example scenarios, session state or source preparation file. No secret, database,
    /// or network is read. With PROJECT, journeys are checked against that project.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["production", "require_package_closure", "runtime_config"])]
    file: Option<PathBuf>,

    /// Compatibility shorthand for production posture and package closure.
    #[arg(long, hide = true)]
    production: bool,
    /// Require exact package input closure. Requires production posture.
    #[arg(long)]
    require_package_closure: bool,
    /// Exit 1 when a warning is reported.
    /// Development posture listings do not count.
    #[arg(long)]
    deny_warnings: bool,
    /// Runtime configuration file.
    #[arg(long, value_name = "FILE")]
    runtime_config: Option<PathBuf>,

    #[command(flatten)]
    posture: PostureArgs,
    /// Fill `${NAME}` expressions in the runtime file from the process environment and
    /// check the values they produce. Without it, each expression is checked by syntax
    /// and position only.
    #[arg(long, requires = "runtime_config")]
    environment: bool,
}

#[derive(Debug, Args)]
struct ModuleArgs {
    #[command(subcommand)]
    command: ModuleCommand,
}

#[derive(Debug, Subcommand)]
enum ModuleCommand {
    /// Write a generated module into the project and pin it in registry.yaml.
    Add(ModuleAddArgs),
}

#[derive(Debug, Args)]
struct ModuleAddArgs {
    #[command(subcommand)]
    module: ModuleAddCommand,
}

#[derive(Debug, Subcommand)]
enum ModuleAddCommand {
    /// Add consent for one subject entity: the privacy notice, its clauses,
    /// the principal link, the create-only consent decision, their self and
    /// steward actions, and five access profiles. Prints the requireConsent
    /// line that gates a permission on the decision.
    Consent(ModuleAddConsentArgs),
}

#[derive(Debug, Args)]
struct ModuleAddConsentArgs {
    /// Entity whose rows consent decisions are about.
    #[arg(long, value_name = "ENTITY")]
    subject: String,
    /// Base Registry Engine project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,
}

#[derive(Debug, Args)]
struct ProjectArgs {
    #[command(subcommand)]
    command: ProjectCommand,
}

#[derive(Debug, Subcommand)]
enum ProjectCommand {
    /// List usable concepts from an embedded reference model, without network access.
    Concepts {
        /// Embedded reference model whose usable concept names are listed.
        #[arg(long, value_enum)]
        from: init_from_model::ModelName,
    },
    /// Compute and write module source digests in registry.yaml.
    Lock(ProjectLockArgs),
    /// Test a named Action Plan with bounded synthetic JSON.
    ActionTest(ProjectActionTestArgs),
}

#[derive(Debug, Args)]
struct ProjectLockArgs {
    /// Base Registry Engine project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,

    /// Refuse when registry.yaml is not already locked instead of rewriting it.
    #[arg(long)]
    check: bool,
}

#[derive(Debug, Args)]
struct ProjectActionTestArgs {
    /// Base Registry Engine project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,

    /// Compiled Action whose named Action Plan will run; pair with --input.
    #[arg(long, value_name = "ACTION", requires = "input", required = true)]
    action: Option<String>,

    /// Bounded strict JSON object using authored action input IDs, without an HTTP envelope; requires --action.
    #[arg(long, value_name = "JSON_FILE", requires = "action")]
    input: Option<PathBuf>,

    /// With --action and --input, assert exact effects or refusal and optional ordered evidenceCalls mocks without printing values.
    #[arg(long, value_name = "JSON_FILE", requires = "action")]
    expect: Option<PathBuf>,

    /// Fixed trusted date exposed to today(), in YYYY-MM-DD form.
    #[arg(long, value_name = "YYYY-MM-DD", requires = "action")]
    evaluation_date: Option<String>,
}

#[derive(Debug, Args)]
struct GenerateArgs {
    /// Artifact family to write.
    #[arg(value_name = "ARTIFACT", value_enum)]
    artifact: ArtifactSelector,

    /// Base Registry Engine project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,

    /// Enforce production-only package closure requirements.
    #[arg(long)]
    production: bool,

    /// Destination directory for generated artifacts. Use a new YAML file for
    /// identity-facts or a new JSON file for external-source-facts.
    #[arg(long, value_name = "PATH")]
    output: PathBuf,

    /// Runtime configuration file. Identity facts use its authentication block.
    /// External source facts use its reviewed source bindings.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: Option<PathBuf>,

    #[command(flatten)]
    posture: PostureArgs,

    /// Access profile: required for evidence-source; optional exact selection for odrl.
    #[arg(long)]
    access_profile: Option<String>,
    /// Compiled Record type to export (evidence-source only).
    #[arg(long = "record-type", value_name = "ID")]
    entity: Option<String>,
    /// Exact lookup alternatives; repeat to expose several selectors.
    #[arg(long = "selector", value_delimiter = ',')]
    selectors: Vec<String>,
    /// Explicit readable fact fields, separated by commas.
    #[arg(long, value_delimiter = ',')]
    fields: Vec<String>,
    /// Allowed value for a fact field, as FIELD=VALUE (evidence-source only).
    /// Repeat the flag to allow several values for one field. A record with
    /// any other value answers no-match. A caller receives the same answer as
    /// for an unknown record. Only the Evidence audit and its source lookup
    /// metric record the difference.
    #[arg(long = "require-value", value_name = "FIELD=VALUE")]
    require_values: Vec<String>,
    /// Fact fields a record may leave empty, separated by commas
    /// (evidence-source only). The fact is omitted when empty and the lookup
    /// still matches.
    #[arg(long, value_delimiter = ',')]
    optional_fields: Vec<String>,
    /// Export the Source of an Evidence public check (evidence-source only).
    /// The facts schema states types only, every fact is optional, and a
    /// record whose identity disagrees with the request answers no-match.
    /// Check content in the Evidence definition's derivation, which runs
    /// after the check code comparison.
    #[arg(long)]
    public_check: bool,
    /// Stable source identity inside the Evidence authoring project.
    #[arg(long)]
    source_id: Option<String>,
    /// Logical connection that the Evidence operator configures separately.
    #[arg(long)]
    connection: Option<String>,
    /// Authentication contract the generated Adapter pack requires from its endpoint binding.
    #[arg(long, value_enum)]
    authentication: Option<EvidenceSourceAuthenticationArg>,
    /// The id under authentication.oidc.issuers to describe (identity-facts
    /// only). Required when the runtime declares more than one issuer.
    #[arg(long, value_name = "ISSUER_ID")]
    issuer: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum EvidenceSourceAuthenticationArg {
    #[default]
    StaticAuthorization,
    Oauth2PrivateKeyJwt,
}

impl From<EvidenceSourceAuthenticationArg>
    for registry_breg::evidence_source::EvidenceSourceAuthentication
{
    fn from(value: EvidenceSourceAuthenticationArg) -> Self {
        match value {
            EvidenceSourceAuthenticationArg::StaticAuthorization => Self::StaticAuthorization,
            EvidenceSourceAuthenticationArg::Oauth2PrivateKeyJwt => Self::Oauth2PrivateKeyJwt,
        }
    }
}

#[derive(Debug, Args)]
#[command(
    after_long_help = "Model output retains native dataset, access-profile, field, and hook display. Access output includes access-profile and statistical-dataset display. Display labels never grant authority; review a label alongside its ID.\n\nAction inputs keep `label`, which falls back to `apiName`, and include optional authored `display` separately. Model output also includes per-document `authoring` source presence and bindings to compiled objects. Only source-corresponding members can be checked for an authored value or an omitted default; generated members are not automatically defaults.\n\nLifecycle output lists each state's possible `turns` and their conditions from the runtime rule. A turn says whose move the work waits on, not who has permission to act."
)]
struct ExplainArgs {
    /// Compiled inventory to explain.
    #[arg(value_name = "SUBJECT", value_enum)]
    subject: ExplainSubject,

    /// Base Registry Engine project directory. Required unless `--package` is
    /// used for access or the subject is `lifecycle`.
    #[arg(value_name = "PROJECT")]
    project: Option<PathBuf>,

    /// Verified package directory to explain. Available only for `access`, in
    /// place of PROJECT and without project-only options.
    #[arg(long, value_name = "DIRECTORY")]
    package: Option<PathBuf>,

    /// Enforce production-only package closure requirements.
    #[arg(long)]
    production: bool,
    /// For access only: bounded JSON with synthetic claims. Performs no token verification or record access.
    #[arg(long, value_name = "JSON_FILE")]
    scenario: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,
}

#[derive(Debug, Args)]
struct PackageCandidateArgs {
    /// Base Registry Engine project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,

    /// Absolute directory of the chain tip package a successor follows. The
    /// same package directory is named in every environment.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    baseline_package: Option<PathBuf>,

    /// Directory containing reviewed migration descriptors and evidence in package layout. Used identically by test and package; requires a baseline package.
    #[arg(long, value_name = "DIRECTORY", requires = "baseline_package")]
    reviewed_migrations: Option<PathBuf>,
}

/// An `--expected-digest` value is a package digest in the form every command
/// prints one: `sha256:` and 64 lowercase hex digits.
fn parse_expected_digest(value: &str) -> Result<String, String> {
    if registry_platform_config::is_sha256_label(value) {
        Ok(value.to_owned())
    } else {
        Err("`--expected-digest` must be sha256: followed by 64 lowercase hex digits, the package digest as plan and package print it".to_owned())
    }
}

/// An `--expected-database-id` value follows the runtime deployment-value
/// bounds so a refusal can safely name it in either report format.
fn parse_expected_database_id(value: &str) -> Result<String, String> {
    if !value.is_empty()
        && value.trim() == value
        && value.len() <= 256
        && !value.chars().any(char::is_control)
    {
        Ok(value.to_owned())
    } else {
        Err("`--expected-database-id` must be 1 to 256 bytes without surrounding whitespace or control characters".to_owned())
    }
}

#[derive(Debug, Args)]
struct PackageArgs {
    #[command(flatten)]
    candidate: PackageCandidateArgs,

    /// Exact managed-catalog SHA-256 produced by the reviewed PostgreSQL rehearsal.
    /// Read from the schema-test receipt when it is not supplied.
    #[arg(long, value_name = "SHA256")]
    schema_fingerprint: Option<String>,

    /// Canonical receipt from a successful schema test of this exact candidate.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    test_receipt: PathBuf,

    /// New build directory that receives the schema-test receipt and the published package/.
    #[arg(long, value_name = "DIRECTORY")]
    output: PathBuf,

    /// One printable line recorded in the published package as REVISION.
    #[arg(long, value_name = "TEXT")]
    revision: Option<String>,
}

#[derive(Debug, Args)]
struct PackageCommandArgs {
    #[command(flatten)]
    package: PackageArgs,

    #[command(flatten)]
    posture: PostureArgs,
}

#[derive(Debug, Args)]
struct TestArgs {
    #[command(flatten)]
    candidate: PackageCandidateArgs,

    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Absolute schema-test credential binding document. Use this for production or an external issuer.
    #[arg(
        long,
        value_name = "ABSOLUTE_FILE",
        required_unless_present_any = ["fingerprint_only", "dev_run"]
    )]
    credentials: Option<PathBuf>,

    /// Development run that issues the bearer for each journey step's named actor.
    #[arg(long, value_name = "RUN_ID", conflicts_with = "credentials")]
    dev_run: Option<String>,

    /// New canonical schema-test receipt file. Required unless --fingerprint-only is given.
    #[arg(
        long,
        value_name = "ABSOLUTE_FILE",
        required_unless_present = "fingerprint_only"
    )]
    output: Option<PathBuf>,

    /// Only measure the schema fingerprint a fresh install of the candidate produces, the target a reviewed migration declares. Runs no fixtures and writes no receipt.
    #[arg(
        long,
        conflicts_with_all = ["baseline_package", "reviewed_migrations", "credentials", "dev_run", "output"]
    )]
    fingerprint_only: bool,
}

#[derive(Debug, Args)]
struct ApplyArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Absolute target package directory.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    package: PathBuf,

    /// Activate the first package in an uninitialized Registry database.
    #[arg(long)]
    initial: bool,

    /// Reviewed backup binding the plan requires and the absolute backup binding file that satisfies it, as BINDING_PATH=BINDING_FILE.
    #[arg(long = "backup", value_name = "BINDING_PATH=BINDING_FILE")]
    backups: Vec<String>,

    /// Change or ticket record identifier, such as OPS-1042 (1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit). Recorded only as an activation-scoped keyed hash in the activation ledger and audit.
    #[arg(long, value_name = "REFERENCE")]
    operator_reference: Option<String>,

    /// Package digest the target package must have, as plan and package print it; apply refuses another package before any database contact.
    #[arg(long, value_name = "SHA256_DIGEST", value_parser = parse_expected_digest)]
    expected_digest: Option<String>,

    /// Database identity the runtime configuration must name. Apply refuses another identity before any database contact.
    #[arg(long, value_name = "DATABASE_ID", value_parser = parse_expected_database_id)]
    expected_database_id: Option<String>,
}

#[derive(Debug, Args)]
struct PlanArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Absolute target package directory.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    package: PathBuf,

    /// Reviewed backup binding to verify as apply would, as BINDING_PATH=BINDING_FILE; without it, the plan lists the bindings apply requires.
    #[arg(long = "backup", value_name = "BINDING_PATH=BINDING_FILE")]
    backups: Vec<String>,

    /// Package digest the target package must have, as package prints it; plan refuses another package before any database contact.
    #[arg(long, value_name = "SHA256_DIGEST", value_parser = parse_expected_digest)]
    expected_digest: Option<String>,

    /// Database identity the runtime configuration must name. Plan refuses another identity before any database contact.
    #[arg(long, value_name = "DATABASE_ID", value_parser = parse_expected_database_id)]
    expected_database_id: Option<String>,
}

#[derive(Debug, Args)]
struct ProvisionCommand {
    #[command(flatten)]
    shared: registry_platform_provision::ProvisionArgs,

    /// Absolute target package directory; a package that needs PostGIS adds the PostGIS steps.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    package: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct StatusArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,
}

#[derive(Debug, Args)]
struct MigrationArgs {
    #[command(subcommand)]
    command: MigrationCommand,
}

#[derive(Debug, Args)]
struct HistoryArgs {
    #[command(subcommand)]
    command: HistoryCommand,
}

#[derive(Debug, Args)]
struct DataArgs {
    #[command(subcommand)]
    command: DataCommand,
}

#[derive(Debug, Args)]
struct HookArgs {
    #[command(subcommand)]
    command: HookCommand,
}

#[derive(Debug, Args)]
struct ProposalRetentionArgs {
    #[command(subcommand)]
    command: ProposalRetentionCommand,
}

#[derive(Debug, Subcommand)]
enum HookCommand {
    /// Render one deterministic Standard Webhooks request with synthetic values.
    Sample(HookSampleArgs),
    /// List bounded value-free delivery metadata, including superseded bindings.
    List(HookListArgs),
    /// Attempt due local hooks under the active package with bounded time and attempts.
    Drain(HookDrainArgs),
    /// Replay one eligible retained dead-letter using optimistic generation binding.
    Replay(HookReplayArgs),
    /// Permanently discard one retained delivery using optimistic generation binding.
    Discard(HookDiscardArgs),
}

#[derive(Debug, Subcommand)]
enum ProposalRetentionCommand {
    /// List bounded value-free Proposal retention rows.
    List(ProposalRetentionListArgs),
    /// Report what erasing one exact submission version would remove, or with `--apply` erase its eligible payload detail.
    Erase(ProposalRetentionExactArgs),
    /// Retry deletion of unreferenced external attachments without erasing request detail.
    CleanupAttachments(AttachmentCleanupArgs),
}

#[derive(Debug, Args)]
struct AttachmentCleanupArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,
}

#[derive(Debug, Args)]
struct ProposalRetentionListArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Limit the value-free listing to one compiled Action.
    #[arg(long, value_name = "ACTION")]
    action_id: Option<String>,

    /// Cursor returned by the previous bounded list response.
    #[arg(long, value_name = "CURSOR")]
    after_cursor: Option<String>,

    /// Maximum number of Proposal retention rows to return.
    #[arg(long, value_name = "COUNT", default_value_t = 50)]
    limit: u16,
}

#[derive(Debug, Args)]
struct ProposalRetentionExactArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Compiled Action identifier.
    #[arg(long, value_name = "ACTION")]
    action_id: String,

    /// Exact Proposal UUID.
    #[arg(long, value_name = "UUID")]
    proposal_id: String,

    /// Exact proposal version to inspect or erase.
    #[arg(long, value_name = "VERSION")]
    submission_version: i64,

    /// Erase eligible payload detail for this submission version. Without it, only report what would be erased.
    #[arg(long)]
    apply: bool,
}

#[derive(Debug, Args)]
struct ReviewRecoveryArgs {
    #[command(subcommand)]
    command: ReviewRecoveryCommand,
}

#[derive(Debug, Subcommand)]
enum ReviewRecoveryCommand {
    /// Submit the exact retained review request again under its original idempotency key.
    Resubmit(ReviewRecoveryExactArgs),
    /// Close an accepted review without a result so it stops waiting on its authority.
    Close(ReviewRecoveryExactArgs),
    /// Requeue a blocked automatic application after fixing the underlying problem.
    ///
    /// Use the migration role, matching posture and a writable audit journal.
    /// The current Proposal version must still be submitted and unblocked,
    /// with its frozen snapshot and system grant intact and no withdrawn review.
    ///
    /// For dependency-outage, source-unavailable or a retained executor-unavailable
    /// error, check the audit journal and restore the dependency before retrying.
    /// For evidence-not-accepted, correct the Evidence provider or its binding first.
    /// For identifier-exhausted, check the number or code space. Retry only
    /// when allocation can succeed. Keep the approved terms unchanged.
    /// The built-in worker needs no executor credentials.
    ///
    /// Retry lease-expired only while attempts remain. A retry preserves the
    /// attempt count. For other eligible errors, retrying at the budget limit
    /// grants one more attempt. After 1,000 attempts, the registry refuses retries. A separately
    /// authorised person can still apply the Proposal manually.
    RetryApplication(ReviewRecoveryExactArgs),
    /// Cancel an open Proposal its requester cannot or will not end.
    ///
    /// Use the migration role, matching posture and a writable audit journal.
    /// The Proposal must be submitted and blocked, for example package-changed
    /// after an activation changed its Action. Once no access profile can
    /// start the Action, its drafts and unblocked submissions qualify too.
    /// Any other Proposal is refused and nothing changes.
    ///
    /// The command works from stored state only: it reads no target Record
    /// and uses no caller authority, so it works when the Action or a target
    /// Record type is gone from the active package. One transaction cancels
    /// the Proposal, withdraws its open Review, closes its application jobs
    /// and records a cancelled lifecycle event with authority kind operator.
    CancelProposal(ReviewRecoveryCancelProposalArgs),
}

#[derive(Debug, Args)]
struct ReviewRecoveryCancelProposalArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Compiled Action identifier the Proposal was started under.
    #[arg(long, value_name = "ACTION")]
    action_id: String,

    /// Exact Proposal UUID.
    #[arg(long, value_name = "UUID")]
    proposal_id: String,

    /// Change or ticket record identifier, such as OPS-1042 (1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit). Recorded only as a keyed hash.
    #[arg(long, value_name = "REFERENCE")]
    operator_reference: String,
}

#[derive(Debug, Args)]
struct ReviewRecoveryExactArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Compiled Action identifier.
    #[arg(long, value_name = "ACTION")]
    action_id: String,

    /// Exact Proposal UUID.
    #[arg(long, value_name = "UUID")]
    proposal_id: String,

    /// Exact proposal version whose review or application to recover.
    #[arg(long, value_name = "VERSION")]
    submission_version: i64,
}

#[derive(Debug, Args)]
struct ImportAuthorityArgs {
    #[command(subcommand)]
    command: ImportAuthorityCommand,
}

#[derive(Debug, Subcommand)]
enum ImportAuthorityCommand {
    /// Open one bounded authority for an `import` grant of the active package.
    Open(ImportAuthorityOpenArgs),
    /// Close one authority; the next chunk of every run under it is blocked.
    Close(ImportAuthorityCloseArgs),
    /// Record every expiry and supersession already due.
    CloseExpired(ImportAuthorityRuntimeArgs),
    /// List the newest authorities, read only, with the status each has reached.
    List(ImportAuthorityRuntimeArgs),
}

#[derive(Debug, Args)]
struct InstanceClaimArgs {
    #[command(subcommand)]
    command: InstanceClaimCommand,
}

#[derive(Debug, Subcommand)]
enum InstanceClaimCommand {
    /// Report the claimed database beside the one the runtime role reaches.
    Status(InstanceClaimStatusArgs),
    /// Make the connected database, such as a restored copy, the one the claim names.
    ///
    /// Run it once after any restore, logical or physical, before the restored
    /// database serves. On a database the claim already names, as after a
    /// point-in-time recovery or a snapshot, it claims the database again and
    /// supersedes every import authority the restore reopened.
    Adopt(InstanceClaimAdoptArgs),
}

#[derive(Debug, Args)]
struct InstanceClaimStatusArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,
}

#[derive(Debug, Args)]
struct InstanceClaimAdoptArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Acknowledge that every other copy of this Registry, including the
    /// database the claim names today when it is another one, no longer serves
    /// and never will again.
    ///
    /// Two databases serving one Registry become divergent writers of its
    /// records, import authorities, and outbox work. Without this
    /// flag adoption is refused before any database connection is opened.
    #[arg(long)]
    acknowledge_original_retired: bool,
}

#[derive(Debug, Args)]
struct ImportAuthorityOpenArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Record type the authority admits creates for.
    #[arg(long = "record-type", value_name = "ID")]
    entity: String,

    /// Access profile holding the Record type's `import` grant.
    #[arg(long, value_name = "PROFILE")]
    profile: String,

    /// Most records every run under the authority may create, together.
    #[arg(long, value_name = "COUNT")]
    max_items: i64,

    /// How long the authority stays open: whole minutes, hours, or days
    /// (`90m`, `12h`, `7d`), at most 30 days. There is no extension.
    #[arg(long, value_name = "DURATION", default_value = "7d")]
    expires_in: String,

    /// SHA-256 input digest a run must announce, as `bregctl data validate`
    /// reports it. The client computes it and the run records it; the server
    /// does not recompute it over the written items. Repeat to allow several;
    /// omit to admit any.
    #[arg(long = "input-sha256", value_name = "SHA256")]
    input_sha256: Vec<String>,

    /// Change or ticket record identifier, such as OPS-1042 (1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit). Recorded only as a keyed hash.
    #[arg(long, value_name = "REFERENCE")]
    operator_reference: String,

    /// Reason recorded as a keyed hash, never in clear.
    #[arg(long, value_name = "TEXT")]
    reason: String,
}

#[derive(Debug, Args)]
struct ImportAuthorityCloseArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Identifier `import-authority open` reported.
    #[arg(long, value_name = "UUID")]
    authority_id: String,

    /// Change or ticket record identifier, such as OPS-1042 (1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit). Recorded only as a keyed hash.
    #[arg(long, value_name = "REFERENCE")]
    operator_reference: String,

    /// Reason recorded as a keyed hash, never in clear.
    #[arg(long, value_name = "TEXT")]
    reason: String,
}

#[derive(Debug, Args)]
struct ImportAuthorityRuntimeArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,
}

#[derive(Debug, Args)]
struct HookSampleArgs {
    /// Base Registry Engine authoring project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,

    /// Stable authored event identifier.
    #[arg(long, value_name = "ID")]
    event: String,
}

#[derive(Debug, Args)]
struct HookListArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Maximum number of value-free delivery rows to return.
    #[arg(long, value_name = "COUNT", default_value_t = 50)]
    limit: u16,
}

#[derive(Debug, Args)]
struct HookDrainArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Maximum local attempts to start, from 1 to 1000.
    #[arg(long, value_name = "COUNT", default_value_t = 100, value_parser = clap::value_parser!(u16).range(1..=1000))]
    max_attempts: u16,

    /// Time budget in seconds, from 1 to 300. Unfinished leases remain for recovery.
    #[arg(long, value_name = "SECONDS", default_value_t = 30, value_parser = clap::value_parser!(u16).range(1..=300))]
    timeout_seconds: u16,
}

#[derive(Debug, Args)]
struct HookReplayArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Stable event UUID shown by `hook list`.
    #[arg(long, value_name = "UUID")]
    event_id: String,

    /// Compiled delivery identifier shown by `hook list`.
    #[arg(long, value_name = "ID")]
    delivery_id: String,

    /// Current generation shown by `hook list`.
    #[arg(long, value_name = "NUMBER")]
    expected_generation: i64,
}

#[derive(Debug, Args)]
struct HookDiscardArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Stable event UUID shown by `hook list`.
    #[arg(long, value_name = "UUID")]
    event_id: String,

    /// Compiled delivery identifier shown by `hook list`.
    #[arg(long, value_name = "ID")]
    delivery_id: String,

    /// Current generation shown by `hook list`.
    #[arg(long, value_name = "NUMBER")]
    expected_generation: i64,
}

#[derive(Debug, Subcommand)]
enum DataCommand {
    /// Validate a JSONL import file against one closed package plan.
    Validate(DataValidateArgs),
    /// Import JSONL records through the ordinary authenticated batch API.
    Import(DataImportArgs),
    /// Export records through the ordinary authenticated list API.
    Export(DataExportArgs),
    /// Write a status reconciliation extract of one Record type for Evidence.
    ///
    /// The file holds the selector and status values of every current record
    /// of the type, so it is as sensitive as the register: keep it on a
    /// memory-backed volume and remove it after the run.
    #[command(name = "status-extract")]
    StatusExtract(DataStatusExtractArgs),
    /// List or cancel retained ingestion runs through their authenticated runtime routes.
    Runs(DataRunsArgs),
}

#[derive(Debug, Args)]
struct DataRunsArgs {
    #[command(subcommand)]
    command: DataRunsCommand,
}

#[derive(Debug, Subcommand)]
enum DataRunsCommand {
    /// List the caller's runs for one Record type API route and access profile.
    List(DataRunListArgs),
    /// Cancel one caller-owned run while retaining its committed rows and receipts.
    Cancel(DataRunCancelArgs),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum DataRunStatusArg {
    Open,
    Complete,
    Cancelled,
    Blocked,
}

impl From<DataRunStatusArg> for BRegIngestionRunStatus {
    fn from(value: DataRunStatusArg) -> Self {
        match value {
            DataRunStatusArg::Open => Self::Open,
            DataRunStatusArg::Complete => Self::Complete,
            DataRunStatusArg::Cancelled => Self::Cancelled,
            DataRunStatusArg::Blocked => Self::Blocked,
        }
    }
}

#[derive(Debug, Args)]
struct DataRunListArgs {
    #[command(flatten)]
    posture: PostureArgs,

    /// Base Registry Engine base URL. HTTP is accepted only for loopback hosts.
    #[arg(long, value_name = "URL")]
    breg_url: String,
    /// Absolute file containing one bearer access token and no other credential material.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    access_token_file: PathBuf,

    /// Absolute file containing this invocation's UTF-8 access reason, without a line terminator.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    access_reason_file: Option<PathBuf>,
    /// Authored API route of the Record type, for example `households`.
    #[arg(long, value_name = "API_ROUTE")]
    record_route: String,
    /// Access profile that owns the run context.
    #[arg(long, value_name = "ID")]
    profile: String,
    /// Return only runs in this lifecycle state.
    #[arg(long, value_enum)]
    status: Option<DataRunStatusArg>,
    /// Return only runs announced with this whole-input SHA-256 digest.
    #[arg(long, value_name = "SHA256")]
    input_digest: Option<String>,
    /// Canonical run UUID returned as the previous page's next cursor.
    #[arg(long, value_name = "UUID")]
    cursor: Option<String>,
    /// Maximum runs to return, from 1 to 100.
    #[arg(long, value_name = "COUNT", default_value_t = 25, value_parser = clap::value_parser!(u32).range(1..=100))]
    limit: u32,
}

#[derive(Debug, Args)]
struct DataRunCancelArgs {
    #[command(flatten)]
    posture: PostureArgs,

    /// Base Registry Engine base URL. HTTP is accepted only for loopback hosts.
    #[arg(long, value_name = "URL")]
    breg_url: String,
    /// Absolute file containing one bearer access token and no other credential material.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    access_token_file: PathBuf,

    /// Absolute file containing this invocation's UTF-8 access reason, without a line terminator.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    access_reason_file: Option<PathBuf>,
    /// Authored API route of the Record type, for example `households`.
    #[arg(long, value_name = "API_ROUTE")]
    record_route: String,
    /// Access profile that owns the run context.
    #[arg(long, value_name = "ID")]
    profile: String,
    /// Canonical run UUID shown by `bregctl data runs list`.
    #[arg(long, value_name = "UUID")]
    run_id: uuid::Uuid,
}

#[derive(Debug, Args)]
struct StatisticsArgs {
    #[command(subcommand)]
    command: StatisticsCommand,
}

#[derive(Debug, Subcommand)]
enum StatisticsCommand {
    /// Compute and publish one statistical release version.
    Publish(StatisticsPublishArgs),
    /// Withdraw one immutable statistical release version.
    Withdraw(StatisticsWithdrawArgs),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum StatisticsStatusArg {
    Provisional,
    Final,
}

impl From<StatisticsStatusArg> for BRegReleaseStatus {
    fn from(value: StatisticsStatusArg) -> Self {
        match value {
            StatisticsStatusArg::Provisional => Self::Provisional,
            StatisticsStatusArg::Final => Self::Final,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum StatisticsWithdrawalReasonArg {
    ComputationError,
    SourceDataError,
    DisclosureRisk,
}

impl From<StatisticsWithdrawalReasonArg> for BRegWithdrawalReason {
    fn from(value: StatisticsWithdrawalReasonArg) -> Self {
        match value {
            StatisticsWithdrawalReasonArg::ComputationError => Self::ComputationError,
            StatisticsWithdrawalReasonArg::SourceDataError => Self::SourceDataError,
            StatisticsWithdrawalReasonArg::DisclosureRisk => Self::DisclosureRisk,
        }
    }
}

#[derive(Debug, Args)]
struct StatisticsPublishArgs {
    #[command(flatten)]
    posture: PostureArgs,

    /// Base Registry Engine base URL. HTTP is accepted only for loopback hosts.
    #[arg(long, value_name = "URL")]
    breg_url: String,
    /// Absolute file containing one bearer access token and no other credential material.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    access_token_file: PathBuf,
    /// Compiled statistical dataset identifier.
    #[arg(long, value_name = "ID")]
    dataset: String,
    /// Statistical period code to publish.
    #[arg(long, value_name = "PERIOD")]
    period: String,
    /// Release status assigned to the new version.
    #[arg(long, value_enum)]
    status: StatisticsStatusArg,
    /// Compiled publisher access profile identifier.
    #[arg(long, value_name = "ID")]
    profile: String,
    /// Caller-owned idempotency key for this exact publication request.
    #[arg(long, value_name = "KEY")]
    idempotency_key: String,
}

#[derive(Debug, Args)]
struct StatisticsWithdrawArgs {
    #[command(flatten)]
    posture: PostureArgs,

    /// Base Registry Engine base URL. HTTP is accepted only for loopback hosts.
    #[arg(long, value_name = "URL")]
    breg_url: String,
    /// Absolute file containing one bearer access token and no other credential material.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    access_token_file: PathBuf,
    /// Compiled statistical dataset identifier.
    #[arg(long, value_name = "ID")]
    dataset: String,
    /// Statistical period code containing the version.
    #[arg(long, value_name = "PERIOD")]
    period: String,
    /// Positive immutable release version to withdraw.
    #[arg(long, value_name = "NUMBER", value_parser = clap::value_parser!(u64).range(1..))]
    version: u64,
    /// Closed reason recorded with the withdrawal.
    #[arg(long, value_enum)]
    reason: StatisticsWithdrawalReasonArg,
    /// Compiled publisher access profile identifier.
    #[arg(long, value_name = "ID")]
    profile: String,
    /// Caller-owned idempotency key for this exact withdrawal request.
    #[arg(long, value_name = "KEY")]
    idempotency_key: String,
}

#[derive(Debug, Args)]
struct DataValidateArgs {
    /// Absolute closed package directory used only for deterministic planning.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    package: PathBuf,

    /// Compiled Record type identifier.
    #[arg(long = "record-type", value_name = "ID")]
    entity: String,

    /// Compiled access profile identifier.
    #[arg(long, value_name = "ID")]
    profile: String,

    /// Import item operation.
    #[arg(long, value_enum)]
    operation: DataOperationArg,

    /// JSON Lines import file.
    #[arg(long, value_name = "FILE")]
    input: PathBuf,
}

#[derive(Debug, Args)]
struct DataImportArgs {
    #[command(flatten)]
    posture: PostureArgs,

    /// Absolute closed package directory used only for deterministic planning.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    package: PathBuf,

    /// Base Registry Engine base URL. HTTP is accepted only for loopback hosts.
    #[arg(long, value_name = "URL")]
    breg_url: String,

    /// File containing one bearer access token and no other credential material.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    access_token_file: PathBuf,

    /// Absolute file containing this invocation's UTF-8 access reason, without a line terminator.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    access_reason_file: Option<PathBuf>,

    /// Compiled Record type identifier.
    #[arg(long = "record-type", value_name = "ID")]
    entity: String,

    /// Compiled access profile identifier.
    #[arg(long, value_name = "ID")]
    profile: String,

    /// Import item operation.
    #[arg(long, value_enum)]
    operation: DataOperationArg,

    /// JSON Lines import file.
    #[arg(long, value_name = "FILE")]
    input: PathBuf,

    /// Import checkpoint file. A ctl-held .state sidecar is created beside it.
    #[arg(long, value_name = "FILE")]
    checkpoint: PathBuf,

    /// Stop after this many committed chunks, for resumable operator runs.
    #[arg(long, value_name = "COUNT")]
    max_chunks: Option<u64>,
}

#[derive(Debug, Args)]
struct DataExportArgs {
    #[command(flatten)]
    posture: PostureArgs,
    /// Absolute closed package directory used only for deterministic planning.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    package: PathBuf,

    /// Base Registry Engine base URL. HTTP is accepted only for loopback hosts.
    #[arg(long, value_name = "URL")]
    breg_url: String,

    /// File containing one bearer access token and no other credential material.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    access_token_file: PathBuf,

    /// Compiled Record type identifier.
    #[arg(long = "record-type", value_name = "ID")]
    entity: String,

    /// Compiled export-enabled access profile identifier.
    #[arg(long, value_name = "ID")]
    profile: String,

    /// Requested readable field. Repeat for every exported field.
    #[arg(long = "field", value_name = "ID", required = true)]
    fields: Vec<String>,

    /// JSON Lines output file. Existing output resumes from its checkpoint.
    ///
    /// A resume continues after the last page the checkpoint records and
    /// discards the output beyond it, which is at most the one page a run
    /// stopped between appending a page and publishing its checkpoint left
    /// behind. A longer tail is refused rather than discarded. The output and
    /// the checkpoint are usable only as a pair: one present without the other
    /// is refused, and removing the file that remains starts a fresh export.
    /// A path holding a `..` component is refused.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,

    /// Export checkpoint file written after every page.
    ///
    /// The checkpoint is published after the page it records reaches the
    /// output, so it names the position a resume continues from. Keep it for
    /// as long as the output it belongs to, and give each export its own pair.
    /// A path holding a `..` component is refused.
    #[arg(long, value_name = "FILE")]
    checkpoint: PathBuf,

    /// Stop after this many pages, for bounded operator runs.
    #[arg(long, value_name = "COUNT")]
    max_pages: Option<u64>,
}

/// The status reconciliation extract reads every current record of one
/// Record type from one snapshot and writes its selector fields, its status
/// field, and its revision, in the format Evidence reconciles credential
/// status against.
#[derive(Debug, Args)]
struct DataStatusExtractArgs {
    #[command(flatten)]
    posture: PostureArgs,
    /// Absolute closed package directory of the package Base Registry Engine (BReg) has activated.
    /// The run is refused when its compiled registry revision differs from
    /// the one BReg serves.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    package: PathBuf,

    /// Base Registry Engine base URL. HTTP is accepted only for loopback hosts.
    #[arg(long, value_name = "URL")]
    breg_url: String,

    /// Absolute, owner-only file containing one bearer access token and no
    /// other credential material. It is read again when BReg refuses a page
    /// as unauthenticated. Give this, or the private-key JWT settings.
    #[arg(
        long,
        value_name = "ABSOLUTE_FILE",
        conflicts_with_all = ["token_endpoint", "client_id", "issuer", "resource", "scopes", "client_key_file"]
    )]
    access_token_file: Option<PathBuf>,

    /// Token endpoint of the issuer, for the private-key JWT client
    /// credentials exchange. HTTP is accepted only for loopback hosts.
    #[arg(long, value_name = "URL")]
    token_endpoint: Option<String>,

    /// Client identifier registered at the issuer.
    #[arg(long, value_name = "ID")]
    client_id: Option<String>,

    /// Issuer identifier, used as the client assertion's audience.
    #[arg(long, value_name = "URI")]
    issuer: Option<String>,

    /// Resource indicator the token is requested for: the BReg resource.
    #[arg(long, value_name = "URI")]
    resource: Option<String>,

    /// Scope to request. Repeat for every scope.
    #[arg(long = "scope", value_name = "SCOPE")]
    scopes: Vec<String>,

    /// Absolute, owner-only file holding the client's private JWK.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    client_key_file: Option<PathBuf>,

    /// Compiled Record type identifier. The extract covers every current
    /// record of the type, with no filter.
    #[arg(long = "record-type", value_name = "ID")]
    entity: String,

    /// Compiled export-enabled access profile that reads every record of the
    /// type through its snapshot route.
    #[arg(long, value_name = "ID")]
    profile: String,

    /// Compiled field id of a selector field, as the package declares it.
    /// Repeat for every field of the one declared unique key the extract is
    /// keyed by. The extract writes each value under this id, as a Record
    /// hook's projected values carry it.
    #[arg(long = "field", value_name = "FIELD_ID", required = true)]
    fields: Vec<String>,

    /// Compiled field id of the status field.
    #[arg(long, value_name = "FIELD_ID")]
    status_field: String,

    /// Absolute URI that identifies this registry as the extract's publisher.
    #[arg(long, value_name = "ABSOLUTE_URI")]
    publisher: String,

    /// Handle of the Evidence status mapping the extract serves.
    #[arg(long, value_name = "HANDLE")]
    mapping: String,

    /// JSON Lines output file. It must not exist: the file appears, owner-only,
    /// only once it is complete. A path holding a `..` component is refused.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum DataOperationArg {
    Create,
    Patch,
}

impl From<DataOperationArg> for registry_breg::data::DataImportOperation {
    fn from(value: DataOperationArg) -> Self {
        match value {
            DataOperationArg::Create => Self::Create,
            DataOperationArg::Patch => Self::Patch,
        }
    }
}

#[derive(Debug, Subcommand)]
enum MigrationCommand {
    /// Explain the verified package's closed migration plan without executing it.
    Explain(MigrationExplainArgs),

    /// Assess a failed activation. Pass --apply to perform the safe transition the assessment names.
    Reconcile(MigrationReconcileArgs),

    /// Write the reviewed migration directory for a successor whose changes need no SQL.
    ///
    /// Covers every access or disclosure change against the baseline package.
    /// Compatible-additive changes, such as an optional field, may sit beside
    /// them and stay uncovered: the registry applies those through its own
    /// additive plan. Any other change is refused. Measures the candidate on
    /// the disposable database the runtime configuration names, and writes
    /// descriptor.json and rehearsal.json
    /// under <OUTPUT>/modules/<MODULE>/migrations/<ID>, where <MODULE> is the
    /// project id for a project without modules. Pass <OUTPUT> as
    /// --reviewed-migrations to test and package. Never overwrites an existing
    /// migration.
    Draft(MigrationDraftArgs),
}

#[derive(Debug, Subcommand)]
enum HistoryCommand {
    /// Preview what erasing retained history for one record would remove using an owner-only JSON request file, or with `--apply` erase it irreversibly.
    ///
    /// Without `--apply`, the erasure runs inside a rolled-back transaction and changes nothing. With `--apply`, erasure cannot be undone and no command restores erased revisions.
    Erase(HistoryEraseArgs),

    /// Restore snapshot coverage from the current state using an owner-only JSON request file.
    Rebaseline(HistoryRebaselineArgs),
}

#[derive(Debug, Args)]
struct MigrationExplainArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,
}

#[derive(Debug, Args)]
struct MigrationReconcileArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Absolute directory of the verified package the failed activation pinned.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    package: PathBuf,

    /// Change or ticket record identifier, such as OPS-1042 (1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit). Recorded only as a keyed hash when applying the transition.
    #[arg(long, value_name = "REFERENCE")]
    operator_reference: String,

    /// Complete the pinned activation or revert it if safe. Omit to assess only.
    #[arg(long)]
    apply: bool,
}

#[derive(Debug, Args)]
struct MigrationDraftArgs {
    /// Base Registry Engine project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,

    /// Absolute directory of the chain tip package the successor follows.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    baseline_package: PathBuf,

    /// Runtime configuration file of the disposable schema-test database.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Absolute reviewed-migrations directory the draft is written under.
    #[arg(long, value_name = "ABSOLUTE_DIRECTORY")]
    output: PathBuf,

    /// Module the migration directory belongs to. Leave it out when the project has no modules.
    #[arg(long, value_name = "LOCAL_ID")]
    module: Option<String>,

    /// Identifier of the migration, also its directory name.
    #[arg(long, value_name = "LOCAL_ID")]
    id: String,
}

#[derive(Debug, Args)]
struct HistoryEraseArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Absolute owner-only JSON erasure request file.
    ///
    /// Read through the parent directory this path resolves to, so a `..`
    /// component is refused. The file must carry no group or other permission
    /// bits, because it names the records the erasure covers.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    request_file: PathBuf,

    /// Erase the requested history irreversibly. No command restores erased revisions.
    ///
    /// Without this flag, only preview what would be erased without changing data or writing an erase audit entry.
    #[arg(long)]
    apply: bool,
}

#[derive(Debug, Args)]
struct HistoryRebaselineArgs {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,

    #[command(flatten)]
    posture: PostureArgs,

    /// Absolute owner-only JSON rebaseline request file.
    ///
    /// Read through the parent directory this path resolves to, so a `..`
    /// component is refused. The file must carry no group or other permission
    /// bits, because it names the records the rebaseline covers.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    request_file: PathBuf,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("baseline")
        .required(true)
        .multiple(false)
        .args(["runtime_config", "package"])
))]
struct DiffArgs {
    /// Base Registry Engine authoring project directory.
    #[arg(value_name = "PROJECT")]
    project: PathBuf,

    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: Option<PathBuf>,

    #[command(flatten)]
    posture: PostureArgs,

    /// Closed package inspected for integrity only, without activation authority.
    #[arg(long, value_name = "DIRECTORY")]
    package: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum OutputFormat {
    #[default]
    Human,
    Json,
    Junit,
    #[value(skip)]
    #[serde(skip)]
    JsonWithPosture(DeclaredPosture),
}

impl OutputFormat {
    fn is_json(self) -> bool {
        matches!(self, Self::Json | Self::JsonWithPosture(_))
    }

    fn with_posture(self, posture: DeclaredPosture) -> Self {
        if self.is_json() {
            Self::JsonWithPosture(posture)
        } else {
            self
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum ArtifactSelector {
    Openapi,
    Schemas,
    Actions,
    Manifest,
    /// Partial ODRL read policies and coverage for operator review.
    Odrl,
    Metadata,
    Sql,
    EvidenceSource,
    Sdk,
    /// The issuer, audience, clients, claims and access profiles this registry
    /// expects, for the hosted identity generator. Takes --runtime-config; --output is a new file.
    IdentityFacts,
    /// Verified external-source capabilities and binding digests. Takes --runtime-config and a new JSON output file.
    ExternalSourceFacts,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum ExplainSubject {
    /// Record types, datasets, authored display, and per-document source presence.
    Model,
    /// Effective permissions and the authored labels of access profiles and datasets.
    Access,
    /// HTTP routes and their operations.
    Routes,
    /// Compiled query fields, filters, and ordering.
    Queries,
    /// Action definitions, including authored input display and fallback labels.
    Actions,
    /// Proposal Action definitions.
    Proposals,
    /// Event definitions and hook phases.
    Events,
    /// Engine-owned Proposal states, transitions, and conditional responsibility.
    Lifecycle,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
enum ProfileArg {
    #[default]
    Authoring,
    Production,
}

impl From<ProfileArg> for CompileProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Authoring => Self::Authoring,
            ProfileArg::Production => Self::Production,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ArtifactReport {
    path: String,
    media_type: String,
    sha256: String,
    byte_length: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SuccessReport {
    ok: bool,
    command: &'static str,
    profile: ProfileArg,
    /// Absent for `explain lifecycle`, the one report no project produces,
    /// and for a `module add consent` whose project compiles only once a
    /// profile requires consent. Every other command compiles a project and
    /// names its revision here.
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<String>,
    /// Named only by `check`: the registry revision it compiled from a
    /// project or rederived from a verified package, the value a Casework
    /// BReg source description pins as its `sourceRevision`.
    #[serde(skip_serializing_if = "Option::is_none")]
    registry_revision: Option<String>,
    /// Named by commands that inspect a verified package: `check --package`
    /// and `explain access --package`.
    #[serde(skip_serializing_if = "Option::is_none")]
    package_digest: Option<String>,
    #[serde(serialize_with = "serialize_ranked_project_findings")]
    findings: Vec<registry_platform_yaml::Diagnostic>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    artifacts: Vec<ArtifactReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    explanation: Option<Value>,
    /// What the reader does next, in the order a reader does it.
    ///
    /// A command that leaves the reader holding something unfinished says so
    /// here, so the sentence travels with the report instead of living only in
    /// a tutorial the reader may not be following.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    next_steps: Vec<String>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ActionTestSuccessReport {
    ok: bool,
    command: &'static str,
    compiled_revision: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    action_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    assertions_passed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    planner: Option<ActionTestIdentityReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    handler: Option<ActionTestIdentityReport>,
    effects: Vec<ActionTestEffectReport>,
    counts: ActionTestCountReport,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ActionTestIdentityReport {
    kind: &'static str,
    abi: String,
    script_sha256: String,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ActionTestEffectReport {
    id: String,
    target_kind: &'static str,
    operation: &'static str,
    fields: Vec<String>,
    depends_on: Vec<String>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ActionTestCountReport {
    effects: usize,
    field_mutations: usize,
    dependencies: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FailureReport {
    ok: bool,
    command: &'static str,
    diagnostics: Vec<ToolDiagnostic>,
}

/// A command refusal. A document the shared reader refused keeps the
/// reader's diagnostics (CFG-DIAG-1, CFG-DIAG-2), with warning ranks added by
/// explain's CLI envelope; every other refusal is the command's own report.
enum Refusal {
    Tool(FailureReport),
    Document(DocumentRefusal),
}

/// A document the shared reader refused while a command read it.
struct DocumentRefusal {
    command: &'static str,
    /// What the command refused, read as "bregctl <command> refused <subject>."
    subject: &'static str,
    report: registry_platform_yaml::Report,
}

impl From<FailureReport> for Refusal {
    fn from(report: FailureReport) -> Refusal {
        Refusal::Tool(report)
    }
}

/// The ctl report envelope around a command's document diagnostics.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DocumentFailureReport<D> {
    ok: bool,
    command: &'static str,
    status: &'static str,
    diagnostics: D,
}

/// Name a file the command found inside a project by the project path the
/// operator gave joined with the file's path inside it (CFG-DIAG-1).
fn report_in_project(
    report: registry_platform_yaml::Report,
    project: &Path,
) -> registry_platform_yaml::Report {
    let files_checked = report.files_checked();
    let in_project = |file: &str| project.join(file).display().to_string();
    let mut rebased = registry_platform_yaml::Report::new(
        report
            .into_diagnostics()
            .into_iter()
            .map(|mut diagnostic| {
                if let Some(source) = &mut diagnostic.source {
                    source.file = in_project(&source.file);
                }
                for related in &mut diagnostic.related {
                    related.file = in_project(&related.file);
                }
                diagnostic
            })
            .collect(),
    );
    if let Some(files) = files_checked {
        rebased.set_files_checked(files);
    }
    rebased
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct FieldEncryptionKeygenSuccessReport<'a> {
    ok: bool,
    command: &'static str,
    output: &'a str,
}

/// CLI-owned diagnostic envelope. Shared compiler diagnostics are converted at
/// the command boundary so machine consumers receive one stable shape without
/// widening the compiler's public diagnostic contract.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolDiagnostic {
    severity: DiagnosticSeverity,
    code: String,
    artifact: DiagnosticArtifact,
    path: String,
    message: String,
    suggested_action: SuggestedAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<registry_platform_yaml::Source>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    related: Vec<ToolRelatedDiagnostic>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolRelatedDiagnostic {
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    column: Option<usize>,
    path: String,
    message: String,
}

/// Command diagnostics retain their source and remedy alongside a severity
/// understood by every operator report.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolFinding<'a> {
    severity: &'static str,
    code: &'a str,
    artifact: DiagnosticArtifact,
    path: &'a str,
    message: &'a str,
    suggested_action: &'a SuggestedAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'a registry_platform_yaml::Source>,
    #[serde(skip_serializing_if = "Option::is_none")]
    related: Option<&'a [ToolRelatedDiagnostic]>,
}

fn serialize_findings<S>(findings: &[ToolDiagnostic], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    findings
        .iter()
        .map(|finding| ToolFinding {
            severity: match finding.severity {
                DiagnosticSeverity::Finding => "warning",
                DiagnosticSeverity::Error => "error",
            },
            code: &finding.code,
            artifact: finding.artifact,
            path: &finding.path,
            message: &finding.message,
            suggested_action: &finding.suggested_action,
            source: finding.source.as_ref(),
            related: (!finding.related.is_empty()).then_some(finding.related.as_slice()),
        })
        .collect::<Vec<_>>()
        .serialize(serializer)
}

#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct RankedProjectFinding<'a> {
    #[serde(flatten)]
    diagnostic: &'a registry_platform_yaml::Diagnostic,
    rank: check::FindingRank,
}

fn serialize_ranked_project_findings<S>(
    findings: &[registry_platform_yaml::Diagnostic],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    findings
        .iter()
        .map(|diagnostic| RankedProjectFinding {
            diagnostic,
            rank: check::finding_rank_for_code(&diagnostic.code),
        })
        .collect::<Vec<_>>()
        .serialize(serializer)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum DiagnosticArtifact {
    CommandArguments,
    RegistryProject,
    ProjectInitialization,
    ModelSelection,
    GeneratedArtifacts,
    CompiledInventory,
    RuntimeConfiguration,
    BaselinePackage,
    CompiledDiff,
    PackageBuild,
    SchemaTestReceipt,
    SchemaTestCandidate,
    FixtureJourneys,
    SchemaTestCredentials,
    SchemaTestDatabase,
    SchemaTestExecution,
    SchemaTestOutput,
    PackageActivation,
    DatabaseMigration,
    StartupDependencies,
    VerifiedPackage,
    DataOperation,
    DataCheckpoint,
    DataTransport,
    StatisticsOperation,
    HookSample,
    HookOperations,
    ProposalRetentionOperation,
    ReviewRecoveryOperation,
    EvidenceRetentionOperation,
    IdempotencyRetentionOperation,
    ExternalProjectionOperation,
    ImportAuthority,
    InstanceClaim,
    HistoryErasure,
    HistoryRebaseline,
    FieldEncryption,
    ActionTest,
    TimerOperator,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum SuggestedAction {
    CorrectCommandUsage,
    CorrectAuthoringSource,
    ReviewAuthoringFinding,
    ChooseSafeOutputDirectory,
    CorrectModelSelection,
    SelectAvailableArtifact,
    RetryArtifactGeneration,
    RetryInventoryExplanation,
    UpdateModuleLocks,
    CorrectRuntimeConfiguration,
    VerifyPackagePath,
    VerifyPackagePermissions,
    VerifyPackageBinding,
    VerifyPackageIntegrity,
    RerunPlanOnIntendedPackage,
    ReviewCompiledDiff,
    CorrectPackageBuild,
    SupplySchemaTestReceipt,
    CorrectSchemaTestCandidate,
    CorrectFixtureJourneys,
    SupplySchemaTestCredentials,
    PrepareSchemaTestDatabase,
    CorrectDatabaseSetup,
    RecreateDisposableDatabase,
    ChooseSchemaTestOutput,
    VerifyMigrationAuthority,
    RetryAfterMigrationLockReleases,
    ReconcileFailedMigration,
    RetryPinnedApply,
    RestoreActiveProposalRecovery,
    DrainLocalHooks,
    VerifyStartupDependencies,
    CorrectDataBinding,
    CorrectDataInput,
    VerifyDataCheckpoint,
    VerifyDataTransport,
    VerifyStatisticsOperation,
    SelectHookEvent,
    VerifyHookOperation,
    VerifyProposalRetentionOperation,
    VerifyReviewRecoveryOperation,
    VerifyEvidenceRetentionOperation,
    VerifyIdempotencyRetentionOperation,
    VerifyExternalProjectionOperation,
    CorrectImportAuthorityRequest,
    VerifyImportAuthority,
    VerifyInstanceClaim,
    PrepareHistoryErasureRequest,
    PrepareHistoryRebaselineRequest,
    ReviewRetainedHistory,
    ReviewFieldEncryptionBackfill,
    PrepareFieldEncryptionEraseRequest,
    CorrectActionTestInput,
    CorrectActionHandler,
    VerifyTimerOperator,
    #[serde(untagged)]
    PostureRecovery(&'static str),
    #[serde(untagged)]
    RuntimeRecovery(String),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DoctorSuccessReport<'a> {
    ok: bool,
    command: &'static str,
    checked: &'static [&'static str],
    role_mode: &'static str,
    advisories: Vec<DoctorAdvisory<'a>>,
    diagnostics: &'a [registry_platform_yaml::Diagnostic],
}

/// What building a unique index ahead of activation means for the package
/// that serves meanwhile.
const UNIQUE_INDEX_NOTE: &str = "unique: PostgreSQL refuses repeated values from the build \
     onwards, before the new package is active";

/// What one-role mode guards and what it does not, said wherever the role
/// mode is reported.
const SINGLE_ROLE_MODE_NOTE: &str = "the runtime serves with the migration role; the activation \
     ledger check catches mistakes but not someone holding that credential";

/// One PostgreSQL baseline advisory as doctor reports it. Advisories never
/// change the outcome: doctor passed before they were decided.
#[derive(Serialize)]
struct DoctorAdvisory<'a> {
    code: String,
    severity: &'static str,
    message: &'a str,
    observed: ObservedNumbers<'a>,
}

/// The observed numbers of one advisory, as a JSON object in the order the
/// advisory decided them.
struct ObservedNumbers<'a>(&'a [(&'static str, i64)]);

impl Serialize for ObservedNumbers<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, value) in self.0 {
            map.serialize_entry(name, value)?;
        }
        map.end()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifySuccessReport {
    #[serde(
        rename = "diagnostics",
        serialize_with = "serialize_findings",
        skip_serializing_if = "Vec::is_empty"
    )]
    findings: Vec<ToolDiagnostic>,
    ok: bool,
    command: &'static str,
    assurance: BaselineAssurance,
    package_digest: String,
    registry: VerifiedRegistryReport,
    inventory: VerifiedInventoryReport,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MigrationExplainSuccessReport {
    #[serde(
        rename = "diagnostics",
        serialize_with = "serialize_findings",
        skip_serializing_if = "Vec::is_empty"
    )]
    findings: Vec<ToolDiagnostic>,
    ok: bool,
    command: &'static str,
    assurance: BaselineAssurance,
    package_digest: String,
    plan: MigrationInspectionSummary,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MigrationDraftSuccessReport {
    ok: bool,
    command: &'static str,
    /// The migration directory, relative to --output.
    directory: String,
    change_class: registry_breg::package::CompiledRegistryChangeClass,
    covers: Vec<registry_breg::migration_plan::ReviewedChangeCover>,
    /// Proposal Actions whose `openWork` mode the descriptor leaves for the
    /// author to choose.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    open_work_to_choose: Vec<String>,
    plan_digest: String,
    prior_package_digest: String,
    final_schema_fingerprint: String,
    postgres_major: u16,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    diagnostics: Vec<registry_platform_yaml::Diagnostic>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MigrationReconcileSuccessReport {
    ok: bool,
    command: &'static str,
    assurance: BaselineAssurance,
    #[serde(flatten)]
    outcome: ReconcileLifecycleOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryEraseSuccessReport {
    ok: bool,
    command: &'static str,
    applied: bool,
    #[serde(flatten)]
    outcome: HistoryErasureLifecycleOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryRebaselineSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: HistoryRebaselineLifecycleOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FieldEncryptionPreflightSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: FieldEncryptionPreflightLifecycleOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FieldEncryptionEraseHistorySuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: FieldEncryptionEraseHistoryLifecycleOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PackageSuccessReport {
    ok: bool,
    command: &'static str,
    profile: ProfileArg,
    package_digest: String,
    registry_revision: String,
    package_files: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    diagnostics: Vec<registry_platform_yaml::Diagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SchemaTestSuccessReport {
    ok: bool,
    command: &'static str,
    profile: ProfileArg,
    registry_revision: String,
    schema_fingerprint: String,
    successful_journey_ids: Vec<String>,
    receipt: ArtifactReport,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    diagnostics: Vec<Diagnostic>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SchemaFingerprintReport {
    ok: bool,
    command: &'static str,
    profile: ProfileArg,
    registry_revision: String,
    schema_fingerprint: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplySuccessReport {
    diagnostics: Vec<ToolDiagnostic>,
    ok: bool,
    command: &'static str,
    activation: ApplyActivation,
    package_digest: String,
    schema_fingerprint: String,
    activation_id: String,
    open_proposals: Vec<OpenProposalImpact>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanSuccessReport {
    diagnostics: Vec<ToolDiagnostic>,
    ok: bool,
    command: &'static str,
    /// Whether `bregctl apply` would record an activation.
    pending: bool,
    /// Whether the planned activation, or the absence of one, needs no
    /// person: true exactly when `unattended_reasons` is empty. It is
    /// computed against this database and never taken from the caller.
    applies_unattended: bool,
    unattended_reasons: Vec<registry_breg::unattended::UnattendedReason>,
    activation: PlanActivation,
    package_digest: String,
    database_id: String,
    registry_revision: String,
    active_package_digest: Option<String>,
    /// The candidate package's sealed schema fingerprint.
    schema_fingerprint: String,
    /// The active package's sealed schema fingerprint, absent before the
    /// first activation.
    active_schema_fingerprint: Option<String>,
    role_mode: &'static str,
    resumes_activation_id: Option<String>,
    required_backups: Vec<String>,
    checks: &'static [&'static str],
    migration: MigrationInspectionSummary,
    timer_previews: Vec<TimerActivationPreview>,
    statistical_release_impacts: Vec<registry_breg::migration::StatisticalReleaseImpact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    field_rule_impacts: Vec<registry_breg::migration::FieldRuleImpact>,
    open_proposals: Vec<OpenProposalImpact>,
    prepared_indexes: Vec<registry_breg::migration::PlannedIndexPreparation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hierarchy_fills: Vec<registry_breg::migration::PlannedHierarchyFill>,
}

/// The activation `bregctl apply` would report, or `none` when the package is
/// already active with the configured roles.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum PlanActivation {
    Initial,
    Successor,
    RoleChange,
    None,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusReport {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    diagnostics: Vec<registry_platform_yaml::Diagnostic>,
    ok: bool,
    command: &'static str,
    package_id: String,
    database_id: String,
    active_package_digest: String,
    activation_id: String,
    registry_revision: Option<String>,
    role_mode: Option<String>,
    schema_fingerprint: String,
    maintenance_status: String,
    maintenance_target_package_digest: Option<String>,
    instance_claim: StatusInstanceClaim,
    ledger: Vec<StatusLedgerEntry>,
}

#[derive(Serialize)]
struct StatusInstanceClaim {
    matches: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusLedgerEntry {
    activation_id: String,
    apply_order: i64,
    package_digest: String,
    predecessor_package_digest: Option<String>,
    registry_revision: String,
    plan_kind: String,
    migration_kind: String,
    outcome: String,
    role_mode: String,
    started_at: String,
    completed_at: Option<String>,
    applied_at: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DataValidateSuccessReport {
    ok: bool,
    command: &'static str,
    package_revision: String,
    schema_fingerprint: String,
    #[serde(rename = "recordType")]
    entity_id: String,
    profile_id: String,
    operation: DataOperationArg,
    input_length: u64,
    input_digest: String,
    item_count: u64,
    chunk_count: usize,
    maximum_items: u16,
    maximum_bytes: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DataImportSuccessReport {
    ok: bool,
    command: &'static str,
    package_revision: String,
    schema_fingerprint: String,
    #[serde(rename = "recordType")]
    entity_id: String,
    profile_id: String,
    operation: DataOperationArg,
    run_id: String,
    input_length: u64,
    item_count: u64,
    completed_chunk_count: u64,
    committed_items: u64,
    complete: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DataExportSuccessReport {
    ok: bool,
    command: &'static str,
    package_revision: String,
    schema_fingerprint: String,
    #[serde(rename = "recordType")]
    entity_id: String,
    profile_id: String,
    requested_fields: Vec<String>,
    completed_page_count: u64,
    record_count: u64,
    output_length: u64,
    complete: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DataRunListSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: DataRunListOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DataRunCancelSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: DataRunCancelOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatisticsMutationSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    release: StatisticsMutationReleaseReport,
}

/// A statistical release header inside the shared CLI report envelope.
///
/// The HTTP header keeps its `version` member. The CLI envelope reserves that
/// name for the binary identity, so its flat statistical payload names the
/// domain value explicitly.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatisticsMutationReleaseReport {
    dataset: String,
    period: String,
    #[serde(rename = "releaseVersion")]
    version: u64,
    status: registry_breg::statistics::ReleaseStatus,
    snapshot: Option<String>,
    computed_at: String,
    package_digest: String,
    definition_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawal: Option<registry_breg::statistics::WithdrawalDocument>,
}

impl From<registry_breg::statistics::ReleaseVersionHeader> for StatisticsMutationReleaseReport {
    fn from(header: registry_breg::statistics::ReleaseVersionHeader) -> Self {
        let registry_breg::statistics::ReleaseVersionHeader {
            dataset,
            period,
            version,
            status,
            snapshot,
            computed_at,
            package_digest,
            definition_digest,
            content_digest,
            withdrawal,
        } = header;
        Self {
            dataset,
            period,
            version,
            status,
            snapshot,
            computed_at,
            package_digest,
            definition_digest,
            content_digest,
            withdrawal,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HookSampleSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: HookSampleOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HookListSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: HookListOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HookDrainSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: registry_breg::hooks::HookDrainReport,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HookReplaySuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: HookReplayOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HookDiscardSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: HookDiscardOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProposalRetentionListSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: ProposalRetentionListOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProposalRetentionDryRunSuccessReport {
    ok: bool,
    command: &'static str,
    applied: bool,
    #[serde(flatten)]
    outcome: ProposalRetentionDryRunOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProposalRetentionEraseSuccessReport {
    ok: bool,
    command: &'static str,
    applied: bool,
    #[serde(flatten)]
    outcome: ProposalRetentionEraseOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewRecoverySuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: ReviewRecoveryOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProposalCancellationSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: ProposalCancellationOutcome,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentCleanupSuccessReport {
    ok: bool,
    command: &'static str,
    #[serde(flatten)]
    outcome: registry_breg::proposal_retention::AttachmentCleanup,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    diagnostics: Vec<ToolDiagnostic>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ApplyActivation {
    Initial,
    Successor,
    RoleChange,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifiedRegistryReport {
    id: String,
    version: String,
    revision: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifiedInventoryReport {
    modules: usize,
    entities: usize,
    routes: usize,
    access_entries: usize,
    queries: usize,
    event_deliveries: usize,
    ddl_statements: usize,
    generated_artifacts: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum BaselineAssurance {
    RuntimeBound,
    IntegrityOnly,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiffSuccessReport {
    ok: bool,
    command: &'static str,
    profile: ProfileArg,
    baseline_assurance: BaselineAssurance,
    #[serde(serialize_with = "serialize_findings")]
    findings: Vec<ToolDiagnostic>,
    #[serde(flatten)]
    diff: CompiledRegistryDiff,
}

#[derive(Debug)]
struct CapturedProjectSource {
    project_path: PathBuf,
    project: RegistryProject,
    project_bytes: Vec<u8>,
    project_assets: Vec<CapturedModuleAssetSource>,
    modules: Vec<CapturedModuleSource>,
    diagnostics: Vec<Diagnostic>,
}

#[derive(Debug)]
struct CapturedModuleSource {
    id: String,
    module: RegistryModule,
    bytes: Vec<u8>,
    assets: Vec<CapturedModuleAssetSource>,
    diagnostics: Vec<Diagnostic>,
}

#[derive(Debug)]
struct CapturedModuleAssetSource {
    path: String,
    bytes: Vec<u8>,
}

#[derive(Debug, Default)]
struct CapturedAssets {
    assets: Vec<CapturedModuleAssetSource>,
    diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Debug)]
struct CapturedPackageCandidate {
    posture_diagnostics: Vec<registry_platform_yaml::Diagnostic>,
    compiled: CompiledRegistry,
    compiler_source_revision: String,
    from_package_digest: Option<String>,
    project: PackageSourceFile,
    project_assets: Vec<PackageSourceFile>,
    modules: Vec<PackageModuleSource>,
    fixture_journeys: PackageSourceFile,
    migration_plan: PackageMigrationPlanInput,
    prevalidation_schema_fingerprint: Option<String>,
    rehearsal_baseline: Option<RehearsalBaseline>,
}

/// The verified predecessor a successor candidate is rehearsed over: its
/// registry compiled from the packaged sources and the schema fingerprint its
/// manifest binds.
#[derive(Clone, Debug)]
struct RehearsalBaseline {
    registry: CompiledRegistry,
    schema_fingerprint: String,
}

impl CapturedPackageCandidate {
    fn registry(&self) -> &CompiledRegistry {
        &self.compiled
    }

    fn fixture_journeys(&self) -> &[u8] {
        &self.fixture_journeys.bytes
    }

    fn prevalidate(&self) -> Result<(), PackageError> {
        const PLACEHOLDER_SCHEMA_FINGERPRINT: &str =
            "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        self.clone()
            .prepare(
                self.prevalidation_schema_fingerprint
                    .as_deref()
                    .unwrap_or(PLACEHOLDER_SCHEMA_FINGERPRINT)
                    .to_owned(),
            )
            .map(|_| ())
    }

    fn prepare(self, schema_fingerprint: String) -> Result<PreparedPackage, PackageError> {
        registry_breg::package::prepare_package_with_project_assets(
            PackageBuildRequest {
                from_package_digest: self.from_package_digest,
                compiler_source_revision: self.compiler_source_revision,
                schema_fingerprint,
                project: self.project,
                modules: self.modules,
                fixture_journeys: self.fixture_journeys,
                migration_plan: self.migration_plan,
            },
            self.project_assets,
        )
    }
}

/// Return the public command tree without running a project operation.
pub fn command() -> clap::Command {
    let mut command = Cli::command();
    command.build();
    command
}

/// Parse the current process arguments and execute the selected operation.
///
/// The process streams are wrapped so the renderers can write the ANSI
/// attributes unconditionally: `AutoStream` keeps them when the destination is
/// a terminal and strips them when it is a pipe, a file, or a test harness,
/// honoring `NO_COLOR` and `CLICOLOR_FORCE` on the way. A tutorial that
/// captures a command therefore records the same plain bytes it prints.
pub fn main_entry() -> ExitCode {
    registry_cli_report::install_panic_hook(
        registry_cli_report::Identity {
            binary: "bregctl",
            api_version: CTL_REPORT_API_VERSION,
            kind: CTL_REPORT_KIND,
            version: registry_platform_buildinfo::DISPLAY_VERSION,
        },
        registry_cli_report::json_requested(std::env::args_os()),
    );
    // Every PostgreSQL session this process opens names it, so an operator can
    // tell tooling sessions from the runtime's in `pg_stat_activity`. Nothing
    // has connected yet, so the name cannot already be fixed to another one.
    registry_breg::postgres::set_application_name("bregctl")
        .expect("bregctl names its PostgreSQL sessions before opening any");
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut stdout = AutoStream::new(stdout, AutoStream::choice(&io::stdout()));
    let mut stderr = AutoStream::new(stderr, AutoStream::choice(&io::stderr()));
    run_from(std::env::args_os(), &mut stdout, &mut stderr)
}

/// Run from explicit arguments. This is public so process-level tests can use
/// the exact command parser while keeping filesystem behavior in one place.
pub fn run_from<I, T>(arguments: I, stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let arguments: Vec<OsString> = arguments.into_iter().map(Into::into).collect();
    let machine_mode = requested_json(&arguments);
    let format_explicit = report_format_requested(&arguments);
    if machine_mode && help_requested(&arguments) {
        let catalog = registry_cli_reference::binary_catalog(
            command(),
            registry_platform_buildinfo::DISPLAY_VERSION,
            Some(registry_cli_reference::SYMBOLIC_LINK_REFUSAL),
        );
        let written = writeln!(
            stdout,
            "{}",
            serde_json::to_string(&catalog).expect("the command catalog serializes")
        );
        return ExitCode::from(if written.is_ok() {
            0
        } else {
            OPERATIONAL_FAILURE_EXIT
        });
    }
    let parsed = Cli::command()
        .try_get_matches_from(&arguments)
        .and_then(|matches| Cli::from_arg_matches(&matches).map(|cli| (cli, matches)));
    let (cli, matches) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                return ExitCode::from(if write!(stdout, "{error}").is_ok() {
                    0
                } else {
                    OPERATIONAL_FAILURE_EXIT
                });
            }
            let message = usage_message(&error, &arguments);
            if !machine_mode {
                return ExitCode::from(if writeln!(stderr, "error: {message}").is_ok() {
                    USAGE_EXIT
                } else {
                    OPERATIONAL_FAILURE_EXIT
                });
            }
            let report = FailureReport {
                ok: false,
                command: "usage",
                diagnostics: vec![tool_diagnostic(
                    diagnostic("usage.invalid", "arguments", &message),
                    DiagnosticArtifact::CommandArguments,
                    SuggestedAction::CorrectCommandUsage,
                )],
            };
            return write_failure_with_exit(
                &report,
                OutputFormat::Json,
                stdout,
                stderr,
                USAGE_EXIT,
            );
        }
    };

    if cli.format == OutputFormat::Junit
        && !matches!(&cli.command, Command::Test(args) if !args.fingerprint_only)
    {
        return junit::unsupported(&matches, stderr);
    }

    let run_posture_flag = match &cli.command {
        Command::List { .. } => Some(None),
        Command::Examples(args) => args.run_posture_flag(),
        Command::PrepareSource(args) => Some(args.posture.as_deref()),
        _ => None,
    };
    if let Some(flag) = run_posture_flag {
        let declaration = declared(flag);
        let refusal = match &declaration {
            Err(error) => Some((error.code(), error.message(), error.suggested_action())),
            Ok(posture)
                if posture.posture == Posture::Production
                    && posture.source != PostureSource::Default =>
            {
                Some((
                    "platform.posture.conflict",
                    "This command uses an rstack development run",
                    "Remove the production declaration or declare development.",
                ))
            }
            Ok(_) => None,
        };
        if let Some((code, message, action)) = refusal {
            return write_posture_usage(code, message, action, cli.format, stdout, stderr);
        }
    }

    let posture_flag = match &cli.command {
        Command::Serve(args) => Some(args.posture.flag.as_deref()),
        Command::Check(args) => Some(args.posture.flag.as_deref()),
        Command::Package(args) => Some(args.posture.flag.as_deref()),
        Command::Test(args) => Some(args.posture.flag.as_deref()),
        Command::Apply(args) => Some(args.posture.flag.as_deref()),
        Command::Plan(args) => Some(args.posture.flag.as_deref()),
        Command::Status(args) => Some(args.posture.flag.as_deref()),
        Command::Doctor(args) => Some(args.posture.flag.as_deref()),
        Command::Verify(args) => Some(args.posture.flag.as_deref()),
        Command::Diff(args) => Some(args.posture.flag.as_deref()),
        Command::Migration(MigrationArgs {
            command: MigrationCommand::Explain(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Migration(MigrationArgs {
            command: MigrationCommand::Reconcile(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Migration(MigrationArgs {
            command: MigrationCommand::Draft(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::History(HistoryArgs {
            command: HistoryCommand::Erase(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::History(HistoryArgs {
            command: HistoryCommand::Rebaseline(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Hook(HookArgs {
            command: HookCommand::List(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Hook(HookArgs {
            command: HookCommand::Drain(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Hook(HookArgs {
            command: HookCommand::Replay(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Hook(HookArgs {
            command: HookCommand::Discard(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ProposalRetention(ProposalRetentionArgs {
            command: ProposalRetentionCommand::List(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ProposalRetention(ProposalRetentionArgs {
            command: ProposalRetentionCommand::Erase(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ProposalRetention(ProposalRetentionArgs {
            command: ProposalRetentionCommand::CleanupAttachments(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ReviewRecovery(ReviewRecoveryArgs {
            command: ReviewRecoveryCommand::Resubmit(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ReviewRecovery(ReviewRecoveryArgs {
            command: ReviewRecoveryCommand::Close(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ReviewRecovery(ReviewRecoveryArgs {
            command: ReviewRecoveryCommand::RetryApplication(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ReviewRecovery(ReviewRecoveryArgs {
            command: ReviewRecoveryCommand::CancelProposal(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::EvidenceRetention(EvidenceRetentionArgs {
            command: EvidenceRetentionCommand::EraseExpired(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::IdempotencyRetention(IdempotencyRetentionArgs {
            command: IdempotencyRetentionCommand::EraseExpired(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ExternalProjection(ExternalProjectionArgs {
            command: ExternalProjectionCommand::Inspect(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ExternalProjection(ExternalProjectionArgs {
            command: ExternalProjectionCommand::Purge(args),
        }) => Some(args.target.posture.flag.as_deref()),
        Command::ImportAuthority(ImportAuthorityArgs {
            command: ImportAuthorityCommand::Open(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ImportAuthority(ImportAuthorityArgs {
            command: ImportAuthorityCommand::Close(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ImportAuthority(ImportAuthorityArgs {
            command: ImportAuthorityCommand::CloseExpired(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::ImportAuthority(ImportAuthorityArgs {
            command: ImportAuthorityCommand::List(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::InstanceClaim(InstanceClaimArgs {
            command: InstanceClaimCommand::Status(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::InstanceClaim(InstanceClaimArgs {
            command: InstanceClaimCommand::Adopt(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::FieldEncryption(FieldEncryptionArgs {
            command: FieldEncryptionCommand::Preflight(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::FieldEncryption(FieldEncryptionArgs {
            command: FieldEncryptionCommand::EraseHistory(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Data(DataArgs {
            command: DataCommand::Export(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Data(DataArgs {
            command: DataCommand::StatusExtract(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Data(DataArgs {
            command: DataCommand::Import(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Data(DataArgs {
            command:
                DataCommand::Runs(DataRunsArgs {
                    command: DataRunsCommand::List(args),
                }),
        }) => Some(args.posture.flag.as_deref()),
        Command::Data(DataArgs {
            command:
                DataCommand::Runs(DataRunsArgs {
                    command: DataRunsCommand::Cancel(args),
                }),
        }) => Some(args.posture.flag.as_deref()),
        Command::Statistics(StatisticsArgs {
            command: StatisticsCommand::Publish(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Statistics(StatisticsArgs {
            command: StatisticsCommand::Withdraw(args),
        }) => Some(args.posture.flag.as_deref()),
        Command::Generate(args) => Some(args.posture.flag.as_deref()),
        Command::Provision(args) => Some(args.shared.posture.as_deref()),
        Command::Timer(args) => Some(args.posture_flag()),
        Command::Mcp(McpArgs { command, .. }) | Command::Review(ReviewArgs { command, .. }) => {
            Some(match command {
                SupportingServiceCommand::Check(args) => args.posture.flag.as_deref(),
                SupportingServiceCommand::Serve(args) => args.posture.flag.as_deref(),
            })
        }
        Command::Api(_)
        | Command::List { .. }
        | Command::Connection { .. }
        | Command::Init(_)
        | Command::Project(_)
        | Command::Module(_)
        | Command::Examples(_)
        | Command::PrepareSource(_)
        | Command::RstackDev(_)
        | Command::Hook(HookArgs {
            command: HookCommand::Sample(_),
        })
        | Command::FieldEncryption(FieldEncryptionArgs {
            command: FieldEncryptionCommand::Keygen(_),
        })
        | Command::Explain(_)
        | Command::Data(DataArgs {
            command: DataCommand::Validate(_),
        }) => None,
    };
    let force_production = matches!(&cli.command, Command::Check(args) if args.production);
    let (posture, format) = if let Some(flag) = posture_flag {
        if force_production && flag == Some("development") {
            return write_posture_usage(
                "platform.posture.conflict",
                "--production and --posture development contradict each other",
                "Use one of them.",
                cli.format,
                stdout,
                stderr,
            );
        }
        let posture = match declared(flag.or(force_production.then_some("production"))) {
            Ok(posture) => posture,
            Err(error) => {
                let message = if force_production
                    && flag.is_none()
                    && error.code() == "platform.posture.conflict"
                {
                    "--production and REGISTRY_STACK_POSTURE declare different postures"
                } else {
                    error.message()
                };
                return write_posture_usage(
                    error.code(),
                    message,
                    error.suggested_action(),
                    cli.format,
                    stdout,
                    stderr,
                );
            }
        };
        if matches!(&cli.command, Command::Check(args) if args.require_package_closure)
            && posture.posture != Posture::Production
        {
            return write_posture_usage(
                "platform.posture.conflict",
                "--require-package-closure requires production posture",
                "Declare production posture or omit --require-package-closure.",
                cli.format,
                stdout,
                stderr,
            );
        }
        (posture, cli.format.with_posture(posture))
    } else {
        (DEFAULT_POSTURE, cli.format)
    };
    let result = match cli.command {
        Command::Api(args) => {
            if format_explicit {
                let _ = writeln!(
                    stderr,
                    "error: --format is not supported by api because the HTTP response is written to stdout unchanged"
                );
                return ExitCode::from(USAGE_EXIT);
            }
            return match registry_cli_api::run_api("breg", *args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    let _ = writeln!(stderr, "error: {error}");
                    ExitCode::from(error.exit_code())
                }
            };
        }
        Command::List { route, person } => {
            let result = registry_rstack_dev::LocalIdentity::breg(&person).and_then(|identity| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(list_records(&route, identity))
            });
            return match result {
                Ok(page) => write_list_success(&route, &page, format, stdout, stderr),
                Err(error) => write_failure(&list_failure(error), format, stdout, stderr),
            };
        }
        Command::Connection { command } => {
            if let registry_cli_api::ConnectionCommand::Check(args) = &command {
                return match registry_cli_api::run_connection_check(
                    &args.file,
                    format.is_json(),
                    args.deny_warnings,
                    registry_platform_buildinfo::DISPLAY_VERSION,
                ) {
                    Ok(code) => ExitCode::from(code),
                    Err(error) => {
                        let _ = writeln!(stderr, "error: {error}");
                        ExitCode::from(error.exit_code())
                    }
                };
            }
            if format_explicit {
                let _ = writeln!(
                    stderr,
                    "error: --format is not supported by connection; remove it and retry"
                );
                return ExitCode::from(USAGE_EXIT);
            }
            return match registry_cli_api::run_connection("breg", command) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    let _ = writeln!(stderr, "error: {error}");
                    ExitCode::from(error.exit_code())
                }
            };
        }
        Command::Serve(args) => {
            return serve(posture, args, format, format_explicit, stdout, stderr);
        }
        Command::Mcp(args) => {
            return supporting_service(
                posture,
                SupportingServiceInvocation {
                    command: "mcp",
                    spec: selected_binary::BREG_MCP,
                    explicit_binary: args.breg_mcp_bin,
                    action: args.command,
                },
                format,
                format_explicit,
                stdout,
                stderr,
            );
        }
        Command::Review(args) => {
            return supporting_service(
                posture,
                SupportingServiceInvocation {
                    command: "review",
                    spec: selected_binary::BREG_REVIEW,
                    explicit_binary: args.breg_review_bin,
                    action: args.command,
                },
                format,
                format_explicit,
                stdout,
                stderr,
            );
        }
        Command::Examples(args) => {
            return match examples::run(args) {
                Ok(report) => write_examples_success(&report, format, stdout, stderr),
                Err(error) => match error.downcast::<examples::CatalogueRefused>() {
                    Ok(refused) => write_refusal(
                        &Refusal::Document(DocumentRefusal {
                            command: "examples",
                            subject: "the example scenarios",
                            report: refused.0,
                        }),
                        format,
                        stdout,
                        stderr,
                    ),
                    Err(error) => write_failure(
                        &source_failure(
                            "examples",
                            diagnostic("examples.failed", "examples", &format!("{error:#}")),
                            DiagnosticArtifact::CommandArguments,
                            SuggestedAction::CorrectCommandUsage,
                        ),
                        format,
                        stdout,
                        stderr,
                    ),
                },
            };
        }
        Command::PrepareSource(args) => {
            return match prepare_source::run(args) {
                Ok(report) => write_source_preparation(&report, format, stdout, stderr),
                Err(error) => write_failure(
                    &source_failure(
                        "prepare-source",
                        diagnostic(
                            "prepare-source.failed",
                            "prepare-source",
                            &format!("{error:#}"),
                        ),
                        DiagnosticArtifact::CommandArguments,
                        SuggestedAction::CorrectCommandUsage,
                    ),
                    format,
                    stdout,
                    stderr,
                ),
            };
        }
        Command::RstackDev(args) => return registry_rstack_dev::run(args, stdout, stderr),
        Command::Init(args) => match (args.from, args.template.as_deref()) {
            (None, None) => init(&args.destination),
            (None, Some(id)) => starters::run(&args.destination, id),
            (Some(model), None) => {
                let source = match (&args.selection, &args.selection_preset) {
                    (Some(path), _) => init_from_model::Source::File(path),
                    (None, Some(name)) => init_from_model::Source::Starter(name),
                    (None, None) => init_from_model::Source::Interactive,
                };
                return match init_from_model::derive_from(&args.destination, &model, source) {
                    Ok(report) => write_success(&report, format, stdout, stderr),
                    Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
                };
            }
            (Some(_), Some(_)) => unreachable!("clap refuses --from together with --template"),
        },
        Command::Check(CheckArgs {
            file: Some(file),
            project,
            deny_warnings,
            ..
        }) => {
            return file_check::run(
                &file_check::Request {
                    file: &file,
                    project: project.as_deref(),
                    deny_warnings,
                },
                format,
                stdout,
                stderr,
            );
        }
        Command::Check(args) => {
            let request = check::Request {
                project: args.project.as_deref(),
                package: args.package.as_deref(),
                production: args.require_package_closure || args.production,
                deny_warnings: args.deny_warnings,
                runtime_config: args.runtime_config.as_deref(),
                environment: args.environment,
            };
            return check::run(posture, &request, format, stdout, stderr);
        }
        Command::Module(args) => match args.command {
            ModuleCommand::Add(args) => match args.module {
                ModuleAddCommand::Consent(args) => {
                    consent_module::add_consent_module(&args.project, &args.subject)
                }
            },
        },
        Command::Project(args) => match args.command {
            ProjectCommand::Concepts { from } => {
                let names = match init_from_model::concept_names(from) {
                    Ok(names) => names,
                    Err(diagnostic) => {
                        return write_failure(
                            &source_failure(
                                "project concepts",
                                diagnostic,
                                DiagnosticArtifact::ModelSelection,
                                SuggestedAction::CorrectModelSelection,
                            ),
                            format,
                            stdout,
                            stderr,
                        )
                    }
                };
                return write_result(
                    if format.is_json() {
                        write_ctl_report(format, stdout, &json!({"ok":true,"command":"project concepts","model":from,"concepts":names})).map_err(io::Error::other)
                    } else {
                        writeln!(stdout, "{}", names.join("\n"))
                    },
                    stderr,
                );
            }
            ProjectCommand::Lock(args) => project_lock(&args.project, args.check),
            ProjectCommand::ActionTest(args) => {
                return match action_test(&args) {
                    Ok(report) => write_action_test_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                };
            }
        },
        Command::Generate(args) => generate_requested(posture, &args),
        Command::Explain(args) => {
            return match explain(
                args.subject,
                args.project.as_deref(),
                args.package.as_deref(),
                profile(args.production),
                args.scenario.as_deref(),
            ) {
                Ok(report) => write_success(&report, format, stdout, stderr),
                Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
            };
        }
        Command::Diff(args) => {
            return match diff(posture, &args) {
                Ok(report) => write_diff_success(&report, format, stdout, stderr),
                Err(failure) => write_failure(&failure, format, stdout, stderr),
            };
        }
        Command::Package(args) => {
            return match package(&args.package, posture) {
                Ok(report) => write_package_success(&report, format, stdout, stderr),
                Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
            };
        }
        Command::Test(args) if args.fingerprint_only => {
            return match measure_schema_fingerprint(posture, &args) {
                Ok(report) => write_schema_fingerprint(&report, format, stdout, stderr),
                Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
            };
        }
        Command::Test(args) => {
            return match test(posture, &args) {
                Ok(report) => write_schema_test_success(&report, format, stdout, stderr),
                Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
            };
        }
        Command::Apply(args) => {
            return match apply(posture, &args) {
                Ok(report) => write_apply_success(&report, format, stdout, stderr),
                Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
            };
        }
        Command::Plan(args) => {
            return match plan(posture, &args) {
                Ok(report) => write_plan_success(&report, format, stdout, stderr),
                Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
            };
        }
        Command::Provision(args) => return provision(posture, &args, format),
        Command::Status(args) => {
            return match status(posture, &args) {
                Ok(report) => write_status(&report, format, stdout, stderr),
                Err(failure) => write_failure(&failure, format, stdout, stderr),
            };
        }
        Command::Timer(args) => {
            return timer_operator_lifecycle::run(posture, args, format, stdout, stderr);
        }
        Command::Doctor(args) => {
            return match doctor::run(posture, &args.runtime_config) {
                Ok(success) => write_doctor_success(&success, format, stdout, stderr),
                Err(refusal) => {
                    let (artifact, action) = if refusal.runtime_configuration {
                        (
                            DiagnosticArtifact::RuntimeConfiguration,
                            SuggestedAction::CorrectRuntimeConfiguration,
                        )
                    } else {
                        (
                            DiagnosticArtifact::StartupDependencies,
                            SuggestedAction::VerifyStartupDependencies,
                        )
                    };
                    write_failure(
                        &FailureReport {
                            ok: false,
                            command: "doctor",
                            diagnostics: refusal
                                .diagnostics
                                .into_iter()
                                .map(|diagnostic| {
                                    tool_diagnostic(diagnostic, artifact, action.clone())
                                })
                                .collect(),
                        },
                        format,
                        stdout,
                        stderr,
                    )
                }
            };
        }
        Command::Verify(args) => {
            return match verify(posture, &args) {
                Ok(report) => write_verify_success(&report, format, stdout, stderr),
                Err(failure) => write_failure(&failure, format, stdout, stderr),
            };
        }
        Command::Migration(args) => match args.command {
            MigrationCommand::Explain(args) => {
                return match migration_explain(posture, &args) {
                    Ok(report) => write_migration_explain_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                };
            }
            MigrationCommand::Reconcile(args) => {
                return match migration_reconcile(posture, &args) {
                    Ok(report) => {
                        write_migration_reconcile_success(&report, format, stdout, stderr)
                    }
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                };
            }
            MigrationCommand::Draft(args) => {
                return match migration_draft(posture, &args) {
                    Ok(report) => write_migration_draft_success(&report, format, stdout, stderr),
                    Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
                };
            }
        },
        Command::History(args) => match args.command {
            HistoryCommand::Erase(args) => {
                return match history_erase(posture, &args) {
                    Ok(report) => write_history_erase_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                };
            }
            HistoryCommand::Rebaseline(args) => {
                return match history_rebaseline(posture, &args) {
                    Ok(report) => write_history_rebaseline_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                };
            }
        },
        Command::Data(args) => match args.command {
            DataCommand::Validate(args) => {
                return match data_validate(&args) {
                    Ok(report) => write_data_validate_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                };
            }
            DataCommand::Import(args) => {
                return match data_import(posture, &args) {
                    Ok(report) => write_data_import_success(&report, format, stdout, stderr),
                    Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
                };
            }
            DataCommand::Export(args) => {
                return match data_export(posture, &args) {
                    Ok(report) => write_data_export_success(&report, format, stdout, stderr),
                    Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
                };
            }
            DataCommand::StatusExtract(args) => {
                return match status_extract::command(posture, &args) {
                    Ok(report) => status_extract::write_success(&report, format, stdout, stderr),
                    Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
                };
            }
            DataCommand::Runs(args) => match args.command {
                DataRunsCommand::List(args) => {
                    return match data_runs_list(posture, &args) {
                        Ok(report) => write_data_run_list_success(&report, format, stdout, stderr),
                        Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
                    };
                }
                DataRunsCommand::Cancel(args) => {
                    return match data_runs_cancel(posture, &args) {
                        Ok(report) => {
                            write_data_run_cancel_success(&report, format, stdout, stderr)
                        }
                        Err(refusal) => write_refusal(&refusal, format, stdout, stderr),
                    };
                }
            },
        },
        Command::Statistics(args) => match args.command {
            StatisticsCommand::Publish(args) => {
                return match statistics_publish(posture, &args) {
                    Ok(report) => write_statistics_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                };
            }
            StatisticsCommand::Withdraw(args) => {
                return match statistics_withdraw(posture, &args) {
                    Ok(report) => write_statistics_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                };
            }
        },
        Command::Hook(args) => {
            return match args.command {
                HookCommand::Sample(args) => match hook_sample(&args) {
                    Ok(report) => write_hook_sample_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                },
                HookCommand::List(args) => match hook_list(posture, &args) {
                    Ok(report) => write_hook_list_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                },
                HookCommand::Drain(args) => match hook_drain(posture, &args) {
                    Ok(report) => write_hook_drain_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                },
                HookCommand::Replay(args) => match hook_replay(posture, &args) {
                    Ok(report) => write_hook_replay_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                },
                HookCommand::Discard(args) => match hook_discard(posture, &args) {
                    Ok(report) => write_hook_discard_success(&report, format, stdout, stderr),
                    Err(failure) => write_failure(&failure, format, stdout, stderr),
                },
            };
        }
        Command::EvidenceRetention(args) => {
            use registry_breg::action_evidence_maintenance as maintenance;
            let EvidenceRetentionCommand::EraseExpired(args) = args.command;
            let outcome = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| registry_breg::mutation::MutationError::Unavailable)
                .and_then(|runtime| {
                    if args.apply {
                        runtime.block_on(maintenance::erase_expired(
                            &args.runtime_config,
                            &args.before,
                            posture,
                        ))
                    } else {
                        runtime.block_on(maintenance::preview_expired(
                            &args.runtime_config,
                            &args.before,
                            posture,
                        ))
                    }
                });
            return match outcome {
                Ok(count) => write_retention_success(
                    "evidence-retention erase-expired",
                    if args.apply {
                        "Erased expired action Evidence."
                    } else {
                        "Expired Evidence preview."
                    },
                    args.apply,
                    count,
                    format,
                    stdout,
                    stderr,
                ),
                Err(error) => {
                    write_failure(&evidence_retention_failure(error), format, stdout, stderr)
                }
            };
        }
        Command::IdempotencyRetention(args) => {
            use registry_breg::idempotency_retention::{
                preview_expired, IdempotencyRetentionOperatorService,
            };
            use registry_breg::mutation::MutationError;
            let IdempotencyRetentionCommand::EraseExpired(args) = args.command;
            let cutoff = chrono::DateTime::parse_from_rfc3339(&args.before)
                .map(|time| time.with_timezone(&chrono::Utc));
            let before = match cutoff {
                Ok(time) if args.runtime_config.is_absolute() && time <= chrono::Utc::now() => time,
                _ => {
                    return write_failure(
                        &idempotency_retention_failure(MutationError::InvalidRequest),
                        format,
                        stdout,
                        stderr,
                    )
                }
            };
            let config = match registry_breg::runtime_config::load_runtime_config(
                &args.runtime_config,
                posture,
            ) {
                Ok(config) => config,
                Err(error) => {
                    let failure = if is_posture_refusal(&error) {
                        runtime_config_failure("idempotency-retention erase-expired", error)
                    } else {
                        idempotency_retention_failure(MutationError::Unavailable)
                    };
                    return write_failure(&failure, format, stdout, stderr);
                }
            };
            let outcome = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| MutationError::Unavailable)
                .and_then(|runtime| {
                    runtime.block_on(async {
                        if !args.apply {
                            return preview_expired(&config, before).await;
                        }
                        IdempotencyRetentionOperatorService::from_loaded_config(config)
                            .await?
                            .erase_expired(before)
                            .await
                    })
                });
            return match outcome {
                Ok(count) => write_retention_success(
                    "idempotency-retention erase-expired",
                    if args.apply {
                        "Dropped expired held idempotency responses; the keys stay spent."
                    } else {
                        "Expired idempotency response preview."
                    },
                    args.apply,
                    count,
                    format,
                    stdout,
                    stderr,
                ),
                Err(error) => write_failure(
                    &idempotency_retention_failure(error),
                    format,
                    stdout,
                    stderr,
                ),
            };
        }
        Command::ExternalProjection(args) => {
            use registry_breg::external_projection_maintenance as maintenance;
            let (command, target) = match &args.command {
                ExternalProjectionCommand::Inspect(target) => {
                    ("external-projection inspect", target)
                }
                ExternalProjectionCommand::Purge(args) => {
                    ("external-projection purge", &args.target)
                }
            };
            let path = target.runtime_config.as_path();
            let projection = target.projection.as_str();
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return write_failure(
                    &source_failure(
                        command,
                        diagnostic(
                            "external-projection.runtime.unavailable",
                            "runtime",
                            "the external projection maintenance runtime is unavailable",
                        ),
                        DiagnosticArtifact::DatabaseMigration,
                        SuggestedAction::VerifyMigrationAuthority,
                    ),
                    format,
                    stdout,
                    stderr,
                );
            };
            let outcome = runtime.block_on(async {
                if external_projection_runs_purge(&args.command) {
                    maintenance::purge(path, projection, posture).await
                } else {
                    maintenance::inspect(path, projection, posture).await
                }
            });
            return match outcome {
                Ok(scope) => {
                    write_external_projection_success(&args.command, &scope, format, stdout, stderr)
                }
                Err(error) => write_failure(
                    &external_projection_failure(command, error),
                    format,
                    stdout,
                    stderr,
                ),
            };
        }
        Command::ReviewRecovery(ReviewRecoveryArgs {
            command: ReviewRecoveryCommand::CancelProposal(args),
        }) => {
            let command = "review-recovery cancel-proposal";
            return match review_recovery::cancel_proposal(
                posture,
                &args.runtime_config,
                &args.action_id,
                &args.proposal_id,
                &args.operator_reference,
            ) {
                Ok(outcome) => write_proposal_cancellation_success(
                    &ProposalCancellationSuccessReport {
                        ok: true,
                        command,
                        outcome,
                    },
                    format,
                    stdout,
                    stderr,
                ),
                Err(error) => write_failure(
                    &review_recovery_failure(command, error),
                    format,
                    stdout,
                    stderr,
                ),
            };
        }
        Command::ReviewRecovery(args) => {
            let (command, operation, args) = match args.command {
                ReviewRecoveryCommand::Resubmit(args) => (
                    "review-recovery resubmit",
                    ReviewRecoveryOperation::Resubmit,
                    args,
                ),
                ReviewRecoveryCommand::Close(args) => (
                    "review-recovery close",
                    ReviewRecoveryOperation::Close,
                    args,
                ),
                ReviewRecoveryCommand::RetryApplication(args) => (
                    "review-recovery retry-application",
                    ReviewRecoveryOperation::RetryApplication,
                    args,
                ),
                ReviewRecoveryCommand::CancelProposal(_) => {
                    unreachable!("cancel-proposal is dispatched above")
                }
            };
            return match review_recovery::recover(
                posture,
                operation,
                &args.runtime_config,
                &args.action_id,
                &args.proposal_id,
                args.submission_version,
            ) {
                Ok(outcome) => write_review_recovery_success(
                    &ReviewRecoverySuccessReport {
                        ok: true,
                        command,
                        outcome,
                    },
                    format,
                    stdout,
                    stderr,
                ),
                Err(error) => write_failure(
                    &review_recovery_failure(command, error),
                    format,
                    stdout,
                    stderr,
                ),
            };
        }
        Command::ProposalRetention(args) => {
            return match args.command {
                ProposalRetentionCommand::List(args) => {
                    match proposal_retention_list(posture, &args) {
                        Ok(report) => {
                            write_proposal_retention_list_success(&report, format, stdout, stderr)
                        }
                        Err(failure) => write_failure(&failure, format, stdout, stderr),
                    }
                }
                ProposalRetentionCommand::Erase(args) => {
                    if args.apply {
                        match proposal_retention_erase(posture, &args) {
                            Ok(report) => write_proposal_retention_erase_success(
                                &report, format, stdout, stderr,
                            ),
                            Err(failure) => write_failure(&failure, format, stdout, stderr),
                        }
                    } else {
                        match proposal_retention_dry_run(posture, &args) {
                            Ok(report) => write_proposal_retention_dry_run_success(
                                &report, format, stdout, stderr,
                            ),
                            Err(failure) => write_failure(&failure, format, stdout, stderr),
                        }
                    }
                }
                ProposalRetentionCommand::CleanupAttachments(args) => {
                    match proposal_retention::cleanup_attachments(posture, &args.runtime_config) {
                        Ok((outcome, diagnostics)) => write_attachment_cleanup_success(
                            &AttachmentCleanupSuccessReport {
                                ok: true,
                                command: "proposal-retention cleanup-attachments",
                                outcome,
                                diagnostics,
                            },
                            format,
                            stdout,
                            stderr,
                        ),
                        Err(error) => write_failure(
                            &proposal_retention_failure(
                                "proposal-retention cleanup-attachments",
                                error,
                            ),
                            format,
                            stdout,
                            stderr,
                        ),
                    }
                }
            };
        }
        Command::ImportAuthority(args) => {
            let (command, outcome) = match args.command {
                ImportAuthorityCommand::Open(args) => (
                    "import-authority open",
                    import_authority_lifecycle::open(
                        posture,
                        &import_authority_lifecycle::OpenArguments {
                            runtime_config: &args.runtime_config,
                            entity: &args.entity,
                            profile: &args.profile,
                            max_items: args.max_items,
                            expires_in: &args.expires_in,
                            input_sha256: &args.input_sha256,
                            operator_reference: &args.operator_reference,
                            reason: &args.reason,
                        },
                    )
                    .map(|authority| vec![authority]),
                ),
                ImportAuthorityCommand::Close(args) => (
                    "import-authority close",
                    import_authority_lifecycle::close(
                        posture,
                        &import_authority_lifecycle::CloseArguments {
                            runtime_config: &args.runtime_config,
                            authority_id: &args.authority_id,
                            operator_reference: &args.operator_reference,
                            reason: &args.reason,
                        },
                    )
                    .map(|authority| vec![authority]),
                ),
                ImportAuthorityCommand::CloseExpired(args) => (
                    "import-authority close-expired",
                    import_authority_lifecycle::close_expired(posture, &args.runtime_config),
                ),
                ImportAuthorityCommand::List(args) => (
                    "import-authority list",
                    import_authority_lifecycle::list(posture, &args.runtime_config),
                ),
            };
            return match outcome {
                Ok(authorities) => {
                    write_import_authority_success(command, &authorities, format, stdout, stderr)
                }
                Err(error) => write_failure(
                    &import_authority_failure(command, error),
                    format,
                    stdout,
                    stderr,
                ),
            };
        }
        Command::InstanceClaim(args) => {
            return match args.command {
                InstanceClaimCommand::Status(args) => {
                    match instance_claim_lifecycle::status(posture, &args.runtime_config) {
                        Ok(status) => write_instance_claim_status(&status, format, stdout, stderr),
                        Err(error) => write_failure(
                            &instance_claim_failure("instance-claim status", error),
                            format,
                            stdout,
                            stderr,
                        ),
                    }
                }
                InstanceClaimCommand::Adopt(args) => {
                    if !args.acknowledge_original_retired {
                        return write_failure(
                            &instance_claim_acknowledgement_required(),
                            format,
                            stdout,
                            stderr,
                        );
                    }
                    match instance_claim_lifecycle::adopt(posture, &args.runtime_config) {
                        Ok(adoption) => {
                            write_instance_claim_adoption(&adoption, format, stdout, stderr)
                        }
                        Err(error) => write_failure(
                            &instance_claim_failure("instance-claim adopt", error),
                            format,
                            stdout,
                            stderr,
                        ),
                    }
                }
            };
        }
        Command::FieldEncryption(args) => {
            return match args.command {
                FieldEncryptionCommand::Keygen(args) => {
                    match field_encryption::keygen(&args.output) {
                        Ok(outcome) => {
                            write_field_encryption_keygen_success(&outcome, format, stdout, stderr)
                        }
                        Err(failure) => write_failure(
                            &field_encryption_keygen_failure(failure),
                            format,
                            stdout,
                            stderr,
                        ),
                    }
                }
                FieldEncryptionCommand::Preflight(args) => {
                    match field_encryption_preflight(posture, &args) {
                        Ok(report) => write_field_encryption_preflight_success(
                            &report, format, stdout, stderr,
                        ),
                        Err(failure) => write_failure(&failure, format, stdout, stderr),
                    }
                }
                FieldEncryptionCommand::EraseHistory(args) => {
                    match field_encryption_erase_history(posture, &args) {
                        Ok(report) => write_field_encryption_erase_history_success(
                            &report, format, stdout, stderr,
                        ),
                        Err(failure) => write_failure(&failure, format, stdout, stderr),
                    }
                }
            };
        }
    };

    match result {
        Ok(report) => write_success(&report, format, stdout, stderr),
        Err(failure) => write_failure(&failure, format, stdout, stderr),
    }
}

fn write_posture_usage(
    code: &str,
    message: &str,
    action: &str,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(
            format,
            stdout,
            &json!({
                "ok": false,
                "command": "usage",
                "status": registry_cli_report::Status::UsageError.as_str(),
                "diagnostics": [{
                    "severity": "error",
                    "artifact": "command-arguments",
                    "path": "posture",
                    "code": code,
                    "message": message,
                    "suggestedAction": action,
                }],
            }),
        )
        .map_err(io::Error::other)
        .and_then(|()| writeln!(stdout))
    } else {
        writeln!(stderr, "error[{code}]: {message}\n  next: {action}")
    };
    ExitCode::from(if result.is_ok() {
        USAGE_EXIT
    } else {
        OPERATIONAL_FAILURE_EXIT
    })
}

fn serve(
    posture: DeclaredPosture,
    args: ServeArgs,
    format: OutputFormat,
    format_explicit: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if format_explicit {
        return reject_service_format("serve", format, stdout, stderr);
    }

    let binary =
        match selected_binary::resolve_managed(selected_binary::BREG, args.breg_bin.as_deref()) {
            Ok(Some(binary)) => binary,
            Ok(None) => args.breg_bin.unwrap_or_else(|| PathBuf::from("breg")),
            Err(error) => {
                let _ = writeln!(stderr, "bregctl serve could not select breg: {error:#}");
                return ExitCode::from(OPERATIONAL_FAILURE_EXIT);
            }
        };
    let mut command = ProcessCommand::new(binary);
    command
        .arg("--runtime-config")
        .arg(args.runtime_config)
        .arg("--posture")
        .arg(posture.posture.as_str());
    replace_with_service(command, "breg", stderr)
}

struct SupportingServiceInvocation {
    command: &'static str,
    spec: selected_binary::HelperSpec,
    explicit_binary: Option<PathBuf>,
    action: SupportingServiceCommand,
}

fn supporting_service(
    posture: DeclaredPosture,
    invocation: SupportingServiceInvocation,
    format: OutputFormat,
    format_explicit: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if matches!(&invocation.action, SupportingServiceCommand::Serve(_)) && format_explicit {
        return reject_service_format(invocation.command, format, stdout, stderr);
    }

    let binary = match selected_binary::resolve_managed(
        invocation.spec,
        invocation.explicit_binary.as_deref(),
    ) {
        Ok(Some(binary)) => binary,
        Ok(None) => invocation
            .explicit_binary
            .unwrap_or_else(|| PathBuf::from(invocation.spec.binary)),
        Err(error) => {
            let _ = writeln!(
                stderr,
                "bregctl {} could not select {}: {error:#}",
                invocation.command, invocation.spec.binary
            );
            return ExitCode::from(OPERATIONAL_FAILURE_EXIT);
        }
    };
    let mut command = ProcessCommand::new(binary);
    command.env("REGISTRY_STACK_POSTURE", posture.posture.as_str());
    match invocation.action {
        SupportingServiceCommand::Serve(args) => {
            command
                .arg("--runtime-config")
                .arg(args.runtime_config)
                .arg("serve");
        }
        SupportingServiceCommand::Check(args) => {
            command
                .arg("--runtime-config")
                .arg(args.runtime_config)
                .arg("check")
                .arg("--format")
                .arg(if format.is_json() { "json" } else { "human" });
            if args.deny_warnings {
                command.arg("--deny-warnings");
            }
            if args.environment {
                command.arg("--environment");
            }
        }
    }
    replace_with_service(command, invocation.spec.binary, stderr)
}

fn reject_service_format(
    command: &'static str,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let report = source_failure(
        "usage",
        diagnostic(
            "usage.invalid",
            "format",
            &format!(
                "--format does not apply to the {command} service because service logs keep the runtime contract"
            ),
        ),
        DiagnosticArtifact::CommandArguments,
        SuggestedAction::CorrectCommandUsage,
    );
    if format.is_json() {
        let result = write_ctl_report(format, &mut *stdout, &report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout));
        if result.is_err() {
            let _ = writeln!(stderr, "bregctl: output could not be written");
            return ExitCode::from(OPERATIONAL_FAILURE_EXIT);
        }
    } else {
        let _ = writeln!(
            stderr,
            "error: --format does not apply to the {command} service"
        );
    }
    ExitCode::from(USAGE_EXIT)
}

#[cfg(unix)]
fn replace_with_service(
    mut command: ProcessCommand,
    name: &str,
    stderr: &mut dyn Write,
) -> ExitCode {
    use std::os::unix::process::CommandExt as _;

    let error = command.exec();
    let _ = writeln!(stderr, "bregctl serve could not start {name}: {error}");
    ExitCode::from(OPERATIONAL_FAILURE_EXIT)
}

#[cfg(not(unix))]
fn replace_with_service(
    mut command: ProcessCommand,
    name: &str,
    stderr: &mut dyn Write,
) -> ExitCode {
    match command.status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(OPERATIONAL_FAILURE_EXIT),
        ),
        Err(error) => {
            let _ = writeln!(stderr, "bregctl serve could not start {name}: {error}");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

fn proposal_retention_list(
    posture: DeclaredPosture,
    args: &ProposalRetentionListArgs,
) -> Result<ProposalRetentionListSuccessReport, FailureReport> {
    let outcome = proposal_retention::list(
        posture,
        &args.runtime_config,
        args.action_id.as_deref(),
        args.after_cursor.as_deref(),
        args.limit,
    )
    .map_err(|error| proposal_retention_failure("proposal-retention list", error))?;
    Ok(ProposalRetentionListSuccessReport {
        ok: true,
        command: "proposal-retention list",
        outcome,
    })
}

fn proposal_retention_dry_run(
    posture: DeclaredPosture,
    args: &ProposalRetentionExactArgs,
) -> Result<ProposalRetentionDryRunSuccessReport, FailureReport> {
    let outcome = proposal_retention::dry_run(
        posture,
        &args.runtime_config,
        &args.action_id,
        &args.proposal_id,
        args.submission_version,
    )
    .map_err(|error| proposal_retention_failure("proposal-retention erase", error))?;
    Ok(ProposalRetentionDryRunSuccessReport {
        ok: true,
        command: "proposal-retention erase",
        applied: false,
        outcome,
    })
}

fn proposal_retention_erase(
    posture: DeclaredPosture,
    args: &ProposalRetentionExactArgs,
) -> Result<ProposalRetentionEraseSuccessReport, FailureReport> {
    let outcome = proposal_retention::erase(
        posture,
        &args.runtime_config,
        &args.action_id,
        &args.proposal_id,
        args.submission_version,
    )
    .map_err(|error| proposal_retention_failure("proposal-retention erase", error))?;
    Ok(ProposalRetentionEraseSuccessReport {
        ok: true,
        command: "proposal-retention erase",
        applied: true,
        outcome,
    })
}

fn evidence_retention_failure(error: registry_breg::mutation::MutationError) -> FailureReport {
    let command = "evidence-retention erase-expired";
    match error {
        registry_breg::mutation::MutationError::MigrationLockHeld => source_failure(
            command,
            diagnostic(
                "evidence-retention.in-progress",
                "database",
                "another session held the exclusive migration lock past the lock timeout, so an apply, an adoption, a migration reconcile, or other registry maintenance is in progress. Nothing was erased. Retry the same erasure once it releases",
            ),
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::RetryAfterMigrationLockReleases,
        ),
        registry_breg::mutation::MutationError::PackagePinMismatch(mismatch) => {
            package_pin_failure(
                command,
                "evidence-retention.package.refused",
                "package",
                &mismatch,
            )
        }
        _ => source_failure(
            command,
            diagnostic(
                "evidence-retention.unavailable",
                "evidenceRetention",
                "Verify the absolute runtime configuration, migration authority and nonfuture RFC 3339 cutoff.",
            ),
            DiagnosticArtifact::EvidenceRetentionOperation,
            SuggestedAction::VerifyEvidenceRetentionOperation,
        ),
    }
}

fn idempotency_retention_failure(error: registry_breg::mutation::MutationError) -> FailureReport {
    let command = "idempotency-retention erase-expired";
    match error {
        registry_breg::mutation::MutationError::MigrationLockHeld => source_failure(
            command,
            diagnostic(
                "idempotency-retention.in-progress",
                "database",
                "another session held the exclusive migration lock past the lock timeout, so an apply, an adoption, a migration reconcile, or other registry maintenance is in progress. Nothing was dropped. Retry the same sweep once it releases",
            ),
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::RetryAfterMigrationLockReleases,
        ),
        registry_breg::mutation::MutationError::PackagePinMismatch(mismatch) => {
            package_pin_failure(
                command,
                "idempotency-retention.package.refused",
                "package",
                &mismatch,
            )
        }
        _ => source_failure(
            command,
            diagnostic(
                "idempotency-retention.unavailable",
                "idempotencyRetention",
                "Verify the absolute runtime configuration, migration authority and nonfuture RFC 3339 cutoff.",
            ),
            DiagnosticArtifact::IdempotencyRetentionOperation,
            SuggestedAction::VerifyIdempotencyRetentionOperation,
        ),
    }
}

const ERASURE_PREVIEW_NOTICE: &str = "Preview only. Nothing was erased. Pass --apply to erase.";
const IRREVERSIBLE_ERASURE_PREVIEW_NOTICE: &str =
    "Preview only. Nothing was erased. This erasure cannot be undone. Pass --apply to erase.";

fn write_retention_success(
    command: &str,
    lead: &str,
    applied: bool,
    count: u64,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        let report = json!({
            "ok": true,
            "command": command,
            "applied": applied,
            "erased": count,
        });
        write_ctl_report(format, &mut *stdout, &report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else if applied {
        render_report(lead, &[("erased", count.to_string())], stdout)
    } else {
        render_report(lead, &[("would erase", count.to_string())], stdout)
            .and_then(|()| writeln!(stderr, "{ERASURE_PREVIEW_NOTICE}"))
    };
    write_result(result, stderr)
}

fn external_projection_runs_purge(command: &ExternalProjectionCommand) -> bool {
    matches!(command, ExternalProjectionCommand::Purge(args) if args.apply)
}

fn write_external_projection_success(
    command: &ExternalProjectionCommand,
    scope: &Value,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let (name, lead, applied) = match command {
        ExternalProjectionCommand::Inspect(_) => (
            "external-projection inspect",
            "External projection scope.",
            None,
        ),
        ExternalProjectionCommand::Purge(args) if args.apply => (
            "external-projection purge",
            "Purged the external projection scope and its cached rows.",
            Some(true),
        ),
        ExternalProjectionCommand::Purge(_) => (
            "external-projection purge",
            "External projection purge preview.",
            Some(false),
        ),
    };
    let result = if format.is_json() {
        let report = match applied {
            Some(applied) => json!({
                "ok": true,
                "command": name,
                "applied": applied,
                "scope": scope,
            }),
            None => json!({
                "ok": true,
                "command": name,
                "scope": scope,
            }),
        };
        write_ctl_report(format, &mut *stdout, &report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(lead, &external_projection_pairs(scope), stdout).and_then(|()| {
            if applied == Some(false) {
                writeln!(stderr, "{ERASURE_PREVIEW_NOTICE}")
            } else {
                Ok(())
            }
        })
    };
    write_result(result, stderr)
}

/// The scope fields an operator reads in human output. Counts appear only
/// when inspection returned them.
fn external_projection_pairs(scope: &Value) -> Vec<(&'static str, String)> {
    let text = |value: &Value| match value {
        Value::String(text) => text.clone(),
        Value::Null => "none".to_owned(),
        other => other.to_string(),
    };
    let mut pairs = vec![
        ("projection", text(&scope["projection"])),
        ("epoch", text(&scope["epoch"])),
        ("active", text(&scope["active"])),
        ("cache TTL seconds", text(&scope["cacheTtlSeconds"])),
    ];
    if let Some(counts) = scope.get("snapshotCounts") {
        pairs.push(("fresh snapshots", text(&counts["fresh"])));
        pairs.push(("expired snapshots", text(&counts["expired"])));
        pairs.push(("invalidated snapshots", text(&counts["invalidated"])));
    }
    pairs
}

fn external_projection_failure(
    command: &'static str,
    error: registry_breg::external_projection_maintenance::ExternalProjectionMaintenanceError,
) -> FailureReport {
    use registry_breg::external_projection_maintenance::ExternalProjectionMaintenanceError as Error;
    let operation = |code: &str, message: &str| {
        source_failure(
            command,
            diagnostic(code, "externalProjection", message),
            DiagnosticArtifact::ExternalProjectionOperation,
            SuggestedAction::VerifyExternalProjectionOperation,
        )
    };
    let migration = |code: &str, message: &str| {
        source_failure(
            command,
            diagnostic(code, "database", message),
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        )
    };
    match error {
        Error::RuntimeConfigPath => source_failure(
            command,
            diagnostic(
                "external-projection.runtime-config.path-invalid",
                "runtimeConfig",
                "the runtime configuration path must be absolute",
            ),
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        Error::RuntimeConfig(error) => runtime_config_failure(command, error),
        Error::PackageRefused(error) => source_failure(
            command,
            diagnostic(
                "external-projection.package.refused",
                "package",
                &package_refusal_message(&error, "the active runtime package was refused"),
            ),
            DiagnosticArtifact::VerifiedPackage,
            package_refusal_action(&error),
        ),
        Error::DatabaseConfiguration => migration(
            "external-projection.database-configuration.refused",
            "the database connection configuration was refused: database.runtimeUrlRef or database.migrationUrlRef did not resolve to a PostgreSQL URL that names its configured role under database.roles. Nothing was changed",
        ),
        Error::DatabaseUnavailable => migration(
            "external-projection.database.unavailable",
            "the database could not be reached or did not complete a statement or the commit. A purge whose commit was not acknowledged may have taken effect: run `bregctl external-projection inspect` before rerunning it",
        ),
        Error::MigrationAuthority => migration(
            "external-projection.migration-authority.refused",
            "external projection maintenance requires the configured migration authority: database.migrationUrlRef must connect as database.roles.migration, without administrative authority, owning the registry schemas",
        ),
        Error::PostureMismatch { recorded, .. } => posture_mismatch_failure(command, recorded),
        Error::NotReady => migration(
            "external-projection.not-ready",
            "the database is not ready for the active package, or its activation changed after the command opened it. Nothing was changed. Run `bregctl doctor` to name the cause, then rerun the command",
        ),
        Error::AuditUnavailable => source_failure(
            command,
            diagnostic(
                "external-projection.audit.unavailable",
                "audit",
                "the audit destination could not be opened or refused an entry; check the audit path and its directory permissions. When it refused the outcome entry the change committed: run `bregctl external-projection inspect` before retrying",
            ),
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        Error::MigrationLockHeld => source_failure(
            command,
            diagnostic(
                "external-projection.in-progress",
                "database",
                "another session held the exclusive migration lock past the lock timeout, so an apply, an adoption, a migration reconcile, or other registry maintenance is in progress. Nothing was changed. Retry once it releases",
            ),
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::RetryAfterMigrationLockReleases,
        ),
        Error::PackagePinMismatch(mismatch) => package_pin_failure(
            command,
            "external-projection.package.refused",
            "package",
            &mismatch,
        ),
        Error::UnknownProjection(_) => operation(
            "external-projection.unknown",
            "the projection is not an indexed external projection of the active package; name one the package declares",
        ),
        Error::NotBound(_) => operation(
            "external-projection.not-bound",
            &format!("{error}; nothing was changed"),
        ),
    }
}

fn proposal_retention_failure(
    command: &'static str,
    error: ProposalRetentionCliError,
) -> FailureReport {
    let (code, path, message, artifact, action) = match error {
        ProposalRetentionCliError::RuntimeConfig(error) => return runtime_config_failure(command, error),
        ProposalRetentionCliError::PackagePinMismatch(mismatch) => {
            return package_pin_failure(
                command,
                "proposal-retention.package.refused",
                "package",
                &mismatch,
            );
        }
        ProposalRetentionCliError::MigrationLockHeld => (
            "proposal-retention.in-progress",
            "database",
            "another session held the exclusive migration lock past the lock timeout, so an apply, an adoption, a migration reconcile, or other registry maintenance is in progress. A detail erasure that committed before the wait stays erased, which a `proposal-retention erase` preview shows. Retry the same operation once it releases",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::RetryAfterMigrationLockReleases,
        ),
        ProposalRetentionCliError::Operator => (
            "proposal-retention.operation.refused",
            "proposalRetention",
            "the Proposal retention operation was refused",
            DiagnosticArtifact::ProposalRetentionOperation,
            SuggestedAction::VerifyProposalRetentionOperation,
        ),
        ProposalRetentionCliError::ActiveDetailPinned => (
            "proposal-retention.detail.pinned",
            "proposalRetention",
            "active Proposal detail is still pinned",
            DiagnosticArtifact::ProposalRetentionOperation,
            SuggestedAction::VerifyProposalRetentionOperation,
        ),
        ProposalRetentionCliError::RetainMode => (
            "proposal-retention.mode.retain",
            "proposalRetention",
            "the Proposal retention policy does not permit operator erasure",
            DiagnosticArtifact::ProposalRetentionOperation,
            SuggestedAction::VerifyProposalRetentionOperation,
        ),
        ProposalRetentionCliError::ErasureUnaudited => (
            "proposal-retention.erasure.unaudited",
            "proposalRetention",
            "the erasure committed but its audit entry was not recorded; restore the audit destination, then reconcile the erased request against the database",
            DiagnosticArtifact::ProposalRetentionOperation,
            SuggestedAction::VerifyProposalRetentionOperation,
        ),
        ProposalRetentionCliError::AttachmentStorageBindingMismatch => (
            "proposal-retention.attachment-storage.binding-mismatch",
            "proposalRetention",
            "restore the original attachment storage binding and verification policy before retrying; the registry pin, retained content, or deletion tombstones still require them",
            DiagnosticArtifact::ProposalRetentionOperation,
            SuggestedAction::VerifyProposalRetentionOperation,
        ),
    };
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn review_recovery_failure(command: &'static str, error: ReviewRecoveryCliError) -> FailureReport {
    let (code, message) = match error {
        ReviewRecoveryCliError::NotFound if command == "review-recovery cancel-proposal" => (
            "review-recovery.proposal.not-found",
            "no Proposal with this UUID exists under this Action".to_owned(),
        ),
        ReviewRecoveryCliError::Operator => (
            "review-recovery.operation.refused",
            "the review recovery operation was refused; verify the absolute runtime configuration, migration authority, request UUID and positive proposal version".to_owned(),
        ),
        ReviewRecoveryCliError::NotFound => (
            "review-recovery.submission.not-found",
            "no retained review submission or application job exists for this exact request proposal version".to_owned(),
        ),
        ReviewRecoveryCliError::Ineligible { reason: "package-changed", .. } => (
            "review-recovery.submission.ineligible",
            "the current request is blocked by a package change (package-changed); its requester must Rebase and submit for fresh Review, or Cancel it; restoring the old package does not reopen the closed work".to_owned(),
        ),
        ReviewRecoveryCliError::Ineligible { reason: "application-refused", .. } => (
            "review-recovery.submission.ineligible",
            "the current request is blocked by a refused Apply (application-refused); its requester must Rebase and submit for fresh Review, or Cancel it".to_owned(),
        ),
        ReviewRecoveryCliError::Ineligible { reason: "review-ended", .. } => (
            "review-recovery.submission.ineligible",
            "the current request is blocked because its review authority ended the review without a decision (review-ended); its requester must Revise and submit for fresh Review, or Cancel it".to_owned(),
        ),
        ReviewRecoveryCliError::OperatorReference => (
            "review-recovery.request.invalid",
            OPERATOR_REFERENCE_GRAMMAR_MESSAGE.to_owned(),
        ),
        ReviewRecoveryCliError::Ineligible { reason: "action-open", state, .. } => (
            "review-recovery.proposal.ineligible",
            format!("the Proposal is {state}, not blocked, and its Action still accepts new work (action-open), so an operator does not cancel it; its requester can act on it, or activate a package that removes the Action's Start grants and run this again"),
        ),
        ReviewRecoveryCliError::Ineligible { reason: "already-ended", state, .. } => (
            "review-recovery.proposal.ineligible",
            format!("the Proposal has already ended (already-ended): it is {state}"),
        ),
        ReviewRecoveryCliError::Ineligible { reason: "initiator-upgrade", .. } => (
            "review-recovery.submission.ineligible",
            format!("initiator-upgrade: {}", registry_breg::review_store::REVIEW_INITIATOR_UPGRADE_ADVICE),
        ),
        ReviewRecoveryCliError::Ineligible {
            reason,
            state,
            code,
        } => (
            "review-recovery.submission.ineligible",
            format!(
                "the retained review or application does not accept this operation: reason {reason}, state {state}, code {}",
                code.as_deref().unwrap_or("none")
            ),
        ),
        ReviewRecoveryCliError::RecoveryUnaudited => (
            "review-recovery.recovery.unaudited",
            "the review recovery committed but its audit entry was not recorded; restore the audit destination, then read the submission's state from the database before retrying".to_owned(),
        ),
    };
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, "reviewRecovery", &message),
            DiagnosticArtifact::ReviewRecoveryOperation,
            SuggestedAction::VerifyReviewRecoveryOperation,
        )],
    }
}

pub(crate) const OPERATOR_REFERENCE_GRAMMAR_MESSAGE: &str = "--operator-reference must be 1 to 64 ASCII characters (letters, digits, and . _ : / # -), starting with an ASCII letter or digit. Pass an identifier such as OPS-1042 and keep free text in the change or ticket record";

fn import_authority_failure(
    command: &'static str,
    error: ImportAuthorityCliError,
) -> FailureReport {
    use registry_breg::import_authority::ImportAuthorityError;
    let (failure_diagnostic, artifact, action) = match error {
        ImportAuthorityCliError::RuntimeConfigPath => (
            diagnostic(
                "import-authority.runtime-config.invalid",
                "runtimeConfig",
                "the runtime configuration must be an absolute path",
            ),
            DiagnosticArtifact::ImportAuthority,
            SuggestedAction::CorrectCommandUsage,
        ),
        ImportAuthorityCliError::ExpiresIn => (
            diagnostic(
                "import-authority.expires-in.invalid",
                "expiresIn",
                "the authority window must be a whole number of minutes, hours, or days (for example 90m, 12h, or 7d), from one minute to at most 30 days",
            ),
            DiagnosticArtifact::ImportAuthority,
            SuggestedAction::CorrectImportAuthorityRequest,
        ),
        ImportAuthorityCliError::AuthorityId => (
            diagnostic(
                "import-authority.authority-id.invalid",
                "authorityId",
                "the authority identifier must be the UUID `import-authority open` or `import-authority list` reported",
            ),
            DiagnosticArtifact::ImportAuthority,
            SuggestedAction::CorrectImportAuthorityRequest,
        ),
        ImportAuthorityCliError::OperatorReference => (
            diagnostic(
                "import-authority.request.invalid",
                "importAuthority",
                OPERATOR_REFERENCE_GRAMMAR_MESSAGE,
            ),
            DiagnosticArtifact::ImportAuthority,
            SuggestedAction::CorrectImportAuthorityRequest,
        ),
        ImportAuthorityCliError::Authority(ImportAuthorityError::InvalidInput) => (
            diagnostic(
                "import-authority.request.invalid",
                "importAuthority",
                "the entity, profile, and reason must be present, bounded, and free of control characters. The volume must be at least one, and each pinned input digest must be 64 lowercase hexadecimal characters, named once, at most 16",
            ),
            DiagnosticArtifact::ImportAuthority,
            SuggestedAction::CorrectImportAuthorityRequest,
        ),
        ImportAuthorityCliError::Authority(ImportAuthorityError::NotImportable) => (
            diagnostic(
                "import-authority.grant.not-importable",
                "entity",
                "the entity and profile do not name an `import` grant of the active package; check them with `bregctl explain access`",
            ),
            DiagnosticArtifact::ImportAuthority,
            SuggestedAction::CorrectImportAuthorityRequest,
        ),
        ImportAuthorityCliError::Authority(ImportAuthorityError::AlreadyOpen) => (
            diagnostic(
                "import-authority.already-open",
                "entity",
                "an import authority is already open for this entity; close it with `bregctl import-authority close` before opening another",
            ),
            DiagnosticArtifact::ImportAuthority,
            SuggestedAction::VerifyImportAuthority,
        ),
        ImportAuthorityCliError::Authority(ImportAuthorityError::NotFound) => (
            diagnostic(
                "import-authority.not-found",
                "authorityId",
                "no import authority has this identifier; `bregctl import-authority list` names the recorded ones",
            ),
            DiagnosticArtifact::ImportAuthority,
            SuggestedAction::VerifyImportAuthority,
        ),
        ImportAuthorityCliError::Authority(ImportAuthorityError::NotReady) => (
            diagnostic(
                "import-authority.not-ready",
                "importAuthority",
                "the registry is not ready for import authority maintenance; apply the configured package first",
            ),
            DiagnosticArtifact::ImportAuthority,
            SuggestedAction::VerifyImportAuthority,
        ),
        ImportAuthorityCliError::Authority(ImportAuthorityError::PackagePinMismatch(mismatch)) => {
            return package_pin_failure(
                command,
                "import-authority.package.refused",
                "package",
                &mismatch,
            );
        }
        ImportAuthorityCliError::Authority(ImportAuthorityError::MigrationLockHeld) => (
            diagnostic(
                "import-authority.in-progress",
                "database",
                "another session held the exclusive migration lock past the lock timeout, so an apply, an adoption, a migration reconcile, or other registry maintenance is in progress. No authority changed. Retry the same command once it releases",
            ),
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::RetryAfterMigrationLockReleases,
        ),
        ImportAuthorityCliError::Authority(ImportAuthorityError::PostureMismatch { recorded, .. }) => {
            return posture_mismatch_failure(command, recorded);
        }
        ImportAuthorityCliError::Authority(ImportAuthorityError::Unavailable) => (
            diagnostic(
                "import-authority.unavailable",
                "importAuthority",
                "the import authority store is unavailable; verify the runtime configuration, the migration authority, the active package binding, and a keyed audit profile",
            ),
            DiagnosticArtifact::ImportAuthority,
            SuggestedAction::VerifyImportAuthority,
        ),
    };
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(failure_diagnostic, artifact, action)],
    }
}

fn instance_claim_acknowledgement_required() -> FailureReport {
    FailureReport {
        ok: false,
        command: "instance-claim adopt",
        diagnostics: vec![tool_diagnostic(
            diagnostic(
                "instance-claim.acknowledgement.required",
                "acknowledgeOriginalRetired",
                "adopting makes this database the only one that serves the Registry, and two databases serving one Registry become divergent writers of it: stop and retire every other copy, including the database the claim names when it is another one, then pass --acknowledge-original-retired",
            ),
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        )],
    }
}

fn instance_claim_failure(command: &'static str, error: InstanceClaimCliError) -> FailureReport {
    use registry_breg::instance_claim::InstanceClaimError;
    let (failure_diagnostic, artifact, action) = match error {
        InstanceClaimCliError::RuntimeConfigPath => (
            diagnostic(
                "instance-claim.runtime-config.invalid",
                "runtimeConfig",
                "the runtime configuration must be an absolute path",
            ),
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ),
        InstanceClaimCliError::Claim(InstanceClaimError::PostureMismatch { recorded, .. }) => {
            return posture_mismatch_failure(command, recorded);
        }
        InstanceClaimCliError::Claim(InstanceClaimError::Unavailable) => (
            diagnostic(
                "instance-claim.unavailable",
                "instanceClaim",
                "the instance claim is unavailable; verify the runtime configuration, both database roles, the active package binding, and a keyed audit profile, and apply the package if the claim table is not yet installed",
            ),
            DiagnosticArtifact::InstanceClaim,
            SuggestedAction::VerifyInstanceClaim,
        ),
        InstanceClaimCliError::Claim(InstanceClaimError::MigrationLockHeld) => (
            diagnostic(
                "instance-claim.in-progress",
                "database",
                "another session held the exclusive migration lock past the lock timeout, so an apply, an adoption, a migration reconcile, or other registry maintenance is in progress. Nothing was adopted and no authority was superseded. Retry the same adoption once it releases",
            ),
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::RetryAfterMigrationLockReleases,
        ),
        InstanceClaimCliError::Claim(InstanceClaimError::PackageRefused(message)) => (
            diagnostic("instance-claim.package.refused", "package", &message),
            DiagnosticArtifact::VerifiedPackage,
            SuggestedAction::VerifyPackageBinding,
        ),
    };
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(failure_diagnostic, artifact, action)],
    }
}

/// A system identifier the role could not read is named as such, so the
/// operator sees that the claim compares the database oid alone.
fn system_identifier_text(value: Option<&str>) -> String {
    value.map_or_else(
        || "not readable (the claim compares the database oid alone)".to_owned(),
        str::to_owned,
    )
}

fn instance_claim_pairs(
    claim: &registry_breg::instance_claim::InstanceClaim,
) -> Vec<(&'static str, String)> {
    vec![
        (
            "system identifier",
            system_identifier_text(claim.identity.system_identifier.as_deref()),
        ),
        ("database oid", claim.identity.database_oid.to_string()),
        ("epoch", claim.epoch.to_string()),
        ("claimed at", claim.claimed_at.to_rfc3339()),
    ]
}

fn write_instance_claim_status(
    status: &registry_breg::instance_claim::InstanceClaimStatus,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        let body = json!({"ok": true, "command": "instance-claim status", "instanceClaim": status});
        write_ctl_report(format, &mut *stdout, &body)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let lead = match (&status.claim, status.matches) {
            (_, true) => "The instance claim names this database.",
            (Some(_), false) => {
                "The instance claim names another database. Once that database is retired, adopt this one with bregctl instance-claim adopt."
            }
            (None, false) => {
                "No instance claim is recorded. Claim this database with bregctl instance-claim adopt."
            }
        };
        let mut lines = report::Lines::new();
        lines.lead(lead);
        lines.blank();
        lines.pairs(&[
            (
                "this database system identifier",
                system_identifier_text(status.live.system_identifier.as_deref()),
            ),
            ("this database oid", status.live.database_oid.to_string()),
        ]);
        if let Some(claim) = &status.claim {
            lines.blank();
            lines.pairs(&instance_claim_pairs(claim));
        }
        stdout.write_all(lines.finish().as_bytes())
    };
    write_result(result, stderr)
}

fn write_instance_claim_adoption(
    adoption: &registry_breg::instance_claim::InstanceClaimAdoption,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        let body = json!({"ok": true, "command": "instance-claim adopt", "adoption": adoption});
        write_ctl_report(format, &mut *stdout, &body)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let mut lines = report::Lines::new();
        lines.lead(&format!(
            "Adopted this database. The instance claim is at epoch {}.",
            adoption.current.epoch
        ));
        lines.blank();
        lines.pairs(&instance_claim_pairs(&adoption.current));
        if !adoption.superseded_import_authorities.is_empty() {
            lines.heading(
                "Superseded import authorities the copy carried open; open a new one before importing again",
            );
            for authority_id in &adoption.superseded_import_authorities {
                lines.bullet(&authority_id.to_string());
            }
        }
        stdout.write_all(lines.finish().as_bytes())
    };
    write_result(result, stderr)
}

fn write_import_authority_success(
    command: &'static str,
    authorities: &[registry_breg::import_authority::ImportAuthority],
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        let body = match command {
            "import-authority open" | "import-authority close" => {
                json!({"ok": true, "command": command, "authority": authorities.first()})
            }
            _ => json!({"ok": true, "command": command, "authorities": authorities}),
        };
        write_ctl_report(format, &mut *stdout, &body)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let lead = match command {
            "import-authority open" => "Opened the import authority.".to_owned(),
            "import-authority close" => "Recorded the import authority's final state.".to_owned(),
            "import-authority close-expired" => format!(
                "Recorded the due import authority transitions. {}.",
                report::counted(authorities.len(), "authority")
            ),
            _ => format!(
                "Listed the newest import authorities. {}.",
                report::counted(authorities.len(), "authority")
            ),
        };
        let mut lines = report::Lines::new();
        lines.lead(&lead);
        for authority in authorities {
            lines.blank();
            lines.pairs(&import_authority_pairs(authority));
        }
        stdout.write_all(lines.finish().as_bytes())
    };
    write_result(result, stderr)
}

fn import_authority_pairs(
    authority: &registry_breg::import_authority::ImportAuthority,
) -> Vec<(&'static str, String)> {
    let mut pairs = vec![
        ("authority id", authority.authority_id.to_string()),
        ("status", authority.status.as_str().to_owned()),
        ("entity", authority.entity_id.clone()),
        ("profile", authority.profile_id.clone()),
        (
            "committed items",
            format!("{} of {}", authority.committed_items, authority.max_items),
        ),
        ("activation id", authority.activation_id.to_string()),
        ("opened at", authority.opened_at.to_rfc3339()),
        ("expires at", authority.expires_at.to_rfc3339()),
    ];
    if let Some(closed_at) = authority.closed_at {
        pairs.push(("closed at", closed_at.to_rfc3339()));
    }
    pairs.push((
        "announced input digests allowed",
        if authority.input_digests.is_empty() {
            "none (any input)".to_owned()
        } else {
            authority.input_digests.join(", ")
        },
    ));
    pairs
}

fn history_erase(
    posture: DeclaredPosture,
    args: &HistoryEraseArgs,
) -> Result<HistoryEraseSuccessReport, FailureReport> {
    let outcome = history_erasure_lifecycle::run(
        posture,
        HistoryErasureLifecycleRequest {
            runtime_config: &args.runtime_config,
            request_file: &args.request_file,
            apply: args.apply,
        },
    )
    .map_err(history_erasure_lifecycle_failure)?;
    Ok(HistoryEraseSuccessReport {
        ok: true,
        command: "history erase",
        applied: args.apply,
        outcome,
    })
}

fn history_erasure_lifecycle_failure(error: HistoryErasureLifecycleError) -> FailureReport {
    let error = match error {
        HistoryErasureLifecycleError::RuntimeConfig(error) => {
            return runtime_config_failure("history erase", error);
        }
        HistoryErasureLifecycleError::ActiveRegistry(error) => {
            return active_registry_failure("history erase", "history.erase", error);
        }
        HistoryErasureLifecycleError::Package(PackageError::ExpectedDigestMismatch(mismatch)) => {
            return package_pin_failure(
                "history erase",
                "history.erase.package.refused",
                "package",
                &mismatch,
            );
        }
        error => error,
    };
    let (code, path, message, artifact, action) = match error {
        HistoryErasureLifecycleError::RuntimeConfigPath => (
            "history.erase.runtime-config.path-invalid",
            "runtimeConfig",
            "the runtime configuration path must be absolute",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        HistoryErasureLifecycleError::RequestFile => (
            "history.erase.request-file.refused",
            "requestFile",
            "the history erasure request file must be absolute, owner-only, and bounded",
            DiagnosticArtifact::HistoryErasure,
            SuggestedAction::PrepareHistoryErasureRequest,
        ),
        HistoryErasureLifecycleError::RequestDocument | HistoryErasureLifecycleError::Target => (
            "history.erase.request.refused",
            "requestFile",
            "the history erasure request document was refused",
            DiagnosticArtifact::HistoryErasure,
            SuggestedAction::PrepareHistoryErasureRequest,
        ),
        HistoryErasureLifecycleError::RuntimeConfig(_) => unreachable!("handled before match"),
        HistoryErasureLifecycleError::ActiveRegistry(_) => unreachable!("handled before match"),
        HistoryErasureLifecycleError::Package(error) => {
            let action = match error {
                PackageError::UnsafePath => SuggestedAction::VerifyPackagePath,
                PackageError::Permissions => SuggestedAction::VerifyPackagePermissions,
                PackageError::Binding => SuggestedAction::VerifyPackageBinding,
                _ => SuggestedAction::VerifyPackageIntegrity,
            };
            (
                "history.erase.package.refused",
                "package",
                "the active runtime package was refused",
                DiagnosticArtifact::VerifiedPackage,
                action,
            )
        }
        HistoryErasureLifecycleError::DatabaseConfiguration
        | HistoryErasureLifecycleError::TimeoutConfiguration => (
            "history.erase.database-configuration.refused",
            "database",
            "the migration database configuration was refused",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        HistoryErasureLifecycleError::Audit => (
            "history.erase.audit.unavailable",
            "audit",
            "the history erasure audit destination could not be opened; check the audit path and its directory permissions",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        HistoryErasureLifecycleError::Runtime => (
            "history.erase.runtime.unavailable",
            "runtime",
            "the history erasure runtime is unavailable",
            DiagnosticArtifact::HistoryErasure,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        HistoryErasureLifecycleError::Erasure(error) => match error {
            registry_breg::history_erasure::HistoryErasureError::HierarchyNodeRefused => (
                "history-erasure.hierarchy-node",
                "requestFile",
                "history erasure is refused on a hierarchy node so past parent changes remain derivable",
                DiagnosticArtifact::HistoryErasure,
                SuggestedAction::PrepareHistoryErasureRequest,
            ),
            registry_breg::history_erasure::HistoryErasureError::InvalidInput
            | registry_breg::history_erasure::HistoryErasureError::TargetUnavailable => (
                "history.erase.target.refused",
                "requestFile",
                "the requested history erasure target was refused",
                DiagnosticArtifact::HistoryErasure,
                SuggestedAction::PrepareHistoryErasureRequest,
            ),
            registry_breg::history_erasure::HistoryErasureError::MigrationAuthority => (
                "history.erase.migration-authority.refused",
                "database",
                "history erasure requires the configured migration authority",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::VerifyMigrationAuthority,
            ),
            registry_breg::history_erasure::HistoryErasureError::CachedResponseUnreadable => (
                "history.erase.cached-response.invalid",
                "history",
                "history erasure found a cached response no JSON reader accepts",
                DiagnosticArtifact::HistoryErasure,
                SuggestedAction::VerifyMigrationAuthority,
            ),
            registry_breg::history_erasure::HistoryErasureError::MigrationLockHeld => (
                "history.erase.in-progress",
                "database",
                "another session held the exclusive migration lock past the lock timeout, so an apply, an adoption, a migration reconcile, or other registry maintenance is in progress. Nothing was erased. Retry the same erasure once it releases",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::RetryAfterMigrationLockReleases,
            ),
            registry_breg::history_erasure::HistoryErasureError::HistoryNotReady
            | registry_breg::history_erasure::HistoryErasureError::Unavailable => (
                "history.erase.unavailable",
                "history",
                "history erasure storage is unavailable",
                DiagnosticArtifact::HistoryErasure,
                SuggestedAction::VerifyMigrationAuthority,
            ),
        },
    };
    FailureReport {
        ok: false,
        command: "history erase",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn history_rebaseline(
    posture: DeclaredPosture,
    args: &HistoryRebaselineArgs,
) -> Result<HistoryRebaselineSuccessReport, FailureReport> {
    let outcome = history_rebaseline_lifecycle::run(
        posture,
        HistoryRebaselineLifecycleRequest {
            runtime_config: &args.runtime_config,
            request_file: &args.request_file,
        },
    )
    .map_err(history_rebaseline_lifecycle_failure)?;
    Ok(HistoryRebaselineSuccessReport {
        ok: true,
        command: "history rebaseline",
        outcome,
    })
}

fn history_rebaseline_lifecycle_failure(error: HistoryRebaselineLifecycleError) -> FailureReport {
    let error = match error {
        HistoryRebaselineLifecycleError::RuntimeConfig(error) => {
            return runtime_config_failure("history rebaseline", error);
        }
        HistoryRebaselineLifecycleError::ActiveRegistry(error) => {
            return active_registry_failure("history rebaseline", "history.rebaseline", error);
        }
        HistoryRebaselineLifecycleError::Package(PackageError::ExpectedDigestMismatch(
            mismatch,
        )) => {
            return package_pin_failure(
                "history rebaseline",
                "history.rebaseline.package.refused",
                "package",
                &mismatch,
            );
        }
        error => error,
    };
    let (code, path, message, artifact, action) = match error {
        HistoryRebaselineLifecycleError::RuntimeConfigPath => (
            "history.rebaseline.runtime-config.path-invalid",
            "runtimeConfig",
            "the runtime configuration path must be absolute",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        HistoryRebaselineLifecycleError::RequestFile => (
            "history.rebaseline.request-file.refused",
            "requestFile",
            "the history rebaseline request file must be absolute, owner-only, and bounded",
            DiagnosticArtifact::HistoryRebaseline,
            SuggestedAction::PrepareHistoryRebaselineRequest,
        ),
        HistoryRebaselineLifecycleError::RequestDocument => (
            "history.rebaseline.request.refused",
            "requestFile",
            "the history rebaseline request document was refused",
            DiagnosticArtifact::HistoryRebaseline,
            SuggestedAction::PrepareHistoryRebaselineRequest,
        ),
        HistoryRebaselineLifecycleError::RuntimeConfig(_) => unreachable!("handled before match"),
        HistoryRebaselineLifecycleError::ActiveRegistry(_) => unreachable!("handled before match"),
        HistoryRebaselineLifecycleError::Package(error) => {
            let action = match error {
                PackageError::UnsafePath => SuggestedAction::VerifyPackagePath,
                PackageError::Permissions => SuggestedAction::VerifyPackagePermissions,
                PackageError::Binding => SuggestedAction::VerifyPackageBinding,
                _ => SuggestedAction::VerifyPackageIntegrity,
            };
            (
                "history.rebaseline.package.refused",
                "package",
                "the active runtime package was refused",
                DiagnosticArtifact::VerifiedPackage,
                action,
            )
        }
        HistoryRebaselineLifecycleError::DatabaseConfiguration
        | HistoryRebaselineLifecycleError::TimeoutConfiguration => (
            "history.rebaseline.database-configuration.refused",
            "database",
            "the migration database configuration was refused",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        HistoryRebaselineLifecycleError::Audit => (
            "history.rebaseline.audit.unavailable",
            "audit",
            "the history rebaseline audit destination could not be opened; check the audit path and its directory permissions",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        HistoryRebaselineLifecycleError::Runtime => (
            "history.rebaseline.runtime.unavailable",
            "runtime",
            "the history rebaseline runtime is unavailable",
            DiagnosticArtifact::HistoryRebaseline,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        HistoryRebaselineLifecycleError::Rebaseline(error) => match error {
            registry_breg::history_rebaseline::HistoryRebaselineError::InvalidInput => (
                "history.rebaseline.request.refused",
                "requestFile",
                "the history rebaseline request document was refused",
                DiagnosticArtifact::HistoryRebaseline,
                SuggestedAction::PrepareHistoryRebaselineRequest,
            ),
            registry_breg::history_rebaseline::HistoryRebaselineError::MigrationAuthority => (
                "history.rebaseline.migration-authority.refused",
                "database",
                "history rebaseline requires the configured migration authority",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::VerifyMigrationAuthority,
            ),
            registry_breg::history_rebaseline::HistoryRebaselineError::CoverageComplete => (
                "history.rebaseline.coverage.complete",
                "history",
                "snapshot coverage is already complete, so there is nothing to rebaseline",
                DiagnosticArtifact::HistoryRebaseline,
                SuggestedAction::PrepareHistoryRebaselineRequest,
            ),
            registry_breg::history_rebaseline::HistoryRebaselineError::UnindexedRevisions => (
                "history.rebaseline.revisions.unindexed",
                "history",
                "history rebaseline requires every retained journal head to be indexed by a commit",
                DiagnosticArtifact::HistoryRebaseline,
                SuggestedAction::ReviewRetainedHistory,
            ),
            registry_breg::history_rebaseline::HistoryRebaselineError::LiveHistoryMismatch => (
                "history.rebaseline.live-rows.unverified",
                "history",
                "history rebaseline requires the retained journal head to reproduce every live row; \
                 the first record that disagrees is not named, so compare the live rows with their \
                 revisions to find it",
                DiagnosticArtifact::HistoryRebaseline,
                SuggestedAction::ReviewRetainedHistory,
            ),
            registry_breg::history_rebaseline::HistoryRebaselineError::MigrationLockHeld => (
                "history.rebaseline.in-progress",
                "database",
                "another session held the exclusive migration lock past the lock timeout, so an apply, an adoption, a migration reconcile, or other registry maintenance is in progress. Nothing was changed. Retry the same rebaseline once it releases",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::RetryAfterMigrationLockReleases,
            ),
            registry_breg::history_rebaseline::HistoryRebaselineError::HistoryNotReady
            | registry_breg::history_rebaseline::HistoryRebaselineError::Unavailable => (
                "history.rebaseline.unavailable",
                "history",
                "history rebaseline storage is unavailable",
                DiagnosticArtifact::HistoryRebaseline,
                SuggestedAction::VerifyMigrationAuthority,
            ),
        },
    };
    FailureReport {
        ok: false,
        command: "history rebaseline",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn field_encryption_preflight(
    posture: DeclaredPosture,
    args: &FieldEncryptionPreflightArgs,
) -> Result<FieldEncryptionPreflightSuccessReport, FailureReport> {
    let outcome = field_encryption_lifecycle::run_preflight(
        posture,
        FieldEncryptionPreflightLifecycleRequest {
            runtime_config: &args.runtime_config,
            package: &args.package,
        },
    )
    .map_err(field_encryption_preflight_failure)?;
    let collisions = field_encryption_preflight_collisions(&outcome.report);
    let row_limits = field_encryption_preflight_row_limits(&outcome.report);
    if !collisions.is_empty() || !row_limits.is_empty() {
        return Err(field_encryption_preflight_refusal(collisions, &row_limits));
    }
    Ok(FieldEncryptionPreflightSuccessReport {
        ok: true,
        command: "field-encryption preflight",
        outcome,
    })
}

/// A collision the apply-side preflight would refuse, from a flip or from a
/// blind-index re-index, is reported as a failed preflight, naming the
/// authored record identifiers only.
fn field_encryption_preflight_collisions(
    report: &registry_breg::field_encryption_backfill::FieldEncryptionBackfillPreflightReport,
) -> Vec<(String, String, Vec<String>)> {
    let flip_collisions = report.steps.iter().flat_map(|step| {
        step.fields
            .iter()
            .filter(|field| !field.duplicate_record_ids.is_empty())
            .map(|field| {
                (
                    step.entity_id.clone(),
                    field.field_id.clone(),
                    field.duplicate_record_ids.clone(),
                )
            })
    });
    let reindex_collisions = report.reindex_steps.iter().flat_map(|step| {
        step.fields
            .iter()
            .filter(|field| !field.duplicate_record_ids.is_empty())
            .map(|field| {
                (
                    step.entity_id.clone(),
                    field.field_id.clone(),
                    field.duplicate_record_ids.clone(),
                )
            })
    });
    flip_collisions.chain(reindex_collisions).collect()
}

/// The re-index steps that would walk more rows than their reviewed
/// `maxTotalRows`, which the apply refuses before any write.
fn field_encryption_preflight_row_limits(
    report: &registry_breg::field_encryption_backfill::FieldEncryptionBackfillPreflightReport,
) -> Vec<&registry_breg::field_encryption_backfill::BlindIndexReindexStepPreflight> {
    report
        .reindex_steps
        .iter()
        .filter(|step| step.row_count > step.maximum_total_rows)
        .collect()
}

fn field_encryption_preflight_refusal(
    collisions: Vec<(String, String, Vec<String>)>,
    row_limits: &[&registry_breg::field_encryption_backfill::BlindIndexReindexStepPreflight],
) -> FailureReport {
    let row_limit_diagnostics = row_limits.iter().map(|step| {
        tool_diagnostic(
            diagnostic(
                "field-encryption.preflight.reindex-row-limit",
                "preflight",
                &format!(
                    "entity {} re-index step {}: {} rows exceed its reviewed maxTotalRows of {}, \
                     so the apply will refuse it before changing any digest",
                    step.entity_id, step.step_id, step.row_count, step.maximum_total_rows
                ),
            ),
            DiagnosticArtifact::FieldEncryption,
            SuggestedAction::ReviewFieldEncryptionBackfill,
        )
    });
    let diagnostics = collisions
        .into_iter()
        .map(|(entity_id, field_id, record_ids)| {
            tool_diagnostic(
                diagnostic(
                    "field-encryption.preflight.duplicate-records",
                    "preflight",
                    &format!(
                        "entity {entity_id} field {field_id}: {} normalize onto one unique \
                         blind index, so the apply will refuse them; the records are {}",
                        record_ids.len(),
                        record_ids.join(", ")
                    ),
                ),
                DiagnosticArtifact::FieldEncryption,
                SuggestedAction::ReviewFieldEncryptionBackfill,
            )
        })
        .chain(row_limit_diagnostics)
        .collect();
    FailureReport {
        ok: false,
        command: "field-encryption preflight",
        diagnostics,
    }
}

fn field_encryption_preflight_failure(
    error: FieldEncryptionPreflightLifecycleError,
) -> FailureReport {
    let error = match error {
        FieldEncryptionPreflightLifecycleError::RuntimeConfig(error) => {
            return runtime_config_failure("field-encryption preflight", error);
        }
        FieldEncryptionPreflightLifecycleError::ActiveRegistry(error) => {
            return active_registry_failure(
                "field-encryption preflight",
                "field-encryption.preflight",
                error,
            );
        }
        FieldEncryptionPreflightLifecycleError::PredecessorPackage(
            PackageError::ExpectedDigestMismatch(mismatch),
        ) => {
            return package_pin_failure(
                "field-encryption preflight",
                "field-encryption.preflight.predecessor-package.refused",
                "package",
                &mismatch,
            );
        }
        error => error,
    };
    let (code, path, message, artifact, action) = match error {
        FieldEncryptionPreflightLifecycleError::RuntimeConfigPath => (
            "field-encryption.preflight.runtime-config.path-invalid",
            "runtimeConfig",
            "the runtime configuration path must be absolute",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        FieldEncryptionPreflightLifecycleError::PackagePath => (
            "field-encryption.preflight.package.path-invalid",
            "package",
            "the successor package path must be absolute",
            DiagnosticArtifact::VerifiedPackage,
            SuggestedAction::VerifyPackagePath,
        ),
        FieldEncryptionPreflightLifecycleError::NoBackfillSteps => (
            "field-encryption.preflight.plan.no-backfill",
            "package",
            "the package plans no field-encryption backfill step to preflight",
            DiagnosticArtifact::FieldEncryption,
            SuggestedAction::ReviewFieldEncryptionBackfill,
        ),
        FieldEncryptionPreflightLifecycleError::RuntimeConfig(_) => unreachable!("handled before match"),
        FieldEncryptionPreflightLifecycleError::ActiveRegistry(_) => unreachable!("handled before match"),
        FieldEncryptionPreflightLifecycleError::PredecessorPackage(error) => {
            return source_failure(
                "field-encryption preflight",
                diagnostic(
                    "field-encryption.preflight.predecessor-package.refused",
                    "package",
                    &package_refusal_message(&error, "the active runtime package was refused"),
                ),
                DiagnosticArtifact::VerifiedPackage,
                package_refusal_action(&error),
            );
        }
        FieldEncryptionPreflightLifecycleError::TargetPackage(error) => {
            let action = match error {
                PackageError::UnsafePath => SuggestedAction::VerifyPackagePath,
                PackageError::Permissions => SuggestedAction::VerifyPackagePermissions,
                PackageError::Binding => SuggestedAction::VerifyPackageBinding,
                _ => SuggestedAction::VerifyPackageIntegrity,
            };
            (
                "field-encryption.preflight.package.refused",
                "package",
                "the successor package was refused",
                DiagnosticArtifact::VerifiedPackage,
                action,
            )
        }
        FieldEncryptionPreflightLifecycleError::DatabaseConfiguration
        | FieldEncryptionPreflightLifecycleError::TimeoutConfiguration => (
            "field-encryption.preflight.database-configuration.refused",
            "database",
            "the migration database configuration was refused",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        FieldEncryptionPreflightLifecycleError::FieldEncryptionConfiguration => (
            "field-encryption.preflight.field-encryption-configuration.refused",
            "runtimeConfig",
            "the configured field-encryption secret providers were refused",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        FieldEncryptionPreflightLifecycleError::Runtime => (
            "field-encryption.preflight.runtime.unavailable",
            "runtime",
            "the field-encryption preflight runtime is unavailable",
            DiagnosticArtifact::FieldEncryption,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        FieldEncryptionPreflightLifecycleError::Preflight(error) => match error {
            registry_breg::field_encryption_backfill::FieldEncryptionBackfillPreflightError::InvalidInput => (
                "field-encryption.preflight.request.refused",
                "package",
                "the reviewed plan and the predecessor baseline do not agree on one field-encryption backfill",
                DiagnosticArtifact::FieldEncryption,
                SuggestedAction::ReviewFieldEncryptionBackfill,
            ),
            registry_breg::field_encryption_backfill::FieldEncryptionBackfillPreflightError::MigrationAuthority => (
                "field-encryption.preflight.migration-authority.refused",
                "database",
                "field-encryption preflight requires the configured migration authority",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::VerifyMigrationAuthority,
            ),
            registry_breg::field_encryption_backfill::FieldEncryptionBackfillPreflightError::KeySource => (
                "field-encryption.preflight.key.refused",
                "runtimeConfig",
                "a blind-index re-index preflight opens the stored envelopes, so it requires the configured field-encryption key",
                DiagnosticArtifact::FieldEncryption,
                SuggestedAction::CorrectRuntimeConfiguration,
            ),
            registry_breg::field_encryption_backfill::FieldEncryptionBackfillPreflightError::Unavailable => (
                "field-encryption.preflight.unavailable",
                "database",
                "field-encryption preflight storage is unavailable",
                DiagnosticArtifact::FieldEncryption,
                SuggestedAction::VerifyMigrationAuthority,
            ),
        },
    };
    FailureReport {
        ok: false,
        command: "field-encryption preflight",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn field_encryption_erase_history(
    posture: DeclaredPosture,
    args: &FieldEncryptionEraseHistoryArgs,
) -> Result<FieldEncryptionEraseHistorySuccessReport, FailureReport> {
    let outcome = field_encryption_lifecycle::run_erase_history(
        posture,
        FieldEncryptionEraseHistoryLifecycleRequest {
            runtime_config: &args.runtime_config,
            request_file: &args.request_file,
        },
    )
    .map_err(field_encryption_erase_history_failure)?;
    Ok(FieldEncryptionEraseHistorySuccessReport {
        ok: true,
        command: "field-encryption erase-history",
        outcome,
    })
}

fn field_encryption_erase_history_failure(
    error: FieldEncryptionEraseHistoryLifecycleError,
) -> FailureReport {
    let error = match error {
        FieldEncryptionEraseHistoryLifecycleError::RuntimeConfig(error) => {
            return runtime_config_failure("field-encryption erase-history", error);
        }
        FieldEncryptionEraseHistoryLifecycleError::ActiveRegistry(error) => {
            return active_registry_failure(
                "field-encryption erase-history",
                "field-encryption.erase-history",
                error,
            );
        }
        FieldEncryptionEraseHistoryLifecycleError::ActivePackage(
            PackageError::ExpectedDigestMismatch(mismatch),
        ) => {
            return package_pin_failure(
                "field-encryption erase-history",
                "field-encryption.erase-history.package.refused",
                "package",
                &mismatch,
            );
        }
        error => error,
    };
    let (code, path, message, artifact, action) = match error {
        FieldEncryptionEraseHistoryLifecycleError::RuntimeConfigPath => (
            "field-encryption.erase-history.runtime-config.path-invalid",
            "runtimeConfig",
            "the runtime configuration path must be absolute",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        FieldEncryptionEraseHistoryLifecycleError::RequestFile => (
            "field-encryption.erase-history.request-file.refused",
            "requestFile",
            "the erase-history request file must be absolute, owner-only, and bounded",
            DiagnosticArtifact::FieldEncryption,
            SuggestedAction::PrepareFieldEncryptionEraseRequest,
        ),
        FieldEncryptionEraseHistoryLifecycleError::RequestDocument => (
            "field-encryption.erase-history.request.refused",
            "requestFile",
            "the erase-history request document was refused",
            DiagnosticArtifact::FieldEncryption,
            SuggestedAction::PrepareFieldEncryptionEraseRequest,
        ),
        FieldEncryptionEraseHistoryLifecycleError::RuntimeConfig(_) => unreachable!("handled before match"),
        FieldEncryptionEraseHistoryLifecycleError::ActiveRegistry(_) => unreachable!("handled before match"),
        FieldEncryptionEraseHistoryLifecycleError::ActivePackage(error) => {
            let action = match error {
                PackageError::UnsafePath => SuggestedAction::VerifyPackagePath,
                PackageError::Permissions => SuggestedAction::VerifyPackagePermissions,
                PackageError::Binding => SuggestedAction::VerifyPackageBinding,
                _ => SuggestedAction::VerifyPackageIntegrity,
            };
            (
                "field-encryption.erase-history.package.refused",
                "package",
                "the active runtime package was refused",
                DiagnosticArtifact::VerifiedPackage,
                action,
            )
        }
        FieldEncryptionEraseHistoryLifecycleError::DatabaseConfiguration
        | FieldEncryptionEraseHistoryLifecycleError::TimeoutConfiguration => (
            "field-encryption.erase-history.database-configuration.refused",
            "database",
            "the migration database configuration was refused",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        FieldEncryptionEraseHistoryLifecycleError::Audit => (
            "field-encryption.erase-history.audit.unavailable",
            "audit",
            "the field-encryption erase-history audit destination could not be opened; check the audit path and its directory permissions",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        FieldEncryptionEraseHistoryLifecycleError::Runtime => (
            "field-encryption.erase-history.runtime.unavailable",
            "runtime",
            "the field-encryption erase-history runtime is unavailable",
            DiagnosticArtifact::FieldEncryption,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        FieldEncryptionEraseHistoryLifecycleError::Erase(error) => match error {
            registry_breg::field_encryption_backfill::FieldEncryptionHistoryErasureError::InvalidInput => (
                "field-encryption.erase-history.request.refused",
                "requestFile",
                "the erase-history request document was refused",
                DiagnosticArtifact::FieldEncryption,
                SuggestedAction::PrepareFieldEncryptionEraseRequest,
            ),
            registry_breg::field_encryption_backfill::FieldEncryptionHistoryErasureError::MigrationAuthority => (
                "field-encryption.erase-history.migration-authority.refused",
                "database",
                "field-encryption history erasure requires the configured migration authority",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::VerifyMigrationAuthority,
            ),
            registry_breg::field_encryption_backfill::FieldEncryptionHistoryErasureError::NoPendingPlaintextHistory => (
                "field-encryption.erase-history.no-pending-plaintext",
                "history",
                "no retained plaintext history matches an erase-and-rebaseline flip, so there is nothing to erase",
                DiagnosticArtifact::FieldEncryption,
                SuggestedAction::ReviewFieldEncryptionBackfill,
            ),
            registry_breg::field_encryption_backfill::FieldEncryptionHistoryErasureError::Erasure(
                error,
            ) => match error {
                registry_breg::history_erasure::HistoryErasureError::HierarchyNodeRefused => (
                    "history-erasure.hierarchy-node",
                    "history",
                    "history erasure is refused on a hierarchy node so past parent changes remain derivable",
                    DiagnosticArtifact::FieldEncryption,
                    SuggestedAction::ReviewRetainedHistory,
                ),
                registry_breg::history_erasure::HistoryErasureError::InvalidInput
                | registry_breg::history_erasure::HistoryErasureError::TargetUnavailable => (
                    "field-encryption.erase-history.target.refused",
                    "history",
                    "a pending per-record erasure was refused; the record that exceeded a bound \
                     is not named, and already-erased records stay erased, so the lifecycle can \
                     be re-run after the cause is addressed",
                    DiagnosticArtifact::FieldEncryption,
                    SuggestedAction::ReviewRetainedHistory,
                ),
                registry_breg::history_erasure::HistoryErasureError::MigrationAuthority => (
                    "field-encryption.erase-history.migration-authority.refused",
                    "database",
                    "field-encryption history erasure requires the configured migration authority",
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                ),
                registry_breg::history_erasure::HistoryErasureError::CachedResponseUnreadable => (
                    "field-encryption.erase-history.cached-response.invalid",
                    "history",
                    "field-encryption history erasure found a cached response no JSON reader accepts",
                    DiagnosticArtifact::FieldEncryption,
                    SuggestedAction::VerifyMigrationAuthority,
                ),
                registry_breg::history_erasure::HistoryErasureError::MigrationLockHeld => (
                    "field-encryption.erase-history.in-progress",
                    "database",
                    "another session held the exclusive migration lock past the lock timeout, so an apply, an adoption, a migration reconcile, or other registry maintenance is in progress. Records already erased stay erased. Retry the same erase-history once it releases",
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::RetryAfterMigrationLockReleases,
                ),
                registry_breg::history_erasure::HistoryErasureError::HistoryNotReady
                | registry_breg::history_erasure::HistoryErasureError::Unavailable => (
                    "field-encryption.erase-history.unavailable",
                    "history",
                    "field-encryption history erasure storage is unavailable",
                    DiagnosticArtifact::FieldEncryption,
                    SuggestedAction::VerifyMigrationAuthority,
                ),
            },
            registry_breg::field_encryption_backfill::FieldEncryptionHistoryErasureError::Rebaseline(
                error,
            ) => match error {
                registry_breg::history_rebaseline::HistoryRebaselineError::InvalidInput => (
                    "field-encryption.erase-history.request.refused",
                    "requestFile",
                    "the erase-history request document was refused",
                    DiagnosticArtifact::FieldEncryption,
                    SuggestedAction::PrepareFieldEncryptionEraseRequest,
                ),
                registry_breg::history_rebaseline::HistoryRebaselineError::MigrationAuthority => (
                    "field-encryption.erase-history.migration-authority.refused",
                    "database",
                    "the closing rebaseline requires the configured migration authority",
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                ),
                registry_breg::history_rebaseline::HistoryRebaselineError::CoverageComplete => (
                    "field-encryption.erase-history.rebaseline.coverage-complete",
                    "history",
                    "snapshot coverage was already complete after the erasures, so no rebaseline ran",
                    DiagnosticArtifact::FieldEncryption,
                    SuggestedAction::ReviewRetainedHistory,
                ),
                registry_breg::history_rebaseline::HistoryRebaselineError::UnindexedRevisions => (
                    "field-encryption.erase-history.rebaseline.revisions-unindexed",
                    "history",
                    "the closing rebaseline requires every retained journal head to be indexed by a commit",
                    DiagnosticArtifact::FieldEncryption,
                    SuggestedAction::ReviewRetainedHistory,
                ),
                registry_breg::history_rebaseline::HistoryRebaselineError::LiveHistoryMismatch => (
                    "field-encryption.erase-history.rebaseline.live-rows-unverified",
                    "history",
                    "the closing rebaseline requires the retained journal head to reproduce every live \
                     row; the first record that disagrees is not named, so compare the live rows with \
                     their revisions to find it",
                    DiagnosticArtifact::FieldEncryption,
                    SuggestedAction::ReviewRetainedHistory,
                ),
                registry_breg::history_rebaseline::HistoryRebaselineError::MigrationLockHeld => (
                    "field-encryption.erase-history.in-progress",
                    "database",
                    "another session held the exclusive migration lock past the lock timeout, so an apply, an adoption, a migration reconcile, or other registry maintenance is in progress. Records already erased stay erased. Retry the same erase-history once it releases",
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::RetryAfterMigrationLockReleases,
                ),
                registry_breg::history_rebaseline::HistoryRebaselineError::HistoryNotReady
                | registry_breg::history_rebaseline::HistoryRebaselineError::Unavailable => (
                    "field-encryption.erase-history.rebaseline.unavailable",
                    "history",
                    "the closing rebaseline storage is unavailable",
                    DiagnosticArtifact::FieldEncryption,
                    SuggestedAction::VerifyMigrationAuthority,
                ),
            },
            registry_breg::field_encryption_backfill::FieldEncryptionHistoryErasureError::MigrationLockHeld => (
                "field-encryption.erase-history.in-progress",
                "database",
                "another session held the exclusive migration lock past the lock timeout, so an apply, an adoption, a migration reconcile, or other registry maintenance is in progress. Records already erased stay erased. Retry the same erase-history once it releases",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::RetryAfterMigrationLockReleases,
            ),
            registry_breg::field_encryption_backfill::FieldEncryptionHistoryErasureError::Unavailable => (
                "field-encryption.erase-history.unavailable",
                "history",
                "field-encryption history erasure storage is unavailable",
                DiagnosticArtifact::FieldEncryption,
                SuggestedAction::VerifyMigrationAuthority,
            ),
        },
    };
    FailureReport {
        ok: false,
        command: "field-encryption erase-history",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn hook_sample(args: &HookSampleArgs) -> Result<HookSampleSuccessReport, FailureReport> {
    let compiled = compile(&args.project, ProfileArg::Authoring, "hook sample")?;
    let outcome = hook_lifecycle::sample(&compiled, &args.event).map_err(|error| match error {
        HookLifecycleError::Event => unavailable_hook_event(&compiled),
        error => hook_lifecycle_failure("hook sample", error),
    })?;
    Ok(HookSampleSuccessReport {
        ok: true,
        command: "hook sample",
        outcome,
    })
}

fn hook_list(
    posture: DeclaredPosture,
    args: &HookListArgs,
) -> Result<HookListSuccessReport, FailureReport> {
    let outcome = hook_lifecycle::list(posture, &args.runtime_config, args.limit)
        .map_err(|error| hook_lifecycle_failure("hook list", error))?;
    Ok(HookListSuccessReport {
        ok: true,
        command: "hook list",
        outcome,
    })
}

fn hook_drain(
    posture: DeclaredPosture,
    args: &HookDrainArgs,
) -> Result<HookDrainSuccessReport, FailureReport> {
    let outcome = hook_lifecycle::drain(
        posture,
        &args.runtime_config,
        args.max_attempts,
        args.timeout_seconds,
    )
    .map_err(|error| hook_lifecycle_failure("hook drain", error))?;
    Ok(HookDrainSuccessReport {
        ok: true,
        command: "hook drain",
        outcome,
    })
}

fn hook_replay(
    posture: DeclaredPosture,
    args: &HookReplayArgs,
) -> Result<HookReplaySuccessReport, FailureReport> {
    let outcome = hook_lifecycle::replay(
        posture,
        &args.runtime_config,
        &args.event_id,
        &args.delivery_id,
        args.expected_generation,
    )
    .map_err(|error| hook_lifecycle_failure("hook replay", error))?;
    Ok(HookReplaySuccessReport {
        ok: true,
        command: "hook replay",
        outcome,
    })
}

fn hook_discard(
    posture: DeclaredPosture,
    args: &HookDiscardArgs,
) -> Result<HookDiscardSuccessReport, FailureReport> {
    let outcome = hook_lifecycle::discard(
        posture,
        &args.runtime_config,
        &args.event_id,
        &args.delivery_id,
        args.expected_generation,
    )
    .map_err(|error| hook_lifecycle_failure("hook discard", error))?;
    Ok(HookDiscardSuccessReport {
        ok: true,
        command: "hook discard",
        outcome,
    })
}

/// Name the authored event ids this project delivers, so an adopter selects one
/// without reading the project again. The selection an adopter typed is not
/// rendered back.
fn unavailable_hook_event(compiled: &CompiledRegistry) -> FailureReport {
    let mut authored: Vec<&str> = compiled
        .event_deliveries()
        .deliveries
        .iter()
        .map(|delivery| delivery.event_id.as_str())
        .collect();
    authored.sort_unstable();
    authored.dedup();
    let message = if authored.is_empty() {
        "this project authors no hook delivery, so there is no event to sample".to_owned()
    } else {
        format!(
            "the selected hook event is unavailable; this project delivers: {}",
            authored.join(", ")
        )
    };
    FailureReport {
        ok: false,
        command: "hook sample",
        diagnostics: vec![tool_diagnostic(
            diagnostic("hook.sample.event-refused", "event", &message),
            DiagnosticArtifact::HookSample,
            SuggestedAction::SelectHookEvent,
        )],
    }
}

fn hook_lifecycle_failure(command: &'static str, error: HookLifecycleError) -> FailureReport {
    let (code, path, message, artifact, action) = match error {
        HookLifecycleError::RuntimeConfig(error) => return runtime_config_failure(command, error),
        HookLifecycleError::PostureMismatch(recorded) => {
            return posture_mismatch_failure(command, recorded);
        }
        HookLifecycleError::PackagePinMismatch(mismatch) => {
            return package_pin_failure(command, "hook.package.refused", "package", &mismatch);
        }
        HookLifecycleError::Event => (
            "hook.sample.event-refused",
            "event",
            "the selected hook event is unavailable",
            DiagnosticArtifact::HookSample,
            SuggestedAction::SelectHookEvent,
        ),
        HookLifecycleError::Sample => (
            "hook.sample.render-refused",
            "sample",
            "the hook sample could not be rendered",
            DiagnosticArtifact::HookSample,
            SuggestedAction::SelectHookEvent,
        ),
        HookLifecycleError::EventDestinations(ref reason) => (
            "hook.operation.refused",
            "destinations.hooks",
            reason.as_str(),
            DiagnosticArtifact::HookOperations,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        HookLifecycleError::Operator => (
            "hook.operation.refused",
            "hook",
            "the hook operation was refused",
            DiagnosticArtifact::HookOperations,
            SuggestedAction::VerifyHookOperation,
        ),
    };
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn data_validate(args: &DataValidateArgs) -> Result<DataValidateSuccessReport, FailureReport> {
    let outcome = data_lifecycle::validate_import(DataValidateRequest {
        package: &args.package,
        entity: &args.entity,
        operation: args.operation.into(),
        profile: &args.profile,
        input: &args.input,
    })
    .map_err(|error| data_lifecycle_failure("data validate", "data.validate", error))?;
    Ok(DataValidateSuccessReport {
        ok: true,
        command: "data validate",
        package_revision: outcome.package_revision,
        schema_fingerprint: outcome.schema_fingerprint,
        entity_id: outcome.entity_id,
        profile_id: outcome.profile_id,
        operation: operation_arg(outcome.operation),
        input_length: outcome.input_length,
        input_digest: outcome.input_digest,
        item_count: outcome.item_count,
        chunk_count: outcome.chunk_count,
        maximum_items: outcome.maximum_items,
        maximum_bytes: outcome.maximum_bytes,
    })
}

fn data_import(
    posture: DeclaredPosture,
    args: &DataImportArgs,
) -> Result<DataImportSuccessReport, Refusal> {
    let outcome = data_lifecycle::run_import(
        posture,
        DataImportRequest {
            package: &args.package,
            breg_url: &args.breg_url,
            access_token_file: &args.access_token_file,
            access_reason_file: args.access_reason_file.as_deref(),
            entity: &args.entity,
            operation: args.operation.into(),
            profile: &args.profile,
            input: &args.input,
            checkpoint: &args.checkpoint,
            max_chunks: args.max_chunks,
        },
    )
    .map_err(|error| data_lifecycle_refusal("data import", "data.import", error))?;
    Ok(DataImportSuccessReport {
        ok: true,
        command: "data import",
        package_revision: outcome.package_revision,
        schema_fingerprint: outcome.schema_fingerprint,
        entity_id: outcome.entity_id,
        profile_id: outcome.profile_id,
        operation: operation_arg(outcome.operation),
        run_id: outcome.run_id,
        input_length: outcome.input_length,
        item_count: outcome.item_count,
        completed_chunk_count: outcome.completed_chunk_count,
        committed_items: outcome.committed_items,
        complete: outcome.complete,
    })
}

fn data_export(
    posture: DeclaredPosture,
    args: &DataExportArgs,
) -> Result<DataExportSuccessReport, Refusal> {
    let outcome = data_lifecycle::run_export(
        posture,
        DataExportRequest {
            package: &args.package,
            breg_url: &args.breg_url,
            access_token_file: &args.access_token_file,
            entity: &args.entity,
            profile: &args.profile,
            fields: &args.fields,
            output: &args.output,
            checkpoint: &args.checkpoint,
            max_pages: args.max_pages,
        },
    )
    .map_err(|error| data_lifecycle_refusal("data export", "data.export", error))?;
    Ok(DataExportSuccessReport {
        ok: true,
        command: "data export",
        package_revision: outcome.package_revision,
        schema_fingerprint: outcome.schema_fingerprint,
        entity_id: outcome.entity_id,
        profile_id: outcome.profile_id,
        requested_fields: outcome.requested_fields,
        completed_page_count: outcome.completed_page_count,
        record_count: outcome.record_count,
        output_length: outcome.output_length,
        complete: outcome.complete,
    })
}

fn data_runs_list(
    posture: DeclaredPosture,
    args: &DataRunListArgs,
) -> Result<DataRunListSuccessReport, Refusal> {
    let outcome = data_lifecycle::list_ingestion_runs(
        posture,
        DataRunListRequest {
            breg_url: &args.breg_url,
            access_token_file: &args.access_token_file,
            access_reason_file: args.access_reason_file.as_deref(),
            record_route: &args.record_route,
            profile: &args.profile,
            status: args.status.map(Into::into),
            input_digest: args.input_digest.as_deref(),
            cursor: args.cursor.as_deref(),
            limit: args.limit,
        },
    )
    .map_err(|error| data_lifecycle_refusal("data runs list", "data.runs.list", error))?;
    Ok(DataRunListSuccessReport {
        ok: true,
        command: "data runs list",
        outcome,
    })
}

fn data_runs_cancel(
    posture: DeclaredPosture,
    args: &DataRunCancelArgs,
) -> Result<DataRunCancelSuccessReport, Refusal> {
    let outcome = data_lifecycle::cancel_ingestion_run(
        posture,
        DataRunCancelRequest {
            breg_url: &args.breg_url,
            access_token_file: &args.access_token_file,
            access_reason_file: args.access_reason_file.as_deref(),
            record_route: &args.record_route,
            profile: &args.profile,
            run_id: args.run_id,
        },
    )
    .map_err(|error| data_lifecycle_refusal("data runs cancel", "data.runs.cancel", error))?;
    Ok(DataRunCancelSuccessReport {
        ok: true,
        command: "data runs cancel",
        outcome,
    })
}

fn statistics_publish(
    posture: DeclaredPosture,
    args: &StatisticsPublishArgs,
) -> Result<StatisticsMutationSuccessReport, FailureReport> {
    let release = statistics_lifecycle::publish(
        posture,
        StatisticsPublishRequest {
            breg_url: &args.breg_url,
            access_token_file: &args.access_token_file,
            dataset: &args.dataset,
            period: &args.period,
            status: args.status.into(),
            profile: &args.profile,
            idempotency_key: &args.idempotency_key,
        },
    )
    .map_err(|error| statistics_lifecycle_failure("statistics publish", error))?;
    Ok(StatisticsMutationSuccessReport {
        ok: true,
        command: "statistics publish",
        release: release.into(),
    })
}

fn statistics_withdraw(
    posture: DeclaredPosture,
    args: &StatisticsWithdrawArgs,
) -> Result<StatisticsMutationSuccessReport, FailureReport> {
    let release = statistics_lifecycle::withdraw(
        posture,
        StatisticsWithdrawRequest {
            breg_url: &args.breg_url,
            access_token_file: &args.access_token_file,
            dataset: &args.dataset,
            period: &args.period,
            version: args.version,
            reason: args.reason.into(),
            profile: &args.profile,
            idempotency_key: &args.idempotency_key,
        },
    )
    .map_err(|error| statistics_lifecycle_failure("statistics withdraw", error))?;
    Ok(StatisticsMutationSuccessReport {
        ok: true,
        command: "statistics withdraw",
        release: release.into(),
    })
}

fn statistics_lifecycle_failure(
    command: &'static str,
    error: StatisticsLifecycleError,
) -> FailureReport {
    let (code, path, message) = match error {
        StatisticsLifecycleError::BRegUrl => (
            "statistics.url.invalid",
            "--breg-url",
            "the Base Registry Engine URL must be HTTPS or loopback HTTP and carry no credentials, query, or fragment",
        ),
        StatisticsLifecycleError::Token => (
            "statistics.token.invalid",
            "--access-token-file",
            "the access-token file must be an absolute, bounded regular file containing one bearer token",
        ),
        StatisticsLifecycleError::IdempotencyKey => (
            "statistics.idempotency-key.invalid",
            "--idempotency-key",
            "the idempotency key must use the bounded visible-ASCII header grammar",
        ),
        StatisticsLifecycleError::Runtime => (
            "statistics.runtime.unavailable",
            "statistics",
            "the bounded HTTP runtime could not be initialized",
        ),
        StatisticsLifecycleError::Response => (
            "statistics.response.invalid",
            "statistics",
            "the Registry returned an invalid statistical release header",
        ),
        StatisticsLifecycleError::Client(error) => statistics_client_diagnostic(&error),
    };
    let action = if code == "statistics.development-peer" {
        SuggestedAction::PostureRecovery("Point this command at a production peer, or declare development with --posture development.")
    } else {
        SuggestedAction::VerifyStatisticsOperation
    };
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            DiagnosticArtifact::StatisticsOperation,
            action,
        )],
    }
}

fn statistics_client_diagnostic(
    error: &registry_breg_client::BaseRegistryClientError,
) -> (&'static str, &'static str, &'static str) {
    use registry_breg_client::{BRegProblemCode, BaseRegistryClientError};
    match error {
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::StatisticalDatasetReleaseRefused,
            ..
        } => {
            let (code, message) = match error.refusal_code().map(|reason| reason.as_str()) {
                Some("period-not-ended") => (
                    "statistics.release.period-not-ended",
                    "the period has not ended; publish after its end date",
                ),
                Some("before-first-period") => (
                    "statistics.release.before-first-period",
                    "the period is before the dataset's first period; select an eligible period",
                ),
                Some("provisional-after-final") => (
                    "statistics.release.provisional-after-final",
                    "a final release already exists; publish a final revision instead",
                ),
                Some("already-withdrawn") => (
                    "statistics.release.already-withdrawn",
                    "the version has already been withdrawn",
                ),
                Some("negative-value") => (
                    "statistics.release.negative-value",
                    "a summed field holds a negative value in the period; correct the records before publishing",
                ),
                Some("code-removed-from-list") => (
                    "statistics.release.code-removed-from-list",
                    "a dimension's list lacks a code that a stored release of this series carries; put the code back in the list and publish again",
                ),
                Some("period-served-by-earlier-series") => (
                    "statistics.release.period-served-by-earlier-series",
                    "an earlier definition of the dataset still serves this period; withdraw its releases of the period, then publish again",
                ),
                Some("code-outside-period-list") => (
                    "statistics.release.code-outside-period-list",
                    "a record of the period carries a code outside the list of the period's first release, and a period keeps that list; correct the record before publishing",
                ),
                _ => (
                    BRegProblemCode::StatisticalDatasetReleaseRefused.code(),
                    BRegProblemCode::StatisticalDatasetReleaseRefused.detail(),
                ),
            };
            (code, "statistics", message)
        }
        // The registry holds a receipt only for a committed request, so an
        // expired one proves an earlier request under this key took effect.
        BaseRegistryClientError::Problem {
            code: BRegProblemCode::IdempotencyExpired,
            ..
        } => (
            BRegProblemCode::IdempotencyExpired.code(),
            "--idempotency-key",
            "an earlier request under this idempotency key committed and its held response expired; read the release instead of retrying, the key will not run again",
        ),
        BaseRegistryClientError::Problem { code, .. } => (code.code(), "statistics", code.detail()),
        BaseRegistryClientError::Transport { .. } => (
            "statistics.transport.failed",
            "--breg-url",
            "the exchange did not complete; retry the same request and idempotency key",
        ),
        BaseRegistryClientError::Configuration { .. } => (
            "statistics.url.invalid",
            "--breg-url",
            "the Base Registry Engine client configuration was refused",
        ),
        BaseRegistryClientError::Token(_) => (
            "statistics.token.invalid",
            "--access-token-file",
            "the bearer token could not be used",
        ),
        BaseRegistryClientError::InvalidRequest { .. } => (
            "statistics.request.invalid",
            "statistics",
            "the statistical request does not satisfy the client contract",
        ),
        BaseRegistryClientError::DevelopmentPeer => (
            "statistics.development-peer",
            "--breg-url",
            "the Base Registry Engine peer declared development",
        ),
        BaseRegistryClientError::Protocol { .. } => (
            "statistics.response.invalid",
            "statistics",
            "the Registry response does not satisfy its wire contract",
        ),
        _ => (
            "statistics.client.failed",
            "statistics",
            "the statistical exchange failed",
        ),
    }
}

fn operation_arg(operation: registry_breg::data::DataImportOperation) -> DataOperationArg {
    match operation {
        registry_breg::data::DataImportOperation::Create => DataOperationArg::Create,
        registry_breg::data::DataImportOperation::Patch => DataOperationArg::Patch,
    }
}

/// A data command refusal: a checkpoint or state file the shared reader
/// refused keeps the reader's diagnostics, and every other failure is the
/// command's own report.
fn data_lifecycle_refusal(
    command: &'static str,
    prefix: &'static str,
    error: DataLifecycleError,
) -> Refusal {
    let (subject, report) = match error {
        DataLifecycleError::Data(DataError::CheckpointDocument(report)) => (
            if command == "data export" {
                "the data export checkpoint"
            } else {
                "the data import checkpoint"
            },
            report,
        ),
        DataLifecycleError::ImportStateDocument(report) => ("the data import state", report),
        error => return Refusal::Tool(data_lifecycle_failure(command, prefix, error)),
    };
    Refusal::Document(DocumentRefusal {
        command,
        subject,
        report,
    })
}

fn data_lifecycle_failure(
    command: &'static str,
    prefix: &'static str,
    error: DataLifecycleError,
) -> FailureReport {
    let (code, path, message, artifact, action) = match error {
        DataLifecycleError::PackagePath => (
            format!("{prefix}.package.path-invalid"),
            "package",
            "the package path must be absolute",
            DiagnosticArtifact::VerifiedPackage,
            SuggestedAction::VerifyPackagePath,
        ),
        DataLifecycleError::Package(error) => {
            let action = match error {
                PackageError::UnsafePath => SuggestedAction::VerifyPackagePath,
                PackageError::Permissions => SuggestedAction::VerifyPackagePermissions,
                PackageError::Binding => SuggestedAction::VerifyPackageBinding,
                PackageError::RetiredApiVersion => SuggestedAction::CorrectPackageBuild,
                _ => SuggestedAction::VerifyPackageIntegrity,
            };
            (
                format!("{prefix}.package.refused"),
                "package",
                "the data package was refused",
                DiagnosticArtifact::VerifiedPackage,
                action,
            )
        }
        DataLifecycleError::Input | DataLifecycleError::Data(DataError::InvalidInput) => (
            format!("{prefix}.input.refused"),
            "input",
            "the data input was refused",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataInput,
        ),
        DataLifecycleError::Data(DataError::InvalidItem)
        | DataLifecycleError::Data(DataError::ItemTooLarge) => (
            format!("{prefix}.item.refused"),
            "input",
            "a data item was refused",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataInput,
        ),
        DataLifecycleError::Data(DataError::RetiredRecordIdentifier) => (
            format!("{prefix}.item.refused"),
            "input",
            "replace recordIdentifier with recordId in the patch item",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataInput,
        ),
        DataLifecycleError::Data(DataError::InvalidBinding) => (
            format!("{prefix}.binding.refused"),
            "data",
            "the data operation binding was refused",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataBinding,
        ),
        DataLifecycleError::Data(DataError::ExportRowFormatMismatch) => (
            format!("{prefix}.checkpoint.refused"),
            "checkpoint",
            "committed export row keys differ from this format. Finish an older export with its matching bregctl, serving runtime, and compiled package, or start a fresh output and checkpoint pair",
            DiagnosticArtifact::DataCheckpoint,
            SuggestedAction::VerifyDataCheckpoint,
        ),
        DataLifecycleError::Checkpoint
        | DataLifecycleError::Data(DataError::CheckpointMismatch)
        | DataLifecycleError::Data(DataError::CheckpointDocument(_))
        | DataLifecycleError::ImportStateDocument(_) => (
            format!("{prefix}.checkpoint.refused"),
            "checkpoint",
            "the data checkpoint was refused",
            DiagnosticArtifact::DataCheckpoint,
            SuggestedAction::VerifyDataCheckpoint,
        ),
        DataLifecycleError::ImportRunBlocked(Some(
            BRegIngestionBlockedReason::ActivePackageChanged,
        )) => (
            format!("{prefix}.ingestion-run.blocked"),
            "ingestionRun",
            "the ingestion run is blocked because an activation changed a rule of its Record type or access profile; the committed chunks stay, and the remaining items need a new import under the active package with a fresh checkpoint path",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::VerifyDataCheckpoint,
        ),
        DataLifecycleError::ImportRunBlocked(Some(
            BRegIngestionBlockedReason::ImportAuthorityClosed,
        )) => (
            format!("{prefix}.ingestion-run.import-authority-closed"),
            "ingestionRun",
            "the ingestion run is blocked because its import authority closed, expired, or has too little volume left for the next chunk; the committed chunks stay, and the remaining items need a new authority (bregctl import-authority list, then open) and a fresh checkpoint path",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::VerifyDataCheckpoint,
        ),
        DataLifecycleError::ImportRunBlocked(None) => (
            format!("{prefix}.ingestion-run.blocked"),
            "ingestionRun",
            "the ingestion run is blocked and refuses further chunks; read the run to see its blockedReason, and continue in a new import with a fresh checkpoint path",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::VerifyDataCheckpoint,
        ),
        DataLifecycleError::IngestionRunPrecondition {
            through_import: true,
        } => (
            format!("{prefix}.ingestion-run.import-authority-required"),
            "ingestionRun",
            "the ingestion run was refused because no open import authority admits it: none is open for the entity, it names another profile, it expired, it has too little volume left, it lists other input digests than the one the run announces, or an existing open or blocked run occupies it; check bregctl import-authority list. If an authority still covers the input, have the run creator inspect it with `bregctl data runs list --record-route <API_ROUTE> --profile <ID>`, then resume an open run with its existing checkpoint or explicitly cancel the retained run before retrying; otherwise open an authority that covers this input",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataBinding,
        ),
        DataLifecycleError::IngestionRunPrecondition {
            through_import: false,
        } => (
            format!("{prefix}.ingestion-run.precondition-failed"),
            "ingestionRun",
            "the ingestion run was refused on a failed precondition",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataBinding,
        ),
        DataLifecycleError::ImportRunCancelled => (
            format!("{prefix}.ingestion-run.cancelled"),
            "ingestionRun",
            "the ingestion run was cancelled and refuses new chunks; start a new import with a fresh checkpoint path",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::VerifyDataCheckpoint,
        ),
        DataLifecycleError::ImportProposalRequired => (
            format!("{prefix}.ingestion-run.proposal-required"),
            "ingestionRun",
            "the ingestion chunk was refused and nothing from it was committed, because the Record type's mutationPolicy sends this operation to a Proposal; to load new Records, start a new import with a fresh checkpoint path and a profile that grants import while an import authority is open; change existing Records through a Proposal. The refused run stays open until its creator cancels it with `bregctl data runs cancel`",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataBinding,
        ),
        DataLifecycleError::IngestionRunNotFound => (
            format!("{prefix}.ingestion-run.not-found"),
            "ingestionRun",
            "no ingestion run with that identifier is visible to this authenticated caller and bound access context; list runs with the same API route and profile",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataBinding,
        ),
        DataLifecycleError::IngestionRunProfileMismatch => (
            format!("{prefix}.ingestion-run.profile-mismatch"),
            "profile",
            "the selected access profile does not match the ingestion run; list runs with the Record type API route and the profile that created it",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataBinding,
        ),
        DataLifecycleError::IngestionRunNotOpen => (
            format!("{prefix}.ingestion-run.not-open"),
            "ingestionRun",
            "the ingestion run is already complete or cancelled and cannot be cancelled again",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataBinding,
        ),
        DataLifecycleError::Output => (
            format!("{prefix}.output.refused"),
            "output",
            "the data output was refused",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataInput,
        ),
        DataLifecycleError::BRegUrl => (
            format!("{prefix}.breg-url.refused"),
            "bregUrl",
            "the Base Registry Engine URL was refused",
            DiagnosticArtifact::DataTransport,
            SuggestedAction::VerifyDataTransport,
        ),
        DataLifecycleError::AccessReasonRequired => (
            format!("{prefix}.access-reason.required"),
            "accessReasonFile",
            "the selected access profile requires an access reason for this request. Supply --access-reason-file",
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ),
        DataLifecycleError::AccessReason => (
            format!("{prefix}.access-reason.refused"),
            "accessReasonFile",
            "supply --access-reason-file as an absolute regular file containing nonblank UTF-8 of at most 512 bytes and no control characters",
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ),
        DataLifecycleError::Token => (
            format!("{prefix}.access-token.refused"),
            "accessToken",
            "the access token file was refused",
            DiagnosticArtifact::DataTransport,
            SuggestedAction::VerifyDataTransport,
        ),
        DataLifecycleError::DevelopmentPeer => (
            format!("{prefix}.development-peer"),
            "bregUrl",
            "the Base Registry Engine peer declared development",
            DiagnosticArtifact::DataTransport,
            SuggestedAction::PostureRecovery("Point this command at a production peer, or declare development with --posture development."),
        ),
        DataLifecycleError::Runtime | DataLifecycleError::Transport => (
            format!("{prefix}.transport.unavailable"),
            "transport",
            "the Registry data transport is unavailable",
            DiagnosticArtifact::DataTransport,
            SuggestedAction::VerifyDataTransport,
        ),
        DataLifecycleError::Data(DataError::OperationRefused) => (
            format!("{prefix}.operation.refused"),
            "data",
            "the Registry data operation was refused",
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataBinding,
        ),
        DataLifecycleError::Data(DataError::InvalidResponse) => (
            format!("{prefix}.response.refused"),
            "data",
            "the Registry data response was refused",
            DiagnosticArtifact::DataTransport,
            SuggestedAction::VerifyDataTransport,
        ),
        DataLifecycleError::Data(DataError::TransportUnavailable) => (
            format!("{prefix}.transport.unavailable"),
            "transport",
            "the Registry data transport is unavailable",
            DiagnosticArtifact::DataTransport,
            SuggestedAction::VerifyDataTransport,
        ),
        DataLifecycleError::ExportPair(ExportPairState::CheckpointMissing) => (
            format!("{prefix}.checkpoint.missing"),
            "checkpoint",
            "the export output exists without the checkpoint that records it, which is what a run stopped before its first checkpoint leaves; remove the output file to export again, or name the checkpoint the output belongs to",
            DiagnosticArtifact::DataCheckpoint,
            SuggestedAction::VerifyDataCheckpoint,
        ),
        DataLifecycleError::ExportPair(ExportPairState::OutputMissing) => (
            format!("{prefix}.output.missing"),
            "output",
            "the export checkpoint exists without the output it records; remove the checkpoint file to export again, or name the output the checkpoint belongs to",
            DiagnosticArtifact::DataCheckpoint,
            SuggestedAction::VerifyDataCheckpoint,
        ),
    };
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic(&code, path, message),
            artifact,
            action,
        )],
    }
}

fn diff(posture: DeclaredPosture, args: &DiffArgs) -> Result<DiffSuccessReport, FailureReport> {
    let (candidate, candidate_source) =
        compile_with_source(&args.project, ProfileArg::Authoring, "diff")?;
    let (baseline_registry, baseline_revision, baseline_assurance, posture_diagnostics) =
        match (&args.runtime_config, &args.package) {
            (Some(runtime_path), None) => {
                // The running package is the predecessor of the project being
                // diffed, so it is read the way test and package read a
                // baseline package: an earlier release's package is verified
                // against its sum file. Its changes are classified against the
                // packaged migration baseline, the schema the successor plan
                // runs over.
                let (predecessor, registry, diagnostics) =
                    inspect_runtime_predecessor_rehearsal_baseline(posture, runtime_path).map_err(
                        |error| match error {
                            RuntimePackageInspectionError::RuntimeConfigPath => diff_failure(
                                "diff.runtime-config.path-invalid",
                                "runtimeConfig",
                                "the runtime configuration path must be absolute",
                            ),
                            RuntimePackageInspectionError::RuntimeConfig(error) => {
                                runtime_config_diff_failure(error)
                            }
                            RuntimePackageInspectionError::Package(error) => {
                                package_diff_failure(error)
                            }
                            RuntimePackageInspectionError::SharedPackage(message) => {
                                diff_failure("diff.package.integrity-refused", "package", &message)
                            }
                        },
                    )?;
                (
                    registry.with_migration_baseline_schema(predecessor.migration_baseline()),
                    predecessor.package_digest().to_owned(),
                    BaselineAssurance::RuntimeBound,
                    diagnostics,
                )
            }
            (None, Some(package_root)) => {
                let context = PackageLoadContext {
                    posture: Posture::Production,
                };
                let (predecessor, registry) =
                    load_predecessor_rehearsal_baseline(package_root, &context)
                        .map_err(package_diff_failure)?;
                (
                    registry.with_migration_baseline_schema(predecessor.migration_baseline()),
                    predecessor.package_digest().to_owned(),
                    BaselineAssurance::IntegrityOnly,
                    Vec::new(),
                )
            }
            _ => unreachable!("clap enforces exactly one diff baseline selector"),
        };
    let compiled_diff = classify_registry_diff(&baseline_registry, &candidate, &baseline_revision);
    let compiler_findings = candidate.findings().to_vec();
    let positioned = check::place_captured_diagnostics(
        &candidate_source,
        compiler_findings
            .iter()
            .cloned()
            .map(|diagnostic| remap_derived_diagnostic_path(diagnostic, &candidate_source))
            .collect(),
    )
    .unwrap_or_default();
    let mut positioned = compiler_findings
        .iter()
        .cloned()
        .zip(positioned)
        .collect::<BTreeMap<_, _>>();
    let mut compiler_findings = compiler_findings;
    compiler_findings.extend(unsupported_diff_findings(&compiled_diff));
    compiler_findings.extend(removed_value_findings(&compiled_diff));
    compiler_findings.sort();
    compiler_findings.dedup();
    let findings = compiler_findings
        .into_iter()
        .map(|diagnostic| {
            let (artifact, action) = if diagnostic.code == "diff.classification.unsupported"
                || diagnostic.code == REMOVED_VALUES_RETAINED_CODE
            {
                (
                    DiagnosticArtifact::CompiledDiff,
                    SuggestedAction::ReviewCompiledDiff,
                )
            } else {
                (
                    DiagnosticArtifact::RegistryProject,
                    SuggestedAction::ReviewAuthoringFinding,
                )
            };
            match positioned.remove(&diagnostic) {
                Some(positioned) => positioned_tool_diagnostic(positioned, artifact, action),
                None => tool_diagnostic(diagnostic, artifact, action),
            }
        })
        .chain(runtime_posture_findings(posture_diagnostics))
        .collect();
    Ok(DiffSuccessReport {
        ok: true,
        command: "diff",
        profile: ProfileArg::Authoring,
        baseline_assurance,
        findings,
        diff: compiled_diff,
    })
}

/// Build a package from a schema-tested candidate under the declared posture.
fn package(args: &PackageArgs, posture: DeclaredPosture) -> Result<PackageSuccessReport, Refusal> {
    // The receipt names the fingerprint its rehearsal reached, so an operator who
    // does not restate it still packages against that exact managed catalogue.
    let schema_fingerprint = match &args.schema_fingerprint {
        Some(supplied) => supplied.clone(),
        None => package_lifecycle::receipt_schema_fingerprint(&args.test_receipt)
            .map_err(|error| package_lifecycle_refusal(error, &args.candidate.project))?,
    };
    let mut candidate = capture_candidate(&args.candidate, "package", false, posture, true)?;
    let diagnostics = std::mem::take(&mut candidate.posture_diagnostics);
    let prepared = candidate
        .prepare(schema_fingerprint)
        .map_err(|error| candidate_package_error("package", error))?;
    let receipt = package_lifecycle::validate_test_receipt(
        &args.test_receipt,
        &prepared,
        args.schema_fingerprint.as_deref(),
    )
    .map_err(|error| package_lifecycle_refusal(error, &args.candidate.project))?;
    let outcome = package_lifecycle::run(
        prepared,
        receipt,
        &args.output,
        args.revision.as_deref(),
        posture.posture,
    )
    .map_err(package_lifecycle_failure)?;
    Ok(PackageSuccessReport {
        ok: true,
        command: "package",
        profile: ProfileArg::Production,
        package_digest: outcome.package_digest,
        registry_revision: outcome.registry_revision,
        package_files: outcome.package_files,
        revision: outcome.revision,
        diagnostics,
    })
}

/// A document `package` read is reported with the reader's diagnostics;
/// every other refusal is the command's own report.
fn package_lifecycle_refusal(error: PackageLifecycleError, project: &Path) -> Refusal {
    match error {
        PackageLifecycleError::Journeys(report) => Refusal::Document(DocumentRefusal {
            command: "package",
            subject: "the packaged fixture journeys",
            report: report_in_project(report, project),
        }),
        PackageLifecycleError::ReceiptDocument(report) => Refusal::Document(DocumentRefusal {
            command: "package",
            subject: "the schema-test receipt",
            report,
        }),
        error => package_lifecycle_failure(error).into(),
    }
}

fn test(posture: DeclaredPosture, args: &TestArgs) -> Result<SchemaTestSuccessReport, Refusal> {
    let output = args.output.as_deref().expect("clap requires --output");
    let credentials = match (args.credentials.as_deref(), args.dev_run.as_deref()) {
        (Some(path), None) => test_lifecycle::TestCredentials::File(path),
        (None, Some(_)) if posture.posture != Posture::Development => {
            return Err(test_lifecycle_failure(TestLifecycleError::Credentials {
                path: "devRun".to_owned(),
                message: "--dev-run requires development posture; use --credentials for production schema tests".to_owned(),
            })
            .into());
        }
        (None, Some(run_id)) => test_lifecycle::TestCredentials::DevelopmentRun {
            run_id,
            project: &args.candidate.project,
        },
        _ => unreachable!("clap requires exactly one schema-test credential source"),
    };
    let output =
        test_lifecycle::preflight_output(output, OutputModes::for_posture(posture.posture).file)
            .map_err(test_lifecycle_failure)?;
    let candidate = capture_candidate(&args.candidate, "test", true, posture, false)?;
    let outcome = match test_lifecycle::run(
        posture,
        TestLifecycleRequest {
            candidate,
            runtime_config: &args.runtime_config,
            credentials,
            output,
        },
    ) {
        Ok(outcome) => outcome,
        Err(TestLifecycleError::JourneyDocument(report)) => {
            return Err(Refusal::Document(DocumentRefusal {
                command: "test",
                subject: "the fixture journeys",
                report: report_in_project(report, &args.candidate.project),
            }));
        }
        Err(TestLifecycleError::CredentialsDocument(report)) => {
            return Err(Refusal::Document(DocumentRefusal {
                command: "test",
                subject: "the schema-test credentials",
                report,
            }));
        }
        Err(error) => return Err(test_lifecycle_failure(error).into()),
    };
    Ok(SchemaTestSuccessReport {
        ok: true,
        command: "test",
        profile: ProfileArg::Production,
        registry_revision: outcome.registry_revision,
        schema_fingerprint: outcome.schema_fingerprint,
        successful_journey_ids: outcome.successful_journey_ids,
        receipt: ArtifactReport {
            path: test_lifecycle::receipt_artifact_path().to_owned(),
            media_type: "application/json".to_owned(),
            sha256: outcome.receipt_sha256,
            byte_length: outcome.receipt_bytes,
        },
        diagnostics: outcome
            .baseline_fingerprint_drift
            .iter()
            .map(baseline_fingerprint_drift_finding)
            .collect(),
    })
}

/// Measure the fresh-install schema fingerprint a reviewed migration declares
/// as its target, without the fixture run or receipt of a full schema test.
fn measure_schema_fingerprint(
    posture: DeclaredPosture,
    args: &TestArgs,
) -> Result<SchemaFingerprintReport, Refusal> {
    let candidate = capture_candidate(&args.candidate, "test", false, posture, false)?;
    let measurement = test_lifecycle::measure(posture, candidate, &args.runtime_config)
        .map_err(test_lifecycle_failure)?;
    Ok(SchemaFingerprintReport {
        ok: true,
        command: "test",
        profile: ProfileArg::Production,
        registry_revision: measurement.registry_revision,
        schema_fingerprint: measurement.schema_fingerprint,
    })
}

/// The advisory finding for a predecessor schema that this compiler installs
/// differently from the fingerprint its package binds.
fn baseline_fingerprint_drift_finding(drift: &BaselineFingerprintDrift) -> Diagnostic {
    Diagnostic {
        severity: DiagnosticSeverity::Finding,
        code: "migration.rehearsal.baseline-fingerprint-drift".to_owned(),
        path: "baselinePackage".to_owned(),
        message: format!(
            "the predecessor schema this bregctl installs measures {}, but its package binds {}; \
             an earlier bregctl release built it, or this compiler installs it differently. The successor \
             migration was rehearsed over this bregctl's installation of the predecessor and reaches the \
             candidate fingerprint; apply checks the live database before it migrates",
            drift.measured, drift.signed
        ),
        related: Vec::new(),
    }
}

/// Project the verified predecessor for successor rehearsal. The predecessor
/// was verified a moment earlier, so bind this read to the same digest.
fn capture_rehearsal_baseline(
    posture: DeclaredPosture,
    command: &'static str,
    baseline_package: &std::path::Path,
    package_digest: &str,
) -> Result<RehearsalBaseline, FailureReport> {
    let (predecessor, registry) = inspect_baseline_rehearsal(posture, baseline_package)
        .map_err(|error| baseline_package_failure(command, error))?;
    if predecessor.package_digest() != package_digest {
        return Err(candidate_failure(
            command,
            "migration.rehearsal.baseline-unavailable",
            "baselinePackage",
            "the baseline package changed while preparing rehearsal. Point --baseline-package at the original sealed active package and retry",
            DiagnosticArtifact::VerifiedPackage,
            SuggestedAction::VerifyPackageIntegrity,
        ));
    }
    Ok(RehearsalBaseline {
        registry,
        schema_fingerprint: predecessor.schema_fingerprint().to_owned(),
    })
}

/// Capture and compile the candidate project. Packaging checks the project
/// identity against the declared posture.
fn capture_candidate(
    args: &PackageCandidateArgs,
    command: &'static str,
    rehearse_successor: bool,
    posture: DeclaredPosture,
    check_project_posture: bool,
) -> Result<CapturedPackageCandidate, Refusal> {
    let capture_failure = |diagnostic| {
        source_failure(
            command,
            diagnostic,
            DiagnosticArtifact::RegistryProject,
            SuggestedAction::CorrectAuthoringSource,
        )
    };
    let selected_project = canonicalize_project_path(&args.project).map_err(&capture_failure)?;
    let source = capture_resolved_project_source(&selected_project).map_err(capture_failure)?;
    let compiled = compile_captured_project(&source, ProfileArg::Production, command)?;
    let mut posture_diagnostics = if check_project_posture {
        let declared = posture;
        if declared.posture == Posture::Production {
            refuse_deployment_identity(&source, command)?;
        }
        let mut report = registry_platform_config::PostureReport::new(declared);
        registry_breg::compiler::record_project_posture(&mut report, &source.project);
        report.diagnostics(&selected_project.join("registry.yaml"))
    } else {
        Vec::new()
    };
    let identity = compiled.package().ok_or_else(|| {
        candidate_failure(
            command,
            "package.identity.refused",
            "package",
            "the production package identity was refused",
            candidate_artifact(command),
            SuggestedAction::CorrectPackageBuild,
        )
    })?;
    let compiler_source_revision = identity.source_revision.clone();
    let project_bytes = source.project_bytes;
    let project_assets = source
        .project_assets
        .into_iter()
        .map(|asset| PackageSourceFile {
            path: asset.path,
            bytes: asset.bytes,
        })
        .collect();
    let modules = source
        .modules
        .into_iter()
        .map(|module| PackageModuleSource {
            path: format!("source/modules/{}/module.yaml", module.id),
            id: module.id,
            bytes: module.bytes,
            assets: module
                .assets
                .into_iter()
                .map(|asset| PackageSourceFile {
                    path: asset.path,
                    bytes: asset.bytes,
                })
                .collect(),
        })
        .collect();
    let fixture_journey_bytes = read_bounded_source_file(
        &selected_project.join(FIXTURE_JOURNEYS_PATH),
        "breg.source.fixture-journeys-missing",
        FIXTURE_JOURNEYS_PATH,
        MAX_PACKAGE_SOURCE_FILE_BYTES,
    )
    .map_err(|diagnostic| FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic,
            DiagnosticArtifact::RegistryProject,
            SuggestedAction::CorrectAuthoringSource,
        )],
    })?;
    let mut prevalidation_schema_fingerprint = None;
    let mut rehearsal_baseline = None;
    let mut reviewed_changes = String::new();
    let (from_package_digest, migration_plan) = match args.baseline_package.as_deref() {
        Some(baseline_package) => {
            let baseline = inspect_baseline_package(posture, baseline_package)
                .map_err(|error| baseline_package_failure(command, error))?;
            if baseline.package_id() != compiled.registry_id() {
                return Err(candidate_failure(
                    command,
                    "package.baseline.identity",
                    "baselinePackage",
                    "the baseline package belongs to another registry; name this registry's chain tip package directory with --baseline-package",
                    DiagnosticArtifact::VerifiedPackage,
                    SuggestedAction::CorrectPackageBuild,
                )
                .into());
            }
            if rehearse_successor {
                rehearsal_baseline = Some(capture_rehearsal_baseline(
                    posture,
                    command,
                    baseline_package,
                    baseline.package_digest(),
                )?);
            }
            let changes = registry_breg::package::compiled_registry_change_set_from_baseline(
                baseline.migration_baseline(),
                &compiled,
                baseline.package_digest(),
            );
            // Authoring sees only the predecessor's review authority, so an
            // absent one is a warning; activation decides on frozen data.
            posture_diagnostics.extend(
                classify_open_work(
                    baseline.migration_baseline(),
                    &compiled,
                    &changes.changes,
                    &[],
                )
                .into_iter()
                .filter_map(|(action, decision)| match decision {
                    OpenWorkDecision::BlockReviewAuthorityAbsent { authority } => {
                        Some(review_authority_absent_warning(&action, &authority))
                    }
                    _ => None,
                }),
            );
            let unsupported = rendered_changes(&changes.changes, |change| {
                change.class == CompiledRegistryChangeClass::Unsupported
            });
            if !unsupported.is_empty() {
                return Err(candidate_failure(
                    command,
                    "migration.change.unsupported",
                    "candidate",
                    &format!(
                        "the migration planner does not support these successor changes: {unsupported}. Inspect diff and revise the candidate. Reviewed artifacts cannot authorize unsupported changes"
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::CorrectPackageBuild,
                )
                .into());
            }
            let reviewable = rendered_changes(&changes.changes, |change| {
                change.class != CompiledRegistryChangeClass::CompatibleAdditive
            });
            let plan = if let Some(directory) = &args.reviewed_migrations {
                let review =
                    reviewed_migrations::capture(directory).map_err(|refusal| match refusal {
                        reviewed_migrations::CaptureRefusal::Tool(diagnostic) => {
                            Refusal::Tool(source_failure(
                                command,
                                diagnostic,
                                DiagnosticArtifact::DatabaseMigration,
                                SuggestedAction::CorrectPackageBuild,
                            ))
                        }
                        reviewed_migrations::CaptureRefusal::Document { subject, report } => {
                            Refusal::Document(DocumentRefusal {
                                command,
                                subject,
                                report,
                            })
                        }
                    })?;
                prevalidation_schema_fingerprint = Some(review.declared_schema_fingerprint);
                reviewed_changes = reviewable;
                PackageMigrationPlanInput::ReviewedSuccessorFromBaseline {
                    prior_baseline: Box::new(baseline.migration_baseline().clone()),
                    prior_schema_fingerprint: baseline.schema_fingerprint().to_owned(),
                    migrations: review.sources,
                }
            } else {
                if registry_breg::package::change_set_to_applicable_migration_plan(&changes)
                    .is_err()
                {
                    return Err(candidate_failure(
                        command,
                        "migration.review.required",
                        "reviewedMigrations",
                        &format!(
                            "the successor cannot be applied automatically; the changes to review are: {reviewable}. Run diff, review the migration and its rehearsal evidence, then provide --reviewed-migrations to both test and package"
                        ),
                        DiagnosticArtifact::DatabaseMigration,
                        SuggestedAction::CorrectPackageBuild,
                    )
                    .into());
                }
                PackageMigrationPlanInput::SuccessorFromBaseline {
                    prior_baseline: Box::new(baseline.migration_baseline().clone()),
                }
            };
            (Some(baseline.package_digest().to_owned()), plan)
        }
        None => (None, PackageMigrationPlanInput::InitialCompiledDdl),
    };
    let candidate = CapturedPackageCandidate {
        posture_diagnostics,
        compiled,
        from_package_digest,
        compiler_source_revision,
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: project_bytes,
        },
        project_assets,
        modules,
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: fixture_journey_bytes,
        },
        migration_plan,
        prevalidation_schema_fingerprint,
        rehearsal_baseline,
    };
    if args.reviewed_migrations.is_some() {
        candidate.prevalidate().map_err(|error| {
            let (code, message) = reviewed_plan_refusal(error, &reviewed_changes);
            candidate_failure(
                command,
                code,
                "reviewedMigrations",
                &message,
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::CorrectPackageBuild,
            )
        })?;
    }
    Ok(candidate)
}

/// The diagnostic code and value-free message of a refused reviewed plan.
/// The generic code is the fallback for a structural precondition
/// (predecessor digest, baseline binding) that never reaches
/// `ReviewedMigrationError`; a reviewed plan refusal names its kind.
fn reviewed_plan_refusal(error: PackageError, reviewed_changes: &str) -> (&'static str, String) {
    let code = match &error {
        PackageError::ReviewedMigration(ReviewedMigrationError::Descriptor) => {
            "migration.review.descriptor-refused"
        }
        PackageError::ReviewedMigration(
            ReviewedMigrationError::Coverage | ReviewedMigrationError::Unclaimed { .. },
        ) => "migration.review.coverage-refused",
        PackageError::ReviewedMigration(ReviewedMigrationError::Sql) => {
            "migration.review.sql-refused"
        }
        PackageError::ReviewedMigration(ReviewedMigrationError::Evidence) => {
            "migration.review.evidence-refused"
        }
        PackageError::ReviewedMigration(ReviewedMigrationError::Closure) => {
            "migration.review.closure-refused"
        }
        PackageError::ReviewedMigration(ReviewedMigrationError::TimerFieldUpdate { .. }) => {
            "migration.review.timer-field-update-refused"
        }
        PackageError::ReviewedMigration(ReviewedMigrationError::BlindIndexWrite { .. }) => {
            "migration.review.blind-index-write-refused"
        }
        // Refusals are ordered by Action; the first names the code.
        PackageError::ReviewedMigration(ReviewedMigrationError::OpenWork { refusals }) => refusals
            .first()
            .map_or("migration.review.refused", |(_, refusal)| refusal.code()),
        _ => "migration.review.refused",
    };
    let message = match error {
        PackageError::ReviewedMigration(ReviewedMigrationError::TimerFieldUpdate {
            entity_id,
            field_id,
        }) => format!(
            "the reviewed plan updates timer control or predicate field `{field_id}` on Record type `{entity_id}`. Milestone 1 does not migrate those fields with authored SQL. Remove that update and change the field through an ordinary authorised Record write after activation"
        ),
        PackageError::ReviewedMigration(ReviewedMigrationError::Unclaimed { changes }) => {
            let unclaimed = rendered_changes(&changes, |_| true);
            format!(
                "no reviewed descriptor claims these changes: {unclaimed}. Add each one to the `covers` list of the descriptor that handles it, or add a descriptor for it. An access or disclosure change runs no SQL and still needs a claim, so the reviewer sees it"
            )
        }
        PackageError::ReviewedMigration(ReviewedMigrationError::OpenWork { refusals }) => refusals
            .iter()
            .map(|(action, refusal)| refusal.message(action))
            .collect::<Vec<_>>()
            .join(". "),
        PackageError::ReviewedMigration(ReviewedMigrationError::BlindIndexWrite {
            entity_id,
            field_id,
        }) => format!(
            "the reviewed plan writes the blind-index column of field `{field_id}` on Record type `{entity_id}`. Only the engine derives blind-index digests. Remove that write; a changed lookup normalization is re-derived by a `field-encryption-backfill` step"
        ),
        _ => format!(
            "the reviewed plan was refused; it has to cover exactly these changes: {reviewed_changes}. Check change coverage, artifact digests, prior package and schema bindings, and target fingerprint. Use the same reviewed directory for test and package"
        ),
    };
    (code, message)
}

fn apply(posture: DeclaredPosture, args: &ApplyArgs) -> Result<ApplySuccessReport, Refusal> {
    let outcome = apply_lifecycle::run(
        posture,
        ApplyLifecycleRequest {
            runtime_config: &args.runtime_config,
            package: &args.package,
            initial: args.initial,
            backups: &args.backups,
            operator_reference: args.operator_reference.as_deref(),
            expected_digest: args.expected_digest.as_deref(),
            expected_database_id: args.expected_database_id.as_deref(),
        },
    )
    .map_err(|error| lifecycle_refusal("apply", error))?;
    Ok(ApplySuccessReport {
        diagnostics: runtime_posture_findings(outcome.diagnostics),
        ok: true,
        command: "apply",
        activation: match outcome.activation {
            ApplyLifecycleActivation::Initial => ApplyActivation::Initial,
            ApplyLifecycleActivation::Successor => ApplyActivation::Successor,
            ApplyLifecycleActivation::RoleChange => ApplyActivation::RoleChange,
        },
        package_digest: outcome.package_digest,
        schema_fingerprint: outcome.schema_fingerprint,
        activation_id: outcome.activation_id,
        open_proposals: outcome.open_proposals,
    })
}

/// Runs the shared `provision` command, which writes its own report and sets
/// its own exit code. The global `--format` selects its report as it selects
/// every other command's.
fn provision(posture: DeclaredPosture, args: &ProvisionCommand, format: OutputFormat) -> ExitCode {
    let shared = if format.is_json() {
        registry_platform_provision::cli::OutputFormat::Json
    } else {
        registry_platform_provision::cli::OutputFormat::Human
    };
    registry_platform_provision::run_provision(
        "bregctl",
        registry_platform_buildinfo::DISPLAY_VERSION,
        &args.shared,
        shared,
        posture,
        |runtime_config| provision::load(posture, runtime_config, args.package.as_deref()),
    )
}

fn plan(posture: DeclaredPosture, args: &PlanArgs) -> Result<PlanSuccessReport, Refusal> {
    let outcome = apply_lifecycle::plan(
        posture,
        PlanLifecycleRequest {
            runtime_config: &args.runtime_config,
            package: &args.package,
            backups: &args.backups,
            expected_digest: args.expected_digest.as_deref(),
            expected_database_id: args.expected_database_id.as_deref(),
        },
    )
    .map_err(|error| lifecycle_refusal("plan", error))?;
    Ok(PlanSuccessReport {
        diagnostics: runtime_posture_findings(outcome.diagnostics),
        ok: true,
        command: "plan",
        pending: outcome.plan.activation.is_pending(),
        applies_unattended: outcome.unattended_reasons.is_empty(),
        unattended_reasons: outcome.unattended_reasons,
        activation: match outcome.plan.activation {
            registry_breg::migration::PlannedActivation::Initial => PlanActivation::Initial,
            registry_breg::migration::PlannedActivation::Successor => PlanActivation::Successor,
            registry_breg::migration::PlannedActivation::RoleChange => PlanActivation::RoleChange,
            registry_breg::migration::PlannedActivation::AlreadyActive => PlanActivation::None,
        },
        package_digest: outcome.package_digest,
        database_id: outcome.database_id,
        registry_revision: outcome.registry_revision,
        active_package_digest: outcome.active_package_digest,
        schema_fingerprint: outcome.schema_fingerprint,
        active_schema_fingerprint: outcome.active_schema_fingerprint,
        role_mode: outcome.plan.role_mode,
        resumes_activation_id: outcome.plan.resumes_activation_id,
        required_backups: outcome.plan.required_backups,
        checks: outcome.plan.checks,
        migration: outcome.migration,
        timer_previews: outcome.plan.timer_previews,
        statistical_release_impacts: outcome.plan.statistical_release_impacts,
        field_rule_impacts: outcome.plan.field_rule_impacts,
        open_proposals: outcome.plan.open_proposals,
        prepared_indexes: outcome.plan.prepared_indexes,
        hierarchy_fills: outcome.plan.hierarchy_fills,
    })
}

/// The open Proposals of each reported Action: one line of submission counts,
/// then one for each thing the counts do not say.
fn push_open_proposals(impacts: &[OpenProposalImpact], lines: &mut report::Lines) {
    if impacts.is_empty() {
        return;
    }
    lines.heading("Open submitted Proposals by Action:");
    for impact in impacts {
        let mut line = format!(
            "{}: {} carried, {} blocked",
            impact.action_id, impact.carried, impact.blocked
        );
        if !impact.blocked_by_detail.is_empty() {
            let details = impact
                .blocked_by_detail
                .iter()
                .map(|(detail, count)| format!("{detail} {count}"))
                .collect::<Vec<_>>();
            line.push_str(&format!(" ({})", details.join(", ")));
        }
        lines.bullet(&line);
        if impact.review_requests_unsettled > 0 {
            lines.listed(
                2,
                &format!(
                    "{} carried review request(s) may have been sent under the replaced review pin, outcome not known yet",
                    impact.review_requests_unsettled
                ),
            );
        }
        for target in &impact.dropped_recovery_targets {
            lines.listed(
                2,
                &format!(
                    "`{}` can no longer read or cancel {} open Proposal(s), drafts included, that name a `{}` Record",
                    target.profile_id, target.open, target.record_type
                ),
            );
        }
    }
}

fn status(posture: DeclaredPosture, args: &StatusArgs) -> Result<StatusReport, FailureReport> {
    let status = apply_lifecycle::status(posture, &args.runtime_config)
        .map_err(status_lifecycle_failure)?
        .ok_or_else(|| status_lifecycle_failure(ApplyLifecycleError::Uninitialized))?;
    let active = status.active_entry().cloned();
    let diagnostics = if status.posture == posture.posture {
        Vec::new()
    } else {
        let mut finding = activation_posture_finding(status.posture);
        finding.severity = registry_platform_yaml::Severity::Error;
        vec![finding]
    };
    Ok(StatusReport {
        ok: diagnostics.is_empty(),
        command: "status",
        diagnostics,
        package_id: status.identity.package_id,
        database_id: status.identity.database_id,
        active_package_digest: status.identity.package_digest,
        activation_id: status.identity.activation_id,
        registry_revision: active.as_ref().map(|entry| entry.registry_revision.clone()),
        role_mode: active.map(|entry| entry.role_mode),
        schema_fingerprint: status.identity.schema_fingerprint,
        maintenance_status: status.maintenance_status,
        maintenance_target_package_digest: status.maintenance_target_package_digest,
        instance_claim: StatusInstanceClaim {
            matches: status.instance_claim_matches,
        },
        ledger: status
            .ledger
            .into_iter()
            .map(|entry| StatusLedgerEntry {
                activation_id: entry.activation_id,
                apply_order: entry.apply_order,
                package_digest: entry.package_digest,
                predecessor_package_digest: entry.predecessor_package_digest,
                registry_revision: entry.registry_revision,
                plan_kind: entry.plan_kind,
                migration_kind: entry.migration_kind,
                outcome: entry.outcome,
                role_mode: entry.role_mode,
                started_at: entry.started_at,
                completed_at: entry.completed_at,
                applied_at: entry.applied_at,
            })
            .collect(),
    })
}

fn status_lifecycle_failure(error: ApplyLifecycleError) -> FailureReport {
    let (code, path, message, artifact, action) = match error {
        ApplyLifecycleError::RuntimeConfig(error) => {
            return runtime_config_failure("status", error);
        }
        ApplyLifecycleError::RuntimeConfigPath => (
            "status.runtime-config.path-invalid",
            "runtimeConfig",
            "the runtime configuration path must be absolute",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ApplyLifecycleError::DatabaseConfiguration | ApplyLifecycleError::TimeoutConfiguration => (
            "status.database-configuration.refused",
            "database",
            "the migration database configuration was refused: correct database.migrationUrlRef, its secret, and the migration timeouts in the runtime configuration, then run `bregctl status` again",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        ApplyLifecycleError::Uninitialized => (
            "status.database.uninitialized",
            "database",
            "the database records no activated registry: run `bregctl plan --package DIR` to check the first package, then `bregctl apply --initial --package DIR` to activate it",
            DiagnosticArtifact::PackageActivation,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        ApplyLifecycleError::Apply(
            registry_breg::migration::MigrationError::UnrecognizedDatabase,
        ) => (
            "status.database.unrecognized",
            "database",
            UNRECOGNIZED_DATABASE_RECOVERY,
            DiagnosticArtifact::PackageActivation,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ApplyLifecycleError::Apply(
            registry_breg::migration::MigrationError::DatabaseUnavailable,
        ) => (
            "status.database.unavailable",
            "database",
            "the migration database could not be reached: check database.migrationUrlRef and that the database accepts the migration role, then run `bregctl status` again",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        ApplyLifecycleError::Runtime => (
            "status.runtime.unavailable",
            "runtime",
            "the status runtime is unavailable",
            DiagnosticArtifact::PackageActivation,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        _ => (
            "status.database.refused",
            "database.roles.migration",
            "the database refused the activation state read: the connection must use database.roles.migration, which must own the registry schemas and hold no superuser, CREATEDB, CREATEROLE, or BYPASSRLS authority; correct the role, then run `bregctl status` again",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
    };
    FailureReport {
        ok: false,
        command: "status",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn package_lifecycle_failure(error: PackageLifecycleError) -> FailureReport {
    match error {
        PackageLifecycleError::Package(error) => {
            let (code, action) = match error {
                PackageError::UnsafePath | PackageError::Permissions => (
                    "package.output.refused",
                    SuggestedAction::CorrectPackageBuild,
                ),
                _ => (
                    "package.build.refused",
                    SuggestedAction::CorrectPackageBuild,
                ),
            };
            package_failure(
                code,
                "package",
                "the package build was refused",
                DiagnosticArtifact::PackageBuild,
                action,
            )
        }
        PackageLifecycleError::Output => package_failure(
            "package.output.refused",
            "output",
            "the package output was refused",
            DiagnosticArtifact::PackageBuild,
            SuggestedAction::ChooseSafeOutputDirectory,
        ),
        PackageLifecycleError::TestReceiptMissing => package_failure(
            "package.test-receipt.missing",
            "testReceipt",
            "the schema-test receipt is required",
            DiagnosticArtifact::SchemaTestReceipt,
            SuggestedAction::SupplySchemaTestReceipt,
        ),
        PackageLifecycleError::TestReceiptRefused { message } => package_failure(
            "package.test-receipt.refused",
            "testReceipt",
            &message,
            DiagnosticArtifact::SchemaTestReceipt,
            SuggestedAction::SupplySchemaTestReceipt,
        ),
        PackageLifecycleError::Journeys(_) => package_failure(
            "package.test-receipt.refused",
            "testReceipt",
            "the packaged journey suite was refused",
            DiagnosticArtifact::SchemaTestReceipt,
            SuggestedAction::SupplySchemaTestReceipt,
        ),
        PackageLifecycleError::ReceiptDocument(_) => package_failure(
            "package.test-receipt.invalid",
            "testReceipt",
            "the schema-test receipt was refused",
            DiagnosticArtifact::SchemaTestReceipt,
            SuggestedAction::SupplySchemaTestReceipt,
        ),
        PackageLifecycleError::TestReceiptFingerprint { receipt, supplied } => package_failure(
            "package.test-receipt.fingerprint-mismatch",
            "testReceipt.targetManagedSchemaFingerprint",
            &format!(
                "--schema-fingerprint is {supplied} but the schema-test receipt was produced for {receipt}"
            ),
            DiagnosticArtifact::SchemaTestReceipt,
            SuggestedAction::SupplySchemaTestReceipt,
        ),
        PackageLifecycleError::TestReceiptCandidate {
            field,
            receipt,
            package,
        } => package_failure(
            "package.test-receipt.candidate-mismatch",
            &format!("testReceipt.{field}"),
            &format!(
                "the schema-test receipt records {field} {receipt} but this candidate builds {package}; run test again for this candidate"
            ),
            DiagnosticArtifact::SchemaTestReceipt,
            SuggestedAction::SupplySchemaTestReceipt,
        ),
        PackageLifecycleError::TestReceiptEvidence { message } => package_failure(
            "package.test-receipt.evidence-mismatch",
            "testReceipt",
            &message,
            DiagnosticArtifact::SchemaTestReceipt,
            SuggestedAction::SupplySchemaTestReceipt,
        ),
    }
}

fn schema_test_runtime_setup_failure(
    error: registry_breg::fixtures::SchemaTestRuntimeSetupError,
) -> FailureReport {
    use registry_breg::event_destination::EventDestinationActivationError;
    use registry_breg::fixtures::SchemaTestRuntimeSetupError;

    let (code, path, recovery) = match &error {
        SchemaTestRuntimeSetupError::Authentication => (
            "test.authentication.setup-failed",
            "authentication",
            "check the authentication configuration, OIDC key source availability, and referenced secrets before retrying",
        ),
        SchemaTestRuntimeSetupError::Audit => (
            "test.audit.setup-failed",
            "audit",
            "check the audit configuration and referenced key material before retrying",
        ),
        SchemaTestRuntimeSetupError::Cursor => (
            "test.cursor.setup-failed",
            "cursor",
            "check the cursor configuration and referenced key material before retrying",
        ),
        SchemaTestRuntimeSetupError::EventDestinations(
            EventDestinationActivationError::InventoryMismatch,
        ) => (
            "test.hook-destinations.inventory-mismatch",
            "destinations.hooks",
            "configure exactly the logical destination bindings required by the candidate event deliveries before retrying",
        ),
        SchemaTestRuntimeSetupError::EventDestinations(cause) => (
            "test.hook-destinations.activation-failed",
            "destinations.hooks",
            match cause {
                EventDestinationActivationError::SigningKeyUnavailable { .. }
                | EventDestinationActivationError::InvalidSigningKey { .. }
                | EventDestinationActivationError::RepeatedSigningKey { .. }
                | EventDestinationActivationError::PreviousEqualsCurrent { .. } => "",
                _ => "check the destination bindings, delivery ceilings, and referenced secret, signing, and TLS material before retrying",
            },
        ),
        SchemaTestRuntimeSetupError::Evidence => (
            "test.evidence-providers.activation-failed",
            "evidenceProviders",
            "check the Evidence provider bindings and referenced credentials against the candidate before retrying",
        ),
        SchemaTestRuntimeSetupError::ReviewAuthorities => (
            "test.review-authorities.activation-failed",
            "reviewAuthorities",
            "bind every review authority the candidate's Proposal Actions name, and check the referenced credentials, before retrying",
        ),
        SchemaTestRuntimeSetupError::ReviewAuthorityKey(_) => (
            "test.review-authorities.activation-failed",
            "reviewAuthorities",
            "",
        ),
    };
    let message = match (&error, recovery) {
        (SchemaTestRuntimeSetupError::EventDestinations(cause), "") => cause.to_string(),
        (SchemaTestRuntimeSetupError::ReviewAuthorityKey(_), "") => error.to_string(),
        _ => format!("{error}; {recovery}"),
    };
    FailureReport {
        ok: false,
        command: "test",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, &message),
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        )],
    }
}

fn test_lifecycle_failure(error: TestLifecycleError) -> FailureReport {
    let error = match error {
        TestLifecycleError::Candidate { stage, error } => {
            return candidate_package_failure("test", stage, error);
        }
        TestLifecycleError::RuntimeSetup(error) => return schema_test_runtime_setup_failure(error),
        TestLifecycleError::FieldPatternSyntax {
            entity_id,
            field_id,
        } => {
            return FailureReport {
                ok: false,
                command: "test",
                diagnostics: vec![tool_diagnostic(
                    diagnostic(
                        "breg.field.pattern-syntax-invalid",
                        &format!("recordTypes[{entity_id}].fields[{field_id}].pattern"),
                        "the persisted field pattern has invalid PostgreSQL ARE syntax; correct the expression and rerun schema-test",
                    ),
                    DiagnosticArtifact::SchemaTestCandidate,
                    SuggestedAction::CorrectSchemaTestCandidate,
                )],
            };
        }
        TestLifecycleError::JourneyStep { path, message } => {
            return FailureReport {
                ok: false,
                command: "test",
                diagnostics: vec![tool_diagnostic(
                    diagnostic("test.step.failed", &path, &message),
                    DiagnosticArtifact::FixtureJourneys,
                    SuggestedAction::CorrectFixtureJourneys,
                )],
            };
        }
        TestLifecycleError::RuntimeConfig(error) => {
            return runtime_config_failure("test", error);
        }
        TestLifecycleError::DatabaseConnection(cause) => {
            return schema_test_database_connection_failure(cause);
        }
        TestLifecycleError::Rehearsal(error) => return migration_rehearsal_failure(*error),
        // Both values are schema digests, not secrets: naming them lets the
        // author tell a stale review from a candidate that changed since.
        TestLifecycleError::ReviewFingerprint { declared, measured } => {
            return FailureReport {
                ok: false,
                command: "test",
                diagnostics: vec![tool_diagnostic(
                    diagnostic(
                        "migration.review.fingerprint-mismatch",
                        "reviewedMigrations",
                        &format!(
                            "the reviewed target fingerprint {declared} does not match the schema measured on the disposable database, {measured}; measure the exact candidate with test --fingerprint-only, then correct the review evidence before retrying"
                        ),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::CorrectPackageBuild,
                )],
            };
        }
        TestLifecycleError::Credentials { path, message } => {
            return FailureReport {
                ok: false,
                command: "test",
                diagnostics: vec![tool_diagnostic(
                    diagnostic("test.credentials.refused", &path, &message),
                    DiagnosticArtifact::SchemaTestCredentials,
                    SuggestedAction::SupplySchemaTestCredentials,
                )],
            };
        }
        error => error,
    };
    let (code, path, message, artifact, action) = match error {
        TestLifecycleError::RuntimeConfigPath => (
            "test.runtime-config.path-invalid",
            "runtimeConfig",
            "the runtime configuration path must be absolute",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        TestLifecycleError::RuntimeConfig(_) => unreachable!("handled before match"),
        TestLifecycleError::RuntimeSetup(_) => unreachable!("handled before match"),
        TestLifecycleError::JourneyDocument(_) => (
            "test.journeys.refused",
            FIXTURE_JOURNEYS_PATH,
            "the packaged schema-test journey suite was refused",
            DiagnosticArtifact::FixtureJourneys,
            SuggestedAction::CorrectFixtureJourneys,
        ),
        TestLifecycleError::Credentials { .. } => unreachable!("handled before match"),
        TestLifecycleError::CredentialsDocument(_) => (
            "test.credentials.refused",
            "credentials",
            "the schema-test credentials were refused",
            DiagnosticArtifact::SchemaTestCredentials,
            SuggestedAction::SupplySchemaTestCredentials,
        ),
        TestLifecycleError::JourneyStep { .. } => unreachable!("handled before match"),
        TestLifecycleError::Rehearsal(_) => unreachable!("handled before match"),
        TestLifecycleError::Candidate { .. } => unreachable!("handled before match"),
        TestLifecycleError::ReviewFingerprint { .. } => unreachable!("handled before match"),
        TestLifecycleError::FieldPatternSyntax { .. } => unreachable!("handled before match"),
        TestLifecycleError::DatabaseConnection(_) => unreachable!("handled before match"),
        TestLifecycleError::Database => (
            "test.database.unavailable",
            "database",
            "the schema-test database is unavailable; recreate the disposable database before retrying",
            DiagnosticArtifact::SchemaTestDatabase,
            SuggestedAction::RecreateDisposableDatabase,
        ),
        TestLifecycleError::DatabaseSetupRefused(invariant) => {
            return FailureReport {
                ok: false,
                command: "test",
                diagnostics: vec![tool_diagnostic(
                    diagnostic(
                        "test.database.setup-refused",
                        "database",
                        &format!(
                            "the schema-test database setup was refused: {invariant}; correct that prerequisite (see Provision PostgreSQL for the roles, grants, and extensions), then retry; recreate the disposable database if it is no longer clean"
                        ),
                    ),
                    DiagnosticArtifact::SchemaTestDatabase,
                    SuggestedAction::CorrectDatabaseSetup,
                )],
            };
        }
        TestLifecycleError::Execution => (
            "test.execution.refused",
            "execution",
            "the schema-test execution was refused; recreate the disposable database before retrying",
            DiagnosticArtifact::SchemaTestExecution,
            SuggestedAction::RecreateDisposableDatabase,
        ),
        TestLifecycleError::OutputPreflight { ref message } => (
            "test.output.refused",
            "output",
            message.as_str(),
            DiagnosticArtifact::SchemaTestOutput,
            SuggestedAction::ChooseSchemaTestOutput,
        ),
        TestLifecycleError::OutputCommit => (
            "test.output.failed",
            "output",
            "the schema-test receipt could not be published; recreate the disposable database before retrying",
            DiagnosticArtifact::SchemaTestOutput,
            SuggestedAction::RecreateDisposableDatabase,
        ),
        TestLifecycleError::Runtime => (
            "test.runtime.unavailable",
            "runtime",
            "the schema-test runtime is unavailable",
            DiagnosticArtifact::SchemaTestExecution,
            SuggestedAction::PrepareSchemaTestDatabase,
        ),
    };
    FailureReport {
        ok: false,
        command: "test",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn schema_test_database_connection_failure(
    cause: registry_breg::postgres::DatabaseConnectionCause,
) -> FailureReport {
    use registry_breg::postgres::DatabaseConnectionCause;

    let (code, message, action) = match cause {
        DatabaseConnectionCause::Unreachable => (
            "test.database.unreachable",
            "the schema-test database could not be reached; verify its address, network path, and availability",
            SuggestedAction::PrepareSchemaTestDatabase,
        ),
        DatabaseConnectionCause::Capacity => (
            "test.database.capacity-exhausted",
            "the schema-test database connection capacity is exhausted; free connections or increase PostgreSQL connection capacity",
            SuggestedAction::PrepareSchemaTestDatabase,
        ),
        DatabaseConnectionCause::Tls => (
            "test.database.tls-refused",
            "the schema-test database TLS connection was refused; verify the server certificate, name, and database.trustedRootCertificateRef",
            SuggestedAction::PrepareSchemaTestDatabase,
        ),
        DatabaseConnectionCause::Authentication => (
            "test.database.authentication-refused",
            "the schema-test database rejected authentication; verify database.roles.migration and its referenced credential",
            SuggestedAction::PrepareSchemaTestDatabase,
        ),
        DatabaseConnectionCause::DatabaseMissing => (
            "test.database.missing",
            "the schema-test database does not exist; create it or correct the referenced connection configuration",
            SuggestedAction::PrepareSchemaTestDatabase,
        ),
        DatabaseConnectionCause::Timeout => (
            "test.database.timeout",
            "the schema-test database connection timed out; verify availability and the configured pool timeouts",
            SuggestedAction::PrepareSchemaTestDatabase,
        ),
        DatabaseConnectionCause::Configuration => (
            "test.database.configuration-refused",
            "the schema-test database connection configuration was refused; correct the runtime database settings",
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        DatabaseConnectionCause::Secret => (
            "test.database.secret-refused",
            "a schema-test database connection secret could not be resolved; verify database.runtimeUrlRef, database.migrationUrlRef, database.trustedRootCertificateRef, and the enabled secret provider",
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
    };
    FailureReport {
        ok: false,
        command: "test",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, "database", message),
            DiagnosticArtifact::SchemaTestDatabase,
            action,
        )],
    }
}

/// Report a refused successor-migration rehearsal. Every message is built from
/// authored identifiers and PostgreSQL's value-free error fields, never from a
/// server message or detail.
fn migration_rehearsal_failure(error: MigrationRehearsalError) -> FailureReport {
    let (code, path, action) = match &error {
        MigrationRehearsalError::Database => (
            "test.database.unavailable",
            "database".to_owned(),
            SuggestedAction::RecreateDisposableDatabase,
        ),
        MigrationRehearsalError::NotSuccessor | MigrationRehearsalError::ReviewedPlan => (
            "test.candidate.refused",
            "candidate".to_owned(),
            SuggestedAction::CorrectPackageBuild,
        ),
        MigrationRehearsalError::BaselineNotReproducible => (
            "migration.rehearsal.baseline-not-reproducible",
            "baselinePackage".to_owned(),
            SuggestedAction::VerifyPackageIntegrity,
        ),
        MigrationRehearsalError::CompilerStatement { statement_id, .. } => (
            "migration.rehearsal.compiler-statement-failed",
            format!("migrationPlan.statements[{statement_id}]"),
            SuggestedAction::CorrectPackageBuild,
        ),
        MigrationRehearsalError::Assertion {
            migration_id,
            phase,
            assertion_id,
            ..
        }
        | MigrationRehearsalError::AssertionShape {
            migration_id,
            phase,
            assertion_id,
        } => (
            "migration.rehearsal.assertion-failed",
            format!("reviewedMigrations[{migration_id}].{phase}Assertions[{assertion_id}]"),
            SuggestedAction::CorrectPackageBuild,
        ),
        MigrationRehearsalError::Step {
            migration_id,
            step_id,
            ..
        } => (
            "migration.rehearsal.step-failed",
            format!("reviewedMigrations[{migration_id}].steps[{step_id}]"),
            SuggestedAction::CorrectPackageBuild,
        ),
        MigrationRehearsalError::HistoryStep {
            migration_id,
            step_id,
            ..
        } => (
            "migration.rehearsal.history-step-refused",
            format!("reviewedMigrations[{migration_id}].steps[{step_id}]"),
            SuggestedAction::CorrectPackageBuild,
        ),
        MigrationRehearsalError::FinalSchemaMismatch => (
            "migration.rehearsal.schema-mismatch",
            "reviewedMigrations".to_owned(),
            SuggestedAction::CorrectPackageBuild,
        ),
        MigrationRehearsalError::AccessReconciliation => (
            "migration.rehearsal.access-reconciliation-failed",
            "migrationPlan".to_owned(),
            SuggestedAction::CorrectPackageBuild,
        ),
    };
    let artifact = if matches!(error, MigrationRehearsalError::Database) {
        DiagnosticArtifact::SchemaTestDatabase
    } else {
        DiagnosticArtifact::DatabaseMigration
    };
    let message = format!(
        "the successor migration was rehearsed over an empty copy of the verified predecessor schema and refused, so apply would refuse it too: {error}"
    );
    FailureReport {
        ok: false,
        command: "test",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, &path, &message),
            artifact,
            action,
        )],
    }
}

#[cfg(test)]
fn apply_lifecycle_failure(error: ApplyLifecycleError) -> FailureReport {
    lifecycle_failure("apply", error)
}

/// An `apply` or `plan` refusal: a backup binding the shared reader refused
/// keeps the reader's diagnostics, and every other failure is the command's
/// own report.
fn lifecycle_refusal(command: &'static str, error: ApplyLifecycleError) -> Refusal {
    match error {
        ApplyLifecycleError::Apply(
            registry_breg::migration::MigrationError::BackupBindingDocument(report),
        ) => Refusal::Document(DocumentRefusal {
            command,
            subject: "the backup binding",
            report: *report,
        }),
        error => Refusal::Tool(lifecycle_failure(command, error)),
    }
}

/// Maps an apply lifecycle refusal for `apply` or `plan`: a plan runs apply's
/// checks, so it refuses with apply's codes and names the same next command.
fn lifecycle_failure(command: &'static str, error: ApplyLifecycleError) -> FailureReport {
    let error = match error {
        ApplyLifecycleError::RuntimeConfig(error) => {
            return runtime_config_failure(command, error);
        }
        ApplyLifecycleError::CurrentPackage(PackageError::ExpectedDigestMismatch(mismatch)) => {
            return package_pin_failure(
                command,
                "apply.package.refused",
                "package.root",
                &mismatch,
            );
        }
        ApplyLifecycleError::PackageDigestMismatch { expected, found } => {
            return FailureReport {
                ok: false,
                command,
                diagnostics: vec![tool_diagnostic(
                    diagnostic(
                        "apply.package.digest-mismatch",
                        "package",
                        &format!(
                            "--expected-digest is {expected} but the package at --package is {found}; nothing was changed. Run `bregctl plan` on the intended package and pass the digest it reports"
                        ),
                    ),
                    DiagnosticArtifact::VerifiedPackage,
                    SuggestedAction::RerunPlanOnIntendedPackage,
                )],
            };
        }
        ApplyLifecycleError::DatabaseIdMismatch { expected, found } => {
            return FailureReport {
                ok: false,
                command,
                diagnostics: vec![tool_diagnostic(
                    diagnostic(
                        "apply.database.expected-id-mismatch",
                        "identity.databaseId",
                        &format!(
                            "--expected-database-id is {expected} but the runtime configuration's identity.databaseId is {found}; point the operation at the intended runtime configuration or pass its databaseId. Nothing was changed"
                        ),
                    ),
                    DiagnosticArtifact::RuntimeConfiguration,
                    SuggestedAction::CorrectRuntimeConfiguration,
                )],
            };
        }
        ApplyLifecycleError::TargetPackage(error @ PackageError::EngineFeatureUpgradeRequired)
        | ApplyLifecycleError::TargetPackage(error @ PackageError::EntityIdMember)
        | ApplyLifecycleError::TargetPackage(error @ PackageError::PreviousReleaseSources(_))
        | ApplyLifecycleError::TargetPackage(error @ PackageError::PredecessorAuthoredDisplay)
        | ApplyLifecycleError::TargetPackage(error @ PackageError::PredecessorReleaseUnmarked) => {
            return previous_release_package_failure(command, "package", &error);
        }
        ApplyLifecycleError::CurrentPackage(error @ PackageError::EngineFeatureUpgradeRequired)
        | ApplyLifecycleError::CurrentPackage(error @ PackageError::EntityIdMember)
        | ApplyLifecycleError::CurrentPackage(error @ PackageError::PreviousReleaseSources(_))
        | ApplyLifecycleError::CurrentPackage(error @ PackageError::PredecessorUnreadable)
        | ApplyLifecycleError::CurrentPackage(error @ PackageError::PredecessorReleaseUnmarked)
        | ApplyLifecycleError::CurrentPackage(
            error @ PackageError::PredecessorReleaseUnsupported { .. },
        )
        | ApplyLifecycleError::CurrentPackage(
            error @ PackageError::PredecessorBeforeRecordTimers,
        )
        | ApplyLifecycleError::CurrentPackage(error @ PackageError::PredecessorAlphaFormat)
        | ApplyLifecycleError::CurrentPackage(error @ PackageError::RetiredApiVersion) => {
            return previous_release_package_failure(command, "package.root", &error);
        }
        error => error,
    };
    let (code, path, message, artifact, action) = match error {
        ApplyLifecycleError::RuntimeConfigPath => (
            "apply.runtime-config.path-invalid",
            "runtimeConfig",
            "the runtime configuration path must be absolute",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ApplyLifecycleError::RuntimeConfig(_) => unreachable!("handled before match"),
        ApplyLifecycleError::PackageDigestMismatch { .. } => unreachable!("handled before match"),
        ApplyLifecycleError::DatabaseIdMismatch { .. } => unreachable!("handled before match"),
        ApplyLifecycleError::TargetPackagePath => (
            "apply.package.path-invalid",
            "package",
            "the target package path must be absolute",
            DiagnosticArtifact::VerifiedPackage,
            SuggestedAction::VerifyPackagePath,
        ),
        ApplyLifecycleError::TargetPackage(PackageError::DeploymentIdentity) => (
            "apply.package.deployment-identity-refused",
            "package",
            "breg.posture.placeholder-identity: replace canonicalBaseIri, rerun schema-test, and rebuild the production package. For development, start with rstack dev, or declare development with REGISTRY_STACK_POSTURE=development or --posture development. Nothing was changed",
            DiagnosticArtifact::VerifiedPackage,
            SuggestedAction::CorrectPackageBuild,
        ),
        ApplyLifecycleError::TargetPackage(
            PackageError::Derivation | PackageError::GeneratedArtifactsMismatch,
        ) => (
            "apply.package.build-mismatch",
            "package",
            PACKAGE_BUILD_MISMATCH,
            DiagnosticArtifact::VerifiedPackage,
            SuggestedAction::CorrectPackageBuild,
        ),
        ApplyLifecycleError::TargetPackage(PackageError::RetiredApiVersion) => (
            "apply.package.refused",
            "package",
            registry_breg::package::RETIRED_PACKAGE_PATH,
            DiagnosticArtifact::VerifiedPackage,
            SuggestedAction::CorrectPackageBuild,
        ),
        ApplyLifecycleError::TargetPackage(error) => (
            "apply.package.refused",
            "package",
            "the activation package was refused",
            DiagnosticArtifact::VerifiedPackage,
            package_refusal_action(&error),
        ),
        // The configured active package is refused apart from the target, so
        // the operator reads which of the two directories to fix.
        ApplyLifecycleError::CurrentPackage(error) => (
            "apply.package.refused",
            "package.root",
            "the active package at package.root was refused",
            DiagnosticArtifact::VerifiedPackage,
            package_refusal_action(&error),
        ),
        ApplyLifecycleError::Uninitialized => (
            "apply.database.uninitialized",
            "database",
            "the database records no activated registry for this package; run `bregctl apply --initial` to activate the first package. Nothing was changed",
            DiagnosticArtifact::PackageActivation,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        ApplyLifecycleError::EventDestinations(ref reason) => (
            "apply.hook-destinations.refused",
            "destinations.hooks",
            reason.as_str(),
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ApplyLifecycleError::FieldEncryptionConfiguration => (
            "apply.field-encryption.configuration-refused",
            "fieldEncryption.provider",
            "the field-encryption key provider is required and must resolve for this package",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ApplyLifecycleError::DatabaseConfiguration | ApplyLifecycleError::TimeoutConfiguration => (
            "apply.database-configuration.refused",
            "database",
            "the migration database configuration was refused",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        ApplyLifecycleError::BackupArgument => (
            "apply.backup-evidence.refused",
            "backup",
            "the destructive backup evidence argument was refused",
            DiagnosticArtifact::PackageActivation,
            SuggestedAction::CorrectPackageBuild,
        ),
        ApplyLifecycleError::Audit => (
            "apply.audit.unavailable",
            "audit",
            "the activation audit destination could not be opened; check the audit path and its directory permissions",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ApplyLifecycleError::Runtime => (
            "apply.runtime.unavailable",
            "runtime",
            "the package apply runtime is unavailable",
            DiagnosticArtifact::PackageActivation,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        ApplyLifecycleError::Apply(error) => match error {
            registry_breg::migration::MigrationError::IndexInvalid { index, repair } => {
                return source_failure(
                    command,
                    diagnostic(
                        "catalog.index-invalid",
                        "database.indexes",
                        &registry_breg::migration::index_repair_message(&index, &repair),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                );
            }
            registry_breg::migration::MigrationError::PreparedIndexMismatch { index } => {
                return source_failure(
                    command,
                    diagnostic(
                        "migration.prepared-index-mismatch",
                        "database.indexes",
                        &format!(
                            "prepared index `{index}` was built for another definition than this package declares; no active package uses it. As the migration role run `{}`, then rerun `bregctl apply`, which builds it again.",
                            registry_breg::postgres::drop_index_statement(&index)
                        ),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                );
            }
            registry_breg::migration::MigrationError::PreparationInProgress => {
                return source_failure(
                    command,
                    diagnostic(
                        "migration.preparation-in-progress",
                        "database.indexes",
                        "another session is already preparing indexes for this registry. It may be another `bregctl apply`, or a build PostgreSQL is finishing after its client was interrupted; pg_stat_progress_create_index shows it. Rerun `bregctl apply` when it ends",
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                );
            }
            registry_breg::migration::MigrationError::IndexPreparationFailed {
                index,
                failure,
                refuses_duplicates,
            } => {
                return source_failure(
                    command,
                    diagnostic(
                        "migration.index-preparation-failed",
                        "database.indexes",
                        &index_preparation_failure_message(&index, &failure, refuses_duplicates),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                );
            }
            registry_breg::migration::MigrationError::FieldPatternSyntax {
                entity_id,
                field_id,
            } => {
                return source_failure(
                    command,
                    diagnostic(
                        "breg.field.pattern-syntax-invalid",
                        &format!("recordTypes[{entity_id}].fields[{field_id}].pattern"),
                        "PostgreSQL rejected the native pattern syntax. The exact target remains pinned in maintenance; restore the pre-activation backup before correcting the PostgreSQL ARE syntax, schema-testing, and packaging the correction. Do not retry changed package bytes as the pinned target.",
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::ReconcileFailedMigration,
                );
            }
            registry_breg::migration::MigrationError::FieldPatternExistingRows {
                entity_id,
                field_id,
            } => {
                return source_failure(
                    command,
                    diagnostic(
                        "breg.field.pattern-existing-rows-invalid",
                        &format!("recordTypes[{entity_id}].fields[{field_id}].pattern"),
                        "Existing stored values do not satisfy the native pattern. The exact target remains pinned in maintenance; repair the violating values through operator recovery and retry the exact pinned target.",
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::ReconcileFailedMigration,
                );
            }
            registry_breg::migration::MigrationError::FieldRuleViolations(violations) => {
                let message = registry_breg::migration::format_field_rule_violations(&violations);
                let path = violations
                    .first()
                    .map(|v| format!("recordTypes[{}].fields[{}].{}", v.record_type, v.field, v.kind))
                    .unwrap_or_else(|| "recordTypes".to_owned());
                return source_failure(
                    command,
                    diagnostic(
                        registry_breg::migration::FIELD_RULE_VIOLATIONS_CODE,
                        &path,
                        &message,
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::CorrectAuthoringSource,
                );
            }
            registry_breg::migration::MigrationError::HierarchyCycle { entity_id } => {
                return source_failure(
                    command,
                    diagnostic(
                        "migration.hierarchy-cycle",
                        &format!("recordTypes[{entity_id}].hierarchy"),
                        "Existing rows of this hierarchy contain a cycle. Repair the parent links before activating this hierarchy.",
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::ReconcileFailedMigration,
                );
            }
            registry_breg::migration::MigrationError::HierarchyTooDeep { entity_id } => {
                return source_failure(
                    command,
                    diagnostic(
                        "migration.hierarchy-too-deep",
                        &format!("recordTypes[{entity_id}].hierarchy"),
                        "Existing rows of this hierarchy exceed the maximum depth of 12. Shorten the parent chains before activating this hierarchy.",
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::ReconcileFailedMigration,
                );
            }
            registry_breg::migration::MigrationError::MembershipDuplicateLiveRows {
                entity_id,
            } => {
                return source_failure(
                    command,
                    diagnostic(
                        "breg.membership.duplicate-live-rows",
                        &format!("recordTypes[{entity_id}].membership"),
                        "Existing active rows of this membership source repeat a key and principal or have overlapping validity windows, so its live-row uniqueness constraint could not build. The exact target remains pinned in maintenance; end, deactivate, or tombstone the conflicting active rows through operator recovery and retry the exact pinned target.",
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::ReconcileFailedMigration,
                );
            }
            registry_breg::migration::MigrationError::MembershipInvalidValidityWindow {
                entity_id,
            } => {
                return source_failure(
                    command,
                    diagnostic(
                        "breg.membership.invalid-validity-window",
                        &format!("recordTypes[{entity_id}].membership.validity"),
                        "Existing active rows of this membership source have a validity start timestamp at or after its end timestamp, so the validity-order check constraint could not build. The exact target remains pinned in maintenance; repair or tombstone the invalid active rows through operator recovery and retry the exact pinned target.",
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::ReconcileFailedMigration,
                );
            }
            registry_breg::migration::MigrationError::FieldEncryptionLookupCollision {
                entity_id,
                record_ids,
            } => {
                return source_failure(
                    command,
                    diagnostic(
                        "field-encryption.lookup.collision",
                        &format!("recordTypes[{entity_id}]"),
                        &format!(
                            "Existing records normalize onto one unique blind index, so the \
                             field-encryption backfill refused before sealing anything. The exact \
                             target remains pinned in maintenance; repair the colliding values of \
                             the {} named records through operator recovery and retry the exact \
                             pinned target: {}",
                            record_ids.len(),
                            record_ids.join(", ")
                        ),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::ReviewFieldEncryptionBackfill,
                );
            }
            registry_breg::migration::MigrationError::BlindIndexReindexRowLimit {
                entity_id,
                step_id,
                row_count,
                maximum_total_rows,
            } => {
                return source_failure(
                    command,
                    diagnostic(
                        "field-encryption.reindex.row-limit",
                        &format!("recordTypes[{entity_id}]"),
                        &format!(
                            "The blind-index re-index step {step_id} would walk {row_count} rows, \
                             more than its reviewed maxTotalRows of {maximum_total_rows}, so the \
                             apply refused before changing any digest. Reconcile reports the \
                             target revertible; revert it, raise maxTotalRows in a reviewed \
                             package rehearsed against this row count, and apply that package."
                        ),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::ReviewFieldEncryptionBackfill,
                );
            }
            registry_breg::migration::MigrationError::FieldEncryptionRetainedProposalSnapshots {
                entity_id,
                field_id,
            } => {
                return source_failure(
                    command,
                    diagnostic(
                        "field-encryption.history.retained-proposal-snapshot",
                        &format!("recordTypes[{entity_id}].fields[{field_id}].encryption"),
                        "Retained Proposal snapshots still contain plaintext for this field. Choose erase-and-rebaseline history handling, or remove the retained snapshots through the documented operator workflow before retrying the exact pinned target.",
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::ReviewFieldEncryptionBackfill,
                );
            }
            registry_breg::migration::MigrationError::ActivationAuditIncomplete => (
                "apply.audit.incomplete",
                "audit",
                "the package was activated, but the audit destination refused a record the activation owed, so the audit trail is incomplete: do not apply again; check the audit path and its directory permissions, and run `bregctl status` to see the active package",
                DiagnosticArtifact::RuntimeConfiguration,
                SuggestedAction::CorrectRuntimeConfiguration,
            ),
            registry_breg::migration::MigrationError::ActivationRefusalAuditIncomplete => (
                "apply.audit.refusal-incomplete",
                "audit",
                "the activation's request entry was accepted, but its refusal response could not be recorded; no package was activated, and the registry remains ready with no pinned target. Check the audit path and its directory permissions, inspect the incomplete audit trail, then resolve retained local hook work and run `bregctl plan` before retrying apply",
                DiagnosticArtifact::RuntimeConfiguration,
                SuggestedAction::CorrectRuntimeConfiguration,
            ),
            registry_breg::migration::MigrationError::ActivationAuditUnavailable => (
                "apply.audit.unavailable",
                "audit",
                "the audit destination refused the activation's request entry, so the activation did not start: check the audit path and its directory permissions, then run the same `bregctl apply` again. Nothing was changed",
                DiagnosticArtifact::RuntimeConfiguration,
                SuggestedAction::CorrectRuntimeConfiguration,
            ),
            registry_breg::migration::MigrationError::OperatorReference => (
                "apply.operator-reference.refused",
                "operatorReference",
                "--operator-reference must be 1 to 64 ASCII characters (letters, digits, and . _ : / # -), starting with an ASCII letter or digit. Pass an identifier such as OPS-1042 and keep free text in the change or ticket record. The runtime audit profile must be keyed to record its hash. Correct the reference or audit profile and apply again. Nothing was changed",
                DiagnosticArtifact::RuntimeConfiguration,
                SuggestedAction::CorrectRuntimeConfiguration,
            ),
            registry_breg::migration::MigrationError::ActivePackageMismatch => (
                "apply.package.active-mismatch",
                "package.root",
                "package.root names a package the database does not record as its active, ready package: set package.root to the active package directory, which `bregctl status` reports, and apply again; if the database has never been activated, apply it with --initial; if the database is pinned in maintenance, assess it with migration reconcile. Nothing was changed",
                DiagnosticArtifact::PackageActivation,
                SuggestedAction::CorrectRuntimeConfiguration,
            ),
            registry_breg::migration::MigrationError::AlreadyActive => {
                return FailureReport {
                    ok: false,
                    command,
                    diagnostics: vec![tool_diagnostic(
                        diagnostic(
                            "apply.package.already-active",
                            "package",
                            "the database already runs this package with the configured database roles, so there is nothing to apply; run `bregctl status` to see the active package. Nothing was changed",
                        ),
                        DiagnosticArtifact::PackageActivation,
                        SuggestedAction::CorrectPackageBuild,
                    )],
                };
            }
            registry_breg::migration::MigrationError::DatabaseMismatch => (
                "apply.database.identity-mismatch",
                "identity.databaseId",
                "the database records another database id than identity.databaseId: point database.migrationUrlRef at the database identity.databaseId names, or correct identity.databaseId. Nothing was changed",
                DiagnosticArtifact::RuntimeConfiguration,
                SuggestedAction::CorrectRuntimeConfiguration,
            ),
            registry_breg::migration::MigrationError::EmptyPlan => (
                "apply.package.empty-plan",
                "package",
                "the successor package has nothing to apply: its migration plan has no schema statement and no reviewed migration, and it is not an access or disclosure change alone; keep the active package until the registry model changes, then build the successor from that change. Nothing was changed",
                DiagnosticArtifact::VerifiedPackage,
                SuggestedAction::CorrectPackageBuild,
            ),
            registry_breg::migration::MigrationError::PostureMismatch { recorded, .. } => {
                return source_failure(
                    command,
                    diagnostic(
                        registry_breg::migration::POSTURE_MISMATCH_CODE,
                        "database",
                        registry_breg::migration::posture_mismatch_message(recorded),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::PostureRecovery(registry_breg::migration::posture_mismatch_action(recorded)),
                );
            }
            registry_breg::migration::MigrationError::PackageBinding => (
                "apply.package.refused",
                "package",
                "the target package does not follow the active package: it must be this registry's package and its migrationPlan.fromPackageDigest must name the active package digest; build the successor with `bregctl package --baseline-package <active package directory>`. Packages apply forward only: to undo a change, build and apply a successor that reverts it, or restore the pre-activation backup: https://docs.registrystack.org/operate/breg-changes/#roll-back-by-rolling-forward. Nothing was changed",
                DiagnosticArtifact::VerifiedPackage,
                SuggestedAction::VerifyPackageBinding,
            ),
            registry_breg::migration::MigrationError::BackupEvidence
            | registry_breg::migration::MigrationError::BackupBindingDocument(_) => (
                "apply.backup-evidence.refused",
                "backup",
                "the destructive backup evidence was refused",
                DiagnosticArtifact::PackageActivation,
                SuggestedAction::CorrectPackageBuild,
            ),
            registry_breg::migration::MigrationError::HistoryCoverage => (
                "apply.history.coverage-incomplete",
                "history",
                "retained history coverage does not admit a successor package, so maintenance state was not changed: finish a pending field-encryption erase-history run, or run history rebaseline after a history erasure, then apply the same package again; see https://docs.registrystack.org/operate/breg-retention/#restore-snapshot-coverage-after-an-erasure",
                DiagnosticArtifact::HistoryRebaseline,
                SuggestedAction::PrepareHistoryRebaselineRequest,
            ),
            registry_breg::migration::MigrationError::DatabaseUnavailable => (
                "apply.database.unavailable",
                "database",
                "the migration database could not be reached before maintenance began. Nothing was changed. Retry the same apply once the database is reachable and accepts the migration role",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::VerifyMigrationAuthority,
            ),
            registry_breg::migration::MigrationError::MigrationLockHeld => (
                "apply.database.in-progress",
                "database",
                "another session held the exclusive migration lock past the lock timeout before maintenance began, so an apply, an adoption, or a migration reconcile is in progress. Nothing was changed. Retry the same apply once it releases",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::RetryAfterMigrationLockReleases,
            ),
            registry_breg::migration::MigrationError::StatementFailed(failure) => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.migration.statement-failed",
                        "database",
                        &format!(
                            "PostgreSQL refused an apply statement with {failure}. The exact target remains pinned in maintenance: fix the cause the SQLSTATE and the named objects point at and retry the same target, or assess the pinned target with migration reconcile"
                        ),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::ReconcileFailedMigration,
                );
            }
            registry_breg::migration::MigrationError::LockKeyRefused => (
                "apply.package.lock-key-refused",
                "package",
                "the package id derives no migration lock key: the Registry id is missing or outside its bound. Nothing was changed. Correct the project id and rebuild the package with `bregctl package`",
                DiagnosticArtifact::PackageActivation,
                SuggestedAction::CorrectPackageBuild,
            ),
            registry_breg::migration::MigrationError::SchemaFingerprintMismatch {
                declared,
                measured,
            } => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.package.fingerprint-mismatch",
                        "package",
                        &format!(
                            "the package declares schema fingerprint {declared}, but its DDL installs {measured} on this database, as when the package was built by another release. Nothing was changed. Rebuild the package with this release: run `bregctl test`, then `bregctl package`"
                        ),
                    ),
                    DiagnosticArtifact::PackageActivation,
                    SuggestedAction::CorrectPackageBuild,
                );
            }
            registry_breg::migration::MigrationError::SchemaFingerprintMismatchAfterMaintenance {
                declared,
                measured,
            } => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.package.fingerprint-mismatch",
                        "package",
                        &format!(
                            "the pinned package declares schema fingerprint {declared}, but the target catalog measures {measured}. Maintenance remains pinned to the exact target. Reviewed migration checkpoints may already be committed. Inspect the package build and database prerequisites, then assess the exact target with `bregctl migration reconcile`. Keep the original pinned package"
                        ),
                    ),
                    DiagnosticArtifact::PackageActivation,
                    SuggestedAction::ReconcileFailedMigration,
                );
            }
            registry_breg::migration::MigrationError::PackageDdlRefused(failure) => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.package.ddl-refused",
                        "database",
                        &format!(
                            "PostgreSQL refused the package's initial DDL with {failure} when apply rehearsed it before maintenance began. Nothing was changed. Fix the cause the SQLSTATE and the named objects point at in the database setup, or correct the package and rebuild it with `bregctl test`, then `bregctl package`, and run the same command again"
                        ),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                );
            }
            registry_breg::migration::MigrationError::FieldPatternSyntaxRefused {
                entity_id,
                field_id,
            } => {
                return source_failure(
                    command,
                    diagnostic(
                        "breg.field.pattern-syntax-invalid",
                        &format!("recordTypes[{entity_id}].fields[{field_id}].pattern"),
                        "PostgreSQL rejected the native pattern syntax when apply rehearsed the package's initial DDL before maintenance began. Nothing was changed. Correct the PostgreSQL ARE syntax, then run `bregctl test` and `bregctl package` and apply the rebuilt package",
                    ),
                    DiagnosticArtifact::PackageActivation,
                    SuggestedAction::CorrectPackageBuild,
                );
            }
            registry_breg::migration::MigrationError::MigrationRoleRefused(reason) => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.database.migration-role-refused",
                        "database.roles.migration",
                        &format!(
                            "{reason}: the connection must use database.roles.migration, which must own the registry schemas and hold no superuser, CREATEDB, CREATEROLE, or BYPASSRLS authority. Nothing was changed. Correct the role, then run the same command again"
                        ),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                );
            }
            registry_breg::migration::MigrationError::DatabaseConfigurationRefused(reason) => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.database-configuration.refused",
                        "database",
                        &format!(
                            "the migration database configuration was refused: {reason}. Nothing was changed"
                        ),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                );
            }
            registry_breg::migration::MigrationError::PrerequisiteMissing(reason) => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.database.prerequisite-missing",
                        "database",
                        &format!(
                            "{reason}: an administrator installs the prerequisites this package requires in the target database. Nothing was changed. Run the same command again once they are in place"
                        ),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                );
            }
            registry_breg::migration::MigrationError::CatalogRefused(reason) => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.database.catalog-refused",
                        "database",
                        &format!(
                            "the database catalog does not admit this activation: {reason}. Nothing was changed by this command"
                        ),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                );
            }
            registry_breg::migration::MigrationError::ApplyFailed => (
                "apply.migration.failed",
                "database",
                "the Registry package apply failed and requires exact-target reconciliation",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::ReconcileFailedMigration,
            ),
            registry_breg::migration::MigrationError::RetainedLocalHooks(retained) => {
                let qualifier = if retained.truncated { "at least " } else { "" };
                return source_failure(
                    command,
                    diagnostic(
                        "apply.hooks.local-retained",
                        "hooks",
                        &format!(
                            "{qualifier}{} retained local hook deliveries prevent activation, because this package changes or removes the program they were captured for, or what that program's principal may do; compiled delivery ids: {}. Nothing was changed: the registry remains ready with no pinned target. Run `bregctl hook drain` with the active package's runtime configuration, then inspect retained blockers with `hook list` and explicitly replay or discard eligible work",
                            retained.retained_deliveries,
                            retained.compiled_delivery_ids.join(", "),
                        ),
                    ),
                    DiagnosticArtifact::PackageActivation,
                    SuggestedAction::DrainLocalHooks,
                );
            }
            registry_breg::migration::MigrationError::RetainedHookBindings(retained) => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.hooks.retained-bindings",
                        "destinations.hooks",
                        &format!(
                            "{} retained hook deliveries wait for a destination this package and runtime file change or remove: {}. Nothing was changed: the registry remains ready with no pinned target. Restore each entry until its deliveries drain (only deliveryCeilings may differ), or settle them with `bregctl hook replay` or `bregctl hook discard` and the active runtime file, then run plan or apply again",
                            retained.retained_deliveries,
                            retained.logical_destination_ids.join(", "),
                        ),
                    ),
                    DiagnosticArtifact::PackageActivation,
                    SuggestedAction::CorrectRuntimeConfiguration,
                );
            }
            registry_breg::migration::MigrationError::ConflictingImportRuns => (
                "apply.ingestion-runs.conflict",
                "ingestionRun",
                "multiple non-terminal ingestion runs share one import authority. Nothing was changed: the registry remains ready with no pinned target. Use `bregctl data runs list --record-route <API_ROUTE>` as each run creator, cancel the duplicate with `bregctl data runs cancel --record-route <API_ROUTE>`, then run plan or apply again",
                DiagnosticArtifact::DataOperation,
                SuggestedAction::CorrectDataBinding,
            ),
            error @ registry_breg::migration::MigrationError::ReviewInitiatorUpgrade => {
                return source_failure(
                    command,
                    diagnostic("apply.review.initiator-upgrade", "database", &error.to_string()),
                    DiagnosticArtifact::PackageActivation,
                    SuggestedAction::RestoreActiveProposalRecovery,
                );
            }
            registry_breg::migration::MigrationError::ActiveProposalRecoveryUnavailable(
                stranded,
            ) => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.proposals.recovery-required",
                        "proposal",
                        &stranded_proposals_message(&stranded),
                    ),
                    DiagnosticArtifact::PackageActivation,
                    SuggestedAction::RestoreActiveProposalRecovery,
                );
            }
            registry_breg::migration::MigrationError::BlockedProposalEventDestinationUnavailable(
                actions,
            ) => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.proposals.event-destination-required",
                        "destinations.hooks",
                        &blocked_event_destinations_message(&actions),
                    ),
                    DiagnosticArtifact::RuntimeConfiguration,
                    SuggestedAction::CorrectRuntimeConfiguration,
                );
            }
            registry_breg::migration::MigrationError::UnrecognizedDatabase => (
                "apply.database.unrecognized",
                "database",
                UNRECOGNIZED_DATABASE_RECOVERY,
                DiagnosticArtifact::PackageActivation,
                SuggestedAction::CorrectRuntimeConfiguration,
            ),
            registry_breg::migration::MigrationError::Pre1_0Schema => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.database.pre-1-0-schema",
                        "database",
                        &format!("{PRE_1_0_SCHEMA_RECOVERY}. Nothing was changed"),
                    ),
                    DiagnosticArtifact::PackageActivation,
                    SuggestedAction::CorrectRuntimeConfiguration,
                );
            }
            registry_breg::migration::MigrationError::RuntimeWriteAuthority(finding) => {
                return source_failure(
                    command,
                    diagnostic(
                        "apply.runtime-role.can-write",
                        "database.roles.runtime",
                        &format!("{finding}. Nothing was changed"),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::VerifyMigrationAuthority,
                );
            }
            registry_breg::migration::MigrationError::ResumeRolesDiffer { .. } => {
                return source_failure(
                    "apply",
                    diagnostic(
                        "apply.resume.roles-differ",
                        "database.roles",
                        &format!("{error}. Nothing was changed"),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::CorrectRuntimeConfiguration,
                );
            }
            registry_breg::migration::MigrationError::SuccessorRolesDiffer { .. } => {
                return source_failure(
                    "apply",
                    diagnostic(
                        "apply.successor.roles-differ",
                        "database.roles",
                        &format!("{error}. Nothing was changed"),
                    ),
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::CorrectRuntimeConfiguration,
                );
            }
        },
    };
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn package_failure(
    code: &str,
    path: &str,
    message: &str,
    artifact: DiagnosticArtifact,
    action: SuggestedAction,
) -> FailureReport {
    FailureReport {
        ok: false,
        command: "package",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn candidate_package_error(command: &'static str, error: PackageError) -> FailureReport {
    if command == "package" {
        return package_lifecycle_failure(PackageLifecycleError::Package(error));
    }
    candidate_package_failure(command, "prepare", error)
}

fn candidate_package_failure(
    command: &'static str,
    stage: &'static str,
    error: PackageError,
) -> FailureReport {
    // PackageError's Display and Debug contain only bounded package identities
    // and value-free failure classes, never source values, SQL, or credentials.
    let message = format!(
        "the schema-test package candidate was refused during {stage}: {error:?} ({error})"
    );
    candidate_failure(
        command,
        "test.candidate.refused",
        "candidate",
        &message,
        DiagnosticArtifact::SchemaTestCandidate,
        match error {
            PackageError::UnsafePath => SuggestedAction::VerifyPackagePath,
            PackageError::Permissions => SuggestedAction::VerifyPackagePermissions,
            PackageError::Binding => SuggestedAction::VerifyPackageBinding,
            _ => SuggestedAction::CorrectSchemaTestCandidate,
        },
    )
}

fn candidate_failure(
    command: &'static str,
    code: &str,
    path: &str,
    message: &str,
    artifact: DiagnosticArtifact,
    action: SuggestedAction,
) -> FailureReport {
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn candidate_artifact(command: &'static str) -> DiagnosticArtifact {
    if command == "test" {
        DiagnosticArtifact::SchemaTestCandidate
    } else {
        DiagnosticArtifact::PackageBuild
    }
}

fn verify(
    posture: DeclaredPosture,
    args: &VerifyArgs,
) -> Result<VerifySuccessReport, FailureReport> {
    let (inspected, posture_diagnostics) =
        inspect_runtime_package(posture, &args.runtime_config)
            .map_err(|error| inspection_failure("verify", "verify", error))?;
    let registry = inspected.registry();
    Ok(VerifySuccessReport {
        findings: runtime_posture_findings(posture_diagnostics),
        ok: true,
        command: "verify",
        assurance: BaselineAssurance::RuntimeBound,
        package_digest: inspected.package_digest().to_owned(),
        registry: VerifiedRegistryReport {
            id: registry.registry_id().to_owned(),
            version: registry.version().to_owned(),
            revision: registry.revision().to_owned(),
        },
        inventory: VerifiedInventoryReport {
            modules: registry.module_closure().len(),
            entities: registry.entities().len(),
            routes: registry.routes().routes.len(),
            access_entries: registry.access().entries.len(),
            queries: registry.queries().operations.len(),
            event_deliveries: registry.event_deliveries().deliveries.len(),
            ddl_statements: registry.ddl().statements.len(),
            generated_artifacts: registry.artifacts().entries().len(),
        },
    })
}

fn migration_explain(
    posture: DeclaredPosture,
    args: &MigrationExplainArgs,
) -> Result<MigrationExplainSuccessReport, FailureReport> {
    let (inspected, posture_diagnostics) =
        inspect_runtime_package(posture, &args.runtime_config)
            .map_err(|error| inspection_failure("migration explain", "migration.explain", error))?;
    Ok(MigrationExplainSuccessReport {
        findings: runtime_posture_findings(posture_diagnostics),
        ok: true,
        command: "migration explain",
        assurance: BaselineAssurance::RuntimeBound,
        package_digest: inspected.package_digest().to_owned(),
        plan: inspected.migration_summary().clone(),
    })
}

fn migration_draft(
    posture: DeclaredPosture,
    args: &MigrationDraftArgs,
) -> Result<MigrationDraftSuccessReport, Refusal> {
    let drafted = migration_draft::run(
        posture,
        &migration_draft::DraftRequest {
            project: &args.project,
            baseline_package: &args.baseline_package,
            runtime_config: &args.runtime_config,
            output: &args.output,
            module: args.module.as_deref(),
            id: &args.id,
        },
    )?;
    Ok(MigrationDraftSuccessReport {
        ok: true,
        command: migration_draft::COMMAND,
        directory: drafted.directory,
        change_class: registry_breg::package::CompiledRegistryChangeClass::AccessOrDisclosureChange,
        covers: drafted.covers,
        open_work_to_choose: drafted.open_work_to_choose,
        diagnostics: drafted.warnings,
        plan_digest: drafted.plan_digest,
        prior_package_digest: drafted.prior_package_digest,
        final_schema_fingerprint: drafted.final_schema_fingerprint,
        postgres_major: drafted.postgres_major,
    })
}

fn migration_reconcile(
    posture: DeclaredPosture,
    args: &MigrationReconcileArgs,
) -> Result<MigrationReconcileSuccessReport, FailureReport> {
    let outcome = reconcile_lifecycle::run(
        posture,
        ReconcileLifecycleRequest {
            runtime_config: &args.runtime_config,
            package: &args.package,
            operator_reference: &args.operator_reference,
            execute: args.apply,
        },
    )
    .map_err(reconcile_lifecycle_failure)?;
    migration_reconcile_report(outcome)
}

fn migration_reconcile_report(
    outcome: ReconcileLifecycleOutcome,
) -> Result<MigrationReconcileSuccessReport, FailureReport> {
    // Early binding refusals can carry an unresolvable assessment on either
    // request mode. Report every such outcome as a refusal with its fixed,
    // value-free catalog and plan diagnostics.
    if outcome.outcome == ReconcileOutcome::Unresolvable.as_str() {
        return Err(unresolvable_reconcile_failure(
            outcome.unresolvable_reason,
            outcome.target_catalog_finding,
            outcome.active_catalog_finding,
        ));
    }
    Ok(MigrationReconcileSuccessReport {
        ok: true,
        command: "migration reconcile",
        assurance: BaselineAssurance::RuntimeBound,
        outcome,
    })
}

fn unresolvable_reconcile_failure(
    reason: Option<&'static str>,
    target_catalog_finding: Option<&'static str>,
    active_catalog_finding: Option<&'static str>,
) -> FailureReport {
    let (action, recovery) = match reason {
        Some(UNRESOLVABLE_STEPS_COMMITTED | UNRESOLVABLE_TARGET_FIELD_KEY_BOUND) => (
            SuggestedAction::RetryPinnedApply,
            "Fix the cause and retry the exact pinned `bregctl apply`. Restore the pre-activation backup only if you cannot safely continue.",
        ),
        _ => (
            SuggestedAction::ReconcileFailedMigration,
            "Inspect the cause and reconcile the exact pinned target.",
        ),
    };
    let reason =
        reason.unwrap_or("neither completing nor abandoning the pinned target is provably safe");
    source_failure(
        "migration reconcile",
        diagnostic(
            "migration.reconcile.outcome.unresolvable",
            "database",
            &format!(
                "Reconciliation refused because {reason}. The target catalog finding is {}. The active catalog finding is {}. {recovery}",
                optional(target_catalog_finding),
                optional(active_catalog_finding),
            ),
        ),
        DiagnosticArtifact::DatabaseMigration,
        action,
    )
}

fn reconcile_lifecycle_failure(error: ReconcileLifecycleError) -> FailureReport {
    let error = match error {
        ReconcileLifecycleError::RuntimeConfig(error) => {
            return runtime_config_failure("migration reconcile", error);
        }
        ReconcileLifecycleError::ActiveRegistry(error) => {
            return active_registry_failure("migration reconcile", "migration.reconcile", error);
        }
        ReconcileLifecycleError::ActivePackage(PackageError::ExpectedDigestMismatch(mismatch)) => {
            return package_pin_failure(
                "migration reconcile",
                "migration.reconcile.package.refused",
                "package",
                &mismatch,
            );
        }
        error => error,
    };
    const REFUSED: &str = "the reconciled activation package was refused";
    let package_message = match &error {
        ReconcileLifecycleError::ActivePackage(error) => package_refusal_message(error, REFUSED),
        _ => REFUSED.into(),
    };
    let (code, path, message, artifact, action) = match error {
        ReconcileLifecycleError::RuntimeConfigPath => (
            "migration.reconcile.runtime-config.path-invalid",
            "runtimeConfig",
            "the runtime configuration path must be absolute",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ReconcileLifecycleError::RuntimeConfig(_) => unreachable!("handled before match"),
        ReconcileLifecycleError::ActiveRegistry(_) => unreachable!("handled before match"),
        ReconcileLifecycleError::TargetPackagePath => (
            "migration.reconcile.package.path-invalid",
            "package",
            "the pinned target package path must be absolute",
            DiagnosticArtifact::VerifiedPackage,
            SuggestedAction::VerifyPackagePath,
        ),
        ReconcileLifecycleError::OperatorReference => (
            "migration.reconcile.operator-reference.refused",
            "operatorReference",
            OPERATOR_REFERENCE_GRAMMAR_MESSAGE,
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ),
        ReconcileLifecycleError::ActivePackage(error)
        | ReconcileLifecycleError::TargetPackage(error) => {
            let action = match error {
                PackageError::UnsafePath => SuggestedAction::VerifyPackagePath,
                PackageError::Permissions => SuggestedAction::VerifyPackagePermissions,
                PackageError::Binding => SuggestedAction::VerifyPackageBinding,
                _ => SuggestedAction::VerifyPackageIntegrity,
            };
            (
                "migration.reconcile.package.refused",
                "package",
                package_message.as_ref(),
                DiagnosticArtifact::VerifiedPackage,
                action,
            )
        }
        ReconcileLifecycleError::DatabaseConfiguration
        | ReconcileLifecycleError::TimeoutConfiguration => (
            "migration.reconcile.database-configuration.refused",
            "database",
            "the migration database configuration was refused",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        ReconcileLifecycleError::EventDestinations(ref reason) => (
            "migration.reconcile.hook-destinations.refused",
            "destinations.hooks",
            reason.as_str(),
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ReconcileLifecycleError::Audit => (
            "migration.reconcile.audit.unavailable",
            "audit",
            "the migration reconciliation audit destination could not be opened; check the audit path and its directory permissions",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ReconcileLifecycleError::Runtime => (
            "migration.reconcile.runtime.unavailable",
            "runtime",
            "the migration reconciliation runtime is unavailable",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        ReconcileLifecycleError::Reconcile(error) => match error {
            ReconcileError::InvalidInput => (
                "migration.reconcile.request.refused",
                "runtimeConfig",
                "the reconciliation requires a keyed audit profile and a bound active package",
                DiagnosticArtifact::RuntimeConfiguration,
                SuggestedAction::CorrectRuntimeConfiguration,
            ),
            ReconcileError::MigrationAuthority => (
                "migration.reconcile.migration-authority.refused",
                "database",
                "migration reconciliation requires the configured migration authority",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::VerifyMigrationAuthority,
            ),
            ReconcileError::IndexInvalid { index, repair } => {
                return FailureReport {
                    ok: false,
                    command: "migration reconcile",
                    diagnostics: vec![tool_diagnostic(
                        diagnostic(
                            "migration.reconcile.index-invalid",
                            "database.indexes",
                            &registry_breg::migration::index_repair_message(&index, &repair),
                        ),
                        DiagnosticArtifact::DatabaseMigration,
                        SuggestedAction::VerifyMigrationAuthority,
                    )],
                };
            }
            ReconcileError::PackageBinding => (
                "migration.reconcile.package.refused",
                "package",
                "the presented package is not a verified successor of the active package",
                DiagnosticArtifact::VerifiedPackage,
                SuggestedAction::VerifyPackageBinding,
            ),
            ReconcileError::NotExecutable(outcome) => match outcome {
                ReconcileOutcome::Ready => (
                    "migration.reconcile.outcome.ready",
                    "database",
                    "no failed activation is pinned, so there is no transition to execute",
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::CorrectCommandUsage,
                ),
                ReconcileOutcome::InProgress => (
                    "migration.reconcile.outcome.in-progress",
                    "database",
                    "another session holds the exclusive migration lock; reconcile once it releases",
                    DiagnosticArtifact::DatabaseMigration,
                    SuggestedAction::ReconcileFailedMigration,
                ),
                // Completable and Revertible are the outcomes an execution
                // performs, so a refusal only ever names an unresolved one.
                ReconcileOutcome::Unresolvable
                | ReconcileOutcome::Completable
                | ReconcileOutcome::Revertible => {
                    return unresolvable_reconcile_failure(None, None, None);
                }
            },
            ReconcileError::Unresolvable {
                reason,
                target_catalog_finding,
                active_catalog_finding,
            } => {
                return unresolvable_reconcile_failure(
                    Some(reason),
                    target_catalog_finding,
                    active_catalog_finding,
                );
            }
            ReconcileError::PostureMismatch { recorded, .. } => (
                registry_breg::migration::POSTURE_MISMATCH_CODE,
                "/database",
                registry_breg::migration::posture_mismatch_message(recorded),
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::PostureRecovery(registry_breg::migration::posture_mismatch_action(recorded)),
            ),
            ReconcileError::Unavailable => (
                "migration.reconcile.unavailable",
                "database",
                "the Registry migration state is unavailable",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::VerifyMigrationAuthority,
            ),
        },
    };
    FailureReport {
        ok: false,
        command: "migration reconcile",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn inspection_failure(
    command: &'static str,
    prefix: &'static str,
    error: RuntimePackageInspectionError,
) -> FailureReport {
    let error = match error {
        RuntimePackageInspectionError::RuntimeConfig(error) => {
            return runtime_config_failure(command, error);
        }
        RuntimePackageInspectionError::SharedPackage(message) => {
            return FailureReport {
                ok: false,
                command,
                diagnostics: vec![tool_diagnostic(
                    diagnostic(
                        &format!("{prefix}.package.integrity-refused"),
                        "package",
                        &message,
                    ),
                    DiagnosticArtifact::VerifiedPackage,
                    SuggestedAction::VerifyPackageIntegrity,
                )],
            };
        }
        other => other,
    };
    let (code, path, message, artifact, action) = match error {
        RuntimePackageInspectionError::RuntimeConfigPath => (
            format!("{prefix}.runtime-config.path-invalid"),
            "runtimeConfig",
            "the runtime configuration path must be absolute".into(),
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        RuntimePackageInspectionError::RuntimeConfig(_) => unreachable!("handled before match"),
        RuntimePackageInspectionError::SharedPackage(_) => unreachable!("handled before match"),
        RuntimePackageInspectionError::Package(error) => {
            let (suffix, action) = package_refusal(&error);
            (
                format!("{prefix}.package.{suffix}"),
                "package",
                package_refusal_message(&error, "the configured package was refused"),
                DiagnosticArtifact::VerifiedPackage,
                action,
            )
        }
    };
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic(&code, path, &message),
            artifact,
            action,
        )],
    }
}

const PACKAGE_BUILD_MISMATCH: &str = "the package cannot be reproduced by this compiler: a different compiler build or changed packaged content can cause this mismatch. Nothing was changed. Verify the reviewed sources, then rebuild with matching bregctl and breg executables: run `bregctl test`, then `bregctl package`; keep the exact pinned package for any activation already in maintenance";

fn package_refusal_message(
    error: &PackageError,
    fallback: &'static str,
) -> std::borrow::Cow<'static, str> {
    match error {
        PackageError::Derivation | PackageError::GeneratedArtifactsMismatch => {
            PACKAGE_BUILD_MISMATCH.into()
        }
        PackageError::EngineFeatureUpgradeRequired
        | PackageError::EntityIdMember
        | PackageError::PredecessorUnreadable
        | PackageError::PredecessorReleaseUnmarked
        | PackageError::PredecessorReleaseUnsupported { .. }
        | PackageError::PredecessorBeforeRecordTimers
        | PackageError::PredecessorAlphaFormat
        | PackageError::RetiredApiVersion
        | PackageError::PreviousReleaseSources(_)
        | PackageError::PredecessorAuthoredDisplay => error.to_string().into(),
        _ => fallback.into(),
    }
}

/// Surface the retained package reader's recovery guidance in apply and plan.
fn previous_release_package_failure(
    command: &'static str,
    path: &str,
    error: &PackageError,
) -> FailureReport {
    let (suffix, action) = package_refusal(error);
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic(
                &format!("apply.package.{suffix}"),
                path,
                &format!("{error}. Nothing was changed"),
            ),
            DiagnosticArtifact::VerifiedPackage,
            action,
        )],
    }
}

/// The diagnostic code suffix and next action for a refused package, shared
/// by every command that reads one.
fn package_refusal(error: &PackageError) -> (&'static str, SuggestedAction) {
    match error {
        PackageError::UnsafePath => ("path-refused", SuggestedAction::VerifyPackagePath),
        PackageError::Permissions => (
            "permissions-refused",
            SuggestedAction::VerifyPackagePermissions,
        ),
        PackageError::Binding => ("binding-refused", SuggestedAction::VerifyPackageBinding),
        PackageError::DeploymentIdentity => (
            "deployment-identity-refused",
            SuggestedAction::CorrectPackageBuild,
        ),
        PackageError::Envelope
        | PackageError::ExpectedDigestMismatch(_)
        | PackageError::Closure
        | PackageError::Integrity
        | PackageError::CanonicalJson
        | PackageError::MigrationPlan
        | PackageError::ReviewedMigration(_) => {
            ("integrity-refused", SuggestedAction::VerifyPackageIntegrity)
        }
        PackageError::Bounds | PackageError::Read => {
            ("package-refused", SuggestedAction::VerifyPackageIntegrity)
        }
        PackageError::Derivation | PackageError::GeneratedArtifactsMismatch => {
            ("build-mismatch", SuggestedAction::CorrectPackageBuild)
        }
        PackageError::EntityIdMember => ("entity-id-refused", SuggestedAction::CorrectPackageBuild),
        PackageError::PreviousReleaseSources(_) => (
            "predecessor-sources-refused",
            SuggestedAction::CorrectPackageBuild,
        ),
        PackageError::PredecessorAuthoredDisplay => (
            "predecessor-successor-required",
            SuggestedAction::CorrectPackageBuild,
        ),
        PackageError::PredecessorUnreadable
        | PackageError::PredecessorReleaseUnmarked
        | PackageError::PredecessorReleaseUnsupported { .. }
        | PackageError::PredecessorAlphaFormat => (
            "predecessor-unreadable",
            SuggestedAction::VerifyPackageIntegrity,
        ),
        PackageError::EngineFeatureUpgradeRequired
        | PackageError::PredecessorBeforeRecordTimers => (
            "engine-upgrade-required",
            SuggestedAction::CorrectPackageBuild,
        ),
        PackageError::RetiredApiVersion => {
            ("retired-api-version", SuggestedAction::CorrectPackageBuild)
        }
    }
}

fn package_refusal_action(error: &PackageError) -> SuggestedAction {
    package_refusal(error).1
}

/// The configured active package does not match the runtime file's
/// `package.expectedDigest` pin. The refusal keeps the command's own package
/// code and path and names both digests, which are package identities and not
/// secrets.
fn package_pin_failure(
    command: &'static str,
    code: &str,
    path: &str,
    mismatch: &PackageDigestMismatch,
) -> FailureReport {
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, &mismatch.to_string()),
            DiagnosticArtifact::VerifiedPackage,
            SuggestedAction::VerifyPackageIntegrity,
        )],
    }
}

fn posture_mismatch_failure(command: &'static str, recorded: Posture) -> FailureReport {
    source_failure(
        command,
        diagnostic(
            registry_breg::migration::POSTURE_MISMATCH_CODE,
            "/database",
            registry_breg::migration::posture_mismatch_message(recorded),
        ),
        DiagnosticArtifact::DatabaseMigration,
        SuggestedAction::PostureRecovery(registry_breg::migration::posture_mismatch_action(
            recorded,
        )),
    )
}

/// A lifecycle that could not bind the configured active package to the
/// identity the database records. Each refusal names the next command.
fn active_registry_failure(
    command: &'static str,
    prefix: &str,
    error: ActiveRegistryError,
) -> FailureReport {
    let (suffix, path, message, artifact, action) = match error {
        ActiveRegistryError::PostureMismatch(recorded) => {
            return posture_mismatch_failure(command, recorded);
        }
        ActiveRegistryError::Unavailable => (
            "unavailable",
            "database",
            "the database could not be read to find its active registry; check that database.migrationUrlRef reaches PostgreSQL as the migration role, then rerun the command",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        ActiveRegistryError::InProgress => (
            "in-progress",
            "database",
            "another session holds the exclusive migration lock, so an apply, an adoption, or a migration reconcile is in progress; rerun the command once it releases",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::RetryAfterMigrationLockReleases,
        ),
        ActiveRegistryError::Uninitialized => (
            "uninitialized",
            "database",
            "the database records no activated registry for this package; run `bregctl apply --initial` first",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
        ),
        ActiveRegistryError::Unrecognized => (
            "unrecognized",
            "database",
            UNRECOGNIZED_DATABASE_RECOVERY,
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ActiveRegistryError::Pre1_0Schema => (
            "pre-1-0-schema",
            "database",
            PRE_1_0_SCHEMA_RECOVERY,
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ActiveRegistryError::DatabaseMismatch => (
            "database-mismatch",
            "identity.databaseId",
            "the database records another database id than identity.databaseId; point database.migrationUrlRef at the database identity.databaseId names, or correct identity.databaseId",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
        ActiveRegistryError::PackageMismatch => (
            "package-mismatch",
            "package.root",
            "package.root names a package the database does not run; set package.root to the active package directory, which `bregctl status` reports",
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        ),
    };
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(
            diagnostic(&format!("{prefix}.active-registry.{suffix}"), path, message),
            artifact,
            action,
        )],
    }
}

/// A `--baseline-package` directory that `test` or `package` refused.
fn baseline_package_failure(command: &'static str, error: PackageError) -> FailureReport {
    let (suffix, action) = package_refusal(&error);
    candidate_failure(
        command,
        &format!("package.baseline.{suffix}"),
        "baselinePackage",
        &package_refusal_message(
            &error,
            "the baseline package was refused; name the chain tip package directory with --baseline-package as an absolute path",
        ),
        DiagnosticArtifact::BaselinePackage,
        action,
    )
}

fn runtime_config_diff_failure(error: RuntimeConfigError) -> FailureReport {
    runtime_config_failure("diff", error)
}

/// The runtime configuration refusal as command diagnostics: every
/// diagnostic the shared reader reported, or the one rule the runtime
/// decides itself, with its `breg.runtime.*` or reader code and pointer
/// unchanged and its fix after the message.
fn runtime_config_diagnostics(error: &RuntimeConfigError) -> Vec<Diagnostic> {
    error
        .diagnostics(None)
        .into_iter()
        .map(|reader| {
            let message = if matches!(error, RuntimeConfigError::InvalidDeliveryKey { .. }) {
                format!("{} {}", reader.message, reader.suggested_action)
            } else {
                format!("{}; next: {}", reader.message, reader.suggested_action)
            };
            diagnostic(&reader.code, &reader.path, &message)
        })
        .collect()
}

fn runtime_posture_findings(
    diagnostics: Vec<registry_platform_yaml::Diagnostic>,
) -> Vec<ToolDiagnostic> {
    diagnostics
        .into_iter()
        .map(|diagnostic| {
            let action = SuggestedAction::RuntimeRecovery(diagnostic.suggested_action.clone());
            positioned_tool_diagnostic(diagnostic, DiagnosticArtifact::RuntimeConfiguration, action)
        })
        .collect()
}

fn write_runtime_findings(
    diagnostics: &[ToolDiagnostic],
    stdout: &mut dyn Write,
) -> io::Result<()> {
    let mut lines = report::Lines::new();
    lines.findings(&report_findings(diagnostics));
    stdout.write_all(lines.finish().as_bytes())
}

fn is_posture_refusal(error: &RuntimeConfigError) -> bool {
    matches!(error, RuntimeConfigError::Reader(refusal) if refusal
        .diagnostics()
        .iter()
        .any(|item| item.code.contains(".posture.")))
}

fn runtime_config_failure(command: &'static str, error: RuntimeConfigError) -> FailureReport {
    let diagnostics = error.diagnostics(None);
    let findings = if diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code.contains(".posture."))
    {
        runtime_posture_findings(diagnostics)
    } else {
        runtime_config_diagnostics(&error)
            .into_iter()
            .map(|diagnostic| {
                tool_diagnostic(
                    diagnostic,
                    DiagnosticArtifact::RuntimeConfiguration,
                    SuggestedAction::CorrectRuntimeConfiguration,
                )
            })
            .collect()
    };
    FailureReport {
        ok: false,
        command,
        diagnostics: findings,
    }
}

fn package_diff_failure(error: PackageError) -> FailureReport {
    let (suffix, action) = package_refusal(&error);
    diff_failure_with_action(
        &format!("diff.baseline.{suffix}"),
        "baseline",
        &package_refusal_message(&error, "the baseline package was refused"),
        DiagnosticArtifact::BaselinePackage,
        action,
    )
}

fn diff_failure(code: &str, path: &str, message: &str) -> FailureReport {
    diff_failure_with_action(
        code,
        path,
        message,
        DiagnosticArtifact::RuntimeConfiguration,
        SuggestedAction::CorrectRuntimeConfiguration,
    )
}

fn diff_failure_with_action(
    code: &str,
    path: &str,
    message: &str,
    artifact: DiagnosticArtifact,
    action: SuggestedAction,
) -> FailureReport {
    FailureReport {
        ok: false,
        command: "diff",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, path, message),
            artifact,
            action,
        )],
    }
}

fn unsupported_diff_findings(diff: &CompiledRegistryDiff) -> Vec<Diagnostic> {
    diff.changes
        .iter()
        .filter(|change| change.classification == DiffClassification::Unsupported)
        .map(|change| Diagnostic {
            severity: DiagnosticSeverity::Finding,
            code: "diff.classification.unsupported".to_owned(),
            path: diff_change_path(&change.change),
            message: "the compiled change cannot be classified more precisely".to_owned(),
            related: Vec::new(),
        })
        .collect()
}

const REMOVED_VALUES_RETAINED_CODE: &str = "diff.history.removed-values-retained";

/// Removing a field or an entity drops its live column or table, but every
/// revision snapshot recorded before the change still holds the values in the
/// retained history. Each removal says so, so an operator does not mistake a
/// package change for erasure.
fn removed_value_findings(diff: &CompiledRegistryDiff) -> Vec<Diagnostic> {
    diff.changes
        .iter()
        .filter(|change| {
            matches!(
                change.change.code,
                registry_breg::package::CompiledRegistryChangeCode::FieldRemoved
                    | registry_breg::package::CompiledRegistryChangeCode::EntityRemoved
            )
        })
        .map(|change| Diagnostic {
            severity: DiagnosticSeverity::Finding,
            code: REMOVED_VALUES_RETAINED_CODE.to_owned(),
            path: diff_change_path(&change.change),
            message: "removing this from the package is not erasure. Earlier revision snapshots \
                      retain the values. `bregctl history erase --apply` permanently removes whole \
                      revisions of one record at a time. Without `--apply`, the command only \
                      previews the erasure"
                .to_owned(),
            related: Vec::new(),
        })
        .collect()
}

/// List the selected changes as `code at target`, with the sentence a code
/// carries beyond its name, so a refusal names what an adopter has to act on.
fn rendered_changes(
    changes: &[registry_breg::package::CompiledRegistryChange],
    selected: impl Fn(&registry_breg::package::CompiledRegistryChange) -> bool,
) -> String {
    let mut rendered: Vec<String> = changes
        .iter()
        .filter(|change| selected(change))
        .map(|change| {
            let target = match (
                change.target.record_type_id.as_deref(),
                change.target.member_id.as_deref(),
            ) {
                (Some(entity), Some(member)) => format!("{entity}.{member}"),
                (Some(entity), None) => entity.to_owned(),
                (None, Some(member)) => member.to_owned(),
                (None, None) => "registry".to_owned(),
            };
            let mut line = format!("{} at {target}", change_code_name(change.code));
            if let Some(explanation) = change.code.explanation() {
                line.push_str(" (");
                line.push_str(explanation);
                line.push(')');
            }
            line
        })
        .collect();
    rendered.sort();
    rendered.dedup();
    rendered.join("; ")
}

fn change_code_name(code: registry_breg::package::CompiledRegistryChangeCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{code:?}"))
}

fn diff_change_path(change: &registry_breg::package::CompiledRegistryChange) -> String {
    match (
        change.target.record_type_id.as_deref(),
        change.target.member_id.as_deref(),
    ) {
        (Some(entity), Some(member)) => format!("changes.{entity}.{member}"),
        (Some(entity), None) => format!("changes.{entity}"),
        (None, Some(member)) => format!("changes.{member}"),
        (None, None) => "changes.registry".to_owned(),
    }
}

/// Whether the operator asked for the command tree rather than an operation.
/// `--help` and `-h` are recognized in any position, matching clap's own
/// help flags. A bare `help` token only counts in the subcommand position,
/// reached by skipping past the global `--format` flag when it comes first,
/// so `help --format json` and `--format json help` render the catalog while
/// a value spelled "help" carried by a later argument, such as the project
/// path in `explain access help`, is never mistaken for a help request.
fn help_requested(arguments: &[OsString]) -> bool {
    if arguments
        .iter()
        .skip(1)
        .any(|argument| argument == "--help" || argument == "-h")
    {
        return true;
    }
    let mut index = 1;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--format" {
            index += 2;
            continue;
        }
        if argument
            .to_str()
            .is_some_and(|value| value.starts_with("--format="))
        {
            index += 1;
            continue;
        }
        return argument == "help";
    }
    false
}

fn requested_json(arguments: &[OsString]) -> bool {
    arguments.iter().enumerate().any(|(index, argument)| {
        argument == "--format=json"
            || (argument == "--format"
                && arguments.get(index + 1).is_some_and(|next| next == "json"))
    })
}

fn report_format_requested(arguments: &[OsString]) -> bool {
    arguments
        .iter()
        .skip(1)
        .take_while(|argument| *argument != "--")
        .any(|argument| {
            argument == "--format"
                || argument
                    .to_str()
                    .is_some_and(|value| value.starts_with("--format="))
        })
}

/// Describe a command line clap refused by the error kind and the argument
/// name only, followed by the usage clap renders from the declared arguments.
/// Clap's own message is never repeated because it quotes the rejected token,
/// which may carry an operator value such as a change reference that is
/// otherwise recorded only as a keyed hash. A value one of our own parsers
/// refused is described by that parser's reason instead, as long as the reason
/// does not repeat the value; a reason that does not name the argument follows
/// it. The text is plain, without terminal styling.
fn usage_message(error: &clap::Error, arguments: &[OsString]) -> String {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let argument = refused_argument(error, arguments);
    let named = |text: &str| match &argument {
        Some(argument) => format!("{text} {argument}"),
        None => text.to_owned(),
    };
    let mut message = match error.kind() {
        ErrorKind::ValueValidation => {
            let general = named("invalid value for");
            let flag = argument
                .as_deref()
                .and_then(|name| name.split_whitespace().next());
            match validator_reason(error) {
                Some(reason) if flag.is_none_or(|flag| reason.contains(flag)) => reason,
                Some(reason) => format!("{general}: {reason}"),
                None => general,
            }
        }
        ErrorKind::InvalidValue => {
            // The possible values are the declared ones, never the operator's.
            let general = named("invalid value for");
            match error.get(ContextKind::ValidValue) {
                Some(ContextValue::Strings(values)) if !values.is_empty() => {
                    format!("{general}\n  [possible values: {}]", values.join(", "))
                }
                _ => general,
            }
        }
        ErrorKind::UnknownArgument => named("unexpected argument"),
        ErrorKind::InvalidSubcommand => "unrecognized subcommand".to_owned(),
        ErrorKind::NoEquals => named("an equals sign is required for"),
        ErrorKind::TooManyValues | ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues => {
            named("wrong number of values for")
        }
        ErrorKind::ArgumentConflict => named("conflicting use of"),
        ErrorKind::MissingRequiredArgument => named("missing required argument"),
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            "missing subcommand".to_owned()
        }
        ErrorKind::InvalidUtf8 => "invalid UTF-8 in the command arguments".to_owned(),
        _ => "invalid command arguments".to_owned(),
    };
    // Clap renders the usage from the declared arguments, never their values.
    if let Some(ContextValue::StyledStr(usage)) = error.get(ContextKind::Usage) {
        message.push_str(&format!("\n\n{usage}"));
    }
    message.push_str("\n\nFor more information, try '--help'.");
    message
}

/// The reason one of our own value parsers gave, kept only while it does not
/// repeat the rejected value.
fn validator_reason(error: &clap::Error) -> Option<String> {
    use clap::error::{ContextKind, ContextValue};
    let reason = std::error::Error::source(error)?.to_string();
    let rejected = match error.get(ContextKind::InvalidValue) {
        Some(ContextValue::String(value)) => value.as_str(),
        _ => return None,
    };
    let repeats = !rejected.is_empty() && reason.contains(rejected);
    (!reason.is_empty() && !repeats).then_some(reason)
}

/// Options whose values bregctl records only as a keyed hash.
const HASHED_VALUE_OPTIONS: [&str; 2] = ["--operator-reference", "--reason"];

/// The name of the argument clap refused, without any value. A declared
/// argument is named as clap renders its definition. An unknown argument is
/// the operator's own token, so it is named only when it has the shape of a
/// long option, only up to any `=`, and never when it sits where an option
/// expects its value, since `--operator-reference --change-42` refuses the
/// value itself as an unknown argument. Nor is it named on a command line
/// that passes an option recorded only as a keyed hash, since an unquoted
/// `--operator-reference change --private-42` refuses a continuation of that
/// value.
fn refused_argument(error: &clap::Error, arguments: &[OsString]) -> Option<String> {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let names = match error.get(ContextKind::InvalidArg)? {
        ContextValue::String(name) => vec![name.as_str()],
        ContextValue::Strings(names) => names.iter().map(String::as_str).collect(),
        _ => return None,
    };
    let names = names
        .into_iter()
        .filter_map(|name| {
            if error.kind() == ErrorKind::UnknownArgument {
                let option = name.split('=').next()?;
                let flag = option.strip_prefix("--")?;
                let shaped = !flag.is_empty()
                    && flag.chars().all(|character| {
                        character.is_ascii_lowercase()
                            || character.is_ascii_digit()
                            || character == '-'
                    });
                (shaped
                    && !follows_a_value_option(option, arguments)
                    && !passes_a_hashed_value(arguments))
                .then(|| option.to_owned())
            } else {
                Some(name.to_owned())
            }
        })
        .collect::<Vec<_>>();
    (!names.is_empty()).then(|| names.join(", "))
}

/// Whether the command line passes an option whose value is recorded only as a
/// keyed hash, in either the separate or the attached form.
fn passes_a_hashed_value(arguments: &[OsString]) -> bool {
    arguments
        .iter()
        .filter_map(|argument| argument.to_str())
        .any(|token| {
            HASHED_VALUE_OPTIONS
                .iter()
                .any(|option| token.split('=').next() == Some(option))
        })
}

/// Whether a token starting with `option` directly follows an option that
/// takes a value anywhere in the command tree, which makes it that value.
fn follows_a_value_option(option: &str, arguments: &[OsString]) -> bool {
    fn value_options(command: &clap::Command, names: &mut BTreeSet<String>) {
        for argument in command.get_arguments() {
            if argument.get_action().takes_values() {
                if let Some(long) = argument.get_long() {
                    names.insert(format!("--{long}"));
                }
                if let Some(short) = argument.get_short() {
                    names.insert(format!("-{short}"));
                }
            }
        }
        for subcommand in command.get_subcommands() {
            value_options(subcommand, names);
        }
    }
    let mut names = BTreeSet::new();
    value_options(&command(), &mut names);
    arguments.windows(2).any(|pair| {
        pair[1]
            .to_str()
            .is_some_and(|token| token.split('=').next() == Some(option))
            && pair[0].to_str().is_some_and(|flag| names.contains(flag))
    })
}

fn profile(production: bool) -> ProfileArg {
    if production {
        ProfileArg::Production
    } else {
        ProfileArg::Authoring
    }
}

fn init(destination: &Path) -> Result<SuccessReport, FailureReport> {
    starters::run(destination, starters::DEFAULT_TEMPLATE)
}

fn project_lock(project_path: &Path, check_only: bool) -> Result<SuccessReport, FailureReport> {
    let selected_project = canonicalize_project_path(project_path).map_err(|diagnostic| {
        source_failure(
            "project lock",
            diagnostic,
            DiagnosticArtifact::RegistryProject,
            SuggestedAction::CorrectAuthoringSource,
        )
    })?;
    let project_path = selected_project.as_path();
    let mut source = capture_project_source_for_lock(project_path).map_err(|diagnostic| {
        source_failure(
            "project lock",
            diagnostic,
            DiagnosticArtifact::RegistryProject,
            SuggestedAction::CorrectAuthoringSource,
        )
    })?;
    let current_locks = source
        .project
        .modules
        .iter()
        .map(|lock| (lock.id.as_str(), lock))
        .collect::<BTreeMap<_, _>>();
    let mut next_locks = Vec::new();
    let mut reports = Vec::new();
    for module in &source.modules {
        let assets = module
            .assets
            .iter()
            .map(|asset| ModuleAssetSource {
                module: Some(module.id.clone()),
                path: asset.path.clone(),
                bytes: asset.bytes.clone(),
            })
            .collect::<Vec<_>>();
        let digest = module_digest_with_assets(&module.module, &assets);
        let status = match current_locks.get(module.id.as_str()) {
            Some(lock)
                if lock.version == module.module.version
                    && lock.digest.as_ref() == Some(&digest) =>
            {
                "unchanged"
            }
            Some(_) => "updated",
            None => "added",
        };
        next_locks.push(ModuleLockSource {
            id: module.id.clone(),
            version: module.module.version.clone(),
            digest: Some(digest.clone()),
        });
        reports.push(json!({
            "id": &module.id,
            "version": &module.module.version,
            "digest": digest,
            "status": status,
        }));
    }
    next_locks.sort_by(|left, right| left.id.cmp(&right.id));
    let changed = source.project.modules != next_locks;
    if check_only && changed {
        return Err(FailureReport {
            ok: false,
            command: "project lock",
            diagnostics: vec![tool_diagnostic(
                diagnostic(
                    "breg.module.lock-stale",
                    "project.modules",
                    "the project module locks are not up to date",
                ),
                DiagnosticArtifact::RegistryProject,
                SuggestedAction::UpdateModuleLocks,
            )],
        });
    }
    let original_project_bytes = if changed {
        let authored_locks = std::mem::replace(&mut source.project.modules, next_locks);
        let updated = render_project_module_locks(
            &source.project_bytes,
            &authored_locks,
            &source.project.modules,
        )
        .map_err(|diagnostic| {
            source_failure(
                "project lock",
                diagnostic,
                DiagnosticArtifact::RegistryProject,
                SuggestedAction::UpdateModuleLocks,
            )
        })?;
        Some(std::mem::replace(&mut source.project_bytes, updated))
    } else {
        None
    };
    let compiled = compile_captured_project(&source, ProfileArg::Authoring, "project lock")?;
    let artifacts = if let Some(original) = original_project_bytes {
        write_project_registry(project_path, &original, &source.project_bytes).map_err(
            |diagnostic| {
                source_failure(
                    "project lock",
                    diagnostic,
                    DiagnosticArtifact::RegistryProject,
                    SuggestedAction::UpdateModuleLocks,
                )
            },
        )?;
        vec![artifact_report(
            "registry.yaml",
            "text/yaml",
            &source.project_bytes,
        )]
    } else {
        Vec::new()
    };
    Ok(SuccessReport {
        ok: true,
        command: "project lock",
        profile: ProfileArg::Authoring,
        revision: Some(compiled.revision().to_owned()),
        registry_revision: None,
        package_digest: None,
        findings: positioned_compiler_findings(&compiled, &source),
        artifacts,
        explanation: Some(json!({
            "changed": changed,
            "modules": reports,
        })),
        next_steps: Vec::new(),
    })
}

fn generate_requested(
    posture: DeclaredPosture,
    args: &GenerateArgs,
) -> Result<SuccessReport, FailureReport> {
    if args.issuer.is_some() && args.artifact != ArtifactSelector::IdentityFacts {
        return Err(source_failure(
            "generate",
            diagnostic(
                "identity-facts.arguments",
                "arguments",
                "--issuer applies to generate identity-facts",
            ),
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ));
    }
    if args.artifact == ArtifactSelector::IdentityFacts {
        return generate_identity_facts(posture, args);
    }
    if args.artifact == ArtifactSelector::ExternalSourceFacts {
        return generate_external_source_facts(posture, args);
    }
    if args.runtime_config.is_some() {
        return Err(source_failure(
            "generate",
            diagnostic(
                "generate.arguments",
                "arguments",
                "--runtime-config applies to generate identity-facts or external-source-facts",
            ),
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ));
    }
    if args.artifact == ArtifactSelector::Odrl {
        return generate_odrl(args);
    }
    let fail = |message: &str| {
        source_failure(
            "generate",
            diagnostic("evidence-source.arguments", "arguments", message),
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        )
    };
    if args.artifact != ArtifactSelector::EvidenceSource {
        if args.access_profile.is_some()
            || args.entity.is_some()
            || !args.selectors.is_empty()
            || !args.fields.is_empty()
            || !args.require_values.is_empty()
            || !args.optional_fields.is_empty()
            || args.public_check
            || args.source_id.is_some()
            || args.connection.is_some()
            || args.authentication.is_some()
        {
            return Err(fail(
                "source selection flags apply to generate evidence-source; generate odrl accepts --access-profile only",
            ));
        }
        return generate(
            args.artifact,
            &args.project,
            profile(args.production),
            &args.output,
        );
    }
    let required = |value: &Option<String>, flag: &str| {
        value
            .clone()
            .ok_or_else(|| fail(&format!("generate evidence-source requires {flag}")))
    };
    let mut required_values = std::collections::BTreeMap::<String, Vec<String>>::new();
    for assignment in &args.require_values {
        let (field, value) = assignment
            .split_once('=')
            .ok_or_else(|| fail("--require-value takes FIELD=VALUE"))?;
        required_values
            .entry(field.to_owned())
            .or_default()
            .push(value.to_owned());
    }
    let options = registry_breg::evidence_source::EvidenceSourceOptions {
        access_profile: required(&args.access_profile, "--access-profile")?,
        entity: required(&args.entity, "--record-type")?,
        selectors: args.selectors.clone(),
        fields: args.fields.clone(),
        source_id: required(&args.source_id, "--source-id")?,
        connection: required(&args.connection, "--connection")?,
        authentication: args.authentication.unwrap_or_default().into(),
        required_values,
        optional_fields: args.optional_fields.clone(),
        public_check: args.public_check,
    };
    let profile = profile(args.production);
    let (compiled, source) = compile_with_source(&args.project, profile, "generate")?;
    let export = registry_breg::evidence_source::export_evidence_source(&compiled, &options)
        .map_err(|diagnostic| {
            source_failure(
                "generate",
                diagnostic,
                DiagnosticArtifact::RegistryProject,
                SuggestedAction::CorrectAuthoringSource,
            )
        })?;
    write_artifacts(&args.output, &export.artifacts).map_err(|diagnostic| {
        source_failure(
            "generate",
            diagnostic,
            DiagnosticArtifact::GeneratedArtifacts,
            SuggestedAction::RetryArtifactGeneration,
        )
    })?;
    Ok(SuccessReport {
        ok: true,
        command: "generate",
        profile,
        revision: Some(compiled.revision().to_owned()),
        registry_revision: None,
        package_digest: None,
        findings: positioned_compiler_findings(&compiled, &source),
        artifacts: export
            .artifacts
            .iter()
            .map(|artifact| artifact_report(&artifact.path, &artifact.media_type, &artifact.bytes))
            .collect(),
        explanation: Some(
            json!({"sourceId":options.source_id,"connection":options.connection,"behaviorRevision":export.behavior_revision,"lookups":export.selector_profiles,"additionalIdentityFields":export.identity_fields}),
        ),
        next_steps: vec![],
    })
}

/// Verify the operator's pinned packs and checked bindings without acquiring
/// records, and export only logical capabilities and configuration digests.
fn generate_external_source_facts(
    posture: DeclaredPosture,
    args: &GenerateArgs,
) -> Result<SuccessReport, FailureReport> {
    let fail = |code: &str, message: &str, artifact, action| {
        source_failure(
            "generate",
            diagnostic(code, "arguments", message),
            artifact,
            action,
        )
    };
    let Some(runtime_path) = args
        .runtime_config
        .as_ref()
        .filter(|path| path.is_absolute())
    else {
        return Err(fail(
            "external-source-facts.arguments",
            "generate external-source-facts requires an absolute --runtime-config path",
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ));
    };
    if args.access_profile.is_some()
        || args.entity.is_some()
        || !args.selectors.is_empty()
        || !args.fields.is_empty()
        || !args.require_values.is_empty()
        || !args.optional_fields.is_empty()
        || args.public_check
        || args.source_id.is_some()
        || args.connection.is_some()
        || args.authentication.is_some()
    {
        return Err(fail(
            "external-source-facts.arguments",
            "generate external-source-facts accepts --runtime-config and --output",
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ));
    }
    let binding_refusal = |reason: &str| {
        fail(
            "external-source-facts.binding",
            &format!("{reason}; review the runtime binding, source grant and pinned Adapter pack"),
            DiagnosticArtifact::RuntimeConfiguration,
            SuggestedAction::CorrectRuntimeConfiguration,
        )
    };
    let output_refusal = || {
        fail(
            "external-source-facts.output",
            "provide a new output file in a writable directory",
            DiagnosticArtifact::GeneratedArtifacts,
            SuggestedAction::RetryArtifactGeneration,
        )
    };
    let config = registry_breg::runtime_config::load_runtime_config(runtime_path, posture)
        .map_err(|error| runtime_config_failure("generate", error))?;
    let profile = profile(args.production);
    let (compiled, project) = compile_with_source(&args.project, profile, "generate")?;
    let resolver = std::sync::Arc::new(
        config
            .secret_resolver()
            .map_err(|_| binding_refusal("the secret providers could not be opened"))?,
    );
    let bindings = config.external_sources();
    let service =
        registry_breg::external_source::ExternalSourceService::load(&compiled, bindings, resolver)
            .map_err(|error| binding_refusal(&error.to_string()))?;
    let inventory = compiled.external_views();
    let mut projections = Vec::with_capacity(bindings.len());
    for binding in bindings {
        let id = binding.id.as_str();
        let compiled_projection = inventory.projections.get(id).ok_or_else(|| {
            binding_refusal(&format!(
                "`{id}`: the package declares no external projection with this ID"
            ))
        })?;
        let record_type = inventory
            .record_types
            .get(compiled_projection.record_type.as_str())
            .ok_or_else(|| {
                binding_refusal(&format!(
                    "`{id}`: the package declares no record type for this projection"
                ))
            })?;
        let bound = service.binding(id).ok_or_else(|| {
            let reason = service.unavailable_projections().get(id).map_or(
                "no external source is bound to this projection",
                String::as_str,
            );
            binding_refusal(&format!("`{id}`: {reason}"))
        })?;
        projections.push(json!({
            "id": id,
            "mode": compiled_projection.mode,
            "recordType": record_type.id,
            "authority": record_type.authority,
            "operation": compiled_projection.operation,
            "operationVersion": compiled_projection.operation_version,
            "selectorScheme": compiled_projection.selector_scheme,
            "purpose": compiled_projection.purpose,
            "scope": compiled_projection.scope,
            "fields": bound.allowed_fields(),
            "connection": binding.connection.id,
            "bindingDigest": bound.binding_fingerprint(),
            "grantDigest": bound.grant_fingerprint(),
            "grantValidUntil": bound.grant_valid_until().to_rfc3339(),
            "cacheTtlSeconds": bound.effective_cache_ttl_seconds(),
        }));
    }
    let facts = json!({
        "apiVersion": "id.registrystack.org/formats/breg/external-source-facts/v1alpha1",
        "kind": "BRegExternalSourceFacts",
        "registryId": compiled.registry_id(),
        "revision": compiled.revision(),
        "projections": projections,
    });
    let bytes = serde_json::to_vec_pretty(&facts).map_err(|_| output_refusal())?;
    let parent = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut pending = tempfile::NamedTempFile::new_in(parent).map_err(|_| output_refusal())?;
    pending.write_all(&bytes).map_err(|_| output_refusal())?;
    pending
        .persist_noclobber(&args.output)
        .map_err(|_| output_refusal())?;
    Ok(SuccessReport {
        ok: true,
        command: "generate",
        profile,
        revision: Some(compiled.revision().to_owned()),
        registry_revision: None,
        package_digest: None,
        findings: positioned_compiler_findings(&compiled, &project)
            .into_iter()
            .chain(config.posture_report().diagnostics(runtime_path))
            .collect(),
        artifacts: vec![artifact_report(
            &args.output.display().to_string(),
            "application/json",
            &bytes,
        )],
        explanation: Some(json!({"externalSourceFacts":{"projections":bindings.len()}})),
        next_steps: Vec::new(),
    })
}

/// Write the identity facts of the registry project and runtime configuration.
/// The report names the output file and counts; it carries no value read from
/// either input.
fn generate_identity_facts(
    posture: DeclaredPosture,
    args: &GenerateArgs,
) -> Result<SuccessReport, FailureReport> {
    let fail = |code: &str, message: &str, artifact, action| FailureReport {
        ok: false,
        command: "generate",
        diagnostics: vec![tool_diagnostic(
            diagnostic(code, "arguments", message),
            artifact,
            action,
        )],
    };
    let Some(runtime_config) = &args.runtime_config else {
        return Err(fail(
            "identity-facts.arguments",
            "generate identity-facts requires --runtime-config",
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ));
    };
    if args.access_profile.is_some()
        || args.entity.is_some()
        || !args.selectors.is_empty()
        || !args.fields.is_empty()
        || !args.require_values.is_empty()
        || !args.optional_fields.is_empty()
        || args.public_check
        || args.source_id.is_some()
        || args.connection.is_some()
        || args.authentication.is_some()
    {
        return Err(fail(
            "identity-facts.arguments",
            "generate identity-facts accepts --runtime-config, --issuer and --output only",
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ));
    }
    if args.output.exists() {
        return Err(fail(
            "identity-facts.output-exists",
            "the output file already exists; generate never overwrites",
            DiagnosticArtifact::GeneratedArtifacts,
            SuggestedAction::RetryArtifactGeneration,
        ));
    }
    if !runtime_config.is_absolute() {
        return Err(fail(
            "identity-facts.arguments",
            "the runtime configuration path must be absolute",
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ));
    }
    let config = registry_breg::runtime_config::load_runtime_config(runtime_config, posture)
        .map_err(|error| runtime_config_failure("generate", error))?;
    let profile = profile(args.production);
    let (compiled, source) = compile_with_source(&args.project, profile, "generate")?;
    let stated =
        identity_facts::facts(&config, &compiled, args.issuer.as_deref()).map_err(|error| {
            fail(
                error.code(),
                &error.to_string(),
                match error {
                    identity_facts::FactsError::IssuerRequired(_)
                    | identity_facts::FactsError::UnknownIssuer(_) => {
                        DiagnosticArtifact::CommandArguments
                    }
                    _ => DiagnosticArtifact::RuntimeConfiguration,
                },
                match error {
                    identity_facts::FactsError::IssuerRequired(_)
                    | identity_facts::FactsError::UnknownIssuer(_) => {
                        SuggestedAction::CorrectCommandUsage
                    }
                    _ => SuggestedAction::CorrectRuntimeConfiguration,
                },
            )
        })?;
    let facts = stated.facts;
    let yaml = identity_facts::write(&facts, &args.output).map_err(|error| {
        fail(
            error.code(),
            &error.to_string(),
            DiagnosticArtifact::GeneratedArtifacts,
            SuggestedAction::RetryArtifactGeneration,
        )
    })?;
    Ok(SuccessReport {
        ok: true,
        command: "generate",
        profile,
        revision: Some(compiled.revision().to_owned()),
        registry_revision: None,
        package_digest: None,
        findings: positioned_compiler_findings(&compiled, &source)
            .into_iter()
            .chain(config.posture_report().diagnostics(runtime_config))
            .collect(),
        artifacts: vec![artifact_report(
            &args.output.display().to_string(),
            "application/yaml",
            yaml.as_bytes(),
        )],
        explanation: Some(json!({
            "identityFacts": {
                "accessProfiles": facts.access_profiles.len(),
                "claims": facts.claims.len(),
            }
        })),
        next_steps: stated
            .omitted_agent_profiles
            .iter()
            .map(|id| {
                format!(
                    "The access profile `{id}` requires an agent and is left out of the identity facts: it is reached only by a delegated or task-grant token, which hosted generation does not issue, so a grant naming it is refused."
                )
            })
            .chain(stated.omitted_scope_free_profiles.iter().map(|id| {
                format!(
                    "The access profile `{id}` requires no scope and is left out of the identity facts. Keep this operator-managed profile out of hosted grants."
                )
            }))
            .collect(),
    })
}

fn generate_odrl(args: &GenerateArgs) -> Result<SuccessReport, FailureReport> {
    if args.entity.is_some()
        || !args.selectors.is_empty()
        || !args.fields.is_empty()
        || !args.require_values.is_empty()
        || !args.optional_fields.is_empty()
        || args.public_check
        || args.source_id.is_some()
        || args.connection.is_some()
    {
        return Err(source_failure(
            "generate",
            diagnostic(
                "odrl.arguments",
                "arguments",
                "generate odrl accepts --access-profile; lookup and Evidence source flags apply only to generate evidence-source",
            ),
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ));
    }
    let profile = profile(args.production);
    let compiled = compile(&args.project, profile, "generate")?;
    let export = registry_breg::odrl_export::export_odrl(&compiled, args.access_profile.as_deref())
        .map_err(|diagnostic| {
            let (artifact, action) = if diagnostic.code == "breg.odrl.unknown-access-profile" {
                (
                    DiagnosticArtifact::CommandArguments,
                    SuggestedAction::CorrectCommandUsage,
                )
            } else {
                (
                    DiagnosticArtifact::RegistryProject,
                    SuggestedAction::CorrectAuthoringSource,
                )
            };
            source_failure("generate", diagnostic, artifact, action)
        })?;
    write_artifacts(&args.output, &export.artifacts).map_err(|diagnostic| {
        source_failure(
            "generate",
            diagnostic,
            DiagnosticArtifact::GeneratedArtifacts,
            SuggestedAction::RetryArtifactGeneration,
        )
    })?;
    let totals = &export.coverage["totals"];
    let summary = format!(
        "ODRL coverage: {} of {} record-operation grants exported; {} omitted. Review generated/odrl/coverage.json for reasons.",
        totals["exported"], totals["considered"], totals["omitted"],
    );
    Ok(SuccessReport {
        ok: true,
        command: "generate",
        profile,
        revision: Some(compiled.revision().to_owned()),
        registry_revision: None,
        package_digest: None,
        findings: compiler_findings(&compiled),
        artifacts: export.artifacts.iter().map(|artifact| {
            artifact_report(&artifact.path, &artifact.media_type, &artifact.bytes)
        }).collect(),
        explanation: Some(export.coverage),
        next_steps: vec![
            summary,
            "These partial policies contain configuration details for operator review. Review them before sharing; they do not establish runtime access or replace caller-filtered metadata.".to_owned(),
        ],
    })
}

fn generate(
    selector: ArtifactSelector,
    project_path: &Path,
    profile: ProfileArg,
    output: &Path,
) -> Result<SuccessReport, FailureReport> {
    let (compiled, source) = compile_with_source(project_path, profile, "generate")?;
    let findings = positioned_compiler_findings(&compiled, &source);
    let selected =
        selected_artifacts(compiled.artifacts(), selector).map_err(|diagnostic| FailureReport {
            ok: false,
            command: "generate",
            diagnostics: vec![tool_diagnostic(
                diagnostic,
                DiagnosticArtifact::GeneratedArtifacts,
                SuggestedAction::SelectAvailableArtifact,
            )],
        })?;
    write_artifacts(output, &selected).map_err(|diagnostic| FailureReport {
        ok: false,
        command: "generate",
        diagnostics: vec![tool_diagnostic(
            diagnostic,
            DiagnosticArtifact::GeneratedArtifacts,
            SuggestedAction::RetryArtifactGeneration,
        )],
    })?;
    let artifacts = selected
        .iter()
        .map(|artifact| artifact_report(&artifact.path, &artifact.media_type, &artifact.bytes))
        .collect();
    Ok(SuccessReport {
        ok: true,
        command: "generate",
        profile,
        revision: Some(compiled.revision().to_owned()),
        registry_revision: None,
        package_digest: None,
        findings,
        artifacts,
        explanation: None,
        next_steps: Vec::new(),
    })
}

fn action_test(args: &ProjectActionTestArgs) -> Result<ActionTestSuccessReport, FailureReport> {
    let compiled = compile(&args.project, ProfileArg::Authoring, "project action-test")?;
    action_handler_test::run(args, &compiled)
}

fn bounded_action_test_value(value: &Value, depth: usize) -> bool {
    use registry_breg::rhai_planner::{
        MAXIMUM_ARRAY_ITEMS, MAXIMUM_MAP_ENTRIES, MAXIMUM_STRING_BYTES, MAXIMUM_VALUE_DEPTH,
    };

    if depth > MAXIMUM_VALUE_DEPTH {
        return false;
    }
    match value {
        Value::Null | Value::Bool(_) => true,
        Value::Number(number) => number.as_i64().is_some(),
        Value::String(value) => value.len() <= MAXIMUM_STRING_BYTES,
        Value::Array(values) => {
            values.len() <= MAXIMUM_ARRAY_ITEMS
                && values
                    .iter()
                    .all(|value| bounded_action_test_value(value, depth + 1))
        }
        Value::Object(values) => {
            values.len() <= MAXIMUM_MAP_ENTRIES
                && values.iter().all(|(key, value)| {
                    key.len() <= MAXIMUM_STRING_BYTES && bounded_action_test_value(value, depth + 1)
                })
        }
    }
}

fn action_test_failure(code: &str, path: &str, message: &str) -> FailureReport {
    source_failure(
        "project action-test",
        diagnostic(code, path, message),
        DiagnosticArtifact::ActionTest,
        SuggestedAction::CorrectActionTestInput,
    )
}

/// The header one `bregctl explain` payload opens with. Each of the nine
/// formats carries its own `apiVersion`, so a change to a pinned object's shape
/// bumps the version of the format that pins it.
struct ExplainFormat {
    api_version: &'static str,
    kind: &'static str,
}

const MODEL_EXPLANATION: ExplainFormat = ExplainFormat {
    api_version: "id.registrystack.org/formats/breg/model-explanation/v2",
    kind: "BRegModelExplanation",
};
const ACCESS_EXPLANATION: ExplainFormat = ExplainFormat {
    api_version: "id.registrystack.org/formats/breg/access-explanation/v2",
    kind: "BRegAccessExplanation",
};
const ACCESS_PREVIEW: ExplainFormat = ExplainFormat {
    api_version: "id.registrystack.org/formats/breg/access-preview/v1",
    kind: "BRegAccessPreview",
};
const ROUTES_EXPLANATION: ExplainFormat = ExplainFormat {
    api_version: "id.registrystack.org/formats/breg/routes-explanation/v1",
    kind: "BRegRoutesExplanation",
};
const QUERIES_EXPLANATION: ExplainFormat = ExplainFormat {
    api_version: "id.registrystack.org/formats/breg/queries-explanation/v1",
    kind: "BRegQueriesExplanation",
};
const ACTIONS_EXPLANATION: ExplainFormat = ExplainFormat {
    api_version: "id.registrystack.org/formats/breg/actions-explanation/v2",
    kind: "BRegActionsExplanation",
};
const PROPOSALS_EXPLANATION: ExplainFormat = ExplainFormat {
    api_version: "id.registrystack.org/formats/breg/proposals-explanation/v2",
    kind: "BRegProposalsExplanation",
};
const EVENTS_EXPLANATION: ExplainFormat = ExplainFormat {
    api_version: "id.registrystack.org/formats/breg/events-explanation/v1",
    kind: "BRegEventsExplanation",
};
const LIFECYCLE_EXPLANATION: ExplainFormat = ExplainFormat {
    api_version: "id.registrystack.org/formats/breg/lifecycle-explanation/v1",
    kind: "BRegLifecycleExplanation",
};

/// Which `explanation` format a subject (and, for `access`, whether a scenario ran)
/// produces. Kept beside `explain_envelope` because the two always travel together.
fn explain_format(subject: ExplainSubject, scenario_present: bool) -> &'static ExplainFormat {
    match subject {
        ExplainSubject::Model => &MODEL_EXPLANATION,
        ExplainSubject::Access if scenario_present => &ACCESS_PREVIEW,
        ExplainSubject::Access => &ACCESS_EXPLANATION,
        ExplainSubject::Routes => &ROUTES_EXPLANATION,
        ExplainSubject::Queries => &QUERIES_EXPLANATION,
        ExplainSubject::Actions => &ACTIONS_EXPLANATION,
        ExplainSubject::Proposals => &PROPOSALS_EXPLANATION,
        ExplainSubject::Events => &EVENTS_EXPLANATION,
        ExplainSubject::Lifecycle => &LIFECYCLE_EXPLANATION,
    }
}

/// Insert the envelope's `apiVersion` and `kind` into an already-serialized explanation,
/// the same post-serialization technique `explain_routes` uses for its `type` discriminator
/// (see the comment there for why). The envelope cannot live on `SuccessReport` itself:
/// `explanation` is a slot `project lock` and `generate` also populate, and it cannot live
/// on a `registry-breg` type either: `AccessExplanation` and `AccessPreview` are runtime
/// types, and `CompiledEventDeliveryInventory` is `deny_unknown_fields` and round-trips
/// through package inventories, so an extra field on any of them would either misdescribe
/// an unrelated report or break an unrelated contract.
fn explain_envelope(format: &ExplainFormat, mut explanation: Value) -> Value {
    explanation
        .as_object_mut()
        .expect("every explanation payload serializes as an object")
        .extend([
            ("apiVersion".to_string(), Value::from(format.api_version)),
            ("kind".to_string(), Value::from(format.kind)),
        ]);
    explanation
}

/// The refusal every `explain` argument mistake reports: a wrong subject for
/// `--scenario`, a missing PROJECT, a PROJECT given to the one subject that
/// takes none, or an unreadable scenario file.
fn explain_usage_error(diagnostic: Diagnostic) -> FailureReport {
    FailureReport {
        ok: false,
        command: "explain",
        diagnostics: vec![tool_diagnostic(
            diagnostic,
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        )],
    }
}

/// The refusal a payload that will not serialize reports.
fn explain_render_error() -> FailureReport {
    FailureReport {
        ok: false,
        command: "explain",
        diagnostics: vec![tool_diagnostic(
            diagnostic(
                "explain.render.failed",
                "explain",
                "the compiled inventory could not be rendered",
            ),
            DiagnosticArtifact::CompiledInventory,
            SuggestedAction::RetryInventoryExplanation,
        )],
    }
}

fn explain_package_error(error: &PackageError) -> FailureReport {
    let action = match error {
        PackageError::UnsafePath => SuggestedAction::VerifyPackagePath,
        PackageError::Permissions => SuggestedAction::VerifyPackagePermissions,
        PackageError::Binding => SuggestedAction::VerifyPackageBinding,
        PackageError::RetiredApiVersion => SuggestedAction::CorrectPackageBuild,
        _ => SuggestedAction::VerifyPackageIntegrity,
    };
    source_failure(
        "explain",
        diagnostic(check::package_code(error), "package", &error.to_string()),
        DiagnosticArtifact::VerifiedPackage,
        action,
    )
}

fn explain_access_package(package_path: &Path) -> Result<SuccessReport, FailureReport> {
    let shared =
        verify_shared_package(package_path).map_err(|error| explain_package_error(&error))?;
    let inspected = inspect_package_integrity_with_verified_envelope(package_path, &shared)
        .map_err(|error| explain_package_error(&error))?;
    let source = capture_verified_package_source(package_path, &shared)
        .map_err(|error| explain_package_error(&error))?;
    let compiled = inspected.registry();
    let explanation = serde_json::to_value(registry_breg::access::explain_access(compiled))
        .map_err(|_| explain_render_error())?;
    let mut findings =
        registry_platform_yaml::Report::new(positioned_compiler_findings(compiled, &source));
    registry_platform_config::apply_check_acceptances(&source.project_path, &mut findings);
    // Scope derivation reads the source document by path. Bind that read back
    // to the retained verified envelope before reporting its positions.
    verify_captured_package_sources(package_path, &shared, &source)
        .map_err(|error| explain_package_error(&error))?;
    if findings.has_errors() {
        return Err(FailureReport {
            ok: false,
            command: "explain",
            diagnostics: findings
                .into_diagnostics()
                .into_iter()
                .map(|diagnostic| {
                    positioned_tool_diagnostic(
                        diagnostic,
                        DiagnosticArtifact::VerifiedPackage,
                        SuggestedAction::CorrectAuthoringSource,
                    )
                })
                .collect(),
        });
    }
    Ok(SuccessReport {
        ok: true,
        command: "explain",
        profile: ProfileArg::Production,
        revision: Some(compiled.revision().to_owned()),
        registry_revision: None,
        package_digest: Some(inspected.package_digest().to_owned()),
        findings: findings.into_diagnostics(),
        artifacts: Vec::new(),
        explanation: Some(explain_envelope(&ACCESS_EXPLANATION, explanation)),
        next_steps: Vec::new(),
    })
}

/// `explain lifecycle`: the Proposal lifecycle the engine enforces, reported
/// without compiling anything.
///
/// PROJECT is refused rather than ignored here. The lifecycle is engine
/// behaviour, so accepting a project would teach a reader that some project
/// could change it, and compiling one would let an unrelated authoring error
/// refuse an answer that never depended on the project in the first place.
///
/// `--production` is refused for the same reason. It selects the production
/// package-closure check, which runs against a compiled project; a report
/// that compiled nothing and still named `profile: production` would state
/// that check had passed when it never ran.
fn explain_lifecycle(
    profile: ProfileArg,
    project_path: Option<&Path>,
    scenario_path: Option<&Path>,
) -> Result<SuccessReport, FailureReport> {
    if project_path.is_some() {
        return Err(explain_usage_error(diagnostic(
            "lifecycle.project.unused",
            "project",
            "explain lifecycle reports the engine's Proposal lifecycle, which no registry project changes; run it with no PROJECT",
        )));
    }
    if matches!(profile, ProfileArg::Production) {
        return Err(explain_usage_error(diagnostic(
            "lifecycle.profile.unused",
            "production",
            "explain lifecycle compiles no project, so it enforces no production package closure; run it without --production",
        )));
    }
    if scenario_path.is_some() {
        return Err(explain_usage_error(diagnostic(
            "access.scenario.subject",
            "scenario",
            "--scenario is available only for explain access",
        )));
    }
    let lifecycle = serde_json::to_value(registry_breg::lifecycle::proposal_lifecycle())
        .map_err(|_| explain_render_error())?;
    let explanation = Value::Object(serde_json::Map::from_iter([(
        "lifecycles".to_owned(),
        Value::Array(vec![lifecycle]),
    )]));
    Ok(SuccessReport {
        ok: true,
        command: "explain",
        profile,
        revision: None,
        registry_revision: None,
        package_digest: None,
        findings: Vec::new(),
        artifacts: Vec::new(),
        explanation: Some(explain_envelope(
            explain_format(ExplainSubject::Lifecycle, false),
            explanation,
        )),
        next_steps: Vec::new(),
    })
}

fn explain(
    subject: ExplainSubject,
    project_path: Option<&Path>,
    package_path: Option<&Path>,
    profile: ProfileArg,
    scenario_path: Option<&Path>,
) -> Result<SuccessReport, Refusal> {
    if let Some(package_path) = package_path {
        if project_path.is_some() {
            return Err(explain_usage_error(diagnostic(
                "breg.explain.package-project-conflict",
                "package",
                "name either PROJECT or --package, not both",
            ))
            .into());
        }
        if subject != ExplainSubject::Access {
            return Err(explain_usage_error(diagnostic(
                "breg.explain.package-subject",
                "package",
                "--package is available only for explain access",
            ))
            .into());
        }
        if profile == ProfileArg::Production {
            return Err(explain_usage_error(diagnostic(
                "breg.explain.package-profile",
                "production",
                "a verified package already contains a production compilation; run explain access --package without --production",
            ))
            .into());
        }
        if scenario_path.is_some() {
            return Err(explain_usage_error(diagnostic(
                "breg.explain.package-scenario",
                "scenario",
                "--scenario evaluates an authored project; run explain access --package without --scenario",
            ))
            .into());
        }
        return explain_access_package(package_path).map_err(Into::into);
    }
    if matches!(subject, ExplainSubject::Lifecycle) {
        return explain_lifecycle(profile, project_path, scenario_path).map_err(Into::into);
    }
    let project_path = project_path.ok_or_else(|| {
        explain_usage_error(diagnostic(
            "explain.project.missing",
            "project",
            "name the registry project directory to explain; only explain lifecycle runs without one",
        ))
    })?;
    let (compiled, findings, documents) = check::compile_for_inspection(project_path, profile)?;
    let scenario = if let Some(path) = scenario_path {
        if !matches!(subject, ExplainSubject::Access) {
            return Err(explain_usage_error(diagnostic(
                "access.scenario.subject",
                "scenario",
                "--scenario is available only for explain access",
            ))
            .into());
        }
        let bytes =
            read_bounded_source_file(path, "access.scenario.unavailable", "scenario", 65_536)
                .map_err(explain_usage_error)?;
        let source = parse_json_strict(&bytes).map_err(|_| explain_usage_error(diagnostic("access.scenario.invalid", "scenario", "provide a strict JSON access scenario with synthetic claims; duplicate keys and malformed JSON are refused")))?;
        if source.pointer("/claims/principal").is_some()
            && source.pointer("/claims/principalClaim").is_none()
        {
            return Err(explain_usage_error(diagnostic("access.scenario.invalid", "scenario.claims.principalClaim", "claims.principalClaim is required with claims.principal; use claims: {principalClaim: <configured claim name>, principal: <synthetic subject>, scopes: [...], directClaims: {...}}" )).into());
        }
        let scenario = serde_json::from_value(source).map_err(|_| explain_usage_error(diagnostic("access.scenario.invalid", "scenario", "use recordType, accessProfile, operation, optional readPath, and claims; claims accepts principalClaim, principal, scopes, purpose, directClaims, actorKind, requesterClient")))?;
        Some(
            registry_breg::access_preview::preview_access(&compiled, scenario).map_err(
                |message| {
                    explain_usage_error(diagnostic("access.scenario.invalid", "scenario", message))
                },
            )?,
        )
    } else {
        None
    };
    let scenario_present = scenario.is_some();
    let mut explanation = match subject {
        ExplainSubject::Model => explain_model(&compiled),
        ExplainSubject::Access => {
            if let Some(scenario) = scenario {
                serde_json::to_value(scenario)
            } else {
                let mut explanation = registry_breg::access::explain_access(&compiled);
                documents.attach_access_lookup_sources(&compiled, &mut explanation);
                serde_json::to_value(explanation)
            }
        }
        ExplainSubject::Routes => explain_routes(&compiled),
        ExplainSubject::Queries => explain_queries(&compiled),
        ExplainSubject::Actions => explain_actions(&compiled),
        ExplainSubject::Proposals => explain_proposals(&compiled),
        ExplainSubject::Events => Ok(registry_breg::artifacts::inspect_events(&compiled)),
        ExplainSubject::Lifecycle => unreachable!("lifecycle returns before the project compiles"),
    }
    .map_err(|_| explain_render_error())?;
    if subject == ExplainSubject::Model {
        let authoring = documents.model_authoring(&compiled);
        explanation
            .as_object_mut()
            .expect("the model explanation serializes as an object")
            .insert(
                "authoring".to_owned(),
                serde_json::to_value(authoring).map_err(|_| explain_render_error())?,
            );
    }
    let explanation = explain_envelope(explain_format(subject, scenario_present), explanation);
    Ok(SuccessReport {
        ok: true,
        command: "explain",
        profile,
        revision: Some(compiled.revision().to_owned()),
        registry_revision: None,
        package_digest: None,
        findings,
        artifacts: Vec::new(),
        explanation: Some(explanation),
        next_steps: Vec::new(),
    })
}

fn compile(
    project_path: &Path,
    profile: ProfileArg,
    command: &'static str,
) -> Result<registry_breg::CompiledRegistry, FailureReport> {
    compile_with_source(project_path, profile, command).map(|(compiled, _)| compiled)
}

fn compile_with_source(
    project_path: &Path,
    profile: ProfileArg,
    command: &'static str,
) -> Result<(registry_breg::CompiledRegistry, CapturedProjectSource), FailureReport> {
    let source = capture_project_source(project_path).map_err(|diagnostic| {
        source_failure(
            command,
            diagnostic,
            DiagnosticArtifact::RegistryProject,
            SuggestedAction::CorrectAuthoringSource,
        )
    })?;
    let compiled = compile_captured_project(&source, profile, command)?;
    Ok((compiled, source))
}

fn compile_captured_project(
    source: &CapturedProjectSource,
    profile: ProfileArg,
    command: &'static str,
) -> Result<registry_breg::CompiledRegistry, FailureReport> {
    compile_captured_registry(source, profile).map_err(|failure| {
        let diagnostics = failure
            .diagnostics()
            .iter()
            .cloned()
            .map(|diagnostic| remap_derived_diagnostic_path(diagnostic, source))
            .collect::<Vec<_>>();
        let positioned = check::place_captured_diagnostics(source, diagnostics.clone());
        FailureReport {
            ok: false,
            command,
            diagnostics: match positioned {
                Some(positioned) => positioned
                    .into_iter()
                    .map(|diagnostic| {
                        positioned_tool_diagnostic(
                            diagnostic,
                            DiagnosticArtifact::RegistryProject,
                            SuggestedAction::CorrectAuthoringSource,
                        )
                    })
                    .collect(),
                None => diagnostics
                    .into_iter()
                    .map(|diagnostic| {
                        tool_diagnostic(
                            diagnostic,
                            DiagnosticArtifact::RegistryProject,
                            SuggestedAction::CorrectAuthoringSource,
                        )
                    })
                    .collect(),
            },
        }
    })
}

fn compile_captured_registry(
    source: &CapturedProjectSource,
    profile: ProfileArg,
) -> Result<registry_breg::CompiledRegistry, CompileFailure> {
    let modules = source
        .modules
        .iter()
        .map(|module| module.module.clone())
        .collect::<Vec<_>>();
    let assets = source
        .project_assets
        .iter()
        .map(|asset| ModuleAssetSource {
            module: None,
            path: asset.path.clone(),
            bytes: asset.bytes.clone(),
        })
        .chain(source.modules.iter().flat_map(|module| {
            module.assets.iter().map(|asset| ModuleAssetSource {
                module: Some(module.id.clone()),
                path: asset.path.clone(),
                bytes: asset.bytes.clone(),
            })
        }))
        .collect::<Vec<_>>();
    compile_project_with_assets(&source.project, &modules, &assets, profile.into())
}

/// Refuse project identity that a package for deployment must not carry,
/// reported as the compiler's own refusals are.
fn refuse_deployment_identity(
    source: &CapturedProjectSource,
    command: &'static str,
) -> Result<(), FailureReport> {
    let mut diagnostics = registry_breg::compiler::deployment_diagnostics(&source.project);
    for diagnostic in &mut diagnostics {
        diagnostic.message.push_str(". Replace canonicalBaseIri, start with rstack dev, or declare development with REGISTRY_STACK_POSTURE=development or --posture development.");
    }
    if diagnostics.is_empty() {
        return Ok(());
    }
    let positioned = check::place_captured_diagnostics(source, diagnostics.clone());
    Err(FailureReport {
        ok: false,
        command,
        diagnostics: match positioned {
            Some(positioned) => positioned
                .into_iter()
                .map(|diagnostic| {
                    positioned_tool_diagnostic(
                        diagnostic,
                        DiagnosticArtifact::RegistryProject,
                        SuggestedAction::CorrectAuthoringSource,
                    )
                })
                .collect(),
            None => diagnostics
                .into_iter()
                .map(|diagnostic| {
                    tool_diagnostic(
                        diagnostic,
                        DiagnosticArtifact::RegistryProject,
                        SuggestedAction::CorrectAuthoringSource,
                    )
                })
                .collect(),
        },
    })
}

fn positioned_compiler_findings(
    compiled: &CompiledRegistry,
    source: &CapturedProjectSource,
) -> Vec<registry_platform_yaml::Diagnostic> {
    let compiler_findings = compiled
        .findings()
        .iter()
        .cloned()
        .map(|diagnostic| remap_derived_diagnostic_path(diagnostic, source))
        .collect::<Vec<_>>();
    check::place_captured_diagnostics(source, compiler_findings.clone()).unwrap_or_else(|| {
        compiler_findings
            .into_iter()
            .map(check::compiler_diagnostic)
            .collect()
    })
}

fn compiler_findings(compiled: &CompiledRegistry) -> Vec<registry_platform_yaml::Diagnostic> {
    compiled
        .findings()
        .iter()
        .cloned()
        .map(check::compiler_diagnostic)
        .collect()
}

/// The drain path before an Action leaves Proposal mode: close it to new work,
/// let its requesters or the operator end what is open, then remove it.
const DRAIN_BEFORE_REMOVAL: &str = "first keep the Action and remove its Start grants so no new Proposal starts; requesters then finish or cancel the open ones, the operator can end the rest with `bregctl review-recovery cancel-proposal`, and the removal passes once none is open";

/// Name each Action whose open Proposals the candidate would strand, how many,
/// and how to resolve that case.
/// Why activation refused to block open Proposals whose `blocked` events
/// have no bound `url` destination. Action identifiers are authored
/// configuration; destination secrets and Proposal content never appear.
fn blocked_event_destinations_message(actions: &[String]) -> String {
    let actions = actions
        .iter()
        .map(|action| format!("`{action}`"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "activation would block open Proposals on {actions}, whose hooks deliver blocked events to a url destination this runtime configuration does not bind. Nothing was changed: the registry remains ready with no pinned target. Supply each hook's event destination under destinations.hooks in the runtime configuration, then run plan or apply again"
    )
}

fn stranded_proposals_message(
    stranded: &[registry_breg::proposal_retention::UnrecoverableProposals],
) -> String {
    use registry_breg::proposal_retention::ProposalRecoveryGap;
    let actions = stranded
        .iter()
        .map(|entry| {
            // A statement the migration may not make is not offered.
            let resubmit = |can_resubmit: bool| {
                if can_resubmit {
                    "state `openWork: resubmit` for the Action and end them with `bregctl review-recovery cancel-proposal`"
                } else {
                    "end the blocked ones with `bregctl review-recovery cancel-proposal`"
                }
            };
            let (cause, resolution) = match &entry.gap {
                ProposalRecoveryGap::ActionRemoved => (
                    "the candidate removes the Action".to_owned(),
                    DRAIN_BEFORE_REMOVAL.to_owned(),
                ),
                ProposalRecoveryGap::NotProposalMode => (
                    "the candidate no longer runs the Action as a Proposal".to_owned(),
                    DRAIN_BEFORE_REMOVAL.to_owned(),
                ),
                ProposalRecoveryGap::NoRecoveryGrant => (
                    "activation leaves them blocked, and no access profile holds Get on the Action, or none holds Cancel with Get or List".to_owned(),
                    "grant a profile Get, and a profile Cancel with Get or List (one profile may hold both), or, if none is blocked yet, leave the Action's definition unchanged".to_owned(),
                ),
                ProposalRecoveryGap::RecordTypeNotGranted {
                    record_type,
                    profiles,
                    can_resubmit,
                } => {
                    let profiles = profiles
                        .iter()
                        .map(|profile| format!("`{profile}`"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    (
                        format!("activation leaves them blocked, and they reference Record type `{record_type}`, which the Proposal grant of {profiles} does not name, so their requesters could neither read nor cancel them"),
                        format!("keep `{record_type}` in that grant's targets until they are closed, or {}", resubmit(*can_resubmit)),
                    )
                }
                ProposalRecoveryGap::RecordTypeRemoved {
                    record_type,
                    can_resubmit,
                } => (
                    format!("the candidate removes Record type `{record_type}`, which they reference, so no grant can let their requesters read or cancel them"),
                    format!("keep `{record_type}` in the registry and in the grant's targets until they are closed, or {}", resubmit(*can_resubmit)),
                ),
                ProposalRecoveryGap::DraftRecordTypeRemoved { record_type } => (
                    format!("the candidate removes Record type `{record_type}`, which these drafts reference"),
                    "keep the Record type until those drafts are cancelled: by their requesters, or by the operator with `bregctl review-recovery cancel-proposal` once the Action has no Start grant".to_owned(),
                ),
            };
            let proposals = if entry.open == 1 {
                "Proposal"
            } else {
                "Proposals"
            };
            format!(
                "`{}` has {} open {proposals}: {cause}; {resolution}",
                entry.action_id, entry.open
            )
        })
        .collect::<Vec<_>>()
        .join(". ");
    format!(
        "{actions}. Nothing was changed: the registry remains ready with no pinned target. `bregctl proposal-retention list` shows the open Proposals"
    )
}

fn source_failure(
    command: &'static str,
    diagnostic: Diagnostic,
    artifact: DiagnosticArtifact,
    action: SuggestedAction,
) -> FailureReport {
    FailureReport {
        ok: false,
        command,
        diagnostics: vec![tool_diagnostic(diagnostic, artifact, action)],
    }
}

fn capture_project_source(project_path: &Path) -> Result<CapturedProjectSource, Diagnostic> {
    let selected_project = canonicalize_project_path(project_path)?;
    capture_resolved_project_source(&selected_project)
}

/// Capture an already-selected physical project path without following aliases
/// again if a component changes between the caller's reads.
fn capture_resolved_project_source(
    project_path: &Path,
) -> Result<CapturedProjectSource, Diagnostic> {
    let project_directory = validate_project_directory(project_path)?;
    let project_bytes = read_bounded_source_file(
        &project_path.join("registry.yaml"),
        "breg.source.project-missing",
        "registry.yaml",
        AUTHORED_SOURCE_REDERIVATION_MAX_BYTES,
    )?;
    let project = parse_project_yaml(&project_bytes).map_err(first_diagnostic)?;
    let project_capture = load_project_planner_asset_files(&project_directory, &project)?;
    let mut diagnostics = project_capture.diagnostics;
    let project_assets = project_capture.assets;
    let modules = load_module_files(project_path, &project)?
        .into_iter()
        .map(|source| {
            let ModuleSource {
                id,
                bytes,
                directory,
            } = source;
            let module = parse_module_yaml(&bytes).map_err(first_diagnostic)?;
            ensure_module_id_matches_directory(&module.id, &id)?;
            let capture = load_module_asset_files(&directory, &id, &module)?;
            Ok(CapturedModuleSource {
                id,
                module,
                bytes,
                assets: capture.assets,
                diagnostics: capture.diagnostics,
            })
        })
        .collect::<Result<Vec<_>, Diagnostic>>()?;
    diagnostics.extend(
        modules
            .iter()
            .flat_map(|module| module.diagnostics.iter().cloned()),
    );
    ensure_every_lock_has_a_source(&project, &modules)?;
    Ok(CapturedProjectSource {
        project_path: project_path.to_path_buf(),
        project,
        project_bytes,
        project_assets,
        modules,
        diagnostics,
    })
}

fn capture_verified_package_source(
    package_path: &Path,
    shared: &registry_platform_config::package::VerifiedPackage,
) -> Result<CapturedProjectSource, PackageError> {
    let source_path = package_path.join("source");
    validate_project_directory(&source_path).map_err(|_| PackageError::Integrity)?;
    let project_bytes = read_bounded_source_file(
        &source_path.join("registry.yaml"),
        "breg.source.project-missing",
        "registry.yaml",
        AUTHORED_SOURCE_REDERIVATION_MAX_BYTES,
    )
    .map_err(|_| PackageError::Integrity)?;
    verify_captured_package_file(shared, "source/registry.yaml", &project_bytes)?;
    let project = parse_project_yaml(&project_bytes).map_err(|_| PackageError::Integrity)?;
    let modules = load_module_files(&source_path, &project)
        .map_err(|_| PackageError::Integrity)?
        .into_iter()
        .map(|source| {
            let ModuleSource {
                id,
                bytes,
                directory: _,
            } = source;
            verify_captured_package_file(
                shared,
                &format!("source/modules/{id}/module.yaml"),
                &bytes,
            )?;
            let module = parse_module_yaml(&bytes).map_err(|_| PackageError::Integrity)?;
            ensure_module_id_matches_directory(&module.id, &id)
                .map_err(|_| PackageError::Integrity)?;
            Ok(CapturedModuleSource {
                id,
                module,
                bytes,
                assets: Vec::new(),
                diagnostics: Vec::new(),
            })
        })
        .collect::<Result<Vec<_>, PackageError>>()?;
    ensure_every_lock_has_a_source(&project, &modules).map_err(|_| PackageError::Integrity)?;
    Ok(CapturedProjectSource {
        project_path: source_path,
        project,
        project_bytes,
        project_assets: Vec::new(),
        modules,
        diagnostics: Vec::new(),
    })
}

fn verify_captured_package_file(
    shared: &registry_platform_config::package::VerifiedPackage,
    relative: &str,
    bytes: &[u8],
) -> Result<(), PackageError> {
    let digest = registry_platform_config::sha256_uri(bytes);
    if shared.file_digest(relative).as_deref() == Some(digest.as_str()) {
        Ok(())
    } else {
        Err(PackageError::Integrity)
    }
}

fn verify_captured_package_sources(
    package_path: &Path,
    shared: &registry_platform_config::package::VerifiedPackage,
    source: &CapturedProjectSource,
) -> Result<(), PackageError> {
    let project_bytes = read_bounded_source_file(
        &source.project_path.join("registry.yaml"),
        "breg.source.project-missing",
        "registry.yaml",
        AUTHORED_SOURCE_REDERIVATION_MAX_BYTES,
    )
    .map_err(|_| PackageError::Integrity)?;
    verify_captured_package_file(shared, "source/registry.yaml", &project_bytes)?;
    for module in &source.modules {
        let relative = format!("source/modules/{}/module.yaml", module.id);
        let bytes = read_bounded_source_file(
            &package_path.join(&relative),
            "breg.source.module-missing",
            &relative,
            AUTHORED_SOURCE_REDERIVATION_MAX_BYTES,
        )
        .map_err(|_| PackageError::Integrity)?;
        verify_captured_package_file(shared, &relative, &bytes)?;
    }
    Ok(())
}

/// A module directory and the id its source declares are one name, so a rename
/// is reported by every command that reads the project, not only by locking.
fn ensure_module_id_matches_directory(
    declared_id: &str,
    directory_id: &str,
) -> Result<(), Diagnostic> {
    if declared_id == directory_id {
        return Ok(());
    }
    Err(diagnostic(
        "breg.source.module-id-mismatch",
        &format!("modules/{directory_id}/module.yaml"),
        "the module source id must match its directory name",
    ))
}

/// A lock without a source is a deleted module, reported the same way wherever
/// the project is read. Module ids stay out of the sentence.
fn ensure_every_lock_has_a_source(
    project: &RegistryProject,
    modules: &[CapturedModuleSource],
) -> Result<(), Diagnostic> {
    let discovered = modules
        .iter()
        .map(|module| module.id.as_str())
        .collect::<BTreeSet<_>>();
    if project
        .modules
        .iter()
        .any(|lock| !discovered.contains(lock.id.as_str()))
    {
        return Err(diagnostic(
            "breg.module.lock-source-missing",
            "project.modules",
            "every module lock must have a discovered module source",
        ));
    }
    Ok(())
}

fn capture_project_source_for_lock(
    project_path: &Path,
) -> Result<CapturedProjectSource, Diagnostic> {
    let project_directory = validate_project_directory(project_path)?;
    let project_bytes = read_bounded_source_file(
        &project_path.join("registry.yaml"),
        "breg.source.project-missing",
        "registry.yaml",
        AUTHORED_SOURCE_REDERIVATION_MAX_BYTES,
    )?;
    let project = parse_project_yaml(&project_bytes).map_err(first_diagnostic)?;
    let project_capture = load_project_planner_asset_files(&project_directory, &project)?;
    let mut diagnostics = project_capture.diagnostics;
    let project_assets = project_capture.assets;
    let mut locked = BTreeSet::new();
    for lock in &project.modules {
        if !locked.insert(lock.id.as_str()) {
            return Err(diagnostic(
                "breg.module.lock-duplicate",
                "project.modules",
                "module lock identifiers must be unique",
            ));
        }
    }
    let modules = discover_module_files(project_path)?
        .into_iter()
        .map(|source| {
            let ModuleSource {
                id: directory_id,
                bytes,
                directory,
            } = source;
            let module = parse_module_yaml(&bytes).map_err(first_diagnostic)?;
            ensure_module_id_matches_directory(&module.id, &directory_id)?;
            let capture = load_module_asset_files(&directory, &directory_id, &module)?;
            Ok(CapturedModuleSource {
                id: directory_id,
                module,
                bytes,
                assets: capture.assets,
                diagnostics: capture.diagnostics,
            })
        })
        .collect::<Result<Vec<_>, Diagnostic>>()?;
    diagnostics.extend(
        modules
            .iter()
            .flat_map(|module| module.diagnostics.iter().cloned()),
    );
    ensure_every_lock_has_a_source(&project, &modules)?;
    Ok(CapturedProjectSource {
        project_path: project_path.to_path_buf(),
        project,
        project_bytes,
        project_assets,
        modules,
        diagnostics,
    })
}

fn load_module_files(
    project_path: &Path,
    project: &RegistryProject,
) -> Result<Vec<ModuleSource>, Diagnostic> {
    let locked: std::collections::BTreeSet<&str> = project
        .modules
        .iter()
        .map(|module| module.id.as_str())
        .collect();
    let modules = read_module_directory_names(project_path)?;
    for id in &modules.names {
        if !locked.contains(id.as_str()) {
            return Err(diagnostic(
                "breg.source.modules-unlocked",
                "modules",
                "every authored module directory must be declared by the project module lock",
            ));
        }
    }
    read_module_yaml_files(modules)
}

/// The authored module directories a project holds, together with the `modules`
/// directory descriptor they were listed through, so the reads that follow open
/// each `module.yaml` under the directory that was listed rather than resolving
/// its pathname again. An absent `modules` directory means the project authored
/// none.
struct ModuleDirectories {
    directory: Option<SafeDir>,
    names: Vec<String>,
}

/// List the authored module directories a project holds, refusing an entry that
/// is not a directory or that traverses a symbolic link.
fn read_module_directory_names(project_path: &Path) -> Result<ModuleDirectories, Diagnostic> {
    let unreadable = || {
        diagnostic(
            "breg.source.modules-unreadable",
            "modules",
            "module sources cannot be read",
        )
    };
    let invalid = || {
        diagnostic(
            "breg.source.modules-invalid",
            "modules",
            "module sources must be directories and must not be symbolic links",
        )
    };
    let directory = match SafeDir::resolve(&project_path.join("modules")) {
        Ok(directory) => directory,
        Err(SafePathError::NotFound) => {
            return Ok(ModuleDirectories {
                directory: None,
                names: Vec::new(),
            });
        }
        Err(SafePathError::Unavailable) => return Err(unreadable()),
        Err(error) => {
            return Err(path_diagnostic(
                error,
                "breg.source.modules-invalid",
                "project",
                "the project directory is not available",
                "the project directory must be a directory and must not be a symbolic link",
            ));
        }
    };
    let mut names = Vec::new();
    for entry in directory.read_entries().map_err(|_| unreadable())? {
        // Finder metadata is not an authored module. Ignore only this exact
        // regular file; every other unexpected entry remains fail-closed.
        if entry.name == ".DS_Store" && entry.is_file {
            continue;
        }
        if entry.is_symlink || !entry.is_dir {
            return Err(invalid());
        }
        let Some(name) = entry.name.to_str() else {
            return Err(diagnostic(
                "breg.source.modules-invalid",
                "modules",
                "module source names must be valid UTF-8 identifiers",
            ));
        };
        names.push(name.to_owned());
    }
    names.sort();
    Ok(ModuleDirectories {
        directory: Some(directory),
        names,
    })
}

/// One authored module: its `module.yaml` bytes and the module directory
/// descriptor they were read through. The assets the module declares are read
/// through that same descriptor, so one captured module source never mixes
/// bytes from two trees.
struct ModuleSource {
    id: String,
    bytes: Vec<u8>,
    directory: SafeDir,
}

/// Read each listed module's `module.yaml` through the listed `modules`
/// directory, so the file read is the one under the directory whose entries
/// were checked, whatever the pathname reaches by now.
fn read_module_yaml_files(modules: ModuleDirectories) -> Result<Vec<ModuleSource>, Diagnostic> {
    let ModuleDirectories { directory, names } = modules;
    let Some(directory) = directory else {
        return Ok(Vec::new());
    };
    names
        .into_iter()
        .map(|id| {
            let report_path = format!("modules/{id}/module.yaml");
            let module_directory = directory.open_directory(OsStr::new(&id)).map_err(|error| {
                path_diagnostic(
                    error,
                    "breg.source.module-missing",
                    &report_path,
                    "the required authoring source is not available",
                    "authoring sources must be regular files and must not be symbolic links",
                )
            })?;
            let entry = SafeEntry::in_directory(module_directory, OsStr::new("module.yaml"));
            let bytes = read_bounded_source_entry(
                &entry,
                "breg.source.module-missing",
                &report_path,
                AUTHORED_SOURCE_REDERIVATION_MAX_BYTES,
            )?;
            Ok(ModuleSource {
                id,
                bytes,
                directory: entry.into_parent(),
            })
        })
        .collect()
}

fn discover_module_files(project_path: &Path) -> Result<Vec<ModuleSource>, Diagnostic> {
    read_module_yaml_files(read_module_directory_names(project_path)?)
}

fn load_project_planner_asset_files(
    project_directory: &SafeDir,
    project: &RegistryProject,
) -> Result<CapturedAssets, Diagnostic> {
    let mut paths = BTreeMap::new();
    for (action, hook) in registry_breg::proposal_hooks::source_hooks(&project.actions) {
        collect_hook_script(
            Some(&hook.handler),
            &format!("actions[{action}].execution.proposal.hooks[{}]", hook.id),
            &mut paths,
        );
    }
    for function in &project.functions {
        let location = format!("actionPlans[{}].source", function.id);
        paths.insert(function.source.clone(), location);
    }
    for entity in &project.entities {
        for hook in &entity.hooks {
            collect_hook_script(
                hook.handler.as_ref(),
                &format!("recordTypes[{}].hooks[{}]", entity.id, hook.id),
                &mut paths,
            );
        }
    }
    let mut capture = load_planner_asset_files(project_directory, paths)?;
    let assets = &mut capture.assets;
    for provider in &project.evidence_providers {
        let location = format!("evidenceProviders[{}].contracts", provider.id);
        if !registry_breg::action_evidence_contracts::valid_contract_path(&provider.contracts) {
            return Err(diagnostic(
                "breg.source.evidence-contract-path-unsafe",
                &location,
                "Evidence contracts require normalized project-relative JSON paths",
            ));
        }
        let entry = open_asset_entry(
            project_directory,
            &provider.contracts,
            || {
                diagnostic(
                    "breg.source.evidence-contract-path-unsafe",
                    &location,
                    "Evidence contracts require normalized project-relative JSON paths",
                )
            },
            |error| {
                path_diagnostic(
                    error,
                    "breg.source.evidence-contract-missing",
                    &location,
                    "the required Evidence contract is unavailable",
                    "Evidence contracts must be regular files without symbolic links",
                )
            },
        )?;
        let bytes = read_bounded_source_entry(
            &entry,
            "breg.source.evidence-contract-missing",
            &location,
            registry_breg::action_evidence_contracts::MAX_EVIDENCE_CONTRACT_BYTES as u64,
        )?;
        if !assets.iter().any(|asset| asset.path == provider.contracts) {
            assets.push(CapturedModuleAssetSource {
                path: provider.contracts.clone(),
                bytes,
            });
        }
    }
    assets.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(capture)
}

/// Read a module's declared assets through the module directory descriptor the
/// module source was read from, so a `modules` ancestor replaced between the
/// listing and these reads cannot mix another tree's bytes into one captured
/// module.
fn load_module_asset_files(
    module_directory: &SafeDir,
    module_id: &str,
    module: &RegistryModule,
) -> Result<CapturedAssets, Diagnostic> {
    let mut paths = BTreeSet::new();
    for entity in &module.entities {
        for derived in &entity.derived {
            validate_module_sql_asset_path(module_id, &derived.sql)?;
            if !paths.insert(derived.sql.clone()) {
                return Err(diagnostic(
                    "breg.source.module-asset-duplicate",
                    &format!("modules/{module_id}/module.yaml"),
                    "derived SQL assets must be unique within a module",
                ));
            }
        }
    }
    for extension in &module.extend_entities {
        for derived in &extension.derived {
            validate_module_sql_asset_path(module_id, &derived.sql)?;
            if !paths.insert(derived.sql.clone()) {
                return Err(diagnostic(
                    "breg.source.module-asset-duplicate",
                    &format!("modules/{module_id}/module.yaml"),
                    "derived SQL assets must be unique within a module",
                ));
            }
        }
    }
    let mut assets = paths
        .into_iter()
        .map(|path| {
            let report_path = format!("modules/{module_id}/{path}");
            let entry = open_asset_entry(
                module_directory,
                &path,
                || module_asset_path_diagnostic(module_id),
                |error| {
                    path_diagnostic(
                        error,
                        "breg.source.module-asset-missing",
                        &report_path,
                        "the required authoring source is not available",
                        "authoring sources must be regular files and must not be symbolic links",
                    )
                },
            )?;
            let bytes = read_bounded_source_entry(
                &entry,
                "breg.source.module-asset-missing",
                &report_path,
                MAX_DERIVED_SQL_ASSET_BYTES,
            )?;
            if bytes.is_empty() {
                return Err(diagnostic(
                    "breg.source.module-asset-bounds",
                    &format!("modules/{module_id}/{path}"),
                    "derived SQL assets must be non-empty bounded regular files",
                ));
            }
            Ok(CapturedModuleAssetSource { path, bytes })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut planner_paths = BTreeMap::new();
    for (action, hook) in registry_breg::proposal_hooks::source_hooks(&module.actions) {
        collect_hook_script(
            Some(&hook.handler),
            &format!(
                "modules[{module_id}].actions[{action}].execution.proposal.hooks[{}]",
                hook.id
            ),
            &mut planner_paths,
        );
    }
    for function in &module.functions {
        let location = format!("modules[{module_id}].actionPlans[{}].source", function.id);
        planner_paths.insert(function.source.clone(), location);
    }
    for entity in &module.entities {
        for hook in &entity.hooks {
            collect_hook_script(
                hook.handler.as_ref(),
                &format!(
                    "modules[{module_id}].recordTypes[{}].hooks[{}]",
                    entity.id, hook.id
                ),
                &mut planner_paths,
            );
        }
    }
    for extension in &module.extend_entities {
        for hook in &extension.hooks {
            collect_hook_script(
                hook.handler.as_ref(),
                &format!(
                    "modules[{module_id}].extendRecordTypes[{}].hooks[{}]",
                    extension.entity, hook.id
                ),
                &mut planner_paths,
            );
        }
    }
    let planner_capture = load_planner_asset_files(module_directory, planner_paths)?;
    assets.extend(planner_capture.assets);
    assets.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(CapturedAssets {
        assets,
        diagnostics: planner_capture.diagnostics,
    })
}

fn collect_hook_script(
    handler: Option<&HookHandlerSource>,
    declaring_path: &str,
    planner_paths: &mut BTreeMap<String, String>,
) {
    if let Some(HookHandlerSource::Rhai { script, .. }) = handler {
        planner_paths.insert(script.clone(), format!("{declaring_path}.handler.script"));
    }
}

/// Read the Rhai planner scripts declared by one authoring source through the
/// descriptor of the directory that source was read from, so the scripts come
/// from the tree the declaring file came from.
fn load_planner_asset_files(
    origin: &SafeDir,
    paths: BTreeMap<String, String>,
) -> Result<CapturedAssets, Diagnostic> {
    let mut capture = CapturedAssets::default();
    for (path, declaring_path) in paths {
        validate_rhai_planner_asset_path(&declaring_path, &path)?;
        let entry = match open_asset_entry(
            origin,
            &path,
            || planner_asset_path_diagnostic(&declaring_path),
            |error| {
                let mut diagnostic = path_diagnostic(
                    error,
                    "breg.source.planner-asset-missing",
                    &declaring_path,
                    "the required authoring source is not available",
                    "authoring sources must be regular files and must not be symbolic links",
                );
                diagnostic.message.push_str(&format!(
                        "; referenced Rhai script: {path:?}, relative to its declaring project or module"
                    ));
                diagnostic
            },
        ) {
            Ok(entry) => entry,
            Err(error) if error.code == "breg.source.planner-asset-missing" => {
                capture.diagnostics.push(error);
                continue;
            }
            Err(mut error) => {
                error.message.push_str(&format!(
                    "; referenced Rhai script: {path:?}, relative to its declaring project or module"
                ));
                return Err(error);
            }
        };
        let bytes = match read_bounded_source_entry(
            &entry,
            "breg.source.planner-asset-missing",
            &declaring_path,
            MAX_RHAI_PLANNER_SOURCE_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(mut error) if error.code == "breg.source.planner-asset-missing" => {
                error.message.push_str(&format!(
                    "; referenced Rhai script: {path:?}, relative to its declaring project or module"
                ));
                capture.diagnostics.push(error);
                continue;
            }
            Err(mut error) => {
                error.message.push_str(&format!(
                    "; referenced Rhai script: {path:?}, relative to its declaring project or module"
                ));
                return Err(error);
            }
        };
        if bytes.is_empty() {
            return Err(diagnostic(
                "breg.source.planner-asset-bounds",
                &declaring_path,
                &format!(
                    "referenced Rhai script {path:?} must be a non-empty bounded regular file"
                ),
            ));
        }
        capture
            .assets
            .push(CapturedModuleAssetSource { path, bytes });
    }
    Ok(capture)
}

/// Open an asset named relative to an authoring origin through that origin's
/// held directory descriptor.
///
/// Every component is opened with `openat` and `O_NOFOLLOW`, and a path that is
/// absolute, climbs with `..`, or carries a prefix is refused rather than
/// walked, so the asset read reaches the tree the declaring source was read
/// from and no other.
fn open_asset_entry(
    origin: &SafeDir,
    asset_path: &str,
    unsafe_path: impl Fn() -> Diagnostic,
    unavailable: impl Fn(SafePathError) -> Diagnostic,
) -> Result<SafeEntry, Diagnostic> {
    let mut names = Vec::new();
    for component in Path::new(asset_path).components() {
        match component {
            Component::Normal(name) => names.push(name),
            _ => return Err(unsafe_path()),
        }
    }
    let name = names.pop().ok_or_else(&unsafe_path)?;
    let mut directory = origin.try_clone().map_err(&unavailable)?;
    for part in names {
        directory = directory.open_directory(part).map_err(&unavailable)?;
    }
    Ok(SafeEntry::in_directory(directory, name))
}

fn validate_rhai_planner_asset_path(
    declaring_path: &str,
    asset_path: &str,
) -> Result<(), Diagnostic> {
    if asset_path.is_empty()
        || asset_path.len() > MAX_RHAI_PLANNER_PATH_BYTES
        || asset_path.contains('\\')
        || asset_path.ends_with('/')
        || !asset_path.ends_with(".rhai")
    {
        return Err(planner_asset_path_diagnostic(declaring_path));
    }
    let path = Path::new(asset_path);
    let components = path.components().collect::<Vec<_>>();
    if path.is_absolute()
        || components.len() > 12
        || components
            .iter()
            .any(|component| !matches!(component, Component::Normal(_)))
        || path.to_str() != Some(asset_path)
        || components
            .iter()
            .filter_map(|component| match component {
                Component::Normal(component) => component.to_str(),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/")
            != asset_path
    {
        return Err(planner_asset_path_diagnostic(declaring_path));
    }
    Ok(())
}

fn planner_asset_path_diagnostic(declaring_path: &str) -> Diagnostic {
    diagnostic(
        "breg.source.planner-asset-path-unsafe",
        declaring_path,
        "Rhai planner scripts must use bounded declaring-origin-relative .rhai paths",
    )
}

fn validate_module_sql_asset_path(module_id: &str, asset_path: &str) -> Result<(), Diagnostic> {
    if asset_path.is_empty()
        || asset_path.len() > 512
        || asset_path.contains('\\')
        || asset_path.ends_with('/')
        || !asset_path.ends_with(".sql")
    {
        return Err(module_asset_path_diagnostic(module_id));
    }
    let path = Path::new(asset_path);
    let components = path.components().collect::<Vec<_>>();
    if path.is_absolute()
        || components.len() > 12
        || components
            .iter()
            .any(|component| !matches!(component, Component::Normal(_)))
        || path.to_str() != Some(asset_path)
        || components
            .iter()
            .filter_map(|component| match component {
                Component::Normal(component) => component.to_str(),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/")
            != asset_path
    {
        return Err(module_asset_path_diagnostic(module_id));
    }
    Ok(())
}

fn module_asset_path_diagnostic(module_id: &str) -> Diagnostic {
    diagnostic(
        "breg.source.module-asset-path-unsafe",
        &format!("modules/{module_id}/module.yaml"),
        "derived SQL assets must be bounded module-relative .sql paths",
    )
}
/// Runtime configuration shared by PublicSchema initialization and the generic
/// operator fixture. The minimal template owns its smaller runtime example.
const INIT_RUNTIME_EXAMPLE: &[u8] = include_bytes!(
    "../../../products/breg/fixtures/generic-operator-workflows/runtime.example.yaml"
);

/// The media type an initialized project's file is reported with.
fn init_media_type(path: &str) -> &'static str {
    if path.ends_with(".md") {
        "text/markdown"
    } else if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".txt") {
        "text/plain"
    } else {
        "text/yaml"
    }
}

/// Writes `locks` into the authored project source.
///
/// When the authored lock entries already name the same module ids, only the
/// locked values move, so the version and digest lines are patched where they stand and every
/// comment an author wrote inside the `modules` block survives. A project that gained or lost a
/// module, or whose `modules` block is not the ordinary block list the in-place patch understands,
/// has the whole block rewritten instead: that normalizes the entries a lock refresh has to
/// reorder, at the cost of the comments between them. An existing flow-style `modules`
/// mapping is replaced within its shared-reader span, preserving the enclosing mapping.
fn render_project_module_locks(
    original: &[u8],
    authored: &[ModuleLockSource],
    locks: &[ModuleLockSource],
) -> Result<Vec<u8>, Diagnostic> {
    if let Some(patched) = module_lock_patch::patch_flow_module_locks(original, locks) {
        return Ok(patched);
    }
    let same_modules = authored.len() == locks.len()
        && authored
            .iter()
            .zip(locks)
            .all(|(authored, lock)| authored.id == lock.id);
    if same_modules {
        if let Some(patched) = module_lock_patch::patch_module_locks(original, locks) {
            return Ok(patched);
        }
    }
    render_project_with_module_locks(original, locks)
}

fn render_project_with_module_locks(
    original: &[u8],
    locks: &[ModuleLockSource],
) -> Result<Vec<u8>, Diagnostic> {
    let original = std::str::from_utf8(original).map_err(|_| {
        diagnostic(
            "module.lock.render-failed",
            "registry.yaml",
            "the project module locks could not be rendered",
        )
    })?;
    let mut rendered = replace_top_level_modules_block(original, &module_locks_yaml(locks));
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    parse_project_yaml(rendered.as_bytes()).map_err(|_| {
        diagnostic(
            "module.lock.render-failed",
            "registry.yaml",
            "the project module locks could not be rendered",
        )
    })?;
    Ok(rendered.into_bytes())
}

fn replace_top_level_modules_block(source: &str, replacement: &str) -> String {
    let lines = source.split_inclusive('\n').collect::<Vec<_>>();
    let start = lines
        .iter()
        .position(|line| top_level_key(line) == Some("modules"));
    let Some(start) = start else {
        let mut rendered = source.trim_end_matches('\n').to_owned();
        if !rendered.is_empty() {
            rendered.push_str("\n\n");
        }
        rendered.push_str(replacement);
        return rendered;
    };
    let end = lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .find(|(_, line)| top_level_key(line).is_some())
        .map(|(index, _)| index)
        .unwrap_or(lines.len());
    let mut rendered = String::new();
    rendered.push_str(&lines[..start].concat());
    rendered.push_str(replacement);
    if end < lines.len() {
        if !rendered.ends_with("\n\n") {
            rendered.push('\n');
        }
        rendered.push_str(&lines[end..].concat());
    }
    rendered
}

fn top_level_key(line: &str) -> Option<&str> {
    if line.starts_with(char::is_whitespace) || line.starts_with('#') {
        return None;
    }
    let trimmed = line.trim_end();
    let (key, _) = trimmed.split_once(':')?;
    if key.is_empty()
        || key
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'_'))
    {
        return None;
    }
    Some(key)
}

/// The `modules` mapping, one entry per module id in id order.
fn module_locks_yaml(locks: &[ModuleLockSource]) -> String {
    if locks.is_empty() {
        return String::from("modules: {}\n");
    }
    let mut sorted = locks.iter().collect::<Vec<_>>();
    sorted.sort_by(|left, right| left.id.cmp(&right.id));
    let mut rendered = String::from("modules:\n");
    for lock in sorted {
        rendered.push_str("  ");
        rendered.push_str(&yaml_string(&lock.id));
        rendered.push_str(":\n    version: ");
        rendered.push_str(&yaml_string(&lock.version));
        if let Some(digest) = &lock.digest {
            rendered.push_str("\n    digest: ");
            rendered.push_str(&yaml_string(digest));
        }
        rendered.push('\n');
    }
    rendered
}

fn yaml_string(value: &str) -> String {
    serde_json::to_string(value).expect("string serialization cannot fail")
}

fn write_project_registry(
    project_path: &Path,
    original: &[u8],
    updated: &[u8],
) -> Result<(), Diagnostic> {
    let write_failed = || {
        diagnostic(
            "module.lock.write-failed",
            "registry.yaml",
            "the project module locks could not be written",
        )
    };
    // Resolve once, then reread, stage, and rename through that descriptor, so
    // the file whose bytes are compared is the file that is replaced.
    let destination = SafeEntry::resolve(&project_path.join("registry.yaml")).map_err(|error| {
        path_diagnostic(
            error,
            "module.lock.write-failed",
            "registry.yaml",
            "the project directory is not available",
            "the project directory must be a directory and must not be a symbolic link",
        )
    })?;
    let current = read_bounded_source_entry(
        &destination,
        "breg.source.project-missing",
        "registry.yaml",
        AUTHORED_SOURCE_REDERIVATION_MAX_BYTES,
    )?;
    if current != original {
        return Err(diagnostic(
            "module.lock.concurrent-change",
            "registry.yaml",
            "the project source changed before module locks could be written",
        ));
    }
    let parent = destination.parent();
    let temporary = OsString::from(format!(
        ".bregctl-lock-{}-{}.tmp",
        std::process::id(),
        STAGING_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let write_result = (|| {
        let mut file = parent
            .create_new(&temporary, 0o666)
            .map_err(|_| write_failed())?;
        file.write_all(updated).map_err(|_| write_failed())?;
        file.sync_all().map_err(|_| write_failed())?;
        destination
            .replace_from(&temporary)
            .map_err(|_| write_failed())
    })();
    if write_result.is_err() {
        let _ = parent.remove_file(&temporary);
    }
    write_result
}

impl ArtifactSelector {
    fn selects(self, path: &str) -> bool {
        match self {
            ArtifactSelector::Openapi => path == "generated/openapi.json",
            ArtifactSelector::Schemas => {
                path.starts_with("generated/schemas/")
                    || path.starts_with("generated/event-schemas/")
                    || path.starts_with("generated/action-schemas/")
                    || path.starts_with("generated/review-context-schemas/")
            }
            ArtifactSelector::Actions => {
                path == "generated/action-contracts.json"
                    || path == "generated/action-contracts.schema.json"
                    || path.starts_with("generated/action-schemas/")
            }
            ArtifactSelector::Manifest => path.starts_with("generated/manifest/"),
            ArtifactSelector::Metadata => path == "generated/metadata/registry.json",
            ArtifactSelector::Sql => path == "generated/postgres/schema.sql",
            ArtifactSelector::EvidenceSource
            | ArtifactSelector::Odrl
            | ArtifactSelector::IdentityFacts
            | ArtifactSelector::ExternalSourceFacts => false,
            ArtifactSelector::Sdk => {
                path.starts_with("generated/sdk/")
                    || path.starts_with("generated/review-context-schemas/")
            }
        }
    }

    fn name(self) -> String {
        self.to_possible_value()
            .expect("artifact selections are visible")
            .get_name()
            .to_owned()
    }
}

fn selected_artifacts(
    artifacts: &GeneratedArtifacts,
    selector: ArtifactSelector,
) -> Result<Vec<GeneratedArtifact>, Diagnostic> {
    let selected: Vec<_> = artifacts
        .entries()
        .values()
        .filter(|artifact| selector.selects(&artifact.path))
        .cloned()
        .collect();
    if selected.is_empty() {
        let available = ArtifactSelector::value_variants()
            .iter()
            .filter(|candidate| {
                artifacts
                    .entries()
                    .values()
                    .any(|artifact| candidate.selects(&artifact.path))
            })
            .map(|candidate| candidate.name())
            .collect::<Vec<_>>();
        let available = if available.is_empty() {
            "none".to_owned()
        } else {
            available.join(", ")
        };
        return Err(diagnostic(
            "artifact.selection.empty",
            "artifacts",
            &format!(
                "this compiled project produces no {} artifact; it produces: {available}",
                selector.name()
            ),
        ));
    }
    Ok(selected)
}

fn artifact_report(path: &str, media_type: &str, bytes: &[u8]) -> ArtifactReport {
    use sha2::{Digest, Sha256};

    ArtifactReport {
        path: path.to_owned(),
        media_type: media_type.to_owned(),
        sha256: hex_lower(&Sha256::digest(bytes)),
        byte_length: bytes.len(),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    encoded
}

fn explain_model(compiled: &CompiledRegistry) -> serde_json::Result<Value> {
    let mut inspection = registry_breg::artifacts::inspect_registry(compiled);
    inspection["version"] = json!(compiled.version());
    inspection["moduleOrder"] = json!(compiled.module_order());
    inspection["moduleClosure"] = json!(compiled.module_closure());
    inspection["requiresPostgis"] = json!(compiled.ddl().requires_postgis);
    if !compiled.external_views().is_empty() {
        inspection["externalViews"] =
            registry_breg::artifacts::inspect_external_views(compiled.external_views());
    }
    Ok(inspection)
}

fn explain_proposals(compiled: &CompiledRegistry) -> serde_json::Result<Value> {
    Ok(json!({"actions": compiled.actions().actions.iter()
        .filter(|action| action.execution.is_proposal())
        .map(registry_breg::artifacts::inspect_action).collect::<Vec<_>>()}))
}

fn explain_routes(compiled: &CompiledRegistry) -> serde_json::Result<Value> {
    // The explain payload mixes independently owned route shapes in one array,
    // so every route needs an explicit `type`
    // discriminator. It is distinct from `actionRouteKind`, which says which action
    // route a record is rather than which shape it has. The field lives here, not on
    // `CompiledRoute` or `CompiledActionRoute`: both are `deny_unknown_fields` types
    // that round-trip through package inventories, and `CompiledActionRoute` is also
    // byte-compared as the generated `compiled/actions.json`.
    let mut value = serde_json::to_value(compiled.routes())?;
    let routes = value
        .get_mut("routes")
        .and_then(Value::as_array_mut)
        .expect("compiled routes serialize with a routes array");
    for route in routes.iter_mut() {
        route
            .as_object_mut()
            .expect("compiled routes serialize as objects")
            .insert("type".to_string(), Value::from("record"));
    }
    routes.extend(compiled.actions().routes.iter().map(|route| {
        json!({
            "type": "action",
            "id": route.id,
            "actionId": route.action_id,
            "actionRouteKind": if route.operation == registry_breg::contract::Operation::Start { "start" } else { action_route_kind_wire_name(route.kind) },
            "method": route.method,
            "path": route.path,
            "operation": operation_wire_name(route.operation),
            "accessProfiles": route.access_profiles,
            "defaultAccessProfile": route.default_access_profile,
            "requiresIdempotencyKey": matches!(route.kind, registry_breg::model::ActionRouteKind::Invoke),
        })
    }));
    // Proposal instance and statistics operations already have one owning
    // contract in the generated OpenAPI. Project that inventory instead of
    // maintaining another route table here.
    let openapi: Value = serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/openapi.json")
            .expect("the compiler emits its OpenAPI contract")
            .bytes,
    )?;
    for (path, item) in openapi["paths"]
        .as_object()
        .expect("OpenAPI paths are an object")
    {
        for (method, operation) in item.as_object().expect("OpenAPI path items are objects") {
            let Some(id) = operation.get("operationId").and_then(Value::as_str) else {
                continue;
            };
            let route_type = if id.starts_with("proposals.") {
                "proposal"
            } else if id.starts_with("statistics.") {
                "statistics"
            } else {
                continue;
            };
            let parameters = operation["parameters"]
                .as_array()
                .expect("governed operations carry parameters");
            let requires_header = |name: &str| {
                parameters.iter().any(|parameter| {
                    parameter["in"] == "header"
                        && parameter["name"] == name
                        && parameter["required"] == true
                })
            };
            routes.push(json!({
                "type": route_type, "id": id, "method": method.to_uppercase(), "path": path,
                "accessProfiles": operation["x-registry-accessProfiles"],
                "defaultAccessProfile": operation["x-registry-defaultAccessProfile"],
                "requiresIdempotencyKey": requires_header("Idempotency-Key"),
                "requiresIfMatch": requires_header("If-Match"),
            }));
        }
    }
    Ok(value)
}

fn explain_actions(compiled: &CompiledRegistry) -> serde_json::Result<Value> {
    let mut inspection = registry_breg::artifacts::inspect_registry(compiled);
    // Record presentation and event descriptors belong to the model report.
    for record in inspection["recordTypes"]
        .as_array_mut()
        .expect("record inventory is an array")
    {
        let record = record
            .as_object_mut()
            .expect("record inventory entry is an object");
        record.remove("presentation");
        record.remove("eventRecord");
    }
    Ok(inspection)
}

fn explain_queries(compiled: &CompiledRegistry) -> serde_json::Result<Value> {
    let operations = compiled
        .queries()
        .operations
        .iter()
        .map(|operation| {
            let entity = compiled.entities().get(&operation.entity_id);
            let api_fields = entity
                .map(|entity| {
                    operation
                        .projection_fields
                        .iter()
                        .filter_map(|field_id| {
                            query_field_summary(field_id, query_field_identity(entity, field_id))
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let filterable = entity
                .map(|entity| {
                    operation
                        .filter_fields
                        .iter()
                        .filter_map(|field| {
                            let identity = query_field_summary(
                                &field.field,
                                query_field_identity(entity, &field.field),
                            )?;
                            Some(json!({
                                "apiName": identity["apiName"],
                                "field": &field.field,
                                "fieldType": identity["fieldType"],
                                "operators": &field.operators,
                                "wireOperators": wire_filter_operators(&field.operators),
                                "examples": filter_examples(
                                    identity["apiName"].as_str().expect("api name is a string"),
                                    query_field_identity(entity, &field.field)
                                        .expect("field identity was already resolved")
                                        .field_type,
                                    &field.operators,
                                ),
                            }))
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let sortable = entity
                .map(|entity| {
                    operation
                        .sort_fields
                        .iter()
                        .filter_map(|field| {
                            let identity = query_field_summary(
                                &field.field,
                                query_field_identity(entity, &field.field),
                            )?;
                            Some(json!({
                                "apiName": identity["apiName"],
                                "field": &field.field,
                                "fieldType": identity["fieldType"],
                                "directions": &field.directions,
                                "examples": [format!("$orderby={}", identity["apiName"].as_str().expect("api name is a string"))],
                            }))
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let selectors = entity
                .map(|entity| {
                    operation
                        .selector_fields
                        .iter()
                        .filter_map(|field| {
                            query_field_summary(field, query_field_identity(entity, field))
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let mut rendered = json!({
                "id": operation.id,
                "routeId": operation.route_id,
                "profile": operation.profile_id,
                "recordType": operation.entity_id,
                "kind": operation.kind,
                "apiFields": api_fields,
                "filterable": filterable,
                "sortable": sortable,
                "allowCount": operation.allow_count,
                "selectors": selectors,
                "readPath": operation.read_path,
                "wire": {
                    "select": "$select",
                    "filter": "$filter",
                    "orderBy": "$orderby",
                    "pageSize": "limit",
                    "count": "$count",
                    "cursor": "cursor",
                    "accessProfile": "accessProfile",
                    "asOf": "asOf",
                },
                "bounds": {
                    "maximumPageSize": operation.max_page_size,
                    "maximumTop": registry_breg::query::MAX_TOP,
                    "maximumSelectedFields": registry_breg::query::MAX_SELECTED_FIELDS,
                    "maximumFilterPayloadBytes": registry_breg::query::MAX_QUERY_PAYLOAD_BYTES,
                    "maximumFilterDepth": registry_breg::query::MAX_FILTER_DEPTH,
                    "maximumFilterNodes": registry_breg::query::MAX_FILTER_NODES,
                    "maximumFilterPredicates": registry_breg::query::MAX_FILTER_PREDICATES,
                    "maximumInValues": registry_breg::query::MAX_IN_VALUES,
                }
            });
            if let Some(bbox) = operation.spatial.as_ref().and_then(|spatial| spatial.bbox.as_ref()) {
                let api_name = entity
                    .and_then(|entity| query_field_identity(entity, &bbox.geometry_field))
                    .map(|identity| identity.api_name)
                    .unwrap_or(&bbox.geometry_field);
                rendered["spatialQueries"] = json!({"bbox": {
                    "field": bbox.geometry_field,
                    "apiName": api_name,
                    "maximumLongitudeSpanDegrees": bbox.maximum_longitude_span_degrees,
                    "maximumLatitudeSpanDegrees": bbox.maximum_latitude_span_degrees,
                    "coordinateReferenceSystem": "CRS84",
                    "requiresPostgis": true
                }});
                rendered["wire"]["bbox"] = json!("bbox");
                if let Some(collection_id) = operation.gis_collection_id() {
                    rendered["gis"] = json!({
                        "collectionId": collection_id,
                        "collectionPath": format!("/v1/gis/collections/{collection_id}"),
                        "itemsPath": format!("/v1/gis/collections/{collection_id}/items"),
                        "accessProfile": operation.profile_id,
                        "representation": "application/geo+json"
                    });
                }
            }
            rendered
        })
        .collect::<Vec<_>>();
    serde_json::to_value(json!({ "operations": operations }))
}

fn query_field_identity<'a>(
    entity: &'a registry_breg::model::CompiledEntity,
    field_id: &str,
) -> Option<QueryFieldIdentity<'a>> {
    entity
        .stored_fields
        .iter()
        .find(|field| field.logical.id == field_id)
        .map(|field| QueryFieldIdentity {
            api_name: &field.logical.api_name,
            source_kind: "stored",
            field_type: &field.logical.field_type,
        })
        .or_else(|| {
            entity
                .derived_fields
                .get(field_id)
                .map(|field| QueryFieldIdentity {
                    api_name: &field.logical.api_name,
                    source_kind: "derived",
                    field_type: &field.logical.field_type,
                })
        })
}

fn action_route_kind_wire_name(kind: registry_breg::model::ActionRouteKind) -> &'static str {
    match kind {
        registry_breg::model::ActionRouteKind::Availability => "availability",
        registry_breg::model::ActionRouteKind::Invoke => "invoke",
        registry_breg::model::ActionRouteKind::TargetConditions => "target-conditions",
    }
}

fn operation_wire_name(operation: registry_breg::contract::Operation) -> &'static str {
    match operation {
        registry_breg::contract::Operation::Create => "create",
        registry_breg::contract::Operation::Get => "get",
        registry_breg::contract::Operation::Lookup => "lookup",
        registry_breg::contract::Operation::List => "list",
        registry_breg::contract::Operation::Patch => "patch",
        registry_breg::contract::Operation::Tombstone => "tombstone",
        registry_breg::contract::Operation::Batch => "batch",
        registry_breg::contract::Operation::Revisions => "revisions",
        registry_breg::contract::Operation::Invoke => "invoke",
        registry_breg::contract::Operation::Start => "start",
        registry_breg::contract::Operation::Snapshot => "snapshot",
        registry_breg::contract::Operation::Import => "import",
        registry_breg::contract::Operation::Reference => "reference",
    }
}

struct QueryFieldIdentity<'a> {
    api_name: &'a str,
    source_kind: &'static str,
    field_type: &'a FieldTypeSource,
}

fn query_field_summary(field_id: &str, resolved: Option<QueryFieldIdentity<'_>>) -> Option<Value> {
    let resolved = resolved?;
    Some(json!({
        "field": field_id,
        "apiName": resolved.api_name,
        "sourceKind": resolved.source_kind,
        "fieldType": resolved.field_type,
    }))
}

fn wire_filter_operators(
    operators: &[registry_breg::model::CompiledQueryFilterOperator],
) -> Vec<&'static str> {
    let mut wire = BTreeSet::new();
    for operator in operators {
        match operator {
            registry_breg::model::CompiledQueryFilterOperator::Equals => {
                wire.insert("eq");
                wire.insert("ne");
            }
            registry_breg::model::CompiledQueryFilterOperator::In => {
                wire.insert("in");
            }
            registry_breg::model::CompiledQueryFilterOperator::Range => {
                wire.insert("ge");
                wire.insert("gt");
                wire.insert("le");
                wire.insert("lt");
            }
            registry_breg::model::CompiledQueryFilterOperator::IsNull => {
                wire.insert("eq null");
            }
            registry_breg::model::CompiledQueryFilterOperator::IsNotNull => {
                wire.insert("ne null");
            }
            registry_breg::model::CompiledQueryFilterOperator::Prefix => {
                wire.insert("startswith");
            }
            registry_breg::model::CompiledQueryFilterOperator::Contains => {
                wire.insert("contains");
            }
            registry_breg::model::CompiledQueryFilterOperator::Within => {
                wire.insert("within");
            }
        }
    }
    wire.into_iter().collect()
}

fn filter_examples(
    api_name: &str,
    field_type: &FieldTypeSource,
    operators: &[registry_breg::model::CompiledQueryFilterOperator],
) -> Vec<String> {
    operators
        .iter()
        .filter_map(|operator| filter_example(api_name, field_type, *operator))
        .collect()
}

fn filter_example(
    api_name: &str,
    field_type: &FieldTypeSource,
    operator: registry_breg::model::CompiledQueryFilterOperator,
) -> Option<String> {
    match operator {
        registry_breg::model::CompiledQueryFilterOperator::Equals => {
            let first = filter_literal(field_type)?;
            Some(format!("$filter={api_name} eq {first}"))
        }
        registry_breg::model::CompiledQueryFilterOperator::In => {
            let first = filter_literal(field_type)?;
            let second = alternate_filter_literal(field_type)?;
            Some(format!("$filter={api_name} in ({first},{second})"))
        }
        registry_breg::model::CompiledQueryFilterOperator::Range => {
            let first = filter_literal(field_type)?;
            Some(format!("$filter={api_name} ge {first}"))
        }
        registry_breg::model::CompiledQueryFilterOperator::IsNull => {
            Some(format!("$filter={api_name} eq null"))
        }
        registry_breg::model::CompiledQueryFilterOperator::IsNotNull => {
            Some(format!("$filter={api_name} ne null"))
        }
        registry_breg::model::CompiledQueryFilterOperator::Prefix => {
            let first = filter_literal(field_type)?;
            Some(format!("$filter=startswith({api_name},{first})"))
        }
        registry_breg::model::CompiledQueryFilterOperator::Contains => {
            let first = filter_literal(field_type)?;
            Some(format!("$filter=contains({api_name},{first})"))
        }
        registry_breg::model::CompiledQueryFilterOperator::Within => {
            let first = filter_literal(field_type)?;
            Some(format!("$filter=within({api_name},{first})"))
        }
    }
}

fn filter_literal(field_type: &FieldTypeSource) -> Option<String> {
    match field_type {
        FieldTypeSource::Boolean => Some("true".to_owned()),
        FieldTypeSource::String {
            min_length,
            max_length,
        } => quoted_example_string(*min_length, *max_length),
        FieldTypeSource::Text { max_length } => quoted_example_string(0, *max_length),
        FieldTypeSource::Int64 => Some("1".to_owned()),
        FieldTypeSource::Decimal {
            precision,
            scale,
            minimum,
            maximum,
        } => decimal_example_literal(*precision, *scale, minimum.as_deref(), maximum.as_deref()),
        FieldTypeSource::Date => Some("'2026-01-02'".to_owned()),
        FieldTypeSource::Timestamp => Some("'2026-01-02T03:04:05Z'".to_owned()),
        FieldTypeSource::Uuid | FieldTypeSource::Reference { .. } => {
            Some("'00000000-0000-4000-8000-000000000000'".to_owned())
        }
        FieldTypeSource::VocabularyCode { values, .. } => {
            values.first().map(|value| quote_filter_string(value))
        }
        FieldTypeSource::Crs84Point { .. }
        | FieldTypeSource::Crs84Polygon { .. }
        | FieldTypeSource::Structured { .. } => None,
    }
}

fn alternate_filter_literal(field_type: &FieldTypeSource) -> Option<String> {
    match field_type {
        FieldTypeSource::Boolean => Some("false".to_owned()),
        FieldTypeSource::String {
            min_length,
            max_length,
        } => quoted_alternate_string(*min_length, *max_length),
        FieldTypeSource::Text { max_length } => quoted_alternate_string(0, *max_length),
        FieldTypeSource::Int64 => Some("2".to_owned()),
        FieldTypeSource::Decimal {
            precision,
            scale,
            minimum,
            maximum,
        } => decimal_alternate_literal(*precision, *scale, minimum.as_deref(), maximum.as_deref()),
        FieldTypeSource::Date => Some("'2026-01-03'".to_owned()),
        FieldTypeSource::Timestamp => Some("'2026-01-02T03:04:06Z'".to_owned()),
        FieldTypeSource::Uuid | FieldTypeSource::Reference { .. } => {
            Some("'00000000-0000-4000-8000-000000000001'".to_owned())
        }
        FieldTypeSource::VocabularyCode { values, .. } => {
            values.get(1).map(|value| quote_filter_string(value))
        }
        FieldTypeSource::Crs84Point { .. }
        | FieldTypeSource::Crs84Polygon { .. }
        | FieldTypeSource::Structured { .. } => None,
    }
}

fn quoted_example_string(min_length: u32, max_length: u32) -> Option<String> {
    if max_length == 0 {
        return Some("''".to_owned());
    }
    if min_length <= 7 && max_length >= 7 {
        return Some("'example'".to_owned());
    }
    let length = usize::try_from(min_length.max(1).min(max_length)).ok()?;
    Some(quote_filter_string(&"a".repeat(length)))
}

fn quoted_alternate_string(min_length: u32, max_length: u32) -> Option<String> {
    if min_length <= 6 && max_length >= 6 {
        return Some("'sample'".to_owned());
    }
    if max_length == 0 {
        return None;
    }
    let length = usize::try_from(min_length.max(1).min(max_length)).ok()?;
    Some(quote_filter_string(&"b".repeat(length)))
}

fn quote_filter_string(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn decimal_example_literal(
    precision: u8,
    scale: u8,
    minimum: Option<&str>,
    maximum: Option<&str>,
) -> Option<String> {
    if let Some(minimum) = minimum {
        return Some(minimum.to_owned());
    }
    let zero = zero_decimal_literal(precision, scale)?;
    match maximum {
        Some(maximum)
            if decimal_literal_order(maximum, &zero) == Some(std::cmp::Ordering::Less) =>
        {
            Some(maximum.to_owned())
        }
        _ => Some(zero),
    }
}

fn decimal_alternate_literal(
    precision: u8,
    scale: u8,
    minimum: Option<&str>,
    maximum: Option<&str>,
) -> Option<String> {
    let first = decimal_example_literal(precision, scale, minimum, maximum)?;
    let candidate = decimal_one_literal(precision, scale)?;
    if Some(std::cmp::Ordering::Greater) == decimal_literal_order(&candidate, &first)
        && maximum.is_none_or(|maximum| {
            decimal_literal_order(&candidate, maximum) != Some(std::cmp::Ordering::Greater)
        })
    {
        return Some(candidate);
    }
    None
}

fn zero_decimal_literal(precision: u8, scale: u8) -> Option<String> {
    if !(1..=38).contains(&precision) || scale > precision {
        return None;
    }
    Some(if scale == 0 {
        "0".to_owned()
    } else {
        format!("0.{}", "0".repeat(usize::from(scale)))
    })
}

fn decimal_one_literal(precision: u8, scale: u8) -> Option<String> {
    if !(1..=38).contains(&precision) || scale > precision || precision == scale {
        return None;
    }
    Some(if scale == 0 {
        "1".to_owned()
    } else {
        format!("1.{}", "0".repeat(usize::from(scale)))
    })
}

fn decimal_literal_order(left: &str, right: &str) -> Option<std::cmp::Ordering> {
    let left = left.parse::<f64>().ok()?;
    let right = right.parse::<f64>().ok()?;
    left.partial_cmp(&right)
}

/// Resolve the operator-selected project anchor. Aliases of this directory are
/// allowed; governed source paths below it still use strict nofollow resolution.
fn canonicalize_project_path(project_path: &Path) -> Result<PathBuf, Diagnostic> {
    if project_path.as_os_str().is_empty() {
        return Err(diagnostic(
            "breg.source.project-path-unsafe",
            "project",
            "the project path must name a directory",
        ));
    }
    fs::canonicalize(project_path).map_err(|_| {
        diagnostic(
            "breg.source.project-invalid",
            "project",
            "the project directory is not available",
        )
    })
}

/// Resolve the project directory to a held descriptor, refusing a symbolic link
/// at every component. Callers that read the project's own files afterwards read
/// them through the returned descriptor.
fn validate_project_directory(project_path: &Path) -> Result<SafeDir, Diagnostic> {
    if project_path.as_os_str().is_empty() || has_parent_component(project_path) {
        return Err(diagnostic(
            "breg.source.project-path-unsafe",
            "project",
            "the project path must not contain parent-directory components",
        ));
    }
    validate_directory(project_path, "breg.source.project-invalid")
}

/// Resolve a directory to a held descriptor, refusing a symbolic link at every
/// component. The descriptor is what callers must use afterwards, so replacing
/// a component of `path` after this returns cannot redirect their work.
fn validate_directory(path: &Path, code: &str) -> Result<SafeDir, Diagnostic> {
    validate_directory_for(
        path,
        code,
        "project",
        "the project directory is not available",
        "the project directory must be a directory and must not be a symbolic link",
    )
}

fn validate_directory_for(
    path: &Path,
    code: &str,
    report_path: &str,
    unavailable_message: &str,
    invalid_message: &str,
) -> Result<SafeDir, Diagnostic> {
    SafeDir::resolve(path).map_err(|error| {
        path_diagnostic(
            error,
            code,
            report_path,
            unavailable_message,
            invalid_message,
        )
    })
}

/// Translate a path-resolution refusal into the caller's diagnostic vocabulary.
/// A platform with no kernel-enforced symbolic-link-free resolution reports its
/// own code, because the path itself was never the problem there.
fn path_diagnostic(
    error: SafePathError,
    code: &str,
    report_path: &str,
    unavailable_message: &str,
    invalid_message: &str,
) -> Diagnostic {
    match error {
        SafePathError::Unsupported => diagnostic(
            "path.no-symlink-unsupported",
            report_path,
            "this platform offers no kernel-enforced symbolic-link-free path resolution",
        ),
        SafePathError::NotFound | SafePathError::Unavailable => {
            diagnostic(code, report_path, unavailable_message)
        }
        SafePathError::Path | SafePathError::Symlink => {
            diagnostic(code, report_path, invalid_message)
        }
    }
}

/// Read a bounded regular file whose diagnostics address the project closure as
/// a whole, for callers that report their own file-addressed refusal.
fn read_bounded_regular_file(
    path: &Path,
    missing_code: &str,
    bound: u64,
) -> Result<Vec<u8>, Diagnostic> {
    read_bounded_source_file(path, missing_code, "project", bound)
}

/// Read a bounded regular file and address every refusal at `report_path`, the
/// project-relative name of the file being read.
fn read_bounded_source_file(
    path: &Path,
    missing_code: &str,
    report_path: &str,
    bound: u64,
) -> Result<Vec<u8>, Diagnostic> {
    let entry = SafeEntry::resolve(path).map_err(|error| {
        path_diagnostic(
            error,
            missing_code,
            report_path,
            "the required authoring source is not available",
            "authoring sources must be regular files and must not be symbolic links",
        )
    })?;
    read_bounded_source_entry(&entry, missing_code, report_path, bound)
}

/// Read a bounded regular file through an already-resolved entry, for callers
/// that must reread the exact file they resolved rather than the path again.
fn read_bounded_source_entry(
    entry: &SafeEntry,
    missing_code: &str,
    report_path: &str,
    bound: u64,
) -> Result<Vec<u8>, Diagnostic> {
    read_bounded_source_entry_with_identity(entry, missing_code, report_path, bound)
        .map(|(bytes, _)| bytes)
}

/// Read a bounded regular file through an already-resolved entry and report the
/// identity of the descriptor the bytes came from, for callers that must record
/// which file they read instead of opening the name again to ask.
fn read_bounded_source_entry_with_identity(
    entry: &SafeEntry,
    missing_code: &str,
    report_path: &str,
    bound: u64,
) -> Result<(Vec<u8>, fs::Metadata), Diagnostic> {
    let invalid = || {
        diagnostic(
            "breg.source.file-invalid",
            report_path,
            "authoring sources must be regular files and must not be symbolic links",
        )
    };
    let missing = || {
        diagnostic(
            missing_code,
            report_path,
            "the required authoring source is not available",
        )
    };
    let stat = entry.stat().map_err(|_| missing())?;
    if stat.is_symlink() || !stat.is_file() {
        return Err(invalid());
    }
    if stat.len() > bound {
        return Err(diagnostic(
            "breg.source.file-bounds",
            report_path,
            "an authoring source exceeds its fixed size bound",
        ));
    }
    // The descriptor comes from the resolved parent with `O_NOFOLLOW`, so no
    // ancestor and no symbolic link can redirect the open. The final name is
    // still resolved a second time here, so the identity check below is what
    // rejects a name relinked between the stat above and this open.
    let file = entry.open_read().map_err(|_| {
        diagnostic(
            "breg.source.file-unreadable",
            report_path,
            "an authoring source cannot be read",
        )
    })?;
    let opened = file.metadata().map_err(|_| {
        diagnostic(
            "breg.source.file-unreadable",
            report_path,
            "an authoring source cannot be read",
        )
    })?;
    if !opened.is_file() {
        return Err(invalid());
    }
    ensure_source_entry_identity(stat, &opened, report_path)?;
    if opened.len() > bound {
        return Err(diagnostic(
            "breg.source.file-bounds",
            report_path,
            "an authoring source exceeds its fixed size bound",
        ));
    }
    let capacity = usize::try_from(opened.len()).map_err(|_| {
        diagnostic(
            "breg.source.file-bounds",
            report_path,
            "an authoring source exceeds its fixed size bound",
        )
    })?;
    let mut bytes = Vec::with_capacity(capacity);
    file.take(bound.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| {
            diagnostic(
                "breg.source.file-unreadable",
                report_path,
                "an authoring source cannot be read",
            )
        })?;
    if bytes.len() as u64 > bound || bytes.len() as u64 != opened.len() {
        return Err(diagnostic(
            "breg.source.file-bounds",
            report_path,
            "an authoring source exceeds its fixed size bound",
        ));
    }
    Ok((bytes, opened))
}

/// Refuse an authoring source whose opened descriptor is not the entry that was
/// stat'ed.
///
/// Stat and open are two calls on the same name. `O_NOFOLLOW` and a held parent
/// descriptor keep both of them inside the resolved directory, but a writer with
/// access to that directory can still relink the name to a different regular
/// file in between, and the bytes read would then belong to a file whose kind,
/// size, and content the caller never inspected. Device and inode identify the
/// file behind the descriptor, so comparing them refuses the substitution.
fn ensure_source_entry_identity(
    stat: EntryStat,
    opened: &fs::Metadata,
    report_path: &str,
) -> Result<(), Diagnostic> {
    if stat.is_same_file_as(opened) {
        return Ok(());
    }
    Err(diagnostic(
        "breg.source.file-invalid",
        report_path,
        "an authoring source changed while it was being read",
    ))
}

#[derive(Clone, Copy)]
struct OutputModes {
    directory: u32,
    file: u32,
}

impl OutputModes {
    // Public authoring exports keep the process umask.
    const INHERITED: Self = Self {
        directory: 0o777,
        file: 0o666,
    };
    const PRIVATE: Self = Self {
        directory: 0o700,
        file: 0o600,
    };

    fn for_posture(posture: Posture) -> Self {
        match posture {
            Posture::Development => Self::PRIVATE,
            Posture::Production => Self::INHERITED,
        }
    }
}

fn write_source_files(output: &Path, files: &BTreeMap<String, Vec<u8>>) -> Result<(), Diagnostic> {
    write_files_with_before_publish(output, files, OutputModes::INHERITED, |_| Ok(()))
}

fn write_artifacts(output: &Path, artifacts: &[GeneratedArtifact]) -> Result<(), Diagnostic> {
    let files = artifacts
        .iter()
        .map(|artifact| (artifact.path.clone(), artifact.bytes.clone()))
        .collect();
    write_files_with_before_publish(output, &files, OutputModes::INHERITED, |_| Ok(()))
}

#[cfg(test)]
fn write_artifacts_with_before_publish(
    output: &Path,
    artifacts: &GeneratedArtifacts,
    before_publish: impl FnOnce(&Path) -> Result<(), Diagnostic>,
) -> Result<(), Diagnostic> {
    let files = artifacts
        .entries()
        .values()
        .map(|artifact| (artifact.path.clone(), artifact.bytes.clone()))
        .collect();
    write_files_with_before_publish(output, &files, OutputModes::INHERITED, before_publish)
}

fn write_files_with_before_publish(
    output: &Path,
    files: &BTreeMap<String, Vec<u8>>,
    modes: OutputModes,
    before_publish: impl FnOnce(&Path) -> Result<(), Diagnostic>,
) -> Result<(), Diagnostic> {
    // Only the shape of the path is judged here. Whether the destination is
    // already taken is decided below, through the parent descriptor this
    // resolves, rather than by reaching the pathname a second time.
    let output_name = output.file_name().filter(|name| {
        output
            .parent()
            .is_some_and(|parent| parent.join(name) == output)
    });
    let Some(output_name) = output_name else {
        return Err(diagnostic(
            "output.destination.invalid",
            "output",
            "the output directory must be a new path with a directory name",
        ));
    };
    let write_failed = || {
        diagnostic(
            "output.write.failed",
            "output",
            "a generated artifact could not be written",
        )
    };
    // The caller selects the parent directory, so resolve its aliases once.
    // The leaf is never canonicalized: every stage, write, cleanup, and
    // publication uses the strict parent descriptor below.
    let parent_path = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_path = fs::canonicalize(parent_path).map_err(|_| {
        diagnostic(
            "output.parent.invalid",
            "output.parent",
            "the output parent directory is not available; create it, or give a destination inside a directory that exists",
        )
    })?;
    let selected_output = parent_path.join(output_name);
    let destination = SafeEntry::resolve(&selected_output).map_err(|error| {
        path_diagnostic(
            error,
            "output.parent.invalid",
            "output.parent",
            "the output parent directory is not available; create it, or give a destination inside a directory that exists",
            "the output parent must be a directory and must not be a symbolic link",
        )
    })?;
    let parent = destination.parent();
    if destination.exists().map_err(|_| {
        diagnostic(
            "output.destination.invalid",
            "output",
            "the output destination could not be inspected",
        )
    })? {
        let message = safe_path::symlink_detail(&selected_output).map_or_else(
            || "the output directory must be a new path with a directory name".to_owned(),
            |detail| format!("the output destination was refused; {detail}"),
        );
        return Err(diagnostic("output.destination.invalid", "output", &message));
    }

    let staged = create_staging_directory(parent, modes.directory)?;
    let result = (|| {
        let root = parent.open_directory(&staged).map_err(|_| write_failed())?;
        for (relative_path, bytes) in files {
            let (directory, name) = artifact_destination(&root, relative_path, modes.directory)?;
            let mut file = directory
                .create_new(&name, modes.file)
                .map_err(|_| write_failed())?;
            file.write_all(bytes).map_err(|_| write_failed())?;
            file.sync_all().map_err(|_| write_failed())?;
        }
        before_publish(output)?;
        destination.publish_from(&staged).map_err(|_| {
            diagnostic(
                "output.publish.failed",
                "output",
                "the generated artifact directory could not be published",
            )
        })
    })();
    if result.is_err() {
        let _ = parent.remove_tree(&staged);
    }
    result
}

/// Create a uniquely named staging directory as a child of `parent` and return
/// its name, which stays valid relative to that descriptor.
fn create_staging_directory(parent: &SafeDir, mode: u32) -> Result<OsString, Diagnostic> {
    let stage_failed = || {
        diagnostic(
            "output.stage.failed",
            "output",
            "a staged output directory could not be created",
        )
    };
    for _ in 0..64 {
        let counter = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
        let staged = OsString::from(format!(".bregctl-stage-{}-{counter}", std::process::id()));
        match parent.create_directory(&staged, mode) {
            Ok(()) => return Ok(staged),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(stage_failed()),
        }
    }
    Err(stage_failed())
}

/// Walk a compiler-supplied artifact path from the staged root descriptor,
/// creating each intermediate directory through the descriptor above it, and
/// return the directory that holds the artifact together with its file name.
fn artifact_destination(
    root: &SafeDir,
    artifact_path: &str,
    directory_mode: u32,
) -> Result<(SafeDir, OsString), Diagnostic> {
    let unsafe_path = || {
        diagnostic(
            "artifact.path.invalid",
            "artifacts",
            "the compiler returned an unsafe artifact path",
        )
    };
    let path = Path::new(artifact_path);
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => names.push(name),
            _ => return Err(unsafe_path()),
        }
    }
    let name = names.pop().ok_or_else(unsafe_path)?.to_owned();
    // Create only what this tool can also take away. The staged tree is removed
    // by `SafeDir::remove_tree`, which walks at most `MAX_REMOVE_TREE_DEPTH`
    // levels below the staging directory, so a deeper artifact path would stage
    // a tree that neither the failure cleanup nor a later removal could reach.
    if names.len() >= MAX_REMOVE_TREE_DEPTH as usize {
        return Err(diagnostic(
            "artifact.path.invalid",
            "artifacts",
            "the compiler returned an artifact path deeper than this tool removes",
        ));
    }
    let mut directory = root.try_clone().map_err(|_| {
        diagnostic(
            "output.write.failed",
            "output",
            "a generated artifact could not be written",
        )
    })?;
    for part in names {
        directory = directory
            .open_or_create_directory(part, directory_mode)
            .map_err(|_| {
                diagnostic(
                    "output.write.failed",
                    "output",
                    "a generated artifact could not be written",
                )
            })?;
    }
    Ok((directory, name))
}

fn has_parent_component(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir))
}

fn first_diagnostic(failure: CompileFailure) -> Diagnostic {
    failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        .cloned()
        .unwrap_or_else(|| {
            diagnostic(
                "breg.source.invalid",
                "project",
                "the authoring source is invalid",
            )
        })
}

fn remap_derived_diagnostic_path(
    mut diagnostic: Diagnostic,
    source: &CapturedProjectSource,
) -> Diagnostic {
    if !diagnostic.code.starts_with("breg.derived.sql-") {
        return diagnostic;
    }
    diagnostic.message =
        "derived SQL asset failed value-minimized validation against its module config".to_owned();
    if let Some(path) = derived_source_path(source, &diagnostic.path) {
        diagnostic.path = path;
    }
    diagnostic
}

fn derived_source_path(source: &CapturedProjectSource, diagnostic_path: &str) -> Option<String> {
    for module in &source.modules {
        for entity in &module.module.entities {
            for derived in &entity.derived {
                let path = format!("recordTypes[{}].derived[{}].sql", entity.id, derived.id);
                if path == diagnostic_path {
                    return Some(format!(
                        "modules/{}/module.yaml:{}",
                        module.id, diagnostic_path
                    ));
                }
            }
        }
        for extension in &module.module.extend_entities {
            for derived in &extension.derived {
                let path = format!(
                    "recordTypes[{}].derived[{}].sql",
                    extension.entity, derived.id
                );
                if path == diagnostic_path {
                    return Some(format!(
                        "modules/{}/module.yaml:{}",
                        module.id, diagnostic_path
                    ));
                }
            }
        }
    }
    None
}

fn tool_diagnostic(
    diagnostic: Diagnostic,
    artifact: DiagnosticArtifact,
    suggested_action: SuggestedAction,
) -> ToolDiagnostic {
    ToolDiagnostic {
        severity: diagnostic.severity,
        // Borrowed closed client/planner codes use the CLI report spelling;
        // their decoded variants still decide the condition and recovery.
        code: diagnostic.code.replace('_', "-"),
        artifact,
        path: diagnostic.path,
        message: diagnostic.message,
        suggested_action,
        source: None,
        related: diagnostic
            .related
            .into_iter()
            .map(|related| ToolRelatedDiagnostic {
                file: None,
                line: None,
                column: None,
                path: related.path,
                message: related.message,
            })
            .collect(),
    }
}

fn positioned_tool_diagnostic(
    diagnostic: registry_platform_yaml::Diagnostic,
    artifact: DiagnosticArtifact,
    suggested_action: SuggestedAction,
) -> ToolDiagnostic {
    ToolDiagnostic {
        severity: match diagnostic.severity {
            registry_platform_yaml::Severity::Error => DiagnosticSeverity::Error,
            registry_platform_yaml::Severity::Warning => DiagnosticSeverity::Finding,
        },
        code: diagnostic.code.replace('_', "-"),
        artifact,
        path: diagnostic.path,
        message: diagnostic.message,
        suggested_action,
        source: diagnostic.source,
        related: diagnostic
            .related
            .into_iter()
            .map(|related| ToolRelatedDiagnostic {
                file: Some(related.file),
                line: related.line,
                column: related.column,
                path: related.path,
                message: related.message,
            })
            .collect(),
    }
}

fn diagnostic(code: &str, path: &str, message: &str) -> Diagnostic {
    Diagnostic {
        severity: DiagnosticSeverity::Error,
        code: code.to_owned(),
        path: path.to_owned(),
        message: message.to_owned(),
        related: Vec::new(),
    }
}

/// Render the common report shape: one lead sentence, then aligned detail.
fn render_report(lead: &str, pairs: &[(&str, String)], stdout: &mut dyn Write) -> io::Result<()> {
    let mut lines = report::Lines::new();
    lines.lead(lead);
    lines.pairs(pairs);
    stdout.write_all(lines.finish().as_bytes())
}

/// Render the common report shape followed by the advisory findings a
/// successful command still reports.
fn render_report_with_findings(
    lead: &str,
    pairs: &[(&str, String)],
    diagnostics: &[Diagnostic],
    stdout: &mut dyn Write,
) -> io::Result<()> {
    let mut lines = report::Lines::new();
    lines.lead(lead);
    lines.pairs(pairs);
    let findings = diagnostics
        .iter()
        .map(|diagnostic| report::Finding {
            severity: match diagnostic.severity {
                DiagnosticSeverity::Error => report::Severity::Error,
                DiagnosticSeverity::Finding => report::Severity::Finding,
            },
            code: &diagnostic.code,
            path: &diagnostic.path,
            message: &diagnostic.message,
            source: None,
            related: diagnostic
                .related
                .iter()
                .map(|related| report::RelatedFinding {
                    path: &related.path,
                    message: &related.message,
                    source: None,
                })
                .collect(),
        })
        .collect::<Vec<_>>();
    lines.findings(&findings);
    stdout.write_all(lines.finish().as_bytes())
}

/// Map the CLI's diagnostic envelope onto the report renderer's findings, so
/// a refusal, a check, and a diff all present a diagnostic the same way.
fn report_findings(diagnostics: &[ToolDiagnostic]) -> Vec<report::Finding<'_>> {
    diagnostics
        .iter()
        .map(|diagnostic| report::Finding {
            severity: match diagnostic.severity {
                DiagnosticSeverity::Error => report::Severity::Error,
                DiagnosticSeverity::Finding => report::Severity::Finding,
            },
            code: &diagnostic.code,
            path: &diagnostic.path,
            message: &diagnostic.message,
            source: diagnostic
                .source
                .as_ref()
                .map(|source| report::FindingSource {
                    file: &source.file,
                    line: source.line,
                    column: source.column,
                }),
            related: diagnostic
                .related
                .iter()
                .map(|related| report::RelatedFinding {
                    path: &related.path,
                    message: &related.message,
                    source: related.file.as_deref().map(|file| report::FindingSource {
                        file,
                        line: related.line,
                        column: related.column,
                    }),
                })
                .collect(),
        })
        .collect()
}

/// Render a list of values as one detail value, naming an empty list rather
/// than leaving the reader an empty column to interpret.
fn list_or_none(values: &[String]) -> String {
    if values.is_empty() {
        "none".to_owned()
    } else {
        values.join(", ")
    }
}

/// The sentence that opens a success report: what the command did, and the
/// counts a reader would otherwise have to total up from the lines below.
fn success_lead(report: &SuccessReport) -> String {
    let artifacts = report.artifacts.len();
    match report.command {
        "init" => format!(
            "Initialized a registry project. {} written.",
            report::counted(artifacts, "artifact")
        ),
        "check" if report.package_digest.is_some() => "Package verified.".to_owned(),
        "check" => match report.profile {
            ProfileArg::Authoring => "Authoring check passed.".to_owned(),
            ProfileArg::Production => "Production check passed.".to_owned(),
        },
        // A lock that already held writes nothing, and a count of zero
        // artifacts would read as a write that produced no file.
        "project lock" if artifacts == 0 => "Locked the project modules.".to_owned(),
        "project lock" => format!(
            "Locked the project modules. {} written.",
            report::counted(artifacts, "artifact")
        ),
        "generate" => format!("Generated {}.", report::counted(artifacts, "artifact")),
        consent_module::COMMAND => format!(
            "Added the consent module. {} written.",
            report::counted(artifacts, "artifact")
        ),
        // `explain lifecycle` is the one explain that compiles nothing, and
        // the absent revision is how the report says so.
        "explain" if report.revision.is_none() => {
            "Explained the engine's Proposal lifecycle. No project was compiled.".to_owned()
        }
        "explain" => "Explained the compiled inventory.".to_owned(),
        other => format!("{other} succeeded."),
    }
}

fn render_success(report: &SuccessReport) -> Result<String, FailureReport> {
    let mut lines = report::Lines::new();
    lines.lead(&success_lead(report));
    if let Some(revision) = &report.revision {
        lines.pairs(&[("revision", revision.clone())]);
    }
    if let Some(digest) = &report.package_digest {
        lines.pairs(&[("package digest", digest.clone())]);
    }

    if !report.artifacts.is_empty() {
        lines.blank();
        for artifact in &report.artifacts {
            lines.bullet(&artifact.path);
        }
    }

    if !report.findings.is_empty() {
        let diagnostics = registry_platform_yaml::Report::new(report.findings.clone());
        lines.blank();
        lines.raw(diagnostics.render_human().trim_end_matches('\n').to_owned());
    }

    // Known explanation documents share the report renderer; unknown extensions
    // retain their complete JSON representation.
    let mut document = None;
    if let Some(explanation) = &report.explanation {
        if explanation.get("scopeMatching").is_some()
            || explanation.get("mode").and_then(Value::as_str) == Some("offline-synthetic")
        {
            push_access_explanation(explanation, &mut lines)?;
        } else if explanation.get("requireConsent").is_some() {
            push_consent_module_explanation(explanation, &mut lines);
        } else if !explain_report::render(explanation, &mut lines) {
            document = Some(
                serde_json::to_string_pretty(explanation).map_err(|_| explain_render_error())?,
            );
        }
    }

    lines.steps(&report.next_steps);
    if let Some(document) = document {
        lines.blank();
        lines.raw(document);
    }
    Ok(lines.finish())
}

fn write_success(
    report: &SuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        match render_success(report) {
            Ok(rendered) => stdout.write_all(rendered.as_bytes()),
            Err(failure) => return write_failure(&failure, format, stdout, stderr),
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            let _ = writeln!(stderr, "bregctl: output could not be written");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

fn write_action_test_success(
    report: &ActionTestSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        serde_json::to_value(report)
            .map_err(io::Error::other)
            .and_then(|value| canonicalize_json(&value).map_err(io::Error::other))
            .and_then(|bytes| stdout.write_all(&bytes))
            .and_then(|()| writeln!(stdout))
    } else {
        let script = report
            .handler
            .as_ref()
            .map(|identity| {
                (
                    "handler kind",
                    "handler ABI",
                    "handler script SHA-256",
                    identity,
                )
            })
            .or_else(|| {
                report.planner.as_ref().map(|identity| {
                    (
                        "planner kind",
                        "planner ABI",
                        "planner script SHA-256",
                        identity,
                    )
                })
            });
        script
            .ok_or_else(|| io::Error::other("missing compiled script identity"))
            .and_then(|(kind_label, abi_label, digest_label, identity)| {
                let mut lines = report::Lines::new();
                if report.planner.is_some() {
                    lines.lead(&format!(
                        "Ran the planner. Produced {}.",
                        report::counted(report.effects.len(), "effect")
                    ));
                } else if report.failure.is_some() {
                    lines.lead("Ran the handler. Matched the expected handler failure.");
                } else if report.refusal.is_some() {
                    lines.lead("Ran the handler. Returned a declared refusal.");
                } else {
                    lines.lead(&format!(
                        "Ran the handler. Returned {}.",
                        report::counted(report.effects.len(), "effect")
                    ));
                }
                let mut pairs = vec![("compiled revision", report.compiled_revision.clone())];
                match &report.action {
                    Some(action) => pairs.push(("action", action.clone())),
                    None => pairs.push(("action", report.action_id.clone())),
                }
                pairs.extend([
                    (kind_label, identity.kind.to_owned()),
                    (abi_label, identity.abi.clone()),
                    (digest_label, identity.script_sha256.clone()),
                ]);
                if report.assertions_passed == Some(true) {
                    pairs.push(("exact assertions", "passed".to_owned()));
                }
                if let Some(failure) = &report.failure {
                    pairs.push((
                        "handler failure",
                        failure["code"].as_str().unwrap_or("").to_owned(),
                    ));
                }
                if let Some(refusal) = &report.refusal {
                    pairs.push((
                        "refusal",
                        format!(
                            "{} ({})",
                            refusal["code"].as_str().unwrap_or(""),
                            refusal["label"].as_str().unwrap_or("")
                        ),
                    ));
                    if let Some(field) = refusal.get("field").and_then(Value::as_str) {
                        pairs.push(("refusal input", field.to_owned()));
                    }
                }
                pairs.push(("effects", report.counts.effects.to_string()));
                pairs.push(("field mutations", report.counts.field_mutations.to_string()));
                pairs.push(("dependencies", report.counts.dependencies.to_string()));
                lines.pairs(&pairs);

                // One block per effect, so the fields and dependencies an effect
                // carries are named once instead of on every effect line.
                for effect in &report.effects {
                    lines.blank();
                    lines.item(&format!("effect {}", effect.id));
                    lines.pairs_at(
                        2,
                        &[
                            ("target", effect.target_kind.to_owned()),
                            ("operation", effect.operation.to_owned()),
                            ("fields", list_or_none(&effect.fields)),
                            ("dependencies", list_or_none(&effect.depends_on)),
                        ],
                    );
                }
                stdout.write_all(lines.finish().as_bytes())
            })
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            let _ = writeln!(stderr, "bregctl: output could not be written");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

fn push_access_explanation(
    explanation: &Value,
    lines: &mut report::Lines,
) -> Result<(), FailureReport> {
    if explanation.get("mode").and_then(Value::as_str) == Some("offline-synthetic") {
        let admitted = explanation["admitted"].as_bool() == Some(true);
        lines.verdict(
            "Synthetic profile admission:",
            if admitted { "allowed" } else { "refused" },
            admitted,
        );
        let mut pairs = vec![(
            "reason",
            explanation["reason"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned(),
        )];
        if let Some(recipients) = explanation["recipients"]
            .as_array()
            .filter(|recipients| !recipients.is_empty())
        {
            pairs.push(("recipients", joined_strings(recipients)));
        }
        lines.pairs(&pairs);
        lines.blank();
        lines.prose(
            1,
            "No credentials verified, records checked, or authority issued. Claim values are not printed.",
        );
        if explanation["effectiveProfile"].is_object() {
            lines.blank();
            push_access_profile(&explanation["effectiveProfile"], 1, lines)?;
        }
        return Ok(());
    }
    lines.heading("Access:");
    for key in [
        "scopeMatching",
        "purposeMatching",
        "rowMatching",
        "profileSelection",
        "relationshipMatching",
        "missingClaims",
        "evaluation",
    ] {
        let sentence = explanation[key].as_str().unwrap_or("");
        if !sentence.is_empty() {
            lines.listed(1, sentence);
        }
    }
    if let Some(entities) = explanation["recordTypes"].as_array() {
        for entity in entities {
            lines.blank();
            lines.item_at(
                1,
                &format!(
                    "record type {} ({})",
                    entity["recordType"].as_str().unwrap_or(""),
                    entity["classification"].as_str().unwrap_or("")
                ),
            );
            explain_report::mutation_policy(&entity["mutationPolicy"], 2, lines);
            if !entity["requirements"].is_null() {
                lines.pairs_at(
                    2,
                    &[("mandatory requirements", entity["requirements"].to_string())],
                );
            }
            if entity["disclosureConditions"]
                .as_array()
                .is_some_and(|conditions| !conditions.is_empty())
            {
                lines.pairs_at(
                    2,
                    &[(
                        "disclosure conditions",
                        entity["disclosureConditions"].to_string(),
                    )],
                );
            }
            if let Some(profiles) = entity["profiles"].as_array() {
                for profile in profiles {
                    lines.blank();
                    push_access_profile(profile, 2, lines)?;
                }
            }
        }
    }
    explain_report::actions(&explanation["actions"]["actions"], lines);
    push_timer_access_explanation(&explanation["timers"], lines);
    push_membership_sources(&explanation["membershipSources"], lines);
    push_hierarchies(&explanation["hierarchies"], lines);
    push_mandate_checks(&explanation["mandateChecks"], lines);
    push_row_reach(&explanation["rowReach"], lines);
    explain_report::datasets(&explanation["statisticalDatasets"], lines);
    if explanation["consent"].is_object() {
        lines.blank();
        push_consent_explanation(&explanation["consent"], lines);
    }
    Ok(())
}

fn push_membership_sources(sources: &Value, lines: &mut report::Lines) {
    let Some(sources) = sources.as_array().filter(|sources| !sources.is_empty()) else {
        return;
    };
    lines.heading("Membership sources:");
    for source in sources {
        lines.item_at(
            1,
            &format!(
                "source {} (key {} -> {})",
                source["recordType"].as_str().unwrap_or(""),
                source["keyField"].as_str().unwrap_or(""),
                source["keyRecordType"].as_str().unwrap_or(""),
            ),
        );
        let mut pairs = vec![
            ("admitted profiles", joined_or(&source["profiles"], "none")),
            (
                "appointing actions",
                joined_or(&source["appointingActions"], "none"),
            ),
        ];
        if let Some(from) = source["validFromField"].as_str() {
            pairs.push(("valid from", from.to_owned()));
        }
        if let Some(until) = source["validUntilField"].as_str() {
            pairs.push(("valid until", until.to_owned()));
        }
        lines.pairs_at(2, &pairs);
    }
}

fn push_hierarchies(hierarchies: &Value, lines: &mut report::Lines) {
    let Some(items) = hierarchies.as_array().filter(|items| !items.is_empty()) else {
        return;
    };
    lines.heading("Hierarchies:");
    for item in items {
        let entity = item["recordType"].as_str().unwrap_or("unknown");
        let parent = item["parentField"].as_str().unwrap_or("unknown");
        let maximum_depth = &item["maximumDepth"];
        let maximum_rows = &item["maximumClosureRewriteRows"];
        let writers = item["parentWriteProfiles"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "none".to_owned());
        lines.item(&format!(
            "{entity} (parent: {parent}, max depth: {maximum_depth}, max closure rows: {maximum_rows}; parent writers: {writers})"
        ));
    }
}

fn push_mandate_checks(checks: &Value, lines: &mut report::Lines) {
    let Some(checks) = checks.as_array().filter(|checks| !checks.is_empty()) else {
        return;
    };
    lines.heading("Mandate checks:");
    for check in checks {
        lines.item_at(
            1,
            &format!("profile {}", check["profileId"].as_str().unwrap_or("")),
        );
        let mut fields = vec![("membership sources", joined_or(&check["resources"], "none"))];
        fields.extend(explain_report::caller_gates(check));
        lines.pairs_at(2, &fields);
    }
}

fn push_timer_access_explanation(timers: &Value, lines: &mut report::Lines) {
    let Some(timers) = timers.as_array().filter(|timers| !timers.is_empty()) else {
        return;
    };
    lines.heading("Record timers:");
    for timer in timers {
        lines.item_at(
            1,
            &format!(
                "timer {}/{}",
                timer["recordType"].as_str().unwrap_or(""),
                timer["timer"].as_str().unwrap_or("")
            ),
        );
        let effect = &timer["futureEffect"];
        let grant = &effect["systemGrant"];
        lines.pairs_at(
            2,
            &[
                (
                    "source module",
                    timer["sourceModule"]
                        .as_str()
                        .unwrap_or("project root")
                        .to_owned(),
                ),
                ("invokes", timer["invoke"].as_str().unwrap_or("").to_owned()),
                ("control fields", joined_or(&timer["controlFields"], "none")),
                (
                    "predicate fields",
                    joined_or(&timer["predicateFields"], "none"),
                ),
                (
                    "effect-shaping input fields",
                    joined_or(&timer["effectInputFields"], "none"),
                ),
                (
                    "autonomous authority",
                    effect["authority"].as_str().unwrap_or("").to_owned(),
                ),
                (
                    "direct Record grant relationship",
                    effect["recordGrantRelationship"]
                        .as_str()
                        .unwrap_or("")
                        .to_owned(),
                ),
                (
                    "system grant revision",
                    grant["revision"].as_str().unwrap_or("").to_owned(),
                ),
            ],
        );
        for (member, label) in [
            ("controlWriters", "control writer"),
            ("predicateWriters", "predicate writer"),
            ("effectInputWriters", "effect-input writer"),
        ] {
            for writer in timer[member].as_array().into_iter().flatten() {
                lines.listed(
                    2,
                    &format!(
                        "{label} {} ({})",
                        writer["id"].as_str().unwrap_or(""),
                        writer["surface"].as_str().unwrap_or("")
                    ),
                );
                lines.pairs_at(
                    3,
                    &[
                        ("operations", joined_or(&writer["operations"], "none")),
                        ("fields", joined_or(&writer["fields"], "none")),
                        (
                            "access profiles",
                            joined_or(&writer["accessProfiles"], "none"),
                        ),
                        (
                            "configuration path",
                            writer["sourcePath"].as_str().unwrap_or("").to_owned(),
                        ),
                    ],
                );
            }
        }
        for target in grant["targets"].as_array().into_iter().flatten() {
            lines.listed(
                2,
                &format!(
                    "future effect {} {}",
                    target["operation"].as_str().unwrap_or(""),
                    target["recordType"].as_str().unwrap_or("")
                ),
            );
            lines.pairs_at(
                3,
                &[
                    ("fields", joined_or(&target["fields"], "none")),
                    ("read fields", joined_or(&target["readFields"], "none")),
                ],
            );
        }
    }
}

fn push_row_reach(row_reach: &Value, lines: &mut report::Lines) {
    let Some(entries) = row_reach.as_array().filter(|entries| !entries.is_empty()) else {
        return;
    };
    lines.heading("Target row reach:");
    for reach in entries {
        lines.item_at(
            1,
            &format!(
                "{} as {}",
                reach["recordType"].as_str().unwrap_or(""),
                reach["profile"].as_str().unwrap_or("")
            ),
        );
        let mut fields = vec![
            (
                "surface",
                reach["surface"].as_str().unwrap_or("").to_owned(),
            ),
            ("rows", reach["rows"].as_str().unwrap_or("").to_owned()),
            (
                "acting-for",
                if let Some(af) = reach.get("actingFor").filter(|v| v.is_object()) {
                    format!(
                        "{} (key Record types: {})",
                        if af["usable"].as_bool() == Some(true) {
                            "usable"
                        } else {
                            "not usable"
                        },
                        joined_or(&af["keyRecordTypes"], "none")
                    )
                } else {
                    "not applicable".to_owned()
                },
            ),
            (
                "configuration path",
                reach["sourcePath"].as_str().unwrap_or("").to_owned(),
            ),
        ];
        if let Some(targets) = reach["actingFor"]["unboundedTargets"].as_array() {
            fields.push(("targets without membership", joined_strings(targets)));
        }
        if reach["surface"] == "proposal_target" {
            fields.push((
                "Proposal party",
                match reach["party"].as_str() {
                    Some(party) => format!("{party} only"),
                    None => "unrestricted".to_owned(),
                },
            ));
        }
        if reach["rowBoundaries"]
            .as_array()
            .is_some_and(|boundaries| !boundaries.is_empty())
        {
            fields.push(("row restrictions (all)", reach["rowBoundaries"].to_string()));
        }
        if reach["membershipBoundaries"]
            .as_array()
            .is_some_and(|boundaries| !boundaries.is_empty())
        {
            fields.push((
                "membership restrictions (all)",
                reach["membershipBoundaries"].to_string(),
            ));
            for entry in reach["membershipBoundaries"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if let Some(hierarchy) = entry["withinHierarchy"].as_str() {
                    let field_list = entry["fields"]
                        .as_array()
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default();
                    let source = entry["membershipRecordType"].as_str().unwrap_or("");
                    fields.push((
                        "within",
                        format!(
                            "within {hierarchy} through {field_list}, from the caller's current {source} rows"
                        ),
                    ));
                }
            }
        }
        let fields = fields
            .iter()
            .map(|(label, value)| (*label, value.clone()))
            .collect::<Vec<_>>();
        lines.pairs_at(2, &fields);
        if reach["actionTargetAuthority"].is_object() {
            let authority = &reach["actionTargetAuthority"];
            lines.pairs_at(
                2,
                &[
                    (
                        "Action target enforcement",
                        authority["enforcement"].as_str().unwrap_or("").to_owned(),
                    ),
                    (
                        "direct Record grant relationship",
                        authority["recordGrantRelationship"]
                            .as_str()
                            .unwrap_or("")
                            .to_owned(),
                    ),
                    (
                        "same-profile direct Record grant",
                        authority["hasDirectRecordGrant"]
                            .as_bool()
                            .unwrap_or(false)
                            .to_string(),
                    ),
                ],
            );
            for use_ in authority["uses"].as_array().into_iter().flatten() {
                lines.listed(
                    2,
                    &format!(
                        "target use {}: {} from {}",
                        use_["role"].as_str().unwrap_or(""),
                        use_["operation"].as_str().unwrap_or(""),
                        use_["source"]
                    ),
                );
            }
        }
    }
}

/// The `module add consent` explanation: what the generated module holds, the
/// vocabularies it added versus reused, the `requireConsent` line each gated
/// entity still needs, and whether the project compiles yet.
fn push_consent_module_explanation(explanation: &Value, lines: &mut report::Lines) {
    lines.heading("Consent module:");
    lines.pairs(&[
        (
            "subject",
            explanation["subject"].as_str().unwrap_or("").to_owned(),
        ),
        (
            "module",
            explanation["module"].as_str().unwrap_or("").to_owned(),
        ),
    ]);
    lines.blank();
    lines.pairs(&[
        (
            "record types",
            joined_or(&explanation["recordTypes"], "none"),
        ),
        ("actions", joined_or(&explanation["actions"], "none")),
        (
            "access profiles",
            joined_or(&explanation["accessProfiles"], "none"),
        ),
    ]);
    let vocabularies = &explanation["vocabularies"];
    lines.blank();
    lines.pairs(&[
        (
            "vocabularies added",
            joined_or(&vocabularies["added"], "none"),
        ),
        (
            "vocabularies reused",
            joined_or(&vocabularies["reused"], "none"),
        ),
    ]);
    if let Some(requirements) = explanation["requireConsent"]
        .as_array()
        .filter(|requirements| !requirements.is_empty())
    {
        lines.blank();
        lines.item("requireConsent lines to add:");
        for requirement in requirements {
            lines.pairs_at(
                2,
                &[(
                    requirement["recordType"].as_str().unwrap_or(""),
                    requirement["line"].as_str().unwrap_or("").to_owned(),
                )],
            );
        }
    }
    let compiles = explanation["compiles"].as_bool() == Some(true);
    lines.verdict(
        "Compiles:",
        if compiles { "yes" } else { "not yet" },
        compiles,
    );
}

fn joined_strings(values: &[Value]) -> String {
    values
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn joined_or(values: &Value, empty: &str) -> String {
    match values.as_array() {
        Some(values) if !values.is_empty() => joined_strings(values),
        _ => empty.to_owned(),
    }
}

fn consent_issuers(issuers: &Value) -> String {
    let rendered = issuers
        .as_array()
        .into_iter()
        .flatten()
        .map(|issuer| {
            format!(
                "{} ({})",
                issuer["action"].as_str().unwrap_or(""),
                issuer["issuer"].as_str().unwrap_or("")
            )
        })
        .collect::<Vec<_>>();
    if rendered.is_empty() {
        "none".to_owned()
    } else {
        rendered.join(", ")
    }
}

fn consent_client(client: &Value) -> (String, String) {
    (
        format!("client {}", client["client"].as_str().unwrap_or("")),
        format!(
            "{}: {}",
            client["organization"].as_str().unwrap_or("unmapped"),
            joined_or(&client["recipients"], "none, consent fails closed")
        ),
    )
}

fn push_consent_explanation(consent: &Value, lines: &mut report::Lines) {
    lines.heading("Consent:");
    for key in ["condition", "unmappedClients", "trustModel", "ungating"] {
        let sentence = consent[key].as_str().unwrap_or("");
        if !sentence.is_empty() {
            lines.listed(1, sentence);
        }
    }
    for permission in consent["permissions"].as_array().into_iter().flatten() {
        lines.blank();
        lines.item_at(
            1,
            &format!(
                "permission {} over {}",
                permission["profile"].as_str().unwrap_or(""),
                permission["recordType"].as_str().unwrap_or("")
            ),
        );
        lines.prose(2, permission["condition"].as_str().unwrap_or(""));
        let readable = permission["readableFields"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|field| {
                format!(
                    "{} ({})",
                    field["field"].as_str().unwrap_or(""),
                    field["classification"].as_str().unwrap_or("unclassified")
                )
            })
            .collect::<Vec<_>>();
        lines.pairs_at(
            2,
            &[
                (
                    "record",
                    permission["record"].as_str().unwrap_or("").to_owned(),
                ),
                ("on", permission["on"].as_str().unwrap_or("").to_owned()),
                (
                    "scope",
                    permission["scope"].as_str().unwrap_or("").to_owned(),
                ),
                (
                    "purposes",
                    joined_or(&permission["purposes"], "unrestricted"),
                ),
                (
                    "maximum duration",
                    permission["maximumDurationDays"]
                        .as_u64()
                        .map(|days| format!("{days} days"))
                        .unwrap_or_default(),
                ),
                (
                    "probe function",
                    permission["probeFunction"]
                        .as_str()
                        .unwrap_or("")
                        .to_owned(),
                ),
                ("indexes", joined_or(&permission["indexes"], "none")),
                (
                    "readable fields",
                    if readable.is_empty() {
                        "none".to_owned()
                    } else {
                        readable.join(", ")
                    },
                ),
                (
                    "issuing actions",
                    consent_issuers(&permission["issuingActions"]),
                ),
            ],
        );
        let clients = permission["clients"]
            .as_array()
            .into_iter()
            .flatten()
            .map(consent_client)
            .collect::<Vec<_>>();
        let clients = clients
            .iter()
            .map(|(label, value)| (label.as_str(), value.clone()))
            .collect::<Vec<_>>();
        lines.pairs_at(2, &clients);
    }
    lines.blank();
    lines.item_at(1, "recipients");
    let mut pairs = Vec::new();
    for organization in consent["organizations"].as_array().into_iter().flatten() {
        let retired = organization["retired"].as_bool() == Some(true);
        pairs.push((
            format!("organization {}", organization["id"].as_str().unwrap_or("")),
            if retired {
                "retired, no client acts for it".to_owned()
            } else {
                joined_or(&organization["clients"], "none")
            },
        ));
    }
    for group in consent["groups"].as_array().into_iter().flatten() {
        pairs.push((
            format!("group {}", group["id"].as_str().unwrap_or("")),
            format!(
                "{}: {}",
                joined_or(&group["members"], "no members"),
                joined_or(&group["clients"], "no clients")
            ),
        ));
    }
    for client in consent["clients"].as_array().into_iter().flatten() {
        pairs.push(consent_client(client));
    }
    pairs.push((
        "consent issuers".to_owned(),
        consent_issuers(&consent["issuers"]),
    ));
    let pairs = pairs
        .iter()
        .map(|(label, value)| (label.as_str(), value.clone()))
        .collect::<Vec<_>>();
    lines.pairs_at(2, &pairs);
}

fn push_access_profile(
    profile: &Value,
    depth: usize,
    lines: &mut report::Lines,
) -> Result<(), FailureReport> {
    lines.item_at(
        depth,
        &format!("profile {}", profile["id"].as_str().unwrap_or("")),
    );
    let mut fields = vec![
        (
            "actor kind",
            profile["actorKind"]
                .as_str()
                .unwrap_or("not declared")
                .to_owned(),
        ),
        (
            "requester clients",
            explain_report::json_list_or(&profile["requesterClients"], "any"),
        ),
        (
            "principal claim",
            profile["principalClaim"]
                .as_str()
                .unwrap_or("none")
                .to_owned(),
        ),
    ];
    if let Some(stated_actor) = explain_report::stated_actor_grant(profile) {
        fields.push(stated_actor);
    }
    if profile["taskGrant"].is_object() {
        fields.push((
            "task grant source issuer",
            profile["taskGrant"]["sourceIssuer"]
                .as_str()
                .unwrap_or("")
                .to_owned(),
        ));
        let permissions = profile["taskGrant"]["permissions"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|permission| {
                format!(
                    "{}: {}",
                    permission["collection"].as_str().unwrap_or(""),
                    joined_or(&permission["operations"], "none")
                )
            })
            .collect::<Vec<_>>();
        if !permissions.is_empty() {
            fields.push(("task grant permissions", permissions.join("; ")));
        }
    } else {
        fields.push(("task grant", "none".to_owned()));
    }
    let membership_restricted = profile["membershipBoundaries"]
        .as_array()
        .is_some_and(|boundaries| !boundaries.is_empty());
    for (field, label, empty) in [
        ("operations", "operations", "none"),
        ("requiredScopes", "required scopes (all)", "none required"),
        ("requiredPurposes", "allowed purposes (any)", "unrestricted"),
        ("readableFields", "readable fields", "none"),
        ("writableFields", "writable fields", "none"),
        ("filterableFields", "filterable fields", "none"),
        ("sortableFields", "sortable fields", "none"),
        ("rowBoundaries", "row restrictions (all)", "unrestricted"),
        ("lookups", "lookups", "none"),
        ("readPaths", "related records", "none"),
    ] {
        let value = &profile[field];
        let rendered = if value.is_null()
            || value.as_array().is_some_and(Vec::is_empty)
            || (field == "rowBoundaries" && value.as_str() == Some("unrestricted"))
        {
            if field == "rowBoundaries" && membership_restricted {
                "governed membership required".to_owned()
            } else {
                empty.to_owned()
            }
        } else {
            value.to_string()
        };
        fields.push((label, rendered));
        if field == "lookups" {
            if let Some(notes_value) = profile.get("unreadableLookupSelectorFields") {
                let notes = notes_value.as_array().ok_or_else(explain_render_error)?;
                for note in notes {
                    fields.push((
                        "unreadable lookup fields",
                        format_unreadable_lookup_selector_note(note)?,
                    ));
                }
            }
        }
    }
    if membership_restricted {
        fields.push((
            "membership restrictions (all)",
            profile["membershipBoundaries"].to_string(),
        ));
        for entry in profile["membershipBoundaries"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if let Some(hierarchy) = entry["withinHierarchy"].as_str() {
                let field_list = entry["fields"]
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                let source = entry["membershipRecordType"].as_str().unwrap_or("");
                fields.push((
                    "within",
                    format!(
                        "within {hierarchy} through {field_list}, from the caller's current {source} rows"
                    ),
                ));
            }
        }
    }
    if profile["requireConsent"]
        .as_array()
        .is_some_and(|requirements| !requirements.is_empty())
    {
        fields.push((
            "consent required (all)",
            profile["requireConsent"].to_string(),
        ));
    }
    for field in ["allowCount", "revisionAccess", "allowDataExport"] {
        fields.push((field, profile[field].as_bool().unwrap_or(false).to_string()));
    }
    if profile["requireAccessReason"].as_bool() == Some(true) {
        fields.push(("requireAccessReason", "true".to_owned()));
    }
    lines.pairs_at(depth + 1, &fields);
    Ok(())
}

async fn list_records(
    route: &str,
    mut identity: registry_rstack_dev::LocalIdentity,
) -> anyhow::Result<RegistryRecordCollectionResponse> {
    use registry_breg_client::{
        BRegListRequest, BRegRecordOptions, BaseRegistryClient, BaseRegistryClientConfig,
        PeerPolicy, StaticToken,
    };

    let options = BRegRecordOptions::default().access_profile(identity.profile)?;
    let request = BRegListRequest::default().options(options);
    let token = StaticToken::new(std::mem::take(&mut *identity.token))?;
    let config =
        BaseRegistryClientConfig::new(identity.origin.parse()?, PeerPolicy::AcceptDevelopmentPeer)
            .with_token_provider(std::sync::Arc::new(token));
    let client = BaseRegistryClient::new(config)?;
    Ok(client.list_records(route, &request).await?.value.value)
}

fn list_failure(error: anyhow::Error) -> FailureReport {
    use registry_breg_client::{BRegProblemCode, BaseRegistryClientError};

    let (code, artifact, action) = match error.downcast_ref::<BaseRegistryClientError>() {
        Some(BaseRegistryClientError::Problem { code, .. }) => (
            code.code(),
            DiagnosticArtifact::DataOperation,
            SuggestedAction::CorrectDataBinding,
        ),
        Some(BaseRegistryClientError::InvalidRequest { .. }) => (
            BRegProblemCode::RequestInvalid.code(),
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ),
        Some(client) => (
            match client {
                BaseRegistryClientError::Transport { .. } => {
                    BRegProblemCode::ServiceUnavailable.code()
                }
                _ => client.kind(),
            },
            DiagnosticArtifact::DataTransport,
            SuggestedAction::VerifyDataTransport,
        ),
        None => (
            BRegProblemCode::RuntimeNotReady.code(),
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ),
    };
    // A decoding error can quote private values from the captured run, as in evidencectl ask.
    let message = if error.is::<serde_json::Error>() {
        "Cannot read this development run. Check rstack dev status .".to_owned()
    } else {
        error.to_string()
    };
    source_failure("list", diagnostic(code, "list", &message), artifact, action)
}

fn write_list_success(
    route: &str,
    page: &RegistryRecordCollectionResponse,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if format.is_json() {
        let report = json!({
            "ok": true, "command": "list", "items": page.items,
            "pageInfo": page.page_info, "meta": page.meta
        });
        return write_result(
            write_ctl_report(format, &mut *stdout, &report)
                .map_err(io::Error::other)
                .and_then(|()| writeln!(stdout)),
            stderr,
        );
    }
    let mut lines = report::Lines::new();
    if page.items.is_empty() {
        lines.lead(&format!("There are no visible {route}."));
    } else {
        lines.lead(&format!("Visible {route}"));
        for record in &page.items {
            lines.item(&record.record_id);
            let fields = record
                .domain_data
                .iter()
                .map(|(key, value)| {
                    let text = value
                        .as_str()
                        .map_or_else(|| value.to_string(), str::to_owned);
                    (key.as_str(), text)
                })
                .collect::<Vec<_>>();
            lines.pairs_at(2, &fields);
        }
        if page.page_info.next_cursor.is_some() {
            lines.prose(0, "Only the first page is shown.");
        }
    }
    lines.blank();
    lines.prose(
        0,
        "The access rules in registry.yaml decide which records each person sees.",
    );
    write_result(stdout.write_all(lines.finish().as_bytes()), stderr)
}

fn format_unreadable_lookup_selector_note(note: &Value) -> Result<String, FailureReport> {
    fn required_str(value: &Value) -> Result<&str, FailureReport> {
        value
            .as_str()
            .filter(|text| !text.is_empty())
            .ok_or_else(explain_render_error)
    }

    let record_type = required_str(&note["recordType"])?;
    let profile = required_str(&note["profile"])?;
    let selector = required_str(&note["selector"])?;
    let lookup_index = note["lookupIndex"]
        .as_u64()
        .ok_or_else(explain_render_error)?;
    let value_origin = required_str(&note["valueOrigin"])?;
    let fields = note["unreadableFields"]
        .as_array()
        .filter(|fields| !fields.is_empty())
        .ok_or_else(explain_render_error)?
        .iter()
        .map(required_str)
        .collect::<Result<Vec<_>, _>>()?;
    let (noun, verb) = if fields.len() == 1 {
        ("field", "is")
    } else {
        ("fields", "are")
    };
    let field_list = fields.join(", ");
    let source = if let Some(source) = note.get("source") {
        let file = required_str(&source["file"])?;
        let pointer = required_str(&source["pointer"])?;
        if !pointer.starts_with('/') {
            return Err(explain_render_error());
        }
        format!("; {file} {pointer}")
    } else {
        String::new()
    };
    Ok(format!(
        "lookups[{lookup_index}] selector {selector} ({value_origin}) on record type {record_type} profile {profile}: selector {noun} {field_list} {verb} not in readableFields (not returned in domainData{source})"
    ))
}

fn write_source_preparation(
    report: &Value,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if format.is_json() {
        return write_result(
            write_ctl_report(format, &mut *stdout, report)
                .map_err(io::Error::other)
                .and_then(|()| writeln!(stdout)),
            stderr,
        );
    }
    let mut lines = report::Lines::new();
    lines.lead("BReg development Evidence source");
    for key in ["status", "project", "client", "accessProfile", "lookup"] {
        if let Some(value) = report[key].as_str() {
            lines.pairs(&[(key, value.to_owned())]);
        }
    }
    for entity in report["entities"].as_array().into_iter().flatten() {
        if let Some(id) = entity["recordType"].as_str() {
            lines.item(id);
        }
    }
    if report["requiresRestart"] == true {
        lines.prose(
            0,
            "Stop the run and start it again to activate the prepared source.",
        );
    }
    write_result(stdout.write_all(lines.finish().as_bytes()), stderr)
}

fn write_examples_success(
    report: &Value,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if format.is_json() {
        let result = write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout));
        return write_result(result, stderr);
    }
    let mut lines = report::Lines::new();
    lines.lead(&format!(
        "bregctl {} succeeded.",
        report["command"].as_str().unwrap_or("examples")
    ));
    let fields = ["project", "scenario", "attempt"]
        .into_iter()
        .filter_map(|key| report[key].as_str().map(|v| (key, v.to_owned())))
        .collect::<Vec<_>>();
    lines.pairs(&fields);
    for scenario in report["scenarios"].as_array().into_iter().flatten() {
        lines.blank();
        lines.item(scenario["id"].as_str().unwrap_or_default());
        lines.prose(2, scenario["description"].as_str().unwrap_or_default());
        lines.pairs_at(
            2,
            &[(
                "input",
                scenario["input"].as_str().unwrap_or_default().to_owned(),
            )],
        );
        for step in scenario["steps"].as_array().into_iter().flatten() {
            lines.prose(
                2,
                &format!(
                    "{}: {} {} as {}/{}",
                    step["id"].as_str().unwrap_or_default(),
                    step["operation"].as_str().unwrap_or_default(),
                    step["entity"].as_str().unwrap_or_default(),
                    step["client"].as_str().unwrap_or_default(),
                    step["accessProfile"].as_str().unwrap_or_default()
                ),
            );
        }
    }
    for attempt in report["attempts"].as_array().into_iter().flatten() {
        lines.blank();
        lines.item(&format!(
            "{} attempt {}",
            attempt["scenario"].as_str().unwrap_or_default(),
            attempt["attempt"].as_str().unwrap_or_default()
        ));
        if let Some(step) = attempt["pendingStep"].as_str() {
            lines.prose(
                2,
                &format!("Pending original step: {step}. Resume this attempt."),
            );
        }
    }
    if let Some(message) = report["message"].as_str() {
        lines.blank();
        lines.prose(0, message);
    }
    if let Some(captures) = report["captures"].as_object() {
        for (alias, capture) in captures {
            lines.pairs(&[(
                alias.as_str(),
                format!(
                    "{} ({})",
                    capture["id"].as_str().unwrap_or_default(),
                    capture["entity"].as_str().unwrap_or_default()
                ),
            )]);
        }
    }
    if let Some(results) = report.get("results") {
        lines.blank();
        lines.item("Observed results");
        // JSON encoding escapes user-authored control characters and preserves
        // the actual native record/history shapes for the teaching exercise.
        lines.raw(serde_json::to_string_pretty(results).unwrap_or_default());
    }
    if let Some(next) = report["nextCommand"].as_str() {
        lines.blank();
        lines.pairs(&[("next command", next.to_owned())]);
    }
    write_result(stdout.write_all(lines.finish().as_bytes()), stderr)
}

fn write_doctor_success(
    success: &doctor::DoctorSuccess,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let registry_breg::startup::CheckedStartup {
        postgres_advisories: advisories,
        blocked_hook_deliveries,
        role_mode,
        unbound_review_authorities,
        unavailable_external_projections,
        external_projections,
        external_refresh_plans,
        unactivated_unique_indexes,
        ..
    } = &success.checked;
    let role_mode = *role_mode;
    let external_refresh_timings = &success.external_refresh_timings;
    let review_messages = unbound_review_authorities.iter().map(|authority| format!(
        "Submit is unavailable for Proposals using review authority `{authority}`; configure its reviewAuthorities binding. Unrelated operations and draft Start/Edit do not need this binding."
    )).collect::<Vec<_>>();
    let mut doctor_advisories = advisories
        .iter()
        .map(|advisory| DoctorAdvisory {
            code: advisory.code().replace('_', "-"),
            severity: advisory.severity().as_str(),
            message: advisory.message(),
            observed: ObservedNumbers(advisory.observed()),
        })
        .collect::<Vec<_>>();
    for message in &review_messages {
        doctor_advisories.push(DoctorAdvisory {
            code: "proposal.submit.review-authority-unbound".to_owned(),
            severity: "warning",
            message,
            observed: ObservedNumbers(&[]),
        });
    }
    let unique_index_messages = unactivated_unique_indexes
        .iter()
        .map(|index| format!(
            "Unique index `{index}` stands for a package that is not active yet, and PostgreSQL may already refuse repeated values that the active package allows. Finish with bregctl apply. To withdraw the change, run `{}` as the migration role when no apply is running.",
            registry_breg::postgres::drop_index_statement(index)
        ))
        .collect::<Vec<_>>();
    for message in &unique_index_messages {
        doctor_advisories.push(DoctorAdvisory {
            code: "database.unique-index-not-active".to_owned(),
            severity: "warning",
            message,
            observed: ObservedNumbers(&[]),
        });
    }
    let hook_messages = blocked_hook_deliveries
        .iter()
        .map(|blocked| {
            (
                format!(
                    "Deliveries of `{}` captured for destination `{}` are blocked: this runtime file has another binding under that name, or none. Nothing is sent and no attempt is spent. Restore that `destinations.hooks` entry until they drain (only `deliveryCeilings` may differ), or discard each with `bregctl hook discard`.",
                    blocked.compiled_delivery_id,
                    blocked.logical_destination_id.as_deref().unwrap_or_default(),
                ),
                [
                    ("unfinished", i64::try_from(blocked.unfinished).unwrap_or(i64::MAX)),
                    ("deadLettered", i64::try_from(blocked.dead_lettered).unwrap_or(i64::MAX)),
                ],
            )
        })
        .collect::<Vec<_>>();
    for (message, observed) in &hook_messages {
        doctor_advisories.push(DoctorAdvisory {
            code: "hook-delivery.blocked".to_owned(),
            severity: "warning",
            message,
            observed: ObservedNumbers(observed),
        });
    }
    let projection_messages = unavailable_external_projections
        .iter()
        .map(|(projection, reason)| format!(
            "External projection `{projection}` is unavailable: {reason}. Its views answer 503 source.unavailable; other views serve."
        ))
        .collect::<Vec<_>>();
    for message in &projection_messages {
        doctor_advisories.push(DoctorAdvisory {
            code: "external-projection.unavailable".to_owned(),
            severity: "warning",
            message,
            observed: ObservedNumbers(&[]),
        });
    }
    let status_reports = external_projections
        .iter()
        .map(external_projection_status_report)
        .collect::<Vec<_>>();
    for (message, observed) in &status_reports {
        doctor_advisories.push(DoctorAdvisory {
            code: "external-projection.status".to_owned(),
            severity: "information",
            message,
            observed: ObservedNumbers(observed),
        });
    }
    let refresh_status_reports = external_refresh_plans
        .iter()
        .map(external_refresh_status_report)
        .collect::<Vec<_>>();
    for (message, observed) in &refresh_status_reports {
        doctor_advisories.push(DoctorAdvisory {
            code: "external-refresh.status".to_owned(),
            severity: "information",
            message,
            observed: ObservedNumbers(observed),
        });
    }
    let now = chrono::Utc::now().timestamp();
    let refresh_reports = external_refresh_timings
        .iter()
        .flat_map(|timing| {
            let remaining = timing.grant_valid_until.saturating_sub(now);
            let effective_horizon = i64::from(timing.effective_cache_ttl_seconds).min(remaining);
            let mut reports = Vec::new();
            if remaining <= 0 {
                reports.push((
                    "external-refresh.grant-expired",
                    format!(
                        "External refresh plan `{}` has an expired source grant; renew or replace the source authority before running it.",
                        timing.plan
                    ),
                    vec![("grantRemainingSeconds", remaining)],
                ));
            }
            if i64::try_from(timing.interval_seconds)
                .map_or(true, |interval| interval >= effective_horizon)
            {
                reports.push((
                    "external-refresh.ttl-headroom",
                    format!(
                        "External refresh plan `{}` has no static TTL headroom: its interval reaches the shorter cache lifetime or remaining grant horizon.",
                        timing.plan
                    ),
                    vec![
                        ("intervalSeconds", i64::try_from(timing.interval_seconds).unwrap_or(i64::MAX)),
                        ("effectiveCacheTtlSeconds", i64::from(timing.effective_cache_ttl_seconds)),
                        ("grantRemainingSeconds", remaining),
                    ],
                ));
            }
            reports
        })
        .collect::<Vec<_>>();
    for (code, message, observed) in &refresh_reports {
        doctor_advisories.push(DoctorAdvisory {
            code: (*code).to_owned(),
            severity: "warning",
            message,
            observed: ObservedNumbers(observed),
        });
    }
    let posture_messages = success
        .diagnostics
        .iter()
        .map(|finding| {
            format!(
                "{}: {} Next: {}",
                finding.path, finding.message, finding.suggested_action
            )
        })
        .collect::<Vec<_>>();
    for (finding, message) in success.diagnostics.iter().zip(&posture_messages) {
        doctor_advisories.push(DoctorAdvisory {
            code: finding.code.clone(),
            severity: "warning",
            message,
            observed: ObservedNumbers(&[]),
        });
    }
    let report = DoctorSuccessReport {
        ok: true,
        command: "doctor",
        checked: &doctor::CHECKED_DEPENDENCIES,
        role_mode: role_mode.as_str(),
        advisories: doctor_advisories,
        diagnostics: &success.diagnostics,
    };
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, &report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        {
            let mut lines = report::Lines::new();
            lines.lead(&format!(
                "{} passed.",
                report::counted(report.checked.len(), "dependency check")
            ));
            let mut pairs: Vec<(&str, String)> = report
                .checked
                .iter()
                .map(|dependency| (*dependency, "pass".to_owned()))
                .collect();
            pairs.push(("roleMode", report.role_mode.to_owned()));
            lines.pairs(&pairs);
            if role_mode == registry_breg::postgres::RoleMode::Single {
                lines.prose(2, SINGLE_ROLE_MODE_NOTE);
            }
            if !report.advisories.is_empty() {
                lines.heading("Advisories:");
                for advisory in &report.advisories {
                    lines.item(&format!("{}  {}", advisory.severity, advisory.code));
                    lines.prose(2, advisory.message);
                    let observed: Vec<(&str, String)> = advisory
                        .observed
                        .0
                        .iter()
                        .map(|(name, value)| (*name, value.to_string()))
                        .collect();
                    lines.pairs_at(2, &observed);
                }
            }
            stdout.write_all(lines.finish().as_bytes())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            let _ = writeln!(stderr, "bregctl: output could not be written");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

/// One served external projection's grant horizon and newest held snapshot,
/// so an operator sees a lapsing grant or a stalled refresh sweep.
fn external_projection_status_report(
    status: &registry_breg::startup::ExternalProjectionStatus,
) -> (String, Vec<(&'static str, i64)>) {
    let instant = |seconds: i64| {
        chrono::DateTime::from_timestamp(seconds, 0).map_or_else(
            || format!("Unix second {seconds}"),
            |value| value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        )
    };
    let holding = match (status.indexed, status.newest_publication) {
        (false, _) => "It reads live and holds no snapshots.".to_owned(),
        (true, None) => "It holds no snapshot; run a refresh sweep to fill it.".to_owned(),
        (true, Some(observed)) => format!(
            "The newest snapshot it holds was observed at {}.",
            instant(observed)
        ),
    };
    let mut observed = vec![("grantValidUntilUnixSeconds", status.grant_valid_until)];
    if let Some(newest) = status.newest_publication {
        observed.push(("newestPublicationUnixSeconds", newest));
    }
    (
        format!(
            "External projection `{}`: its source grant is valid until {}. {holding}",
            status.projection,
            instant(status.grant_valid_until)
        ),
        observed,
    )
}

/// One managed refresh plan's aggregate, value-free queue state.
fn external_refresh_status_report(
    status: &registry_breg::startup::ExternalRefreshPlanStatus,
) -> (String, Vec<(&'static str, i64)>) {
    let bounded = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
    let mut observed = vec![
        ("registered", if status.registered { 1 } else { 0 }),
        ("due", if status.due { 1 } else { 0 }),
        ("leased", if status.leased { 1 } else { 0 }),
        ("pending", bounded(status.pending)),
        ("ready", bounded(status.ready)),
    ];
    if let Some(age) = status.oldest_ready_age_seconds {
        observed.push(("oldestReadyAgeSeconds", bounded(age)));
    }
    if let Some(at) = status.last_attempt_at {
        observed.push(("lastAttemptAtUnixSeconds", at));
    }
    if let Some(at) = status.last_completed_at {
        observed.push(("lastCompletedAtUnixSeconds", at));
    }
    let outcome = status.last_outcome.as_deref().unwrap_or("none");
    (
        format!(
            "External refresh plan `{}`: registered={}, due={}, leased={}, pending={}, ready={}; last outcome: {outcome}.",
            status.plan,
            status.registered,
            status.due,
            status.leased,
            status.pending,
            status.ready,
        ),
        observed,
    )
}

fn write_field_encryption_keygen_success(
    outcome: &field_encryption::KeygenOutcome,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let report = FieldEncryptionKeygenSuccessReport {
        ok: true,
        command: "field-encryption keygen",
        output: &outcome.output.display().to_string(),
    };
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, &report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            "Wrote one base64 field data key.",
            &[("output", report.output.to_owned())],
            stdout,
        )
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            let _ = writeln!(stderr, "bregctl: output could not be written");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

fn write_field_encryption_preflight_success(
    report: &FieldEncryptionPreflightSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        {
            let mut lines = report::Lines::new();
            let covered: u64 = report
                .outcome
                .report
                .steps
                .iter()
                .flat_map(|step| step.fields.iter().map(|field| field.plaintext_row_count))
                .sum();
            let reindexed: u64 = report
                .outcome
                .report
                .reindex_steps
                .iter()
                .map(|step| step.row_count)
                .sum();
            if report.outcome.report.reindex_steps.is_empty() {
                lines.lead(&format!(
                    "Preflighted the field-encryption backfill. {} to seal.",
                    report::counted_total(covered, "plaintext value")
                ));
            } else {
                lines.lead(&format!(
                    "Preflighted the field-encryption backfill. {} to seal, {} to re-index.",
                    report::counted_total(covered, "plaintext value"),
                    report::counted_total(reindexed, "row")
                ));
            }
            let mut pairs = vec![(
                "package digest".to_owned(),
                report.outcome.package_digest.clone(),
            )];
            for step in &report.outcome.report.steps {
                let choice = match step.history_choice {
                    registry_breg::migration_plan::ReviewedFieldEncryptionHistory::EraseAndRebaseline => {
                        "erase-and-rebaseline"
                    }
                    registry_breg::migration_plan::ReviewedFieldEncryptionHistory::RetainPlaintextHistory => {
                        "retain-plaintext-history"
                    }
                };
                pairs.push((format!("entity {}", step.entity_id), choice.to_owned()));
                for field in &step.fields {
                    pairs.push((
                        format!("entity {} field {}", step.entity_id, field.api_name),
                        format!(
                            "{} plaintext, {} journal, {} request targets, {} proposals, {} cached \
                             responses, {} outbox payloads",
                            field.plaintext_row_count,
                            field.journal_row_count,
                            field.proposal_target_row_count,
                            field.proposal_submission_row_count,
                            field.idempotency_row_count,
                            field.outbox_row_count
                        ),
                    ));
                }
            }
            for step in &report.outcome.report.reindex_steps {
                pairs.push((
                    format!("entity {} re-index {}", step.entity_id, step.step_id),
                    format!(
                        "{} rows, at most {} reviewed",
                        step.row_count, step.maximum_total_rows
                    ),
                ));
            }
            let borrowed = pairs
                .iter()
                .map(|(label, value)| (label.as_str(), value.clone()))
                .collect::<Vec<_>>();
            lines.pairs(&borrowed);
            stdout.write_all(lines.finish().as_bytes())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            let _ = writeln!(stderr, "bregctl: output could not be written");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

fn write_field_encryption_erase_history_success(
    report: &FieldEncryptionEraseHistorySuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            &format!(
                "Erased the flip's retained plaintext history. {} covered again.",
                report::counted_total(
                    report.outcome.outcome.rebaseline.verified_record_count,
                    "record"
                )
            ),
            &[
                ("package digest", report.outcome.package_digest.clone()),
                (
                    "erased records",
                    report.outcome.outcome.erased_record_count.to_string(),
                ),
                (
                    "erased revisions",
                    report.outcome.outcome.erased_revision_count.to_string(),
                ),
                (
                    "erased commit members",
                    report
                        .outcome
                        .outcome
                        .erased_commit_member_count
                        .to_string(),
                ),
                (
                    "scrubbed change contexts",
                    report
                        .outcome
                        .outcome
                        .scrubbed_change_context_count
                        .to_string(),
                ),
                (
                    "scrubbed outbox payloads",
                    report
                        .outcome
                        .outcome
                        .scrubbed_outbox_payload_count
                        .to_string(),
                ),
                (
                    "scrubbed cached responses",
                    report
                        .outcome
                        .outcome
                        .scrubbed_cached_response_count
                        .to_string(),
                ),
                (
                    "scrubbed Proposal targets",
                    report
                        .outcome
                        .outcome
                        .scrubbed_proposal_target_count
                        .to_string(),
                ),
                (
                    "scrubbed Proposal submissions",
                    report
                        .outcome
                        .outcome
                        .scrubbed_proposal_submission_count
                        .to_string(),
                ),
                (
                    "coverage baseline position",
                    report
                        .outcome
                        .outcome
                        .rebaseline
                        .baseline_position
                        .to_string(),
                ),
                (
                    "verified records",
                    report
                        .outcome
                        .outcome
                        .rebaseline
                        .verified_record_count
                        .to_string(),
                ),
            ],
            stdout,
        )
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            let _ = writeln!(stderr, "bregctl: output could not be written");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

/// One key-generation refusal. Every message is value free: the operator
/// already named the output path on the command line, and the key material
/// itself never exists in a message.
fn field_encryption_keygen_failure(error: field_encryption::KeygenError) -> FailureReport {
    let diagnostic = match error {
        field_encryption::KeygenError::RelativeOutput => diagnostic(
            "field-encryption.keygen.path-invalid",
            "--output",
            "the data-key output path must be absolute",
        ),
        field_encryption::KeygenError::OutputExists => diagnostic(
            "field-encryption.keygen.output-exists",
            "--output",
            "refusing to overwrite an existing data-key file; choose a new output path",
        ),
        field_encryption::KeygenError::RandomSource => diagnostic(
            "field-encryption.keygen.random-source-unavailable",
            "--output",
            "the random source refused to yield a data key",
        ),
        field_encryption::KeygenError::Write => diagnostic(
            "field-encryption.keygen.write-refused",
            "--output",
            "the data-key file could not be written with owner-only permissions",
        ),
    };
    FailureReport {
        ok: false,
        command: "field-encryption keygen",
        diagnostics: vec![tool_diagnostic(
            diagnostic,
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::ChooseSafeOutputDirectory,
        )],
    }
}

fn write_verify_success(
    report: &VerifySuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            "Verified the package against the runtime it is bound to.",
            &[
                ("assurance", "runtime-bound".to_owned()),
                ("package digest", report.package_digest.clone()),
                ("registry id", report.registry.id.clone()),
                ("registry version", report.registry.version.clone()),
                ("registry revision", report.registry.revision.clone()),
                ("modules", report.inventory.modules.to_string()),
                ("entities", report.inventory.entities.to_string()),
                ("routes", report.inventory.routes.to_string()),
                (
                    "access entries",
                    report.inventory.access_entries.to_string(),
                ),
                ("queries", report.inventory.queries.to_string()),
                (
                    "event deliveries",
                    report.inventory.event_deliveries.to_string(),
                ),
                (
                    "DDL statements",
                    report.inventory.ddl_statements.to_string(),
                ),
                (
                    "generated artifacts",
                    report.inventory.generated_artifacts.to_string(),
                ),
            ],
            stdout,
        )
        .and_then(|()| write_runtime_findings(&report.findings, stdout))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            let _ = writeln!(stderr, "bregctl: output could not be written");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

fn write_package_success(
    report: &PackageSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let mut fields = vec![
            ("profile", "production".to_owned()),
            ("package digest", report.package_digest.clone()),
            ("registry revision", report.registry_revision.clone()),
            ("package files", report.package_files.to_string()),
        ];
        if let Some(revision) = &report.revision {
            fields.push(("revision", revision.clone()));
        }
        render_report(
            "Sealed and published a deployment package.",
            &fields,
            stdout,
        )
        .and_then(|()| {
            for diagnostic in &report.diagnostics {
                writeln!(
                    stderr,
                    "warning[{}]: {}",
                    diagnostic.code, diagnostic.message
                )?;
            }
            Ok(())
        })
    };
    write_result(result, stderr)
}

fn write_schema_test_success(
    report: &SchemaTestSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else if format == OutputFormat::Junit {
        stdout
            .write_all(junit::success(report).as_bytes())
            .and_then(|()| write_schema_test_human(report, stderr))
    } else {
        write_schema_test_human(report, stdout)
    };
    write_result(result, stderr)
}

fn write_schema_test_human(
    report: &SchemaTestSuccessReport,
    output: &mut dyn Write,
) -> io::Result<()> {
    render_report_with_findings(
        &format!(
            "Fixture run passed. {}.",
            report::counted(report.successful_journey_ids.len(), "journey")
        ),
        &[
            ("profile", "production".to_owned()),
            ("registry revision", report.registry_revision.clone()),
            ("schema fingerprint", report.schema_fingerprint.clone()),
            (
                "successful journeys",
                list_or_none(&report.successful_journey_ids),
            ),
            ("receipt sha256", report.receipt.sha256.clone()),
            ("receipt bytes", report.receipt.byte_length.to_string()),
        ],
        &report.diagnostics,
        output,
    )
}

fn write_schema_fingerprint(
    report: &SchemaFingerprintReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            "Measured the schema a fresh install of the candidate produces. No fixtures ran and no receipt was written.",
            &[
                ("profile", "production".to_owned()),
                ("registry revision", report.registry_revision.clone()),
                ("schema fingerprint", report.schema_fingerprint.clone()),
            ],
            stdout,
        )
    };
    write_result(result, stderr)
}

fn write_apply_success(
    report: &ApplySuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let mut lines = report::Lines::new();
        lines.lead(match report.activation {
            ApplyActivation::Initial => "Activated the first package on this registry.",
            ApplyActivation::Successor => "Activated the package over its predecessor.",
            ApplyActivation::RoleChange => {
                "Activated the active package again with the configured database roles."
            }
        });
        lines.pairs(&[
            (
                "activation",
                match report.activation {
                    ApplyActivation::Initial => "initial",
                    ApplyActivation::Successor => "successor",
                    ApplyActivation::RoleChange => "role-change",
                }
                .to_owned(),
            ),
            ("package digest", report.package_digest.clone()),
            ("schema fingerprint", report.schema_fingerprint.clone()),
            ("activation id", report.activation_id.clone()),
        ]);
        push_open_proposals(&report.open_proposals, &mut lines);
        lines.findings(&report_findings(&report.diagnostics));
        stdout.write_all(lines.finish().as_bytes())
    };
    write_result(result, stderr)
}

fn write_plan_success(
    report: &PlanSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let lead = match report.activation {
            PlanActivation::Initial => {
                "Planned the first activation on this registry; nothing was changed. Run `bregctl apply --initial --package DIR` to activate it."
            }
            PlanActivation::Successor => {
                "Planned a successor activation over the active package; nothing was changed. Run `bregctl apply --package DIR` to activate it."
            }
            PlanActivation::RoleChange => {
                "Planned activating the active package again with the configured database roles; nothing was changed. Run `bregctl apply --package DIR` to activate it."
            }
            PlanActivation::None => {
                "The database already runs this package with the configured database roles; there is nothing to apply."
            }
        };
        let mut lines = report::Lines::new();
        lines.lead(lead);
        let mut pairs = vec![
            (
                "activation",
                match report.activation {
                    PlanActivation::Initial => "initial",
                    PlanActivation::Successor => "successor",
                    PlanActivation::RoleChange => "role-change",
                    PlanActivation::None => "none",
                }
                .to_owned(),
            ),
            ("package digest", report.package_digest.clone()),
            ("database id", report.database_id.clone()),
            ("registry revision", report.registry_revision.clone()),
        ];
        if let Some(active) = &report.active_package_digest {
            pairs.push(("active package digest", active.clone()));
        }
        pairs.push(("schema fingerprint", report.schema_fingerprint.clone()));
        if let Some(active) = &report.active_schema_fingerprint {
            pairs.push(("active schema fingerprint", active.clone()));
        }
        pairs.push((
            "applies unattended",
            if report.applies_unattended {
                "yes"
            } else {
                "no"
            }
            .to_owned(),
        ));
        pairs.push(("role mode", report.role_mode.to_owned()));
        if let Some(resumed) = &report.resumes_activation_id {
            pairs.push(("resumes activation", resumed.clone()));
        }
        pairs.push((
            "plan kind",
            plan_kind_name(report.migration.plan_kind()).to_owned(),
        ));
        pairs.push(("change count", report.migration.change_count().to_string()));
        pairs.push((
            "reviewed migration count",
            report.migration.reviewed_migrations().len().to_string(),
        ));
        pairs.push(("checks passed", report.checks.join(", ")));
        lines.pairs(&pairs);
        push_timer_activation_previews(&report.timer_previews, &mut lines);
        if !report.statistical_release_impacts.is_empty() {
            lines.blank();
            lines.item("statistical datasets that start a new release series, with the earlier releases still readable by definitionDigest");
            for impact in &report.statistical_release_impacts {
                lines.item_at(
                    1,
                    &format!(
                        "{} ({} to {})",
                        impact.dataset_id,
                        impact.old_definition_digest,
                        impact.candidate_definition_digest
                    ),
                );
            }
        }
        if !report.field_rule_impacts.is_empty() {
            lines.blank();
            lines.item("new or changed conditional field rules");
            for impact in &report.field_rule_impacts {
                let count = match impact.violating_rows {
                    Some(n) => format!("{n} violating row(s)"),
                    None => "not counted, because the record type is new or a reviewed migration changes a column the rule reads".to_owned(),
                };
                let filter_note = match impact.violation_filter.as_deref() {
                    Some(filter) => format!("; find via $filter={filter}"),
                    None => String::new(),
                };
                lines.item_at(
                    1,
                    &format!(
                        "{}.{} ({}): {count}{filter_note}",
                        impact.record_type, impact.rule_id, impact.constraint_name
                    ),
                );
            }
        }
        push_open_proposals(&report.open_proposals, &mut lines);
        push_prepared_indexes(&report.prepared_indexes, &mut lines);
        if !report.hierarchy_fills.is_empty() {
            lines.blank();
            lines.item("hierarchy closure fills");
            for fill in &report.hierarchy_fills {
                lines.item_at(
                    1,
                    &format!("{}: {} closure rows", fill.entity_id, fill.closure_rows),
                );
            }
        }
        if !report.required_backups.is_empty() {
            lines.blank();
            lines.item("apply requires --backup for");
            for binding in &report.required_backups {
                lines.item_at(1, binding);
            }
        }
        if !report.unattended_reasons.is_empty() {
            lines.blank();
            lines.item("needs a person because");
            for reason in &report.unattended_reasons {
                lines.item_at(
                    1,
                    &format!("{} ({}): {}", reason.code, reason.path, reason.message),
                );
            }
        }
        lines.findings(&report_findings(&report.diagnostics));
        stdout.write_all(lines.finish().as_bytes())
    };
    write_result(result, stderr)
}

fn index_preparation_failure_message(
    index: &str,
    failure: &registry_breg::postgres::PostgresFailure,
    refuses_duplicates: bool,
) -> String {
    let mut message = format!(
        "building or dropping prepared index `{index}` failed before activation began ({failure}); nothing entered maintenance. Fix the cause and rerun `bregctl apply`, which drops any invalid index and rebuilds it."
    );
    if refuses_duplicates {
        message.push_str(&format!(
            " The unique index is still in the database and may refuse repeated values that the active package allows. To remove it without a new apply, run `{}` as the migration role.",
            registry_breg::postgres::drop_index_statement(index)
        ));
    }
    message
}

fn push_prepared_indexes(
    indexes: &[registry_breg::migration::PlannedIndexPreparation],
    lines: &mut report::Lines,
) {
    if indexes.is_empty() {
        return;
    }
    lines.blank();
    lines.item("index preparation");
    let mut builds_concurrently = false;
    for entry in indexes {
        if matches!(
            entry.status,
            registry_breg::migration::IndexPreparationStatus::ToBuild
                | registry_breg::migration::IndexPreparationStatus::InvalidWillRebuild
        ) {
            builds_concurrently = true;
        }
        let detail = match &entry.reason {
            Some(reason) => format!("{} ({reason})", entry.status.as_str()),
            None => entry.status.as_str().to_owned(),
        };
        lines.item_at(
            1,
            &format!(
                "{} on {} (~{} rows): {detail}",
                entry.index_name, entry.table_name, entry.estimated_rows
            ),
        );
        if entry.refuses_duplicates_before_activation {
            lines.prose(2, UNIQUE_INDEX_NOTE);
        }
    }
    if builds_concurrently {
        lines.item_at(
            1,
            "note: a concurrent index build waits for transactions holding older snapshots",
        );
    }
}

fn push_timer_activation_previews(previews: &[TimerActivationPreview], lines: &mut report::Lines) {
    if previews.is_empty() {
        return;
    }
    lines.blank();
    lines.item("record timer preview");
    for preview in previews {
        let definition = &preview.definition;
        let cached = &preview.cached_predecessor;
        lines.item_at(
            1,
            &format!(
                "{}.{} ({})",
                definition.record_type,
                definition.timer,
                definition.change.as_str(),
            ),
        );
        let mut fields = vec![
            (
                "predecessor definition revision",
                definition
                    .predecessor_revisions
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |value| value.definition.clone()),
            ),
            (
                "successor definition revision",
                definition
                    .successor_revisions
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |value| value.definition.clone()),
            ),
            ("cached basis", cached.basis.as_str().to_owned()),
            (
                "observed unfinished",
                cached.observed_unfinished_count.to_string(),
            ),
            (
                "earliest cached due",
                cached
                    .earliest_due_at
                    .map_or_else(|| "none".to_owned(), |value| value.to_rfc3339()),
            ),
            (
                "observed stale revisions",
                cached.has_stale_revisions.to_string(),
            ),
            ("cached count truncated", cached.truncated.to_string()),
            (
                "successor evaluation",
                definition.successor_evaluation.as_str().to_owned(),
            ),
            (
                "historical records",
                definition.historical_records.as_str().to_owned(),
            ),
            ("backfill", definition.backfill.as_str().to_owned()),
            (
                "removal fence",
                definition.removal_fence.as_str().to_owned(),
            ),
        ];
        if !definition.effect_shaping_migration_fields.is_empty() {
            fields.push((
                "effect-shaping migration fields",
                definition
                    .effect_shaping_migration_fields
                    .iter()
                    .map(|field| format!("{}.{}", field.record_type, field.field))
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
        }
        lines.pairs_at(2, &fields);
    }
}

fn activation_posture_finding(recorded: Posture) -> registry_platform_yaml::Diagnostic {
    use registry_breg::migration::{
        posture_mismatch_action, posture_mismatch_message, POSTURE_MISMATCH_CODE,
    };
    registry_platform_yaml::Diagnostic::warning(
        POSTURE_MISMATCH_CODE,
        "/database",
        posture_mismatch_message(recorded),
        posture_mismatch_action(recorded),
    )
}

fn write_status(
    report: &StatusReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let lead = if !report.instance_claim.matches {
            "The instance claim names another database. This is a restored copy, and `breg` refuses to serve it until `bregctl instance-claim adopt` moves the claim.".to_owned()
        } else if report.maintenance_status == "ready" {
            if report.diagnostics.is_empty() {
                "The database runs its active package and is ready.".to_owned()
            } else {
                "The database reports an active package.".to_owned()
            }
        } else {
            format!(
                "The database is in maintenance: an activation it pinned is {}. Retry the same `bregctl apply --package DIR`, or assess it with `bregctl migration reconcile`.",
                report.maintenance_status
            )
        };
        let mut lines = report::Lines::new();
        lines.lead(&lead);
        let mut pairs = vec![
            ("package id", report.package_id.clone()),
            ("database id", report.database_id.clone()),
            (
                "active package digest",
                report.active_package_digest.clone(),
            ),
            ("activation id", report.activation_id.clone()),
        ];
        if let Some(revision) = &report.registry_revision {
            pairs.push(("registry revision", revision.clone()));
        }
        if let Some(role_mode) = &report.role_mode {
            pairs.push(("role mode", role_mode.clone()));
        }
        pairs.push(("schema fingerprint", report.schema_fingerprint.clone()));
        pairs.push(("maintenance status", report.maintenance_status.clone()));
        if let Some(target) = &report.maintenance_target_package_digest {
            pairs.push(("maintenance target", target.clone()));
        }
        pairs.push((
            "instance claim",
            if report.instance_claim.matches {
                "names this database"
            } else {
                "names another database"
            }
            .to_owned(),
        ));
        lines.pairs(&pairs);
        for entry in &report.ledger {
            lines.blank();
            lines.item(&format!("activation {}", entry.apply_order));
            let mut fields = vec![
                ("activation id", entry.activation_id.clone()),
                ("package digest", entry.package_digest.clone()),
                ("registry revision", entry.registry_revision.clone()),
                ("plan kind", entry.plan_kind.clone()),
                ("migration kind", entry.migration_kind.clone()),
                ("outcome", entry.outcome.clone()),
                ("role mode", entry.role_mode.clone()),
                ("started at", entry.started_at.clone()),
            ];
            if let Some(applied) = &entry.applied_at {
                fields.push(("applied at", applied.clone()));
            }
            lines.pairs_at(1, &fields);
        }
        stdout.write_all(lines.finish().as_bytes()).and_then(|()| {
            if report.diagnostics.is_empty() {
                Ok(())
            } else {
                writeln!(
                    stdout,
                    "{}",
                    registry_platform_yaml::Report::new(report.diagnostics.clone()).render_human()
                )
            }
        })
    };
    if result.is_ok() && !report.ok {
        ExitCode::from(DOMAIN_REFUSAL_EXIT)
    } else {
        write_result(result, stderr)
    }
}

fn write_result(result: io::Result<()>, stderr: &mut dyn Write) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            let _ = writeln!(stderr, "bregctl: output could not be written");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

fn write_migration_explain_success(
    report: &MigrationExplainSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        write_migration_explain_human(report, stdout)
            .and_then(|()| write_runtime_findings(&report.findings, stdout))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            let _ = writeln!(stderr, "bregctl: output could not be written");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

fn write_migration_draft_success(
    report: &MigrationDraftSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        write_migration_draft_human(report, stdout)
    };
    write_result(result, stderr)
}

fn write_migration_draft_human(
    report: &MigrationDraftSuccessReport,
    stdout: &mut dyn Write,
) -> io::Result<()> {
    let mut lines = report::Lines::new();
    lines.lead(&format!(
        "Drafted a reviewed migration covering {}.",
        report::counted(report.covers.len(), "change")
    ));
    lines.pairs(&[
        ("directory", report.directory.clone()),
        ("plan digest", report.plan_digest.clone()),
        ("prior package digest", report.prior_package_digest.clone()),
        (
            "final schema fingerprint",
            report.final_schema_fingerprint.clone(),
        ),
        ("postgres major", report.postgres_major.to_string()),
    ]);
    for cover in &report.covers {
        let target = [
            cover.target.record_type_id.as_deref(),
            cover.target.member_id.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(".");
        lines.pairs(&[(
            "covers",
            format!("{} at {target}", change_code_name(cover.code)),
        )]);
    }
    for action in &report.open_work_to_choose {
        lines.pairs(&[(
            "choose openWork",
            format!(
                "{action}: replace choose-continue-or-resubmit with continue or resubmit before test and package"
            ),
        )]);
    }
    for diagnostic in &report.diagnostics {
        lines.pairs(&[(
            "warning",
            format!("{}: {}", diagnostic.code, diagnostic.message),
        )]);
    }
    stdout.write_all(lines.finish().as_bytes())
}

fn write_migration_reconcile_success(
    report: &MigrationReconcileSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        write_migration_reconcile_human(report, stdout)
    };
    write_result(result, stderr)
}

fn write_migration_reconcile_human(
    report: &MigrationReconcileSuccessReport,
    stdout: &mut dyn Write,
) -> io::Result<()> {
    let outcome = &report.outcome;
    render_report(
        &format!(
            "{} the migration. Outcome {}, {}.",
            if outcome.executed {
                "Reconciled"
            } else {
                "Assessed"
            },
            outcome.outcome,
            report::counted(outcome.migration_step_count, "step")
        ),
        &[
            ("outcome", outcome.outcome.to_string()),
            ("applied", outcome.executed.to_string()),
            (
                "maintenance status",
                optional(outcome.maintenance_status.as_deref()).to_owned(),
            ),
            (
                "pinned target digest",
                optional(outcome.maintenance_target_package_digest.as_deref()).to_owned(),
            ),
            (
                "active package digest",
                optional(outcome.active_package_digest.as_deref()).to_owned(),
            ),
            (
                "presented target digest",
                outcome.target_package_digest.to_string(),
            ),
            (
                "target catalog finding",
                optional(outcome.target_catalog_finding).to_owned(),
            ),
            (
                "active catalog finding",
                optional(outcome.active_catalog_finding).to_owned(),
            ),
            (
                "unresolvable reason",
                optional(outcome.unresolvable_reason).to_owned(),
            ),
            ("plan kind", outcome.plan_kind.to_string()),
            ("migration steps", outcome.migration_step_count.to_string()),
            (
                "reviewed plan closed",
                optional_flag(outcome.reviewed_plan_closed).to_owned(),
            ),
            (
                "durable step progress",
                optional_flag(outcome.durable_step_progress).to_owned(),
            ),
        ],
        stdout,
    )
}

fn optional(value: Option<&str>) -> &str {
    value.unwrap_or("none")
}

fn optional_flag(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "none",
    }
}

fn write_history_erase_success(
    report: &HistoryEraseSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let lead = if report.applied {
            format!(
                "Erased the requested history. {} affected.",
                report::counted_total(report.outcome.affected_commit_count, "commit")
            )
        } else {
            format!(
                "Previewed the requested history erasure. Would affect {}.",
                report::counted_total(report.outcome.affected_commit_count, "commit")
            )
        };
        render_report(
            &lead,
            &[
                ("package revision", report.outcome.package_revision.clone()),
                ("coverage ready", report.outcome.coverage_ready.to_string()),
                (
                    "unavailable after position",
                    match report.outcome.unavailable_after_position {
                        Some(position) => position.to_string(),
                        None => "none".to_owned(),
                    },
                ),
                (
                    "affected commits",
                    report.outcome.affected_commit_count.to_string(),
                ),
                (
                    "erased revisions",
                    report.outcome.erased_revision_count.to_string(),
                ),
                (
                    "erased file references",
                    report.outcome.erased_file_reference_count.to_string(),
                ),
                (
                    "kept file references",
                    report.outcome.kept_file_reference_count.to_string(),
                ),
                (
                    "removed Proposal links",
                    report.outcome.removed_proposal_link_count.to_string(),
                ),
                (
                    "erased commit members",
                    report.outcome.erased_commit_member_count.to_string(),
                ),
                (
                    "scrubbed change contexts",
                    report.outcome.scrubbed_change_context_count.to_string(),
                ),
                (
                    "scrubbed outbox payloads",
                    report.outcome.scrubbed_outbox_payload_count.to_string(),
                ),
                (
                    "scrubbed cached responses",
                    report.outcome.scrubbed_cached_response_count.to_string(),
                ),
                (
                    "scrubbed ingestion receipts",
                    report.outcome.scrubbed_ingestion_receipt_count.to_string(),
                ),
                (
                    "scrubbed Proposal targets",
                    report.outcome.scrubbed_proposal_target_count.to_string(),
                ),
                (
                    "scrubbed Proposal submissions",
                    report
                        .outcome
                        .scrubbed_proposal_submission_count
                        .to_string(),
                ),
                (
                    "removed descriptors",
                    report.outcome.removed_descriptor_count.to_string(),
                ),
            ],
            stdout,
        )
        .and_then(|()| {
            if report.applied {
                Ok(())
            } else {
                writeln!(stderr, "{IRREVERSIBLE_ERASURE_PREVIEW_NOTICE}")
            }
        })
    };
    write_result(result, stderr)
}

fn write_history_rebaseline_success(
    report: &HistoryRebaselineSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        {
            let mut lines = report::Lines::new();
            lines.lead(&format!(
                "Rebaselined the history. {} verified.",
                report::counted_total(report.outcome.verified_record_count, "record")
            ));
            lines.pairs(&[
                ("package revision", report.outcome.package_revision.clone()),
                (
                    "coverage baseline position",
                    report.outcome.baseline_position.to_string(),
                ),
                (
                    "verified entities",
                    report.outcome.verified_entity_count.to_string(),
                ),
                (
                    "verified records",
                    report.outcome.verified_record_count.to_string(),
                ),
                (
                    "previous coverage baseline position",
                    report
                        .outcome
                        .previous_coverage_baseline_position
                        .to_string(),
                ),
                (
                    "previous unavailable after position",
                    match report.outcome.previous_unavailable_after_position {
                        Some(position) => position.to_string(),
                        None => "none".to_owned(),
                    },
                ),
            ]);
            // A statement about what the rebaselined history no longer holds,
            // not something the reader does next.
            lines.blank();
            lines.prose(
                1,
                "Snapshot references before the new baseline remain unavailable.",
            );
            stdout.write_all(lines.finish().as_bytes())
        }
    };
    write_result(result, stderr)
}

fn write_data_validate_success(
    report: &DataValidateSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            &format!(
                "Validated the input. {} in {}.",
                report::counted_total(report.item_count, "item"),
                report::counted(report.chunk_count, "chunk")
            ),
            &[
                ("package revision", report.package_revision.clone()),
                ("schema fingerprint", report.schema_fingerprint.clone()),
                ("entity", report.entity_id.clone()),
                ("profile", report.profile_id.clone()),
                (
                    "operation",
                    data_operation_name(report.operation).to_owned(),
                ),
                ("input bytes", report.input_length.to_string()),
                ("input sha256", report.input_digest.clone()),
                ("items", report.item_count.to_string()),
                ("chunks", report.chunk_count.to_string()),
                ("maximum items", report.maximum_items.to_string()),
                ("maximum bytes", report.maximum_bytes.to_string()),
            ],
            stdout,
        )
    };
    write_result(result, stderr)
}

fn write_data_import_success(
    report: &DataImportSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            &format!(
                "Imported the input. {} committed{}.",
                report::counted_total(report.committed_items, "item"),
                if report.complete {
                    ""
                } else {
                    ", and the import is not complete"
                }
            ),
            &[
                ("package revision", report.package_revision.clone()),
                ("schema fingerprint", report.schema_fingerprint.clone()),
                ("entity", report.entity_id.clone()),
                ("profile", report.profile_id.clone()),
                (
                    "operation",
                    data_operation_name(report.operation).to_owned(),
                ),
                ("ingestion run", report.run_id.clone()),
                ("input bytes", report.input_length.to_string()),
                ("items", report.item_count.to_string()),
                ("completed chunks", report.completed_chunk_count.to_string()),
                ("committed items", report.committed_items.to_string()),
                ("complete", report.complete.to_string()),
            ],
            stdout,
        )
    };
    write_result(result, stderr)
}

fn write_data_export_success(
    report: &DataExportSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            &format!(
                "Exported the records. {}{}.",
                report::counted_total(report.record_count, "record"),
                if report.complete {
                    ""
                } else {
                    ", and the export is not complete"
                }
            ),
            &[
                ("package revision", report.package_revision.clone()),
                ("schema fingerprint", report.schema_fingerprint.clone()),
                ("entity", report.entity_id.clone()),
                ("profile", report.profile_id.clone()),
                ("fields", list_or_none(&report.requested_fields)),
                ("completed pages", report.completed_page_count.to_string()),
                ("records", report.record_count.to_string()),
                ("output bytes", report.output_length.to_string()),
                ("complete", report.complete.to_string()),
            ],
            stdout,
        )
    };
    write_result(result, stderr)
}

fn write_data_run_list_success(
    report: &DataRunListSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let mut lines = report::Lines::new();
        lines.lead(&format!(
            "Listed {}.",
            report::counted_total(
                u64::try_from(report.outcome.runs.len())
                    .expect("the maintained client bounds ingestion run pages"),
                "ingestion run"
            )
        ));
        lines.pairs(&[
            ("Record type API route", report.outcome.record_route.clone()),
            ("profile", report.outcome.profile_id.clone()),
            ("has more", report.outcome.has_more.to_string()),
            (
                "next cursor",
                report
                    .outcome
                    .next_cursor
                    .clone()
                    .unwrap_or_else(|| "none".to_owned()),
            ),
        ]);
        for run in &report.outcome.runs {
            lines.item(&run.run_id().to_string());
            lines.pairs_at(
                2,
                &[
                    ("status", run.status().as_str().to_owned()),
                    ("Record type", run.record_type().to_owned()),
                    ("profile", run.profile_id().to_owned()),
                    ("committed items", run.committed_items().to_string()),
                    (
                        "blocked reason",
                        run.blocked_reason()
                            .map(|reason| reason.as_str().to_owned())
                            .unwrap_or_else(|| "none".to_owned()),
                    ),
                ],
            );
        }
        stdout.write_all(lines.finish().as_bytes())
    };
    write_result(result, stderr)
}

fn write_data_run_cancel_success(
    report: &DataRunCancelSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            "Cancelled the ingestion run. Committed rows and retained receipts remain.",
            &[
                ("Record type API route", report.outcome.record_route.clone()),
                ("profile", report.outcome.profile_id.clone()),
                ("ingestion run", report.outcome.run.run_id().to_string()),
                ("status", report.outcome.run.status().as_str().to_owned()),
                (
                    "committed items",
                    report.outcome.run.committed_items().to_string(),
                ),
            ],
            stdout,
        )
    };
    write_result(result, stderr)
}

fn write_statistics_success(
    report: &StatisticsMutationSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let status = match report.release.status {
            registry_breg::statistics::ReleaseStatus::Provisional => "provisional",
            registry_breg::statistics::ReleaseStatus::Final => "final",
        };
        let lead = if report.release.withdrawal.is_some() {
            "Withdrew the statistical release version."
        } else {
            "Published the statistical release version."
        };
        let mut pairs = vec![
            ("dataset", report.release.dataset.clone()),
            ("period", report.release.period.clone()),
            ("version", report.release.version.to_string()),
            ("status", status.to_owned()),
            (
                "snapshot",
                report
                    .release
                    .snapshot
                    .clone()
                    .unwrap_or_else(|| "unavailable".to_owned()),
            ),
        ];
        if let Some(content_digest) = &report.release.content_digest {
            pairs.push(("content digest", content_digest.clone()));
        }
        if let Some(withdrawal) = &report.release.withdrawal {
            let reason = match withdrawal.reason {
                registry_breg::statistics::WithdrawalReason::ComputationError => {
                    "computation-error"
                }
                registry_breg::statistics::WithdrawalReason::SourceDataError => "source-data-error",
                registry_breg::statistics::WithdrawalReason::DisclosureRisk => "disclosure-risk",
            };
            pairs.push(("withdrawal reason", reason.to_owned()));
            pairs.push(("withdrawn at", withdrawal.withdrawn_at.clone()));
        }
        render_report(lead, &pairs, stdout)
    };
    write_result(result, stderr)
}

fn write_hook_sample_success(
    report: &HookSampleSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            "Built the sample delivery. The canonical request follows.",
            &[("event", report.outcome.event_id.clone())],
            stdout,
        )
        // The request is the artifact the reader signs and compares, so it is
        // quoted byte for byte rather than folded into the report above it.
        .and_then(|()| writeln!(stdout))
        .and_then(|()| {
            writeln!(
                stdout,
                "{} {} HTTP/1.1",
                report.outcome.request.method, report.outcome.request.request_target
            )?;
            for (name, value) in &report.outcome.request.headers {
                writeln!(stdout, "{name}: {value}")?;
            }
            writeln!(stdout)?;
            writeln!(stdout, "{}", report.outcome.request.canonical_body)
        })
    };
    write_result(result, stderr)
}

fn write_hook_list_success(
    report: &HookListSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        report
            .outcome
            .deliveries
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<Vec<String>, _>>()
            .map_err(io::Error::other)
            .and_then(|deliveries| {
                let mut lines = report::Lines::new();
                lines.lead(&format!(
                    "Listed the hook deliveries. {}.",
                    report::counted(deliveries.len(), "delivery")
                ));
                if !deliveries.is_empty() {
                    lines.blank();
                    for delivery in &deliveries {
                        lines.bullet(delivery);
                    }
                }
                stdout.write_all(lines.finish().as_bytes())
            })
    };
    let result = result.and_then(|()| {
        if format.is_json() || report.outcome.diagnostics.is_empty() {
            Ok(())
        } else {
            write_runtime_findings(&report.outcome.diagnostics, stdout)
        }
    });
    write_result(result, stderr)
}

fn write_hook_drain_success(
    report: &HookDrainSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let outcome = &report.outcome;
        let stopped = match outcome.stop_reason {
            registry_breg::hooks::HookDrainStopReason::Idle => "no local attempt due",
            registry_breg::hooks::HookDrainStopReason::AttemptBudget => "attempt budget",
            registry_breg::hooks::HookDrainStopReason::TimeBudget => {
                "time budget; an unfinished lease may remain"
            }
        };
        let qualifier = if outcome.remaining.truncated {
            "at least "
        } else {
            ""
        };
        render_report(
            "Finished the bounded local hook drain. Inspect retained work with hook list before go-live.",
            &[
                ("activation id", outcome.activation_id.clone()),
                ("completed attempts", outcome.completed_attempts.to_string()),
                ("delivered", outcome.delivered.to_string()),
                ("retry scheduled", outcome.retry_scheduled.to_string()),
                ("dead-lettered", outcome.dead_lettered.to_string()),
                ("stopped", stopped.to_owned()),
                ("retained local deliveries", format!("{qualifier}{}", outcome.remaining.retained_deliveries)),
                ("compiled delivery ids", outcome.remaining.compiled_delivery_ids.join(", ")),
            ], stdout,
        )
    };
    write_result(result, stderr)
}

fn write_hook_replay_success(
    report: &HookReplaySuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            "Queued the delivery for replay.",
            &[
                ("event id", report.outcome.event_id.clone()),
                ("delivery id", report.outcome.delivery_id.clone()),
                ("generation", report.outcome.generation.to_string()),
            ],
            stdout,
        )
    };
    write_result(result, stderr)
}

fn write_hook_discard_success(
    report: &HookDiscardSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            "Discarded the delivery. It cannot be replayed.",
            &[
                ("event id", report.outcome.event_id.clone()),
                ("delivery id", report.outcome.delivery_id.clone()),
                ("generation", report.outcome.generation.to_string()),
            ],
            stdout,
        )
    };
    write_result(result, stderr)
}

fn write_proposal_retention_list_success(
    report: &ProposalRetentionListSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        report
            .outcome
            .page
            .proposals
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<Vec<String>, _>>()
            .map_err(io::Error::other)
            .and_then(|requests| {
                let mut lines = report::Lines::new();
                lines.lead(&format!(
                    "Listed the retained Proposals. {}.",
                    report::counted(requests.len(), "request")
                ));
                if let Some(cursor) = &report.outcome.page.next_cursor {
                    lines.pairs(&[("next cursor", cursor.clone())]);
                }
                if !requests.is_empty() {
                    lines.blank();
                    for request in &requests {
                        lines.bullet(request);
                    }
                }
                stdout.write_all(lines.finish().as_bytes())
            })
    };
    let result = result.and_then(|()| {
        if format.is_json() || report.outcome.diagnostics.is_empty() {
            Ok(())
        } else {
            write_runtime_findings(&report.outcome.diagnostics, stdout)
        }
    });
    write_result(result, stderr)
}

fn write_proposal_retention_dry_run_success(
    report: &ProposalRetentionDryRunSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        {
            let dry_run = &report.outcome.dry_run;
            serde_json::to_string(&dry_run.erasure)
                .map_err(io::Error::other)
                .and_then(|erasure| {
                    render_report(
                        &format!(
                    "Previewed the erasure. The request is {} for erasure. Nothing was erased.",
                    if dry_run.eligible_for_erasure {
                        "eligible"
                    } else {
                        "not eligible"
                    }
                ),
                        &[
                            ("action", dry_run.action_id.clone()),
                            ("proposal id", dry_run.proposal_id.clone()),
                            ("submission version", dry_run.submission_version.to_string()),
                            ("retention mode", dry_run.retention_mode.to_owned()),
                            ("pinned", dry_run.pinned.to_string()),
                            (
                                "eligible for erasure",
                                dry_run.eligible_for_erasure.to_string(),
                            ),
                            ("erasure", erasure),
                        ],
                        stdout,
                    )
                })
        }
    };
    let result = result.and_then(|()| {
        if format.is_json() || report.outcome.diagnostics.is_empty() {
            Ok(())
        } else {
            write_runtime_findings(&report.outcome.diagnostics, stdout)
        }
    });
    let result = result.and_then(|()| {
        if format.is_json() {
            Ok(())
        } else {
            writeln!(stderr, "{IRREVERSIBLE_ERASURE_PREVIEW_NOTICE}")
        }
    });
    write_result(result, stderr)
}

fn write_attachment_cleanup_success(
    report: &AttachmentCleanupSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        render_report(
            "Retried unreferenced attachment cleanup.",
            &[
                (
                    "pending external deletions",
                    report.outcome.pending_external_deletions.to_string(),
                ),
                (
                    "external deletion tombstones",
                    report.outcome.external_deletion_tombstones.to_string(),
                ),
            ],
            stdout,
        )
    };
    let result = result.and_then(|()| {
        if format.is_json() || report.diagnostics.is_empty() {
            Ok(())
        } else {
            write_runtime_findings(&report.diagnostics, stdout)
        }
    });
    write_result(result, stderr)
}

fn write_proposal_retention_erase_success(
    report: &ProposalRetentionEraseSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        {
            let erase = &report.outcome.erase;
            serde_json::to_string(&erase.erasure)
                .map_err(io::Error::other)
                .and_then(|erasure| {
                    render_report(
                        "Erased the retained Proposal.",
                        &[
                            ("action", erase.action_id.clone()),
                            ("proposal id", erase.proposal_id.clone()),
                            ("submission version", erase.submission_version.to_string()),
                            ("retention mode", erase.retention_mode.to_owned()),
                            ("erased", erasure),
                            (
                                "pending external deletions",
                                erase.pending_external_deletions.to_string(),
                            ),
                            (
                                "external deletion tombstones",
                                erase.external_deletion_tombstones.to_string(),
                            ),
                        ],
                        stdout,
                    )
                })
        }
    };
    let result = result.and_then(|()| {
        if format.is_json() || report.outcome.diagnostics.is_empty() {
            Ok(())
        } else {
            write_runtime_findings(&report.outcome.diagnostics, stdout)
        }
    });
    write_result(result, stderr)
}

fn write_proposal_cancellation_success(
    report: &ProposalCancellationSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let cancellation = &report.outcome.cancellation;
        render_report(
            "Cancelled the Proposal.",
            &[
                ("action", cancellation.action_id.clone()),
                ("proposal id", cancellation.proposal_id.clone()),
                (
                    "submission version",
                    cancellation.submission_version.to_string(),
                ),
                ("previous state", cancellation.previous_state.clone()),
                (
                    "blocked reason",
                    cancellation
                        .blocked_reason
                        .clone()
                        .unwrap_or_else(|| "none".to_owned()),
                ),
                ("state", cancellation.state.to_owned()),
            ],
            stdout,
        )
    };
    write_result(result, stderr)
}

fn write_review_recovery_success(
    report: &ReviewRecoverySuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        let recovery = &report.outcome.recovery;
        render_report(
            match recovery.state {
                "uncertain" => "Queued the review for resubmission.",
                "queued" => "Queued the approved application for retry.",
                _ => "Closed the review.",
            },
            &[
                ("action", recovery.action_id.clone()),
                ("proposal id", recovery.proposal_id.clone()),
                (
                    "submission version",
                    recovery.submission_version.to_string(),
                ),
                ("authority", recovery.authority.clone()),
                ("previous state", recovery.previous_state.clone()),
                (
                    "previous code",
                    recovery
                        .previous_code
                        .clone()
                        .unwrap_or_else(|| "none".to_owned()),
                ),
                ("state", recovery.state.to_owned()),
                ("code", recovery.code.unwrap_or("none").to_owned()),
            ],
            stdout,
        )
    };
    write_result(result, stderr)
}

fn data_operation_name(operation: DataOperationArg) -> &'static str {
    match operation {
        DataOperationArg::Create => "create",
        DataOperationArg::Patch => "patch",
    }
}

fn write_migration_explain_human(
    report: &MigrationExplainSuccessReport,
    stdout: &mut dyn Write,
) -> io::Result<()> {
    let plan = &report.plan;
    let counts = plan.change_counts();
    let mut lines = report::Lines::new();
    lines.lead(&format!(
        "Explained the migration plan. {}, {}.",
        report::counted(plan.change_count(), "change"),
        report::counted(plan.reviewed_migrations().len(), "reviewed migration")
    ));
    lines.pairs(&[
        ("assurance", "runtime-bound".to_owned()),
        ("package digest", report.package_digest.clone()),
        ("plan kind", plan_kind_name(plan.plan_kind()).to_owned()),
        ("has predecessor", plan.has_predecessor().to_string()),
        ("has prior baseline", plan.has_prior_baseline().to_string()),
        ("change count", plan.change_count().to_string()),
        (
            "compatible additive changes",
            counts.compatible_additive().to_string(),
        ),
        (
            "data backfill required changes",
            counts.data_backfill_required().to_string(),
        ),
        (
            "access or disclosure changes",
            counts.access_or_disclosure_change().to_string(),
        ),
        (
            "destructive or irreversible changes",
            counts.destructive_or_irreversible().to_string(),
        ),
        ("unsupported changes", counts.unsupported().to_string()),
        (
            "generated statement count",
            plan.generated_statement_count().to_string(),
        ),
        (
            "reviewed migration count",
            plan.reviewed_migrations().len().to_string(),
        ),
    ]);

    // Each reviewed migration is a group of its own, so its fields are named
    // once at the head instead of on every line beneath it.
    for (index, migration) in plan.reviewed_migrations().iter().enumerate() {
        lines.blank();
        lines.item(&format!("reviewed migration {}", index + 1));
        let mut fields = vec![
            (
                "change class",
                change_class_name(migration.change_class()).to_owned(),
            ),
            ("recovery", recovery_name(migration.recovery()).to_owned()),
            ("lock timeout ms", migration.lock_timeout_ms().to_string()),
            (
                "statement timeout ms",
                migration.statement_timeout_ms().to_string(),
            ),
            (
                "transactional step count",
                migration.transactional_step_count().to_string(),
            ),
            (
                "chunked step count",
                migration.chunked_step_count().to_string(),
            ),
            (
                "pre-assertion count",
                migration.pre_assertion_count().to_string(),
            ),
            (
                "post-assertion count",
                migration.post_assertion_count().to_string(),
            ),
            ("backup required", migration.backup_required().to_string()),
        ];
        if let Some(bounds) = migration.chunked_step_bounds() {
            fields.push((
                "minimum chunk size",
                bounds.minimum_chunk_size().to_string(),
            ));
            fields.push((
                "maximum chunk size",
                bounds.maximum_chunk_size().to_string(),
            ));
            fields.push((
                "maximum total rows",
                bounds.maximum_total_rows().to_string(),
            ));
        }
        lines.pairs_at(2, &fields);
    }
    stdout.write_all(lines.finish().as_bytes())
}

fn plan_kind_name(kind: MigrationInspectionPlanKind) -> &'static str {
    match kind {
        MigrationInspectionPlanKind::Initial => "initial",
        MigrationInspectionPlanKind::CompatibleAdditive => "compatible-additive",
        MigrationInspectionPlanKind::Reviewed => "reviewed",
    }
}

fn change_class_name(class: CompiledRegistryChangeClass) -> &'static str {
    match class {
        CompiledRegistryChangeClass::CompatibleAdditive => "compatible-additive",
        CompiledRegistryChangeClass::DataBackfillRequired => "data-backfill-required",
        CompiledRegistryChangeClass::AccessOrDisclosureChange => "access-or-disclosure-change",
        CompiledRegistryChangeClass::DestructiveOrIrreversible => "destructive-or-irreversible",
        CompiledRegistryChangeClass::Unsupported => "unsupported",
    }
}

fn recovery_name(recovery: ReviewedMigrationRecovery) -> &'static str {
    match recovery {
        ReviewedMigrationRecovery::ExactTargetResume => "exact-target-resume",
    }
}

fn write_diff_success(
    report: &DiffSuccessReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let result = if format.is_json() {
        write_ctl_report(format, &mut *stdout, report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        report
            .diff
            .changes
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<Vec<String>, _>>()
            .map_err(io::Error::other)
            .and_then(|changes| {
                let mut lines = report::Lines::new();
                lines.lead(&format!(
                    "Classified the candidate against the baseline. {}.",
                    report::counted(changes.len(), "change")
                ));
                lines.pairs(&[
                    ("profile", "authoring".to_owned()),
                    (
                        "baseline assurance",
                        match report.baseline_assurance {
                            BaselineAssurance::RuntimeBound => "runtime-bound",
                            BaselineAssurance::IntegrityOnly => "integrity-only",
                        }
                        .to_owned(),
                    ),
                    (
                        "baseline package revision",
                        report.diff.baseline_package_revision.clone(),
                    ),
                    (
                        "baseline registry revision",
                        report.diff.baseline_registry_revision.clone(),
                    ),
                    (
                        "candidate registry revision",
                        report.diff.candidate_registry_revision.clone(),
                    ),
                    ("changes", changes.len().to_string()),
                ]);
                if !changes.is_empty() {
                    lines.blank();
                    for change in &changes {
                        lines.bullet(change);
                    }
                }
                lines.findings(&report_findings(&report.findings));
                stdout.write_all(lines.finish().as_bytes())
            })
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            let _ = writeln!(stderr, "bregctl: output could not be written");
            ExitCode::from(OPERATIONAL_FAILURE_EXIT)
        }
    }
}

fn write_refusal(
    refusal: &Refusal,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    if format == OutputFormat::Junit {
        if let Err(error) = stdout.write_all(junit::failure(refusal).as_bytes()) {
            return write_result(Err(error), stderr);
        }
    }
    match refusal {
        Refusal::Tool(report) => write_failure(report, format, stdout, stderr),
        Refusal::Document(refusal) => write_document_failure(refusal, format, stdout, stderr),
    }
}

fn write_document_failure(
    refusal: &DocumentRefusal,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let exit = if refusal
        .report
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code.ends_with(".unavailable"))
    {
        OPERATIONAL_FAILURE_EXIT
    } else {
        DOMAIN_REFUSAL_EXIT
    };
    let status = registry_cli_report::Status::from_exit(exit).as_str();
    let result = if format.is_json() {
        let written = if refusal.command == "explain" {
            write_ctl_report(
                format,
                &mut *stdout,
                &DocumentFailureReport {
                    ok: false,
                    command: refusal.command,
                    status,
                    diagnostics: check::ranked_diagnostics(refusal.report.diagnostics()),
                },
            )
        } else {
            write_ctl_report(
                format,
                &mut *stdout,
                &DocumentFailureReport {
                    ok: false,
                    command: refusal.command,
                    status,
                    diagnostics: refusal.report.diagnostics(),
                },
            )
        };
        written
            .map_err(io::Error::other)
            .and_then(|()| writeln!(stdout))
    } else {
        // One sentence of the command's own, then the reader's diagnostics
        // and summary line unchanged.
        write!(
            stderr,
            "bregctl {} refused {}.\n{}",
            refusal.command,
            refusal.subject,
            refusal.report.render_human()
        )
    };
    if result.is_err() {
        let _ = writeln!(stderr, "bregctl: output could not be written");
        return ExitCode::from(OPERATIONAL_FAILURE_EXIT);
    }
    ExitCode::from(exit)
}

fn write_failure(
    report: &FailureReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let exit = if report
        .diagnostics
        .iter()
        .any(tool_diagnostic_is_operational)
    {
        OPERATIONAL_FAILURE_EXIT
    } else {
        DOMAIN_REFUSAL_EXIT
    };
    write_failure_with_exit(report, format, stdout, stderr, exit)
}

fn tool_diagnostic_is_operational(diagnostic: &ToolDiagnostic) -> bool {
    diagnostic.code.ends_with(".unavailable")
        || (diagnostic.artifact == DiagnosticArtifact::SchemaTestDatabase
            && diagnostic.suggested_action == SuggestedAction::PrepareSchemaTestDatabase)
}

fn write_failure_with_exit(
    report: &FailureReport,
    format: OutputFormat,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    exit: u8,
) -> ExitCode {
    let result = if format.is_json() {
        serde_json::to_value(report)
            .map_err(io::Error::other)
            .and_then(|mut value| {
                value["status"] = json!(registry_cli_report::Status::from_exit(exit).as_str());
                write_ctl_report(format, &mut *stdout, &value).map_err(io::Error::other)
            })
            .and_then(|()| writeln!(stdout))
    } else {
        {
            // A refusal is reported on stderr, and it is the whole report:
            // the lead sentence names the command that refused, and the
            // diagnostics below it carry their own severity and closing count.
            let mut lines = report::Lines::new();
            lines.lead(&format!("bregctl {} refused.", report.command));
            let messages = report
                .diagnostics
                .iter()
                .map(|diagnostic| match &diagnostic.suggested_action {
                    SuggestedAction::PostureRecovery(action) => {
                        format!("{} Next: {action}", diagnostic.message)
                    }
                    SuggestedAction::RuntimeRecovery(action) => {
                        format!("{} Next: {action}", diagnostic.message)
                    }
                    _ => diagnostic.message.clone(),
                })
                .collect::<Vec<_>>();
            let mut findings = report_findings(&report.diagnostics);
            for (finding, message) in findings.iter_mut().zip(&messages) {
                finding.message = message;
            }
            lines.refusal_findings(&findings);
            stderr.write_all(lines.finish().as_bytes())
        }
    };
    if result.is_err() {
        let _ = writeln!(stderr, "bregctl: output could not be written");
        return ExitCode::from(OPERATIONAL_FAILURE_EXIT);
    }
    ExitCode::from(exit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn write_doctor_fixture(
        advisories: &[registry_breg::postgres::BaselineAdvisory],
        role_mode: registry_breg::postgres::RoleMode,
        unbound_review_authorities: &[String],
        unavailable_external_projections: &BTreeMap<String, String>,
        external_projections: &[registry_breg::startup::ExternalProjectionStatus],
        external_refresh_plans: &[registry_breg::startup::ExternalRefreshPlanStatus],
        external_refresh_timings: &[registry_breg::runtime_config::ExternalRefreshTiming],
        format: OutputFormat,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> ExitCode {
        let success = doctor::DoctorSuccess {
            checked: registry_breg::startup::CheckedStartup {
                recorded_posture: Posture::Production,
                postgres_advisories: advisories.to_vec(),
                blocked_hook_deliveries: Vec::new(),
                role_mode,
                unbound_review_authorities: unbound_review_authorities.to_vec(),
                unavailable_external_projections: unavailable_external_projections.clone(),
                external_projections: external_projections.to_vec(),
                external_refresh_plans: external_refresh_plans.to_vec(),
                unactivated_unique_indexes: Vec::new(),
            },
            diagnostics: Vec::new(),
            external_refresh_timings: external_refresh_timings.to_vec(),
        };
        write_doctor_success(&success, format, stdout, stderr)
    }

    #[test]
    fn statistics_diagnostic_keeps_the_development_peer_refusal_kind() {
        let (code, ..) = statistics_client_diagnostic(
            &registry_breg_client::BaseRegistryClientError::DevelopmentPeer,
        );
        assert_eq!(code, "statistics.development-peer");
    }

    #[test]
    fn reviewed_plan_refusal_names_a_blind_index_write_by_ids_only() {
        let (code, message) = reviewed_plan_refusal(
            PackageError::ReviewedMigration(ReviewedMigrationError::BlindIndexWrite {
                entity_id: "asset".to_owned(),
                field_id: "secret".to_owned(),
            }),
            "asset.secret FieldLookupChanged",
        );
        assert_eq!(code, "migration.review.blind-index-write-refused");
        assert!(message.contains("field `secret` on Record type `asset`"));
        assert!(message.contains("field-encryption-backfill"));
        let (code, message) = reviewed_plan_refusal(
            PackageError::ReviewedMigration(ReviewedMigrationError::TimerFieldUpdate {
                entity_id: "asset".to_owned(),
                field_id: "due".to_owned(),
            }),
            "asset.due FieldRequirednessChanged",
        );
        assert_eq!(code, "migration.review.timer-field-update-refused");
        assert!(message.contains("field `due` on Record type `asset`"));
        let (code, message) = reviewed_plan_refusal(
            PackageError::ReviewedMigration(ReviewedMigrationError::Coverage),
            "asset.secret FieldLookupChanged",
        );
        assert_eq!(code, "migration.review.coverage-refused");
        assert!(message.contains("asset.secret FieldLookupChanged"));
        let (code, message) = reviewed_plan_refusal(
            PackageError::ReviewedMigration(ReviewedMigrationError::OpenWork {
                refusals: vec![(
                    "correct-name".to_owned(),
                    registry_breg::migration_plan::open_work::OpenWorkRefusal::StatementRequired {
                        changes: vec![
                            registry_breg::migration_plan::open_work::OpenWorkChange::Review,
                        ],
                    },
                )],
            }),
            "correct-name ActionChanged",
        );
        assert_eq!(code, "breg.migration.open-work-statement-required");
        assert!(message.contains("`correct-name`"), "{message}");
        assert!(message.contains("`openWork: resubmit`"), "{message}");
        let (code, message) = reviewed_plan_refusal(
            PackageError::ReviewedMigration(ReviewedMigrationError::Unclaimed {
                changes: vec![registry_breg::package::CompiledRegistryChange {
                    class: CompiledRegistryChangeClass::AccessOrDisclosureChange,
                    code: registry_breg::package::CompiledRegistryChangeCode::EntityDisclosureConditionsChanged,
                    target: registry_breg::package::CompiledRegistryChangeTarget {
                        kind: registry_breg::package::CompiledRegistryChangeTargetKind::RecordType,
                        record_type_id: Some("site".to_owned()),
                        member_id: None,
                    },
                }],
            }),
            "asset.batch FieldAddedRequired",
        );
        assert_eq!(code, "migration.review.coverage-refused");
        assert!(
            message.contains("entity-disclosure-conditions-changed at site"),
            "{message}"
        );
        assert!(message.contains("`covers` list"), "{message}");
    }

    #[test]
    fn field_encryption_preflight_fails_on_a_reindex_collision_naming_record_ids_only() {
        use registry_breg::field_encryption_backfill::{
            BlindIndexReindexFieldPreflight, BlindIndexReindexStepPreflight,
            FieldEncryptionBackfillPreflightReport,
        };
        let report = FieldEncryptionBackfillPreflightReport {
            steps: Vec::new(),
            reindex_steps: vec![BlindIndexReindexStepPreflight {
                entity_id: "asset".to_owned(),
                step_id: "reindex-secret-lookup".to_owned(),
                maximum_total_rows: 10,
                row_count: 3,
                fields: vec![
                    BlindIndexReindexFieldPreflight {
                        field_id: "alias".to_owned(),
                        unique_blind_index: true,
                        duplicate_record_ids: Vec::new(),
                    },
                    BlindIndexReindexFieldPreflight {
                        field_id: "secret".to_owned(),
                        unique_blind_index: true,
                        duplicate_record_ids: vec!["r-1".to_owned(), "r-3".to_owned()],
                    },
                ],
            }],
        };
        let collisions = field_encryption_preflight_collisions(&report);
        assert_eq!(
            collisions,
            vec![(
                "asset".to_owned(),
                "secret".to_owned(),
                vec!["r-1".to_owned(), "r-3".to_owned()]
            )]
        );
        assert!(field_encryption_preflight_row_limits(&report).is_empty());
        let failure = field_encryption_preflight_refusal(collisions, &[]);
        assert!(!failure.ok);
        assert_eq!(failure.diagnostics.len(), 1);
        let rendered = serde_json::to_string(&failure).expect("the failure renders");
        assert!(rendered.contains("field-encryption.preflight.duplicate-records"));
        assert!(rendered.contains("r-1, r-3"));
    }

    #[test]
    fn field_encryption_preflight_fails_on_a_reindex_over_its_row_ceiling() {
        use registry_breg::field_encryption_backfill::{
            BlindIndexReindexFieldPreflight, BlindIndexReindexStepPreflight,
            FieldEncryptionBackfillPreflightReport,
        };
        let step = |step_id: &str, row_count| BlindIndexReindexStepPreflight {
            entity_id: "asset".to_owned(),
            step_id: step_id.to_owned(),
            maximum_total_rows: 2,
            row_count,
            fields: vec![BlindIndexReindexFieldPreflight {
                field_id: "secret".to_owned(),
                unique_blind_index: false,
                duplicate_record_ids: Vec::new(),
            }],
        };
        let report = FieldEncryptionBackfillPreflightReport {
            steps: Vec::new(),
            reindex_steps: vec![step("at-ceiling", 2), step("over-ceiling", 3)],
        };
        let row_limits = field_encryption_preflight_row_limits(&report);
        assert_eq!(row_limits.len(), 1);
        assert_eq!(row_limits[0].step_id, "over-ceiling");
        let failure = field_encryption_preflight_refusal(Vec::new(), &row_limits);
        assert!(!failure.ok);
        assert_eq!(failure.diagnostics.len(), 1);
        let rendered = serde_json::to_string(&failure).expect("the failure renders");
        assert!(rendered.contains("field-encryption.preflight.reindex-row-limit"));
        assert!(rendered.contains("over-ceiling: 3 rows exceed its reviewed maxTotalRows of 2"));
    }
    use registry_breg::postgres::RoleMode;

    #[test]
    fn help_and_usage_output_failures_are_operational_in_both_formats() {
        struct ClosedOutput;
        impl Write for ClosedOutput {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for arguments in [
            vec!["bregctl", "--help"],
            vec!["bregctl", "--format=json", "help"],
            vec!["bregctl", "--unknown-option"],
            vec!["bregctl", "--format=json", "--unknown-option"],
        ] {
            let exit = run_from(arguments.clone(), &mut ClosedOutput, &mut ClosedOutput);
            assert_eq!(
                exit,
                ExitCode::from(OPERATIONAL_FAILURE_EXIT),
                "{arguments:?}"
            );
        }
    }

    #[test]
    fn an_unreachable_status_database_has_an_operational_report_and_exit() {
        let report = status_lifecycle_failure(ApplyLifecycleError::Apply(
            registry_breg::migration::MigrationError::DatabaseUnavailable,
        ));
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let exit = write_failure(&report, OutputFormat::Json, &mut stdout, &mut stderr);
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
        assert!(stderr.is_empty());
        let value: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(value["status"], "operational-failure");
        assert_eq!(
            value["diagnostics"][0]["code"],
            "status.database.unavailable"
        );
    }

    #[test]
    fn schema_test_connection_causes_keep_their_result_class() {
        use registry_breg::postgres::DatabaseConnectionCause;

        for (cause, code, exit, status) in [
            (
                DatabaseConnectionCause::Unreachable,
                "test.database.unreachable",
                OPERATIONAL_FAILURE_EXIT,
                "operational-failure",
            ),
            (
                DatabaseConnectionCause::Capacity,
                "test.database.capacity-exhausted",
                OPERATIONAL_FAILURE_EXIT,
                "operational-failure",
            ),
            (
                DatabaseConnectionCause::Tls,
                "test.database.tls-refused",
                OPERATIONAL_FAILURE_EXIT,
                "operational-failure",
            ),
            (
                DatabaseConnectionCause::Authentication,
                "test.database.authentication-refused",
                OPERATIONAL_FAILURE_EXIT,
                "operational-failure",
            ),
            (
                DatabaseConnectionCause::DatabaseMissing,
                "test.database.missing",
                OPERATIONAL_FAILURE_EXIT,
                "operational-failure",
            ),
            (
                DatabaseConnectionCause::Timeout,
                "test.database.timeout",
                OPERATIONAL_FAILURE_EXIT,
                "operational-failure",
            ),
            (
                DatabaseConnectionCause::Configuration,
                "test.database.configuration-refused",
                DOMAIN_REFUSAL_EXIT,
                "domain-refusal",
            ),
            (
                DatabaseConnectionCause::Secret,
                "test.database.secret-refused",
                DOMAIN_REFUSAL_EXIT,
                "domain-refusal",
            ),
        ] {
            let report = schema_test_database_connection_failure(cause);
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let actual_exit = write_failure(&report, OutputFormat::Json, &mut stdout, &mut stderr);
            assert_eq!(actual_exit, ExitCode::from(exit), "{code}");
            assert!(stderr.is_empty(), "{code}");
            let value: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(value["diagnostics"][0]["code"], code);
            assert_eq!(value["status"], status, "{code}");
        }
    }

    #[test]
    fn diagnostic_and_assurance_words_use_the_public_kebab_case_contract() {
        assert_eq!(
            serde_json::to_value(DiagnosticArtifact::RuntimeConfiguration).unwrap(),
            "runtime-configuration"
        );
        assert_eq!(
            serde_json::to_value(SuggestedAction::CorrectRuntimeConfiguration).unwrap(),
            "correct-runtime-configuration"
        );
    }

    #[test]
    fn successful_findings_serialize_source_and_related_locations() {
        #[derive(Serialize)]
        struct Findings {
            #[serde(serialize_with = "serialize_findings")]
            findings: Vec<ToolDiagnostic>,
        }

        let findings = Findings {
            findings: vec![ToolDiagnostic {
                severity: DiagnosticSeverity::Finding,
                code: "breg.record-type.id-collision".to_owned(),
                artifact: DiagnosticArtifact::RegistryProject,
                path: "/recordTypes/1/id".to_owned(),
                message: "identifiers collide".to_owned(),
                suggested_action: SuggestedAction::ReviewAuthoringFinding,
                source: Some(registry_platform_yaml::Source {
                    file: "modules/core/module.yaml".to_owned(),
                    line: Some(6),
                    column: Some(9),
                }),
                related: vec![ToolRelatedDiagnostic {
                    file: Some("registry.yaml".to_owned()),
                    line: Some(14),
                    column: Some(9),
                    path: "/recordTypes/0/id".to_owned(),
                    message: "the first identifier is defined here".to_owned(),
                }],
            }],
        };

        let encoded = serde_json::to_value(findings).unwrap();
        assert_eq!(encoded["findings"][0]["severity"], "warning");
        assert_eq!(
            encoded["findings"][0]["source"],
            json!({"file":"modules/core/module.yaml","line":6,"column":9})
        );
        assert_eq!(
            encoded["findings"][0]["related"][0],
            json!({
                "file":"registry.yaml",
                "line":14,
                "column":9,
                "path":"/recordTypes/0/id",
                "message":"the first identifier is defined here"
            })
        );
    }

    #[test]
    fn command_only_findings_render_related_logical_paths_without_source_positions() {
        let diagnostics = vec![Diagnostic {
            severity: DiagnosticSeverity::Finding,
            code: "breg.example".to_owned(),
            path: "recordTypes[id=record].id".to_owned(),
            message: "the identifiers compare the same".to_owned(),
            related: vec![registry_breg::RelatedDiagnostic {
                path: "recordTypes[id=other].id".to_owned(),
                message: "the first identifier is defined here".to_owned(),
            }],
        }];
        let mut rendered = Vec::new();

        render_report_with_findings("Checked the command.", &[], &diagnostics, &mut rendered)
            .unwrap();

        let rendered = String::from_utf8(rendered).unwrap();
        assert!(rendered.contains("note:"));
        assert!(rendered.contains("recordTypes[id=other].id"));
        assert!(rendered.contains("the first identifier is defined here"));
    }

    #[test]
    fn statistics_mutation_reports_keep_binary_and_release_versions_distinct() {
        use registry_breg::statistics::{
            ReleaseStatus, ReleaseVersionHeader, WithdrawalDocument, WithdrawalReason,
        };

        for (command, content_digest, withdrawal, lead) in [
            (
                "statistics publish",
                Some(format!("sha256:{}", "3".repeat(64))),
                None,
                "Published the statistical release version.",
            ),
            (
                "statistics withdraw",
                None,
                Some(WithdrawalDocument {
                    withdrawn_at: "2026-10-28T02:00:00Z".to_owned(),
                    reason: WithdrawalReason::SourceDataError,
                }),
                "Withdrew the statistical release version.",
            ),
        ] {
            let report = StatisticsMutationSuccessReport {
                ok: true,
                command,
                release: ReleaseVersionHeader {
                    dataset: "population".to_owned(),
                    period: "2026-09".to_owned(),
                    version: 7,
                    status: ReleaseStatus::Final,
                    snapshot: Some("history:7".to_owned()),
                    computed_at: "2026-10-28T01:00:00Z".to_owned(),
                    package_digest: format!("sha256:{}", "1".repeat(64)),
                    definition_digest: format!("sha256:{}", "2".repeat(64)),
                    content_digest: content_digest.clone(),
                    withdrawal: withdrawal.clone(),
                }
                .into(),
            };

            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            assert_eq!(
                write_statistics_success(&report, OutputFormat::Json, &mut stdout, &mut stderr),
                ExitCode::SUCCESS
            );
            assert!(stderr.is_empty());
            let value: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(
                value["version"],
                registry_platform_buildinfo::DISPLAY_VERSION
            );
            assert_eq!(value["releaseVersion"], 7);
            assert_eq!(value["status"], "complete");
            assert_eq!(value["outcome"], "final");
            assert_eq!(value["dataset"], "population");
            assert_eq!(value["period"], "2026-09");
            assert_eq!(value["snapshot"], "history:7");
            assert_eq!(value["computedAt"], "2026-10-28T01:00:00Z");
            assert_eq!(value["packageDigest"], format!("sha256:{}", "1".repeat(64)));
            assert_eq!(
                value["definitionDigest"],
                format!("sha256:{}", "2".repeat(64))
            );
            assert_eq!(value["diagnostics"], json!([]));
            match (&content_digest, &withdrawal) {
                (Some(content_digest), None) => {
                    assert_eq!(value["contentDigest"], content_digest.as_str());
                    assert!(value.get("withdrawal").is_none());
                }
                (None, Some(withdrawal)) => {
                    assert!(value.get("contentDigest").is_none());
                    assert_eq!(
                        value["withdrawal"],
                        serde_json::to_value(withdrawal).unwrap()
                    );
                }
                _ => unreachable!(),
            }

            stdout.clear();
            assert_eq!(
                write_statistics_success(&report, OutputFormat::Human, &mut stdout, &mut stderr),
                ExitCode::SUCCESS
            );
            assert!(stderr.is_empty());
            let rendered = plain(&stdout);
            assert!(rendered.starts_with(lead), "{rendered}");
            assert!(rendered.lines().any(|line| {
                let line = line.trim_start();
                line.starts_with("version") && line.ends_with('7')
            }));
        }
    }

    #[test]
    fn runtime_path_refusal_uses_a_kebab_case_operation_code() {
        let report = inspection_failure(
            "verify",
            "verify",
            RuntimePackageInspectionError::RuntimeConfigPath,
        );
        assert_eq!(
            report.diagnostics[0].code,
            "verify.runtime-config.path-invalid"
        );
    }

    #[test]
    fn baseline_assurance_words_use_the_public_kebab_case_contract() {
        assert_eq!(
            serde_json::to_value(BaselineAssurance::RuntimeBound).unwrap(),
            "runtime-bound"
        );
        assert_eq!(
            serde_json::to_value(BaselineAssurance::IntegrityOnly).unwrap(),
            "integrity-only"
        );
    }

    #[test]
    fn a_validator_reason_that_repeats_the_value_is_not_the_usage_message() {
        let refused = |reason: fn(&str) -> Result<String, String>, value: &str| {
            let error = clap::Command::new("bregctl")
                .arg(
                    clap::Arg::new("reference")
                        .long("reference")
                        .value_parser(reason),
                )
                .try_get_matches_from(["bregctl", "--reference", value])
                .unwrap_err();
            usage_message(&error, &[])
        };
        let echoing = refused(
            |value| Err(format!("--reference refused {value}")),
            "sentinel-7f3a9c",
        );
        assert!(!echoing.contains("sentinel-7f3a9c"), "{echoing}");
        assert!(
            echoing.starts_with("invalid value for --reference <reference>"),
            "{echoing}"
        );
        let value_free = refused(
            |_| Err("--reference must not contain control characters".to_owned()),
            "change\n42",
        );
        assert!(
            value_free.starts_with("--reference must not contain control characters\n"),
            "{value_free}"
        );
    }

    fn reconcile_lifecycle_outcome(outcome: &'static str) -> ReconcileLifecycleOutcome {
        ReconcileLifecycleOutcome {
            outcome,
            executed: false,
            maintenance_status: Some("failed".to_owned()),
            maintenance_target_package_digest: Some("rev-2".to_owned()),
            active_package_digest: Some("rev-1".to_owned()),
            target_package_digest: "rev-2".to_owned(),
            target_catalog_finding: None,
            active_catalog_finding: None,
            unresolvable_reason: None,
            plan_kind: "compiled-additive",
            migration_step_count: 0,
            reviewed_plan_closed: None,
            durable_step_progress: None,
        }
    }

    #[test]
    fn a_refused_active_package_names_package_root_apart_from_the_target() {
        let diagnostic = |error| {
            let report = serde_json::to_value(lifecycle_failure("plan", error))
                .expect("the failure report serializes");
            report["diagnostics"][0].clone()
        };
        let target = diagnostic(ApplyLifecycleError::TargetPackage(PackageError::Integrity));
        assert_eq!(target["code"], "apply.package.refused");
        assert_eq!(target["path"], "package");
        assert_eq!(target["message"], "the activation package was refused");

        let active = diagnostic(ApplyLifecycleError::CurrentPackage(PackageError::Integrity));
        assert_eq!(active["code"], "apply.package.refused");
        assert_eq!(active["path"], "package.root");
        assert_eq!(
            active["message"],
            "the active package at package.root was refused"
        );

        let active = diagnostic(ApplyLifecycleError::CurrentPackage(
            PackageError::Permissions,
        ));
        assert_eq!(active["path"], "package.root");
        assert!(
            active["message"]
                .as_str()
                .is_some_and(|message| message.contains("package.root")),
            "{active}"
        );

        let local_identity = diagnostic(ApplyLifecycleError::TargetPackage(
            PackageError::DeploymentIdentity,
        ));
        assert_eq!(
            local_identity["code"],
            "apply.package.deployment-identity-refused"
        );
        assert_eq!(local_identity["path"], "package");
        assert_eq!(local_identity["suggestedAction"], "correct-package-build");
        assert!(
            local_identity["message"]
                .as_str()
                .is_some_and(|message| message.contains("replace canonicalBaseIri")
                    && message.contains("--posture development")
                    && message.contains("REGISTRY_STACK_POSTURE=development")
                    && message.contains("Nothing was changed")),
            "{local_identity}"
        );
    }

    #[test]
    fn migration_reconcile_reports_an_unresolvable_outcome_as_a_refusal() {
        match migration_reconcile_report(reconcile_lifecycle_outcome("unresolvable")) {
            Ok(_) => panic!("an unresolvable outcome must not be reported as ok: true"),
            Err(report) => {
                assert!(!report.ok);
                assert_eq!(
                    report.diagnostics[0].code,
                    "migration.reconcile.outcome.unresolvable"
                );
                assert_eq!(
                    report.diagnostics[0].suggested_action,
                    SuggestedAction::ReconcileFailedMigration
                );
            }
        }
    }

    #[test]
    fn migration_reconcile_refusal_keeps_the_assessed_findings() {
        let mut outcome = reconcile_lifecycle_outcome("unresolvable");
        outcome.target_catalog_finding = Some("target_finding_canary");
        outcome.active_catalog_finding = Some("active_finding_canary");
        outcome.unresolvable_reason = Some("reason_canary");
        let Err(report) = migration_reconcile_report(outcome) else {
            panic!("an unresolvable outcome must be refused");
        };
        let message = &report.diagnostics[0].message;
        for finding in [
            "target_finding_canary",
            "active_finding_canary",
            "reason_canary",
        ] {
            assert!(
                message.contains(finding),
                "the refusal must keep {finding}: {message}"
            );
        }
    }

    #[test]
    fn migration_reconcile_assessment_and_execution_share_unresolvable_diagnostics() {
        use registry_breg::migration_reconcile::UNRESOLVABLE_CATALOG_UNMATCHED;

        for (reason, action, guidance) in [
            (
                UNRESOLVABLE_CATALOG_UNMATCHED,
                "reconcile-failed-migration",
                "Inspect the cause and reconcile the exact pinned target",
            ),
            (
                UNRESOLVABLE_STEPS_COMMITTED,
                "retry-pinned-apply",
                "Fix the cause and retry the exact pinned `bregctl apply`",
            ),
            (
                UNRESOLVABLE_TARGET_FIELD_KEY_BOUND,
                "retry-pinned-apply",
                "Fix the cause and retry the exact pinned `bregctl apply`",
            ),
        ] {
            let target_catalog_finding = Some("target_finding_canary");
            let active_catalog_finding = Some("active_finding_canary");
            let mut outcome = reconcile_lifecycle_outcome("unresolvable");
            outcome.target_catalog_finding = target_catalog_finding;
            outcome.active_catalog_finding = active_catalog_finding;
            outcome.unresolvable_reason = Some(reason);
            let Err(assessment) = migration_reconcile_report(outcome) else {
                panic!("an unresolvable outcome must be refused");
            };
            let execution = reconcile_lifecycle_failure(ReconcileLifecycleError::Reconcile(
                ReconcileError::Unresolvable {
                    reason,
                    target_catalog_finding,
                    active_catalog_finding,
                },
            ));

            let render = |report: &FailureReport| {
                let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
                assert_eq!(
                    write_failure(report, OutputFormat::Json, &mut stdout, &mut stderr),
                    ExitCode::from(DOMAIN_REFUSAL_EXIT)
                );
                assert!(stderr.is_empty());
                serde_json::from_slice::<Value>(&stdout).expect("the refusal report is JSON")
            };
            let report = render(&assessment);
            assert_eq!(report, render(&execution), "{reason}");
            assert_eq!(report["ok"], false);
            assert_eq!(report["command"], "migration reconcile");
            assert_eq!(report["status"], "domain-refusal");
            let diagnostic = &report["diagnostics"][0];
            assert_eq!(
                diagnostic["code"],
                "migration.reconcile.outcome.unresolvable"
            );
            assert_eq!(diagnostic["artifact"], "database-migration");
            assert_eq!(diagnostic["path"], "database");
            assert_eq!(diagnostic["suggestedAction"], action);
            let message = diagnostic["message"].as_str().expect("a refusal message");
            for fragment in [
                reason,
                "target_finding_canary",
                "active_finding_canary",
                guidance,
            ] {
                assert!(message.contains(fragment), "{fragment}: {message}");
            }
            if reason == UNRESOLVABLE_CATALOG_UNMATCHED {
                assert!(!message.contains("the pre-activation backup"));
            } else {
                assert!(message.contains("only if you cannot safely continue"));
            }
        }
    }

    #[test]
    fn migration_reconcile_reports_a_completable_outcome_as_success() {
        match migration_reconcile_report(reconcile_lifecycle_outcome("completable")) {
            Ok(report) => {
                assert!(report.ok);
                assert_eq!(report.outcome.outcome, "completable");
            }
            Err(_) => panic!("a completable outcome is an ordinary assessment success"),
        }
    }

    #[test]
    fn data_import_success_names_the_ingestion_run_it_drove() {
        let report = DataImportSuccessReport {
            ok: true,
            command: "data import",
            package_revision: "package-revision".to_owned(),
            schema_fingerprint: "schema-fingerprint".to_owned(),
            entity_id: "record".to_owned(),
            profile_id: "operator".to_owned(),
            operation: DataOperationArg::Create,
            run_id: "00000000-0000-4000-8000-000000000001".to_owned(),
            input_length: 128,
            item_count: 3,
            completed_chunk_count: 2,
            committed_items: 3,
            complete: true,
        };

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        write_data_import_success(&report, OutputFormat::Json, &mut stdout, &mut stderr);
        let rendered = serde_json::from_slice::<serde_json::Value>(&stdout).unwrap();
        assert_eq!(rendered["runId"], "00000000-0000-4000-8000-000000000001");
        assert_eq!(rendered["complete"], true);

        stdout.clear();
        write_data_import_success(&report, OutputFormat::Human, &mut stdout, &mut stderr);
        let rendered = String::from_utf8(stdout).unwrap();
        assert!(rendered.contains("ingestion run"));
        assert!(rendered.contains("00000000-0000-4000-8000-000000000001"));
    }

    #[test]
    fn statistics_mutations_require_the_http_authority_and_explicit_key() {
        let publish = Cli::try_parse_from([
            "bregctl",
            "statistics",
            "publish",
            "--breg-url",
            "https://registry.example",
            "--access-token-file",
            "/tmp/token",
            "--dataset",
            "population",
            "--period",
            "2026-09",
            "--status",
            "final",
            "--profile",
            "publisher",
            "--idempotency-key",
            "release-2026-09-final",
        ])
        .expect("statistics publish parses");
        let Command::Statistics(statistics) = publish.command else {
            panic!("statistics command parsed");
        };
        let StatisticsCommand::Publish(publish) = statistics.command else {
            panic!("statistics publish parsed");
        };
        assert_eq!(publish.dataset, "population");
        assert_eq!(publish.status, StatisticsStatusArg::Final);

        let withdraw = Cli::try_parse_from([
            "bregctl",
            "statistics",
            "withdraw",
            "--breg-url",
            "https://registry.example",
            "--access-token-file",
            "/tmp/token",
            "--dataset",
            "population",
            "--period",
            "2026-09",
            "--version",
            "2",
            "--reason",
            "source-data-error",
            "--profile",
            "publisher",
            "--idempotency-key",
            "withdraw-2026-09-v2",
        ])
        .expect("statistics withdraw parses");
        let Command::Statistics(statistics) = withdraw.command else {
            panic!("statistics command parsed");
        };
        let StatisticsCommand::Withdraw(withdraw) = statistics.command else {
            panic!("statistics withdraw parsed");
        };
        assert_eq!(withdraw.version, 2);
        assert_eq!(
            withdraw.reason,
            StatisticsWithdrawalReasonArg::SourceDataError
        );

        let help = command()
            .find_subcommand("statistics")
            .expect("statistics help exists")
            .clone()
            .render_long_help()
            .to_string();
        assert!(help.contains("publish"));
        assert!(help.contains("withdraw"));
        assert!(!help.contains("database-url"));
        assert!(!help.contains("database-secret"));
    }

    #[test]
    fn statistics_http_failures_preserve_actionable_cli_diagnostics() {
        use registry_breg_client::BRegProblemCode;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let directory = TestDirectory::create();
        let token_file = directory.path.join("statistics-token");
        fs::write(&token_file, "statistics-token-canary").unwrap();
        let cases = [
            (
                Some(BRegProblemCode::StatisticalDatasetReleaseRefused),
                Some("period-not-ended"),
                "statistics.release.period-not-ended",
            ),
            (
                Some(BRegProblemCode::StatisticalDatasetReleaseRefused),
                Some("negative-value"),
                "statistics.release.negative-value",
            ),
            (
                Some(BRegProblemCode::StatisticalDatasetReleaseRefused),
                Some("code-removed-from-list"),
                "statistics.release.code-removed-from-list",
            ),
            (
                Some(BRegProblemCode::StatisticalDatasetReleaseRefused),
                Some("period-served-by-earlier-series"),
                "statistics.release.period-served-by-earlier-series",
            ),
            (
                Some(BRegProblemCode::StatisticalDatasetReleaseRefused),
                Some("code-outside-period-list"),
                "statistics.release.code-outside-period-list",
            ),
            (
                Some(BRegProblemCode::StatisticalDatasetVersionConflict),
                None,
                "statistical-dataset.version-conflict",
            ),
            (
                Some(BRegProblemCode::IdempotencyConflict),
                None,
                "idempotency.key-reused",
            ),
            (
                Some(BRegProblemCode::IdempotencyExpired),
                None,
                "idempotency.expired",
            ),
            (
                Some(BRegProblemCode::RequestTimeout),
                None,
                "request.timeout",
            ),
            (
                Some(BRegProblemCode::ResourceNotFound),
                None,
                "resource.not-found",
            ),
            (
                Some(BRegProblemCode::AuthenticationRefused),
                None,
                "authentication.refused",
            ),
            (None, None, "statistics.response.invalid"),
        ];
        for withdraw in [false, true] {
            for (problem, reason, expected) in cases {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let response = if let Some(code) = problem {
                    let title = match code.status() {
                        401 => "Unauthorized",
                        404 => "Not Found",
                        409 => "Conflict",
                        410 => "Gone",
                        422 => "Unprocessable Entity",
                        504 => "Gateway Timeout",
                        _ => unreachable!(),
                    };
                    let mut document = json!({
                        "type":format!("https://id.registrystack.org/problems/registry-breg/{}",code.code().replace('.',"/")),
                        "title":title,"status":code.status(),"detail":code.detail(),"code":code.code(),
                        "traceId":"4bf92f3577b34da6a3ce929d0e0e4736"
                    });
                    if let Some(reason) = reason {
                        document["refusalCode"] = json!(reason);
                    }
                    let body = serde_json::to_string(&document).unwrap();
                    format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: application/problem+json\r\nCache-Control: no-store\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        code.status(),
                        title,
                        body.len(),
                        body
                    )
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\ninvalid".to_owned()
                };
                let server = std::thread::spawn(move || {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut request = vec![0; 8192];
                    let count = stream.read(&mut request).unwrap();
                    let request = String::from_utf8_lossy(&request[..count]);
                    assert!(request
                        .starts_with("POST /v1/statistics/population/releases/2025-01/versions"));
                    assert!(request
                        .to_ascii_lowercase()
                        .contains("idempotency-key: statistics-retry-key"));
                    stream.write_all(response.as_bytes()).unwrap();
                });
                let error = if withdraw {
                    statistics_lifecycle::withdraw(
                        DEFAULT_POSTURE,
                        StatisticsWithdrawRequest {
                            breg_url: &url,
                            access_token_file: &token_file,
                            dataset: "population",
                            period: "2025-01",
                            version: 1,
                            reason: registry_breg_client::BRegWithdrawalReason::ComputationError,
                            profile: "publisher",
                            idempotency_key: "statistics-retry-key",
                        },
                    )
                    .unwrap_err()
                } else {
                    statistics_lifecycle::publish(
                        DEFAULT_POSTURE,
                        StatisticsPublishRequest {
                            breg_url: &url,
                            access_token_file: &token_file,
                            dataset: "population",
                            period: "2025-01",
                            status: registry_breg_client::BRegReleaseStatus::Final,
                            profile: "publisher",
                            idempotency_key: "statistics-retry-key",
                        },
                    )
                    .unwrap_err()
                };
                server.join().unwrap();
                let report = statistics_lifecycle_failure("statistics", error);
                let rendered = serde_json::to_value(report).unwrap();
                assert_eq!(rendered["diagnostics"][0]["code"], expected, "{rendered}");
                assert!(!rendered.to_string().contains("statistics-token-canary"));
                if let Some(reason) = reason {
                    let message = rendered["diagnostics"][0]["message"].as_str().unwrap();
                    assert!(
                        message.contains(match reason {
                            "negative-value" => "negative value",
                            "code-removed-from-list" => "put the code back",
                            "period-served-by-earlier-series" => "withdraw its releases",
                            "code-outside-period-list" => "correct the record",
                            _ => "publish after",
                        }),
                        "{rendered}"
                    );
                }
                // A key past its receipt horizon names the key and says the
                // earlier request committed, so the operator reads rather than retries.
                if problem == Some(BRegProblemCode::IdempotencyExpired) {
                    assert_eq!(
                        rendered["diagnostics"][0]["path"], "--idempotency-key",
                        "{rendered}"
                    );
                    assert!(rendered["diagnostics"][0]["message"]
                        .as_str()
                        .unwrap()
                        .contains("committed"));
                }
            }
        }
        // A closed local listener proves transport failures stay distinct from domain refusals.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let error = statistics_lifecycle::publish(
            DEFAULT_POSTURE,
            StatisticsPublishRequest {
                breg_url: &url,
                access_token_file: &token_file,
                dataset: "population",
                period: "2025-01",
                status: registry_breg_client::BRegReleaseStatus::Final,
                profile: "publisher",
                idempotency_key: "statistics-retry-key",
            },
        )
        .unwrap_err();
        let report =
            serde_json::to_value(statistics_lifecycle_failure("statistics", error)).unwrap();
        assert_eq!(
            report["diagnostics"][0]["code"],
            "statistics.transport.failed"
        );
    }

    #[test]
    fn statistics_mutations_refuse_success_for_another_release() {
        use base64::Engine as _;
        use reqwest::StatusCode;
        use sha2::Digest as _;
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let directory = TestDirectory::create();
        let token_file = directory.path.join("statistics-success-token");
        fs::write(&token_file, "statistics-success-token-canary").unwrap();
        let cases = [
            (
                false,
                StatusCode::CREATED,
                json!({
                    "dataset": "other-population",
                    "period": "2025-01",
                    "version": 1,
                    "status": "final",
                    "snapshot": null,
                    "computedAt": "2026-10-03T00:00:00Z",
                    "packageDigest": format!("sha256:{}", "1".repeat(64)),
                    "definitionDigest": format!("sha256:{}", "2".repeat(64)),
                    "contentDigest": format!("sha256:{}", "3".repeat(64)),
                }),
            ),
            (
                true,
                StatusCode::OK,
                json!({
                    "dataset": "population",
                    "period": "2025-01",
                    "version": 1,
                    "status": "final",
                    "snapshot": null,
                    "computedAt": "2026-10-03T00:00:00Z",
                    "packageDigest": format!("sha256:{}", "1".repeat(64)),
                    "definitionDigest": format!("sha256:{}", "2".repeat(64)),
                    "contentDigest": format!("sha256:{}", "3".repeat(64)),
                }),
            ),
        ];

        for (withdraw, status, document) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let body = serde_json::to_vec(&document).unwrap();
            let digest =
                base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(&body));
            let response = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nVary: authorization, accept\r\nRepr-Digest: sha-256=:{digest}:\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status.as_u16(),
                status.canonical_reason().unwrap(),
                body.len(),
                String::from_utf8(body).unwrap()
            );
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = vec![0; 8192];
                let count = stream.read(&mut request).unwrap();
                assert!(String::from_utf8_lossy(&request[..count])
                    .starts_with("POST /v1/statistics/population/releases/2025-01/versions"));
                stream.write_all(response.as_bytes()).unwrap();
            });
            let error = if withdraw {
                statistics_lifecycle::withdraw(
                    DEFAULT_POSTURE,
                    StatisticsWithdrawRequest {
                        breg_url: &url,
                        access_token_file: &token_file,
                        dataset: "population",
                        period: "2025-01",
                        version: 1,
                        reason: registry_breg_client::BRegWithdrawalReason::ComputationError,
                        profile: "publisher",
                        idempotency_key: "statistics-response-binding",
                    },
                )
                .unwrap_err()
            } else {
                statistics_lifecycle::publish(
                    DEFAULT_POSTURE,
                    StatisticsPublishRequest {
                        breg_url: &url,
                        access_token_file: &token_file,
                        dataset: "population",
                        period: "2025-01",
                        status: registry_breg_client::BRegReleaseStatus::Final,
                        profile: "publisher",
                        idempotency_key: "statistics-response-binding",
                    },
                )
                .unwrap_err()
            };
            server.join().unwrap();
            assert!(matches!(error, StatisticsLifecycleError::Response));
        }
    }

    #[test]
    fn statistics_withdraw_refuses_zero_version_in_the_parser() {
        assert!(Cli::try_parse_from([
            "bregctl",
            "statistics",
            "withdraw",
            "--breg-url",
            "http://127.0.0.1:8080",
            "--access-token-file",
            "/tmp/token",
            "--dataset",
            "population",
            "--period",
            "2026-09",
            "--version",
            "0",
            "--reason",
            "disclosure-risk",
            "--profile",
            "publisher",
            "--idempotency-key",
            "withdraw-v0",
        ])
        .is_err());
    }

    #[test]
    fn data_run_recovery_commands_require_the_authorized_runtime_binding() {
        assert!(Cli::try_parse_from([
            "bregctl",
            "data",
            "runs",
            "list",
            "--breg-url",
            "http://127.0.0.1:8080",
            "--access-token-file",
            "/tmp/token",
            "--record-route",
            "widgets",
            "--profile",
            "loader",
            "--status",
            "blocked",
            "--limit",
            "25",
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "bregctl",
            "data",
            "runs",
            "cancel",
            "--breg-url",
            "http://127.0.0.1:8080",
            "--access-token-file",
            "/tmp/token",
            "--record-route",
            "widgets",
            "--profile",
            "loader",
            "--run-id",
            "00000000-0000-4000-8000-000000000001",
        ])
        .is_ok());

        for arguments in [
            vec![
                "bregctl",
                "data",
                "runs",
                "list",
                "--breg-url",
                "http://127.0.0.1:8080",
                "--record-route",
                "widgets",
                "--profile",
                "loader",
            ],
            vec![
                "bregctl",
                "data",
                "runs",
                "cancel",
                "--breg-url",
                "http://127.0.0.1:8080",
                "--access-token-file",
                "/tmp/token",
                "--record-route",
                "widgets",
                "--run-id",
                "00000000-0000-4000-8000-000000000001",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&arguments).is_err(),
                "missing caller authority must be refused: {arguments:?}"
            );
        }
    }

    #[test]
    fn init_template_conflicts_with_every_flag_that_shapes_a_derived_project() {
        assert!(Cli::try_parse_from([
            "bregctl",
            "init",
            "project",
            "--template",
            "minimal-directory"
        ])
        .is_ok());
        for conflicting in [
            vec!["--from", "publicschema"],
            vec!["--selection", "selection.yaml"],
            vec!["--selection-preset", "household"],
            vec!["--from", "publicschema", "--selection", "selection.yaml"],
            vec!["--from", "publicschema", "--selection-preset", "household"],
        ] {
            let mut arguments = vec![
                "bregctl",
                "init",
                "project",
                "--template",
                "minimal-directory",
            ];
            arguments.extend(conflicting);
            let error = Cli::try_parse_from(&arguments).expect_err("template conflict");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{arguments:?}"
            );
        }
    }

    #[test]
    fn init_selection_file_conflicts_with_a_preset() {
        let error = Cli::try_parse_from([
            "bregctl",
            "init",
            "project",
            "--from",
            "publicschema",
            "--selection",
            "selection.yaml",
            "--selection-preset",
            "household",
        ])
        .expect_err("only one selection source is allowed");
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn init_template_publishes_and_enforces_every_shipped_id() {
        let mut init = command()
            .find_subcommand("init")
            .expect("init command exists")
            .clone();
        let template = init
            .get_arguments()
            .find(|argument| argument.get_id() == "template")
            .expect("template argument exists");
        let possible_values = template
            .get_value_parser()
            .possible_values()
            .expect("template has possible values")
            .map(|value| value.get_name().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(possible_values, starters::ids());

        let help = init.render_long_help().to_string();
        for id in starters::ids() {
            assert!(help.contains(id), "init help omits {id}: {help}");
        }

        let error = Cli::try_parse_from([
            "bregctl",
            "init",
            "project",
            "--template",
            "not-a-real-starter",
        ])
        .expect_err("an unknown template must be refused by Clap");
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidValue);
        let message = error.to_string();
        for id in starters::ids() {
            assert!(
                message.contains(id),
                "invalid-value error omits {id}: {message}"
            );
        }
    }

    #[test]
    fn proposal_retention_cleanup_accepts_config_without_request_scope() {
        let parsed = Cli::try_parse_from([
            "bregctl",
            "proposal-retention",
            "cleanup-attachments",
            "--runtime-config",
            "/tmp/runtime.yaml",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Command::ProposalRetention(ProposalRetentionArgs {
                command: ProposalRetentionCommand::CleanupAttachments(_)
            })
        ));
        let removed = Cli::try_parse_from([
            "bregctl",
            "proposal-retention",
            "cleanup-attachments",
            "--config",
            "/tmp/runtime.yaml",
        ])
        .expect_err("the removed --config alias is refused");
        assert_eq!(removed.kind(), clap::error::ErrorKind::UnknownArgument);
        let report = AttachmentCleanupSuccessReport {
            ok: true,
            command: "proposal-retention cleanup-attachments",
            diagnostics: Vec::new(),
            outcome: registry_breg::proposal_retention::AttachmentCleanup {
                pending_external_deletions: 2,
                external_deletion_tombstones: 3,
            },
        };
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            serde_json::json!({
                "ok":true, "command":"proposal-retention cleanup-attachments",
                "pendingExternalDeletions":2, "externalDeletionTombstones":3,
            })
        );
    }

    #[test]
    fn review_recovery_ineligible_diagnostic_names_reason_state_and_code() {
        let report = review_recovery_failure(
            "review-recovery resubmit",
            ReviewRecoveryCliError::Ineligible {
                reason: "request-erased",
                state: "failed".to_owned(),
                code: Some("result-poll-attempts-exhausted".to_owned()),
            },
        );
        let encoded = serde_json::to_string(&report).expect("report encodes");
        assert!(encoded.contains("review-recovery.submission.ineligible"));
        assert!(encoded
            .contains("reason request-erased, state failed, code result-poll-attempts-exhausted"));
    }

    #[test]
    fn older_initiator_recovery_uses_the_upgrade_remedy() {
        let report = review_recovery_failure(
            "review-recovery resubmit",
            ReviewRecoveryCliError::Ineligible {
                reason: "initiator-upgrade",
                state: "failed".into(),
                code: Some("operator-closed".into()),
            },
        );
        let encoded = serde_json::to_string(&report).unwrap();
        for expected in [
            "review-recovery.submission.ineligible",
            "initiator-upgrade",
            "previous matching Registry Stack release",
            "finish or cancel the affected work",
        ] {
            assert!(encoded.contains(expected));
        }
    }

    #[test]
    fn package_changed_recovery_directs_the_requester_to_fresh_review_or_cancel() {
        for command in [
            "review-recovery resubmit",
            "review-recovery retry-application",
        ] {
            let report = review_recovery_failure(
                command,
                ReviewRecoveryCliError::Ineligible {
                    reason: "package-changed",
                    state: "cancelled".into(),
                    code: None,
                },
            );
            let encoded = serde_json::to_string(&report).unwrap();
            for expected in [
                "package-changed",
                "Rebase",
                "fresh Review",
                "Cancel",
                "does not reopen",
            ] {
                assert!(encoded.contains(expected));
            }
            assert!(!encoded.contains("proposal-not-submitted"));
        }
    }

    #[test]
    fn refused_apply_recovery_names_the_refusal_not_a_package_change() {
        let report = review_recovery_failure(
            "review-recovery resubmit",
            ReviewRecoveryCliError::Ineligible {
                reason: "application-refused",
                state: "accepted".into(),
                code: None,
            },
        );
        let encoded = serde_json::to_string(&report).unwrap();
        for expected in ["application-refused", "Rebase", "fresh Review", "Cancel"] {
            assert!(encoded.contains(expected));
        }
        assert!(!encoded.contains("package change"));
    }

    #[test]
    fn proposal_retention_binding_diagnostic_identifies_recovery() {
        let report = proposal_retention_failure(
            "proposal-retention erase",
            ProposalRetentionCliError::AttachmentStorageBindingMismatch,
        );
        let value = serde_json::to_value(report).unwrap();
        let encoded = value.to_string();
        assert!(encoded.contains("proposal-retention.attachment-storage.binding-mismatch"));
        assert!(encoded.contains("restore the original attachment storage binding"));
    }

    use registry_breg::compile_project;

    struct TestDirectory {
        path: PathBuf,
    }

    impl TestDirectory {
        fn create() -> Self {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
                ".bregctl-unit-test-{}-{}",
                std::process::id(),
                STAGING_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).expect("test directory is created");
            Self { path }
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            if self.path.exists() {
                fs::remove_dir_all(&self.path).expect("test directory is removed");
            }
        }
    }

    /// The rendering a pipe, a file, or a test harness receives.
    ///
    /// The renderer always writes the ANSI attributes and `main_entry` wraps
    /// the process streams in an `AutoStream` that strips them for anything
    /// that is not a terminal. A test writes to a `Vec`, so it strips them
    /// here and pins the bytes a reader of a captured transcript would see.
    fn plain(rendered: &[u8]) -> String {
        let rendered = String::from_utf8(rendered.to_vec()).expect("output is UTF-8");
        anstream::adapter::strip_str(&rendered).to_string()
    }

    /// The product payload beside the common machine-readable envelope.
    fn with_ctl_report_header(report: &Value) -> Value {
        let mut written = report.clone();
        written["apiVersion"] = json!(CTL_REPORT_API_VERSION);
        written["kind"] = json!(CTL_REPORT_KIND);
        written["version"] = json!(registry_platform_buildinfo::DISPLAY_VERSION);
        let status = if written["ok"] == true {
            "complete"
        } else {
            "domain-refusal"
        };
        if let Some(word) = written.get("status").cloned() {
            if !matches!(
                word.as_str(),
                Some("complete" | "domain-refusal" | "usage-error" | "operational-failure")
            ) {
                written["outcome"] = word;
                written["status"] = json!(status);
            }
        } else {
            written["status"] = json!(status);
        }
        let members = written.as_object_mut().unwrap();
        if let Some(findings) = members.remove("findings") {
            members.insert("diagnostics".into(), findings);
        }
        members.entry("diagnostics").or_insert_with(|| json!([]));
        written
    }

    fn nested_artifact_path(levels: u32, leaf: &str) -> String {
        let mut path = String::new();
        for level in 0..levels {
            path.push_str(&format!("d{level}/"));
        }
        path.push_str(leaf);
        path
    }

    #[test]
    fn a_generated_artifact_tree_the_tool_could_not_remove_is_refused_before_staging() {
        let directory = TestDirectory::create();
        let files = BTreeMap::from([(
            nested_artifact_path(MAX_REMOVE_TREE_DEPTH, "schema.sql"),
            b"generated".to_vec(),
        )]);

        let refused = write_source_files(&directory.path.join("out"), &files)
            .expect_err("an artifact tree deeper than the removal bound is refused");

        assert_eq!(refused.code, "artifact.path.invalid");
        // The refusal lands before the first artifact is created, and the
        // staging directory the writer had already made is removed, so nothing
        // survives that the tool could not clean up afterwards.
        assert!(!directory.path.join("out").exists());
        assert_eq!(fs::read_dir(&directory.path).unwrap().count(), 0);
    }

    #[test]
    fn a_generated_artifact_tree_at_the_removal_bound_publishes_and_stays_removable() {
        let directory = TestDirectory::create();
        let relative = nested_artifact_path(MAX_REMOVE_TREE_DEPTH - 1, "schema.sql");
        let files = BTreeMap::from([(relative.clone(), b"generated".to_vec())]);

        write_source_files(&directory.path.join("out"), &files)
            .expect("an artifact tree within the removal bound publishes");

        assert_eq!(
            fs::read(directory.path.join("out").join(&relative)).unwrap(),
            b"generated"
        );
        // What the writer accepts, the removal reaches: the deepest tree it
        // will create is one this tool can still take away.
        SafeDir::resolve(&directory.path)
            .expect("the test directory resolves")
            .remove_tree(OsStr::new("out"))
            .expect("the published tree is within the removal bound");
    }

    #[test]
    fn rhai_planner_capture_enforces_normalized_relative_paths_and_source_bound() {
        let directory = TestDirectory::create();
        fs::create_dir_all(directory.path.join("planners")).unwrap();
        fs::write(
            directory.path.join("planners/request.rhai"),
            b"fn plan(ctx) { #{ effects: [] } }\n",
        )
        .unwrap();
        let origin = SafeDir::resolve(&directory.path).expect("the test directory resolves");
        let captured = load_planner_asset_files(
            &origin,
            BTreeMap::from([(
                "planners/request.rhai".to_owned(),
                "registry.yaml".to_owned(),
            )]),
        )
        .expect("safe project-relative planner is captured");
        assert_eq!(captured.assets[0].path, "planners/request.rhai");
        assert!(captured.diagnostics.is_empty());

        for path in [
            "../request.rhai",
            "/request.rhai",
            "planners//request.rhai",
            "planners/request.sql",
            "planners\\request.rhai",
        ] {
            assert_eq!(
                validate_rhai_planner_asset_path("registry.yaml", path)
                    .unwrap_err()
                    .code,
                "breg.source.planner-asset-path-unsafe"
            );
        }

        fs::write(
            directory.path.join("planners/oversized.rhai"),
            vec![b'x'; MAX_RHAI_PLANNER_SOURCE_BYTES as usize + 1],
        )
        .unwrap();
        let oversized = load_planner_asset_files(
            &origin,
            BTreeMap::from([(
                "planners/oversized.rhai".to_owned(),
                "registry.yaml".to_owned(),
            )]),
        )
        .unwrap_err();
        assert_eq!(oversized.code, "breg.source.file-bounds");
    }

    /// The asset readers refuse an escaping path themselves, so the module and
    /// planner path rules are not the only thing between a declared asset and a
    /// file outside the directory the module was listed in.
    #[test]
    fn an_asset_path_that_climbs_out_of_its_origin_is_refused_before_any_component_opens() {
        let directory = TestDirectory::create();
        fs::create_dir_all(directory.path.join("modules/persons")).unwrap();
        fs::write(directory.path.join("modules/outside.sql"), b"outside\n").unwrap();
        let origin = SafeDir::resolve(&directory.path.join("modules/persons"))
            .expect("the module directory resolves");

        for asset_path in ["../outside.sql", "/etc/passwd"] {
            let refused = open_asset_entry(
                &origin,
                asset_path,
                || module_asset_path_diagnostic("persons"),
                |error| {
                    path_diagnostic(
                        error,
                        "breg.source.module-asset-missing",
                        "modules/persons",
                        "the required authoring source is not available",
                        "authoring sources must be regular files and must not be symbolic links",
                    )
                },
            )
            .expect_err("an escaping asset path is refused");

            // The path arm answered, so no component of the escaping path was
            // opened on the way to a missing-source refusal.
            assert_eq!(refused.code, "breg.source.module-asset-path-unsafe");
        }
        assert_eq!(
            fs::read(directory.path.join("modules/outside.sql")).unwrap(),
            b"outside\n"
        );
    }

    #[test]
    fn migration_review_names_distinct_action_targets() {
        use registry_breg::package::{
            CompiledRegistryChange, CompiledRegistryChangeClass, CompiledRegistryChangeCode,
            CompiledRegistryChangeTarget, CompiledRegistryChangeTargetKind,
        };
        let changes = ["create-entry", "correct-entry"].map(|id| CompiledRegistryChange {
            class: CompiledRegistryChangeClass::AccessOrDisclosureChange,
            code: CompiledRegistryChangeCode::ActionChanged,
            target: CompiledRegistryChangeTarget {
                kind: CompiledRegistryChangeTargetKind::Action,
                record_type_id: None,
                member_id: Some(id.to_owned()),
            },
        });
        let rendered = rendered_changes(&changes, |_| true);
        assert!(
            rendered.contains("action-changed at create-entry"),
            "{rendered}"
        );
        assert!(
            rendered.contains("action-changed at correct-entry"),
            "{rendered}"
        );
        assert!(!rendered.contains("at registry"), "{rendered}");
        assert_eq!(diff_change_path(&changes[0]), "changes.create-entry");
    }

    #[test]
    fn an_action_declaring_no_evidence_explains_no_evidence_lifecycle() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/acceptance/person-registration-rhai");
        let project = registry_breg::contract::parse_project_yaml(
            &fs::read(root.join("registry.yaml")).unwrap(),
        )
        .unwrap();
        let assets = project
            .functions
            .iter()
            .map(|function| registry_breg::contract::ModuleAssetSource {
                module: None,
                path: function.source.clone(),
                bytes: fs::read(root.join(&function.source)).unwrap(),
            })
            .collect::<Vec<_>>();
        let compiled = registry_breg::compiler::compile_project_with_assets(
            &project,
            &[],
            &assets,
            registry_breg::compiler::CompileProfile::Authoring,
        )
        .unwrap();
        let explanation = explain_actions(&compiled).unwrap();
        let actions = explanation["actions"].as_array().unwrap();
        assert!(!actions.is_empty());
        for action in actions {
            assert_eq!(action["dependencies"]["evidence"], json!([]));
            assert_eq!(
                action["plan"]["actionPlan"]["abi"],
                "registry.action-plan/v1"
            );
            assert!(action["revision"].as_str().unwrap().starts_with("sha256:"));
        }
    }

    #[test]
    fn an_action_declaring_evidence_explains_the_external_lifecycle_and_call_ceiling() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/acceptance/farmer-landholding-evidence")
            .canonicalize()
            .expect("Evidence fixture canonicalizes");
        let compiled = match compile(&root, ProfileArg::Authoring, "explain") {
            Ok(compiled) => compiled,
            Err(failure) => panic!(
                "Evidence fixture did not compile for explanation: {}",
                failure.diagnostics[0].code
            ),
        };
        let explanation = explain_actions(&compiled).unwrap();
        let actions = explanation["actions"].as_array().unwrap();
        assert!(!actions.is_empty());
        for action in actions {
            assert_eq!(
                action["plan"]["actionPlan"]["abi"],
                "registry.action-plan/v1"
            );
            let evidence = action["dependencies"]["evidence"].as_array().unwrap();
            assert_eq!(evidence.len(), 2);
            assert!(evidence.iter().all(|binding| {
                binding["contractFingerprint"]
                    .as_str()
                    .unwrap()
                    .starts_with("sha256:")
                    && binding["provider"] == "farmer-registry"
            }));
            assert!(action["plan"]["actionPlan"]["scriptSource"].is_null());
            assert!(action["revision"].as_str().unwrap().starts_with("sha256:"));
        }
    }

    #[test]
    fn a_retired_import_record_key_names_its_replacement() {
        let report = serde_json::to_value(data_lifecycle_failure(
            "data import",
            "data.import",
            DataLifecycleError::Data(DataError::RetiredRecordIdentifier),
        ))
        .expect("the failure report serializes");
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["code"], "data.import.item.refused");
        assert_eq!(diagnostic["path"], "input");
        assert_eq!(
            diagnostic["message"],
            "replace recordIdentifier with recordId in the patch item"
        );
    }

    #[test]
    fn a_half_reserved_export_pair_names_the_file_that_is_missing() {
        let checkpoint = serde_json::to_value(data_lifecycle_failure(
            "data export",
            "data.export",
            DataLifecycleError::ExportPair(ExportPairState::CheckpointMissing),
        ))
        .expect("the failure report serializes");
        assert_eq!(
            checkpoint["diagnostics"][0]["code"],
            "data.export.checkpoint.missing"
        );
        assert_eq!(checkpoint["diagnostics"][0]["path"], "checkpoint");
        assert!(checkpoint["diagnostics"][0]["message"]
            .as_str()
            .expect("the message renders")
            .contains("without the checkpoint"));

        let output = serde_json::to_value(data_lifecycle_failure(
            "data export",
            "data.export",
            DataLifecycleError::ExportPair(ExportPairState::OutputMissing),
        ))
        .expect("the failure report serializes");
        assert_eq!(
            output["diagnostics"][0]["code"],
            "data.export.output.missing"
        );
        assert_eq!(output["diagnostics"][0]["path"], "output");
        assert!(output["diagnostics"][0]["message"]
            .as_str()
            .expect("the message renders")
            .contains("without the output"));
    }

    #[test]
    fn a_blocked_or_refused_import_run_names_its_cause_and_next_step() {
        for (error, code, hint) in [
            (
                DataLifecycleError::ImportRunBlocked(Some(
                    BRegIngestionBlockedReason::ActivePackageChanged,
                )),
                "data.import.ingestion-run.blocked",
                "an activation changed a rule of its Record type or access profile",
            ),
            (
                DataLifecycleError::ImportRunBlocked(Some(
                    BRegIngestionBlockedReason::ImportAuthorityClosed,
                )),
                "data.import.ingestion-run.import-authority-closed",
                "bregctl import-authority list",
            ),
            (
                DataLifecycleError::ImportRunBlocked(None),
                "data.import.ingestion-run.blocked",
                "blockedReason",
            ),
            (
                DataLifecycleError::IngestionRunPrecondition {
                    through_import: true,
                },
                "data.import.ingestion-run.import-authority-required",
                "bregctl import-authority list",
            ),
            (
                DataLifecycleError::IngestionRunPrecondition {
                    through_import: false,
                },
                "data.import.ingestion-run.precondition-failed",
                "precondition",
            ),
            (
                DataLifecycleError::ImportProposalRequired,
                "data.import.ingestion-run.proposal-required",
                "a fresh checkpoint path and a profile that grants import",
            ),
        ] {
            let report =
                serde_json::to_value(data_lifecycle_failure("data import", "data.import", error))
                    .expect("the failure report serializes");
            assert_eq!(report["diagnostics"][0]["code"], code);
            assert_eq!(report["diagnostics"][0]["path"], "ingestionRun");
            let message = report["diagnostics"][0]["message"]
                .as_str()
                .expect("the message renders");
            assert!(message.contains(hint), "{code}: {message}");
        }
    }

    #[test]
    fn an_import_authority_occupancy_refusal_names_creator_run_recovery() {
        let report = serde_json::to_value(data_lifecycle_failure(
            "data import",
            "data.import",
            DataLifecycleError::IngestionRunPrecondition {
                through_import: true,
            },
        ))
        .expect("the failure report serializes");
        let message = report["diagnostics"][0]["message"]
            .as_str()
            .expect("the message renders");
        for hint in [
            "open or blocked run",
            "bregctl data runs list",
            "resume an open run with its existing checkpoint",
            "explicitly cancel the retained run",
        ] {
            assert!(message.contains(hint), "missing {hint:?}: {message}");
        }
    }

    #[test]
    fn status_reports_a_restored_copy_whose_claim_names_another_database() {
        let report = |matches: bool| StatusReport {
            diagnostics: Vec::new(),
            ok: true,
            command: "status",
            package_id: "example".to_owned(),
            database_id: "registry-test-db".to_owned(),
            active_package_digest: format!("sha256:{}", "a".repeat(64)),
            activation_id: "activation-1".to_owned(),
            registry_revision: None,
            role_mode: Some("split".to_owned()),
            schema_fingerprint: format!("sha256:{}", "b".repeat(64)),
            maintenance_status: "ready".to_owned(),
            maintenance_target_package_digest: None,
            instance_claim: StatusInstanceClaim { matches },
            ledger: Vec::new(),
        };

        for matches in [true, false] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(
                write_status(&report(matches), OutputFormat::Json, &mut out, &mut err),
                ExitCode::SUCCESS,
                "a claim that names another database keeps the exit code"
            );
            assert!(err.is_empty());
            let json: Value = serde_json::from_slice(&out).expect("report is JSON");
            assert_eq!(json["ok"], true);
            assert_eq!(json["instanceClaim"], json!({"matches": matches}));
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            write_status(&report(false), OutputFormat::Human, &mut out, &mut err),
            ExitCode::SUCCESS
        );
        let human = plain(&out);
        assert!(
            human.starts_with(
                "The instance claim names another database. This is a restored copy, and `breg` \
                 refuses to serve it until `bregctl instance-claim adopt` moves the claim."
            ),
            "{human}"
        );
        assert!(human.contains("names another database"), "{human}");

        let mut out = Vec::new();
        write_status(&report(true), OutputFormat::Human, &mut out, &mut err);
        let human = plain(&out);
        assert!(
            human.starts_with("The database runs its active package and is ready."),
            "{human}"
        );
        assert!(!human.contains("instance-claim adopt"), "{human}");
    }

    #[test]
    fn instance_claim_status_keeps_the_domain_payload_beside_the_shared_envelope() {
        use registry_breg::instance_claim::{InstanceClaim, InstanceClaimStatus, InstanceIdentity};

        let claimed_at = chrono::DateTime::parse_from_rfc3339("2026-09-25T10:00:00Z")
            .expect("instant parses")
            .with_timezone(&chrono::Utc);
        let status = InstanceClaimStatus {
            live: InstanceIdentity {
                system_identifier: Some("7300000000000000001".to_owned()),
                database_oid: 16_401,
            },
            claim: Some(InstanceClaim {
                identity: InstanceIdentity {
                    system_identifier: Some("7300000000000000000".to_owned()),
                    database_oid: 16_400,
                },
                epoch: 7,
                claimed_at,
            }),
            matches: false,
        };

        let mut human_out = Vec::new();
        let mut human_err = Vec::new();
        assert_eq!(
            write_instance_claim_status(
                &status,
                OutputFormat::Human,
                &mut human_out,
                &mut human_err,
            ),
            ExitCode::SUCCESS
        );
        assert!(human_err.is_empty());
        let human = plain(&human_out);
        for expected in [
            "The instance claim names another database.",
            "7300000000000000001",
            "16401",
            "7300000000000000000",
            "16400",
            "2026-09-25T10:00:00+00:00",
        ] {
            assert!(human.contains(expected), "missing {expected:?}: {human}");
        }

        let mut json_out = Vec::new();
        let mut json_err = Vec::new();
        assert_eq!(
            write_instance_claim_status(&status, OutputFormat::Json, &mut json_out, &mut json_err,),
            ExitCode::SUCCESS
        );
        assert!(json_err.is_empty());
        let report: Value = serde_json::from_slice(&json_out).expect("report is JSON");
        assert_eq!(report["ok"], true);
        assert_eq!(report["command"], "instance-claim status");
        assert_eq!(report["status"], "complete");
        assert_eq!(report["apiVersion"], CTL_REPORT_API_VERSION);
        assert_eq!(report["kind"], CTL_REPORT_KIND);
        assert_eq!(
            report["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert_eq!(report["diagnostics"], json!([]));
        assert_eq!(
            report["instanceClaim"],
            serde_json::to_value(&status).expect("instance claim status serializes")
        );
        assert!(report.get("outcome").is_none());
    }

    #[test]
    fn import_authority_reports_name_the_bounds_in_both_formats() {
        use registry_breg::import_authority::{ImportAuthority, ImportAuthorityStatus};
        let opened_at = chrono::DateTime::parse_from_rfc3339("2026-09-25T10:00:00Z")
            .expect("instant parses")
            .with_timezone(&chrono::Utc);
        let authority = ImportAuthority {
            authority_id: uuid::Uuid::nil(),
            entity_id: "widget".to_owned(),
            profile_id: "loader".to_owned(),
            operation: "create".to_owned(),
            max_items: 10,
            committed_items: 4,
            input_digests: Vec::new(),
            activation_id: uuid::Uuid::nil(),
            opened_at,
            expires_at: opened_at + chrono::Duration::days(7),
            status: ImportAuthorityStatus::Open,
            closed_at: None,
        };
        let mut json_out = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            write_import_authority_success(
                "import-authority open",
                std::slice::from_ref(&authority),
                OutputFormat::Json,
                &mut json_out,
                &mut stderr,
            ),
            ExitCode::SUCCESS
        );
        let report: Value = serde_json::from_slice(&json_out).expect("report is JSON");
        assert_eq!(report["command"], "import-authority open");
        assert_eq!(report["authority"]["status"], "open");
        assert_eq!(report["authority"]["committedItems"], 4);
        assert_eq!(report["authority"]["maxItems"], 10);

        let mut listed = Vec::new();
        assert_eq!(
            write_import_authority_success(
                "import-authority list",
                &[authority],
                OutputFormat::Human,
                &mut listed,
                &mut stderr,
            ),
            ExitCode::SUCCESS
        );
        let listed = String::from_utf8(listed).expect("report is UTF-8");
        assert!(listed.contains("Listed the newest import authorities. 1 authority."));
        assert!(listed.contains("4 of 10"));
        assert!(listed.contains("none (any input)"));
        assert!(stderr.is_empty());
    }

    #[test]
    fn public_command_surface_is_explicit() {
        let command = command();
        let names: Vec<_> = command
            .get_subcommands()
            .filter(|command| !command.is_hide_set() && command.get_name() != "help")
            .map(clap::Command::get_name)
            .collect();
        assert_eq!(
            names,
            [
                "api",
                "list",
                "connection",
                "serve",
                "mcp",
                "review",
                "init",
                "check",
                "project",
                "module",
                "generate",
                "examples",
                "prepare-source",
                "explain",
                "diff",
                "package",
                "test",
                "apply",
                "plan",
                "status",
                "provision",
                "timer",
                "doctor",
                "verify",
                "migration",
                "history",
                "data",
                "statistics",
                "hook",
                "proposal-retention",
                "review-recovery",
                "evidence-retention",
                "idempotency-retention",
                "external-projection",
                "import-authority",
                "instance-claim",
                "field-encryption"
            ]
        );
    }

    #[test]
    fn supporting_service_runtime_arguments_have_public_catalog_help() {
        let reference = registry_cli_reference::command_reference(
            command(),
            None,
            Some(registry_cli_reference::SYMBOLIC_LINK_REFUSAL),
        );
        for service_name in ["mcp", "review"] {
            let service = reference
                .subcommands
                .iter()
                .find(|command| command.name == service_name)
                .expect("supporting service subtree");
            for action_name in ["check", "serve"] {
                let action = service
                    .subcommands
                    .iter()
                    .find(|command| command.name == action_name)
                    .expect("supporting service action");
                let runtime = action
                    .options
                    .iter()
                    .find(|option| option.display == "--runtime-config <ABSOLUTE_FILE>")
                    .expect("runtime configuration option");
                assert!(runtime.description.contains("Runtime configuration file"));
            }
        }
    }

    #[test]
    fn list_reports_an_unreadable_run_without_quoting_its_files() {
        // A decoding error can quote private values from the captured run, as in evidencectl ask.
        let decode = serde_json::from_str::<u8>("\"synthetic-canary\"").unwrap_err();
        let failure = list_failure(anyhow::Error::from(decode));
        let rendered = serde_json::to_string(&failure).unwrap();
        assert!(!rendered.contains("synthetic-canary"), "{rendered}");
        assert_eq!(
            failure.diagnostics[0].message,
            "Cannot read this development run. Check rstack dev status ."
        );
    }

    #[tokio::test]
    async fn list_uses_the_run_profile_and_reports_only_visible_records() {
        use axum::{http::HeaderMap, http::Uri, routing::get, Json, Router};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().route(
            "/v1/records/{route}",
            get(|uri: Uri, headers: HeaderMap| async move {
                assert_eq!(uri.query(), Some("accessProfile=run-reader"));
                assert!(headers["authorization"] == "Bearer synthetic-canary");
                let items = match uri.path() {
                    "/v1/records/entries" => json!([{
                        "recordId": "00000000-0000-4000-8000-000000000001",
                        "revisionId": "1",
                        "domainData": {"label": "Example contact", "jurisdiction": "zone-a"}
                    }]),
                    "/v1/records/contacts" => json!([]),
                    "/v1/records/malformed" => json!("synthetic-canary"),
                    _ => panic!("unexpected record route"),
                };
                (
                    [
                        ("Registry-Posture", "development"),
                        ("Traceparent", "00-1234567890abcdef1234567890abcdef-1234567890abcdef-01"),
                        ("Link", r#"<https://id.registrystack.org/profiles/registry-record/v1>; rel="profile", </v1/schemas/entry>; rel="describedby""#),
                    ],
                    Json(json!({
                        "items": items,
                        "pageInfo": {"nextCursor": null},
                        "meta": {"registryId": "directory", "datasetId": "entries", "recordTypeId": "entry"}
                    })),
                )
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let identity = || registry_rstack_dev::LocalIdentity {
            origin: origin.clone(),
            runtime_config: PathBuf::new(),
            profile: "run-reader".to_owned(),
            token: zeroize::Zeroizing::new("synthetic-canary".to_owned()),
        };
        let page = list_records("entries", identity()).await.unwrap();
        let contacts = list_records("contacts", identity()).await.unwrap();
        let failure = list_failure(list_records("malformed", identity()).await.unwrap_err());
        server.abort();
        assert_eq!(
            failure.diagnostics[0].artifact,
            DiagnosticArtifact::DataTransport
        );
        assert!(!serde_json::to_string(&failure)
            .unwrap()
            .contains("synthetic-canary"));
        let render = |route, page, format| {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            assert_eq!(
                write_list_success(route, page, format, &mut stdout, &mut stderr),
                ExitCode::SUCCESS
            );
            assert!(stderr.is_empty());
            let text = String::from_utf8(stdout).unwrap();
            assert!(!text.contains("synthetic-canary"));
            text
        };
        let human = render("entries", &page, OutputFormat::Human);
        for field in [
            "entries",
            "label",
            "Example contact",
            "zone-a",
            "The access rules in registry.yaml decide which records each person sees.",
        ] {
            assert!(human.contains(field), "{human}");
        }
        // The command runs against any project, so it never describes the starter's rule.
        assert!(!human.contains("starter"), "{human}");
        assert!(!human.contains("district"), "{human}");
        let report: Value =
            serde_json::from_str(&render("entries", &page, OutputFormat::Json)).unwrap();
        assert_eq!(report["kind"], CTL_REPORT_KIND);
        assert_eq!(report["command"], "list");
        assert_eq!(report["ok"], true);
        assert_eq!(report["items"][0]["domainData"]["label"], "Example contact");
        let empty = render("contacts", &contacts, OutputFormat::Human);
        assert!(empty.contains("no visible contacts"));
        assert!(empty
            .contains("The access rules in registry.yaml decide which records each person sees."));
        assert!(!empty.contains("Example contact"));
        assert!(!empty.contains("zone-a"));
        let report: Value =
            serde_json::from_str(&render("contacts", &contacts, OutputFormat::Json)).unwrap();
        assert_eq!(report["items"], json!([]));
    }

    #[test]
    fn example_reports_show_native_results_and_next_command_in_both_formats() {
        let report = json!({"ok":true,"command":"examples run","project":"/local/project","scenario":"first-record","attempt":"attempt-id","captures":{"first-record":{"id":"returned-id","entity":"entry"}},"results":{"get":{"data":{"name":"Synthetic record"}}},"nextCommand":"bregctl examples run reviewed-change . --step submit"});
        let mut human = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            write_examples_success(&report, OutputFormat::Human, &mut human, &mut stderr),
            ExitCode::SUCCESS
        );
        let human = String::from_utf8(human).unwrap();
        assert!(human.contains("bregctl examples run succeeded."));
        assert!(human.contains("returned-id"));
        assert!(human.contains("Synthetic record"));
        assert!(human.contains("--step submit"));
        let mut json = Vec::new();
        assert_eq!(
            write_examples_success(&report, OutputFormat::Json, &mut json, &mut stderr),
            ExitCode::SUCCESS
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&json).unwrap(),
            with_ctl_report_header(&report)
        );
        assert!(stderr.is_empty());
    }

    #[test]
    fn legacy_dev_is_an_unknown_subcommand() {
        let error = Cli::try_parse_from(["bregctl", "dev"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
    }

    #[test]
    fn global_format_is_accepted_before_or_after_the_subcommand() {
        for arguments in [
            vec!["bregctl", "--format", "json", "check", "project"],
            vec!["bregctl", "check", "project", "--format", "json"],
        ] {
            assert!(Cli::try_parse_from(arguments).is_ok());
        }
    }

    #[test]
    fn history_rebaseline_takes_only_the_runtime_config_and_request_file() {
        let parsed = Cli::try_parse_from([
            "bregctl",
            "history",
            "rebaseline",
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--request-file",
            "/tmp/request.json",
        ])
        .expect("history rebaseline parses");
        let Command::History(args) = parsed.command else {
            panic!("history command parsed");
        };
        let HistoryCommand::Rebaseline(args) = args.command else {
            panic!("history rebaseline command parsed");
        };
        assert_eq!(args.runtime_config, PathBuf::from("/tmp/runtime.yaml"));
        assert_eq!(args.request_file, PathBuf::from("/tmp/request.json"));
        assert!(Cli::try_parse_from([
            "bregctl",
            "history",
            "rebaseline",
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--record-id",
            "018feaa0-68f9-4a45-b9e3-58436df07af7",
        ])
        .is_err());
    }

    #[test]
    fn history_erase_requires_request_file_not_inline_target_values() {
        for apply in [false, true] {
            let mut arguments = vec![
                "bregctl",
                "history",
                "erase",
                "--runtime-config",
                "/tmp/runtime.yaml",
                "--request-file",
                "/tmp/request.json",
            ];
            if apply {
                arguments.push("--apply");
            }
            let parsed = Cli::try_parse_from(arguments).expect("history erase parses");
            let Command::History(args) = parsed.command else {
                panic!("history command parsed");
            };
            let HistoryCommand::Erase(args) = args.command else {
                panic!("history erase command parsed");
            };
            assert_eq!(args.runtime_config, PathBuf::from("/tmp/runtime.yaml"));
            assert_eq!(args.request_file, PathBuf::from("/tmp/request.json"));
            assert_eq!(args.apply, apply);
        }
        let retired = Cli::try_parse_from([
            "bregctl",
            "history",
            "erase",
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--request-file",
            "/tmp/request.json",
            "--acknowledge-irreversible",
        ])
        .expect_err("retired acknowledgement flag is rejected");
        assert_eq!(retired.kind(), clap::error::ErrorKind::UnknownArgument);
        assert!(Cli::try_parse_from([
            "bregctl",
            "history",
            "erase",
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--record-id",
            "018feaa0-68f9-4a45-b9e3-58436df07af7",
        ])
        .is_err());
    }

    #[test]
    fn history_erase_success_report_is_value_free() {
        const PREVIEW_NOTICE: &str =
            "Preview only. Nothing was erased. This erasure cannot be undone. Pass --apply to erase.";
        let outcome = HistoryErasureLifecycleOutcome {
            package_revision: "pkg-1".to_owned(),
            coverage_ready: false,
            unavailable_after_position: None,
            affected_commit_count: 1,
            erased_revision_count: 2,
            erased_commit_member_count: 1,
            scrubbed_change_context_count: 1,
            scrubbed_outbox_payload_count: 1,
            scrubbed_cached_response_count: 1,
            scrubbed_ingestion_receipt_count: 1,
            scrubbed_proposal_target_count: 1,
            scrubbed_proposal_submission_count: 0,
            removed_descriptor_count: 0,
            erased_file_reference_count: 1,
            kept_file_reference_count: 2,
            removed_proposal_link_count: 3,
        };
        let expected_json_fields = [
            ("packageRevision", json!("pkg-1")),
            ("coverageReady", json!(false)),
            ("unavailableAfterPosition", Value::Null),
            ("affectedCommitCount", json!(1)),
            ("erasedRevisionCount", json!(2)),
            ("erasedCommitMemberCount", json!(1)),
            ("scrubbedChangeContextCount", json!(1)),
            ("scrubbedOutboxPayloadCount", json!(1)),
            ("scrubbedCachedResponseCount", json!(1)),
            ("scrubbedIngestionReceiptCount", json!(1)),
            ("scrubbedProposalTargetCount", json!(1)),
            ("scrubbedProposalSubmissionCount", json!(0)),
            ("removedDescriptorCount", json!(0)),
            ("erasedFileReferenceCount", json!(1)),
            ("keptFileReferenceCount", json!(2)),
            ("removedProposalLinkCount", json!(3)),
        ];
        let expected_human_pairs = [
            ("package revision", "pkg-1"),
            ("coverage ready", "false"),
            ("unavailable after position", "none"),
            ("affected commits", "1"),
            ("erased revisions", "2"),
            ("erased file references", "1"),
            ("kept file references", "2"),
            ("removed Proposal links", "3"),
            ("erased commit members", "1"),
            ("scrubbed change contexts", "1"),
            ("scrubbed outbox payloads", "1"),
            ("scrubbed cached responses", "1"),
            ("scrubbed ingestion receipts", "1"),
            ("scrubbed Proposal targets", "1"),
            ("scrubbed Proposal submissions", "0"),
            ("removed descriptors", "0"),
        ];
        let forbidden = ["018feaa0-68f9-4a45-b9e3-58436df07af7", "operator", "reason"];

        let [mut preview_json, apply_json] = [false, true].map(|applied| {
            let report = HistoryEraseSuccessReport {
                ok: true,
                command: "history erase",
                applied,
                outcome: outcome.clone(),
            };
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            assert_eq!(
                write_history_erase_success(&report, OutputFormat::Json, &mut stdout, &mut stderr),
                ExitCode::SUCCESS
            );
            assert!(
                stderr.is_empty(),
                "JSON history erase output writes nothing to stderr"
            );
            let rendered = String::from_utf8(stdout).expect("json is utf8");
            for secret in forbidden {
                assert!(!rendered.contains(secret));
            }
            let parsed: Value = serde_json::from_str(&rendered).expect("JSON report");
            assert_eq!(parsed["ok"], true);
            assert_eq!(parsed["command"], "history erase");
            assert_eq!(parsed["status"], "complete");
            assert_eq!(parsed["apiVersion"], CTL_REPORT_API_VERSION);
            assert_eq!(parsed["kind"], CTL_REPORT_KIND);
            assert_eq!(parsed.get("applied"), Some(&json!(applied)));
            assert_eq!(parsed["diagnostics"], json!([]));
            for (field, expected) in &expected_json_fields {
                assert_eq!(parsed.get(*field), Some(expected), "JSON field {field}");
            }

            let mut human_out = Vec::new();
            let mut human_err = Vec::new();
            assert_eq!(
                write_history_erase_success(
                    &report,
                    OutputFormat::Human,
                    &mut human_out,
                    &mut human_err,
                ),
                ExitCode::SUCCESS
            );
            let human = plain(&human_out);
            let human_err = String::from_utf8(human_err).expect("stderr is utf8");
            for secret in forbidden {
                assert!(!human.contains(secret));
                assert!(!human_err.contains(secret));
            }
            let lead = human.lines().next().expect("human output has a lead line");
            if applied {
                assert_eq!(lead, "Erased the requested history. 1 commit affected.");
                assert!(!human.contains("Preview only."));
                assert!(human_err.is_empty());
            } else {
                let lower_lead = lead.to_ascii_lowercase();
                assert!(
                    lower_lead.contains("preview") || lower_lead.contains("would "),
                    "human preview lead must clearly describe a preview: {lead}"
                );
                assert!(
                    !lead.contains("Erased") && !human.contains("Erased the requested history."),
                    "human preview must not claim erasure occurred: {lead}"
                );
                assert!(
                    !lower_lead.contains("commit affected")
                        && !lower_lead.contains("commits affected"),
                    "human preview lead must stay prospective: {lead}"
                );
                assert!(!human.contains(PREVIEW_NOTICE));
                assert_eq!(human_err.lines().last(), Some(PREVIEW_NOTICE));
            }
            for (label, count) in expected_human_pairs {
                assert!(
                    human
                        .lines()
                        .any(|line| line.contains(label) && line.trim_end().ends_with(count)),
                    "human output missing {label}: {count}\n{human}"
                );
            }
            parsed
        });

        preview_json["applied"] = json!(true);
        assert_eq!(preview_json, apply_json);
    }

    #[test]
    fn doctor_success_output_is_stable_in_human_and_machine_formats() {
        for (format, expected) in [
            (
                OutputFormat::Human,
                "10 dependency checks passed.\n\
                 \u{20}\u{20}runtimeConfig        pass\n\
                 \u{20}\u{20}package              pass\n\
                 \u{20}\u{20}database             pass\n\
                 \u{20}\u{20}audit                pass\n\
                 \u{20}\u{20}cursor               pass\n\
                 \u{20}\u{20}authentication.oidc  pass\n\
                 \u{20}\u{20}destinations.hooks   pass\n\
                 \u{20}\u{20}reviewBindings       pass\n\
                 \u{20}\u{20}authentication       pass\n\
                 \u{20}\u{20}fieldEncryption      pass\n\
                 \u{20}\u{20}roleMode             split\n",
            ),
            (
                OutputFormat::Json,
                "{\n  \"ok\": true,\n  \"command\": \"doctor\",\n  \"status\": \"complete\",\n  \"apiVersion\": \"id.registrystack.org/formats/breg/ctl-report/v1alpha1\",\n  \"kind\": \"BRegCtlReport\",\n  \"version\": \"__BINARY_VERSION__\",\n  \"advisories\": [],\n  \"checked\": [\n    \"runtimeConfig\",\n    \"package\",\n    \"database\",\n    \"audit\",\n    \"cursor\",\n    \"authentication.oidc\",\n    \"destinations.hooks\",\n    \"reviewBindings\",\n    \"authentication\",\n    \"fieldEncryption\"\n  ],\n  \"roleMode\": \"split\",\n  \"diagnostics\": []\n}\n",
            ),
        ] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();

            assert_eq!(
                write_doctor_fixture(&[], RoleMode::Split, &[], &BTreeMap::new(), &[], &[], &[], format, &mut stdout, &mut stderr),
                ExitCode::SUCCESS
            );
            assert_eq!(
                plain(&stdout),
                expected.replace("__BINARY_VERSION__", registry_platform_buildinfo::DISPLAY_VERSION)
            );
            assert!(stderr.is_empty());
        }
    }

    #[test]
    fn doctor_says_what_one_role_mode_does_not_guard() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            write_doctor_fixture(
                &[],
                RoleMode::Single,
                &[],
                &BTreeMap::new(),
                &[],
                &[],
                &[],
                OutputFormat::Human,
                &mut stdout,
                &mut stderr
            ),
            ExitCode::SUCCESS
        );
        let human = plain(&stdout);
        assert!(human.contains("roleMode             single\n"), "{human}");
        assert!(
            human
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains("catches mistakes but not someone holding that credential"),
            "{human}"
        );

        let mut stdout = Vec::new();
        assert_eq!(
            write_doctor_fixture(
                &[],
                RoleMode::Single,
                &[],
                &BTreeMap::new(),
                &[],
                &[],
                &[],
                OutputFormat::Json,
                &mut stdout,
                &mut stderr
            ),
            ExitCode::SUCCESS
        );
        assert!(stderr.is_empty());
        let report: Value = serde_json::from_slice(&stdout).expect("doctor JSON parses");
        assert_eq!(report["roleMode"], "single");
    }

    #[test]
    fn doctor_reports_postgres_advisories_after_the_passing_checks_without_failing() {
        let settings = registry_breg::postgres::BaselineSettings {
            max_connections: Some("20".to_owned()),
            superuser_reserved_connections: Some("3".to_owned()),
            reserved_connections: Some("1".to_owned()),
            autovacuum: Some("on".to_owned()),
            track_counts: Some("off".to_owned()),
            pg_stat_statements_installed: Some(false),
            pg_stat_statements_loaded: Some(false),
            pg_stat_statements_tracking: None,
        };
        let advisories = registry_breg::postgres::advise(&settings, 9);

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            write_doctor_fixture(
                &advisories,
                RoleMode::Split,
                &[],
                &BTreeMap::new(),
                &[],
                &[],
                &[],
                OutputFormat::Human,
                &mut stdout,
                &mut stderr
            ),
            ExitCode::SUCCESS
        );
        assert!(stderr.is_empty());
        let human = plain(&stdout);
        let (checks, advisory_section) = human
            .split_once("\n\nAdvisories:\n")
            .expect("advisories follow the passing checks in their own section");
        assert!(checks.starts_with("10 dependency checks passed.\n"));
        assert!(checks.ends_with("roleMode             split"));
        assert_eq!(
            advisory_section,
            "  warning  postgres.connections.pool-over-half\n\
             \u{20}   one replica's runtime pool may take more than half of the connections PostgreSQL\n\
             \u{20}   leaves for ordinary roles, leaving too few for other replicas, operator tooling, and\n\
             \u{20}   maintenance\n\
             \u{20}   poolMaxSize                   9\n\
             \u{20}   maxConnections                20\n\
             \u{20}   superuserReservedConnections  3\n\
             \u{20}   reservedConnections           1\n\
             \u{20}   usableConnections             16\n\
             \u{20} warning  postgres.track-counts.off\n\
             \u{20}   track_counts is off, so autovacuum cannot tell which tables need vacuuming or\n\
             \u{20}   analyzing\n\
             \u{20} information  postgres.pg-stat-statements.unavailable\n\
             \u{20}   pg_stat_statements is not installed in this database, so per-statement timings are\n\
             \u{20}   unavailable when diagnosing load\n"
        );

        let mut stdout = Vec::new();
        assert_eq!(
            write_doctor_fixture(
                &advisories,
                RoleMode::Split,
                &[],
                &BTreeMap::new(),
                &[],
                &[],
                &[],
                OutputFormat::Json,
                &mut stdout,
                &mut stderr
            ),
            ExitCode::SUCCESS
        );
        assert!(stderr.is_empty());
        let report: Value = serde_json::from_slice(&stdout).expect("doctor JSON parses");
        assert_eq!(report["ok"], true);
        assert_eq!(report["checked"].as_array().map(Vec::len), Some(10));
        assert_eq!(
            report["advisories"],
            json!([
                {
                    "code": "postgres.connections.pool-over-half",
                    "severity": "warning",
                    "message": advisories[0].message(),
                    "observed": {
                        "poolMaxSize": 9,
                        "maxConnections": 20,
                        "superuserReservedConnections": 3,
                        "reservedConnections": 1,
                        "usableConnections": 16
                    }
                },
                {
                    "code": "postgres.track-counts.off",
                    "severity": "warning",
                    "message": advisories[1].message(),
                    "observed": {}
                },
                {
                    "code": "postgres.pg-stat-statements.unavailable",
                    "severity": "information",
                    "message": advisories[2].message(),
                    "observed": {}
                }
            ])
        );
        let keys = std::str::from_utf8(&stdout).expect("doctor JSON is UTF-8");
        assert!(
            keys.find("\"poolMaxSize\"") < keys.find("\"usableConnections\""),
            "observed numbers keep the order the advisory decided them in"
        );
    }

    #[test]
    fn doctor_names_unbound_logical_review_authorities_as_submit_advisories() {
        for format in [OutputFormat::Human, OutputFormat::Json] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            assert_eq!(
                write_doctor_fixture(
                    &[],
                    RoleMode::Split,
                    &["local-review".into()],
                    &BTreeMap::new(),
                    &[],
                    &[],
                    &[],
                    format,
                    &mut stdout,
                    &mut stderr
                ),
                ExitCode::SUCCESS
            );
            assert!(stderr.is_empty());
            let text = plain(&stdout);
            for expected in [
                "proposal.submit.review-authority-unbound",
                "local-review",
                "Submit",
                "draft Start/Edit",
            ] {
                assert!(text.contains(expected), "{text}");
            }
            if format.is_json() {
                let report: Value = serde_json::from_slice(&stdout).unwrap();
                assert_eq!(report["ok"], true);
                assert_eq!(report["advisories"][0]["severity"], "warning");
            }
        }
    }

    #[test]
    fn doctor_names_each_unavailable_external_projection_and_its_reason() {
        let unavailable = BTreeMap::from([(
            "person-indexed".to_owned(),
            "no external source is bound to this projection".to_owned(),
        )]);
        for format in [OutputFormat::Human, OutputFormat::Json] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            assert_eq!(
                write_doctor_fixture(
                    &[],
                    RoleMode::Split,
                    &[],
                    &unavailable,
                    &[],
                    &[],
                    &[],
                    format,
                    &mut stdout,
                    &mut stderr
                ),
                ExitCode::SUCCESS
            );
            assert!(stderr.is_empty());
            let text = plain(&stdout)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            for expected in [
                "external-projection.unavailable",
                "person-indexed",
                "no external source is bound to this projection",
                "other views serve",
            ] {
                assert!(text.contains(expected), "{text}");
            }
            if format.is_json() {
                let report: Value = serde_json::from_slice(&stdout).unwrap();
                assert_eq!(report["ok"], true);
                assert_eq!(report["advisories"][0]["severity"], "warning");
                assert_eq!(
                    report["advisories"][0]["code"],
                    "external-projection.unavailable"
                );
            }
        }
    }

    #[test]
    fn doctor_reports_each_external_projection_grant_horizon_and_newest_publication() {
        use registry_breg::startup::ExternalProjectionStatus;
        const GRANT: i64 = 1_798_761_600;
        const PUBLISHED: i64 = 1_793_491_200;
        let status = |projection: &str, indexed, newest_publication| ExternalProjectionStatus {
            projection: projection.to_owned(),
            indexed,
            grant_valid_until: GRANT,
            newest_publication,
        };
        let projections = [
            status("person-indexed", true, Some(PUBLISHED)),
            status("person-unrefreshed", true, None),
            status("person-live", false, None),
        ];
        for format in [OutputFormat::Human, OutputFormat::Json] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            assert_eq!(
                write_doctor_fixture(
                    &[],
                    RoleMode::Split,
                    &[],
                    &BTreeMap::new(),
                    &projections,
                    &[],
                    &[],
                    format,
                    &mut stdout,
                    &mut stderr,
                ),
                ExitCode::SUCCESS
            );
            assert!(stderr.is_empty());
            let text = plain(&stdout)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            for expected in [
                "External projection `person-indexed`: its source grant is valid until 2027-01-01T00:00:00Z. The newest snapshot it holds was observed at 2026-11-01T00:00:00Z.",
                "External projection `person-unrefreshed`: its source grant is valid until 2027-01-01T00:00:00Z. It holds no snapshot; run a refresh sweep to fill it.",
                "External projection `person-live`: its source grant is valid until 2027-01-01T00:00:00Z. It reads live and holds no snapshots.",
            ] {
                assert!(text.contains(expected), "{text}");
            }
            if format.is_json() {
                let report: Value = serde_json::from_slice(&stdout).unwrap();
                assert_eq!(report["ok"], true);
                let advisories = report["advisories"].as_array().unwrap();
                assert_eq!(advisories.len(), 3);
                for advisory in advisories {
                    assert_eq!(advisory["code"], "external-projection.status");
                    assert_eq!(advisory["severity"], "information");
                }
                assert_eq!(
                    advisories[0]["observed"],
                    json!({
                        "grantValidUntilUnixSeconds": GRANT,
                        "newestPublicationUnixSeconds": PUBLISHED,
                    })
                );
                for advisory in &advisories[1..] {
                    assert_eq!(
                        advisory["observed"],
                        json!({"grantValidUntilUnixSeconds": GRANT})
                    );
                }
            }
        }
    }

    #[test]
    fn doctor_reports_value_free_external_refresh_queue_status() {
        let status = [registry_breg::startup::ExternalRefreshPlanStatus {
            plan: "licensing-holders".to_owned(),
            registered: true,
            due: true,
            leased: false,
            pending: 7,
            ready: 3,
            oldest_ready_age_seconds: Some(42),
            last_attempt_at: Some(1_794_355_200),
            last_completed_at: Some(1_794_355_000),
            last_outcome: Some("sweep-page".to_owned()),
        }];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            write_doctor_fixture(
                &[],
                RoleMode::Split,
                &[],
                &BTreeMap::new(),
                &[],
                &status,
                &[],
                OutputFormat::Json,
                &mut stdout,
                &mut stderr,
            ),
            ExitCode::SUCCESS
        );
        assert!(stderr.is_empty());
        let report: Value = serde_json::from_slice(&stdout).unwrap();
        let advisory = &report["advisories"][0];
        assert_eq!(advisory["code"], "external-refresh.status");
        assert_eq!(advisory["severity"], "information");
        assert_eq!(
            advisory["observed"],
            json!({
                "registered": 1,
                "due": 1,
                "leased": 0,
                "pending": 7,
                "ready": 3,
                "oldestReadyAgeSeconds": 42,
                "lastAttemptAtUnixSeconds": 1_794_355_200_i64,
                "lastCompletedAtUnixSeconds": 1_794_355_000_i64,
            })
        );
        let message = advisory["message"].as_str().unwrap();
        for expected in ["licensing-holders", "sweep-page", "pending=7", "ready=3"] {
            assert!(message.contains(expected), "{message}");
        }
    }

    #[test]
    fn doctor_flags_expired_refresh_grants_and_missing_static_ttl_headroom() {
        let timings = [registry_breg::runtime_config::ExternalRefreshTiming {
            plan: "licensing-holders".to_owned(),
            interval_seconds: 900,
            effective_cache_ttl_seconds: 600,
            grant_valid_until: chrono::Utc::now().timestamp().saturating_sub(1),
        }];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            write_doctor_fixture(
                &[],
                RoleMode::Split,
                &[],
                &BTreeMap::new(),
                &[],
                &[],
                &timings,
                OutputFormat::Json,
                &mut stdout,
                &mut stderr,
            ),
            ExitCode::SUCCESS
        );
        assert!(stderr.is_empty());
        let report: Value = serde_json::from_slice(&stdout).unwrap();
        let codes = report["advisories"]
            .as_array()
            .unwrap()
            .iter()
            .map(|advisory| advisory["code"].as_str().unwrap())
            .collect::<BTreeSet<_>>();
        assert!(codes.contains("external-refresh.grant-expired"));
        assert!(codes.contains("external-refresh.ttl-headroom"));
        assert!(stdout
            .windows("licensing-holders".len())
            .any(|window| window == b"licensing-holders"));
    }

    #[test]
    fn doctor_reports_an_activation_posture_mismatch_as_a_finding() {
        use registry_breg::migration::{posture_mismatch_action, posture_mismatch_message};
        for recorded in [Posture::Production, Posture::Development] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let success = doctor::DoctorSuccess {
                checked: registry_breg::startup::CheckedStartup {
                    recorded_posture: recorded,
                    postgres_advisories: Vec::new(),
                    blocked_hook_deliveries: vec![registry_breg::hooks::HookBlockedDeliveries {
                        reason:
                            registry_breg::hooks::HookDeliveryFailureReason::DestinationBindingRefused,
                        logical_destination_id: Some("case-operations".to_owned()),
                        compiled_delivery_id: "events.case.created.webhook".to_owned(),
                        package_revision: "captured".to_owned(),
                        unfinished: 2,
                        dead_lettered: 1,
                    }],
                    role_mode: RoleMode::Split,
                    unbound_review_authorities: Vec::new(),
                    unavailable_external_projections: BTreeMap::new(),
                    external_projections: Vec::new(),
                    external_refresh_plans: Vec::new(),
                    unactivated_unique_indexes: Vec::new(),
                },
                diagnostics: vec![activation_posture_finding(recorded)],
                external_refresh_timings: Vec::new(),
            };
            let exit = write_doctor_success(&success, OutputFormat::Json, &mut stdout, &mut stderr);
            assert_eq!(exit, ExitCode::SUCCESS);
            let report: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(report["status"], "complete");
            let blocked = report["advisories"]
                .as_array()
                .unwrap()
                .iter()
                .find(|advisory| advisory["code"] == "hook-delivery.blocked")
                .expect("doctor passes and names the blocked deliveries");
            assert_eq!(blocked["severity"], "warning");
            assert_eq!(blocked["observed"]["unfinished"], 2);
            assert_eq!(blocked["observed"]["deadLettered"], 1);
            assert!(blocked["message"]
                .as_str()
                .unwrap()
                .contains("destination `case-operations`"));
            let diagnostic = &report["diagnostics"][0];
            assert_eq!(diagnostic["code"], "platform.activation.posture-mismatch");
            assert_eq!(diagnostic["severity"], "warning");
            assert_eq!(diagnostic["message"], posture_mismatch_message(recorded));
            assert_eq!(
                diagnostic["suggestedAction"],
                posture_mismatch_action(recorded)
            );
            assert!(stderr.is_empty());
        }
    }

    #[test]
    fn rebaselined_history_states_the_unavailable_range_as_a_note_not_a_step() {
        let report = HistoryRebaselineSuccessReport {
            ok: true,
            command: "history rebaseline",
            outcome: HistoryRebaselineLifecycleOutcome {
                package_revision: "pkg-1".to_owned(),
                baseline_position: 42,
                verified_entity_count: 1,
                verified_record_count: 2,
                previous_coverage_baseline_position: 7,
                previous_unavailable_after_position: None,
            },
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        assert_eq!(
            write_history_rebaseline_success(
                &report,
                OutputFormat::Human,
                &mut stdout,
                &mut stderr
            ),
            ExitCode::SUCCESS
        );
        let rendered = plain(&stdout);
        assert!(
            !rendered.contains("Next:"),
            "a statement about the rebaselined history is not a step: {rendered}"
        );
        assert!(
            rendered
                .ends_with("\n  Snapshot references before the new baseline remain unavailable.\n"),
            "{rendered}"
        );
        assert!(stderr.is_empty());
    }

    #[test]
    fn an_access_explanation_names_the_record_type_and_the_profile_it_groups() {
        let explanation = json!({
            "scopeMatching": "all required scopes must be present",
            "purposeMatching": "",
            "rowMatching": "",
            "profileSelection": "",
            "recordTypes": [{
                "recordType": "record",
                "classification": "internal",
                "requirements": null,
                "profiles": [{
                    "id": "record-reader",
                    "principalClaim": "registry_principal",
                    "requiredScopes": "unrestricted",
                }],
            }],
        });
        let mut lines = report::Lines::new();

        assert!(push_access_explanation(&explanation, &mut lines).is_ok());

        let rendered = plain(lines.finish().as_bytes());
        assert!(
            rendered.contains("\n  record type record (internal)\n"),
            "the record type group names what it groups: {rendered}"
        );
        assert!(
            rendered.contains("\n    profile record-reader\n"),
            "the profile group names what it groups: {rendered}"
        );
        assert!(!rendered.contains("stated actor"), "{rendered}");
        assert!(!rendered.contains("Mandate checks:"), "{rendered}");
    }

    #[test]
    fn an_access_explanation_renders_stated_actor_and_mandate_checks_distinct_from_row_reach() {
        let explanation = json!({
            "recordTypes": [{
                "recordType": "record",
                "classification": "internal",
                "profiles": [
                    {"id": "ordinary-reader", "actorKind": "human", "principalClaim": "sub"},
                    {
                        "id": "stating-service",
                        "actorKind": "service",
                        "requesterClients": ["workflow-service"],
                        "principalClaim": "sub",
                        "actingFor": {"sourceLabel": "permits \"A\"\nintake"},
                    },
                ],
            }],
            "mandateChecks": [
                {
                    "profileId": "mandate-verifier",
                    "resources": ["membership"],
                    "actorKind": "service",
                    "requesterClients": ["documents-service"],
                    "principalClaim": "service_id",
                    "requiredScopes": ["registry:mandates:check"],
                    "requiredPurposes": ["delivery"],
                },
                {
                    "profileId": "open-mandate-verifier",
                    "resources": ["membership"],
                    "actorKind": "service",
                    "requesterClients": [],
                    "principalClaim": "sub",
                    "requiredScopes": [],
                    "requiredPurposes": [],
                },
            ],
            "rowReach": [{
                "recordType": "record",
                "profile": "stating-service",
                "surface": "record",
                "rows": "membership_bound",
                "sourcePath": "project.accessProfiles[id=stating-service]",
                "actingFor": {"usable": true, "keyRecordTypes": ["party"]},
            }],
        });
        let mut lines = report::Lines::new();
        assert!(push_access_explanation(&explanation, &mut lines).is_ok());
        let rendered = plain(lines.finish().as_bytes());
        let expected_stated = r#"required (source label "permits \"A\"\nintake")"#;
        let stated_lines: Vec<&str> = rendered
            .lines()
            .filter(|line| line.contains("stated actor"))
            .collect();
        assert_eq!(stated_lines.len(), 1, "{rendered}");
        assert!(stated_lines[0].ends_with(expected_stated), "{rendered}");
        let (before_stating, _) = rendered
            .split_once("\n    profile stating-service\n")
            .expect("stating-service profile rendered");
        assert!(!before_stating.contains("stated actor"), "{rendered}");
        assert!(rendered.contains("\nMandate checks:\n"), "{rendered}");
        let collapsed = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
        for expected in [
            "profile mandate-verifier membership sources membership actor kind service",
            r#"requester clients ["documents-service"] principal claim service_id"#,
            r#"required scopes (all) ["registry:mandates:check"] allowed purposes (any) ["delivery"]"#,
            "profile open-mandate-verifier membership sources membership actor kind service",
            "requester clients any principal claim sub",
            "required scopes (all) unrestricted allowed purposes (any) unrestricted",
            "acting-for usable (key Record types: party)",
        ] {
            assert!(
                collapsed.contains(expected),
                "missing {expected} in {rendered}"
            );
        }
    }

    fn junit_test_output(
        expected_exit: ExitCode,
        write: impl Fn(OutputFormat, &mut dyn Write, &mut dyn Write) -> ExitCode,
    ) -> String {
        let render = |format| {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let exit = write(format, &mut stdout, &mut stderr);
            (exit, stdout, stderr)
        };
        let (json_exit, _, json_stderr) = render(OutputFormat::Json);
        assert_eq!(json_exit, expected_exit);
        assert!(json_stderr.is_empty());

        let (_, human_stdout, human_stderr) = render(OutputFormat::Human);
        let (exit, xml, stderr) = render(OutputFormat::from_str("junit", false).unwrap());
        assert_eq!(exit, json_exit);
        assert!(!stderr.is_empty());
        if exit == ExitCode::SUCCESS {
            assert!(human_stderr.is_empty());
            assert_eq!(plain(&stderr), plain(&human_stdout));
        } else {
            assert!(human_stdout.is_empty());
            assert_eq!(plain(&stderr), plain(&human_stderr));
        }
        String::from_utf8(xml).expect("JUnit is UTF-8")
    }

    #[test]
    fn junit_test_report_lists_each_successful_journey_as_a_passing_case() {
        let report = SchemaTestSuccessReport {
            ok: true,
            command: "test",
            profile: ProfileArg::Production,
            registry_revision: "sha256:registry-1".to_owned(),
            schema_fingerprint: "sha256:1111".to_owned(),
            successful_journey_ids: vec!["package-record-list".into(), "package-record-get".into()],
            receipt: artifact_report(
                test_lifecycle::receipt_artifact_path(),
                "application/json",
                b"{}",
            ),
            diagnostics: Vec::new(),
        };
        let xml = junit_test_output(ExitCode::SUCCESS, |format, stdout, stderr| {
            write_schema_test_success(&report, format, stdout, stderr)
        });
        assert_eq!(
            xml,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="bregctl test" tests="2" failures="0" errors="0">
  <testsuite name="tests/journeys.yaml" tests="2" failures="0" errors="0" skipped="0">
    <testcase classname="tests/journeys.yaml" name="package-record-list"/>
    <testcase classname="tests/journeys.yaml" name="package-record-get"/>
  </testsuite>
</testsuites>
"#
        );
    }

    #[test]
    fn junit_test_report_names_the_failing_journey_step() {
        let report = test_lifecycle_failure(TestLifecycleError::JourneyStep {
            path: "journeys[2].steps[1]".to_owned(),
            message: "expected HTTP 409, received HTTP 412".to_owned(),
        });
        assert_eq!(report.diagnostics[0].code, "test.step.failed");
        let refusal = report.into();
        let xml = junit_test_output(ExitCode::from(1), |format, stdout, stderr| {
            write_refusal(&refusal, format, stdout, stderr)
        });
        assert_eq!(
            xml,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="bregctl test" tests="1" failures="1" errors="0">
  <testsuite name="tests/journeys.yaml" tests="1" failures="1" errors="0" skipped="0">
    <testcase classname="tests/journeys.yaml" name="journeys[2].steps[1]">
      <failure message="expected HTTP 409, received HTTP 412"/>
    </testcase>
  </testsuite>
</testsuites>
"#
        );
    }

    #[test]
    fn junit_reports_a_document_refusal_as_setup() {
        let refusal = Refusal::Document(DocumentRefusal {
            command: "test",
            subject: "the fixture journeys",
            report: registry_platform_yaml::Report::new(vec![
                registry_platform_yaml::Diagnostic::error(
                    "config.missing-key",
                    "/journeys",
                    "Missing journeys.",
                    "Supply journeys.",
                ),
            ]),
        });
        let xml = junit_test_output(ExitCode::from(1), |format, stdout, stderr| {
            write_refusal(&refusal, format, stdout, stderr)
        });
        assert!(xml.contains(r#"<testcase classname="setup" name="bregctl test">"#));
        assert!(xml.contains(r#"<failure message="Missing journeys."/>"#));
    }

    #[test]
    fn a_fixture_run_names_its_journeys_the_way_an_export_names_its_fields() {
        for (journeys, expected) in [
            (Vec::new(), "successful journeys  none\n"),
            (
                vec![
                    "package-record-list".to_owned(),
                    "package-record-get".to_owned(),
                ],
                "successful journeys  package-record-list, package-record-get\n",
            ),
        ] {
            let report = SchemaTestSuccessReport {
                ok: true,
                command: "test",
                profile: ProfileArg::Production,
                registry_revision: "sha256:registry-1".to_owned(),
                schema_fingerprint: "sha256:1111".to_owned(),
                successful_journey_ids: journeys,
                receipt: ArtifactReport {
                    path: "result.json".to_owned(),
                    media_type: "application/json".to_owned(),
                    sha256: "sha256:3333".to_owned(),
                    byte_length: 2,
                },
                diagnostics: Vec::new(),
            };
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();

            assert_eq!(
                write_schema_test_success(&report, OutputFormat::Human, &mut stdout, &mut stderr),
                ExitCode::SUCCESS
            );
            let rendered = plain(&stdout);
            assert!(rendered.contains(expected), "{rendered}");
            assert!(
                !rendered.contains("baseline_fingerprint_drift"),
                "{rendered}"
            );
            assert!(stderr.is_empty());
        }
    }

    #[test]
    fn a_fixture_run_over_a_drifted_baseline_reports_the_drift_in_all_formats() {
        let signed = format!("sha256:{}", "1".repeat(64));
        let measured = format!("sha256:{}", "2".repeat(64));
        let report = SchemaTestSuccessReport {
            ok: true,
            command: "test",
            profile: ProfileArg::Production,
            registry_revision: "sha256:registry-2".to_owned(),
            schema_fingerprint: "sha256:3333".to_owned(),
            successful_journey_ids: vec!["package-record-list".to_owned()],
            receipt: ArtifactReport {
                path: "result.json".to_owned(),
                media_type: "application/json".to_owned(),
                sha256: "sha256:5555".to_owned(),
                byte_length: 2,
            },
            diagnostics: vec![baseline_fingerprint_drift_finding(
                &BaselineFingerprintDrift {
                    signed: signed.clone(),
                    measured: measured.clone(),
                },
            )],
        };

        let mut json = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            write_schema_test_success(&report, OutputFormat::Json, &mut json, &mut stderr),
            ExitCode::SUCCESS
        );
        let value: serde_json::Value = serde_json::from_slice(&json).expect("report is JSON");
        assert_eq!(value["ok"], true);
        let finding = &value["diagnostics"][0];
        assert_eq!(
            finding["code"],
            "migration.rehearsal.baseline-fingerprint-drift"
        );
        assert_eq!(finding["severity"], "finding");
        let message = finding["message"].as_str().expect("message is a string");
        for expected in [
            signed.as_str(),
            measured.as_str(),
            "apply checks the live database",
        ] {
            assert!(message.contains(expected), "{message}");
        }

        let mut human = Vec::new();
        assert_eq!(
            write_schema_test_success(&report, OutputFormat::Human, &mut human, &mut stderr),
            ExitCode::SUCCESS
        );
        let rendered = plain(&human);
        assert!(rendered.starts_with("Fixture run passed."), "{rendered}");
        assert!(
            rendered.contains("migration.rehearsal.baseline-fingerprint-drift"),
            "{rendered}"
        );
        assert!(stderr.is_empty());

        let xml = junit_test_output(ExitCode::SUCCESS, |format, stdout, stderr| {
            write_schema_test_success(&report, format, stdout, stderr)
        });
        assert!(xml.contains(r#"tests="1" failures="0""#));
        assert!(!xml.contains("migration.rehearsal.baseline-fingerprint-drift"));
    }

    #[test]
    fn legacy_json_profile_and_full_generate_forms_are_not_accepted() {
        for arguments in [
            vec!["bregctl", "--json", "check", "project"],
            vec!["bregctl", "check", "project", "--profile", "production"],
            vec!["bregctl", "generate", "project", "--output", "out"],
        ] {
            assert!(Cli::try_parse_from(arguments).is_err());
        }
    }

    #[test]
    fn publication_refuses_a_destination_created_after_staging() {
        let project = parse_project_yaml(
            br#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: example-registry
  version: 0.1.0
  defaultLanguage: en
  canonicalBaseIri: https://example-registry.example.test
datasets:
  test-dataset: {}
recordTypes:
  record:
    primaryDataset: test-dataset
    route: records
    mutationMode: mutable
    fields:
      - id: code
        type: string
        required: true
        maximumLength: 64
        classification: internal
accessProfiles:
  operator:
    principalClaim: registry_principal
    requiredScopes: [records:write]
    requiredPurposes: [operations]
    permissions:
      records:
        - recordType: record
          rowBoundaries: unrestricted
          operations: [create, get, list, patch]
          readableFields: [code]
          writableFields: [code]
"#,
        )
        .expect("domain-neutral test project parses");
        let compiled = compile_project(&project, &[], CompileProfile::Authoring)
            .expect("domain-neutral test project compiles");
        let directory = TestDirectory::create();
        let destination = directory.path.join("output");

        let failure = write_artifacts_with_before_publish(
            &destination,
            compiled.artifacts(),
            |destination| {
                fs::create_dir(destination).map_err(|_| {
                    diagnostic(
                        "test.setup.failed",
                        "test",
                        "the test destination could not be created",
                    )
                })?;
                fs::write(destination.join("preserved.txt"), b"preserved").map_err(|_| {
                    diagnostic(
                        "test.setup.failed",
                        "test",
                        "the test destination could not be written",
                    )
                })
            },
        )
        .expect_err("publication must not replace a destination created after staging");

        assert_eq!(failure.code, "output.publish.failed");
        assert_eq!(
            fs::read(destination.join("preserved.txt")).expect("existing destination is intact"),
            b"preserved"
        );
        assert!(fs::read_dir(&directory.path)
            .expect("test directory is readable")
            .all(|entry| {
                !entry
                    .expect("test directory entry is readable")
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".bregctl-stage-")
            }));
    }

    #[test]
    fn rebaseline_history_diagnostics_point_at_the_retained_history() {
        use registry_breg::history_rebaseline::HistoryRebaselineError;

        for (error, code) in [
            (
                HistoryRebaselineError::UnindexedRevisions,
                "history.rebaseline.revisions.unindexed",
            ),
            (
                HistoryRebaselineError::LiveHistoryMismatch,
                "history.rebaseline.live-rows.unverified",
            ),
        ] {
            let report = history_rebaseline_lifecycle_failure(
                HistoryRebaselineLifecycleError::Rebaseline(error),
            );
            let diagnostic = &report.diagnostics[0];
            assert_eq!(diagnostic.code, code);
            assert_eq!(
                diagnostic.suggested_action,
                SuggestedAction::ReviewRetainedHistory,
                "the operator resolves {code} by reading the retained history, \
                 not by re-checking the migration authority"
            );
        }

        let mismatch =
            history_rebaseline_lifecycle_failure(HistoryRebaselineLifecycleError::Rebaseline(
                HistoryRebaselineError::LiveHistoryMismatch,
            ));
        assert!(
            mismatch.diagnostics[0].message.contains("is not named"),
            "the mismatch diagnostic says the refusal identifies no record"
        );
    }

    #[cfg(unix)]
    #[test]
    fn package_candidate_captures_the_complete_project_through_a_selected_alias() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let project = root.join("project");
        assert!(init(&project).is_ok());
        let alias = root.join("project-alias");
        std::os::unix::fs::symlink(&project, &alias).unwrap();
        let candidate = capture_candidate(
            &PackageCandidateArgs {
                project: alias,
                baseline_package: None,
                reviewed_migrations: None,
            },
            "package",
            false,
            DEFAULT_POSTURE,
            true,
        )
        .unwrap_or_else(|_| panic!("capture includes governed journeys through the selected root"));
        assert_eq!(
            candidate.project.bytes,
            fs::read(project.join("registry.yaml")).unwrap()
        );
        assert_eq!(
            candidate.fixture_journeys.bytes,
            fs::read(project.join(FIXTURE_JOURNEYS_PATH)).unwrap()
        );
        candidate
            .prevalidate()
            .expect("the captured initial candidate is complete");
    }

    #[test]
    fn only_a_deployment_capture_refuses_the_reserved_placeholder_iri() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().canonicalize().unwrap().join("project");
        assert!(init(&project).is_ok());
        let registry_path = project.join("registry.yaml");
        let registry = fs::read_to_string(&registry_path).unwrap();
        let authored = "canonicalBaseIri: https://directory.example.gov";
        assert_eq!(registry.matches(authored).count(), 1);
        fs::write(
            &registry_path,
            registry.replace(
                authored,
                "canonicalBaseIri: https://directory.example.invalid",
            ),
        )
        .unwrap();
        let args = PackageCandidateArgs {
            project: project.clone(),
            baseline_package: None,
            reviewed_migrations: None,
        };

        // `rstack dev` compiles and `bregctl test` captures the placeholder
        // unchanged.
        compile(&project, ProfileArg::Production, "dev")
            .unwrap_or_else(|_| panic!("the dev compile accepts the placeholder"));
        assert!(capture_candidate(&args, "test", false, DEFAULT_POSTURE, false).is_ok());

        let Err(Refusal::Tool(refused)) =
            capture_candidate(&args, "package", false, DEFAULT_POSTURE, true)
        else {
            panic!("a deployment capture refuses the placeholder");
        };
        let codes = refused
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>();
        assert_eq!(codes, ["breg.posture.placeholder-identity"]);
    }

    #[test]
    fn initialized_runtime_example_parses_as_a_runtime_configuration() {
        // No command reads runtime.example.yaml, so this is what holds the
        // example to the grammar the runtime accepts.
        let raw = std::str::from_utf8(INIT_RUNTIME_EXAMPLE).expect("the example is UTF-8");
        registry_breg::runtime_config::parse_runtime_config_with_env(
            raw,
            |_| None,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Default,
            },
        )
        .expect("the initialized runtime example parses");
    }

    /// Deterministic ancestor-swap regressions for the authoring, module lock,
    /// migration, and generated-output surfaces this module owns. They run
    /// wherever the descriptor-relative primitive exists.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    mod ancestor_swap {
        use super::*;
        use crate::safe_path::race_fixture::race_tree;

        #[test]
        fn an_authoring_source_read_after_an_ancestor_swap_reads_only_the_named_file() {
            let tree = race_tree();
            let named = tree.named("registry.yaml");
            fs::write(&named, b"genuine\n").unwrap();
            fs::write(tree.outside("registry.yaml"), b"decoy\n").unwrap();

            let guard = tree.arm();
            let bytes = read_bounded_source_file(
                &named,
                "breg.source.project-missing",
                "registry.yaml",
                AUTHORED_SOURCE_REDERIVATION_MAX_BYTES,
            )
            .unwrap();
            drop(guard);

            assert_eq!(bytes, b"genuine\n");
            // The window is real: the same pathname now reaches the tree the
            // operator never named.
            assert_eq!(fs::read(&named).unwrap(), b"decoy\n");
        }

        /// A module that declares derived SQL and both Rhai entry points, so
        /// each declared asset stays bound to the module's directory descriptor.
        const MODULE_WITH_ASSETS: &[u8] =
            br#"apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: persons
version: 0.1.0
extendRecordTypes:
  person:
    derived:
      - id: person-summary
        sql: sql/summary.sql
        key: id
actionPlans:
  person-plan:
    runtime: rhai
    source: planners/person.rhai
    entrypoint: plan
    abi: registry.action-plan/v1
  normalize-person-plan:
    runtime: rhai
    source: handlers/person.rhai
    entrypoint: plan
    abi: registry.action-plan/v1
"#;

        fn plant_module_with_assets(root: &Path, sql: &[u8], planner: &[u8], handler: &[u8]) {
            fs::create_dir_all(root.join("modules/persons/sql")).unwrap();
            fs::create_dir_all(root.join("modules/persons/planners")).unwrap();
            fs::create_dir_all(root.join("modules/persons/handlers")).unwrap();
            fs::write(root.join("modules/persons/module.yaml"), MODULE_WITH_ASSETS).unwrap();
            fs::write(root.join("modules/persons/sql/summary.sql"), sql).unwrap();
            fs::write(root.join("modules/persons/planners/person.rhai"), planner).unwrap();
            fs::write(root.join("modules/persons/handlers/person.rhai"), handler).unwrap();
        }

        #[test]
        fn module_assets_read_after_an_ancestor_swap_carry_the_listed_module_bytes() {
            let tree = race_tree();
            let project = tree.named_directory();
            plant_module_with_assets(
                &project,
                b"genuine sql\n",
                b"genuine planner\n",
                b"genuine handler\n",
            );
            plant_module_with_assets(
                &tree.outside_directory(),
                b"decoy sql\n",
                b"decoy planner\n",
                b"decoy handler\n",
            );

            let sources = read_module_yaml_files(read_module_directory_names(&project).unwrap())
                .expect("the listed module source reads");
            let module = parse_module_yaml(&sources[0].bytes).expect("the module source parses");
            // The ancestor becomes a real directory holding the decoy assets, so
            // an asset read that resolved its pathname again would reach them
            // without meeting a symbolic link.
            tree.swap_ancestor_directory();
            let assets = load_module_asset_files(&sources[0].directory, "persons", &module)
                .expect("the module assets read");

            let captured = assets
                .assets
                .iter()
                .map(|asset| (asset.path.as_str(), asset.bytes.as_slice()))
                .collect::<Vec<_>>();
            assert_eq!(
                captured,
                vec![
                    ("handlers/person.rhai", b"genuine handler\n".as_slice()),
                    ("planners/person.rhai", b"genuine planner\n".as_slice()),
                    ("sql/summary.sql", b"genuine sql\n".as_slice()),
                ]
            );
            // The window is real: the same pathnames now reach the decoys.
            assert_eq!(
                fs::read(project.join("modules/persons/sql/summary.sql")).unwrap(),
                b"decoy sql\n"
            );
            assert_eq!(
                fs::read(project.join("modules/persons/planners/person.rhai")).unwrap(),
                b"decoy planner\n"
            );
            assert_eq!(
                fs::read(project.join("modules/persons/handlers/person.rhai")).unwrap(),
                b"decoy handler\n"
            );
        }

        #[test]
        fn module_sources_listed_before_an_ancestor_swap_are_read_from_the_listed_directory() {
            let tree = race_tree();
            let project = tree.named_directory();
            fs::create_dir_all(project.join("modules/persons")).unwrap();
            fs::write(project.join("modules/persons/module.yaml"), b"genuine\n").unwrap();
            let outside = tree.outside_directory();
            fs::create_dir_all(outside.join("modules/persons")).unwrap();
            fs::write(outside.join("modules/persons/module.yaml"), b"decoy\n").unwrap();

            let modules = read_module_directory_names(&project).unwrap();
            assert_eq!(modules.names, ["persons"]);
            // The ancestor becomes a real directory holding the decoy, so a
            // read that resolved the pathname again would reach it without
            // meeting a symbolic link.
            tree.swap_ancestor_directory();
            let files = read_module_yaml_files(modules).unwrap();

            assert_eq!(files.len(), 1);
            assert_eq!(files[0].id, "persons");
            assert_eq!(files[0].bytes, b"genuine\n");
            assert_eq!(
                fs::read(project.join("modules/persons/module.yaml")).unwrap(),
                b"decoy\n"
            );
        }

        #[test]
        fn generated_output_publication_after_an_ancestor_swap_publishes_only_in_the_named_tree() {
            let tree = race_tree();
            let files = BTreeMap::from([
                ("schema.sql".to_owned(), b"generated".to_vec()),
                ("nested/plan.json".to_owned(), b"nested".to_vec()),
            ]);

            let guard = tree.arm();
            write_source_files(&tree.named("out"), &files).unwrap();
            drop(guard);

            assert_eq!(
                fs::read(tree.moved("out/schema.sql")).unwrap(),
                b"generated"
            );
            assert_eq!(
                fs::read(tree.moved("out/nested/plan.json")).unwrap(),
                b"nested"
            );
            assert_eq!(tree.outside_entries(), vec!["target".to_owned()]);
        }

        #[test]
        fn an_output_directory_that_is_already_taken_is_refused_through_the_held_parent() {
            let tree = race_tree();
            let files = BTreeMap::from([("schema.sql".to_owned(), b"generated".to_vec())]);
            fs::create_dir(tree.named("out")).unwrap();
            fs::write(tree.named("out/kept.txt"), b"kept").unwrap();
            // The tree the operator never named has no `out`, so a refusal
            // decided by pathname after the swap would not fire at all.
            let guard = tree.arm();
            let refused = write_source_files(&tree.named("out"), &files)
                .expect_err("an output directory that already exists is refused");
            drop(guard);

            assert_eq!(refused.code, "output.destination.invalid");
            assert_eq!(fs::read(tree.moved("out/kept.txt")).unwrap(), b"kept");
            assert_eq!(tree.outside_entries(), vec!["target".to_owned()]);
        }

        #[test]
        fn a_module_lock_write_after_an_ancestor_swap_rewrites_only_the_named_file() {
            let tree = race_tree();
            fs::write(tree.named("registry.yaml"), b"original\n").unwrap();
            fs::write(tree.outside("registry.yaml"), b"decoy\n").unwrap();

            let guard = tree.arm();
            write_project_registry(&tree.named_directory(), b"original\n", b"locked\n").unwrap();
            drop(guard);

            assert_eq!(fs::read(tree.moved("registry.yaml")).unwrap(), b"locked\n");
            assert_eq!(fs::read(tree.outside("registry.yaml")).unwrap(), b"decoy\n");
        }

        #[test]
        fn a_bounded_source_read_records_the_identity_of_the_file_it_read() {
            let tree = race_tree();
            let named = tree.named("registry.yaml");
            fs::write(&named, b"original\n").unwrap();
            fs::write(tree.named("decoy.yaml"), b"decoy\n").unwrap();

            let entry = SafeEntry::resolve(&named).unwrap();
            let (bytes, metadata) = read_bounded_source_entry_with_identity(
                &entry,
                "breg.source.project-missing",
                "registry.yaml",
                AUTHORED_SOURCE_REDERIVATION_MAX_BYTES,
            )
            .unwrap();

            // Relinking the name after the read leaves the reported identity
            // alone, so a caller that records it holds the file whose bytes it
            // compared rather than whatever the name reaches next.
            fs::rename(tree.named("decoy.yaml"), &named).unwrap();
            let relinked = SafeEntry::resolve(&named).unwrap().stat().unwrap();

            assert_eq!(bytes, b"original\n");
            assert_eq!(metadata.len(), bytes.len() as u64);
            assert!(!relinked.is_same_file_as(&metadata));
        }
    }

    /// Coverage for the identity check the authoring source reader applies to
    /// the descriptor it opens. A relink landing between the stat and the open
    /// cannot be scheduled from a test, so the check is exercised through its
    /// own seam with the two outcomes a reader can meet.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    mod relinked_entry {
        use super::*;
        use crate::safe_path::race_fixture::race_tree;

        /// The stat of the file the operator named, paired with the metadata of
        /// the descriptor a reader holds once that name reaches another regular
        /// file.
        fn stat_and_relinked_metadata() -> (EntryStat, fs::Metadata) {
            let tree = race_tree();
            let named = tree.named("registry.yaml");
            fs::write(&named, b"genuine\n").unwrap();
            let relinked = tree.outside("registry.yaml");
            fs::write(&relinked, b"decoy\n").unwrap();
            let stat = SafeEntry::resolve(&named).unwrap().stat().unwrap();
            let opened = fs::File::open(&relinked).unwrap().metadata().unwrap();
            (stat, opened)
        }

        /// The stat and the opened metadata of one file, which is what a read
        /// of an untouched source holds.
        fn stat_and_own_metadata() -> (EntryStat, fs::Metadata) {
            let tree = race_tree();
            let named = tree.named("registry.yaml");
            fs::write(&named, b"genuine\n").unwrap();
            let entry = SafeEntry::resolve(&named).unwrap();
            let stat = entry.stat().unwrap();
            let opened = entry.open_read().unwrap().metadata().unwrap();
            (stat, opened)
        }

        #[test]
        fn an_authoring_source_opened_as_another_file_is_refused() {
            let (stat, opened) = stat_and_relinked_metadata();

            let refused = ensure_source_entry_identity(stat, &opened, "registry.yaml")
                .expect_err("a descriptor that is not the stat'ed entry is refused");

            assert_eq!(refused.code, "breg.source.file-invalid");
            assert_eq!(refused.path, "registry.yaml");
        }

        #[test]
        fn an_authoring_source_opened_as_the_stat_entry_is_read() {
            let (stat, opened) = stat_and_own_metadata();

            ensure_source_entry_identity(stat, &opened, "registry.yaml")
                .expect("the entry that was stat'ed is read");
        }
    }
}

#[cfg(test)]
#[test]
fn native_pattern_activation_diagnostics_preserve_field_and_pinned_target_recovery() {
    use registry_breg::migration::MigrationError;
    for (error, code, repair) in [
        (
            MigrationError::FieldPatternSyntax {
                entity_id: "person".to_owned(),
                field_id: "identifier".to_owned(),
            },
            "breg.field.pattern-syntax-invalid",
            "restore the pre-activation backup",
        ),
        (
            MigrationError::FieldPatternExistingRows {
                entity_id: "person".to_owned(),
                field_id: "identifier".to_owned(),
            },
            "breg.field.pattern-existing-rows-invalid",
            "retry the exact pinned target",
        ),
    ] {
        let report = apply_lifecycle_failure(ApplyLifecycleError::Apply(error));
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, code);
        assert_eq!(
            diagnostic.path,
            "recordTypes[person].fields[identifier].pattern"
        );
        assert_eq!(diagnostic.artifact, DiagnosticArtifact::DatabaseMigration);
        assert_eq!(
            diagnostic.suggested_action,
            SuggestedAction::ReconcileFailedMigration
        );
        assert!(diagnostic.message.contains("pinned in maintenance"));
        assert!(diagnostic.message.contains(repair));
        assert!(!diagnostic.message.contains("registry_data"));
    }
}

#[cfg(test)]
#[test]
fn a_refused_backup_binding_document_keeps_the_reader_diagnostics() {
    let report = registry_breg::migration_plan::read_backup_binding_document(
        "/backups/binding.json",
        br#"{"apiVersion":"id.registrystack.org/formats/breg/backup-binding/v1alpha1","kind":"BRegBackupBinding","databaseId":"private-database-canary"}"#,
    )
    .expect_err("the previous spelling is refused");
    for command in ["apply", "plan"] {
        let refusal = lifecycle_refusal(
            command,
            ApplyLifecycleError::Apply(
                registry_breg::migration::MigrationError::BackupBindingDocument(Box::new(
                    report.clone(),
                )),
            ),
        );
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        write_refusal(&refusal, OutputFormat::Json, &mut stdout, &mut stderr);
        let rendered = String::from_utf8(stdout).expect("the report is UTF-8");
        assert!(!rendered.contains("private-database-canary"), "{rendered}");
        let value: serde_json::Value = serde_json::from_str(&rendered).expect("the report is JSON");
        assert_eq!(value["ok"], false);
        assert_eq!(value["command"], command);
        assert!(
            value["diagnostics"]
                .as_array()
                .expect("diagnostics are a list")
                .iter()
                .any(|diagnostic| diagnostic["code"] == "config.removed-key"
                    && diagnostic["path"] == "/databaseId"
                    && diagnostic["source"]["file"] == "/backups/binding.json"
                    && diagnostic["source"]["line"] == 1),
            "{rendered}"
        );

        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        write_refusal(&refusal, OutputFormat::Human, &mut stdout, &mut stderr);
        let rendered = String::from_utf8(stderr).expect("the report is UTF-8");
        assert!(
            rendered.starts_with(&format!("bregctl {command} refused the backup binding.\n")),
            "{rendered}"
        );
        assert!(rendered.contains("config.removed-key"), "{rendered}");
        assert!(!rendered.contains("private-database-canary"), "{rendered}");
    }
}

#[cfg(test)]
#[test]
fn apply_reports_an_empty_successor_plan_as_nothing_to_apply() {
    let report = apply_lifecycle_failure(ApplyLifecycleError::Apply(
        registry_breg::migration::MigrationError::EmptyPlan,
    ));
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "apply.package.empty-plan");
    assert_eq!(diagnostic.path, "package");
    assert_eq!(diagnostic.artifact, DiagnosticArtifact::VerifiedPackage);
    assert_eq!(
        diagnostic.suggested_action,
        SuggestedAction::CorrectPackageBuild
    );
    for fragment in [
        "nothing to apply",
        "keep the active package",
        "Nothing was changed",
    ] {
        assert!(
            diagnostic.message.contains(fragment),
            "{fragment}: {}",
            diagnostic.message
        );
    }
}

#[cfg(test)]
#[test]
fn apply_reports_a_refused_operator_reference_without_repeating_it() {
    let report = apply_lifecycle_failure(ApplyLifecycleError::Apply(
        registry_breg::migration::MigrationError::OperatorReference,
    ));
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "apply.operator-reference.refused");
    assert_eq!(diagnostic.path, "operatorReference");
    for fragment in [
        "--operator-reference",
        "1 to 64",
        "ASCII",
        ". _ : / # -",
        "keyed",
        "Nothing was changed",
    ] {
        assert!(
            diagnostic.message.contains(fragment),
            "{fragment}: {}",
            diagnostic.message
        );
    }
    assert!(!diagnostic.message.contains("512 bytes"));

    let reconcile = reconcile_lifecycle_failure(ReconcileLifecycleError::OperatorReference);
    let reconcile_diag = &reconcile.diagnostics[0];
    assert_eq!(
        reconcile_diag.code,
        "migration.reconcile.operator-reference.refused"
    );
    assert_eq!(reconcile_diag.path, "operatorReference");
    for fragment in ["1 to 64", "ASCII", ". _ : / # -"] {
        assert!(
            reconcile_diag.message.contains(fragment),
            "{fragment}: {}",
            reconcile_diag.message
        );
    }
}

#[cfg(test)]
#[test]
fn operator_reference_diagnostics_share_concise_guidance_and_simplify_import_invalid_input() {
    let reconcile = reconcile_lifecycle_failure(ReconcileLifecycleError::OperatorReference);
    let reconcile_message = reconcile.diagnostics[0].message.as_str();

    let import_open = import_authority_failure(
        "import-authority open",
        ImportAuthorityCliError::OperatorReference,
    );
    let import_close = import_authority_failure(
        "import-authority close",
        ImportAuthorityCliError::OperatorReference,
    );
    assert_eq!(import_open.diagnostics[0].message, reconcile_message);
    assert_eq!(import_close.diagnostics[0].message, reconcile_message);

    for timer_args in [
        vec![
            "bregctl",
            "--format",
            "json",
            "timer",
            "retry",
            "--runtime-config",
            "/registry/missing-timer-runtime.yaml",
            "--occurrence-id",
            "00000000-0000-4000-8000-000000000001",
            "--expected-attempt-count",
            "0",
            "--operator-reference",
            "bad reference",
            "--reason",
            "retry after outage",
        ],
        vec![
            "bregctl",
            "--format",
            "json",
            "timer",
            "pause",
            "--runtime-config",
            "/registry/missing-timer-runtime.yaml",
            "--expected-control-epoch",
            "1",
            "--operator-reference",
            "bad reference",
            "--reason",
            "maintenance pause",
        ],
        vec![
            "bregctl",
            "--format",
            "json",
            "timer",
            "resume",
            "--runtime-config",
            "/registry/missing-timer-runtime.yaml",
            "--expected-control-epoch",
            "1",
            "--operator-reference",
            "bad reference",
            "--reason",
            "maintenance resume",
        ],
    ] {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_from(timer_args, &mut stdout, &mut stderr);
        assert_ne!(exit, ExitCode::SUCCESS);
        assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
        let report: serde_json::Value =
            serde_json::from_slice(&stdout).expect("timer failure JSON");
        assert_eq!(
            report["diagnostics"][0]["message"].as_str(),
            Some(reconcile_message)
        );
    }

    for fragment in [
        "--operator-reference",
        "starting with an ASCII letter or digit",
        "1 to 64 ASCII characters",
        ". _ : / # -",
        "OPS-1042",
        "free text",
    ] {
        assert!(
            reconcile_message.contains(fragment),
            "{fragment}: {reconcile_message}"
        );
    }
    assert!(!reconcile_message.contains(';'), "{reconcile_message}");
    assert!(
        !reconcile_message.replace(". _ : / # -", "").contains(':'),
        "{reconcile_message}"
    );

    let apply = apply_lifecycle_failure(ApplyLifecycleError::Apply(
        registry_breg::migration::MigrationError::OperatorReference,
    ));
    let apply_message = apply.diagnostics[0].message.as_str();
    assert_ne!(apply_message, reconcile_message);
    for fragment in [
        "--operator-reference",
        "starting with an ASCII letter or digit",
        "1 to 64 ASCII characters",
        ". _ : / # -",
        "OPS-1042",
        "free text",
        "keyed",
        "hash",
        "apply again",
        "Nothing was changed",
    ] {
        assert!(
            apply_message.contains(fragment),
            "{fragment}: {apply_message}"
        );
    }
    assert!(!apply_message.contains(';'), "{apply_message}");
    assert!(
        !apply_message.replace(". _ : / # -", "").contains(':'),
        "{apply_message}"
    );

    let invalid_input = import_authority_failure(
        "import-authority open",
        ImportAuthorityCliError::Authority(
            registry_breg::import_authority::ImportAuthorityError::InvalidInput,
        ),
    );
    let invalid_input_message = invalid_input.diagnostics[0].message.as_str();
    for fragment in [
        "entity",
        "profile",
        "reason",
        "control characters",
        "volume",
        "64 lowercase hexadecimal",
        "16",
    ] {
        assert!(
            invalid_input_message.contains(fragment),
            "{fragment}: {invalid_input_message}"
        );
    }
    assert!(
        !invalid_input_message.contains("--operator-reference"),
        "{invalid_input_message}"
    );
    assert!(
        !invalid_input_message.contains(';'),
        "{invalid_input_message}"
    );
    assert!(
        !invalid_input_message.contains(':'),
        "{invalid_input_message}"
    );
}

#[cfg(test)]
pub(crate) mod operator_reference_fixtures {
    pub(crate) fn max_valid_operator_reference() -> String {
        let value = format!("A.b_c:d/e#f-{}", "9".repeat(64 - 12));
        assert_eq!(value.len(), 64);
        value
    }

    pub(crate) fn invalid_operator_references(canary: &str) -> Vec<String> {
        let over_max = format!("A{canary}{}", "9".repeat(64 - canary.len()));
        assert_eq!(over_max.len(), 65);
        vec![
            String::new(),
            over_max,
            "r".repeat(512),
            format!("change {canary}"),
            format!(" {canary}"),
            format!("-{canary}"),
            format!("{canary}-é"),
            format!("{canary}\n1"),
            format!("{canary}\u{0}1"),
        ]
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    pub(crate) struct RequestFileFixture {
        _dir: tempfile::TempDir,
        pub(crate) missing_config: std::path::PathBuf,
        pub(crate) request_file: std::path::PathBuf,
    }

    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    impl RequestFileFixture {
        pub(crate) fn new() -> Self {
            let dir = tempfile::tempdir().expect("temporary directory");
            let root = std::fs::canonicalize(dir.path()).expect("canonical directory");
            Self {
                missing_config: root.join("missing-runtime.yaml"),
                request_file: root.join("request.json"),
                _dir: dir,
            }
        }

        pub(crate) fn write_owner_only(&self, bytes: &[u8]) {
            use std::os::unix::fs::PermissionsExt as _;

            std::fs::write(&self.request_file, bytes).expect("request file writes");
            std::fs::set_permissions(&self.request_file, std::fs::Permissions::from_mode(0o600))
                .expect("owner-only permissions");
        }
    }
}

#[cfg(test)]
#[test]
fn apply_lifecycle_enforces_shared_operator_reference_grammar_before_runtime_config() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let (missing_config, missing_package) = (
        directory.path().join("missing-runtime.yaml"),
        directory.path().join("missing-package"),
    );
    let run_with = |operator_reference| {
        apply_lifecycle::run(
            DEFAULT_POSTURE,
            ApplyLifecycleRequest {
                runtime_config: &missing_config,
                package: &missing_package,
                initial: true,
                backups: &[],
                operator_reference,
                expected_digest: None,
                expected_database_id: None,
            },
        )
    };

    let max_valid = operator_reference_fixtures::max_valid_operator_reference();
    for valid in [None, Some(max_valid.as_str())] {
        assert!(
            matches!(run_with(valid), Err(ApplyLifecycleError::RuntimeConfig(_))),
            "{valid:?}"
        );
    }
    let over_max = format!("A{}", "9".repeat(64));
    assert_eq!(over_max.len(), 65);
    for invalid in ["", over_max.as_str(), "change 1", "-change-1", "change-é"] {
        assert!(
            matches!(
                run_with(Some(invalid)),
                Err(ApplyLifecycleError::Apply(
                    registry_breg::migration::MigrationError::OperatorReference
                ))
            ),
            "{invalid:?}"
        );
    }
}

#[cfg(test)]
#[test]
fn apply_reports_a_history_coverage_refusal_with_its_recovery() {
    let report = apply_lifecycle_failure(ApplyLifecycleError::Apply(
        registry_breg::migration::MigrationError::HistoryCoverage,
    ));
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "apply.history.coverage-incomplete");
    assert_eq!(diagnostic.path, "history");
    assert_eq!(diagnostic.artifact, DiagnosticArtifact::HistoryRebaseline);
    assert_eq!(
        diagnostic.suggested_action,
        SuggestedAction::PrepareHistoryRebaselineRequest
    );
    for fragment in [
        "history coverage",
        "field-encryption erase-history",
        "history rebaseline",
        "https://docs.registrystack.org/operate/breg-retention/#restore-snapshot-coverage-after-an-erasure",
        "maintenance state was not changed",
    ] {
        assert!(
            diagnostic.message.contains(fragment),
            "{fragment}: {}",
            diagnostic.message
        );
    }
    assert!(!diagnostic.message.contains("reconciliation"));
}

#[cfg(test)]
#[test]
fn an_instance_claim_package_refusal_keeps_the_pin_sentence_it_names() {
    use registry_breg::instance_claim::InstanceClaimError;

    let sentence = "package.expectedDigest is sha256:a but the package at package.root is sha256:b; deploy the pinned package or update package.expectedDigest";
    let report = instance_claim_failure(
        "instance-claim status",
        InstanceClaimCliError::Claim(InstanceClaimError::PackageRefused(sentence.to_owned())),
    );
    assert!(!report.ok);
    assert_eq!(report.command, "instance-claim status");
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "instance-claim.package.refused");
    assert_eq!(diagnostic.path, "package");
    assert_eq!(diagnostic.message, sentence);
}

#[cfg(test)]
#[test]
fn an_active_package_pin_mismatch_names_both_digests() {
    let pin = || {
        PackageError::ExpectedDigestMismatch(PackageDigestMismatch {
            expected: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .to_owned(),
            found: "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                .to_owned(),
        })
    };
    let sentence = "package.expectedDigest is sha256:1111111111111111111111111111111111111111111111111111111111111111 but the package at package.root is sha256:2222222222222222222222222222222222222222222222222222222222222222; deploy the pinned package or update package.expectedDigest";
    for (report, command, code, path) in [
        (
            lifecycle_failure("apply", ApplyLifecycleError::CurrentPackage(pin())),
            "apply",
            "apply.package.refused",
            "package.root",
        ),
        (
            lifecycle_failure("plan", ApplyLifecycleError::CurrentPackage(pin())),
            "plan",
            "apply.package.refused",
            "package.root",
        ),
        (
            reconcile_lifecycle_failure(ReconcileLifecycleError::ActivePackage(pin())),
            "migration reconcile",
            "migration.reconcile.package.refused",
            "package",
        ),
        (
            history_erasure_lifecycle_failure(HistoryErasureLifecycleError::Package(pin())),
            "history erase",
            "history.erase.package.refused",
            "package",
        ),
        (
            history_rebaseline_lifecycle_failure(HistoryRebaselineLifecycleError::Package(pin())),
            "history rebaseline",
            "history.rebaseline.package.refused",
            "package",
        ),
        (
            field_encryption_preflight_failure(
                FieldEncryptionPreflightLifecycleError::PredecessorPackage(pin()),
            ),
            "field-encryption preflight",
            "field-encryption.preflight.predecessor-package.refused",
            "package",
        ),
        (
            field_encryption_erase_history_failure(
                FieldEncryptionEraseHistoryLifecycleError::ActivePackage(pin()),
            ),
            "field-encryption erase-history",
            "field-encryption.erase-history.package.refused",
            "package",
        ),
    ] {
        assert!(!report.ok);
        assert_eq!(report.command, command);
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, code);
        assert_eq!(diagnostic.path, path);
        assert_eq!(diagnostic.message, sentence, "{command}");
        assert_eq!(diagnostic.artifact, DiagnosticArtifact::VerifiedPackage);
        assert_eq!(
            diagnostic.suggested_action,
            SuggestedAction::VerifyPackageIntegrity
        );
    }
}

#[cfg(test)]
#[test]
fn apply_chain_refusals_name_the_operators_next_command() {
    use registry_breg::migration::MigrationError;

    for (error, code, path, next) in [
        (
            ApplyLifecycleError::Uninitialized,
            "apply.database.uninitialized",
            "database",
            "bregctl apply --initial",
        ),
        (
            ApplyLifecycleError::Apply(MigrationError::AlreadyActive),
            "apply.package.already-active",
            "package",
            "bregctl status",
        ),
        (
            ApplyLifecycleError::Apply(MigrationError::DatabaseMismatch),
            "apply.database.identity-mismatch",
            "identity.databaseId",
            "database.migrationUrlRef",
        ),
        (
            ApplyLifecycleError::Apply(MigrationError::PackageBinding),
            "apply.package.refused",
            "package",
            "bregctl package --baseline-package",
        ),
        (
            ApplyLifecycleError::Apply(MigrationError::UnrecognizedDatabase),
            "apply.database.unrecognized",
            "database",
            "verify the binary, package and database pairing",
        ),
        (
            ApplyLifecycleError::Apply(MigrationError::Pre1_0Schema),
            "apply.database.pre-1-0-schema",
            "database",
            "create a fresh database, rebuild the package with this release's bregctl test and bregctl package, and run bregctl apply --package DIR --initial against it; a backup of this database carries the same schema",
        ),
        (
            ApplyLifecycleError::Apply(MigrationError::RuntimeWriteAuthority(
                registry_breg::postgres::RuntimeWriteAuthority::Privilege {
                    grantee: "PUBLIC".to_owned(),
                    privilege: "CREATE".to_owned(),
                    object: "SCHEMA registry_data".to_owned(),
                },
            )),
            "apply.runtime-role.can-write",
            "database.roles.runtime",
            "`REVOKE CREATE ON SCHEMA registry_data FROM PUBLIC`, then rerun the refused command",
        ),
        (
            ApplyLifecycleError::Apply(MigrationError::ResumeRolesDiffer {
                role_mode: "split".to_owned(),
                runtime_role: "registry_runtime".to_owned(),
            }),
            "apply.resume.roles-differ",
            "database.roles",
            "runtime role `registry_runtime`; rerun the apply with the database roles it started with, or, for a new package, assess it with `bregctl migration reconcile`",
        ),
        (
            ApplyLifecycleError::Apply(MigrationError::SuccessorRolesDiffer {
                role_mode: "split".to_owned(),
                runtime_role: "registry_runtime".to_owned(),
            }),
            "apply.successor.roles-differ",
            "database.roles",
            "runtime role `registry_runtime`; apply the active package with the new roles first",
        ),
    ] {
        let report = apply_lifecycle_failure(error);
        assert!(!report.ok);
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, code);
        assert_eq!(diagnostic.path, path);
        assert!(
            diagnostic.message.contains(next),
            "{next}: {}",
            diagnostic.message
        );
        assert!(
            diagnostic.message.contains("Nothing was changed"),
            "{}",
            diagnostic.message
        );
    }
}

#[cfg(test)]
#[test]
fn apply_refuses_an_already_active_package_the_database_does_not_run() {
    let report = apply_lifecycle_failure(ApplyLifecycleError::Apply(
        registry_breg::migration::MigrationError::ActivePackageMismatch,
    ));
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "apply.package.active-mismatch");
    assert_eq!(diagnostic.path, "package.root");
    assert_eq!(diagnostic.artifact, DiagnosticArtifact::PackageActivation);
    assert_eq!(
        diagnostic.suggested_action,
        SuggestedAction::CorrectRuntimeConfiguration
    );
    for fragment in [
        "set package.root to the active package directory",
        "bregctl status",
        "migration reconcile",
        "never been activated, apply it with --initial",
        "Nothing was changed",
    ] {
        assert!(
            diagnostic.message.contains(fragment),
            "{fragment}: {}",
            diagnostic.message
        );
    }
}

#[cfg(test)]
#[test]
fn apply_reports_a_refused_statement_with_its_sqlstate_and_objects() {
    let report = apply_lifecycle_failure(ApplyLifecycleError::Apply(
        registry_breg::migration::MigrationError::StatementFailed(
            registry_breg::postgres::PostgresFailure {
                sqlstate: Some("23502".to_owned()),
                table: Some("asset_table".to_owned()),
                column: Some("rank_column".to_owned()),
                constraint: None,
            },
        ),
    ));
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "apply.migration.statement-failed");
    assert_eq!(diagnostic.path, "database");
    assert_eq!(diagnostic.artifact, DiagnosticArtifact::DatabaseMigration);
    assert_eq!(
        diagnostic.suggested_action,
        SuggestedAction::ReconcileFailedMigration
    );
    for fragment in [
        "SQLSTATE 23502 (integrity constraint violation), table asset_table, column rank_column",
        "pinned in maintenance",
        "retry the same target",
        "migration reconcile",
    ] {
        assert!(
            diagnostic.message.contains(fragment),
            "{fragment}: {}",
            diagnostic.message
        );
    }
}

#[cfg(test)]
#[test]
fn apply_reports_an_unavailable_database_before_maintenance_as_retryable() {
    let report = apply_lifecycle_failure(ApplyLifecycleError::Apply(
        registry_breg::migration::MigrationError::DatabaseUnavailable,
    ));
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "apply.database.unavailable");
    assert_eq!(diagnostic.path, "database");
    assert_eq!(diagnostic.artifact, DiagnosticArtifact::DatabaseMigration);
    assert_eq!(
        diagnostic.suggested_action,
        SuggestedAction::VerifyMigrationAuthority
    );
    for fragment in [
        "before maintenance began",
        "Nothing was changed",
        "Retry the same apply once the database is reachable",
    ] {
        assert!(
            diagnostic.message.contains(fragment),
            "{fragment}: {}",
            diagnostic.message
        );
    }
    assert!(
        !diagnostic.message.contains("reconciliation"),
        "{}",
        diagnostic.message
    );
}

#[cfg(test)]
#[test]
fn a_retired_activation_target_and_active_package_keep_distinct_diagnostics() {
    for command in ["apply", "plan"] {
        for (error, path, code) in [
            (
                ApplyLifecycleError::CurrentPackage(PackageError::RetiredApiVersion),
                "package.root",
                "apply.package.retired-api-version",
            ),
            (
                ApplyLifecycleError::TargetPackage(PackageError::RetiredApiVersion),
                "package",
                "apply.package.refused",
            ),
        ] {
            let report = lifecycle_failure(command, error);
            assert_eq!(report.command, command);
            assert!(!report.ok);
            let diagnostic = &report.diagnostics[0];
            assert_eq!(diagnostic.code, code);
            assert_eq!(diagnostic.path, path);
            assert_eq!(diagnostic.artifact, DiagnosticArtifact::VerifiedPackage);
            assert_eq!(
                diagnostic.suggested_action,
                SuggestedAction::CorrectPackageBuild
            );
            assert!(
                diagnostic
                    .message
                    .contains(registry_breg::package::RETIRED_PACKAGE_PATH),
                "{}",
                diagnostic.message
            );
        }
    }
}

#[cfg(test)]
#[test]
fn a_retained_predecessor_in_the_authored_display_format_keeps_its_database() {
    assert_eq!(
        package_refusal(&PackageError::PredecessorAuthoredDisplay),
        (
            "predecessor-successor-required",
            SuggestedAction::CorrectPackageBuild
        )
    );
    assert_eq!(
        package_refusal_message(&PackageError::PredecessorAuthoredDisplay, "fallback"),
        PackageError::PredecessorAuthoredDisplay.to_string()
    );
    for command in ["apply", "plan"] {
        let report = lifecycle_failure(
            command,
            ApplyLifecycleError::TargetPackage(PackageError::PredecessorAuthoredDisplay),
        );
        let diagnostic = &report.diagnostics[0];
        assert_eq!(
            diagnostic.code,
            "apply.package.predecessor-successor-required"
        );
        assert_eq!(diagnostic.path, "package");
        assert!(
            diagnostic
                .message
                .contains(registry_breg::package::PREDECESSOR_SUCCESSOR_PATH),
            "{}",
            diagnostic.message
        );
        assert!(
            !diagnostic
                .message
                .contains(registry_breg::package::FRESH_DATABASE_PATH),
            "{}",
            diagnostic.message
        );
    }
}

#[cfg(test)]
#[test]
fn an_unmarked_v1_seal_directs_apply_and_plan_to_the_v0551_bridge() {
    assert_eq!(
        package_refusal(&PackageError::PredecessorReleaseUnmarked),
        (
            "predecessor-unreadable",
            SuggestedAction::VerifyPackageIntegrity
        )
    );
    assert_eq!(
        package_refusal_message(&PackageError::PredecessorReleaseUnmarked, "fallback"),
        PackageError::PredecessorReleaseUnmarked.to_string()
    );
    for command in ["apply", "plan"] {
        for (error, path) in [
            (
                ApplyLifecycleError::TargetPackage(PackageError::PredecessorReleaseUnmarked),
                "package",
            ),
            (
                ApplyLifecycleError::CurrentPackage(PackageError::PredecessorReleaseUnmarked),
                "package.root",
            ),
        ] {
            let report = lifecycle_failure(command, error);
            let diagnostic = &report.diagnostics[0];
            assert_eq!(diagnostic.code, "apply.package.predecessor-unreadable");
            assert!(diagnostic.message.contains("one release at a time"));
            assert!(diagnostic
                .message
                .contains("#recover-retained-breg-state-with-v0551"));
            assert_eq!(diagnostic.path, path);
            assert!(
                diagnostic
                    .message
                    .contains(registry_breg::package::PREDECESSOR_UNMARKED_V1_BRIDGE_PATH),
                "{}",
                diagnostic.message
            );
            assert!(
                diagnostic.message.contains("Retain the database")
                    && diagnostic.message.contains("v0.55.1"),
                "{}",
                diagnostic.message
            );
            assert!(
                !diagnostic
                    .message
                    .contains(registry_breg::package::FRESH_DATABASE_PATH),
                "{}",
                diagnostic.message
            );
            assert!(
                !diagnostic.message.to_lowercase().contains("fresh database"),
                "{}",
                diagnostic.message
            );
        }
    }
}

#[cfg(test)]
#[test]
fn package_derivation_refuses_with_build_guidance_and_preserves_integrity_refusals() {
    assert_eq!(
        package_refusal(&PackageError::Derivation),
        ("build-mismatch", SuggestedAction::CorrectPackageBuild)
    );
    assert_eq!(
        package_refusal(&PackageError::Integrity),
        ("integrity-refused", SuggestedAction::VerifyPackageIntegrity)
    );
    assert_eq!(
        package_refusal(&PackageError::EngineFeatureUpgradeRequired),
        (
            "engine-upgrade-required",
            SuggestedAction::CorrectPackageBuild
        )
    );
    let upgrade = lifecycle_failure(
        "apply",
        ApplyLifecycleError::TargetPackage(PackageError::EngineFeatureUpgradeRequired),
    );
    let diagnostic = &upgrade.diagnostics[0];
    assert_eq!(diagnostic.code, "apply.package.engine-upgrade-required");
    assert_eq!(diagnostic.path, "package");
    assert_eq!(
        diagnostic.suggested_action,
        SuggestedAction::CorrectPackageBuild
    );
    assert!(
        diagnostic
            .message
            .contains(registry_breg::package::FRESH_DATABASE_PATH),
        "{}",
        diagnostic.message
    );
    assert!(
        !diagnostic.message.contains("--baseline-package"),
        "{}",
        diagnostic.message
    );
    for (error, path) in [
        (
            ApplyLifecycleError::TargetPackage(PackageError::EngineFeatureUpgradeRequired),
            "package",
        ),
        (
            ApplyLifecycleError::CurrentPackage(PackageError::EngineFeatureUpgradeRequired),
            "package.root",
        ),
        (
            ApplyLifecycleError::TargetPackage(PackageError::EntityIdMember),
            "package",
        ),
        (
            ApplyLifecycleError::CurrentPackage(PackageError::EntityIdMember),
            "package.root",
        ),
        (
            ApplyLifecycleError::TargetPackage(PackageError::PreviousReleaseSources(
                "first diagnostic".into(),
            )),
            "package",
        ),
        (
            ApplyLifecycleError::CurrentPackage(PackageError::PreviousReleaseSources(
                "first diagnostic".into(),
            )),
            "package.root",
        ),
    ] {
        let report = lifecycle_failure("plan", error);
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.path, path);
        assert!(
            diagnostic
                .message
                .contains(registry_breg::package::FRESH_DATABASE_PATH),
            "{}",
            diagnostic.message
        );
    }
    for command in ["apply", "plan"] {
        let report = lifecycle_failure(
            command,
            ApplyLifecycleError::TargetPackage(PackageError::Derivation),
        );
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, "apply.package.build-mismatch");
        assert_eq!(diagnostic.path, "package");
        assert_eq!(
            diagnostic.suggested_action,
            SuggestedAction::CorrectPackageBuild
        );
        for fragment in [
            "different compiler build",
            "changed packaged content",
            "reviewed sources",
            "bregctl test",
            "bregctl package",
            "exact pinned package",
        ] {
            assert!(
                diagnostic.message.contains(fragment),
                "{fragment}: {}",
                diagnostic.message
            );
        }
        let report = lifecycle_failure(
            command,
            ApplyLifecycleError::CurrentPackage(PackageError::PredecessorUnreadable),
        );
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, "apply.package.predecessor-unreadable");
        assert_eq!(diagnostic.path, "package.root");
        assert_eq!(
            diagnostic.suggested_action,
            SuggestedAction::VerifyPackageIntegrity
        );
        assert!(diagnostic.message.contains("release line that sealed it"));
        assert!(diagnostic.message.contains("one release at a time"));
        assert!(diagnostic
            .message
            .contains("build and activate a successor"));
        assert!(diagnostic
            .message
            .contains("#upgrade-a-retained-breg-database"));
    }
}

#[cfg(test)]
#[test]
fn predecessor_refusals_preserve_recovery_across_baseline_and_verify_commands() {
    for (prefix, report) in [
        (
            "package.baseline",
            baseline_package_failure("package", PackageError::PredecessorUnreadable),
        ),
        (
            "diff.baseline",
            package_diff_failure(PackageError::PredecessorUnreadable),
        ),
        (
            "verify.package",
            inspection_failure(
                "verify",
                "verify",
                RuntimePackageInspectionError::Package(PackageError::PredecessorUnreadable),
            ),
        ),
    ] {
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, format!("{prefix}.predecessor-unreadable"));
        assert!(diagnostic.message.contains("one release at a time"));
        assert!(diagnostic
            .message
            .contains("build and activate a successor"));
    }
}

#[cfg(test)]
#[test]
fn field_encryption_preflight_keeps_sealed_predecessor_recovery_guidance() {
    for (error, fragment, action) in [
        (
            PackageError::PredecessorReleaseUnmarked,
            "Use the supported BReg v0.55.1 bridge to activate a successor",
            SuggestedAction::VerifyPackageIntegrity,
        ),
        (
            PackageError::PredecessorReleaseUnsupported {
                major: 0,
                minor: 98,
                patch: 3,
            },
            "v0.98.3, a later release than this one",
            SuggestedAction::VerifyPackageIntegrity,
        ),
        (
            PackageError::RetiredApiVersion,
            "fresh database",
            SuggestedAction::CorrectPackageBuild,
        ),
    ] {
        let report = field_encryption_preflight_failure(
            FieldEncryptionPreflightLifecycleError::PredecessorPackage(error),
        );
        let diagnostic = &report.diagnostics[0];
        assert_eq!(report.command, "field-encryption preflight");
        assert!(!report.ok);
        assert_eq!(
            diagnostic.code,
            "field-encryption.preflight.predecessor-package.refused"
        );
        assert_eq!(diagnostic.path, "package");
        assert_eq!(diagnostic.suggested_action, action);
        assert!(
            diagnostic.message.contains(fragment),
            "{}",
            diagnostic.message
        );
    }
}

#[cfg(test)]
#[test]
fn reconcile_keeps_the_active_predecessor_recovery_guidance() {
    let report = reconcile_lifecycle_failure(ReconcileLifecycleError::ActivePackage(
        PackageError::PredecessorReleaseUnmarked,
    ));
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "migration.reconcile.package.refused");
    assert_eq!(diagnostic.path, "package");
    assert!(
        diagnostic.message.contains("Retain the database")
            && diagnostic.message.contains("v0.55.1"),
        "{}",
        diagnostic.message
    );
}

#[cfg(test)]
#[test]
fn fingerprint_failure_after_maintenance_keeps_exact_target_recovery() {
    use registry_breg::migration::MigrationError;
    let declared = format!("sha256:{}", "0".repeat(64));
    let measured = format!("sha256:{}", "1".repeat(64));
    let report = lifecycle_failure(
        "apply",
        ApplyLifecycleError::Apply(MigrationError::SchemaFingerprintMismatchAfterMaintenance {
            declared: declared.clone(),
            measured: measured.clone(),
        }),
    );
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "apply.package.fingerprint-mismatch");
    assert_eq!(
        diagnostic.suggested_action,
        SuggestedAction::ReconcileFailedMigration
    );
    for fragment in [
        &declared,
        &measured,
        "Maintenance remains pinned",
        "checkpoints may already be committed",
        "Inspect the package build and database prerequisites",
        "`bregctl migration reconcile`",
        "Keep the original pinned package",
    ] {
        assert!(
            diagnostic.message.contains(fragment),
            "{fragment}: {}",
            diagnostic.message
        );
    }
    assert!(!diagnostic.message.contains("Nothing was changed"));
    assert!(!diagnostic.message.contains("the pre-activation backup"));
}

#[cfg(test)]
#[test]
fn apply_names_both_schema_fingerprints_and_the_rebuild() {
    use registry_breg::migration::MigrationError;

    let declared = format!("sha256:{}", "0".repeat(64));
    let measured = format!("sha256:{}", "1".repeat(64));
    let report = lifecycle_failure(
        "apply",
        ApplyLifecycleError::Apply(MigrationError::SchemaFingerprintMismatch {
            declared: declared.clone(),
            measured: measured.clone(),
        }),
    );
    let message = &report.diagnostics[0].message;
    for fragment in [&declared, &measured, "bregctl test", "bregctl package"] {
        assert!(message.contains(fragment), "{fragment}: {message}");
    }
}

/// A refusal before maintenance began has its own code for `apply` and
/// `plan` alike: it keeps the kernel's value-free reason, says nothing was
/// changed, and never sends the operator to reconcile a migration that
/// never started.
#[test]
fn apply_names_each_refusal_before_maintenance() {
    use registry_breg::migration::MigrationError;
    use registry_breg::postgres::PostgresFailure;

    let cases = [
        (
            MigrationError::LockKeyRefused,
            "apply.package.lock-key-refused",
            "package",
            DiagnosticArtifact::PackageActivation,
            SuggestedAction::CorrectPackageBuild,
            "migration lock key",
        ),
        (
            MigrationError::MigrationRoleRefused("migration connection uses the wrong role"),
            "apply.database.migration-role-refused",
            "database.roles.migration",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
            "migration connection uses the wrong role",
        ),
        (
            MigrationError::DatabaseConfigurationRefused(
                "PostgreSQL identifier is outside the governed identifier grammar",
            ),
            "apply.database-configuration.refused",
            "database",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
            "PostgreSQL identifier is outside the governed identifier grammar",
        ),
        (
            MigrationError::PrerequisiteMissing("administrator-installed btree_gist is required"),
            "apply.database.prerequisite-missing",
            "database",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
            "administrator-installed btree_gist is required",
        ),
        (
            MigrationError::CatalogRefused(
                "a managed NOT NULL constraint is not validated; validate it before applying the package",
            ),
            "apply.database.catalog-refused",
            "database",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
            "a managed NOT NULL constraint is not validated",
        ),
        (
            MigrationError::SchemaFingerprintMismatch {
                declared: format!("sha256:{}", "0".repeat(64)),
                measured: format!("sha256:{}", "1".repeat(64)),
            },
            "apply.package.fingerprint-mismatch",
            "package",
            DiagnosticArtifact::PackageActivation,
            SuggestedAction::CorrectPackageBuild,
            "built by another release",
        ),
        (
            MigrationError::PackageDdlRefused(PostgresFailure {
                sqlstate: Some("42501".to_owned()),
                table: Some("registry_data.asset".to_owned()),
                ..PostgresFailure::default()
            }),
            "apply.package.ddl-refused",
            "database",
            DiagnosticArtifact::DatabaseMigration,
            SuggestedAction::VerifyMigrationAuthority,
            "SQLSTATE 42501 (syntax error or access rule violation), table registry_data.asset",
        ),
        (
            MigrationError::FieldPatternSyntaxRefused {
                entity_id: "asset".to_owned(),
                field_id: "legacy".to_owned(),
            },
            "breg.field.pattern-syntax-invalid",
            "recordTypes[asset].fields[legacy].pattern",
            DiagnosticArtifact::PackageActivation,
            SuggestedAction::CorrectPackageBuild,
            "native pattern syntax",
        ),
    ];
    for (error, code, path, artifact, action, reason) in cases {
        for command in ["apply", "plan"] {
            let report = lifecycle_failure(command, ApplyLifecycleError::Apply(error.clone()));
            assert_eq!(report.command, command);
            let diagnostic = &report.diagnostics[0];
            assert_eq!(diagnostic.code, code, "{error:?}");
            assert_eq!(diagnostic.path, path, "{error:?}");
            assert_eq!(diagnostic.artifact, artifact, "{error:?}");
            assert_eq!(diagnostic.suggested_action, action, "{error:?}");
            for fragment in [reason, "Nothing was changed"] {
                assert!(
                    diagnostic.message.contains(fragment),
                    "{fragment}: {}",
                    diagnostic.message
                );
            }
            for fragment in ["reconcil", "requires exact-target"] {
                assert!(
                    !diagnostic.message.contains(fragment),
                    "{fragment}: {}",
                    diagnostic.message
                );
            }
        }
    }
}

/// A held migration lock has its own `apply.database.in_progress` code for
/// `apply` and `plan` alike: its sentence names the session holding the
/// lock, and neither it nor its suggested action sends the operator to check
/// that the database is reachable.
#[cfg(test)]
#[test]
fn apply_reports_a_held_migration_lock_as_an_activation_in_progress() {
    for command in ["apply", "plan"] {
        let report = lifecycle_failure(
            command,
            ApplyLifecycleError::Apply(registry_breg::migration::MigrationError::MigrationLockHeld),
        );
        assert_eq!(report.command, command);
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, "apply.database.in-progress");
        assert_eq!(diagnostic.path, "database");
        assert_eq!(diagnostic.artifact, DiagnosticArtifact::DatabaseMigration);
        assert_eq!(
            diagnostic.suggested_action,
            SuggestedAction::RetryAfterMigrationLockReleases
        );
        for fragment in [
            "another session held the exclusive migration lock",
            "before maintenance began",
            "Nothing was changed",
            "Retry the same apply once it releases",
        ] {
            assert!(
                diagnostic.message.contains(fragment),
                "{fragment}: {}",
                diagnostic.message
            );
        }
        for fragment in ["reachable", "migrationUrlRef", "reconciliation"] {
            assert!(
                !diagnostic.message.contains(fragment),
                "{fragment}: {}",
                diagnostic.message
            );
        }
    }
}

#[cfg(test)]
#[test]
fn an_active_registry_read_reports_a_held_migration_lock_as_in_progress() {
    for (command, prefix) in [
        ("history erase", "history.erase"),
        ("history rebaseline", "history.rebaseline"),
        ("migration reconcile", "migration.reconcile"),
    ] {
        let report = active_registry_failure(command, prefix, ActiveRegistryError::InProgress);
        let diagnostic = &report.diagnostics[0];
        assert_eq!(
            diagnostic.code,
            format!("{prefix}.active-registry.in-progress")
        );
        assert_eq!(diagnostic.path, "database");
        assert_eq!(
            diagnostic.suggested_action,
            SuggestedAction::RetryAfterMigrationLockReleases
        );
        assert!(
            diagnostic
                .message
                .contains("another session holds the exclusive migration lock"),
            "{}",
            diagnostic.message
        );
        assert!(
            !diagnostic.message.contains("migrationUrlRef"),
            "{}",
            diagnostic.message
        );
    }
}

#[cfg(test)]
#[test]
fn cutoff_retention_reports_distinguish_preview_from_apply() {
    for (applied, count) in [(false, 0), (false, 3), (true, 0), (true, 3)] {
        let command = "idempotency-retention erase-expired";
        for format in [OutputFormat::Human, OutputFormat::Json] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let exit = write_retention_success(
                command,
                "Retention report.",
                applied,
                count,
                format,
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(exit, ExitCode::SUCCESS);
            if format.is_json() {
                let report: Value = serde_json::from_slice(&stdout).unwrap();
                assert_eq!(report["command"], command);
                assert_eq!(report["applied"], applied);
                assert_eq!(report["erased"], count);
                assert!(stderr.is_empty());
            } else {
                let text = String::from_utf8(stdout).unwrap();
                let label = if applied { "erased" } else { "would erase" };
                assert!(text.contains(label));
                assert!(text.contains(&count.to_string()));
                if applied {
                    assert!(stderr.is_empty());
                } else {
                    assert_eq!(
                        stderr,
                        b"Preview only. Nothing was erased. Pass --apply to erase.\n"
                    );
                }
            }
        }
    }
}

/// A migration lock held when an operator maintenance transaction takes it
/// has its own `in_progress` code for each command, with the wait-and-retry
/// action, and is never reported as unavailable storage.
#[cfg(test)]
#[test]
fn operator_maintenance_reports_a_held_migration_lock_as_in_progress() {
    use registry_breg::import_authority::ImportAuthorityError;
    use registry_breg::instance_claim::InstanceClaimError;
    use registry_breg::mutation::MutationError;

    for (report, command, code) in [
        (
            evidence_retention_failure(MutationError::MigrationLockHeld),
            "evidence-retention erase-expired",
            "evidence-retention.in-progress",
        ),
        (
            idempotency_retention_failure(MutationError::MigrationLockHeld),
            "idempotency-retention erase-expired",
            "idempotency-retention.in-progress",
        ),
        (
            proposal_retention_failure(
                "proposal-retention erase",
                ProposalRetentionCliError::MigrationLockHeld,
            ),
            "proposal-retention erase",
            "proposal-retention.in-progress",
        ),
        (
            import_authority_failure(
                "import-authority open",
                ImportAuthorityCliError::Authority(ImportAuthorityError::MigrationLockHeld),
            ),
            "import-authority open",
            "import-authority.in-progress",
        ),
        (
            instance_claim_failure(
                "instance-claim adopt",
                InstanceClaimCliError::Claim(InstanceClaimError::MigrationLockHeld),
            ),
            "instance-claim adopt",
            "instance-claim.in-progress",
        ),
    ] {
        assert_eq!(report.command, command);
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, code);
        assert_eq!(diagnostic.path, "database");
        assert_eq!(diagnostic.artifact, DiagnosticArtifact::DatabaseMigration);
        assert_eq!(
            diagnostic.suggested_action,
            SuggestedAction::RetryAfterMigrationLockReleases,
            "{code}"
        );
        assert!(
            diagnostic
                .message
                .contains("another session held the exclusive migration lock"),
            "{code}: {}",
            diagnostic.message
        );
        for fragment in ["unavailable", "migrationUrlRef"] {
            assert!(
                !diagnostic.message.contains(fragment),
                "{code} {fragment}: {}",
                diagnostic.message
            );
        }
        if code == "proposal-retention.in-progress" {
            assert!(
                !diagnostic.message.contains("dry-run"),
                "proposal-retention.in-progress omits retired dry-run verb"
            );
            assert!(
                diagnostic.message.contains("proposal-retention erase"),
                "proposal-retention.in-progress names proposal-retention erase"
            );
            assert!(
                diagnostic.message.to_ascii_lowercase().contains("preview"),
                "proposal-retention.in-progress describes preview recovery"
            );
        }
    }
    let unavailable = evidence_retention_failure(MutationError::Unavailable);
    assert_eq!(
        unavailable.diagnostics[0].code,
        "evidence-retention.unavailable"
    );
    let unavailable = idempotency_retention_failure(MutationError::Unavailable);
    assert_eq!(
        unavailable.diagnostics[0].code,
        "idempotency-retention.unavailable"
    );
}

/// A migration lock held when a history maintenance transaction takes it has
/// its own `in_progress` code for each command, with the wait-and-retry
/// action, and is never reported as unavailable storage.
#[cfg(test)]
#[test]
fn history_maintenance_reports_a_held_migration_lock_as_in_progress() {
    use registry_breg::field_encryption_backfill::FieldEncryptionHistoryErasureError;
    use registry_breg::history_erasure::HistoryErasureError;
    use registry_breg::history_rebaseline::HistoryRebaselineError;

    for (report, command, code) in [
        (
            history_erasure_lifecycle_failure(HistoryErasureLifecycleError::Erasure(
                HistoryErasureError::MigrationLockHeld,
            )),
            "history erase",
            "history.erase.in-progress",
        ),
        (
            history_rebaseline_lifecycle_failure(HistoryRebaselineLifecycleError::Rebaseline(
                HistoryRebaselineError::MigrationLockHeld,
            )),
            "history rebaseline",
            "history.rebaseline.in-progress",
        ),
        (
            field_encryption_erase_history_failure(
                FieldEncryptionEraseHistoryLifecycleError::Erase(
                    FieldEncryptionHistoryErasureError::MigrationLockHeld,
                ),
            ),
            "field-encryption erase-history",
            "field-encryption.erase-history.in-progress",
        ),
        (
            field_encryption_erase_history_failure(
                FieldEncryptionEraseHistoryLifecycleError::Erase(
                    FieldEncryptionHistoryErasureError::Erasure(
                        HistoryErasureError::MigrationLockHeld,
                    ),
                ),
            ),
            "field-encryption erase-history",
            "field-encryption.erase-history.in-progress",
        ),
        (
            field_encryption_erase_history_failure(
                FieldEncryptionEraseHistoryLifecycleError::Erase(
                    FieldEncryptionHistoryErasureError::Rebaseline(
                        HistoryRebaselineError::MigrationLockHeld,
                    ),
                ),
            ),
            "field-encryption erase-history",
            "field-encryption.erase-history.in-progress",
        ),
    ] {
        assert_eq!(report.command, command);
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, code);
        assert_eq!(diagnostic.path, "database");
        assert_eq!(diagnostic.artifact, DiagnosticArtifact::DatabaseMigration);
        assert_eq!(
            diagnostic.suggested_action,
            SuggestedAction::RetryAfterMigrationLockReleases,
            "{code}"
        );
        assert!(
            diagnostic
                .message
                .contains("another session held the exclusive migration lock"),
            "{code}: {}",
            diagnostic.message
        );
        for fragment in ["unavailable", "migrationUrlRef"] {
            assert!(
                !diagnostic.message.contains(fragment),
                "{code} {fragment}: {}",
                diagnostic.message
            );
        }
    }
}

#[cfg(test)]
#[test]
fn apply_reports_actionable_field_encryption_provider_failures() {
    let report = apply_lifecycle_failure(ApplyLifecycleError::FieldEncryptionConfiguration);
    let diagnostic = &report.diagnostics[0];
    assert_eq!(
        diagnostic.code,
        "apply.field-encryption.configuration-refused"
    );
    assert_eq!(diagnostic.path, "fieldEncryption.provider");
    assert_eq!(
        diagnostic.artifact,
        DiagnosticArtifact::RuntimeConfiguration
    );
    assert_eq!(
        diagnostic.suggested_action,
        SuggestedAction::CorrectRuntimeConfiguration
    );
    assert!(diagnostic.message.contains("provider is required"));
}

#[cfg(test)]
#[test]
fn native_pattern_schema_test_diagnostic_identifies_only_the_authored_field() {
    let report = test_lifecycle_failure(TestLifecycleError::FieldPatternSyntax {
        entity_id: "person".to_owned(),
        field_id: "identifier".to_owned(),
    });
    assert_eq!(report.diagnostics.len(), 1);
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "breg.field.pattern-syntax-invalid");
    assert_eq!(
        diagnostic.path,
        "recordTypes[person].fields[identifier].pattern"
    );
    assert_eq!(diagnostic.artifact, DiagnosticArtifact::SchemaTestCandidate);
    assert_eq!(
        diagnostic.suggested_action,
        SuggestedAction::CorrectSchemaTestCandidate
    );
    assert!(!diagnostic.message.contains("registry_data"));
    assert!(diagnostic.message.contains("PostgreSQL ARE syntax"));
}

#[cfg(test)]
#[test]
fn candidate_package_refusal_keeps_the_safe_cause_in_the_existing_diagnostic() {
    for error in [
        PackageError::Bounds,
        PackageError::Derivation,
        PackageError::Binding,
    ] {
        let cause = format!("{error:?}");
        let description = error.to_string();
        let report = candidate_package_error("test", error);
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, "test.candidate.refused");
        assert!(diagnostic.message.contains("prepare"));
        assert!(diagnostic.message.contains(&cause));
        assert!(diagnostic.message.contains(&description));
        let serialized = serde_json::to_value(&report).unwrap();
        assert_eq!(serialized["diagnostics"][0]["message"], diagnostic.message);
    }
}

#[cfg(test)]
#[test]
fn review_fingerprint_mismatch_names_the_declared_and_the_measured_fingerprint() {
    let declared = format!("sha256:{}", "a".repeat(64));
    let measured = format!("sha256:{}", "b".repeat(64));
    let report = test_lifecycle_failure(TestLifecycleError::ReviewFingerprint {
        declared: declared.clone(),
        measured: measured.clone(),
    });
    assert_eq!(report.diagnostics.len(), 1);
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "migration.review.fingerprint-mismatch");
    assert_eq!(diagnostic.path, "reviewedMigrations");
    assert_eq!(diagnostic.artifact, DiagnosticArtifact::DatabaseMigration);
    assert_eq!(
        diagnostic.suggested_action,
        SuggestedAction::CorrectPackageBuild
    );
    assert!(diagnostic.message.contains(&declared));
    assert!(diagnostic.message.contains(&measured));
    assert!(diagnostic.message.contains("--fingerprint-only"));
}

#[cfg(test)]
#[test]
fn help_requested_matches_bare_help_only_in_the_subcommand_position() {
    fn args(tokens: &[&str]) -> Vec<OsString> {
        std::iter::once("bregctl")
            .chain(tokens.iter().copied())
            .map(OsString::from)
            .collect()
    }

    for tokens in [
        &["help"][..],
        &["help", "--format", "json"][..],
        &["--format", "json", "help"][..],
        &["--format", "json", "--help"][..],
        &["--format", "json", "-h"][..],
        &["--format", "json", "project", "--help"][..],
    ] {
        assert!(
            help_requested(&args(tokens)),
            "{tokens:?} must be recognized as a help request"
        );
    }

    for tokens in [
        &["--format", "json", "explain", "access", "help"][..],
        &["--format", "json", "doctor", "--runtime-config", "help"][..],
        &["explain", "access", "help"][..],
    ] {
        assert!(
            !help_requested(&args(tokens)),
            "{tokens:?} carries `help` as a value, not the subcommand"
        );
    }
}

#[cfg(all(test, unix))]
mod field_encryption_keygen_tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use std::os::unix::fs::PermissionsExt as _;

    fn keygen_arguments(output: &Path) -> Vec<OsString> {
        vec![
            OsString::from("bregctl"),
            OsString::from("field-encryption"),
            OsString::from("keygen"),
            OsString::from("--output"),
            output.to_owned().into_os_string(),
        ]
    }

    /// The rendering a pipe or captured transcript receives, ANSI-stripped the
    /// way `main_entry` strips it for anything that is not a terminal.
    fn plain(rendered: &[u8]) -> String {
        let rendered = String::from_utf8(rendered.to_vec()).expect("output is UTF-8");
        anstream::adapter::strip_str(&rendered).to_string()
    }

    #[test]
    fn keygen_writes_an_owner_only_base64_key_it_never_prints() {
        let directory = tempfile::tempdir().expect("test directory creates");
        let output = directory.path().join("secrets").join("breg-field-dek");

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(keygen_arguments(&output), &mut stdout, &mut stderr),
            ExitCode::SUCCESS
        );
        assert!(stderr.is_empty());
        let rendered = plain(&stdout);
        assert!(
            rendered.contains("Wrote one base64 field data key."),
            "{rendered}"
        );

        let metadata = fs::metadata(&output).expect("the data key file exists");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let parent =
            fs::metadata(directory.path().join("secrets")).expect("the created parent exists");
        assert_eq!(parent.permissions().mode() & 0o777, 0o700);

        let contents = fs::read_to_string(&output).expect("the data key file reads");
        let decoded = STANDARD
            .decode(contents.trim_ascii())
            .expect("the data key file is base64");
        assert_eq!(
            decoded.len(),
            32,
            "the data key decodes to exactly 32 bytes"
        );
        assert!(
            !rendered.contains(contents.trim_ascii()),
            "the data key never reaches standard output"
        );
    }

    #[test]
    fn keygen_refuses_an_existing_output_without_touching_it() {
        let directory = tempfile::tempdir().expect("test directory creates");
        let output = directory.path().join("breg-field-dek");
        const EXISTING: &str = "existing-key-material-canary";
        fs::write(&output, EXISTING).expect("the existing output writes");

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(keygen_arguments(&output), &mut stdout, &mut stderr),
            ExitCode::from(DOMAIN_REFUSAL_EXIT)
        );
        let rendered = plain(&stderr);
        assert!(
            rendered.contains("field-encryption.keygen.output-exists"),
            "{rendered}"
        );
        assert!(
            !rendered.contains(EXISTING),
            "the refusal never echoes the existing file's contents"
        );
        assert_eq!(
            fs::read_to_string(&output).expect("the existing file reads"),
            EXISTING,
            "an existing data key file is never overwritten"
        );
    }

    #[test]
    fn keygen_names_its_destination_only_with_output() {
        assert!(Cli::try_parse_from(keygen_arguments(Path::new("/dek"))).is_ok());
        assert!(
            Cli::try_parse_from(["bregctl", "field-encryption", "keygen", "--out", "/dek"])
                .is_err()
        );
    }

    #[test]
    fn keygen_refuses_a_relative_output_path() {
        let directory = tempfile::tempdir().expect("test directory creates");
        let relative = Path::new("breg-field-dek");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            run_from(keygen_arguments(relative), &mut stdout, &mut stderr),
            ExitCode::from(DOMAIN_REFUSAL_EXIT)
        );
        assert!(plain(&stderr).contains("field-encryption.keygen.path-invalid"));
        assert!(
            !directory.path().join("breg-field-dek").exists(),
            "a refused relative path writes nothing"
        );
    }

    #[test]
    fn keygen_reports_the_machine_shape_without_the_key() {
        let directory = tempfile::tempdir().expect("test directory creates");
        let output = directory.path().join("machine-dek");

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut arguments = keygen_arguments(&output);
        arguments.insert(1, OsString::from("--format"));
        arguments.insert(2, OsString::from("json"));
        assert_eq!(
            run_from(arguments, &mut stdout, &mut stderr),
            ExitCode::SUCCESS
        );
        assert!(stderr.is_empty());
        let rendered = String::from_utf8(stdout.clone()).expect("json is UTF-8");
        let value: Value = serde_json::from_str(rendered.trim_end()).expect("report is JSON");
        assert_eq!(value["ok"], json!(true));
        assert_eq!(value["command"], json!("field-encryption keygen"));
        assert_eq!(value["output"], json!(output.display().to_string()));

        let contents = fs::read_to_string(&output).expect("the data key file reads");
        assert!(
            !rendered.contains(contents.trim_ascii()),
            "the data key never reaches the machine report"
        );
    }
}

#[cfg(test)]
mod field_encryption_lifecycle_cli_tests {
    use super::*;

    #[test]
    fn field_encryption_preflight_takes_only_the_runtime_config_and_package() {
        let parsed = Cli::try_parse_from([
            "bregctl",
            "field-encryption",
            "preflight",
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--package",
            "/tmp/successor-package",
        ])
        .expect("field-encryption preflight parses");
        let Command::FieldEncryption(args) = parsed.command else {
            panic!("field-encryption command parsed");
        };
        let FieldEncryptionCommand::Preflight(args) = args.command else {
            panic!("field-encryption preflight command parsed");
        };
        assert_eq!(args.runtime_config, PathBuf::from("/tmp/runtime.yaml"));
        assert_eq!(args.package, PathBuf::from("/tmp/successor-package"));
        // The preflight names no records: its scope is the plan itself, and a
        // request file belongs to the erase-history command alone.
        assert!(Cli::try_parse_from([
            "bregctl",
            "field-encryption",
            "preflight",
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--package",
            "/tmp/successor-package",
            "--request-file",
            "/tmp/request.json",
        ])
        .is_err());
    }

    #[test]
    fn field_encryption_erase_history_requires_request_file_not_inline_targets() {
        let parsed = Cli::try_parse_from([
            "bregctl",
            "field-encryption",
            "erase-history",
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--request-file",
            "/tmp/request.json",
        ])
        .expect("field-encryption erase-history parses");
        let Command::FieldEncryption(args) = parsed.command else {
            panic!("field-encryption command parsed");
        };
        let FieldEncryptionCommand::EraseHistory(args) = args.command else {
            panic!("field-encryption erase-history command parsed");
        };
        assert_eq!(args.runtime_config, PathBuf::from("/tmp/runtime.yaml"));
        assert_eq!(args.request_file, PathBuf::from("/tmp/request.json"));
        assert!(Cli::try_parse_from([
            "bregctl",
            "field-encryption",
            "erase-history",
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--record-id",
            "018feaa0-68f9-4a45-b9e3-58436df07af7",
        ])
        .is_err());
    }

    fn sample_preflight_report() -> FieldEncryptionPreflightSuccessReport {
        FieldEncryptionPreflightSuccessReport {
            ok: true,
            command: "field-encryption preflight",
            outcome: FieldEncryptionPreflightLifecycleOutcome {
                package_digest: "pkg-1".to_owned(),
                report: registry_breg::field_encryption_backfill::FieldEncryptionBackfillPreflightReport {
                    steps: vec![
                        registry_breg::field_encryption_backfill::FieldEncryptionBackfillStepPreflight {
                            entity_id: "membership".to_owned(),
                            history_choice:
                                registry_breg::migration_plan::ReviewedFieldEncryptionHistory::EraseAndRebaseline,
                            fields: vec![
                                registry_breg::field_encryption_backfill::FieldEncryptionBackfillFieldPreflight {
                                    field_id: "secret".to_owned(),
                                    api_name: "secret".to_owned(),
                                    unique_blind_index: true,
                                    plaintext_row_count: 3,
                                    journal_row_count: 5,
                                    proposal_target_row_count: 2,
                                    proposal_submission_row_count: 1,
                                    idempotency_row_count: 1,
                                    outbox_row_count: 1,
                                    duplicate_record_ids: vec![
                                        "018feaa0-68f9-4a45-b9e3-58436df07af7".to_owned(),
                                    ],
                                },
                            ],
                        },
                    ],
                    reindex_steps: vec![
                        registry_breg::field_encryption_backfill::BlindIndexReindexStepPreflight {
                            entity_id: "membership".to_owned(),
                            step_id: "reindex-alias-lookup".to_owned(),
                            maximum_total_rows: 10,
                            row_count: 4,
                            fields: vec![
                                registry_breg::field_encryption_backfill::BlindIndexReindexFieldPreflight {
                                    field_id: "alias".to_owned(),
                                    unique_blind_index: true,
                                    duplicate_record_ids: Vec::new(),
                                },
                            ],
                        },
                    ],
                },
            },
        }
    }

    #[test]
    fn field_encryption_preflight_report_carries_counts_and_record_names_only() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            write_field_encryption_preflight_success(
                &sample_preflight_report(),
                OutputFormat::Json,
                &mut stdout,
                &mut stderr,
            ),
            ExitCode::SUCCESS
        );
        let rendered = String::from_utf8(stdout).expect("json is UTF-8");
        assert!(rendered.contains("\"command\": \"field-encryption preflight\""));
        assert!(rendered.contains("\"historyChoice\": \"erase-and-rebaseline\""));
        assert!(rendered.contains("\"plaintextRowCount\": 3"));
        assert!(rendered.contains("\"duplicateRecordIds\": ["));
        assert!(rendered.contains("\"reindexSteps\": ["));
        assert!(rendered.contains("\"rowCount\": 4"));
        assert!(rendered.contains("\"maximumTotalRows\": 10"));
        // Record identifiers are authored identifiers and are named by design;
        // neither the human nor machine rendering carries anything else.
        assert!(rendered.contains("018feaa0-68f9-4a45-b9e3-58436df07af7"));
        assert!(!rendered.to_lowercase().contains("operator"));
        assert!(!rendered.to_lowercase().contains("reason"));

        let mut plain_stdout = Vec::new();
        let mut plain_stderr = Vec::new();
        assert_eq!(
            write_field_encryption_preflight_success(
                &sample_preflight_report(),
                OutputFormat::Human,
                &mut plain_stdout,
                &mut plain_stderr,
            ),
            ExitCode::SUCCESS
        );
        let rendered = String::from_utf8(plain_stdout).expect("plain output is UTF-8");
        assert!(rendered.contains("erase-and-rebaseline"));
        assert!(rendered.contains("3 plaintext"));
        assert!(rendered.contains("4 rows to re-index"));
        assert!(rendered.contains("4 rows, at most 10 reviewed"));
    }

    #[test]
    fn field_encryption_erase_history_report_is_value_free() {
        let report = FieldEncryptionEraseHistorySuccessReport {
            ok: true,
            command: "field-encryption erase-history",
            outcome: FieldEncryptionEraseHistoryLifecycleOutcome {
                package_digest: "pkg-1".to_owned(),
                outcome:
                    registry_breg::field_encryption_backfill::FieldEncryptionHistoryErasureOutcome {
                        erased_record_count: 2,
                        erased_revision_count: 4,
                        erased_commit_member_count: 2,
                        scrubbed_change_context_count: 1,
                        scrubbed_outbox_payload_count: 1,
                        scrubbed_cached_response_count: 1,
                        scrubbed_proposal_target_count: 2,
                        scrubbed_proposal_submission_count: 1,
                        removed_descriptor_count: 0,
                        rebaseline: registry_breg::history_rebaseline::HistoryRebaselineOutcome {
                            baseline_position: 3,
                            verified_entity_count: 1,
                            verified_record_count: 2,
                            previous_coverage_baseline_position: 0,
                            previous_unavailable_after_position: Some(1),
                        },
                    },
            },
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(
            write_field_encryption_erase_history_success(
                &report,
                OutputFormat::Json,
                &mut stdout,
                &mut stderr,
            ),
            ExitCode::SUCCESS
        );
        let rendered = String::from_utf8(stdout).expect("json is UTF-8");
        assert!(rendered.contains("\"command\": \"field-encryption erase-history\""));
        assert!(rendered.contains("\"scrubbedProposalTargetCount\": 2"));
        assert!(rendered.contains("\"baselinePosition\": 3"));
        assert!(!rendered.to_lowercase().contains("operator"));
        assert!(!rendered.to_lowercase().contains("reason"));
    }
}

#[cfg(test)]
#[test]
fn webhook_drain_requires_bounded_attempts_and_time_before_io() {
    for (flag, value) in [
        ("--max-attempts", "0"),
        ("--max-attempts", "1001"),
        ("--timeout-seconds", "0"),
        ("--timeout-seconds", "301"),
    ] {
        assert!(Cli::try_parse_from([
            "bregctl",
            "hook",
            "drain",
            "--runtime-config",
            "/runtime.yaml",
            flag,
            value
        ])
        .is_err());
    }
    let parsed = Cli::try_parse_from([
        "bregctl",
        "hook",
        "drain",
        "--runtime-config",
        "/runtime.yaml",
        "--max-attempts",
        "2",
        "--timeout-seconds",
        "1",
    ])
    .unwrap();
    let Command::Hook(HookArgs {
        command: HookCommand::Drain(args),
    }) = parsed.command
    else {
        panic!("drain command")
    };
    assert_eq!(args.max_attempts, 2);
    assert_eq!(args.timeout_seconds, 1);
}

#[cfg(test)]
#[test]
fn plan_and_apply_name_the_actions_whose_blocked_events_need_a_destination() {
    for command in ["plan", "apply"] {
        let report = lifecycle_failure(
            command,
            ApplyLifecycleError::Apply(
                registry_breg::migration::MigrationError::BlockedProposalEventDestinationUnavailable(
                    vec!["correct-name".to_owned()],
                ),
            ),
        );
        let diagnostic = &report.diagnostics[0];
        assert_eq!(
            diagnostic.code,
            "apply.proposals.event-destination-required"
        );
        assert_eq!(diagnostic.path, "destinations.hooks");
        assert!(diagnostic.message.contains("`correct-name`"));
        assert!(diagnostic.message.contains("Nothing was changed"));
        assert!(diagnostic
            .message
            .contains("under destinations.hooks in the runtime configuration"));
    }
}

#[cfg(test)]
#[test]
fn plan_and_apply_name_each_action_whose_open_proposals_would_be_stranded() {
    use registry_breg::proposal_retention::{ProposalRecoveryGap, UnrecoverableProposals};
    let stranded = vec![
        UnrecoverableProposals {
            action_id: "correct-name".to_owned(),
            open: 3,
            gap: ProposalRecoveryGap::NoRecoveryGrant,
        },
        UnrecoverableProposals {
            action_id: "retired-request".to_owned(),
            open: 1,
            gap: ProposalRecoveryGap::ActionRemoved,
        },
        UnrecoverableProposals {
            action_id: "move-site".to_owned(),
            open: 2,
            gap: ProposalRecoveryGap::RecordTypeNotGranted {
                record_type: "parcel".to_owned(),
                profiles: vec!["clerk".to_owned()],
                can_resubmit: true,
            },
        },
        UnrecoverableProposals {
            action_id: "close-site".to_owned(),
            open: 1,
            gap: ProposalRecoveryGap::RecordTypeNotGranted {
                record_type: "parcel".to_owned(),
                profiles: vec!["clerk".to_owned()],
                can_resubmit: false,
            },
        },
        UnrecoverableProposals {
            action_id: "drop-site".to_owned(),
            open: 4,
            gap: ProposalRecoveryGap::RecordTypeRemoved {
                record_type: "parcel".to_owned(),
                can_resubmit: true,
            },
        },
        UnrecoverableProposals {
            action_id: "drop-site".to_owned(),
            open: 5,
            gap: ProposalRecoveryGap::DraftRecordTypeRemoved {
                record_type: "parcel".to_owned(),
            },
        },
    ];
    for command in ["plan", "apply"] {
        let report = lifecycle_failure(
            command,
            ApplyLifecycleError::Apply(
                registry_breg::migration::MigrationError::ActiveProposalRecoveryUnavailable(
                    stranded.clone(),
                ),
            ),
        );
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, "apply.proposals.recovery-required");
        assert!(diagnostic
            .message
            .contains("`correct-name` has 3 open Proposals: activation leaves them blocked, and no access profile holds Get on the Action, or none holds Cancel with Get or List"));
        assert!(diagnostic
            .message
            .contains("grant a profile Get, and a profile Cancel with Get or List (one profile may hold both), or, if none is blocked yet, leave the Action's definition unchanged"));
        assert!(diagnostic
            .message
            .contains("`retired-request` has 1 open Proposal: the candidate removes the Action"));
        for expected in [
            "`move-site` has 2 open Proposals: activation leaves them blocked, and they reference Record type `parcel`, which the Proposal grant of `clerk` does not name",
            "keep `parcel` in that grant's targets until they are closed, or state `openWork: resubmit` for the Action and end them with `bregctl review-recovery cancel-proposal`",
            "keep `parcel` in that grant's targets until they are closed, or end the blocked ones with `bregctl review-recovery cancel-proposal`",
            "`drop-site` has 4 open Proposals: the candidate removes Record type `parcel`",
            "`drop-site` has 5 open Proposals: the candidate removes Record type `parcel`, which these drafts reference; keep the Record type until those drafts are cancelled: by their requesters, or by the operator with `bregctl review-recovery cancel-proposal` once the Action has no Start grant",
        ] {
            assert!(diagnostic.message.contains(expected), "{}", diagnostic.message);
        }
        assert!(diagnostic.message.contains("no pinned target"));
        assert!(diagnostic
            .message
            .contains("bregctl proposal-retention list"));
        assert!(!diagnostic.message.contains("restore"));
    }
}

#[test]
fn plan_and_apply_report_retained_local_hooks_without_reconciliation() {
    let retained = registry_breg::postgres::RetainedLocalHookDeliveries {
        retained_deliveries: 100,
        compiled_delivery_ids: vec!["record.case.created".to_owned()],
        truncated: true,
    };
    for command in ["plan", "apply"] {
        let report = lifecycle_failure(
            command,
            ApplyLifecycleError::Apply(
                registry_breg::migration::MigrationError::RetainedLocalHooks(retained.clone()),
            ),
        );
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, "apply.hooks.local-retained");
        assert_eq!(
            diagnostic.suggested_action,
            SuggestedAction::DrainLocalHooks
        );
        assert!(diagnostic.message.contains("at least 100"));
        assert!(diagnostic.message.contains("record.case.created"));
        assert!(diagnostic.message.contains("no pinned target"));
        assert!(!diagnostic.message.contains("reconcil"));
    }
}

#[cfg(test)]
#[test]
fn plan_and_apply_name_the_destination_retained_deliveries_wait_for() {
    for command in ["plan", "apply"] {
        let report = lifecycle_failure(
            command,
            ApplyLifecycleError::Apply(
                registry_breg::migration::MigrationError::RetainedHookBindings(
                    registry_breg::postgres::RetainedHookDestinations {
                        retained_deliveries: 3,
                        logical_destination_ids: vec!["case-operations".to_owned()],
                    },
                ),
            ),
        );
        let diagnostic = &report.diagnostics[0];
        assert_eq!(diagnostic.code, "apply.hooks.retained-bindings");
        assert_eq!(diagnostic.path, "destinations.hooks");
        assert_eq!(
            diagnostic.suggested_action,
            SuggestedAction::CorrectRuntimeConfiguration
        );
        for detail in [
            "3 retained hook deliveries",
            "case-operations",
            "no pinned target",
            "bregctl hook replay",
            "bregctl hook discard",
        ] {
            assert!(diagnostic.message.contains(detail), "missing {detail}");
        }
    }
}

#[cfg(test)]
#[test]
fn retained_hook_refusal_reports_incomplete_terminal_audit_without_activation() {
    let report = lifecycle_failure(
        "apply",
        ApplyLifecycleError::Apply(
            registry_breg::migration::MigrationError::ActivationRefusalAuditIncomplete,
        ),
    );
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.code, "apply.audit.refusal-incomplete");
    assert_eq!(
        diagnostic.suggested_action,
        SuggestedAction::CorrectRuntimeConfiguration
    );
    assert!(diagnostic.message.contains("request entry was accepted"));
    assert!(diagnostic
        .message
        .contains("refusal response could not be recorded"));
    assert!(diagnostic
        .message
        .contains("registry remains ready with no pinned target"));
    assert!(!diagnostic.message.contains("the package was activated"));
    assert!(!diagnostic
        .message
        .contains("request entry, so the activation did not start"));
}

#[cfg(test)]
#[test]
fn unique_indexes_built_ahead_are_named_by_plan_doctor_and_a_failed_apply() {
    use registry_breg::migration::{IndexPreparationStatus, PlannedIndexPreparation};
    let planned = |name: &str, unique: bool| PlannedIndexPreparation {
        index_name: format!("registry_data.{name}"),
        table_name: "registry_data.item".to_owned(),
        estimated_rows: 3,
        status: IndexPreparationStatus::ToBuild,
        refuses_duplicates_before_activation: unique,
        reason: None,
    };
    let mut lines = report::Lines::new();
    push_prepared_indexes(&[planned("plain", false)], &mut lines);
    assert!(!lines.finish().contains("repeated values"));
    let mut lines = report::Lines::new();
    push_prepared_indexes(&[planned("one", true)], &mut lines);
    let text = lines
        .finish()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        text.contains("refuses repeated values from the build onwards"),
        "{text}"
    );

    let failure = registry_breg::postgres::PostgresFailure {
        sqlstate: Some("57014".to_owned()),
        ..Default::default()
    };
    let repair = r#"DROP INDEX CONCURRENTLY "registry_data"."one""#;
    assert!(
        !index_preparation_failure_message("registry_data.one", &failure, false)
            .contains("repeated values")
    );
    assert!(
        index_preparation_failure_message("registry_data.one", &failure, true).contains(repair)
    );

    let success = doctor::DoctorSuccess {
        checked: registry_breg::startup::CheckedStartup {
            recorded_posture: registry_platform_config::Posture::Production,
            postgres_advisories: Vec::new(),
            blocked_hook_deliveries: Vec::new(),
            role_mode: registry_breg::postgres::RoleMode::Split,
            unbound_review_authorities: Vec::new(),
            unavailable_external_projections: BTreeMap::new(),
            external_projections: Vec::new(),
            external_refresh_plans: Vec::new(),
            unactivated_unique_indexes: vec!["registry_data.one".to_owned()],
        },
        diagnostics: Vec::new(),
        external_refresh_timings: Vec::new(),
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = write_doctor_success(&success, OutputFormat::Json, &mut stdout, &mut stderr);
    assert_eq!(exit, ExitCode::SUCCESS);
    let report: Value = serde_json::from_slice(&stdout).unwrap();
    let advisory = &report["advisories"][0];
    assert_eq!(advisory["code"], "database.unique-index-not-active");
    assert!(advisory["message"].as_str().unwrap().contains(repair));
}

#[test]
fn plan_timer_preview_is_value_free_in_text_and_json() {
    use registry_breg::timer_activation_preview::{
        TimerActivationChange, TimerActivationPreviewDefinition, TimerBackfill,
        TimerCachedPredecessor, TimerCachedPredecessorBasis, TimerHistoricalRecords,
        TimerMigrationField, TimerPolicyRevisions, TimerRemovalFence, TimerSuccessorEvaluation,
    };

    let mut previews = vec![TimerActivationPreview {
        definition: TimerActivationPreviewDefinition {
            record_type: "contact".to_owned(),
            timer: "activate".to_owned(),
            change: TimerActivationChange::EffectInputMigration,
            predecessor_revisions: Some(TimerPolicyRevisions {
                definition: "sha256:predecessor-definition".to_owned(),
                action: "sha256:predecessor-action".to_owned(),
                system_grant: "sha256:predecessor-grant".to_owned(),
            }),
            successor_revisions: Some(TimerPolicyRevisions {
                definition: "sha256:successor-definition".to_owned(),
                action: "sha256:successor-action".to_owned(),
                system_grant: "sha256:successor-grant".to_owned(),
            }),
            successor_evaluation: TimerSuccessorEvaluation::UnknownUntilRefresh,
            historical_records: TimerHistoricalRecords::Unarmed,
            backfill: TimerBackfill::Unavailable,
            effect_shaping_migration_fields: vec![TimerMigrationField {
                record_type: "approval".to_owned(),
                field: "status".to_owned(),
            }],
            removal_fence: TimerRemovalFence::NotApplicable,
        },
        cached_predecessor: TimerCachedPredecessor {
            basis: TimerCachedPredecessorBasis::CurrentMarkerActiveBindingCache,
            observed_unfinished_count: 10_000,
            earliest_due_at: Some(
                chrono::DateTime::parse_from_rfc3339("2026-10-28T00:00:00Z")
                    .unwrap()
                    .to_utc(),
            ),
            has_stale_revisions: true,
            truncated: true,
        },
    }];
    previews.push(TimerActivationPreview {
        definition: TimerActivationPreviewDefinition {
            record_type: "contact".to_owned(),
            timer: "obsolete".to_owned(),
            change: TimerActivationChange::Removed,
            predecessor_revisions: Some(TimerPolicyRevisions {
                definition: "sha256:removed-definition".to_owned(),
                action: "sha256:removed-action".to_owned(),
                system_grant: "sha256:removed-grant".to_owned(),
            }),
            successor_revisions: None,
            successor_evaluation: TimerSuccessorEvaluation::RemovedNoExecutionFenced,
            historical_records: TimerHistoricalRecords::Unarmed,
            backfill: TimerBackfill::Unavailable,
            effect_shaping_migration_fields: Vec::new(),
            removal_fence: TimerRemovalFence::Retained,
        },
        cached_predecessor: TimerCachedPredecessor {
            basis: TimerCachedPredecessorBasis::CurrentMarkerActiveBindingCache,
            observed_unfinished_count: 0,
            earliest_due_at: None,
            has_stale_revisions: false,
            truncated: false,
        },
    });
    let mut lines = report::Lines::new();
    push_timer_activation_previews(&previews, &mut lines);
    let text = lines.finish();
    for expected in [
        "contact.activate (effect-input-migration)",
        "current-marker-active-binding-cache",
        "observed unfinished",
        "10000",
        "observed stale revisions",
        "cached count truncated",
        "unknown-until-refresh",
        "historical records",
        "unarmed",
        "backfill",
        "unavailable",
        "approval.status",
        "contact.obsolete (removed)",
        "removed-no-execution-fenced",
        "retained",
    ] {
        assert!(text.contains(expected), "missing {expected:?} from {text}");
    }
    for forbidden in ["UPDATE ", "preview-secret-value", "registry_internal"] {
        assert!(!text.contains(forbidden), "{text}");
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct PreviewReport<'a> {
        timer_previews: &'a [TimerActivationPreview],
    }
    let json = serde_json::to_value(PreviewReport {
        timer_previews: &previews,
    })
    .unwrap();
    assert_eq!(
        json.pointer("/timerPreviews/0/change"),
        Some(&Value::String("effect-input-migration".to_owned()))
    );
    assert_eq!(
        json.pointer("/timerPreviews/0/effectShapingMigrationFields/0/recordType"),
        Some(&Value::String("approval".to_owned()))
    );
    let serialized = json.to_string();
    for forbidden in ["UPDATE ", "preview-secret-value", "registry_internal"] {
        assert!(!serialized.contains(forbidden), "{serialized}");
    }
}

/// Each `bregctl external-projection` failure carries its own code, the one
/// other commands use for the same failure where one exists; none of them is
/// the doctor's unusable-binding warning.
#[cfg(test)]
#[test]
fn external_projection_failures_each_carry_one_code() {
    use registry_breg::external_projection_maintenance::ExternalProjectionMaintenanceError as Error;
    let cases = [
        (
            Error::RuntimeConfigPath,
            "external-projection.runtime-config.path-invalid",
            "runtimeConfig",
        ),
        (
            Error::PackageRefused(PackageError::Integrity),
            "external-projection.package.refused",
            "package",
        ),
        (
            Error::DatabaseConfiguration,
            "external-projection.database-configuration.refused",
            "database",
        ),
        (
            Error::DatabaseUnavailable,
            "external-projection.database.unavailable",
            "database",
        ),
        (
            Error::MigrationAuthority,
            "external-projection.migration-authority.refused",
            "database",
        ),
        (Error::NotReady, "external-projection.not-ready", "database"),
        (
            Error::AuditUnavailable,
            "external-projection.audit.unavailable",
            "audit",
        ),
        (
            Error::MigrationLockHeld,
            "external-projection.in-progress",
            "database",
        ),
        (
            Error::UnknownProjection("projection".to_owned()),
            "external-projection.unknown",
            "externalProjection",
        ),
        (
            Error::NotBound("projection".to_owned()),
            "external-projection.not-bound",
            "externalProjection",
        ),
    ];
    let mut codes = BTreeSet::new();
    for (error, code, path) in cases {
        let report = external_projection_failure("external-projection inspect", error);
        assert!(!report.ok);
        assert_eq!(report.command, "external-projection inspect");
        let [diagnostic] = report.diagnostics.as_slice() else {
            panic!("one diagnostic for {code}");
        };
        assert_eq!(diagnostic.code, code);
        assert_eq!(diagnostic.path, path, "{code}");
        assert!(codes.insert(code), "{code} names one failure");
    }
    assert!(!codes.contains("external-projection.unavailable"));

    let package = external_projection_failure(
        "external-projection purge",
        Error::PackageRefused(PackageError::Permissions),
    );
    assert_eq!(
        package.diagnostics[0].suggested_action,
        SuggestedAction::VerifyPackagePermissions
    );
    assert_eq!(
        package.diagnostics[0].artifact,
        DiagnosticArtifact::VerifiedPackage
    );
}

#[cfg(test)]
fn try_parse_external_projection(
    subcommand: &str,
    apply: bool,
) -> Result<ExternalProjectionCommand, clap::Error> {
    let mut arguments = vec![
        "bregctl",
        "external-projection",
        subcommand,
        "--runtime-config",
        "/tmp/runtime.yaml",
        "--projection",
        "holdings-indexed",
    ];
    if apply {
        arguments.push("--apply");
    }
    let parsed = Cli::try_parse_from(arguments)?;
    let Command::ExternalProjection(args) = parsed.command else {
        panic!("expected external-projection command");
    };
    Ok(args.command)
}

#[cfg(test)]
fn parse_external_projection(subcommand: &str, apply: bool) -> ExternalProjectionCommand {
    try_parse_external_projection(subcommand, apply).expect("external-projection command parses")
}

#[cfg(test)]
#[test]
fn external_projection_parser_and_dispatch_default_purge_to_preview_and_apply_to_purge() {
    for (subcommand, apply, runs_purge) in [
        ("inspect", false, false),
        ("purge", false, false),
        ("purge", true, true),
    ] {
        let parsed = parse_external_projection(subcommand, apply);
        assert_eq!(external_projection_runs_purge(&parsed), runs_purge);
    }
    let refused =
        try_parse_external_projection("inspect", true).expect_err("inspect refuses --apply");
    assert_eq!(refused.kind(), clap::error::ErrorKind::UnknownArgument);
}

#[cfg(test)]
#[test]
fn external_projection_success_formatting_covers_inspect_preview_unbound_and_apply() {
    const EPOCH: &str = "11111111-1111-1111-1111-111111111111";
    const PREVIEW_NOTICE: &str = "Preview only. Nothing was erased. Pass --apply to erase.";

    let make_scope = |bound: bool, active: bool, counts: Option<([u64; 2], [u64; 3])>| -> Value {
        let mut scope = json!({
            "projection": "holdings-indexed",
            "epoch": bound.then_some(EPOCH),
            "active": active,
            "bindingDigest": bound.then_some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            "grantDigest": bound.then_some("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            "cacheTtlSeconds": bound.then_some(60_u64),
            "packageDigest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "activationId": "22222222-2222-2222-2222-222222222222"
        });
        if let Some(([published, unavailable], [fresh, expired, invalidated])) = counts {
            let map = scope.as_object_mut().expect("scope is an object");
            map.insert(
                "refreshCounts".to_owned(),
                json!({
                    "allocated": 0,
                    "published": published,
                    "unavailable": unavailable,
                    "denied": 0,
                    "incomplete": 0,
                    "invalid-binding": 0,
                    "retention-refused": 0
                }),
            );
            map.insert(
                "snapshotCounts".to_owned(),
                json!({"fresh": fresh, "expired": expired, "invalidated": invalidated}),
            );
        }
        scope
    };
    let render = |command: &ExternalProjectionCommand,
                  scope: &Value,
                  format: OutputFormat|
     -> (ExitCode, String, String) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit =
            write_external_projection_success(command, scope, format, &mut stdout, &mut stderr);
        let stdout = String::from_utf8(stdout).expect("stdout is UTF-8");
        let stdout = if format.is_json() {
            stdout
        } else {
            anstream::adapter::strip_str(&stdout).to_string()
        };
        (
            exit,
            stdout,
            String::from_utf8(stderr).expect("stderr is UTF-8"),
        )
    };

    let bound_inspect = make_scope(true, true, Some(([4, 1], [3, 1, 2])));
    let unbound_inspect = make_scope(false, false, Some(([0, 0], [0, 0, 0])));
    let purged = make_scope(true, false, None);
    let default_posture = registry_cli_report::declared_from(None, None).expect("default posture");

    for (subcommand, apply, scope, posture, lead, epoch, counts, notice) in [
        (
            "inspect",
            false,
            &bound_inspect,
            None,
            "External projection scope.\n",
            EPOCH,
            Some(["3", "1", "2"]),
            None,
        ),
        (
            "purge",
            false,
            &bound_inspect,
            None,
            "External projection purge preview.\n",
            EPOCH,
            Some(["3", "1", "2"]),
            Some(PREVIEW_NOTICE),
        ),
        (
            "purge",
            false,
            &unbound_inspect,
            None,
            "External projection purge preview.\n",
            "none",
            Some(["0", "0", "0"]),
            Some(PREVIEW_NOTICE),
        ),
        (
            "purge",
            true,
            &purged,
            Some("production"),
            "Purged the external projection scope and its cached rows.\n",
            EPOCH,
            None,
            None,
        ),
    ] {
        let parsed = parse_external_projection(subcommand, apply);
        let json_format = if posture.is_some() {
            OutputFormat::JsonWithPosture(default_posture)
        } else {
            OutputFormat::Json
        };
        let (exit, stdout, stderr) = render(&parsed, scope, json_format);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(stderr.is_empty());
        let report: Value = serde_json::from_str(&stdout).expect("JSON report");
        assert_eq!(report["ok"], true);
        assert_eq!(
            report["command"],
            format!("external-projection {subcommand}")
        );
        assert_eq!(report["status"], "complete");
        match (subcommand == "purge").then_some(apply) {
            Some(expected) => assert_eq!(report["applied"], expected),
            None => assert!(report.get("applied").is_none()),
        }
        assert_eq!(report["scope"], *scope);
        if let Some(expected_posture) = posture {
            assert_eq!(report["posture"]["value"], expected_posture);
        }
        assert_eq!(report["diagnostics"], json!([]));

        let (exit, stdout, stderr) = render(&parsed, scope, OutputFormat::Human);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(stdout.starts_with(lead));
        assert!(stdout.contains("holdings-indexed"));
        assert!(stdout.contains(epoch));
        match counts {
            Some([fresh, expired, invalidated]) => {
                for (label, expected) in [
                    ("fresh snapshots", fresh),
                    ("expired snapshots", expired),
                    ("invalidated snapshots", invalidated),
                ] {
                    assert!(stdout
                        .lines()
                        .any(|line| line.contains(label) && line.trim_end().ends_with(expected)));
                }
            }
            None => assert!(!stdout.contains("fresh snapshots")),
        }
        match notice {
            Some(expected_notice) => {
                assert!(!stdout.contains("Purged"));
                assert!(!stdout.contains("Erased"));
                assert_eq!(stderr.lines().last(), Some(expected_notice));
            }
            None => assert!(stderr.is_empty()),
        }
    }
}

#[cfg(test)]
#[test]
fn external_projection_success_formatting_does_not_swallow_output_errors() {
    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }
    }

    let scope = json!({
        "projection": "holdings-indexed",
        "epoch": null,
        "active": false,
        "cacheTtlSeconds": null,
        "snapshotCounts": {"fresh": 0, "expired": 0, "invalidated": 0}
    });

    for (subcommand, apply) in [("inspect", false), ("purge", false), ("purge", true)] {
        let command = parse_external_projection(subcommand, apply);
        for format in [OutputFormat::Human, OutputFormat::Json] {
            let mut stderr = Vec::new();
            let exit = write_external_projection_success(
                &command,
                &scope,
                format,
                &mut FailingWriter,
                &mut stderr,
            );
            assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
            let stderr = String::from_utf8(stderr).expect("stderr is UTF-8");
            assert!(stderr.contains("output could not be written"));
            assert!(!stderr.contains("Preview only."));
        }
    }

    let preview = parse_external_projection("purge", false);
    let mut stdout = Vec::new();
    let exit = write_external_projection_success(
        &preview,
        &scope,
        OutputFormat::Human,
        &mut stdout,
        &mut FailingWriter,
    );
    assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
}

#[cfg(test)]
mod proposal_retention_report_tests {
    use super::*;

    const ACTION_ID: &str = "review-entry";
    const PROPOSAL_ID: &str = "00000000-0000-4000-8000-000000000001";
    const PREVIEW_NOTICE: &str =
        "Preview only. Nothing was erased. This erasure cannot be undone. Pass --apply to erase.";
    const ADVISORY_CODE: &str = "runtime.posture.advisory";
    const ADVISORY_MESSAGE: &str = "runtime posture advisory";

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }
    }

    fn sample_erasure() -> registry_breg::proposal_retention::ProposalDetailErasure {
        registry_breg::proposal_retention::ProposalDetailErasure {
            proposal_snapshots: 1,
            target_snapshots: 2,
            review_submission_requests: 3,
            review_accepted_bindings: 4,
            review_result_payloads: 5,
            application_reasons: 6,
            idempotency_results: 7,
            draft_inputs: 8,
            attachment_references: 9,
            review_asks: 10,
            review_answers: 11,
            review_answer_files: 12,
            messages: 13,
            form_entries: 14,
            review_answer_form_entries: 15,
        }
    }

    fn sample_diagnostics(include: bool) -> Vec<ToolDiagnostic> {
        if !include {
            return Vec::new();
        }
        vec![ToolDiagnostic {
            severity: DiagnosticSeverity::Finding,
            code: ADVISORY_CODE.to_owned(),
            artifact: DiagnosticArtifact::RuntimeConfiguration,
            path: "posture".to_owned(),
            message: ADVISORY_MESSAGE.to_owned(),
            suggested_action: SuggestedAction::RuntimeRecovery("review-posture".to_owned()),
            source: None,
            related: Vec::new(),
        }]
    }

    fn preview_report(
        proposal_state: &str,
        retention_mode: &'static str,
        pinned: bool,
        eligible_for_erasure: bool,
        with_diagnostic: bool,
    ) -> ProposalRetentionDryRunSuccessReport {
        ProposalRetentionDryRunSuccessReport {
            ok: true,
            command: "proposal-retention erase",
            applied: false,
            outcome: ProposalRetentionDryRunOutcome {
                dry_run: registry_breg::proposal_retention::ProposalRetentionDryRun {
                    action_id: ACTION_ID.to_owned(),
                    proposal_id: PROPOSAL_ID.to_owned(),
                    submission_version: 2,
                    proposal_state: proposal_state.to_owned(),
                    retention_mode,
                    pinned,
                    eligible_for_erasure,
                    detail_erased: false,
                    erasure: sample_erasure(),
                },
                diagnostics: sample_diagnostics(with_diagnostic),
            },
        }
    }

    fn apply_report(with_diagnostic: bool) -> ProposalRetentionEraseSuccessReport {
        ProposalRetentionEraseSuccessReport {
            ok: true,
            command: "proposal-retention erase",
            applied: true,
            outcome: ProposalRetentionEraseOutcome {
                erase: registry_breg::proposal_retention::ProposalRetentionErase {
                    action_id: ACTION_ID.to_owned(),
                    proposal_id: PROPOSAL_ID.to_owned(),
                    submission_version: 2,
                    proposal_state: "applied".to_owned(),
                    retention_mode: "operator-erase",
                    erasure: sample_erasure(),
                    pending_external_deletions: 3,
                    external_deletion_tombstones: 5,
                },
                diagnostics: sample_diagnostics(with_diagnostic),
            },
        }
    }

    fn render_report_output(
        format: OutputFormat,
        write: impl FnOnce(OutputFormat, &mut dyn Write, &mut dyn Write) -> ExitCode,
    ) -> (ExitCode, String, String) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = write(format, &mut stdout, &mut stderr);
        let stdout = String::from_utf8(stdout).expect("stdout is UTF-8");
        let stdout = if format.is_json() {
            stdout
        } else {
            anstream::adapter::strip_str(&stdout).to_string()
        };
        (
            exit,
            stdout,
            String::from_utf8(stderr).expect("stderr is UTF-8"),
        )
    }

    fn assert_common_json(
        write: impl FnOnce(OutputFormat, &mut dyn Write, &mut dyn Write) -> ExitCode,
        applied: bool,
        proposal_state: &str,
        retention_mode: &str,
        with_posture: bool,
        with_diagnostic: bool,
    ) -> Value {
        let format = if with_posture {
            OutputFormat::JsonWithPosture(
                registry_cli_report::declared_from(None, None).expect("default posture"),
            )
        } else {
            OutputFormat::Json
        };
        let (exit, stdout, stderr) = render_report_output(format, write);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(stderr.is_empty());
        let parsed: Value = serde_json::from_str(&stdout).expect("JSON report");
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["command"], "proposal-retention erase");
        assert_eq!(parsed["status"], "complete");
        assert_eq!(parsed["applied"], applied);
        assert_eq!(parsed["actionId"], ACTION_ID);
        assert_eq!(parsed["proposalId"], PROPOSAL_ID);
        assert_eq!(parsed["submissionVersion"], 2);
        assert_eq!(parsed["proposalState"], proposal_state);
        assert_eq!(parsed["retentionMode"], retention_mode);
        assert_eq!(
            parsed["erasure"],
            serde_json::to_value(sample_erasure()).expect("erasure value")
        );
        if with_posture {
            assert_eq!(parsed["posture"]["value"], "production");
        }
        assert_eq!(
            parsed["diagnostics"],
            serde_json::to_value(sample_diagnostics(with_diagnostic)).expect("diagnostics value")
        );
        parsed
    }

    fn assert_common_human(
        write: impl FnOnce(OutputFormat, &mut dyn Write, &mut dyn Write) -> ExitCode,
        expected_lead: &str,
        retention_mode: &str,
        with_diagnostic: bool,
        expected_notice: Option<&str>,
    ) -> String {
        let expected_erasure = serde_json::to_string(&sample_erasure()).expect("erasure JSON");
        let (exit, stdout, stderr) = render_report_output(OutputFormat::Human, write);
        assert_eq!(exit, ExitCode::SUCCESS);
        assert!(stdout.starts_with(expected_lead));
        assert!(stdout.contains(ACTION_ID));
        assert!(stdout.contains(PROPOSAL_ID));
        assert!(stdout.contains(retention_mode));
        assert!(stdout.contains(&expected_erasure));
        assert!(stdout
            .lines()
            .any(|line| line.contains("submission version") && line.trim_end().ends_with('2')));
        if with_diagnostic {
            assert!(stdout.contains(ADVISORY_CODE));
            assert!(stdout.contains(ADVISORY_MESSAGE));
        }
        match expected_notice {
            Some(notice) => {
                assert!(!stdout.contains("Erased the retained Proposal."));
                assert_eq!(stderr.lines().last(), Some(notice));
            }
            None => {
                assert!(!stdout.contains("Preview only."));
                assert!(stderr.is_empty());
            }
        }
        stdout
    }

    fn assert_stdout_write_failure(
        write: impl Fn(OutputFormat, &mut dyn Write, &mut dyn Write) -> ExitCode,
    ) {
        for format in [OutputFormat::Human, OutputFormat::Json] {
            let mut stderr = Vec::new();
            let exit = write(format, &mut FailingWriter, &mut stderr);
            assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
            let stderr = String::from_utf8(stderr).expect("stderr is UTF-8");
            assert!(stderr.contains("output could not be written"));
            assert!(!stderr.contains("Preview only."));
        }
    }

    #[test]
    fn proposal_retention_erase_report_formatting_covers_preview_and_apply() {
        for (proposal_state, retention_mode, pinned, eligible, with_posture, with_diagnostic) in [
            ("applied", "operator-erase", false, true, false, false),
            ("submitted", "operator-erase", true, false, false, false),
            ("applied", "retain", false, false, true, false),
            ("applied", "operator-erase", false, true, false, true),
        ] {
            let report = preview_report(
                proposal_state,
                retention_mode,
                pinned,
                eligible,
                with_diagnostic,
            );
            let parsed = assert_common_json(
                |format, out, err| {
                    write_proposal_retention_dry_run_success(&report, format, out, err)
                },
                false,
                proposal_state,
                retention_mode,
                with_posture,
                with_diagnostic,
            );
            assert_eq!(parsed["pinned"], pinned);
            assert_eq!(parsed["eligibleForErasure"], eligible);
            assert_eq!(parsed["detailErased"], false);
            assert!(parsed.get("pendingExternalDeletions").is_none());
            assert!(parsed.get("externalDeletionTombstones").is_none());

            let expected_lead = if eligible {
                "Previewed the erasure. The request is eligible for erasure. Nothing was erased.\n"
            } else {
                "Previewed the erasure. The request is not eligible for erasure. Nothing was erased.\n"
            };
            let stdout = assert_common_human(
                |format, out, err| {
                    write_proposal_retention_dry_run_success(&report, format, out, err)
                },
                expected_lead,
                retention_mode,
                with_diagnostic,
                Some(PREVIEW_NOTICE),
            );
            for (label, value) in [
                ("pinned", if pinned { "true" } else { "false" }),
                (
                    "eligible for erasure",
                    if eligible { "true" } else { "false" },
                ),
            ] {
                assert!(stdout
                    .lines()
                    .any(|line| line.contains(label) && line.trim_end().ends_with(value)));
            }
            for forbidden in [
                "pendingExternalDeletions",
                "externalDeletionTombstones",
                "pending external deletions",
                "external deletion tombstones",
            ] {
                assert!(!stdout.contains(forbidden));
            }
        }

        for (with_posture, with_diagnostic) in [(true, false), (false, true)] {
            let report = apply_report(with_diagnostic);
            let parsed = assert_common_json(
                |format, out, err| {
                    write_proposal_retention_erase_success(&report, format, out, err)
                },
                true,
                "applied",
                "operator-erase",
                with_posture,
                with_diagnostic,
            );
            assert_eq!(parsed["pendingExternalDeletions"], 3);
            assert_eq!(parsed["externalDeletionTombstones"], 5);
            assert!(parsed.get("pinned").is_none());
            assert!(parsed.get("eligibleForErasure").is_none());
            assert!(parsed.get("detailErased").is_none());

            let stdout = assert_common_human(
                |format, out, err| {
                    write_proposal_retention_erase_success(&report, format, out, err)
                },
                "Erased the retained Proposal.\n",
                "operator-erase",
                with_diagnostic,
                None,
            );
            for (label, value) in [
                ("pending external deletions", "3"),
                ("external deletion tombstones", "5"),
            ] {
                assert!(stdout
                    .lines()
                    .any(|line| line.contains(label) && line.trim_end().ends_with(value)));
            }
        }
    }

    #[test]
    fn proposal_retention_erase_report_formatting_does_not_swallow_output_errors() {
        let preview = preview_report("applied", "operator-erase", false, true, false);
        let apply = apply_report(false);

        assert_stdout_write_failure(|format, out, err| {
            write_proposal_retention_dry_run_success(&preview, format, out, err)
        });
        assert_stdout_write_failure(|format, out, err| {
            write_proposal_retention_erase_success(&apply, format, out, err)
        });

        let mut stdout = Vec::new();
        let exit = write_proposal_retention_dry_run_success(
            &preview,
            OutputFormat::Human,
            &mut stdout,
            &mut FailingWriter,
        );
        assert_eq!(exit, ExitCode::from(OPERATIONAL_FAILURE_EXIT));
    }

    #[test]
    fn proposal_retention_erase_failures_preserve_existing_diagnostics() {
        let cases = [
            (
                ProposalRetentionCliError::Operator,
                "proposal-retention.operation.refused",
                "proposalRetention",
                DiagnosticArtifact::ProposalRetentionOperation,
                SuggestedAction::VerifyProposalRetentionOperation,
            ),
            (
                ProposalRetentionCliError::ActiveDetailPinned,
                "proposal-retention.detail.pinned",
                "proposalRetention",
                DiagnosticArtifact::ProposalRetentionOperation,
                SuggestedAction::VerifyProposalRetentionOperation,
            ),
            (
                ProposalRetentionCliError::RetainMode,
                "proposal-retention.mode.retain",
                "proposalRetention",
                DiagnosticArtifact::ProposalRetentionOperation,
                SuggestedAction::VerifyProposalRetentionOperation,
            ),
            (
                ProposalRetentionCliError::ErasureUnaudited,
                "proposal-retention.erasure.unaudited",
                "proposalRetention",
                DiagnosticArtifact::ProposalRetentionOperation,
                SuggestedAction::VerifyProposalRetentionOperation,
            ),
            (
                ProposalRetentionCliError::AttachmentStorageBindingMismatch,
                "proposal-retention.attachment-storage.binding-mismatch",
                "proposalRetention",
                DiagnosticArtifact::ProposalRetentionOperation,
                SuggestedAction::VerifyProposalRetentionOperation,
            ),
            (
                ProposalRetentionCliError::MigrationLockHeld,
                "proposal-retention.in-progress",
                "database",
                DiagnosticArtifact::DatabaseMigration,
                SuggestedAction::RetryAfterMigrationLockReleases,
            ),
        ];
        let mut codes = BTreeSet::new();
        for (error, code, path, artifact, action) in cases {
            let report = proposal_retention_failure("proposal-retention erase", error);
            assert!(!report.ok);
            assert_eq!(report.command, "proposal-retention erase");
            let [diagnostic] = report.diagnostics.as_slice() else {
                panic!("expected one proposal-retention diagnostic");
            };
            assert_eq!(diagnostic.code, code);
            assert_eq!(diagnostic.path, path);
            assert_eq!(diagnostic.artifact, artifact);
            assert_eq!(diagnostic.suggested_action, action);
            assert!(codes.insert(code));
        }
    }
}

#[cfg(test)]
fn lookup_selector_note() -> Value {
    json!({
        "recordType": "entry",
        "profile": "reader",
        "selector": "by-code",
        "lookupIndex": 1,
        "valueOrigin": "request",
        "unreadableFields": ["code"],
        "source": {
            "file": "registry.yaml",
            "pointer": "/accessProfiles/reader/permissions/records/0/lookups/1"
        }
    })
}

#[cfg(test)]
#[test]
fn unreadable_lookup_selector_note_renders_with_and_without_source() {
    let mut note = lookup_selector_note();
    assert_eq!(
        format_unreadable_lookup_selector_note(&note).ok().as_deref(),
        Some("lookups[1] selector by-code (request) on record type entry profile reader: selector field code is not in readableFields (not returned in domainData; registry.yaml /accessProfiles/reader/permissions/records/0/lookups/1)")
    );
    note.as_object_mut().unwrap().remove("source");
    note["unreadableFields"] = json!(["code", "region"]);
    assert_eq!(
        format_unreadable_lookup_selector_note(&note).ok().as_deref(),
        Some("lookups[1] selector by-code (request) on record type entry profile reader: selector fields code, region are not in readableFields (not returned in domainData)")
    );
}

#[cfg(test)]
#[test]
fn incomplete_lookup_selector_note_returns_render_error() {
    let assert_refused = |note: &Value| {
        let failure = format_unreadable_lookup_selector_note(note).unwrap_err();
        assert_eq!(failure.diagnostics[0].code, "explain.render.failed");
    };
    for key in [
        "recordType",
        "profile",
        "selector",
        "lookupIndex",
        "valueOrigin",
        "unreadableFields",
    ] {
        let mut missing = lookup_selector_note();
        missing.as_object_mut().unwrap().remove(key);
        assert_refused(&missing);
    }
    for (key, value) in [
        ("selector", json!("")),
        ("lookupIndex", json!(-1)),
        ("unreadableFields", json!([])),
        ("unreadableFields", json!([""])),
        ("unreadableFields", json!([null])),
        ("source", json!({"file": "registry.yaml"})),
        ("source", json!({"file": "", "pointer": "/lookups"})),
        (
            "source",
            json!({"file": "registry.yaml", "pointer": "lookups"}),
        ),
    ] {
        let mut malformed = lookup_selector_note();
        malformed[key] = value;
        assert_refused(&malformed);
    }
}

#[cfg(test)]
#[test]
fn lookup_note_render_failure_precedes_output_and_is_distinct_from_write_failure() {
    let mut report = SuccessReport {
        ok: true,
        command: "explain",
        profile: ProfileArg::Authoring,
        revision: Some("revision".to_owned()),
        registry_revision: None,
        package_digest: None,
        findings: Vec::new(),
        artifacts: Vec::new(),
        explanation: None,
        next_steps: Vec::new(),
    };
    let mut stderr = Vec::new();
    for notes in [json!([lookup_selector_note(), {}]), json!({})] {
        report.explanation = Some(json!({
            "scopeMatching": "",
            "recordTypes": [{"profiles": [{"unreadableLookupSelectorFields": notes}]}]
        }));
        let mut stdout = Vec::new();
        assert_eq!(
            write_success(&report, OutputFormat::Human, &mut stdout, &mut stderr),
            ExitCode::from(DOMAIN_REFUSAL_EXIT)
        );
        assert!(stdout.is_empty());
        assert!(std::str::from_utf8(&stderr)
            .unwrap()
            .contains("explain.render.failed"));
        stderr.clear();
    }

    report.explanation = Some(json!({
        "mode": "offline-synthetic",
        "effectiveProfile": {"unreadableLookupSelectorFields": [lookup_selector_note()]}
    }));
    let mut closed: &mut [u8] = &mut [];
    assert_eq!(
        write_success(&report, OutputFormat::Human, &mut closed, &mut stderr),
        ExitCode::from(OPERATIONAL_FAILURE_EXIT)
    );
    assert_eq!(stderr, b"bregctl: output could not be written\n");
}

#[test]
fn open_proposals_are_reported_by_action() {
    let impacts = [
        OpenProposalImpact {
            action_id: "correct-name".to_owned(),
            carried: 3,
            blocked: 3,
            blocked_by_detail: [
                ("outside-ceiling".to_owned(), 1),
                ("shape-changed".to_owned(), 2),
            ]
            .into(),
            review_requests_unsettled: 1,
            dropped_recovery_targets: vec![registry_breg::open_work_report::DroppedTarget {
                profile_id: "clerk".to_owned(),
                record_type: "target".to_owned(),
                open: 4,
            }],
        },
        OpenProposalImpact {
            action_id: "register-contact".to_owned(),
            carried: 1,
            blocked: 0,
            blocked_by_detail: Default::default(),
            review_requests_unsettled: 0,
            dropped_recovery_targets: Vec::new(),
        },
    ];
    let mut lines = report::Lines::new();
    push_open_proposals(&impacts, &mut lines);
    let text = lines.finish();
    assert!(
        text.contains("correct-name: 3 carried, 3 blocked (outside-ceiling 1, shape-changed 2)"),
        "{text}"
    );
    assert!(
        text.ends_with("register-contact: 1 carried, 0 blocked\n"),
        "an Action with nothing more to say has one line: {text}"
    );
    let unwrapped = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for line in [
        "1 carried review request(s) may have been sent under the replaced review pin, outcome not known yet",
        "`clerk` can no longer read or cancel 4 open Proposal(s), drafts included, that name a `target` Record",
    ] {
        assert!(unwrapped.contains(line), "{text}");
    }
    assert_eq!(
        serde_json::to_value(&impacts[0]).unwrap(),
        json!({
            "actionId": "correct-name",
            "carried": 3,
            "blocked": 3,
            "blockedByDetail": {"outside-ceiling": 1, "shape-changed": 2},
            "reviewRequestsUnsettled": 1,
            "droppedRecoveryTargets": [{"profileId": "clerk", "recordType": "target", "open": 4}],
        })
    );
}
