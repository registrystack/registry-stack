// SPDX-License-Identifier: Apache-2.0

use crate::identity::{self, DrivenTool, Failure, GenerateOptions, Input, ProductSpec};
use crate::install::{self, BootstrapOptions, PublisherReport};
use crate::publisher;
use crate::store::{GenerationStore, InvocationLease};
use crate::ReleaseManifest;
use clap::{
    value_parser, Arg, ArgAction, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum,
};
use jiff::Timestamp;
use registry_platform_config::{
    declared, DeclaredPosture, Posture, PostureSource, DEVELOPMENT, POSTURE_ENV,
};
use registry_platform_yaml::{Diagnostic, Report, Severity};
use registry_rstack_service as service_plan;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command as ProcessCommand;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[path = "access_report.rs"]
mod access_report;
#[path = "function_call.rs"]
mod function_call;
#[path = "public_functions.rs"]
mod public_functions;
#[path = "service_provision.rs"]
mod service_provision;
#[path = "session_functions.rs"]
mod session_functions;

const PRODUCTS: [&str; 11] = [
    "breg",
    "casework",
    "discovery",
    "evidence",
    "manifest",
    "notifications",
    "document-generation",
    "booking",
    "adapter",
    "documents",
    "flow",
];

fn component_names() -> impl Iterator<Item = &'static str> {
    PRODUCTS.into_iter().chain(["session", "compact"])
}

macro_rules! reportln {
    ($($argument:tt)*) => {
        write_stdout(format_args!($($argument)*))?
    };
}

fn write_stdout(arguments: std::fmt::Arguments<'_>) -> Result<(), CliFailure> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_fmt(arguments)
        .and_then(|_| stdout.write_all(b"\n"))
        .and_then(|_| stdout.flush())
        .map_err(|error| CliFailure::operational(format!("cannot write report: {error}")))
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ReportFormat {
    Human,
    Json,
}

#[derive(Clone, Copy)]
enum RequestedReportFormat {
    Human,
    Json,
    Junit,
    Invalid,
}

const JUNIT_COMMANDS: [&[&str]; 4] = [
    &["breg", "test"],
    &["casework", "test"],
    &["evidence", "test"],
    &["evidence", "fixtures", "run"],
];

fn junit_command_list() -> String {
    let [breg, casework, evidence, fixtures] = JUNIT_COMMANDS.map(|path| path.join(" "));
    format!("{breg}, {casework}, {evidence} and {fixtures}")
}

#[derive(Parser)]
#[command(
    name = "rstack",
    version = registry_platform_buildinfo::DISPLAY_VERSION,
    disable_help_subcommand = true,
    about = "Registry Stack command and component manager"
)]
struct Cli {
    #[arg(help = format!(
        "Report encoding. Defaults to human even when stdout is piped. \
         Supply `--format` at most once. Only forwarded {} commands accept junit",
        junit_command_list()
    ))]
    #[arg(long, global = true, value_enum, action = ArgAction::Append, default_value = "human")]
    format: Vec<ReportFormat>,

    /// Installation generation storage directory.
    #[arg(long, global = true)]
    install_root: Option<PathBuf>,

    /// Directory for the single public rstack executable link.
    #[arg(long, global = true)]
    bin_dir: Option<PathBuf>,

    /// Directory of already downloaded, verified release assets.
    #[arg(long, global = true)]
    asset_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Activate a release-pinned launcher and optional components.
    #[command(hide = true)]
    Bootstrap {
        #[arg(long)]
        release_manifest: PathBuf,
        #[arg(long)]
        checksum_file: PathBuf,
        /// Sigstore bundle of the checksum file.
        #[arg(long)]
        checksum_bundle: Option<PathBuf>,
        #[arg(long)]
        launcher_asset: PathBuf,
        #[arg(long)]
        all: bool,
        #[arg(value_name = "COMPONENT")]
        components: Vec<String>,
    },
    /// List the selected release and component availability.
    Components {
        #[command(subcommand)]
        command: ComponentCommand,
    },
    /// Install one or more components at the selected release.
    ///
    /// Select either one or more component names or `--all`.
    Install {
        /// Install every product available for the selected platform.
        #[arg(long)]
        all: bool,
        /// Product to install.
        #[arg(value_name = "COMPONENT")]
        components: Vec<String>,
    },
    /// Update the launcher and installed components to one exact release.
    Update {
        /// Exact release tag to activate.
        #[arg(long)]
        release: String,
        /// Check the target release and report changes without activation.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove one or more installed components.
    ///
    /// Select either one or more component names or `--all`.
    Uninstall {
        /// Remove the complete managed installation.
        #[arg(long)]
        all: bool,
        /// Product to remove.
        #[arg(value_name = "COMPONENT")]
        components: Vec<String>,
    },
    /// Remove inactive, unused installation generations.
    Cleanup,
    /// Check selected binaries, paths, and component availability.
    Doctor,
    /// Show offline product help.
    ///
    /// Omit the product for the launcher overview. Use `rstack help dev` for local development help.
    /// For a specific product action, run `rstack <product> <action> --help`.
    Help {
        /// Product whose offline command reference to show.
        #[arg(value_name = "PRODUCT")]
        product: Option<String>,
    },
    /// Generate a Zsh completion script.
    ///
    /// Run `rstack completions zsh` and omit `--format`.
    Completions {
        /// Shell whose completion script to generate.
        #[arg(value_name = "SHELL")]
        shell: String,
    },
    /// Generate and check hosted identity configuration.
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Call a deployed service function as its machine caller.
    Function {
        #[command(subcommand)]
        command: function_call::FunctionCommand,
    },
    /// Run and inspect a local Registry Stack development environment.
    #[command(
        long_about = "Run and inspect a local Registry Stack development environment.\n\nFor a walk-through from a project checkout to a running registry and review service, see `https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/`"
    )]
    Dev {
        #[command(subcommand)]
        command: DevCommand,
    },
    /// Check or resolve a Registry Stack service declaration.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Generate application clients from registry projects.
    Client {
        #[command(subcommand)]
        command: ClientCommand,
    },
    #[command(external_subcommand)]
    Product(Vec<OsString>),
}

/// Options of `service plan` that a program reading its report can ask for.
const PLAN_OPTIONS: [&str; 1] = ["declaration-only"];

#[derive(Subcommand)]
enum ServiceCommand {
    /// Show the supported service file, plan and function access report versions, and the plan options.
    Capabilities,
    /// Report the access declared for each function of a service.
    AccessReport(access_report::Args),
    /// Check an authored service declaration and the projects it names offline.
    ///
    /// The owning tool of each project runs its own check. A tool that is not
    /// installed is a warning. The check also compares the access profiles of
    /// the roles, and the pinned contracts of Flow projects, with the projects.
    /// The values of document and message steps are compared with the templates
    /// of the service's own projects.
    Check {
        /// Authored service.yaml file.
        file: PathBuf,
        /// Allow references to sibling projects within this directory.
        #[arg(long)]
        workspace_root: Option<PathBuf>,
        /// Booking identity facts when checking a public availability function.
        #[arg(long = "facts", value_name = "FILE")]
        booking_facts: Option<PathBuf>,
        /// Exit 1 for an unaccepted warning.
        #[arg(long = "deny-warnings")]
        deny_warnings: bool,
    },
    /// Check a deployment's function connection mappings offline.
    CheckConnections {
        /// Operator connections.yaml file.
        file: PathBuf,
        /// Exit 1 for an unaccepted warning.
        #[arg(long)]
        deny_warnings: bool,
    },
    /// Provision PostgreSQL databases for an exported service's functions.
    ///
    /// Connect with --admin-url-file or --admin-url-env to apply the SQL.
    /// Use --print-sql to print SQL without connecting.
    ///
    /// The Kubernetes provisioning Job runs the same provisioner with --admin-url-file.
    ///
    /// Exit codes are 0 for success, including warnings, 1 for refusal,
    /// 2 for usage errors and 3 for operational failures.
    Provision(service_provision::Args),
    /// Generate or check the functions block of a Session runtime file.
    SessionFunctions {
        /// Checked service declaration and its local projects.
        #[arg(long)]
        service: PathBuf,
        /// Session runtime configuration containing modules and sign-ins.
        #[arg(long)]
        session: PathBuf,
        /// Generated identity-receipt.json from this deployment.
        #[arg(long)]
        identity: PathBuf,
        /// Booking identity facts used to generate the receipt for public availability.
        #[arg(long = "facts", value_name = "FILE")]
        booking_facts: Option<PathBuf>,
        /// Check the existing functions block without writing YAML.
        #[arg(long)]
        check: bool,
    },
    /// Resolve project paths and prepare development and client generator inputs.
    ///
    /// The projects are checked as service check does, unless --declaration-only
    /// is set.
    Plan {
        /// Authored service.yaml file.
        file: PathBuf,
        /// Allow references to sibling projects within this directory.
        #[arg(long)]
        workspace_root: Option<PathBuf>,
        /// Development settings without a products list, with audiences keyed by service product.
        #[arg(long)]
        dev_config: Option<PathBuf>,
        /// Checked routes emitted by the Session gateway.
        #[arg(long)]
        session_routes: Option<PathBuf>,
        /// Override a checked Session route ID, which defaults to the service product ID.
        #[arg(long, requires = "session_routes", value_name = "PRODUCT=ROUTE")]
        session_route: Vec<String>,
        /// Read service.yaml alone. No product tool runs, so the projects are not checked and their review connections are left out.
        #[arg(long, conflicts_with = "dev_config")]
        declaration_only: bool,
        /// Exit 1 for an unaccepted warning.
        #[arg(long)]
        deny_warnings: bool,
    },
}

#[derive(Subcommand)]
enum ClientCommand {
    /// Run the registry-generate bin installed in the application project.
    ///
    /// The generator uses bregctl for Base Registry Engine (BReg) projects.
    /// It uses adapterctl for Adapter projects without generated/openapi.json.
    /// A selected release supplies any required compiler. Otherwise, set
    /// RSTACK_BREGCTL_BIN or RSTACK_ADAPTERCTL_BIN, or put the compiler on PATH.
    Generate(ClientGenerate),
}

#[derive(clap::Args)]
struct ClientGenerate {
    /// Register member and project path, as member=path. Repeat for each register.
    #[arg(long, required_unless_present = "service", conflicts_with = "service")]
    register: Vec<OsString>,
    /// Read the named register projects and products from a service.yaml file.
    #[arg(long)]
    service: Option<PathBuf>,
    /// Allow service references to sibling projects within this directory.
    #[arg(long, requires = "service")]
    workspace_root: Option<PathBuf>,
    /// Comma-separated product names.
    #[arg(long, conflicts_with = "service")]
    products: Option<OsString>,
    /// Proposal author profile, as member=profile. Repeat to add profiles.
    #[arg(long)]
    author_profile: Vec<OsString>,
    /// Register route prefix, as member=/prefix. Repeat for each register.
    #[arg(long, conflicts_with = "service")]
    route_prefix: Vec<OsString>,
    /// Checked routes emitted by the Session gateway.
    #[arg(long)]
    session_routes: Option<PathBuf>,
    /// Select member=route, or product=route to override a service product's default.
    #[arg(long, requires = "session_routes", value_name = "MEMBER=ROUTE")]
    session_route: Vec<String>,
    /// TypeScript service file to generate.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Subcommand)]
enum FlowCall {
    /// Start a process with JSON input on standard input. Reuse the key for retries.
    Start {
        /// Development run ID printed by rstack dev start.
        run_id: String,
        /// Flow project ID in service.yaml.
        project: String,
        /// Name of the process to start.
        process: String,
        /// Idempotency key to reuse with the same input on retry.
        #[arg(long)]
        key: String,
    },
    /// Show the state of a run started by this project's development caller.
    Status {
        /// Development run ID printed by rstack dev start.
        run_id: String,
        /// Flow project ID in service.yaml.
        project: String,
        /// Flow run ID returned by rstack dev flow start.
        flow_run_id: String,
    },
}

#[derive(Subcommand)]
enum DevCommand {
    /// Call a Flow host in a running development service.
    Flow {
        #[command(subcommand)]
        command: FlowCall,
    },
    /// Validate a development plan or the structure of a saved owner report without starting services.
    #[command(
        after_help = "Examples:\n  rstack dev check ./my-registry-project\n  rstack dev check --owner-report ./report.json --owner-report-format casework-report\n  rstack dev check --owner-report ./identity-facts-report.json --owner-report-format breg-identity-facts-report"
    )]
    Check {
        /// Project directory containing dev.yaml and, when it declares audiences, service.yaml.
        #[arg(value_name = "PROJECT", required_unless_present = "owner_report")]
        project: Option<PathBuf>,
        /// Saved JSON report to check structurally.
        #[arg(
            long,
            value_name = "FILE",
            conflicts_with = "project",
            requires = "owner_report_format"
        )]
        owner_report: Option<PathBuf>,
        /// Exact saved document format.
        #[arg(long, requires = "owner_report", conflicts_with = "project", value_parser = ["casework-report", "breg-identity-facts-report"])]
        owner_report_format: Option<String>,
        /// Refuse an unaccepted warning.
        /// Development posture listings do not count.
        #[arg(long)]
        deny_warnings: bool,
    },
    /// Start a development environment for a registry project.
    ///
    /// Builds and serves a local browser preview when dev.yaml declares preview.
    /// The Evidence-only starter needs neither PostgreSQL nor Docker.
    /// Stopping and restarting keeps managed PostgreSQL data.
    #[command(after_help = "Example:\n  rstack dev start ./my-registry-project --ttl 1h")]
    Start {
        /// Project directory containing dev.yaml and, when it declares audiences, service.yaml.
        #[arg(value_name = "PROJECT", default_value = ".")]
        project: PathBuf,
        /// Root of an already-built local application when dev.yaml declares one.
        #[arg(long, value_name = "DIRECTORY")]
        application_root: Option<PathBuf>,
        /// Experimental HTTPS address for the shared Session preview.
        /// Listeners stay on loopback. A TLS-terminating reverse proxy must reach
        /// the gateway on the same machine or in the same network namespace.
        #[arg(long, value_name = "ORIGIN")]
        public_origin: Option<String>,
        /// PostgreSQL administrator URL. Defaults to verified TLS. For development, select
        /// loopback plaintext with sslmode=disable or private network plaintext with
        /// transport=private-network-plaintext.
        /// Defaults to RSTACK_DEV_DATABASE_URL. If the project needs PostgreSQL
        /// and neither URL is set, rstack requires Docker to run the server.
        #[arg(long, value_name = "URL")]
        database_url: Option<String>,
        /// Permanently delete the managed PostgreSQL volume and state before starting.
        /// Requires an explicit project. For the current directory, use rstack dev start . --clean.
        #[arg(long, requires = "project")]
        clean: bool,
        /// Lifetime after readiness, from 1s to 24h. Defaults to 8h.
        #[arg(long, value_name = "DURATION")]
        ttl: Option<String>,
        /// Serve the built preview with its page policy, ignoring ui.dev. Require a working sandbox for functions.
        #[arg(long)]
        strict: bool,
        /// Disable built page and function reloads for this development run.
        #[arg(long)]
        no_watch: bool,
    },
    /// Start a development issuer for a registry project without starting services.
    ///
    /// Serves a loopback ES256 JWKS endpoint and an OAuth token endpoint supporting
    /// private-key JWT client credentials and RFC 8693 token exchange.
    #[command(after_help = "Example:\n  rstack dev issuer ./my-registry-project --ttl 1h")]
    Issuer {
        /// Project directory containing dev.yaml.
        #[arg(value_name = "PROJECT")]
        project: PathBuf,
        /// Lifetime after readiness, from 1s to 24h. Defaults to 8h.
        #[arg(long, value_name = "DURATION")]
        ttl: Option<String>,
    },
    /// Build a project's service preview and export the bundle a host serves outside rstack dev.
    ///
    /// Writes the preview manifest, access-report.json, each compiled function and every
    /// file of the manifest's static output into a new directory. Prints the bundle digest a
    /// deployment pins with the declaration digest of the checked service.yaml.
    /// Starts no service.
    #[command(
        after_help = "Example:\n  rstack dev export-preview ./my-service --output ./preview-bundle"
    )]
    ExportPreview {
        /// Project directory containing dev.yaml with preview and its service.yaml.
        #[arg(value_name = "PROJECT")]
        project: PathBuf,
        /// New directory for the bundle. An existing path is refused.
        #[arg(long, value_name = "DIRECTORY")]
        output: PathBuf,
    },
    /// Report one development run or list the live runs of a project.
    #[command(
        after_help = "Examples:\n  rstack dev status 0123456789abcdef0123456789abcdef\n  rstack dev status ./my-service"
    )]
    Status {
        /// Run ID returned by rstack dev start, or a development project directory.
        #[arg(value_name = "RUN_ID_OR_PROJECT")]
        target: PathBuf,
    },
    /// Issue a development token for one named synthetic person.
    #[command(
        after_help = "Example:\n  rstack dev token 0123456789abcdef0123456789abcdef --as operator"
    )]
    Token {
        /// Run ID returned by rstack dev start.
        #[arg(value_name = "RUN_ID")]
        run_id: String,
        /// Synthetic person configured by the project.
        #[arg(long = "as", value_name = "NAME")]
        person: String,
    },
    /// Stop a development environment.
    #[command(after_help = "Example:\n  rstack dev stop 0123456789abcdef0123456789abcdef")]
    Stop {
        /// Run ID returned by rstack dev start. A project directory, such as
        /// the default dot, selects that project's only live run.
        #[arg(value_name = "RUN_ID", default_value = ".")]
        run_id: String,
        /// Release the processes, databases and roles of a run whose supervisor
        /// was lost. Requires a run ID.
        #[arg(long, requires = "run_id")]
        recover: bool,
        /// Remove the project's managed PostgreSQL volume and state after stopping.
        /// Requires a run ID.
        #[arg(long, conflicts_with = "recover", requires = "run_id")]
        clean: bool,
        /// The same PostgreSQL administrator URL used at start, including its transport
        /// choice. Defaults to RSTACK_DEV_DATABASE_URL; a run that started its own server
        /// needs none.
        #[arg(long, value_name = "URL", requires = "recover")]
        database_url: Option<String>,
    },
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Generate identity-provider configuration from product identity facts.
    Generate {
        #[command(subcommand)]
        target: IdentityTarget,
    },
    /// Check identity facts, deployment configuration, or a generated receipt offline.
    Check {
        /// Identity facts, deployment configuration, or generated receipt.
        file: PathBuf,
        /// Product facts file to check a deployment against. Repeat per product instance.
        #[arg(long = "facts", value_name = "FILE")]
        facts: Vec<PathBuf>,
        /// Check Session exchange clients against this runtime file. Requires a deployment file and --facts.
        #[arg(long, value_name = "FILE")]
        session_runtime_config: Option<PathBuf>,
        /// Exit 1 when any unaccepted warning is reported.
        /// Development posture listings do not count.
        #[arg(long)]
        deny_warnings: bool,
    },
}

#[derive(Subcommand)]
enum IdentityTarget {
    /// Generate ThunderID configuration into a new directory.
    ///
    /// Include every product instance that admits tokens from the issuer.
    /// Use product flags to run a product's own `generate identity-facts`
    /// command once per product, or pass its output with --facts. You can
    /// combine both sources in one deployment. Supported services are
    /// Base Registry Engine (BReg), Casework, Evidence, Notifications, Booking,
    /// Document Store, Document Generation, Adapter, Evidence OID4VCI, both
    /// Evidence OID4VP roles, Base Registry Engine MCP and Registry MCP.
    Thunderid(Box<ThunderidArguments>),
}

#[derive(clap::Args)]
struct ThunderidArguments {
    /// Operator identity deployment file.
    #[arg(long, value_name = "FILE")]
    deployment: PathBuf,
    /// New directory to write; an existing path is refused.
    #[arg(long, value_name = "DIR")]
    output: PathBuf,
    /// Product identity facts file. Repeat for each additional instance.
    #[arg(long, value_name = "FILE")]
    facts: Vec<PathBuf>,
    /// Default issuer entry id for the selected products. Without an id,
    /// each product must have exactly one issuer entry.
    #[arg(long, value_name = "ID")]
    issuer: Option<String>,
    /// Refuse before writing when the selected issuer does not match this URL.
    #[arg(long, value_name = "HTTPS_URL", value_parser = expected_identity_issuer)]
    expected_issuer: Option<String>,
    /// Session runtime configuration for external identity provider exchange.
    #[arg(long, value_name = "FILE")]
    session_runtime_config: Option<PathBuf>,
    /// Copy this Flow runtime to flow-runtime.yaml with the page client and call context.
    #[arg(long, value_name = "FILE")]
    flow_runtime_config: Option<PathBuf>,
    /// Reuse generated signing keys from the previous complete identity bundle.
    #[arg(long, value_name = "DIR")]
    reuse_keys_from: Option<PathBuf>,
    /// Publish a new function signing key alongside this client's existing public keys.
    #[arg(long, value_name = "CLIENT", requires = "reuse_keys_from")]
    rotate_function_key: Option<String>,
    /// Remove a retired public key from this client, after its callers have switched.
    #[arg(long, value_names = ["CLIENT", "KID"], num_args = 2, action = ArgAction::Set, requires = "reuse_keys_from", conflicts_with = "rotate_function_key")]
    retire_function_key: Vec<String>,
    /// Base Registry Engine project directory.
    #[arg(long, value_name = "DIR", requires = "breg_runtime_config")]
    breg_project: Option<PathBuf>,
    /// Base Registry Engine runtime configuration file.
    #[arg(long, value_name = "FILE", requires = "breg_project")]
    breg_runtime_config: Option<PathBuf>,
    /// Check the Base Registry Engine runtime as a production runtime.
    #[arg(long, requires = "breg_runtime_config")]
    breg_production: bool,
    /// Casework project directory.
    #[arg(long, value_name = "DIR", requires = "casework_runtime_config")]
    casework_project: Option<PathBuf>,
    /// Casework runtime configuration file.
    #[arg(long, value_name = "FILE", requires = "casework_project")]
    casework_runtime_config: Option<PathBuf>,
    /// Evidence project directory.
    #[arg(long, value_name = "DIR", requires = "evidence_target")]
    evidence_project: Option<PathBuf>,
    /// Evidence target file.
    #[arg(long, value_name = "FILE", requires = "evidence_project")]
    evidence_target: Option<PathBuf>,
    /// Notifications runtime configuration file.
    #[arg(long, value_name = "FILE")]
    notifications_runtime_config: Option<PathBuf>,
    /// Base Registry Engine issuer entry id, overriding --issuer.
    #[arg(long, value_name = "ID", requires = "breg_runtime_config")]
    breg_issuer: Option<String>,
    /// Casework issuer entry id, overriding --issuer.
    #[arg(long, value_name = "ID", requires = "casework_runtime_config")]
    casework_issuer: Option<String>,
    /// Evidence issuer entry id, overriding --issuer.
    #[arg(long, value_name = "ID", requires = "evidence_target")]
    evidence_issuer: Option<String>,
    /// Notifications issuer entry id, overriding --issuer.
    #[arg(long, value_name = "ID", requires = "notifications_runtime_config")]
    notifications_issuer: Option<String>,
    /// Booking runtime configuration file.
    #[arg(long, value_name = "FILE")]
    booking_runtime_config: Option<PathBuf>,
    /// Booking issuer entry id, overriding --issuer.
    #[arg(long, value_name = "ID", requires = "booking_runtime_config")]
    booking_issuer: Option<String>,
    /// Document Store project directory.
    #[arg(long, value_name = "DIR", requires = "documents_runtime_config")]
    documents_project: Option<PathBuf>,
    /// Document Store runtime configuration file.
    #[arg(long, value_name = "FILE")]
    documents_runtime_config: Option<PathBuf>,
    /// Document Store issuer entry id, overriding --issuer.
    #[arg(long, value_name = "ID", requires = "documents_runtime_config")]
    documents_issuer: Option<String>,
    /// Document Generation package directory.
    #[arg(
        long,
        value_name = "DIR",
        requires = "document_generation_runtime_config"
    )]
    document_generation_package: Option<PathBuf>,
    /// Document Generation runtime configuration file.
    #[arg(long, value_name = "FILE", requires = "document_generation_package")]
    document_generation_runtime_config: Option<PathBuf>,
    /// Document Generation issuer entry id, overriding --issuer.
    #[arg(
        long,
        value_name = "ID",
        requires = "document_generation_runtime_config"
    )]
    document_generation_issuer: Option<String>,
    /// Adapter project directory.
    #[arg(long, value_name = "DIR", requires = "adapter_runtime_config")]
    adapter_project: Option<PathBuf>,
    /// Adapter runtime configuration file.
    #[arg(long, value_name = "FILE", requires = "adapter_project")]
    adapter_runtime_config: Option<PathBuf>,
    /// Adapter issuer entry id, overriding --issuer.
    #[arg(long, value_name = "ID", requires = "adapter_runtime_config")]
    adapter_issuer: Option<String>,
    /// Evidence OID4VCI runtime configuration file.
    #[arg(long, value_name = "FILE")]
    oid4vci_runtime_config: Option<PathBuf>,
    /// Evidence OID4VCI issuer entry id, overriding --issuer.
    #[arg(long, value_name = "ID", requires = "oid4vci_runtime_config")]
    oid4vci_issuer: Option<String>,
    /// Evidence OID4VP applicant runtime configuration file.
    #[arg(long, value_name = "FILE")]
    oid4vp_applicant_runtime_config: Option<PathBuf>,
    /// Evidence OID4VP applicant issuer entry id, overriding --issuer.
    #[arg(long, value_name = "ID", requires = "oid4vp_applicant_runtime_config")]
    oid4vp_applicant_issuer: Option<String>,
    /// Evidence OID4VP Evidence runtime configuration file.
    #[arg(long, value_name = "FILE")]
    oid4vp_evidence_runtime_config: Option<PathBuf>,
    /// Evidence OID4VP Evidence issuer entry id, overriding --issuer.
    #[arg(long, value_name = "ID", requires = "oid4vp_evidence_runtime_config")]
    oid4vp_evidence_issuer: Option<String>,
    /// Registry MCP runtime configuration file.
    #[arg(long, value_name = "FILE")]
    mcp_runtime_config: Option<PathBuf>,
    /// Registry MCP issuer entry id, overriding --issuer.
    #[arg(long, value_name = "ID", requires = "mcp_runtime_config")]
    mcp_issuer: Option<String>,
    /// Adapter payments runtime configuration file.
    #[arg(long, value_name = "FILE", requires = "adapter_runtime_config")]
    adapter_payments_config: Option<PathBuf>,
}

fn expected_identity_issuer(value: &str) -> Result<String, &'static str> {
    if registry_thunderid_tooling::identity_facts::https_url(value) {
        Ok(value.to_owned())
    } else {
        Err("provide an absolute HTTPS issuer URL without credentials, query or fragment")
    }
}

impl ThunderidArguments {
    fn inputs(&self) -> Vec<Input> {
        let mut inputs = Vec::new();
        let mut push = |name: &str,
                        project: &Option<PathBuf>,
                        config: &Option<PathBuf>,
                        issuer: &Option<String>| {
            if let Some(config) = config {
                let product = identity::PRODUCTS
                    .iter()
                    .find(|product| product.name == name)
                    .expect("a driven product is listed");
                inputs.push(Input {
                    product,
                    project: project.clone(),
                    config: config.clone(),
                    production: name == "breg" && self.breg_production,
                    issuer: issuer.as_ref().or(self.issuer.as_ref()).cloned(),
                    payments_config: if name == "adapter" {
                        self.adapter_payments_config.clone()
                    } else {
                        None
                    },
                });
            }
        };
        push(
            "breg",
            &self.breg_project,
            &self.breg_runtime_config,
            &self.breg_issuer,
        );
        push(
            "casework",
            &self.casework_project,
            &self.casework_runtime_config,
            &self.casework_issuer,
        );
        push(
            "evidence",
            &self.evidence_project,
            &self.evidence_target,
            &self.evidence_issuer,
        );
        push(
            "notifications",
            &None,
            &self.notifications_runtime_config,
            &self.notifications_issuer,
        );
        push(
            "booking",
            &None,
            &self.booking_runtime_config,
            &self.booking_issuer,
        );
        push(
            "documents",
            &self.documents_project,
            &self.documents_runtime_config,
            &self.documents_issuer,
        );
        push(
            "document-generation",
            &self.document_generation_package,
            &self.document_generation_runtime_config,
            &self.document_generation_issuer,
        );
        push(
            "adapter",
            &self.adapter_project,
            &self.adapter_runtime_config,
            &self.adapter_issuer,
        );
        push(
            "oid4vci",
            &None,
            &self.oid4vci_runtime_config,
            &self.oid4vci_issuer,
        );
        push(
            "oid4vp-applicant",
            &None,
            &self.oid4vp_applicant_runtime_config,
            &self.oid4vp_applicant_issuer,
        );
        push(
            "oid4vp-evidence",
            &None,
            &self.oid4vp_evidence_runtime_config,
            &self.oid4vp_evidence_issuer,
        );
        push("mcp", &None, &self.mcp_runtime_config, &self.mcp_issuer);
        inputs
    }
}

impl From<Failure> for CliFailure {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Usage(message) => message.into(),
            Failure::Domain(message) => CliFailure::domain(message),
            Failure::Operational(message) => CliFailure::operational(message),
            Failure::Reported(code) => CliFailure::reported(code),
        }
    }
}

#[derive(Subcommand)]
enum ComponentCommand {
    /// List every known product and its selected-release status.
    List,
}

/// Build the launcher tree with help tailored to each command. Development
/// hides the installer's path flags. Completions hides the report format flag
/// so the handler can still give its dedicated refusal when it is supplied.
pub fn command() -> clap::Command {
    let command = Cli::command().mut_subcommand("dev", |dev| {
        [
            ("install_root", "install-root"),
            ("bin_dir", "bin-dir"),
            ("asset_dir", "asset-dir"),
        ]
        .into_iter()
        .fold(dev, |dev, (id, flag)| {
            dev.arg(
                Arg::new(id)
                    .long(flag)
                    .global(true)
                    .hide(true)
                    .value_parser(value_parser!(PathBuf)),
            )
        })
    });
    let format = command
        .get_arguments()
        .find(|argument| argument.get_id() == "format")
        .expect("the launcher has a global report format")
        .clone();
    command.mut_subcommand("completions", |completions| {
        completions.arg(format.hide(true))
    })
}

fn parse(arguments: Vec<OsString>) -> Result<Cli, clap::Error> {
    Cli::from_arg_matches(&command().try_get_matches_from(arguments)?)
}

pub fn run() -> i32 {
    let arguments: Vec<OsString> = std::env::args_os().collect();
    let (duplicate_format, json_requested, format_supplied, requested_format) =
        report_arguments(&arguments);
    if duplicate_format {
        return emit_failure(2, "--format may be supplied only once", json_requested);
    }
    let forward_junit = match requested_format {
        Some(RequestedReportFormat::Junit) if supports_junit(&arguments) => true,
        Some(RequestedReportFormat::Junit) => {
            return emit_failure(
                2,
                &format!(
                    "--format junit is supported only by {}",
                    junit_command_list()
                ),
                json_requested,
            );
        }
        Some(RequestedReportFormat::Invalid) => {
            return emit_failure(2, "--format must be human or json", json_requested);
        }
        _ => false,
    };
    let arguments = if forward_junit {
        remove_report_format(arguments)
    } else {
        arguments
    };
    let cli = match parse(arguments) {
        Ok(cli) => cli,
        Err(error) => {
            let code = error.exit_code();
            if code != 0 && json_requested {
                return emit_failure(code, &error.to_string(), true);
            }
            let _ = error.print();
            return code;
        }
    };
    if let Err(error) = execute(cli, format_supplied, forward_junit) {
        if error.reported {
            return error.code;
        }
        return emit_failure(error.code, &error.message, json_requested);
    }
    0
}

fn report_arguments(arguments: &[OsString]) -> (bool, bool, bool, Option<RequestedReportFormat>) {
    let mut occurrences = 0;
    let mut json = false;
    let mut requested = None;
    let mut values = arguments.iter().enumerate().skip(1);
    while let Some((index, argument)) = values.next() {
        if argument == "--" {
            break;
        }
        if argument == "--format" {
            occurrences += 1;
            if let Some((_, value)) = values.next() {
                requested = Some(requested_report_format(value.to_str(), &arguments[..index]));
                json |= matches!(requested, Some(RequestedReportFormat::Json));
            }
        } else if let Some(value) = argument
            .to_str()
            .and_then(|text| text.strip_prefix("--format="))
        {
            occurrences += 1;
            requested = Some(requested_report_format(Some(value), &arguments[..index]));
            json |= matches!(requested, Some(RequestedReportFormat::Json));
        }
    }
    (occurrences > 1, json, occurrences > 0, requested)
}

fn requested_report_format(value: Option<&str>, prefix: &[OsString]) -> RequestedReportFormat {
    match value {
        Some("human") => RequestedReportFormat::Human,
        // Native Flow help calls the human format "text". Keep the alias local
        // to Flow by requiring the product name before the format option.
        Some("text") if command_tokens(prefix).starts_with(&["flow"]) => {
            RequestedReportFormat::Human
        }
        Some("json") => RequestedReportFormat::Json,
        Some("junit") => RequestedReportFormat::Junit,
        _ => RequestedReportFormat::Invalid,
    }
}

fn supports_junit(arguments: &[OsString]) -> bool {
    let command = command_tokens(arguments);
    JUNIT_COMMANDS.iter().any(|path| command.starts_with(path))
}

fn command_tokens(arguments: &[OsString]) -> Vec<&str> {
    let mut command = Vec::new();
    let mut index = 1;
    while index < arguments.len() {
        // A native path may contain non-UTF-8 bytes after the command.
        let Some(argument) = arguments[index].to_str() else {
            break;
        };
        if argument == "--" {
            break;
        }
        if matches!(
            argument,
            "--format" | "--install-root" | "--bin-dir" | "--asset-dir"
        ) {
            index += 2;
            continue;
        }
        if argument.starts_with("--format=")
            || argument.starts_with("--install-root=")
            || argument.starts_with("--bin-dir=")
            || argument.starts_with("--asset-dir=")
        {
            index += 1;
            continue;
        }
        if !argument.starts_with('-') {
            command.push(argument);
        }
        index += 1;
    }
    command
}

fn remove_report_format(mut arguments: Vec<OsString>) -> Vec<OsString> {
    let mut index = 1;
    while index < arguments.len() {
        if arguments[index] == "--" {
            break;
        }
        if arguments[index] == "--format" {
            let end = usize::min(index + 2, arguments.len());
            arguments.drain(index..end);
            break;
        }
        if arguments[index]
            .to_str()
            .is_some_and(|argument| argument.starts_with("--format="))
        {
            arguments.remove(index);
            break;
        }
        index += 1;
    }
    arguments
}

fn emit_failure(code: i32, message: &str, json: bool) -> i32 {
    if json {
        let category = match code {
            1 => "domain",
            2 => "usage",
            _ => "operational",
        };
        let report = json!({
            "schema_version":"registry.rstack.error.v1",
            "status":"refused",
            "error":{"class":category,"message":message}
        });
        if write_stdout(format_args!("{report}")).is_err() {
            let _ = writeln!(io::stderr().lock(), "rstack: cannot write JSON report");
            return 3;
        }
    } else {
        let _ = writeln!(io::stderr().lock(), "rstack: {message}");
    }
    code
}

struct CliFailure {
    code: i32,
    message: String,
    reported: bool,
    no_dev_host: bool,
}

impl CliFailure {
    fn domain(message: String) -> Self {
        Self {
            code: 1,
            message,
            reported: false,
            no_dev_host: false,
        }
    }

    fn operational(message: String) -> Self {
        Self {
            code: 3,
            message,
            reported: false,
            no_dev_host: false,
        }
    }

    fn reported(code: i32) -> Self {
        Self {
            code,
            message: String::new(),
            reported: true,
            no_dev_host: false,
        }
    }
}

impl From<String> for CliFailure {
    fn from(message: String) -> Self {
        Self {
            code: 2,
            message,
            reported: false,
            no_dev_host: false,
        }
    }
}

impl From<&str> for CliFailure {
    fn from(message: &str) -> Self {
        Self::from(message.to_owned())
    }
}

fn execute(cli: Cli, format_supplied: bool, forward_junit: bool) -> Result<(), CliFailure> {
    if cli.format.len() > 1 {
        return Err("--format may be supplied only once".into());
    }
    let format = cli.format.first().copied().unwrap_or(ReportFormat::Human);
    match &cli.command {
        Some(Command::Bootstrap {
            release_manifest,
            checksum_file,
            checksum_bundle,
            launcher_asset,
            all,
            components,
        }) => {
            let report = install::bootstrap(BootstrapOptions {
                release_manifest: release_manifest.clone(),
                checksum_file: checksum_file.clone(),
                checksum_bundle: checksum_bundle.clone(),
                launcher_asset: launcher_asset.clone(),
                asset_dir: cli.asset_dir.clone(),
                install_root: match &cli.install_root {
                    Some(path) => path.clone(),
                    None => default_install_root()?,
                },
                bin_dir: match &cli.bin_dir {
                    Some(path) => path.clone(),
                    None => default_bin_dir()?,
                },
                components: components.clone(),
                all: *all,
                check_publisher: publisher::check,
            })
            .map_err(CliFailure::operational)?;
            match format {
                ReportFormat::Human => {
                    reportln!(
                        "Activated {} with {} component(s) in {}",
                        report.release,
                        report.components.len(),
                        report.generation
                    );
                    report_publisher(&report.publisher)?;
                    if report.publisher.signed_at.is_none() {
                        let options = manager_options(&cli)?;
                        for step in options.publisher_steps(&report.release, &report.components) {
                            reportln!("{step}");
                        }
                    }
                }
                ReportFormat::Json => reportln!(
                    "{}",
                    serde_json::to_string(&report)
                        .map_err(|error| CliFailure::operational(error.to_string()))?
                ),
            }
        }
        None | Some(Command::Help { product: None }) => match format {
            ReportFormat::Human => {
                reportln!("rstack <product> <action> [options]");
                reportln!("Use rstack help <product> for offline product help.");
                reportln!("Use rstack dev --help for local development commands.");
                reportln!("Use rstack client generate --help to generate an application client.");
                reportln!("Use rstack components list to inspect installation availability.");
                reportln!("Products: {}", PRODUCTS.join(", "));
            }
            ReportFormat::Json => reportln!(
                "{}",
                json!({"schema_version":"registry.rstack.help.v1","command":{"name":"rstack","invocation":"rstack","products":PRODUCTS}})
            ),
        },
        Some(Command::Help {
            product: Some(product),
        }) => {
            if product == "dev" {
                dev_help(format)?;
            } else {
                known_product(product)?;
                product_help(product, format, &[])?;
            }
        }
        Some(Command::Components {
            command: ComponentCommand::List,
        }) => list_components(&cli, format)?,
        Some(Command::Install { all, components }) => {
            if (*all && !components.is_empty()) || (!*all && components.is_empty()) {
                return Err("select component names or --all, but not both".into());
            }
            for component in components {
                known_component(component)?;
            }
            let report = install::install(manager_options(&cli)?, components.clone(), *all)
                .map_err(manager_failure)?;
            match format {
                ReportFormat::Human => {
                    reportln!(
                        "Activated {} with components: {}",
                        report.release,
                        report.components.join(", ")
                    );
                    report_publisher(&report.publisher)?;
                }
                ReportFormat::Json => reportln!(
                    "{}",
                    serde_json::to_string(&report)
                        .map_err(|error| CliFailure::operational(error.to_string()))?
                ),
            }
        }
        Some(Command::Uninstall { all, components }) => {
            if (*all && !components.is_empty()) || (!*all && components.is_empty()) {
                return Err("select component names or --all, but not both".into());
            }
            for component in components {
                known_component(component)?;
            }
            if *all {
                let report =
                    install::uninstall_all(manager_options(&cli)?).map_err(manager_failure)?;
                match format {
                    ReportFormat::Human => reportln!("Removed Registry Stack installation"),
                    ReportFormat::Json => reportln!(
                        "{}",
                        serde_json::to_string(&report)
                            .map_err(|error| CliFailure::operational(error.to_string()))?
                    ),
                }
            } else {
                let report = install::uninstall(manager_options(&cli)?, components.clone())
                    .map_err(manager_failure)?;
                match format {
                    ReportFormat::Human => reportln!(
                        "Activated {} without: {}",
                        report.release,
                        report.removed.join(", ")
                    ),
                    ReportFormat::Json => reportln!(
                        "{}",
                        serde_json::to_string(&report)
                            .map_err(|error| CliFailure::operational(error.to_string()))?
                    ),
                }
            }
        }
        Some(Command::Cleanup) => {
            let (install_root, bin_dir) = installation_paths(&cli)?;
            let store = GenerationStore::new(install_root, bin_dir);
            if !store.has_installation().map_err(CliFailure::operational)? {
                return Err(CliFailure::domain(
                    "no Registry Stack installation is selected".into(),
                ));
            }
            let mutation = store.lock_mutation().map_err(CliFailure::operational)?;
            let report = mutation.cleanup().map_err(CliFailure::operational)?;
            match format {
                ReportFormat::Human => reportln!(
                    "Removed {} inactive generation(s); preserved {}",
                    report.removed.len(),
                    report.preserved.len()
                ),
                ReportFormat::Json => reportln!(
                    "{}",
                    json!({
                        "schema_version":"registry.rstack.cleanup.v1",
                        "removed":report.removed,
                        "preserved":report.preserved.iter().map(|item| json!({"generation":item.name,"reason":format!("{:?}",item.reason).to_ascii_lowercase()})).collect::<Vec<_>>()
                    })
                ),
            }
        }
        Some(Command::Doctor) => doctor(&cli, format)?,
        Some(Command::Update { release, dry_run }) => {
            let report = install::update(&manager_options(&cli)?, release, *dry_run)
                .map_err(manager_failure)?;
            match format {
                ReportFormat::Human => {
                    reportln!("{}", update_summary(&report));
                    report_publisher(&report.publisher)?;
                }
                ReportFormat::Json => reportln!(
                    "{}",
                    serde_json::to_string(&report)
                        .map_err(|error| CliFailure::operational(error.to_string()))?
                ),
            }
        }
        Some(Command::Completions { shell }) => {
            if format_supplied {
                return Err("--format is not supported with completions".into());
            }
            if shell != "zsh" {
                return Err(format!("unsupported shell {shell}; supported: zsh").into());
            }
            reportln!(
                "#compdef rstack\n_arguments '1:product:({})'",
                PRODUCTS.join(" ")
            );
        }
        Some(Command::Dev { command }) => dispatch_dev(&cli, command, format)?,
        Some(Command::Service {
            command: ServiceCommand::Capabilities,
        }) => match format {
            ReportFormat::Human => reportln!(
                "{} plan {} ({})\nPlan options: {}\nFunction access report {}",
                service_plan::SERVICE_FORMAT.kind,
                service_plan::SERVICE_PLAN_VERSION,
                service_plan::SERVICE_API_VERSION,
                PLAN_OPTIONS.join(", "),
                service_plan::access_report::REPORT_VERSION,
            ),
            ReportFormat::Json => reportln!(
                "{}",
                json!({
                    "planVersion": service_plan::SERVICE_PLAN_VERSION,
                    "planOptions": PLAN_OPTIONS,
                    "serviceApiVersion": service_plan::SERVICE_API_VERSION,
                    "serviceKind": service_plan::SERVICE_FORMAT.kind,
                    "accessReportVersion": service_plan::access_report::REPORT_VERSION,
                })
            ),
        },
        Some(Command::Service {
            command: ServiceCommand::AccessReport(args),
        }) => access_report::run(args, format)?,
        Some(Command::Service {
            command: ServiceCommand::Provision(args),
        }) => args.run(&cli, format_supplied.then_some(format))?,
        Some(Command::Service {
            command:
                ServiceCommand::SessionFunctions {
                    service,
                    session,
                    identity,
                    booking_facts,
                    check,
                },
        }) => {
            let terminate = service_signals()?;
            session_functions::run(
                service,
                session,
                identity,
                booking_facts.as_deref(),
                *check,
                format,
                |product, args| service_review_tool(&cli, product, args, &terminate),
            )?;
        }
        Some(Command::Service {
            command:
                ServiceCommand::Check {
                    file,
                    workspace_root,
                    booking_facts,
                    deny_warnings,
                },
        }) => match service_plan::plan(
            file,
            service_plan::Options {
                workspace_root: workspace_root.as_deref(),
                ..Default::default()
            },
        ) {
            Ok(plan) => {
                let terminate = service_signals()?;
                let reports = service_plan::OwnerReports::new(|product, args| {
                    service_review_tool(&cli, product, args, &terminate)
                });
                let run = |product: &str, args: &[&OsStr]| reports.report(product, args);
                // Every part of the check reports before the command answers.
                let mut findings = Report::new(Vec::new());
                if let Err(report) =
                    service_plan::access_report::AccessReport::from(&plan).check_kept(&plan.file)
                {
                    findings.extend(report);
                }
                let pages = public_functions::check_pages(&plan).unwrap_or_else(|report| {
                    findings.extend(report);
                    None
                });
                let projects = match service_plan::check_projects(
                    plan.document(),
                    &plan.products,
                    service_plan::ReviewInspection::Needed,
                    &run,
                ) {
                    Ok(projects) => projects,
                    Err(report) => return refuse_service(report, format),
                };
                let functions = public_functions::check(&plan, booking_facts.as_deref(), None, run)
                    .unwrap_or_else(|report| {
                        findings.extend(report);
                        Vec::new()
                    });
                findings.extend(projects.findings);
                findings.extend(Report::new(plan.warnings));
                if findings.has_errors()
                    || (*deny_warnings
                        && registry_platform_config::has_denied_warnings(findings.diagnostics()))
                {
                    return refuse_service(findings, format);
                }
                let warnings = findings;
                match format {
                    ReportFormat::Human => {
                        print_service_warnings(&warnings)?;
                        reportln!("Checked service declaration {}", file.display());
                        print_profiles_not_stated(&projects.profiles_not_stated)?;
                        public_functions::print_functions(&functions)?;
                        if let Some(pages) = &pages {
                            public_functions::print_pages(pages)?;
                        }
                    }
                    ReportFormat::Json => {
                        let mut report =
                            public_functions::check_report(&warnings, &functions, pages.as_deref());
                        if !projects.profiles_not_stated.is_empty() {
                            report["profilesNotCompared"] = json!(projects.profiles_not_stated);
                        }
                        reportln!("{report}")
                    }
                }
            }
            Err(report) => return refuse_service(report, format),
        },
        Some(Command::Service {
            command:
                ServiceCommand::CheckConnections {
                    file,
                    deny_warnings,
                },
        }) => check_connections(file, *deny_warnings, format)?,
        Some(Command::Service {
            command:
                ServiceCommand::Plan {
                    file,
                    workspace_root,
                    dev_config,
                    session_routes,
                    session_route,
                    declaration_only,
                    deny_warnings,
                },
        }) => {
            let terminate = service_signals()?;
            let review_use = if dev_config.is_some() {
                service_plan::ReviewUse::Automatic
            } else {
                service_plan::ReviewUse::Standalone
            };
            let reports = service_plan::OwnerReports::new(|product, args| {
                service_review_tool(&cli, product, args, &terminate)
            });
            let run = |product: &str, args: &[&OsStr]| reports.report(product, args);
            let inspect: &service_plan::ReviewInspector<'_> = &|document, products| {
                service_plan::inspect_review_for(document, products, review_use, run)
            };
            let planned = service_plan::plan(
                file,
                service_plan::Options {
                    workspace_root: workspace_root.as_deref(),
                    dev_config: dev_config.as_deref(),
                    checked_routes: session_routes.as_deref(),
                    route_selections: session_route,
                    for_client: false,
                    inspect_review: (!declaration_only).then_some(inspect),
                },
            );
            let (plan, projects) = match planned {
                Ok(plan) if *declaration_only => (plan, service_plan::ProjectChecks::default()),
                Ok(plan) => {
                    let projects = service_plan::check_projects(
                        plan.document(),
                        &plan.products,
                        service_plan::ReviewInspection::Done,
                        &run,
                    );
                    match projects {
                        Ok(projects) if !projects.findings.has_errors() => (plan, projects),
                        Ok(service_plan::ProjectChecks { findings, .. }) | Err(findings) => {
                            return refuse_service(findings, format)
                        }
                    }
                }
                Err(report) if *declaration_only => return refuse_service(report, format),
                Err(report) => {
                    return refuse_service(
                        with_project_findings(report, file, workspace_root.as_deref(), &run),
                        format,
                    )
                }
            };
            if terminate.load(Ordering::Relaxed) {
                return Err(CliFailure::operational(
                    "service planning interrupted".into(),
                ));
            }
            let mut warnings = projects.findings;
            warnings.extend(Report::new(plan.warnings.clone()));
            if *deny_warnings
                && registry_platform_config::has_denied_warnings(warnings.diagnostics())
            {
                return refuse_service(warnings, format);
            }
            match format {
                ReportFormat::Human => {
                    print_service_warnings(&warnings)?;
                    reportln!("Resolved service declaration {}", file.display());
                    for review in plan.reviews() {
                        reportln!(
                            "BReg Action {} in {} uses Casework policy {} and context provider {}.",
                            review.action.as_str(),
                            review.breg_project.as_str(),
                            review.policy.as_str(),
                            review.context_provider.as_str(),
                        );
                    }
                    print_profiles_not_stated(&projects.profiles_not_stated)?;
                    if *declaration_only {
                        reportln!("The projects and their review connections were not checked. Run rstack service check to check them.");
                    }
                    reportln!("Use --format json to read the development and client inputs.");
                }
                ReportFormat::Json => {
                    // Serialized from the plan itself, which keeps the order
                    // of its members.
                    #[derive(serde::Serialize)]
                    #[serde(rename_all = "camelCase")]
                    struct PlanReport<'a> {
                        /// `false` when the plan rests on the declaration alone.
                        #[serde(skip_serializing_if = "Option::is_none")]
                        projects_checked: Option<bool>,
                        #[serde(flatten)]
                        plan: &'a service_plan::ServicePlan,
                        #[serde(skip_serializing_if = "Option::is_none")]
                        diagnostics: Option<serde_json::Value>,
                    }
                    let report = serde_json::to_string(&PlanReport {
                        projects_checked: declaration_only.then_some(false),
                        plan: &plan,
                        diagnostics: (!warnings.is_empty()).then(|| warnings.to_json_value()),
                    })
                    .map_err(|error| CliFailure::operational(error.to_string()))?;
                    reportln!("{report}")
                }
            }
        }
        Some(Command::Client {
            command: ClientCommand::Generate(arguments),
        }) => generate_client(&cli, arguments, format)?,
        Some(Command::Function { command }) => command.run(&cli)?,
        Some(Command::Identity { command }) => match command {
            IdentityCommand::Generate {
                target: IdentityTarget::Thunderid(arguments),
            } => {
                let inputs = arguments.inputs();
                let mut options = GenerateOptions {
                    deployment: arguments.deployment.clone(),
                    output: arguments.output.clone(),
                    inputs,
                    expected_issuer: arguments.expected_issuer.clone(),
                    session_runtime_config: arguments.session_runtime_config.clone(),
                    flow_runtime_config: arguments.flow_runtime_config.clone(),
                    reuse_keys_from: arguments.reuse_keys_from.clone(),
                    rotate_function_key: arguments.rotate_function_key.clone(),
                    retire_function_key: arguments.retire_function_key.clone(),
                };
                let terminate = service_signals()?;
                let summary = identity::generate_thunderid(
                    &mut options,
                    arguments.facts.clone(),
                    &|product| driven_tool(&cli, product),
                    |product, args| service_review_tool(&cli, product, args, &terminate),
                    |resolved, facts, breg| hosted_identity(&cli, resolved, facts, breg),
                )?;
                match format {
                    ReportFormat::Human => {
                        reportln!("{}", identity::generate_report_human(&summary, &options))
                    }
                    ReportFormat::Json => reportln!(
                        "{}",
                        identity::generate_report_json(&summary, &options.output, &options.inputs)
                    ),
                }
            }
            IdentityCommand::Check {
                file,
                facts,
                session_runtime_config,
                deny_warnings,
            } => {
                let outcome = identity::check(
                    file,
                    facts,
                    session_runtime_config.as_deref(),
                    *deny_warnings,
                    matches!(format, ReportFormat::Json),
                );
                reportln!("{}", outcome.text);
                if outcome.code != 0 {
                    return Err(CliFailure::reported(outcome.code));
                }
            }
        },
        Some(Command::Product(arguments)) => {
            let product = arguments
                .first()
                .and_then(|value| value.to_str())
                .ok_or("product name must be UTF-8")?;
            known_product(product)?;
            if let Some((help_format, path)) = product_help_request(arguments, format)? {
                product_help(product, help_format, &path)?;
            } else {
                dispatch_product(
                    &cli,
                    product,
                    &arguments[1..],
                    format_supplied,
                    forward_junit,
                )?;
            }
        }
    }
    Ok(())
}

fn check_connections(
    file: &std::path::Path,
    deny_warnings: bool,
    format: ReportFormat,
) -> Result<(), CliFailure> {
    use registry_platform_config::connections::{
        read_connections, ConnectionsCheckReport, CHECK_REPORT_API_VERSION, CHECK_REPORT_KIND,
    };

    let report = read_connections(file);
    let diagnostics = report.diagnostics();
    let (exit, status) = if diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == registry_platform_config::UNAVAILABLE_CODE)
    {
        (3, "operational-failure")
    } else if report.has_errors()
        || (deny_warnings && registry_platform_config::has_denied_warnings(diagnostics))
    {
        (1, "domain-refusal")
    } else {
        (0, "complete")
    };
    match format {
        ReportFormat::Human if diagnostics.is_empty() => {
            reportln!("Checked connection mappings {}", file.display());
            reportln!("{}", report.summary());
        }
        ReportFormat::Human => {
            write!(io::stderr().lock(), "{}", report.render_human()).map_err(|error| {
                CliFailure::operational(format!("cannot write report: {error}"))
            })?;
        }
        ReportFormat::Json => {
            let report = ConnectionsCheckReport {
                ok: exit == 0,
                command: "service-check-connections",
                status,
                api_version: CHECK_REPORT_API_VERSION,
                kind: CHECK_REPORT_KIND,
                version: registry_platform_buildinfo::DISPLAY_VERSION,
                diagnostics,
            };
            reportln!(
                "{}",
                serde_json::to_string(&report).map_err(|_| CliFailure::operational(
                    "cannot write connection check report".into()
                ))?
            );
        }
    }
    if exit == 0 {
        Ok(())
    } else {
        Err(CliFailure::reported(exit))
    }
}

/// The refusal of a service plan, with what the owning tools say about the
/// projects when the declaration names them. A project that its tool refuses
/// can also stop the plan itself. That is one mistake, so it is one finding.
fn with_project_findings(
    refusal: Report,
    file: &std::path::Path,
    workspace_root: Option<&std::path::Path>,
    run: &(impl Fn(
        &str,
        &[&OsStr],
    ) -> Result<service_plan::ReviewToolOutput, service_plan::ReviewToolFailure>
          + Sync),
) -> Report {
    // The refused declaration may name no usable project. Its own refusal
    // then says all there is to say.
    let Ok(plan) = service_plan::plan(
        file,
        service_plan::Options {
            workspace_root,
            ..Default::default()
        },
    ) else {
        return refusal;
    };
    let mut findings = match service_plan::check_projects(
        plan.document(),
        &plan.products,
        service_plan::ReviewInspection::Done,
        run,
    ) {
        Ok(projects) => projects.findings,
        Err(interrupted) => return interrupted,
    };
    let refused = findings
        .diagnostics()
        .iter()
        .filter(|finding| finding.severity == Severity::Error)
        .map(|finding| finding.path.clone())
        .collect::<Vec<_>>();
    findings.extend(Report::new(
        refusal
            .into_diagnostics()
            .into_iter()
            .filter(|finding| !refused.contains(&finding.path))
            .collect(),
    ));
    findings
}

fn print_service_warnings(warnings: &Report) -> Result<(), CliFailure> {
    if warnings.is_empty() {
        return Ok(());
    }
    write!(io::stderr().lock(), "{}", warnings.render_human())
        .map_err(|error| CliFailure::operational(format!("cannot write report: {error}")))
}

/// Name the products whose role profiles only their identity facts settle.
fn print_profiles_not_stated(products: &BTreeSet<String>) -> Result<(), CliFailure> {
    if !products.is_empty() {
        let names = products.iter().map(String::as_str).collect::<Vec<_>>();
        reportln!(
            "The access profiles that roles use in {} were not compared here. Check them with rstack identity check.",
            names.join(", ")
        );
    }
    Ok(())
}

fn refuse_service(report: Report, format: ReportFormat) -> Result<(), CliFailure> {
    let exit = if service_plan::review_tool_failure(&report).is_some() {
        3
    } else {
        1
    };
    match format {
        ReportFormat::Human => {
            write!(io::stderr().lock(), "{}", report.render_human()).map_err(|error| {
                CliFailure::operational(format!("cannot write report: {error}"))
            })?;
        }
        ReportFormat::Json => reportln!(
            "{}",
            json!({"ok": false, "diagnostics": report.to_json_value()})
        ),
    }
    Err(CliFailure::reported(exit))
}

fn generate_client(
    cli: &Cli,
    arguments: &ClientGenerate,
    format: ReportFormat,
) -> Result<(), CliFailure> {
    if arguments.service.is_none() && arguments.session_routes.is_some() {
        return Err(CliFailure::domain(
            "Checked Session route generation is unavailable. Use --route-prefix MEMBER=/PREFIX with the public path from the Session runtime configuration.".into(),
        ));
    }
    let service_arguments = match &arguments.service {
        Some(file) => match service_plan::plan(
            file,
            service_plan::Options {
                workspace_root: arguments.workspace_root.as_deref(),
                checked_routes: arguments.session_routes.as_deref(),
                route_selections: &arguments.session_route,
                for_client: true,
                ..Default::default()
            },
        ) {
            Ok(plan) => plan.client_arguments,
            Err(report) => return refuse_service(report, format),
        },
        None => None,
    };
    let node_missing = || {
        CliFailure::domain(
            "rstack.client.node-missing: install Node.js 24 or later, then run npm install @registrystack/client in the application project".into(),
        )
    };
    if first_path_binary("node").is_none() {
        return Err(node_missing());
    }
    let output = std::path::absolute(&arguments.output)
        .map_err(|error| CliFailure::operational(format!("cannot resolve output path: {error}")))?;
    let output_directory = output
        .ancestors()
        .skip(1)
        .find_map(|candidate| candidate.canonicalize().ok().filter(|path| path.is_dir()));
    let generator = output_directory
        .as_deref()
        .and_then(installed_client_generator)
        .ok_or_else(|| {
            CliFailure::domain(
                "rstack.client.generator-missing: run npm install @registrystack/client in the application project".into(),
            )
        })?;

    let mut command = ProcessCommand::new("node");
    let selected = selected_state(cli)?;
    if let Some((lease, selection, manifest)) = &selected {
        set_selected_generation_environment(&mut command, lease.path(), selection, manifest)?;
        for (variable, tool) in [
            ("RSTACK_BREGCTL_BIN", "bregctl"),
            ("RSTACK_ADAPTERCTL_BIN", "adapterctl"),
        ] {
            if !command
                .get_envs()
                .any(|(name, value)| name == variable && value.is_some())
            {
                // An absolute, unusable path also prevents older generators from
                // interpreting an absent override as permission to search PATH.
                command.env(variable, PathBuf::from("/dev/null").join(tool));
            }
        }
        inherit_invocation_lease(lease)?;
    } else {
        command.env_remove("RSTACK_GENERATION_DIR");
    }

    command.arg(generator);
    if let Some(service_arguments) = service_arguments {
        command.args(service_arguments);
    }
    for (flag, values) in [
        ("--register", arguments.register.as_slice()),
        ("--author-profile", arguments.author_profile.as_slice()),
        ("--route-prefix", arguments.route_prefix.as_slice()),
        ("--products", arguments.products.as_slice()),
    ] {
        for value in values {
            command.arg(flag).arg(value);
        }
    }
    let error = command.arg("--output").arg(&arguments.output).exec();
    if error.kind() == io::ErrorKind::NotFound {
        return Err(node_missing());
    }
    Err(CliFailure::operational(format!(
        "cannot launch registry-generate: {error}"
    )))
}

fn installed_client_generator(output_directory: &std::path::Path) -> Option<PathBuf> {
    #[derive(serde::Deserialize)]
    struct ClientPackage {
        name: String,
        bin: std::collections::BTreeMap<String, PathBuf>,
    }

    let mut manifests = output_directory
        .ancestors()
        .map(|directory| directory.join("node_modules/@registrystack/client/package.json"));
    // Stop at the first manifest, including an invalid one.
    let manifest = manifests.find(|path| {
        !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
    })?;
    let package_directory = manifest.parent()?.canonicalize().ok()?;
    let manifest = manifest.canonicalize().ok()?;
    if !manifest.starts_with(&package_directory) || !manifest.is_file() {
        return None;
    }
    let package: ClientPackage = serde_json::from_slice(&fs::read(manifest).ok()?).ok()?;
    let bin = package.bin.get("registry-generate")?;
    if package.name != "@registrystack/client" || bin.is_absolute() {
        return None;
    }
    let generator = package_directory.join(bin).canonicalize().ok()?;
    (generator.starts_with(&package_directory) && generator.is_file()).then_some(generator)
}

/// The tool of the selected release that writes a product's identity facts:
/// the product's `RSTACK_<PRODUCT>CTL_BIN` override when set, otherwise the
/// installed component.
fn driven_tool(cli: &Cli, product: &ProductSpec) -> Result<Option<DrivenTool>, Failure> {
    selected_tool(
        cli,
        product.variable,
        product.install_component,
        product.binary,
    )
}

fn selected_tool(
    cli: &Cli,
    variable: &str,
    component: Option<&str>,
    binary: &str,
) -> Result<Option<DrivenTool>, Failure> {
    if let Some(path) = std::env::var_os(variable) {
        let path = PathBuf::from(path);
        let path = if !path.is_absolute() && path.parent() == Some(std::path::Path::new("")) {
            std::env::var_os("PATH").and_then(|search| {
                std::env::split_paths(&search)
                    .map(|directory| directory.join(&path))
                    .find(|candidate| candidate.is_file())
            })
        } else {
            path.is_file().then_some(path)
        };
        let path = path
            .map(std::path::absolute)
            .transpose()
            .map_err(|error| Failure::Operational(format!("cannot resolve {variable}: {error}")))?;
        return Ok(path.map(|path| DrivenTool { path, _lease: None }));
    }
    let Some(component) = component else {
        return Ok(None);
    };
    let Some((lease, selection, _)) = selected_state(cli).map_err(|failure| {
        if failure.code == 1 {
            Failure::Domain(failure.message)
        } else {
            Failure::Operational(failure.message)
        }
    })?
    else {
        return Ok(None);
    };
    if !selection.components.iter().any(|name| name == component) {
        return Ok(None);
    }
    let tool = lease
        .path()
        .join("components")
        .join(component)
        .join(binary)
        .join(binary);
    Ok(tool.is_file().then_some(DrivenTool {
        path: tool,
        _lease: Some(lease),
    }))
}

fn service_review_tool(
    cli: &Cli,
    product: &str,
    args: &[&OsStr],
    terminate: &AtomicBool,
) -> Result<service_plan::ReviewToolOutput, service_plan::ReviewToolFailure> {
    use service_plan::ReviewToolFailure;
    if terminate.load(Ordering::Relaxed) {
        return Err(ReviewToolFailure::Interrupted);
    }
    let (variable, component, binary) = match product {
        // These products write no identity facts.
        "discovery" => ("RSTACK_DISCOVERYCTL_BIN", Some("discovery"), "discoveryctl"),
        "flow" => ("RSTACK_FLOW_BIN", Some("flow"), "flow"),
        product => identity::PRODUCTS
            .iter()
            .find(|spec| spec.name == product)
            .map(|spec| (spec.variable, spec.install_component, spec.binary))
            .ok_or(ReviewToolFailure::Unavailable)?,
    };
    let tool = selected_tool(cli, variable, component, binary)
        .map_err(|_| ReviewToolFailure::Failed)?
        .ok_or_else(|| ReviewToolFailure::not_found(variable))?;
    service_plan::run_review_tool(&tool.path, args, terminate)
}

fn service_signals() -> Result<Arc<AtomicBool>, CliFailure> {
    let terminate = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(signal, Arc::clone(&terminate)).map_err(|error| {
            CliFailure::operational(format!(
                "cannot install service inspection signal handler: {error}"
            ))
        })?;
    }
    Ok(terminate)
}

fn product_help_request(
    arguments: &[OsString],
    default_format: ReportFormat,
) -> Result<Option<(ReportFormat, Vec<String>)>, CliFailure> {
    let mut format = default_format;
    let mut path = Vec::new();
    let mut help = false;
    let mut values = arguments.iter().skip(1);
    while let Some(value) = values.next() {
        if value == "--" {
            if help {
                path.push("--".to_owned());
                path.extend(values.filter_map(|value| value.to_str().map(str::to_owned)));
            }
            break;
        }
        if value == "--help" {
            help = true;
        } else if value == "--format" {
            let value = values.next().ok_or("--format needs human or json")?;
            format = parse_report_format(value)?;
        } else if let Some(value) = value
            .to_str()
            .and_then(|text| text.strip_prefix("--format="))
        {
            format = parse_report_format(&OsString::from(value))?;
        } else if let Some(value) = value.to_str() {
            path.push(value.to_owned());
        }
    }
    // The installed companions own their command trees in the Flow workspace.
    if arguments.first().is_some_and(|product| product == "flow")
        && matches!(path.first().map(String::as_str), Some("host" | "runtime"))
    {
        return Ok(None);
    }
    if help
        && arguments
            .first()
            .is_some_and(|product| product == "evidence")
        && path.first().is_some_and(|command| command == "runtime")
        && path.len() > 1
    {
        return Ok(None);
    }
    Ok(help.then_some((format, path)))
}

fn parse_report_format(value: &OsString) -> Result<ReportFormat, CliFailure> {
    match value.to_str() {
        Some("human" | "text") => Ok(ReportFormat::Human),
        Some("json") => Ok(ReportFormat::Json),
        _ => Err("--format must be human or json".into()),
    }
}

fn product_help(product: &str, format: ReportFormat, path: &[String]) -> Result<(), CliFailure> {
    let entrypoint = match product {
        "breg" => "bregctl",
        "casework" => "caseworkctl",
        "discovery" => "discoveryctl",
        "evidence" => "evidencectl",
        "manifest" => "manifest",
        "notifications" => "notificationsctl",
        "document-generation" => "registry-document-generation",
        "booking" => "bookingctl",
        "adapter" => "adapterctl",
        "documents" => "documentsctl",
        "flow" => "flow",
        _ => return Err(format!("unknown component {product}").into()),
    };
    let catalog: Value = serde_json::from_str(include_str!("../../registry-cli-docs/catalog.json"))
        .map_err(|error| format!("offline command catalogue is invalid: {error}"))?;
    let mut reference = catalog["binaries"]
        .as_array()
        .and_then(|commands| {
            commands
                .iter()
                .find(|command| command["name"] == entrypoint)
        })
        .cloned()
        .ok_or_else(|| format!("offline command catalogue lacks {product}"))?;
    rewrite_reference(&mut reference, entrypoint, &format!("rstack {product}"));
    reference["name"] = Value::String(product.to_owned());
    if product == "flow" {
        reference["long_about"] = Value::String(format!(
            "{}\nUse rstack flow host --help for installed product bindings and \
             rstack flow runtime --help for standalone execution.",
            reference["about"].as_str().unwrap_or_default()
        ));
    }
    for token in path {
        if token.starts_with('-') {
            return Err(format!("unknown offline help option {token}").into());
        }
        let Some(child) = reference["subcommands"]
            .as_array()
            .and_then(|commands| {
                commands
                    .iter()
                    .find(|command| command["name"].as_str() == Some(token.as_str()))
            })
            .cloned()
        else {
            return Err(
                format!("unknown or surplus action {token} for offline {product} help").into(),
            );
        };
        reference = child;
    }
    match format {
        ReportFormat::Human => {
            reportln!("{}", help_text(&reference));
        }
        ReportFormat::Json => reportln!(
            "{}",
            json!({"schema_version":"registry.rstack.help.v1","command":reference})
        ),
    }
    Ok(())
}

/// One command of the offline catalogue, laid out as its own `--help` is.
fn help_text(command: &Value) -> String {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    // The long text opens with the short one and adds what it leaves out,
    // such as that a command cannot be undone.
    let about = command["long_about"]
        .as_str()
        .map_or_else(|| text(&command["about"]), str::to_owned);
    let mut lines = vec![
        format!("{}: {about}", text(&command["invocation"])),
        String::new(),
        format!("Usage: {}", text(&command["usage"])),
    ];
    let entries = |member: &str| command[member].as_array().cloned().unwrap_or_default();
    let commands = entries("subcommands");
    if !commands.is_empty() {
        lines.extend([String::new(), "Commands:".into()]);
        let names: Vec<String> = commands.iter().map(|entry| text(&entry["name"])).collect();
        let width = names.iter().map(String::len).max().unwrap_or_default();
        lines.extend(
            names
                .iter()
                .zip(&commands)
                .map(|(name, entry)| format!("  {name:width$}  {}", text(&entry["about"]))),
        );
    }
    for (title, member) in [("Arguments", "arguments"), ("Options", "options")] {
        let entries = entries(member);
        if entries.is_empty() {
            continue;
        }
        lines.extend([String::new(), format!("{title}:")]);
        for entry in &entries {
            let mut about = vec![text(&entry["description"])];
            for (label, member) in [
                ("default", "default_values"),
                ("allowed", "possible_values"),
            ] {
                let values: Vec<&str> = entry[member]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                if !values.is_empty() {
                    about.push(format!("[{label}: {}]", values.join(", ")));
                }
            }
            if let Some(name) = entry["environment"].as_str() {
                about.push(format!("[environment: {name}]"));
            }
            lines.push(format!("  {}", text(&entry["display"])));
            lines.push(format!("      {}", about.join(" ").trim_start()));
        }
    }
    lines.join("\n")
}

fn rewrite_reference(value: &mut Value, private: &str, public: &str) {
    match value {
        Value::String(text)
            if !matches!(private, "manifest" | "flow") && text.contains(private) =>
        {
            *text = text.replace(private, public);
        }
        Value::Array(items) => {
            for item in items {
                rewrite_reference(item, private, public);
            }
        }
        Value::Object(fields) => {
            if private == "flow"
                && fields
                    .get("display")
                    .is_some_and(|v| v == "--format <FORMAT>")
            {
                fields.insert("default_values".into(), json!(["human"]));
                fields.insert("possible_values".into(), json!(["human", "json"]));
            }
            for (name, item) in fields.iter_mut() {
                if matches!(private, "manifest" | "flow")
                    && matches!(name.as_str(), "invocation" | "usage")
                {
                    if let Value::String(text) = item {
                        if let Some(rest) = text.strip_prefix(private) {
                            if rest.is_empty() || rest.starts_with(' ') {
                                *text = format!("{public}{rest}");
                            }
                        }
                    }
                }
                rewrite_reference(item, private, public);
            }
        }
        _ => {}
    }
}

fn unknown_component(name: &str) -> String {
    if name == "coordinator" {
        return "Coordinator is retired. Keep existing cases on their original installation."
            .into();
    }
    format!("unknown component {name}")
}

fn known_product(product: &str) -> Result<(), String> {
    if PRODUCTS.contains(&product) {
        Ok(())
    } else {
        Err(unknown_component(product))
    }
}

fn known_component(component: &str) -> Result<(), String> {
    if component_names().any(|known| known == component) {
        Ok(())
    } else {
        Err(unknown_component(component))
    }
}

fn home_directory() -> Result<PathBuf, CliFailure> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            CliFailure::operational("HOME is required for the default installation paths".into())
        })
}

fn default_install_root() -> Result<PathBuf, CliFailure> {
    Ok(home_directory()?.join(install::DEFAULT_INSTALL_ROOT))
}

fn default_bin_dir() -> Result<PathBuf, CliFailure> {
    Ok(home_directory()?.join(install::DEFAULT_BIN_DIR))
}

fn installation_paths(cli: &Cli) -> Result<(PathBuf, PathBuf), CliFailure> {
    let install_root = match &cli.install_root {
        Some(path) => path.clone(),
        None => default_install_root()?,
    };
    let bin_dir = match &cli.bin_dir {
        Some(path) => path.clone(),
        None => default_bin_dir()?,
    };
    Ok((install_root, bin_dir))
}

fn manager_options(cli: &Cli) -> Result<install::ManagerOptions, CliFailure> {
    let (install_root, bin_dir) = installation_paths(cli)?;
    Ok(install::ManagerOptions {
        install_root,
        bin_dir,
        asset_dir: cli.asset_dir.clone(),
        check_publisher: publisher::check,
    })
}

fn update_summary(report: &install::UpdateReport) -> String {
    format!(
        "{} {} to {} with {} component(s), {} bytes to download{}",
        if report.dry_run {
            "Preview update from"
        } else if report.current_release != report.target_release {
            "Updated from"
        } else {
            "Already at"
        },
        report.current_release,
        report.target_release,
        report.components.len(),
        report.download_bytes,
        if report.added_components.is_empty() {
            String::new()
        } else {
            format!("; added: {}", report.added_components.join(", "))
        }
    )
}

fn checked_publisher(signed_at: &Timestamp) -> String {
    format!(
        "Publisher: checked, signed on {}",
        signed_at.strftime("%Y-%m-%d")
    )
}

fn report_publisher(report: &PublisherReport) -> Result<(), CliFailure> {
    match &report.signed_at {
        Some(signed_at) => reportln!("{}", checked_publisher(signed_at)),
        None => reportln!("Publisher: NOT CHECKED"),
    }
    for warning in &report.warnings {
        writeln!(io::stderr().lock(), "rstack: warning: {warning}")
            .map_err(|error| CliFailure::operational(format!("cannot write warning: {error}")))?;
    }
    Ok(())
}

fn manager_failure(error: install::ManagerError) -> CliFailure {
    match error.class {
        install::ManagerErrorClass::Domain => CliFailure::domain(error.message),
        install::ManagerErrorClass::Operational => CliFailure::operational(error.message),
    }
}

fn selected_state(
    cli: &Cli,
) -> Result<
    Option<(
        InvocationLease,
        install::InstalledSelection,
        ReleaseManifest,
    )>,
    CliFailure,
> {
    let (install_root, bin_dir) = installation_paths(cli)?;
    let store = GenerationStore::new(install_root, bin_dir);
    if !store.has_installation().map_err(CliFailure::operational)? {
        return Ok(None);
    }
    let lease = store.acquire_current().map_err(CliFailure::operational)?;
    let selection = install::read_selection(lease.path()).map_err(CliFailure::operational)?;
    let manifest_path = lease.path().join("manifest.json");
    let metadata = fs::metadata(&manifest_path).map_err(|error| {
        CliFailure::operational(format!("cannot inspect selected release: {error}"))
    })?;
    if metadata.len() > 16 * 1024 * 1024 {
        return Err(CliFailure::operational(
            "selected release manifest exceeds 16 MiB".into(),
        ));
    }
    let raw = fs::read(&manifest_path).map_err(|error| {
        CliFailure::operational(format!("cannot read selected release: {error}"))
    })?;
    let manifest = ReleaseManifest::parse(&raw).map_err(CliFailure::operational)?;
    if manifest.release.tag != selection.release || manifest.components.release != selection.release
    {
        return Err(CliFailure::operational(
            "selected release identity differs from installed component selection".into(),
        ));
    }
    Ok(Some((lease, selection, manifest)))
}

fn list_components(cli: &Cli, format: ReportFormat) -> Result<(), CliFailure> {
    let names = component_names;
    let selected = selected_state(cli)?;
    let Some((lease, selection, manifest)) = selected else {
        let components: Vec<Value> = names()
            .map(|name| {
                json!({
                    "name":name,
                    "installed":false,
                    "available":null,
                    "version":null,
                    "entrypoint":null,
                    "path":null,
                    "capabilities":null
                })
            })
            .collect();
        match format {
            ReportFormat::Human => {
                reportln!("No installation selected.");
                for name in names() {
                    reportln!("  {name}: availability unknown, version unavailable, path none");
                }
            }
            ReportFormat::Json => reportln!(
                "{}",
                json!({"schema_version":"registry.rstack.components.v1","release":null,"generation":null,"components":components})
            ),
        }
        return Ok(());
    };
    let components: Vec<Value> = names()
        .map(|name| {
            let component = manifest.components.components.get(name);
            let payload =
                component.and_then(|component| component.platforms.get(&selection.platform));
            let available = payload.is_some();
            let installed = available
                && selection
                    .components
                    .iter()
                    .any(|selected| selected.as_str() == name);
            let path = installed.then(|| {
                let entrypoint = &component.expect("available component exists").entrypoint;
                lease
                    .path()
                    .join("components")
                    .join(name)
                    .join(entrypoint)
                    .join(entrypoint)
            });
            json!({
                "name":name,
                "installed":installed,
                "available":available,
                "version":available.then_some(&manifest.release.version),
                "entrypoint":component.map(|component| &component.entrypoint),
                "path":path,
                "capabilities":payload.map(|payload| &payload.capabilities)
            })
        })
        .collect();
    match format {
        ReportFormat::Human => {
            reportln!(
                "Selected release: {} ({})",
                selection.release,
                lease.generation().name()
            );
            for item in &components {
                let name = item["name"].as_str().unwrap_or("unknown");
                let state = if item["installed"] == true {
                    "installed"
                } else if item["available"] == true {
                    "available"
                } else {
                    "unavailable"
                };
                let version = item["version"].as_str().unwrap_or("unavailable");
                let path = item["path"].as_str().unwrap_or("none");
                reportln!("  {name}: {state}, version {version}, path {path}");
            }
        }
        ReportFormat::Json => reportln!(
            "{}",
            json!({"schema_version":"registry.rstack.components.v1","release":selection.release,"generation":lease.generation().name(),"platform":selection.platform,"components":components})
        ),
    }
    Ok(())
}

fn doctor(cli: &Cli, format: ReportFormat) -> Result<(), CliFailure> {
    let (install_root, bin_dir) = installation_paths(cli)?;
    let store = GenerationStore::new(&install_root, &bin_dir);
    let mut problems = Vec::new();
    let selected = match selected_state(cli) {
        Ok(selected) => selected,
        Err(error) => {
            problems.push(error.message);
            None
        }
    };
    if selected.is_none() && problems.is_empty() {
        problems.push("no Registry Stack installation is selected".into());
    }
    let expected_link = store
        .public_link_target()
        .map_err(CliFailure::operational)?;
    let public_link = store.public_link();
    match fs::symlink_metadata(&public_link) {
        Ok(metadata) if metadata.file_type().is_symlink() => match fs::read_link(&public_link) {
            Ok(target) if target == expected_link => {}
            Ok(_) => problems.push("public rstack path is not owned by this installation".into()),
            Err(error) => problems.push(format!("cannot read public rstack link: {error}")),
        },
        Ok(_) => problems.push("public rstack path is occupied by another file".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            problems.push("public rstack link is missing".into())
        }
        Err(error) => problems.push(format!("cannot inspect public rstack path: {error}")),
    }
    if let Some(first) = first_path_binary("rstack") {
        if fs::canonicalize(&first).ok() != fs::canonicalize(&public_link).ok() {
            problems.push(format!(
                "another rstack shadows the selected launcher at {}",
                first.display()
            ));
        }
    }
    let mut notes = Vec::new();
    let mut signed_at = None;
    if let Some((lease, selection, _)) = &selected {
        let options = manager_options(cli)?;
        match install::check_saved_publisher(&options, lease.path()) {
            Ok(Some(time)) => signed_at = Some(time),
            Ok(None) => {
                let [command, asset_dir] =
                    options.publisher_steps(&selection.release, &selection.components);
                notes.push(format!("Publisher: not checked. {command}"));
                notes.push(asset_dir);
            }
            Err(message) => problems.push(message),
        }
    }
    let release = selected
        .as_ref()
        .map(|(_, selection, _)| &selection.release);
    let generation = selected
        .as_ref()
        .map(|(lease, _, _)| lease.generation().name());
    let components = selected
        .as_ref()
        .map(|(_, selection, _)| &selection.components);
    let ok = problems.is_empty();
    let report = json!({
        "schema_version":"registry.rstack.doctor.v1",
        "status":if ok {"ok"} else {"refused"},
        "release":release,
        "generation":generation,
        "paths":{"install_root":install_root,"bin_dir":bin_dir,"public_link":public_link},
        "components":components,
        "publisher":if signed_at.is_some() {"checked"} else {"not-checked"},
        "signed_at":signed_at,
        "problems":problems,
        "notes":notes,
    });
    match format {
        ReportFormat::Human => {
            if ok {
                reportln!(
                    "Registry Stack installation is healthy: {}",
                    release.unwrap()
                );
                if let Some(signed_at) = &signed_at {
                    reportln!("{}", checked_publisher(signed_at));
                }
                for note in &notes {
                    reportln!("{note}");
                }
            } else {
                for problem in &problems {
                    writeln!(io::stderr().lock(), "rstack: {problem}").map_err(|error| {
                        CliFailure::operational(format!("cannot write diagnosis: {error}"))
                    })?;
                }
            }
        }
        ReportFormat::Json => {
            write_stdout(format_args!("{report}"))?;
        }
    }
    if ok {
        Ok(())
    } else {
        Err(CliFailure::reported(1))
    }
}

fn first_path_binary(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// The hidden subcommand under which a hosting product CLI runs the
/// development runner; `registry_rstack_dev::COMMAND` names the same one.
const DEV_RUNNER_COMMAND: &str = "rstack-dev";

/// A product whose CLI hosts the development runner.
struct DevHost {
    component: &'static str,
    tool: &'static str,
    tool_variable: &'static str,
    runtime_variable: &'static str,
}

const BREG_DEV_HOST: DevHost = DevHost {
    component: "breg",
    tool: "bregctl",
    tool_variable: "RSTACK_BREGCTL_BIN",
    runtime_variable: "RSTACK_BREG_BIN",
};

/// The hosting products in the order that picks the host. The first one a
/// plan lists hosts `check` and `start`, because the plan needs that CLI
/// anyway. The first one available hosts `status`, `token` and `stop`: a run
/// keeps its state in its run directory, so any host of the same release
/// serves a run another host started.
const DEV_HOSTS: [DevHost; 9] = [
    BREG_DEV_HOST,
    DevHost {
        component: "casework",
        tool: "caseworkctl",
        tool_variable: "RSTACK_CASEWORKCTL_BIN",
        runtime_variable: "RSTACK_CASEWORK_BIN",
    },
    DevHost {
        component: "evidence",
        tool: "evidencectl",
        tool_variable: "RSTACK_EVIDENCECTL_BIN",
        runtime_variable: "RSTACK_EVIDENCE_BIN",
    },
    DevHost {
        component: "notifications",
        tool: "notificationsctl",
        tool_variable: "RSTACK_NOTIFICATIONSCTL_BIN",
        runtime_variable: "RSTACK_NOTIFICATIONS_BIN",
    },
    DevHost {
        component: "booking",
        tool: "bookingctl",
        tool_variable: "RSTACK_BOOKINGCTL_BIN",
        runtime_variable: "RSTACK_BOOKING_BIN",
    },
    DevHost {
        component: "documents",
        tool: "documentsctl",
        tool_variable: "RSTACK_DOCUMENTSCTL_BIN",
        runtime_variable: "RSTACK_DOCUMENTS_BIN",
    },
    DevHost {
        component: "adapter",
        tool: "adapterctl",
        tool_variable: "RSTACK_ADAPTERCTL_BIN",
        runtime_variable: "RSTACK_ADAPTER_BIN",
    },
    DevHost {
        component: "document-generation",
        tool: "registry-document-generation",
        tool_variable: "RSTACK_DOCUMENT_GENERATION_BIN",
        runtime_variable: "RSTACK_DOCUMENT_GENERATION_BIN",
    },
    DevHost {
        component: "discovery",
        tool: "discoveryctl",
        tool_variable: "RSTACK_DISCOVERYCTL_BIN",
        runtime_variable: "RSTACK_DISCOVERY_BIN",
    },
];

/// The project binaries a development action uses.
struct DevNeeds {
    /// Products whose binaries the project action needs, the host first.
    /// An empty inventory uses a fallback host. `None` serves an action
    /// without a project, such as stopping a run or checking an owner report.
    products: Option<Vec<&'static DevHost>>,
    /// Only the host's tool must be present for check and issuer. The runner
    /// diagnoses unavailable tools for other listed products.
    host_only: bool,
    /// `start` runs services, so it needs each product's runtime as well.
    services: bool,
}

impl DevNeeds {
    /// Run-ID and owner-report actions need any host and no other binary.
    fn any_host() -> Self {
        Self {
            products: None,
            host_only: false,
            services: false,
        }
    }

    /// `check` and `issuer` require only their host. The runner reports an
    /// unavailable tool for another token-verifying product at its plan entry.
    fn check(project: &std::path::Path) -> Self {
        let mut products = plan_dev_products(project);
        let host = products.first().map(|product| product.component);
        // The runner inspects identity facts only for token-verifying products
        // (Product::verifies_tokens). Discovery serves anonymously.
        products
            .retain(|product| product.component != "discovery" || Some(product.component) == host);
        Self {
            products: Some(products),
            host_only: true,
            services: false,
        }
    }

    /// `start` needs the tool and runtime of every product the plan lists.
    fn start(project: &std::path::Path) -> Self {
        Self {
            products: Some(plan_dev_products(project)),
            host_only: false,
            services: true,
        }
    }

    /// `export-preview` checks and builds with every product's tool, and
    /// starts no service.
    fn export_preview(project: &std::path::Path) -> Self {
        Self {
            products: Some(plan_dev_products(project)),
            host_only: false,
            services: false,
        }
    }

    fn required_products(&self) -> &[&'static DevHost] {
        let products = self.products.as_deref().unwrap_or_default();
        if self.host_only {
            &products[..products.len().min(1)]
        } else {
            products
        }
    }

    fn override_variables(&self, host: &DevHost) -> Vec<&'static str> {
        match self.products.as_deref() {
            Some([]) => vec![host.tool_variable],
            Some(products) => self.variables(products),
            None => Vec::new(),
        }
    }

    /// The binary override variables for these products, the host's tool first.
    fn variables(&self, products: &[&'static DevHost]) -> Vec<&'static str> {
        products
            .iter()
            .flat_map(|product| {
                std::iter::once(product.tool_variable).chain(
                    (self.services && product.runtime_variable != product.tool_variable)
                        .then_some(product.runtime_variable),
                )
            })
            .collect()
    }
}

/// The hosting products the project's inventory names, in hosting order: the
/// product kinds under dev.yaml `products`, or else those of the sibling
/// service.yaml when dev.yaml only gives `audiences`. A missing, unreadable,
/// oversized or unparsable plan, or one without an inventory, lists none: the
/// first available host then reports the real plan error, with the positioned
/// diagnostics every product gives for a malformed configuration file.
fn plan_dev_products(project: &std::path::Path) -> Vec<&'static DevHost> {
    use registry_platform_yaml::{NodeValue, Reader, MAXIMUM_DOCUMENT_BYTES};
    use std::io::Read;
    let limit = MAXIMUM_DOCUMENT_BYTES as u64;
    let file = project.join("dev.yaml");
    let mut bytes = Vec::new();
    let read = std::fs::File::open(&file)
        .and_then(|handle| handle.take(limit + 1).read_to_end(&mut bytes));
    if read.is_err() || bytes.len() as u64 > limit {
        return Vec::new();
    }
    let Ok(Some(root)) = Reader::new(file.display().to_string()).scan(&bytes) else {
        return Vec::new();
    };
    match root.pointer("/products").map(|node| &node.value) {
        Some(NodeValue::Mapping(_)) => DEV_HOSTS
            .iter()
            .filter(|host| {
                root.pointer(&format!("/products/{}", host.component))
                    .is_some()
            })
            .collect(),
        None if root.pointer("/audiences").is_some() => {
            let Ok(kinds) = service_plan::development_product_kinds(project) else {
                return Vec::new();
            };
            DEV_HOSTS
                .iter()
                .filter(|host| kinds.contains(&host.component))
                .collect()
        }
        _ => Vec::new(),
    }
}

/// The refusal when no host is available for an action that any host serves.
fn no_dev_host(managed: bool) -> CliFailure {
    let installs = DEV_HOSTS
        .iter()
        .map(|host| format!("rstack install {}", host.component))
        .collect::<Vec<_>>()
        .join(" or ");
    if managed {
        return CliFailure {
            no_dev_host: true,
            ..CliFailure::domain(format!(
                "no installed component can run rstack dev; run {installs}"
            ))
        };
    }
    let overrides = DEV_HOSTS
        .iter()
        .map(|host| host.tool_variable)
        .collect::<Vec<_>>()
        .join(" or ");
    CliFailure {
        no_dev_host: true,
        ..CliFailure::domain(format!(
            "without a managed installation, run {installs}, or set an existing source binary override: {overrides}"
        ))
    }
}

/// The refusal of a project whose service has nothing a run can start.
fn flow_only_refusal(project: &std::path::Path) -> Option<CliFailure> {
    let report = service_plan::development_product_kinds(project).err()?;
    let finding = report
        .diagnostics()
        .iter()
        .find(|finding| finding.code == "rstack.service.dev-product")?;
    Some(CliFailure::domain(format!(
        "{} {}",
        finding.message, finding.suggested_action
    )))
}

/// `rstack help dev`: the development commands' help, offline.
fn dev_help(format: ReportFormat) -> Result<(), CliFailure> {
    let mut root = command();
    root.build();
    let dev = root.find_subcommand_mut("dev").expect("the dev command");
    match format {
        ReportFormat::Human => reportln!("{}", dev.render_long_help()),
        ReportFormat::Json => {
            let subcommands: Vec<_> = dev
                .get_subcommands()
                .map(|sub| {
                    json!({
                        "name": sub.get_name(),
                        "invocation": format!("rstack dev {}", sub.get_name()),
                        "about": sub.get_about().map(ToString::to_string),
                    })
                })
                .collect();
            reportln!(
                "{}",
                json!({"schema_version":"registry.rstack.help.v1","command":{
                    "name":"dev","invocation":"rstack dev",
                    "about":dev.get_about().map(ToString::to_string),
                    "subcommands":subcommands}})
            );
        }
    }
    Ok(())
}

fn admit_dev(action: &DevCommand, format: ReportFormat) -> Result<(), CliFailure> {
    if !matches!(
        action,
        DevCommand::Check {
            owner_report: None,
            ..
        } | DevCommand::Start { .. }
            | DevCommand::Issuer { .. }
            | DevCommand::ExportPreview { .. }
    ) {
        return Ok(());
    }
    // The hosted commands also enforce this when called directly.
    let (code, message, fix) = match declared(None) {
        Err(error) => (
            error.code(),
            error.message(),
            "Unset REGISTRY_STACK_POSTURE, or set it to development.",
        ),
        Ok(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Environment,
        }) => (
            "platform.posture.conflict",
            "rstack dev runs development processes",
            "Unset REGISTRY_STACK_POSTURE, or set it to development.",
        ),
        Ok(_) => return Ok(()),
    };

    if matches!(
        action,
        DevCommand::Start { .. } | DevCommand::Issuer { .. } | DevCommand::ExportPreview { .. }
    ) {
        return Err(format!("{code}: {message}. {fix}").into());
    }

    let report = Report::new(vec![Diagnostic::error(code, "", message, fix)]);
    match format {
        ReportFormat::Json => {
            // Keep the hosted dev-check report shape without loading a product host.
            let envelope = json!({
                "ok": false,
                "command": "dev-check",
                "status": "usage-error",
                "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
                "kind": "BRegCtlReport",
                "version": registry_platform_buildinfo::DISPLAY_VERSION,
                "diagnostics": report.to_json_value(),
            });
            reportln!("{envelope}");
        }
        ReportFormat::Human => {
            write!(io::stderr().lock(), "{}", report.render_human()).map_err(|error| {
                CliFailure::operational(format!("cannot write report: {error}"))
            })?;
        }
    }
    Err(CliFailure::reported(2))
}

fn source_dev_override(variable: &str) -> Option<PathBuf> {
    std::env::var_os(variable)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn source_dev_binary(variable: &str) -> Option<PathBuf> {
    source_dev_override(variable).filter(|path| path.is_file())
}

/// Compare only the overrides this action could use against the environment
/// already projected from the selected generation.
fn conflicting_dev_overrides(
    command: &ProcessCommand,
    variables: Vec<&'static str>,
) -> Vec<&'static str> {
    variables
        .into_iter()
        .filter_map(|variable| {
            let supplied = source_dev_override(variable)?;
            let selected = command
                .get_envs()
                .find(|(name, _)| *name == std::ffi::OsStr::new(variable))
                .and_then(|(_, path)| path)
                .and_then(|path| fs::canonicalize(path).ok());
            match (supplied.canonicalize(), selected) {
                (Ok(supplied), Some(selected)) if supplied == selected => None,
                _ => Some(variable),
            }
        })
        .collect()
}

fn hosted_identity(
    cli: &Cli,
    options: &GenerateOptions,
    facts: &[PathBuf],
    breg: Option<identity::BregInspection<'_>>,
) -> Result<registry_thunderid_tooling::identity_generate::Summary, Failure> {
    let as_failure = |error: CliFailure| {
        if error.code == 1 {
            Failure::Domain(error.message)
        } else {
            Failure::Operational(error.message)
        }
    };
    let (host, lease) = resolve_dev_host(cli, &DevNeeds::any_host()).map_err(as_failure)?;
    if let Some(lease) = &lease {
        inherit_invocation_lease(lease).map_err(as_failure)?;
    }
    let mut command = identity::tool_command(std::path::Path::new(host.get_program()));
    command
        .args([DEV_RUNNER_COMMAND, "hosted-function-identity"])
        .arg("--deployment")
        .arg(&options.deployment)
        .arg("--output")
        .arg(&options.output)
        .stderr(std::process::Stdio::inherit());
    for path in facts {
        command.arg("--facts").arg(path);
    }
    if let Some(breg) = breg {
        command
            .arg("--bregctl")
            .arg(breg.tool)
            .arg("--breg-project")
            .arg(breg.project)
            .arg("--breg-revision")
            .arg(breg.revision);
        if breg.production {
            command.arg("--breg-production");
        }
    }
    if let Some(issuer) = &options.expected_issuer {
        command.arg("--expected-issuer").arg(issuer);
    }
    if let Some(runtime) = &options.session_runtime_config {
        command.arg("--session-runtime-config").arg(runtime);
    }
    if let Some(runtime) = &options.flow_runtime_config {
        command.arg("--flow-runtime-config").arg(runtime);
    }
    if let Some(previous) = &options.reuse_keys_from {
        command.arg("--reuse-keys-from").arg(previous);
    }
    if let Some(client) = &options.rotate_function_key {
        command.arg("--rotate-function-key").arg(client);
    }
    if !options.retire_function_key.is_empty() {
        command
            .arg("--retire-function-key")
            .args(&options.retire_function_key);
    }
    let result = command.output().map_err(|error| {
        Failure::Operational(format!("cannot run the function identity host: {error}"))
    })?;
    if !result.status.success() {
        let code = result.status.code().unwrap_or(3);
        // The host wrote its message to the inherited stderr. A JSON caller
        // still gets the one error object on stdout, with the host's exit code.
        let code = if matches!(cli.format.first(), Some(ReportFormat::Json)) {
            emit_failure(
                code,
                "the function identity host refused; its message is on stderr",
                true,
            )
        } else {
            code
        };
        return Err(Failure::Reported(code));
    }
    serde_json::from_slice(&result.stdout).map_err(|_| {
        Failure::Operational("the function identity host did not return a summary".to_owned())
    })
}

fn resolve_dev_host(
    cli: &Cli,
    needs: &DevNeeds,
) -> Result<(ProcessCommand, Option<InvocationLease>), CliFailure> {
    let selected = selected_state(cli)?;
    let required_products = needs.required_products();
    let required_variables = needs.variables(required_products);
    let resolved = if let Some((lease, selection, manifest)) = selected {
        let installed = |component: &str| selection.components.iter().any(|name| name == component);
        let host_path = |host: &DevHost| {
            lease
                .path()
                .join("components")
                .join(host.component)
                .join(host.tool)
                .join(host.tool)
        };
        let (host, executable) = if let Some(&first) = required_products.first() {
            for product in required_products {
                if !installed(product.component) {
                    return Err(CliFailure::domain(format!(
                        "component {component} is missing; run rstack install {component}",
                        component = product.component
                    )));
                }
            }
            let executable = host_path(first);
            if !executable.is_file() {
                return Err(CliFailure::operational(format!(
                    "selected {} component lacks its {} binary",
                    first.component, first.tool
                )));
            }
            (first, executable)
        } else {
            DEV_HOSTS
                .iter()
                .filter(|host| installed(host.component))
                .find_map(|host| {
                    let executable = host_path(host);
                    executable.is_file().then_some((host, executable))
                })
                .ok_or_else(|| no_dev_host(true))?
        };
        let mut command = ProcessCommand::new(executable);
        set_selected_generation_environment(&mut command, lease.path(), &selection, &manifest)?;
        let missing: Vec<_> = required_variables
            .into_iter()
            .filter(|variable| {
                !command
                    .get_envs()
                    .any(|(name, value)| name == std::ffi::OsStr::new(variable) && value.is_some())
            })
            .collect();
        if !missing.is_empty() {
            return Err(CliFailure::operational(format!(
                "selected release lacks development binaries for {}",
                missing.join(", ")
            )));
        }
        let conflicts = conflicting_dev_overrides(&command, needs.override_variables(host));
        if !conflicts.is_empty() {
            return Err(CliFailure::domain(format!(
                "binary overrides conflict with selected release {}. To use the managed release, unset {}. For a source-only run, select an empty --install-root.",
                manifest.release.tag,
                conflicts.join(" ")
            )));
        }
        (command, Some(lease))
    } else {
        let missing: Vec<_> = required_variables
            .into_iter()
            .filter(|variable| source_dev_binary(variable).is_none())
            .collect();
        if !missing.is_empty() {
            return Err(CliFailure::domain(format!(
                "without a managed installation, run rstack install {}, or set existing source binary overrides: {}",
                required_products
                    .iter()
                    .filter(|product| missing.iter().any(|variable| {
                        *variable == product.tool_variable || *variable == product.runtime_variable
                    }))
                    .map(|product| product.component)
                    .collect::<Vec<_>>()
                    .join(" "),
                missing.join(", ")
            )));
        }
        let host = match required_products.first() {
            Some(first) => source_dev_binary(first.tool_variable),
            None => DEV_HOSTS
                .iter()
                .find_map(|host| source_dev_binary(host.tool_variable)),
        }
        .ok_or_else(|| no_dev_host(false))?;
        (ProcessCommand::new(host), None)
    };

    Ok(resolved)
}

fn dispatch_dev(cli: &Cli, action: &DevCommand, format: ReportFormat) -> Result<(), CliFailure> {
    admit_dev(action, format)?;
    let option = |name: &str, value: &std::ffi::OsStr| {
        let mut option = OsString::from(format!("--{name}="));
        option.push(value);
        option
    };
    let (name, mut options, target, database_url, needs) = match action {
        DevCommand::Check {
            project,
            owner_report,
            owner_report_format,
            deny_warnings,
        } => {
            let mut options = deny_warnings
                .then(|| OsString::from("--deny-warnings"))
                .into_iter()
                .collect::<Vec<_>>();
            if let (Some(file), Some(format)) = (owner_report, owner_report_format) {
                options.push(option("owner-report-format", format.as_ref()));
                (
                    "check",
                    options,
                    file.as_os_str(),
                    None,
                    DevNeeds::any_host(),
                )
            } else {
                let project = project
                    .as_ref()
                    .expect("clap requires a project or owner report");
                (
                    "check",
                    options,
                    project.as_os_str(),
                    None,
                    DevNeeds::check(project),
                )
            }
        }
        DevCommand::Start {
            public_origin,
            project,
            application_root,
            database_url,
            clean,
            ttl,
            no_watch,
            strict,
        } => (
            "start",
            application_root
                .iter()
                .map(|root| option("application-root", root.as_os_str()))
                .chain(
                    public_origin
                        .iter()
                        .map(|origin| option("public-origin", origin.as_ref())),
                )
                .chain(ttl.iter().map(|ttl| option("ttl", ttl.as_ref())))
                .chain(clean.then(|| OsString::from("--clean")))
                .chain(no_watch.then(|| OsString::from("--no-watch")))
                .chain(strict.then(|| OsString::from("--strict")))
                .collect(),
            project.as_os_str(),
            database_url.as_deref(),
            DevNeeds::start(project),
        ),
        DevCommand::Issuer { project, ttl } => (
            "issuer",
            ttl.iter().map(|ttl| option("ttl", ttl.as_ref())).collect(),
            project.as_os_str(),
            None,
            DevNeeds::check(project),
        ),
        DevCommand::ExportPreview { project, output } => (
            "export-preview",
            vec![option("output", output.as_os_str())],
            project.as_os_str(),
            None,
            DevNeeds::export_preview(project),
        ),
        DevCommand::Flow { command } => {
            let (run, project, mut args) = match command {
                FlowCall::Start {
                    run_id,
                    project,
                    process,
                    key,
                } => (
                    run_id,
                    project,
                    vec![
                        option("process", process.as_ref()),
                        option("key", key.as_ref()),
                    ],
                ),
                FlowCall::Status {
                    run_id,
                    project,
                    flow_run_id,
                } => (
                    run_id,
                    project,
                    vec![option("flow-run-id", flow_run_id.as_ref())],
                ),
            };
            args.push(option("project", project.as_ref()));
            ("flow", args, run.as_ref(), None, DevNeeds::any_host())
        }
        DevCommand::Status { target } => (
            "status",
            Vec::new(),
            target.as_os_str(),
            None,
            DevNeeds::any_host(),
        ),
        DevCommand::Token { run_id, person } => (
            "token",
            vec![option("as", person.as_ref())],
            run_id.as_ref(),
            None,
            DevNeeds::any_host(),
        ),
        DevCommand::Stop {
            run_id,
            recover,
            clean,
            database_url,
        } => (
            "stop",
            recover
                .then(|| OsString::from("--recover"))
                .into_iter()
                .chain(clean.then(|| OsString::from("--clean")))
                .collect(),
            run_id.as_ref(),
            database_url.as_deref(),
            DevNeeds::any_host(),
        ),
    };
    if matches!(format, ReportFormat::Json) {
        options.push(OsString::from("--json"));
    }

    let (mut command, lease) = resolve_dev_host(cli, &needs).map_err(|failure| {
        // Another component would not help a service with only Flow projects.
        (failure.no_dev_host && needs.products.is_some())
            .then(|| flow_only_refusal(std::path::Path::new(target)))
            .flatten()
            .unwrap_or(failure)
    })?;

    command
        .env(POSTURE_ENV, DEVELOPMENT)
        .arg(DEV_RUNNER_COMMAND)
        .arg(name)
        .args(options)
        .arg("--")
        .arg(target);
    if let Some(database_url) = database_url {
        command.env("RSTACK_DEV_DATABASE_URL", database_url);
    }
    if let Some(lease) = &lease {
        inherit_invocation_lease(lease)?;
    }
    let host = PathBuf::from(command.get_program());
    let error = command.exec();
    Err(CliFailure::operational(format!(
        "cannot launch development host {}: {error}",
        host.display()
    )))
}

// Only the companions' check action accepts a report format. Skip the native
// options before the action, including paths that happen to be named "check".
fn flow_companion_check(arguments: &[OsString]) -> bool {
    let mut args = arguments.iter();
    while let Some(arg) = args.next() {
        let mut option = arg.as_encoded_bytes().splitn(2, |byte| *byte == b'=');
        match option.next() {
            Some(b"--installation" | b"--prior-installation" | b"--runtime" | b"--posture") => {
                if option.next().is_none() {
                    args.next();
                }
            }
            _ => return arg == "check",
        }
    }
    false
}

// Flow calls the launcher's human format "text". Put the format after the
// action so the native hosts' check commands receive it, too.
fn flow_invocation(
    arguments: &[OsString],
    inherited: Option<ReportFormat>,
) -> (&'static str, Vec<OsString>) {
    let end = arguments
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(arguments.len());
    let mut args = Vec::new();
    let mut format = inherited.map(|value| match value {
        ReportFormat::Human => OsString::from("human"),
        ReportFormat::Json => OsString::from("json"),
    });
    let mut index = 0;
    while index < end {
        if let Some(value) = take_report_format(arguments, &mut index, end) {
            format = Some(value);
        } else {
            args.push(arguments[index].clone());
            index += 1;
        }
    }
    let binary = match args.first().and_then(|arg| arg.to_str()) {
        Some("host") => "flow-host",
        Some("runtime") => "flow-runtime",
        _ => "flow",
    };
    if binary != "flow" {
        args.remove(0);
        if !flow_companion_check(&args) {
            format = None;
        }
    }
    if let Some(value) = format {
        args.push("--format".into());
        args.push(if value == "human" {
            "text".into()
        } else {
            value
        });
    }
    args.extend_from_slice(&arguments[end..]);
    (binary, args)
}

fn dispatch_product(
    cli: &Cli,
    product: &str,
    arguments: &[OsString],
    format_supplied: bool,
    forward_junit: bool,
) -> Result<(), CliFailure> {
    let Some((lease, selection, manifest)) = selected_state(cli)? else {
        return Err(CliFailure::domain(format!(
            "component {product} is missing; run rstack install {product}"
        )));
    };
    if !selection.components.iter().any(|name| name == product) {
        return Err(CliFailure::domain(format!(
            "component {product} is missing; run rstack install {product}"
        )));
    }
    let component = manifest.components.components.get(product).ok_or_else(|| {
        CliFailure::operational(format!("selected release lacks component {product}"))
    })?;
    let format = cli.format.first().copied().unwrap_or(ReportFormat::Human);
    let flow =
        (product == "flow").then(|| flow_invocation(arguments, format_supplied.then_some(format)));
    let (binary, arguments) = match &flow {
        Some((binary, args)) => (*binary, args.as_slice()),
        None => (component.entrypoint.as_str(), arguments),
    };
    let executable = lease
        .path()
        .join("components")
        .join(product)
        .join(binary)
        .join(binary);
    let mut command = ProcessCommand::new(&executable);
    set_selected_generation_environment(&mut command, lease.path(), &selection, &manifest)?;
    let delimiter = arguments
        .iter()
        .position(|argument| argument == "--")
        .unwrap_or(arguments.len());
    let product_has_format = arguments.iter().take(delimiter).any(|argument| {
        argument == "--format"
            || argument
                .to_str()
                .is_some_and(|value| value.starts_with("--format="))
    });
    let inherited_format = (format_supplied && !product_has_format).then_some(match format {
        ReportFormat::Human => "human",
        ReportFormat::Json => "json",
    });
    let normalized_runtime_arguments = (product == "evidence")
        .then(|| normalize_evidence_runtime_format(arguments, inherited_format))
        .flatten();
    let arguments = normalized_runtime_arguments.as_deref().unwrap_or(arguments);
    let delimiter = arguments
        .iter()
        .position(|argument| argument == "--")
        .unwrap_or(arguments.len());
    let product_has_format = arguments.iter().take(delimiter).any(|argument| {
        argument == "--format"
            || argument
                .to_str()
                .is_some_and(|value| value.starts_with("--format="))
    });
    if forward_junit {
        command.args(&arguments[..delimiter]);
        command.args(["--format", "junit"]);
        command.args(&arguments[delimiter..]);
    } else if flow.is_none() && format_supplied && !product_has_format {
        let format = match format {
            ReportFormat::Human => "human",
            ReportFormat::Json => "json",
        };
        command.args(&arguments[..delimiter]);
        command.args(["--format", format]);
        command.args(&arguments[delimiter..]);
    } else {
        command.args(arguments);
    }
    inherit_invocation_lease(&lease)?;
    Err(CliFailure::operational(format!(
        "cannot launch {product}: {}",
        command.exec()
    )))
}

fn inherit_invocation_lease(lease: &InvocationLease) -> Result<(), CliFailure> {
    let mut flags = rustix::io::fcntl_getfd(lease.lease_file()).map_err(|error| {
        CliFailure::operational(format!("cannot inspect invocation lease: {error}"))
    })?;
    flags.remove(rustix::io::FdFlags::CLOEXEC);
    rustix::io::fcntl_setfd(lease.lease_file(), flags).map_err(|error| {
        CliFailure::operational(format!("cannot inherit invocation lease: {error}"))
    })?;
    Ok(())
}

/// Put a launcher report format before the first native Evidence runtime token
/// immediately after that token. Arguments after the native token, including a
/// delimiter and runtime-owned flags, retain their order and spelling.
fn normalize_evidence_runtime_format(
    arguments: &[OsString],
    inherited_format: Option<&str>,
) -> Option<Vec<OsString>> {
    let delimiter = arguments
        .iter()
        .position(|argument| argument == "--")
        .unwrap_or(arguments.len());
    let mut index = 0;
    let mut format = take_report_format(arguments, &mut index, delimiter);
    if arguments
        .get(index)
        .is_none_or(|argument| argument != "runtime")
    {
        return None;
    }
    let runtime = arguments[index].clone();
    index += 1;
    if format.is_none() {
        format = take_report_format(arguments, &mut index, delimiter);
    }
    if index >= delimiter {
        return None;
    }
    let native_command = arguments[index].clone();
    index += 1;
    let format = format.or_else(|| inherited_format.map(OsString::from))?;

    let mut normalized = Vec::with_capacity(arguments.len() + 2);
    normalized.push(runtime);
    normalized.push(native_command);
    normalized.push(OsString::from("--format"));
    normalized.push(format);
    normalized.extend_from_slice(&arguments[index..]);
    Some(normalized)
}

fn take_report_format(
    arguments: &[OsString],
    index: &mut usize,
    delimiter: usize,
) -> Option<OsString> {
    let argument = arguments.get(*index)?;
    if argument == "--format" {
        let value = arguments
            .get(*index + 1)
            .filter(|_| *index + 1 < delimiter)?;
        *index += 2;
        return Some(value.clone());
    }
    let value = argument
        .to_str()
        .and_then(|argument| argument.strip_prefix("--format="))?;
    *index += 1;
    Some(OsString::from(value))
}

fn set_selected_generation_environment(
    command: &mut ProcessCommand,
    generation: &std::path::Path,
    selection: &install::InstalledSelection,
    manifest: &ReleaseManifest,
) -> Result<(), CliFailure> {
    let generation = generation.canonicalize().map_err(|error| {
        CliFailure::operational(format!("cannot resolve selected generation: {error}"))
    })?;
    let platform = install::platform().map_err(CliFailure::operational)?;
    command.env("RSTACK_GENERATION_DIR", &generation);
    command.env("RSTACK_RELEASE_TAG", &manifest.release.tag);
    for (component_name, binary, variable) in [
        ("breg", "bregctl", "RSTACK_BREGCTL_BIN"),
        ("breg", "breg", "RSTACK_BREG_BIN"),
        ("breg", "registry-mcp", "RSTACK_MCP_BIN"),
        ("breg", "confirmation", "RSTACK_CONFIRMATION_BIN"),
        ("casework", "caseworkctl", "RSTACK_CASEWORKCTL_BIN"),
        ("casework", "casework", "RSTACK_CASEWORK_BIN"),
        ("evidence", "evidencectl", "RSTACK_EVIDENCECTL_BIN"),
        ("evidence", "evidence", "RSTACK_EVIDENCE_BIN"),
        (
            "evidence",
            "evidence-oid4vci",
            "RSTACK_EVIDENCE_OID4VCI_BIN",
        ),
        ("discovery", "discoveryctl", "RSTACK_DISCOVERYCTL_BIN"),
        ("discovery", "discovery", "RSTACK_DISCOVERY_BIN"),
        (
            "notifications",
            "notificationsctl",
            "RSTACK_NOTIFICATIONSCTL_BIN",
        ),
        ("notifications", "notifications", "RSTACK_NOTIFICATIONS_BIN"),
        ("booking", "bookingctl", "RSTACK_BOOKINGCTL_BIN"),
        ("booking", "booking", "RSTACK_BOOKING_BIN"),
        ("documents", "documentsctl", "RSTACK_DOCUMENTSCTL_BIN"),
        ("documents", "documents", "RSTACK_DOCUMENTS_BIN"),
        ("adapter", "adapterctl", "RSTACK_ADAPTERCTL_BIN"),
        ("adapter", "adapter", "RSTACK_ADAPTER_BIN"),
        (
            "document-generation",
            "registry-document-generation",
            "RSTACK_DOCUMENT_GENERATION_BIN",
        ),
        ("session", "registry-session", "RSTACK_SESSION_BIN"),
        ("flow", "flow", "RSTACK_FLOW_BIN"),
        ("flow", "flow-host", "RSTACK_FLOW_HOST_BIN"),
    ] {
        if !selection
            .components
            .iter()
            .any(|name| name == component_name)
        {
            command.env_remove(variable);
            continue;
        }
        let Some(component) = manifest.components.components.get(component_name) else {
            continue;
        };
        let Some(payload) = component.platforms.get(platform) else {
            continue;
        };
        let suffix = if platform == "macos-arm64" {
            ".tar.gz"
        } else {
            ""
        };
        let asset = format!("{binary}-{}-{platform}{suffix}", manifest.release.tag);
        if payload.assets.iter().any(|item| item.name == asset) {
            command.env(
                variable,
                generation
                    .join("components")
                    .join(component_name)
                    .join(binary)
                    .join(binary),
            );
        } else {
            command.env_remove(variable);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_companions_accept_report_formats_only_for_the_check_action() {
        for companion in ["host", "runtime"] {
            let args =
                [companion, "--runtime", "check", "plan", "--prior", "check"].map(OsString::from);
            let (_, forwarded) = flow_invocation(&args, Some(ReportFormat::Json));
            assert_eq!(forwarded, args[1..]);

            let args = [
                companion,
                "--posture=development",
                "--runtime",
                "plan",
                "check",
                "--format=human",
            ]
            .map(OsString::from);
            let (_, forwarded) = flow_invocation(&args, Some(ReportFormat::Json));
            assert_eq!(
                forwarded,
                [
                    "--posture=development",
                    "--runtime",
                    "plan",
                    "check",
                    "--format",
                    "text"
                ]
            );
        }
    }

    #[test]
    fn flow_routes_only_the_action_and_keeps_delimited_arguments_intact() {
        let args = [
            "--format=json",
            "host",
            "--installation",
            "site.yaml",
            "check",
            "--",
            "--format",
            "human",
        ]
        .map(OsString::from);
        let (binary, forwarded) = flow_invocation(&args, None);
        assert_eq!(binary, "flow-host");
        assert_eq!(
            forwarded,
            [
                "--installation",
                "site.yaml",
                "check",
                "--format",
                "json",
                "--",
                "--format",
                "human"
            ]
        );
    }

    #[test]
    fn update_summary_names_the_step_and_the_added_components() {
        let mut report = install::UpdateReport {
            schema_version: "registry.rstack.update.v1",
            current_release: "v0.1.0".into(),
            target_release: "v0.2.0".into(),
            generation: None,
            components: vec!["breg".into(), "evidence".into()],
            added_components: vec!["breg".into()],
            download_bytes: 7,
            dry_run: true,
            activated: false,
            publisher: PublisherReport {
                publisher: "checked",
                signed_at: None,
                warnings: Vec::new(),
            },
        };
        let change = "v0.1.0 to v0.2.0 with 2 component(s), 7 bytes to download; added: breg";
        assert_eq!(
            update_summary(&report),
            format!("Preview update from {change}")
        );
        report.dry_run = false;
        report.activated = true;
        assert_eq!(update_summary(&report), format!("Updated from {change}"));
        // Saving the bundle of the selected release is not an update.
        report.current_release = "v0.2.0".into();
        report.added_components.clear();
        assert_eq!(
            update_summary(&report),
            "Already at v0.2.0 to v0.2.0 with 2 component(s), 7 bytes to download"
        );
    }

    #[test]
    fn interrupted_service_plan_skips_review_tool_resolution() {
        let cli = Cli::try_parse_from(["rstack"]).unwrap();
        let terminate = AtomicBool::new(true);
        assert!(matches!(
            service_review_tool(&cli, "unknown", &[], &terminate),
            Err(service_plan::ReviewToolFailure::Interrupted)
        ));
    }

    #[test]
    fn dev_flow_requires_a_key_only_for_start() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                ["rstack", "dev", "flow"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        parse(&["start", "run", "fees", "quote", "--key", "one"]).unwrap();
        parse(&["status", "run", "fees", "id"]).unwrap();
        assert!(parse(&["start", "run", "fees", "quote"]).is_err());
        assert!(parse(&["status", "run", "fees", "id", "--key", "one"]).is_err());
    }

    #[test]
    fn dev_start_accepts_no_watch_only_on_start() {
        let start = Cli::try_parse_from(["rstack", "dev", "start", "--no-watch", "."]).unwrap();
        assert!(matches!(
            start.command,
            Some(Command::Dev {
                command: DevCommand::Start { no_watch: true, .. }
            })
        ));
        assert!(Cli::try_parse_from(["rstack", "dev", "status", "--no-watch", "run"]).is_err());
    }

    #[test]
    fn dev_check_owner_report_requires_an_explicit_exclusive_format() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                ["rstack", "dev", "check"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        assert!(parse(&["./project", "--deny-warnings"]).is_ok());
        assert!(parse(&[
            "--owner-report",
            "./report.json",
            "--owner-report-format",
            "casework-report",
            "--deny-warnings",
        ])
        .is_ok());
        assert!(parse(&[
            "--owner-report",
            "./report.json",
            "--owner-report-format",
            "breg-identity-facts-report",
            "--deny-warnings",
        ])
        .is_ok());
        for args in [
            &[][..],
            &["--owner-report", "./report.json"],
            &["--owner-report-format", "casework-report"],
            &["./project", "--owner-report-format", "casework-report"],
            &[
                "--owner-report",
                "./report.json",
                "--owner-report-format",
                "guess",
            ],
            &[
                "./project",
                "--owner-report",
                "./report.json",
                "--owner-report-format",
                "casework-report",
            ],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn selected_generation_projects_optional_service_binaries() {
        let generation = tempfile::tempdir().unwrap();
        let platform = install::platform().unwrap();
        let suffix = if platform == "macos-arm64" {
            ".tar.gz"
        } else {
            ""
        };
        let manifest: ReleaseManifest = serde_json::from_value(json!({
            "schema_version": "registry-stack.release-candidate.v2",
            "repository": "registrystack/registry-stack",
            "release": {"tag":"v0.44.0","version":"0.44.0","source_sha":"a".repeat(40),"release_id":"test"},
            "payloads": [],
            "components": {
                "schema_version": "registry-stack.components.v1",
                "release": "v0.44.0",
                "launcher": {},
                "components": {
                    "breg": {"entrypoint":"bregctl","dependencies":[],"platforms":{
                        (platform): {"assets":[
                            {"name":format!("registry-mcp-v0.44.0-{platform}{suffix}"),"size":1,"sha256":"a".repeat(64)},
                            {"name":format!("confirmation-v0.44.0-{platform}{suffix}"),"size":1,"sha256":"a".repeat(64)}
                        ],"capabilities":{}}
                    }},
                    "evidence": {"entrypoint":"evidencectl","dependencies":[],"platforms":{
                        (platform): {"assets":[
                            {"name":format!("evidence-oid4vci-v0.44.0-{platform}{suffix}"),"size":1,"sha256":"a".repeat(64)}
                        ],"capabilities":{}}
                    }}
                }
            }
        })).unwrap();
        let selection = install::InstalledSelection {
            schema_version: "registry.rstack.selection.v1".to_owned(),
            release: "v0.44.0".to_owned(),
            platform: platform.to_owned(),
            components: vec!["breg".to_owned(), "evidence".to_owned()],
        };
        let mut command = ProcessCommand::new("true");
        assert!(set_selected_generation_environment(
            &mut command,
            generation.path(),
            &selection,
            &manifest
        )
        .is_ok());
        let projected: std::collections::BTreeMap<_, _> = command
            .get_envs()
            .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value.to_owned())))
            .collect();
        let canonical_generation = generation.path().canonicalize().unwrap();
        for (variable, component, binary) in [
            ("RSTACK_MCP_BIN", "breg", "registry-mcp"),
            ("RSTACK_CONFIRMATION_BIN", "breg", "confirmation"),
            (
                "RSTACK_EVIDENCE_OID4VCI_BIN",
                "evidence",
                "evidence-oid4vci",
            ),
        ] {
            assert_eq!(
                projected.get(std::ffi::OsStr::new(variable)),
                Some(
                    &canonical_generation
                        .join("components")
                        .join(component)
                        .join(binary)
                        .join(binary)
                        .into_os_string()
                )
            );
        }
    }
}
