//! Evidence adopter tooling: key generation, source authoring, and fixture
//! runs. Companion to the frozen `evidence` runtime CLI; it never
//! implements Evidence semantics itself and shells out to the runtime binary
//! for them.

use std::{
    ffi::OsString,
    path::PathBuf,
    process::{Command as ProcessCommand, ExitCode},
};

use clap::{
    builder::{PossibleValue, PossibleValuesParser, TypedValueParser as _},
    ArgGroup, ArgMatches, Args, CommandFactory, FromArgMatches as _, Parser, Subcommand, ValueEnum,
};
use registry_platform_config::{
    declared_with_production_alias, DeclaredPosture, Posture, PostureSource,
};

mod access;
mod authored;
mod authoring;
mod build;
mod check;
mod client;
mod doctor;
mod evidence_binary;
mod file_check;
mod fixture_record;
mod fixtures;
mod identity;
mod junit;
mod jwk;
mod jwks;
mod keygen;
mod normalized;
mod oid4vci;
mod project_snapshot;
mod report;
mod request;
mod runtime;
mod scaffold;
mod source_cli;
mod source_import;
mod source_mock;
mod status;
mod store_provision;
mod suggest;
mod target;
mod tooling;
mod tooling_editor;
mod verify;

#[cfg(feature = "schema")]
pub mod schema;

#[derive(Debug, Parser)]
#[command(
    name = "evidencectl",
    version = registry_platform_buildinfo::DISPLAY_VERSION,
    about = "Evidence adopter tooling: keys, source authoring, fixture runs"
)]
struct Cli {
    /// Emit the selected command's report in this format. `junit` is accepted
    /// only by `test` and `fixtures run`.
    #[arg(
        id = "output_format",
        long = "format",
        value_name = "FORMAT",
        global = true,
        value_enum,
        default_value_t = CliFormat::Human
    )]
    output_format: CliFormat,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Send one raw HTTP request to a configured or ready local Evidence service.
    Api(Box<registry_cli_api::ApiArgs>),
    /// Manage named Evidence API connections.
    Connection {
        #[command(subcommand)]
        command: registry_cli_api::ConnectionCommand,
    },
    /// Create the editable standalone Evidence example or start from an explicit source.
    Init(scaffold::NewArgs),
    /// Generate typed project outputs and Requirement URI names.
    Types(normalized::TypesArgs),
    /// Check a normalized project and, when selected, deployment closure, or one tooling file, offline.
    Check(CheckArgs),
    /// Create split PostgreSQL roles and an empty database for a held Evidence store.
    Provision(registry_platform_provision::ProvisionArgs),
    /// Explain the authored inventory and optional target-owned governance.
    Explain(ExplainArgs),
    /// Run the project's synthetic Evidence fixtures.
    Test(TestArgs),
    /// Compile an editable project into a reviewed deployment candidate.
    Package(PackageArgs),
    /// Generate configuration documents for other tools from this product's configuration.
    #[command(subcommand)]
    Generate(GenerateCommand),
    /// Configure progressive relying-party clients and fetch contract candidates.
    #[command(subcommand)]
    Client(client::ClientCommand),
    /// Inspect target access profiles.
    #[command(subcommand)]
    Access(access::AccessCommand),
    /// Generate Registry Evidence deployment key material as owner-only files.
    #[command(subcommand)]
    Keygen(keygen::KeygenCommand),
    /// Assemble a public JWKS document from public JWK files.
    Jwks(jwks::JwksArgs),
    /// Convert public key material into a public JWK.
    #[command(subcommand)]
    Jwk(jwk::JwkCommand),
    /// Drive the evidence binary across a project's bundle fixtures.
    #[command(subcommand)]
    Fixtures(fixtures::FixturesCommand),
    /// Work with a project's sources, starting from their own API documents.
    #[command(subcommand)]
    Source(source_cli::SourceCommand),
    /// Create and inspect complete deployment targets.
    #[command(subcommand)]
    Target(target::TargetCommand),
    /// Check one runtime configuration and its startup dependencies.
    Doctor(runtime::DoctorArgs),
    /// Report the package a runtime binds and its target-authority activation history.
    ///
    /// Read-only inspection of the bound package and target-authority activation
    /// history. An activation takes effect at the next start, and `/ready` tells
    /// you whether the process serves.
    Status(status::StatusArgs),
    /// Inspect deployment artifact custody.
    #[command(subcommand)]
    Artifact(ArtifactCommand),
    /// Operate the optional Evidence wallet-delivery service.
    Oid4vci(oid4vci::Oid4vciArgs),
    /// Ask a running local Evidence project and verify its signed answer.
    Ask(request::AskArgs),
    /// Prepare a closed request for the active local project.
    #[command(subcommand)]
    Request(request::RequestCommand),
    /// Verify one retained Registry Evidence response offline.
    Verify(verify::VerifyArgs),
    /// Run the matching Evidence runtime with unchanged arguments and streams; use `runtime -- --help` for its native command tree.
    Runtime(RuntimeArgs),
    /// Advanced: editor and tooling integration surfaces.
    #[command(subcommand)]
    Tooling(tooling::ToolingCommand),
    #[command(name = "rstack-dev", hide = true)]
    RstackDev(registry_rstack_dev::Args),
}

#[derive(Debug, Args)]
#[command(
    trailing_var_arg = true,
    after_help = "The first RUNTIME_ARGUMENT selects an Evidence runtime command. Every following argument is passed unchanged. Run `evidencectl runtime -- --help` for the Evidence runtime command tree. Unmanaged installations select `evidence` from EVIDENCE_BIN, an installed sibling, or PATH; rstack uses only its selected generation."
)]
struct RuntimeArgs {
    /// Evidence runtime command and arguments, passed directly to `evidence`.
    #[arg(
        value_name = "RUNTIME_ARGUMENT",
        required = true,
        num_args = 1..,
        allow_hyphen_values = true
    )]
    arguments: Vec<OsString>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum OutputFormat {
    #[default]
    Human,
    Json,
}

/// The `--format` values the command line accepts. JUnit XML is a fixture-run
/// report only; every other command renders human or JSON output.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
enum CliFormat {
    #[default]
    Human,
    Json,
    Junit,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("checked")
        .required(true)
        .multiple(false)
        .args(["project", "file", "store_provision_config"])
))]
struct CheckArgs {
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    /// Editable Evidence project directory. Required unless --file or --store-provision-config is given.
    project: Option<PathBuf>,
    /// Check one tooling file on its own, offline: a client profile, reviewed
    /// contracts, a ThunderID task connection or session file, a source-import
    /// baseline or journal, a source resolution file, or a source export manifest.
    #[arg(long, conflicts_with_all = ["project", "target", "production", "require_deployment_closure"])]
    file: Option<PathBuf>,
    /// Check a store provisioning file offline without resolving secrets.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["target", "production"])]
    store_provision_config: Option<PathBuf>,
    /// Resolve text substitutions in the provisioning file from the environment.
    #[arg(long, requires = "store_provision_config")]
    environment: bool,
    /// Explicit deployment target whose governance and runtime structure are checked.
    #[arg(long)]
    target: Option<PathBuf>,
    /// Compatibility shorthand for production posture and deployment closure.
    #[arg(long, requires = "target", hide = true)]
    production: bool,
    /// Require a complete production or evidence-grade target. Requires --target and production posture.
    #[arg(long, requires = "target")]
    require_deployment_closure: bool,
    /// Exit 1 when a warning is reported.
    #[arg(long)]
    deny_warnings: bool,
}

#[derive(Debug, Args)]
struct ExplainArgs {
    /// Editable Evidence project directory.
    project: PathBuf,
    /// Include this deployment target's effective governance.
    #[arg(long)]
    target: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct TestArgs {
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    /// Editable or deployment Evidence project directory.
    project: PathBuf,
    /// Complete deployment target to use when compiling an editable project.
    #[arg(long)]
    target: Option<PathBuf>,
    /// Run only the exact bundle-relative fixture path named here.
    #[arg(long)]
    fixture: Option<String>,
    /// Run only the exact case identifier in the selected fixture.
    #[arg(long, requires = "fixture")]
    case: Option<String>,
    /// Include the runtime's structured value-free evaluation trace.
    #[arg(long)]
    explain: bool,
    /// Exit 1 when a warning is reported.
    #[arg(long)]
    deny_warnings: bool,
    #[arg(long, hide = true)]
    evidence_bin: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct PackageArgs {
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    /// Editable Evidence project directory.
    project: PathBuf,
    /// Explicit deployment target.
    #[arg(long)]
    target: PathBuf,
    /// New candidate directory to create.
    #[arg(long)]
    output: PathBuf,
    /// Optional source or review revision recorded in `REVISION`.
    #[arg(long)]
    revision: Option<String>,
}

#[derive(Debug, Subcommand)]
enum GenerateCommand {
    /// Write the identity facts a token issuer needs to serve this deployment.
    IdentityFacts(IdentityFactsArgs),
}

#[derive(Debug, Args)]
struct IdentityFactsArgs {
    /// Editable Evidence project directory.
    project: PathBuf,
    /// Explicit deployment target.
    #[arg(long)]
    target: PathBuf,
    /// Issuer entry to describe when the target lists multiple issuers.
    #[arg(long)]
    issuer: Option<String>,
    /// New identity facts file to create; an existing file is refused.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Debug, Subcommand)]
enum ArtifactCommand {
    /// Inspect deployment artifact custody without contacting dependencies.
    Inspect(ArtifactInspectArgs),
}

#[derive(Debug)]
struct SafeCliFailure {
    operational: bool,
    code: String,
    artifact: String,
    path: String,
    message: String,
    suggested_action: String,
    /// The operational failure chain, carried in both formats so a machine
    /// reader learns the same cause the human renderer prints. Authored-value
    /// refusals keep `None`: their detail is not reviewed for disclosure.
    cause: Option<String>,
}

impl std::fmt::Display for SafeCliFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for SafeCliFailure {}

impl SafeCliFailure {
    fn exit(&self) -> u8 {
        if self.operational {
            report::OPERATIONAL_FAILURE_EXIT
        } else {
            report::DOMAIN_REFUSAL_EXIT
        }
    }
}

#[derive(Debug, Args)]
struct ArtifactInspectArgs {
    /// Deployment target whose runtime.yaml names the installed package.
    project: PathBuf,
}

/// Return the complete command tree without running Evidence adopter tooling.
pub fn command() -> clap::Command {
    let mut command = cli_command();
    command.build();
    command
}

/// Commands whose renderers write only human prose, by subcommand path. Their
/// `--format` accepts only `human`, and a `--format json` given before the
/// command is refused before dispatch, so none of their handlers can write
/// files, bind listeners, or emit prose for a caller expecting JSON.
const HUMAN_ONLY_COMMANDS: &[&[&str]] = &[
    &["connection", "add"],
    &["connection", "list"],
    &["connection", "show"],
    &["connection", "use"],
    &["client", "profile", "create"],
    &["client", "contracts", "fetch"],
    &["source", "mock", "serve"],
    &["source", "mock", "generate"],
    &["source", "detach"],
    &["target", "new"],
    &["request", "prepare"],
    &["verify"],
];

/// The fixture runs, the only commands that render JUnit.
const JUNIT_COMMANDS: &[&[&str]] = &[&["test"], &["fixtures", "run"]];

/// Stop help from offering `junit` below `command` where it is refused. The
/// value still parses, so dispatch can name the command that refused it.
fn hide_refused_junit(command: clap::Command, path: &mut Vec<String>) -> clap::Command {
    let names = command
        .get_subcommands()
        .map(|subcommand| subcommand.get_name().to_owned())
        .collect::<Vec<_>>();
    names.into_iter().fold(command, |command, name| {
        path.push(name.clone());
        let command = command.mut_subcommand(name, |subcommand| {
            let subcommand = hide_refused_junit(subcommand, path);
            // A group that holds such a command keeps the global argument, or
            // it would not reach the command.
            let renders_junit = JUNIT_COMMANDS
                .iter()
                .any(|junit| junit.iter().zip(path.iter()).all(|(a, b)| a == b));
            let own_format = subcommand
                .get_arguments()
                .any(|argument| argument.get_id() == "output_format");
            if renders_junit || own_format {
                return subcommand;
            }
            subcommand.arg(
                clap::Arg::new("output_format")
                    .long("format")
                    .value_name("FORMAT")
                    .default_value("human")
                    .help("Emit the selected command's report in this format")
                    .value_parser(
                        PossibleValuesParser::new([
                            PossibleValue::new("human"),
                            PossibleValue::new("json"),
                            PossibleValue::new("junit").hide(true),
                        ])
                        .try_map(|value| CliFormat::from_str(&value, false)),
                    ),
            )
        });
        path.pop();
        command
    })
}

/// The command tree with each human-only command's `--format` narrowed to the
/// output it renders. A subcommand that defines the `output_format` argument
/// itself does not receive the global one.
fn cli_command() -> clap::Command {
    let command = HUMAN_ONLY_COMMANDS
        .iter()
        .fold(Cli::command(), |command, path| narrow_format(command, path));
    let command = command
        .mut_subcommand("provision", |subcommand| {
            subcommand.mut_arg("runtime_config", |argument| {
                argument.help("Runtime configuration file for Evidence store provisioning")
            })
        })
        .mut_subcommand("runtime", |subcommand| {
            subcommand.arg(
                clap::Arg::new("output_format")
                    .long("format")
                    .value_name("FORMAT")
                    .default_value("human")
                    .hide(true)
                    .value_parser(clap::builder::EnumValueParser::<CliFormat>::new()),
            )
        });
    hide_refused_junit(command, &mut Vec::new())
}

fn narrow_format(command: clap::Command, path: &[&str]) -> clap::Command {
    match path.split_first() {
        None => command.arg(
            clap::Arg::new("output_format")
                .long("format")
                .value_name("FORMAT")
                .default_value("human")
                .help("Select human-readable output; this command provides no JSON report")
                .value_parser(PossibleValuesParser::new(["human"]).map(|_| CliFormat::Human)),
        ),
        Some((name, rest)) => command.mut_subcommand(*name, |sub| narrow_format(sub, rest)),
    }
}

/// The human-only command a parsed invocation selected, as its full path.
fn human_only_command(matches: &ArgMatches) -> Option<String> {
    let mut path = Vec::new();
    let mut matches = matches;
    while let Some((name, sub)) = matches.subcommand() {
        path.push(name);
        matches = sub;
    }
    HUMAN_ONLY_COMMANDS
        .contains(&path.as_slice())
        .then(|| path.join(" "))
}

/// The subcommand path named on a command line that may not parse,
/// following subcommand names through the command tree past a leading
/// global `--format` value, with the index of the first argument after it.
fn named_command(arguments: &[OsString]) -> (Vec<String>, usize) {
    let mut command = cli_command();
    let mut path = Vec::new();
    let mut index = 1;
    while let Some(argument) = arguments.get(index).and_then(|value| value.to_str()) {
        if argument == "--format" {
            index += 2;
            continue;
        }
        if argument.starts_with("--format=") {
            index += 1;
            continue;
        }
        let Some(sub) = command.find_subcommand(argument).cloned() else {
            break;
        };
        path.push(sub.get_name().to_owned());
        command = sub;
        index += 1;
    }
    (path, index)
}

/// The human-only command named on a command line that did not parse.
fn human_only_command_named(arguments: &[OsString]) -> Option<String> {
    let (path, _) = named_command(arguments);
    HUMAN_ONLY_COMMANDS
        .iter()
        .any(|candidate| candidate.iter().eq(path.iter()))
        .then(|| path.join(" "))
}

/// Commands that define the legacy `--json` flag `legacy_json_requested`
/// reads after parsing.
const LEGACY_JSON_COMMANDS: &[&[&str]] = &[&["fixtures", "run"], &["target", "explain"]];

/// Whether a command line that may not parse gives a legacy `--json` flag
/// after the command that defines it, before any `--` separator.
fn legacy_json_named(arguments: &[OsString]) -> bool {
    let (path, index) = named_command(arguments);
    LEGACY_JSON_COMMANDS
        .iter()
        .any(|candidate| candidate.iter().eq(path.iter()))
        && arguments
            .iter()
            .skip(index)
            .take_while(|argument| *argument != "--")
            .any(|argument| argument == "--json")
}

/// Whether clap refused the value of a `--format` argument.
fn format_value_refused(error: &clap::Error) -> bool {
    error.kind() == clap::error::ErrorKind::InvalidValue
        && matches!(
            error.get(clap::error::ContextKind::InvalidArg),
            Some(clap::error::ContextValue::String(argument)) if argument.starts_with("--format")
        )
}

/// Parse process arguments and run one adopter-tooling operation.
pub fn main_entry() -> ExitCode {
    registry_cli_report::install_panic_hook(
        registry_cli_report::Identity {
            binary: "evidencectl",
            api_version: report::API_VERSION,
            kind: report::KIND,
            version: registry_platform_buildinfo::DISPLAY_VERSION,
        },
        registry_cli_report::json_requested(std::env::args_os()),
    );
    let code = run_entry();
    if REPORT_UNDELIVERED.load(std::sync::atomic::Ordering::Relaxed) {
        return ExitCode::from(report::OPERATIONAL_FAILURE_EXIT);
    }
    code
}

fn evidence_peer_policy(posture: Posture) -> registry_evidence_client::PeerPolicy {
    use registry_evidence_client::PeerPolicy;
    match posture {
        Posture::Production => PeerPolicy::RefuseDevelopmentPeer,
        Posture::Development => PeerPolicy::AcceptDevelopmentPeer,
    }
}

const DEFAULT_POSTURE: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

fn run_entry() -> ExitCode {
    let arguments = normalized_process_args();
    let requested_format = requested_output_format(&arguments);
    if requested_format == OutputFormat::Json && help_requested(&arguments) {
        return write_json_help();
    }
    let parsed = cli_command()
        .try_get_matches_from(&arguments)
        .and_then(|matches| Cli::from_arg_matches(&matches).map(|cli| (cli, matches)));
    let (cli, matches) = match parsed {
        Ok(parsed) => parsed,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            let _ = error.print();
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            if requested_format == OutputFormat::Json && format_value_refused(&error) {
                if let Some(command) = human_only_command_named(&arguments) {
                    print_report(&unsupported_json_format_failure(&command));
                    return ExitCode::from(report::USAGE_EXIT);
                }
            }
            write_usage_failure(
                &registry_cli_report::usage_message(&error, &cli_command(), &arguments),
                requested_format,
            );
            return ExitCode::from(report::USAGE_EXIT);
        }
    };
    let cli = match cli.command {
        Command::RstackDev(args) => {
            return registry_rstack_dev::run(args, &mut std::io::stdout(), &mut std::io::stderr());
        }
        command => Cli { command, ..cli },
    };
    let command_path = command_path(&matches);
    let format_explicit = report_format_requested(&arguments);
    if let Command::Runtime(args) = &cli.command {
        if format_explicit {
            eprintln!(
                "error: --format is not supported by runtime because Evidence runtime output is passed through unchanged"
            );
            return ExitCode::from(report::USAGE_EXIT);
        }
        return run_runtime(args);
    }
    let junit = cli.output_format == CliFormat::Junit;
    if junit
        && (legacy_json_requested(&cli.command)
            || !matches!(
                cli.command,
                Command::Test(_) | Command::Fixtures(fixtures::FixturesCommand::Run(_))
            ))
    {
        eprint!("{}", unsupported_junit_failure_human(&command_path));
        return ExitCode::from(report::USAGE_EXIT);
    }
    let format = if legacy_json_requested(&cli.command) || cli.output_format == CliFormat::Json {
        OutputFormat::Json
    } else {
        OutputFormat::Human
    };
    if let Command::Oid4vci(args) = &cli.command {
        let supplied = arguments
            .iter()
            .skip(1)
            .take_while(|argument| *argument != "--")
            .any(|argument| {
                argument == "--format"
                    || argument
                        .to_str()
                        .is_some_and(|value| value.starts_with("--format="))
            });
        if supplied && !args.is_check() {
            write_usage_failure("--format is not supported by this oid4vci command", format);
            return ExitCode::from(report::USAGE_EXIT);
        }
    }
    if format == OutputFormat::Json {
        if let Some(command) = human_only_command(&matches) {
            print_report(&unsupported_json_format_failure(&command));
            return ExitCode::from(report::USAGE_EXIT);
        }
    }
    let posture_flag = match &cli.command {
        Command::Check(args) => Some(args.posture.as_deref()),
        Command::Provision(args) => Some(args.posture.as_deref()),
        Command::Package(args) => Some(args.posture.as_deref()),
        Command::Test(args) => Some(args.posture.as_deref()),
        Command::Fixtures(fixtures::FixturesCommand::Run(args)) => Some(args.posture.as_deref()),
        Command::Fixtures(fixtures::FixturesCommand::RecordFacts(args)) => {
            Some(args.posture.as_deref())
        }
        Command::Source(
            source_cli::SourceCommand::Diff(args)
            | source_cli::SourceCommand::Import(args)
            | source_cli::SourceCommand::Update(args),
        ) => Some(args.posture.as_deref()),
        Command::Doctor(args) => Some(args.posture.as_deref()),
        Command::Status(args) => Some(args.posture.as_deref()),
        Command::Oid4vci(args) => args.posture_flag(),
        Command::Request(command) => command.posture_flag(),
        Command::Client(client::ClientCommand::Contracts(client::ContractsCommand::Fetch(
            args,
        ))) => Some(args.posture.as_deref()),
        _ => None,
    };
    let production = matches!(&cli.command, Command::Check(args) if args.production);
    let declared = if production && posture_flag == Some(Some("development")) {
        let report =
            registry_platform_yaml::Report::new(vec![registry_platform_yaml::Diagnostic::error(
                "platform.posture.conflict",
                "",
                "--production and --posture development contradict each other",
                "Use one of them.",
            )]);
        write_report_failure(&command_path, report::USAGE_EXIT, &report, format, None);
        return ExitCode::from(report::USAGE_EXIT);
    } else {
        match declared_with_production_alias(posture_flag.flatten(), production) {
            Ok(posture) if matches!(&cli.command, Command::Ask(_)) => {
                if posture.posture == Posture::Production
                    && posture.source != PostureSource::Default
                {
                    let report = registry_platform_yaml::Report::new(vec![
                        registry_platform_yaml::Diagnostic::error(
                            "platform.posture.conflict",
                            "",
                            "This command uses an rstack development run",
                            "Remove the production declaration or declare development.",
                        ),
                    ]);
                    write_report_failure(&command_path, report::USAGE_EXIT, &report, format, None);
                    return ExitCode::from(report::USAGE_EXIT);
                }
                Some(DeclaredPosture {
                    posture: Posture::Development,
                    ..posture
                })
            }
            Ok(posture) => posture_flag.map(|_| posture),
            Err(error) => {
                let report = registry_platform_yaml::Report::new(vec![
                    registry_platform_yaml::Diagnostic::error(
                        error.code(),
                        "",
                        error.message(),
                        error.suggested_action(),
                    ),
                ]);
                write_report_failure(&command_path, report::USAGE_EXIT, &report, format, None);
                return ExitCode::from(report::USAGE_EXIT);
            }
        }
    };
    let posture = declared.unwrap_or(DEFAULT_POSTURE);
    if matches!(&cli.command, Command::Check(args) if args.require_deployment_closure)
        && posture.posture != registry_platform_config::Posture::Production
    {
        let report =
            registry_platform_yaml::Report::new(vec![registry_platform_yaml::Diagnostic::error(
                "platform.posture.conflict",
                "",
                "--require-deployment-closure requires production posture",
                "Declare production posture or omit --require-deployment-closure.",
            )]);
        write_report_failure(&command_path, report::USAGE_EXIT, &report, format, None);
        return ExitCode::from(report::USAGE_EXIT);
    }
    let result = match cli.command {
        Command::Api(args) => {
            if format_explicit {
                eprintln!(
                    "error: --format is not supported by api because the HTTP response is written to stdout unchanged"
                );
                return ExitCode::from(report::USAGE_EXIT);
            }
            return match registry_cli_api::run_api("evidence", *args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("error: {error}");
                    ExitCode::from(error.exit_code())
                }
            };
        }
        Command::Connection { command } => {
            if let registry_cli_api::ConnectionCommand::Check(args) = &command {
                return match registry_cli_api::run_connection_check(
                    &args.file,
                    matches!(format, OutputFormat::Json),
                    args.deny_warnings,
                    registry_platform_buildinfo::DISPLAY_VERSION,
                ) {
                    Ok(code) => ExitCode::from(code),
                    Err(error) => {
                        eprintln!("error: {error}");
                        ExitCode::from(error.exit_code())
                    }
                };
            }
            if format_explicit {
                eprintln!("error: --format is not supported by connection; remove it and retry");
                return ExitCode::from(report::USAGE_EXIT);
            }
            return match registry_cli_api::run_connection("evidence", command) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("error: {error}");
                    ExitCode::from(error.exit_code())
                }
            };
        }
        Command::Init(args) => {
            let artifact = args.directory.display().to_string();
            let existing_service = scaffold::STARTER.join_existing_service(&args.directory);
            safe_command(
                scaffold::run_with_format(args, "init", format),
                "evidence.init.refused",
                artifact,
                "Evidence could not create the requested project destination.",
                existing_service.as_deref().unwrap_or("Use a new destination and correct the starter or import input named by the command."),
            )
        }
        Command::Types(args) => normalized::generate_types(args, format),
        Command::Provision(args) => Ok(store_provision::run(&args, format, posture)),
        Command::Check(CheckArgs {
            file: Some(file),
            deny_warnings,
            ..
        }) => Ok(file_check::run(&file, format, deny_warnings)),
        Command::Check(CheckArgs {
            store_provision_config: Some(file),
            deny_warnings,
            environment,
            ..
        }) => Ok(store_provision::check(
            &file,
            format,
            deny_warnings,
            environment,
            posture,
        )),
        Command::Check(args) => {
            let artifact = project_of(&args).display().to_string();
            safe_command(
                run_check_command(args, format, posture),
                "evidence.check.failed",
                artifact,
                "Evidence could not inspect the selected authoring project.",
                "Correct the selected project or target artifact and rerun check.",
            )
        }
        Command::Explain(args) => {
            let artifact = args.project.display().to_string();
            safe_command(
                run_explain_command(args, format),
                "evidence.explain.failed",
                artifact,
                "Evidence could not explain the selected authoring project.",
                "Correct the selected project or target artifact and rerun explain.",
            )
        }
        Command::Test(args) => {
            let artifact = args.project.display().to_string();
            let project = args.project.clone();
            let result = fixtures::preflight(&project).and_then(|runtime_path| {
                fixtures::run_fixtures(
                    fixtures::RunArgs {
                        posture: None,
                        project: args.project,
                        evidence_bin: args.evidence_bin,
                        target: args.target,
                        fixture: args.fixture,
                        case: args.case,
                        json: format == OutputFormat::Json,
                        junit,
                        command: "test",
                        explain: args.explain,
                        deny_warnings: args.deny_warnings,
                    },
                    runtime_path,
                    posture,
                )
                .map_err(|error| authored::project_refusal(error, &project, &project))
            });
            safe_command(
                result,
                "evidence.test.failed",
                artifact,
                "Evidence could not complete the selected offline fixture run.",
                "Correct the selected project, target, or fixture artifact and rerun test.",
            )
        }
        Command::Package(args) => {
            let artifact = args.project.display().to_string();
            let project = args.project.clone();
            safe_command(
                build::run_package_with_format(
                    build::BuildArgs {
                        project: args.project,
                        target: args.target,
                        output: args.output,
                        revision: args.revision,
                    },
                    format,
                    posture,
                )
                .map_err(|error| authored::project_refusal(error, &project, &project)),
                "evidence.package.failed",
                artifact,
                "Evidence could not compile the selected deployment candidate.",
                "Correct the selected project or target findings and rerun package with a new output directory.",
            )
        }
        Command::Generate(GenerateCommand::IdentityFacts(args)) => {
            let artifact = args.project.display().to_string();
            let project = args.project.clone();
            safe_command(
                identity::run(args.project, args.target, args.issuer.as_deref(), args.output, format)
                    .map_err(|error| authored::project_refusal(error, &project, &project)),
                "evidence.generate-identity-facts.failed",
                artifact,
                "Evidence could not write identity facts for the selected deployment.",
                "Correct the selected project, target, or client registrations and rerun generate identity-facts with a new output file.",
            )
        }
        Command::Client(command) => client::run(command, posture),
        Command::Access(command) => access::run(command, format),
        Command::Keygen(command) => keygen::run(command, format),
        Command::Jwks(args) => jwks::run(args, format),
        Command::Jwk(command) => jwk::run(command, format),
        Command::Fixtures(fixtures::FixturesCommand::Run(mut args)) => {
            args.json |= format == OutputFormat::Json;
            args.junit = junit;
            fixtures::preflight(&args.project)
                .and_then(|runtime_path| fixtures::run_fixtures(args, runtime_path, posture))
        }
        Command::Fixtures(fixtures::FixturesCommand::RecordFacts(args)) => {
            let artifact = args.fixture.clone();
            safe_command(
                fixture_record::run(args, format, posture),
                "evidence.fixtures-record-facts.failed",
                artifact,
                "Evidence could not record the selected fixture facts.",
                "Correct the editable project, target, or fixture and rerun fixtures record-facts.",
            )
        }
        Command::Source(command) => source_cli::run(command, format, declared),
        Command::Target(command) => target::run(command, format),
        Command::Doctor(args) => safe_command(
            runtime::run(args, format, posture),
            "evidence.doctor.failed",
            "runtime configuration".to_owned(),
            "Evidence could not inspect the selected runtime configuration.",
            "Correct the runtime configuration or unavailable startup dependency and rerun doctor.",
        ),
        Command::Status(args) => safe_command(
            status::run(args, format, posture),
            "evidence.status.failed",
            "runtime configuration".to_owned(),
            "Evidence could not inspect runtime status for the selected runtime configuration.",
            "Verify the runtime configuration, matching Evidence binary, and deployed artifacts, then rerun status.",
        ),
        Command::Artifact(ArtifactCommand::Inspect(args)) => {
            let artifact = args.project.display().to_string();
            safe_command(
                doctor::run(doctor::DoctorArgs {
                    project: args.project,
                    json: format == OutputFormat::Json,
                    command: "artifact inspect",
                }),
                "evidence.artifact-inspect.failed",
                artifact,
                "Evidence could not inspect the selected deployment artifacts.",
                "Correct the deployment target or package named by the command and rerun artifact inspect.",
            )
        }
        Command::Oid4vci(args) => safe_command(
            oid4vci::run(args, format, declared),
            "evidence.oid4vci.failed",
            "wallet-delivery helper".to_owned(),
            "Evidence could not run the selected wallet-delivery command.",
            "Install or repair the Evidence wallet-delivery capability and retry.",
        ),
        Command::Ask(args) => request::ask(args, format, posture),
        Command::Request(command) => request::run(command, declared),
        Command::Verify(args) => verify::run(args),
        Command::Tooling(command) => tooling::run(command, format),
        Command::Runtime(_) => unreachable!("runtime bypasses report dispatch"),
        Command::RstackDev(_) => unreachable!("rstack-dev bypasses report dispatch"),
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            if let Some(found) = authored::report_in(&error) {
                if junit {
                    write_junit_setup_failure(&command_path, &found.summary());
                }
                write_report_failure(
                    &command_path,
                    report::DOMAIN_REFUSAL_EXIT,
                    found,
                    format,
                    declared,
                );
                return ExitCode::from(report::DOMAIN_REFUSAL_EXIT);
            }
            if let Some(failure) = error.downcast_ref::<SafeCliFailure>() {
                if junit {
                    write_junit_setup_failure(
                        &command_path,
                        &format!("{} {}", failure.message, failure.suggested_action),
                    );
                }
                write_safe_failure(failure, &command_path, format, declared);
                return ExitCode::from(failure.exit());
            }
            if let Some(unknown) = error.downcast_ref::<suggest::UnknownSelectionPointer>() {
                write_unknown_selection_failure(unknown, format);
                return ExitCode::from(report::DOMAIN_REFUSAL_EXIT);
            }
            if let Some(refused) = error.downcast_ref::<source_import::DocumentRefused>() {
                write_document_refusal(refused, &command_path, format);
                return ExitCode::from(report::DOMAIN_REFUSAL_EXIT);
            }
            let operational = operational_cause(&error);
            let (code, exit) = if operational {
                (
                    "evidencectl.operational-failure",
                    report::OPERATIONAL_FAILURE_EXIT,
                )
            } else {
                ("evidencectl.domain-refusal", report::DOMAIN_REFUSAL_EXIT)
            };
            let detail = format!("{error:#}");
            if junit {
                write_junit_setup_failure(&command_path, &detail);
            }
            let safe_message = if operational {
                "Evidence adopter tooling could not complete the requested operation."
            } else {
                "Evidence adopter tooling refused the requested authored or configuration input."
            };
            match format {
                OutputFormat::Human => eprintln!("evidencectl: {detail}"),
                OutputFormat::Json => print_report_with_posture(
                    &report::failure(
                        &command_path,
                        exit,
                        vec![serde_json::json!({
                            "severity": "error",
                            "code": code,
                            "artifact": "evidencectl",
                            "path": "$",
                            "message": safe_message,
                            "cause": detail,
                            "suggestedAction": format!(
                                "Correct the cause reported above, then rerun evidencectl {command_path}."
                            ),
                        })],
                    ),
                    declared,
                ),
            }
            ExitCode::from(exit)
        }
    }
}

/// Whether an unclassified failure came from the environment rather than an
/// authored input: an I/O error, or a delegated `evidence` or `bregctl` run
/// that hung or overproduced past its bound.
fn operational_cause(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some()
            || cause
                .downcast_ref::<evidence_binary::DelegatedRunBoundError>()
                .is_some()
    })
}

/// A fixture run that failed before it evaluated anything still writes one
/// JUnit document, so a CI collector records the failure.
fn write_junit_setup_failure(command: &str, message: &str) {
    if let Err(error) = junit::print_setup_failure(command, message) {
        eprintln!("evidencectl: could not write the JUnit report: {error}");
        REPORT_UNDELIVERED.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Whether the operator asked for the command tree rather than an operation.
/// `--help` and `-h` are recognized in any position, matching clap's own
/// help flags. A bare `help` token only counts in the subcommand position,
/// reached by skipping past the global `--format` flag when it comes first,
/// so `help --format json` and `--format json help` render the catalog while
/// a value spelled "help" carried by a later argument, such as the client id
/// in `source add help`, is never mistaken for a help request.
fn help_requested(arguments: &[OsString]) -> bool {
    let passthrough_start = runtime_passthrough_start(arguments);
    let outer_end = passthrough_start.unwrap_or(arguments.len());
    if arguments
        .iter()
        .skip(1)
        .take(outer_end.saturating_sub(1))
        .any(|argument| argument == "--help" || argument == "-h")
    {
        return true;
    }
    if passthrough_start.is_some()
        && arguments
            .get(outer_end)
            .is_some_and(|argument| argument == "--help" || argument == "-h")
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

/// Render the machine-readable command tree `--format json` help publishes,
/// using the same walker as the offline CLI reference catalog.
fn write_json_help() -> ExitCode {
    use std::io::Write as _;
    let catalog = registry_cli_reference::binary_catalog(
        command(),
        registry_platform_buildinfo::DISPLAY_VERSION,
        None,
    );
    match serde_json::to_string(&catalog) {
        Ok(catalog) => {
            let mut stdout = std::io::stdout().lock();
            if let Err(error) = writeln!(stdout, "{catalog}").and_then(|()| stdout.flush()) {
                eprintln!("evidencectl: could not write the JSON report: {error}");
                return ExitCode::from(report::OPERATIONAL_FAILURE_EXIT);
            }
        }
        Err(error) => {
            print_report(&report::failure(
                "help",
                report::OPERATIONAL_FAILURE_EXIT,
                vec![serde_json::json!({
                    "severity": "error",
                    "code": "evidencectl.help.unavailable",
                    "artifact": "command catalog",
                    "path": "$",
                    "message": "The machine-readable command catalog could not be rendered.",
                    "cause": error.to_string(),
                    "suggestedAction": "Run evidencectl --help for the human command reference.",
                })],
            ));
            return ExitCode::from(report::OPERATIONAL_FAILURE_EXIT);
        }
    }
    ExitCode::from(report::SUCCESS_EXIT)
}

fn requested_output_format(arguments: &[OsString]) -> OutputFormat {
    if legacy_json_named(arguments) {
        return OutputFormat::Json;
    }
    let outer_end = runtime_passthrough_start(arguments).unwrap_or(arguments.len());
    if arguments
        .iter()
        .take(outer_end)
        .enumerate()
        .any(|(index, argument)| {
            argument == "--format=json"
                || (argument == "--format"
                    && arguments
                        .get(index + 1)
                        .is_some_and(|value| value == "json"))
        })
    {
        OutputFormat::Json
    } else {
        OutputFormat::Human
    }
}

fn report_format_requested(arguments: &[OsString]) -> bool {
    let outer_end = runtime_passthrough_start(arguments).unwrap_or(arguments.len());
    arguments
        .iter()
        .skip(1)
        .take(outer_end.saturating_sub(1))
        .take_while(|argument| *argument != "--")
        .any(|argument| {
            argument == "--format"
                || argument
                    .to_str()
                    .is_some_and(|value| value.starts_with("--format="))
        })
}

/// Index of the first argument delegated to the Evidence runtime.
///
/// Global evidencectl options before that boundary remain evidencectl options.
/// Once the first runtime argument is present, every later token belongs to
/// `evidence`, including its own `--format` and dash-prefixed values.
fn runtime_passthrough_start(arguments: &[OsString]) -> Option<usize> {
    let (path, index) = named_command(arguments);
    (path.as_slice() == ["runtime"]).then_some(index)
}

/// Whether a command's legacy `--json` flag asked for JSON output. The flag
/// is an exact alias for `--format json`, so failures render as JSON too.
fn legacy_json_requested(command: &Command) -> bool {
    match command {
        Command::Target(target::TargetCommand::Explain(args)) => args.json,
        Command::Fixtures(fixtures::FixturesCommand::Run(args)) => args.json,
        Command::Fixtures(fixtures::FixturesCommand::RecordFacts(_)) => false,
        _ => false,
    }
}

fn unsupported_json_format_failure(command: &str) -> serde_json::Value {
    report::failure(
        command,
        report::USAGE_EXIT,
        vec![serde_json::json!({
            "severity": "error",
            "code": "evidencectl.format.unsupported",
            "artifact": command,
            "path": "$.format",
            "message": "The selected Evidence command does not provide a JSON report.",
            "suggestedAction": format!(
                "Rerun evidencectl {command} with --format human and do not parse its prose output."
            ),
        })],
    )
}

/// The usage refusal. `message` never repeats an argument the operator typed,
/// which may carry a value.
fn usage_failure_json(message: &str) -> serde_json::Value {
    report::failure(
        "usage",
        report::USAGE_EXIT,
        vec![serde_json::json!({
            "severity": "error",
            "code": "evidencectl.usage",
            "artifact": "command line",
            "path": "$",
            "message": message,
            "suggestedAction": "Run evidencectl --help or the selected command with --help, then retry using the documented arguments."
        })],
    )
}

/// Write one JSON report. A closed standard output leaves nothing to report
/// to, so the exit code the caller returns is the only remaining signal.
pub(crate) fn print_report_with_posture(
    report: &serde_json::Value,
    declared: Option<DeclaredPosture>,
) {
    if declared.is_none() {
        print_report(report);
    } else if let Err(error) = report::print_with_posture(report, declared) {
        report_write_error(&error);
    }
}

pub(crate) fn print_report(report: &serde_json::Value) {
    if let Err(error) = report::print(report) {
        report_write_error(&error);
    }
}

fn report_write_error(error: &std::io::Error) {
    eprintln!("evidencectl: could not write the JSON report: {error}");
    REPORT_UNDELIVERED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Set when a JSON report could not be written, so the process exits in the
/// operational class whatever the command itself concluded.
static REPORT_UNDELIVERED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The full subcommand path a parsed invocation selected, such as
/// `source mock serve`.
fn command_path(matches: &ArgMatches) -> String {
    let mut path = Vec::new();
    let mut matches = matches;
    while let Some((name, sub)) = matches.subcommand() {
        path.push(name);
        matches = sub;
    }
    path.join(" ")
}

fn usage_failure_human(message: &str) -> String {
    let diagnostic = &usage_failure_json(message)["diagnostics"][0];
    format!(
        "{}[{}] {} {}: {}\n  next: {}\n",
        diagnostic["severity"].as_str().unwrap_or("error"),
        diagnostic["code"].as_str().unwrap_or("evidencectl.usage"),
        diagnostic["artifact"].as_str().unwrap_or("command line"),
        diagnostic["path"].as_str().unwrap_or("$"),
        diagnostic["message"]
            .as_str()
            .unwrap_or("invalid arguments"),
        diagnostic["suggestedAction"]
            .as_str()
            .unwrap_or("Run evidencectl --help."),
    )
}

/// The refusal for `--format junit` on a command that is not a fixture run.
/// JUnit is not an error format, so the refusal is human prose on stderr and
/// the exit code carries the usage class.
fn unsupported_junit_failure_human(command: &str) -> String {
    format!(
        "error[evidencectl.format.unsupported] {command} $.format: The selected Evidence command does not provide a JUnit report.\n  next: Rerun evidencectl {command} with --format human or --format json; only evidencectl test and evidencectl fixtures run write JUnit.\n"
    )
}

fn write_usage_failure(message: &str, format: OutputFormat) {
    match format {
        OutputFormat::Human => eprint!("{}", usage_failure_human(message)),
        OutputFormat::Json => print_report(&usage_failure_json(message)),
    }
}

/// Write a refusal that is a report of diagnostics: the diagnostics and the
/// summary line on standard error, or the failure envelope carrying them.
fn write_report_failure(
    command: &str,
    exit: u8,
    found: &registry_platform_yaml::Report,
    format: OutputFormat,
    declared: Option<DeclaredPosture>,
) {
    match format {
        OutputFormat::Human => eprint!("{}", found.render_human()),
        OutputFormat::Json => print_report_with_posture(
            &report::failure(
                command,
                exit,
                found
                    .to_json_value()
                    .as_array()
                    .cloned()
                    .unwrap_or_default(),
            ),
            declared,
        ),
    }
}

fn safe_command(
    result: anyhow::Result<ExitCode>,
    code: &'static str,
    artifact: String,
    message: &'static str,
    suggested_action: &str,
) -> anyhow::Result<ExitCode> {
    result.map_err(|error| {
        if error.downcast_ref::<SafeCliFailure>().is_some() || authored::report_in(&error).is_some()
        {
            return error;
        }
        if let Some(refusal) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<fixture_record::FixtureRecordRefusal>())
        {
            return SafeCliFailure {
                operational: false,
                code: refusal.code().to_owned(),
                artifact,
                path: "$".to_owned(),
                message: refusal.message().to_owned(),
                suggested_action: refusal.suggested_action().to_owned(),
                cause: None,
            }
            .into();
        }
        if let Some(exists) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<build::OutputExists>())
        {
            return SafeCliFailure {
                operational: false,
                code: "evidence.package.output-exists".to_owned(),
                artifact,
                path: "--output".to_owned(),
                message: exists.to_string(),
                suggested_action: "Pass a new directory to --output, or move the existing one away if it is a candidate you no longer need, then rerun package.".to_owned(),
                cause: None,
            }
            .into();
        }
        if let Some(refusal) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<identity::Refusal>())
        {
            return SafeCliFailure {
                operational: false,
                code: refusal.code.to_owned(),
                artifact,
                path: "$".to_owned(),
                message: refusal.message.clone(),
                suggested_action: suggested_action.to_owned(),
                cause: None,
            }
            .into();
        }
        if let Some(diagnostic) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<build::TargetDocumentDiagnostic>())
        {
            return SafeCliFailure {
                operational: false,
                code: diagnostic.code.to_owned(),
                artifact: "deployment-target".to_owned(),
                path: diagnostic.path.clone(),
                message: diagnostic.message.to_owned(),
                suggested_action: suggested_action.to_owned(),
                cause: None,
            }
            .into();
        }
        if let Some(diagnostic) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<authoring::AuthoredDiagnostic>())
        {
            return SafeCliFailure {
                operational: false,
                code: diagnostic.code.clone(),
                artifact,
                path: diagnostic.path.clone(),
                message: diagnostic.message.clone(),
                suggested_action: suggested_action.to_owned(),
                cause: None,
            }
            .into();
        }
        if let Some(diagnostic) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<doctor::DoctorDiagnostic>())
        {
            return SafeCliFailure {
                operational: false,
                code: diagnostic.code.to_owned(),
                artifact: diagnostic.artifact.clone(),
                path: diagnostic.path.clone(),
                message: diagnostic.message.clone(),
                suggested_action: diagnostic.suggested_action.clone(),
                cause: None,
            }
            .into();
        }
        if let Some(diagnostic) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<runtime::DoctorOperationalDiagnostic>())
        {
            return SafeCliFailure {
                operational: true,
                code: "evidence.doctor.runtime-check-unavailable".to_owned(),
                artifact: diagnostic.artifact.clone(),
                path: "$".to_owned(),
                message: "The delegated Evidence runtime check did not complete within its execution bounds."
                    .to_owned(),
                suggested_action:
                    "Confirm the matching Evidence runtime can finish its check without exceeding the time or output limit, then rerun doctor."
                        .to_owned(),
                cause: None,
            }
            .into();
        }
        if let Some(diagnostic) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<status::StatusOperationalDiagnostic>())
        {
            return SafeCliFailure {
                operational: true,
                code: diagnostic.code.to_owned(),
                artifact: "runtime configuration".to_owned(),
                path: "$".to_owned(),
                message: diagnostic.message.to_owned(),
                suggested_action: diagnostic.suggested_action.to_owned(),
                cause: None,
            }
            .into();
        }
        let operational = operational_cause(&error);
        SafeCliFailure {
            operational,
            code: code.to_owned(),
            artifact,
            path: "$".to_owned(),
            message: message.to_owned(),
            suggested_action: if operational {
                "Verify required files and services, and select the matching Evidence binary, then retry the command.".to_owned()
            } else {
                suggested_action.to_owned()
            },
            cause: operational.then(|| format!("{error:#}")),
        }
        .into()
    })
}

fn write_safe_failure(
    failure: &SafeCliFailure,
    command: &str,
    format: OutputFormat,
    declared: Option<DeclaredPosture>,
) {
    match format {
        OutputFormat::Human => eprint!("{}", safe_failure_human(failure)),
        OutputFormat::Json => {
            print_report_with_posture(&safe_failure_json(failure, command), declared)
        }
    }
}

/// Render one refusal for an unknown `source suggest --select` pointer. The
/// human listing stays the plain refusal it has always been; the JSON
/// diagnostic carries the valid pointers as a machine-readable sibling.
fn write_unknown_selection_failure(
    unknown: &suggest::UnknownSelectionPointer,
    format: OutputFormat,
) {
    match format {
        OutputFormat::Human => eprintln!("evidencectl: {unknown}"),
        OutputFormat::Json => print_report(&report::failure(
            "source suggest",
            report::DOMAIN_REFUSAL_EXIT,
            vec![serde_json::json!({
                "severity": "error",
                "code": "evidencectl.source.select-unknown",
                "artifact": "source suggest",
                "path": "$.select",
                "message": format!("`--select {}` names nothing in this response schema.", unknown.pointer()),
                "suggestedAction": "Rerun with one of the pointers in availablePointers, or pass --list-pointers to print them.",
                "availablePointers": unknown.available_pointers(),
            })],
        )),
    }
}

/// A document the shared reader refused: its diagnostics, unchanged.
fn write_document_refusal(
    refused: &source_import::DocumentRefused,
    command: &str,
    format: OutputFormat,
) {
    match format {
        OutputFormat::Human => eprint!(
            "evidencectl {command} refused the {}.\n{}",
            refused.document,
            refused.report.render_human()
        ),
        OutputFormat::Json => {
            let serde_json::Value::Array(diagnostics) = refused.report.to_json_value() else {
                unreachable!("the reader's diagnostics are a JSON array");
            };
            print_report(&report::failure(
                command,
                report::DOMAIN_REFUSAL_EXIT,
                diagnostics,
            ));
        }
    }
}

/// The envelope every successful `--format json` command report shares, with
/// the command's own members merged in.
pub(crate) fn command_report(command: &str, members: serde_json::Value) -> serde_json::Value {
    report::success(command, "complete", members)
}

fn safe_failure_human(failure: &SafeCliFailure) -> String {
    let cause = failure
        .cause
        .as_deref()
        .map(|cause| format!("\n  cause: {cause}"))
        .unwrap_or_default();
    format!(
        "error[{}] {} {}: {}\n  next: {}{}\n",
        failure.code,
        failure.artifact,
        failure.path,
        failure.message,
        failure.suggested_action,
        cause
    )
}

fn safe_failure_json(failure: &SafeCliFailure, command: &str) -> serde_json::Value {
    let mut diagnostic = serde_json::json!({
        "severity": "error",
        "code": failure.code,
        "artifact": failure.artifact,
        "path": failure.path,
        "message": failure.message,
        "suggestedAction": failure.suggested_action,
    });
    if let Some(cause) = &failure.cause {
        diagnostic["cause"] = serde_json::Value::String(cause.clone());
    }
    report::failure(command, failure.exit(), vec![diagnostic])
}

/// Preserve the released request-response `--format` spelling now that the
/// top-level flag owns output rendering. Its two closed values are
/// unambiguous; new help uses `--response-format`.
fn normalized_process_args() -> Vec<OsString> {
    let arguments: Vec<OsString> = std::env::args_os().collect();
    if runtime_passthrough_start(&arguments).is_some() {
        arguments
    } else {
        normalize_arguments(arguments)
    }
}

/// Replace evidencectl with the selected, matching Evidence runtime so Unix
/// signals and all three standard streams retain their native runtime behavior.
fn run_runtime(args: &RuntimeArgs) -> ExitCode {
    let evidence = match evidence_binary::resolve_matching(None) {
        Ok(evidence) => evidence,
        Err(error) => {
            eprintln!("evidencectl runtime could not select evidence: {error:#}");
            return ExitCode::from(report::OPERATIONAL_FAILURE_EXIT);
        }
    };
    let mut command = ProcessCommand::new(evidence);
    command.args(&args.arguments);
    replace_with_runtime(command)
}

#[cfg(unix)]
fn replace_with_runtime(mut command: ProcessCommand) -> ExitCode {
    use std::os::unix::process::CommandExt as _;

    let error = command.exec();
    eprintln!("evidencectl runtime could not start evidence: {error}");
    ExitCode::from(report::OPERATIONAL_FAILURE_EXIT)
}

#[cfg(not(unix))]
fn replace_with_runtime(mut command: ProcessCommand) -> ExitCode {
    match command.status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(report::OPERATIONAL_FAILURE_EXIT),
        ),
        Err(error) => {
            eprintln!("evidencectl runtime could not start evidence: {error}");
            ExitCode::from(report::OPERATIONAL_FAILURE_EXIT)
        }
    }
}

fn normalize_arguments(mut arguments: Vec<OsString>) -> Vec<OsString> {
    let in_request_prepare = arguments
        .windows(2)
        .any(|pair| pair[0] == "request" && pair[1] == "prepare");
    if !in_request_prepare {
        return arguments;
    }
    let mut index = 0;
    while index < arguments.len() {
        if arguments[index] == "--format"
            && arguments
                .get(index + 1)
                .is_some_and(|value| value == "signed-jws" || value == "sd-jwt-vc")
        {
            arguments[index] = OsString::from("--response-format");
            index += 2;
            continue;
        }
        if arguments[index] == "--format=signed-jws" {
            arguments[index] = OsString::from("--response-format=signed-jws");
        } else if arguments[index] == "--format=sd-jwt-vc" {
            arguments[index] = OsString::from("--response-format=sd-jwt-vc");
        }
        index += 1;
    }
    arguments
}

/// The project a project check was given; clap requires it unless `--file`
/// is present, and the file check never reaches this.
fn project_of(args: &CheckArgs) -> &std::path::Path {
    args.project
        .as_deref()
        .expect("clap requires a project unless --file is given")
}

fn run_check_command(
    args: CheckArgs,
    format: OutputFormat,
    declared: DeclaredPosture,
) -> anyhow::Result<ExitCode> {
    let project = project_of(&args);
    let checked = check::check(
        project,
        args.target.as_deref(),
        args.require_deployment_closure || args.production,
        args.deny_warnings,
        declared,
    );
    let settings = args
        .target
        .as_deref()
        .map(check::target_explicit_settings)
        .transpose();
    let (checked, settings) = match settings {
        Ok(settings) => (checked, settings),
        Err(error) => (checked.and(Err(error)), None),
    };
    write_checked(checked, format, Some(declared), settings, |found| {
        check::refused_check_report(project, args.target.as_deref(), found)
    })
}

fn run_explain_command(args: ExplainArgs, format: OutputFormat) -> anyhow::Result<ExitCode> {
    let checked = check::explain(&args.project, args.target.as_deref());
    write_checked(checked, format, None, None, |found| {
        check::refused_explain_report(&args.project, args.target.as_deref(), found)
    })
}

/// Write a check or explain verdict: its report when it was reached, or the
/// refused report carrying every diagnostic that refused it.
fn write_checked(
    checked: anyhow::Result<check::Checked>,
    format: OutputFormat,
    declared: Option<DeclaredPosture>,
    settings: Option<Vec<registry_cli_report::ExplicitSettingLine>>,
    refused: impl FnOnce(&registry_platform_yaml::Report) -> serde_json::Value,
) -> anyhow::Result<ExitCode> {
    match checked {
        Ok(checked) => {
            write_check_report(
                &checked.report,
                &checked.diagnostics,
                format,
                declared,
                settings,
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => match authored::report_in(&error) {
            Some(found) => {
                write_check_report(&refused(found), found, format, declared, settings)?;
                Ok(ExitCode::from(report::DOMAIN_REFUSAL_EXIT))
            }
            None => Err(error),
        },
    }
}

fn write_check_report(
    report: &serde_json::Value,
    diagnostics: &registry_platform_yaml::Report,
    format: OutputFormat,
    declared: Option<DeclaredPosture>,
    settings: Option<Vec<registry_cli_report::ExplicitSettingLine>>,
) -> anyhow::Result<()> {
    match format {
        OutputFormat::Human => check::render_human_with_settings(
            report,
            diagnostics,
            settings.as_deref().unwrap_or(&[]),
            &mut std::io::stdout(),
        )?,
        OutputFormat::Json => {
            use std::io::Write as _;
            let mut stdout = std::io::stdout().lock();
            writeln!(
                stdout,
                "{}",
                report::render_with_explicit_settings(report, declared, settings)
            )?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;
    use std::{collections::BTreeSet, path::Path};

    const REQUEST_LOCAL_NO_NAME: &[&str] = &[
        "--purpose",
        "eligibility",
        "--evidence-url",
        "https://evidence.example.test",
        "--header",
        "@headers",
        "--runtime-config",
        "evidence.yaml",
    ];
    const REQUEST_PROFILE_NO_NAME: &[&str] = &[
        "--profile",
        "client.json",
        "--requirement",
        "urn:example:requirement",
    ];

    fn prefixed<'a>(prefix: &[&'a str], tail: &[&'a str]) -> Vec<&'a str> {
        let mut args = Vec::with_capacity(1 + prefix.len() + tail.len());
        args.push("evidencectl");
        args.extend_from_slice(prefix);
        args.extend_from_slice(tail);
        args
    }

    fn find_subcommand<'a>(root: &'a clap::Command, path: &[&str]) -> &'a clap::Command {
        path.iter().fold(root, |current, &name| {
            current
                .find_subcommand(name)
                .unwrap_or_else(|| panic!("missing subcommand {name}"))
        })
    }

    fn find_arg<'a>(command: &'a clap::Command, long_or_id: &str) -> &'a clap::Arg {
        command
            .get_arguments()
            .find(|argument| {
                argument.get_long() == Some(long_or_id) || argument.get_id() == long_or_id
            })
            .unwrap_or_else(|| panic!("missing argument {long_or_id}"))
    }

    fn parse_matches(args: &[&str], case: &str) -> ArgMatches {
        let matches = command()
            .try_get_matches_from(args)
            .unwrap_or_else(|_| panic!("{case} must parse"));
        assert!(
            Cli::from_arg_matches(&matches).is_ok(),
            "{case} must decode"
        );
        matches
    }

    fn subcommand_matches<'a>(matches: &'a ArgMatches, path: &[&str]) -> &'a ArgMatches {
        path.iter().fold(matches, |current, &name| {
            current
                .subcommand_matches(name)
                .unwrap_or_else(|| panic!("missing subcommand matches for {name}"))
        })
    }

    fn assert_visible_flag<'a>(
        command: &'a clap::Command,
        long: &str,
        required: bool,
        value_name: Option<&str>,
    ) -> &'a clap::Arg {
        let arg = find_arg(command, long);
        assert!(
            !arg.is_hide_set() && arg.get_index().is_none() && arg.get_long() == Some(long),
            "--{long} must be an explicit visible flag"
        );
        assert_eq!(
            arg.is_required_set(),
            required,
            "--{long} required mismatch"
        );
        if let Some(expected) = value_name {
            assert!(
                arg.get_value_names()
                    .is_some_and(|names| names.len() == 1 && names[0].as_str() == expected),
                "--{long} must advertise {expected}"
            );
        }
        arg
    }

    fn assert_parse_ok(prefix: &[&str], cases: &[(&str, &[&str])]) {
        for &(case, tail) in cases {
            assert!(
                Cli::try_parse_from(prefixed(prefix, tail)).is_ok(),
                "{case} must parse"
            );
        }
    }

    fn assert_parse_errors(prefix: &[&str], cases: &[(&str, &[&str], ErrorKind)]) {
        for &(case, tail, expected_kind) in cases {
            let error = Cli::try_parse_from(prefixed(prefix, tail))
                .expect_err("invalid arguments must fail");
            assert_eq!(error.kind(), expected_kind, "{case}: unexpected error kind");
        }
    }

    #[test]
    fn fixture_fact_recording_requires_explicit_write_and_its_own_target() {
        let base = [
            "evidencectl",
            "fixtures",
            "record-facts",
            "project",
            "--target",
            "target.yaml",
            "--fixture",
            "fixtures/cases.yaml",
        ];
        assert_eq!(
            command()
                .try_get_matches_from(base)
                .expect_err("--write is mandatory")
                .kind(),
            ErrorKind::MissingRequiredArgument
        );
        assert!(command()
            .try_get_matches_from(base.into_iter().chain(["--write"]),)
            .is_ok());
    }

    #[test]
    fn wallet_delivery_has_a_named_product_subtree() {
        let tree = command();
        let wallet = tree.find_subcommand("oid4vci").expect("oid4vci subtree");
        for action in ["check", "inspect", "openapi", "serve"] {
            assert!(wallet.find_subcommand(action).is_some(), "missing {action}");
        }
        assert!(command()
            .try_get_matches_from([
                "evidencectl",
                "oid4vci",
                "check",
                "--runtime-config",
                "runtime.yaml",
                "--format",
                "json",
            ])
            .is_ok());
    }

    #[test]
    fn a_bounded_delegated_run_is_an_operational_failure() {
        let bound = anyhow::Error::new(evidence_binary::DelegatedRunBoundError::for_test())
            .context("evidence fixtures run");
        assert!(operational_cause(&bound));
        assert!(!operational_cause(&anyhow::anyhow!(
            "authored input refused"
        )));
    }

    #[test]
    fn a_wrapped_command_whose_delegated_run_is_bounded_exits_operational() {
        let bound = anyhow::Error::new(evidence_binary::DelegatedRunBoundError::for_test())
            .context("evidence version handshake");
        let error = safe_command(
            Err(bound),
            "evidence.test.failed",
            "project".to_owned(),
            "Evidence could not run the fixtures.",
            "Correct the project and rerun test.",
        )
        .unwrap_err();
        let failure = error
            .downcast_ref::<SafeCliFailure>()
            .expect("safe failure");
        assert!(failure.operational);
        assert_eq!(failure.exit(), report::OPERATIONAL_FAILURE_EXIT);
    }

    /// The usage line of `source suggest` names the two alternatives and no
    /// `--project` flag.
    #[test]
    fn source_suggest_usage_names_the_two_alternatives() {
        let mut command = command();
        let suggest = command
            .find_subcommand_mut("source")
            .and_then(|source| source.find_subcommand_mut("suggest"))
            .expect("source suggest is declared");
        let usage = suggest.render_usage().to_string();
        assert!(usage.contains("<--openapi <OPENAPI>|PROJECT>"), "{usage}");
        assert!(!usage.contains("--project"), "{usage}");
    }

    /// Commands that answer `--format json` with a JSON report.
    const JSON_REPORTING_COMMANDS: &[&str] = &[
        "ask",
        "connection check",
        "init",
        "check",
        "explain",
        "types",
        "access profile list",
        "test",
        "package",
        "generate identity-facts",
        "keygen signing",
        "keygen secret",
        "keygen token",
        "keygen holder",
        "keygen client-assertion",
        "jwks",
        "jwk from-pem",
        "new",
        "fixtures run",
        "fixtures record-facts",
        "doctor",
        "status",
        "artifact inspect",
        "source suggest",
        "source diff",
        "source import",
        "source update",
        "source mock check",
        "target explain",
        "tooling editor",
        "oid4vci check",
        "provision",
    ];

    /// Protocol and artifact output, or a foreground service without a report.
    const NON_REPORT_COMMANDS: &[&str] = &[
        "api",
        "oid4vci inspect",
        "oid4vci openapi",
        "oid4vci serve",
        "runtime",
    ];

    /// The hidden subcommand hosting `rstack dev`. Its arguments belong to
    /// `registry-rstack-dev`, which owns that contract, so the rules below
    /// about this CLI's own surface skip it.
    const HOSTED_RUNNER: &str = "rstack-dev";

    fn leaf_paths(command: &clap::Command, prefix: &mut Vec<String>, leaves: &mut Vec<String>) {
        let subcommands: Vec<_> = command
            .get_subcommands()
            .filter(|sub| sub.get_name() != "help" && sub.get_name() != HOSTED_RUNNER)
            .collect();
        if subcommands.is_empty() {
            leaves.push(prefix.join(" "));
        }
        for sub in subcommands {
            prefix.push(sub.get_name().to_owned());
            leaf_paths(sub, prefix, leaves);
            prefix.pop();
        }
    }

    /// The pre-parse legacy `--json` list names exactly the commands that
    /// define the flag.
    #[test]
    fn legacy_json_commands_are_the_ones_defining_the_flag() {
        fn defining(command: &clap::Command, prefix: &mut Vec<String>, found: &mut Vec<String>) {
            if command
                .get_arguments()
                .any(|argument| argument.get_id() == "json")
            {
                found.push(prefix.join(" "));
            }
            for sub in command
                .get_subcommands()
                .filter(|sub| sub.get_name() != HOSTED_RUNNER)
            {
                prefix.push(sub.get_name().to_owned());
                defining(sub, prefix, found);
                prefix.pop();
            }
        }
        let mut found = Vec::new();
        defining(&command(), &mut Vec::new(), &mut found);
        let listed: Vec<String> = LEGACY_JSON_COMMANDS
            .iter()
            .map(|path| path.join(" "))
            .collect();
        assert_eq!(found, listed);
        assert_eq!(
            found.iter().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(["fixtures run", "target explain"]),
            "only fixtures run and target explain retain the legacy --json flag"
        );
        let runtime = "/srv/evidence/runtime.yaml";
        for (case, tail, expected) in [
            ("doctor-removed", &["doctor", "--json"][..], false),
            (
                "doctor-runtime-removed",
                &["doctor", "--runtime-config", runtime, "--json"][..],
                false,
            ),
            (
                "fixtures-run-retained",
                &["fixtures", "run", "--json"][..],
                true,
            ),
            (
                "target-explain-retained",
                &["target", "explain", "target", "--json"][..],
                true,
            ),
        ] {
            let arguments: Vec<OsString> = prefixed(&[], tail)
                .into_iter()
                .map(OsString::from)
                .collect();
            assert_eq!(
                legacy_json_named(&arguments),
                expected,
                "{case}: unexpected legacy --json detection"
            );
        }
    }

    /// Every command declares its report or stream mode, so a command added
    /// later cannot silently answer `--format json` with prose or an artifact.
    #[test]
    fn every_command_declares_whether_it_reports_json() {
        let mut leaves = Vec::new();
        leaf_paths(&command(), &mut Vec::new(), &mut leaves);
        let unclassified: Vec<_> = leaves
            .iter()
            .filter(|leaf| {
                !JSON_REPORTING_COMMANDS.contains(&leaf.as_str())
                    && !NON_REPORT_COMMANDS.contains(&leaf.as_str())
                    && !HUMAN_ONLY_COMMANDS
                        .iter()
                        .any(|path| path.join(" ") == **leaf)
            })
            .collect();
        assert!(
            unclassified.is_empty(),
            "unclassified commands: {unclassified:#?}"
        );
    }

    #[test]
    fn canonical_commands_require_positional_projects_and_explicit_targets() {
        let tree = command();
        assert_visible_flag(
            find_subcommand(&tree, &["init"]),
            "template-dir",
            false,
            Some("DIR"),
        );
        for (path, argument) in tree_arguments(&tree, tree.get_name()) {
            assert_ne!(
                argument.get_long(),
                Some("starter"),
                "{path} must not define retired --starter"
            );
        }

        assert_parse_ok(
            &[],
            &[
                (
                    "init",
                    &[
                        "init",
                        "project",
                        "--template-dir",
                        "templates/local",
                        "--profile",
                        "local",
                    ],
                ),
                ("check", &["check", "project"]),
                ("explain", &["explain", "project", "--target", "target"]),
                ("test", &["test", "project", "--target", "target"]),
                (
                    "package",
                    &[
                        "package",
                        "project",
                        "--target",
                        "target",
                        "--output",
                        "candidate",
                    ],
                ),
            ],
        );

        assert_parse_errors(
            &["init", "project"],
            &[
                (
                    "retired-starter",
                    &["--starter", "templates/local", "--profile", "local"],
                    ErrorKind::UnknownArgument,
                ),
                (
                    "conflict-openapi",
                    &[
                        "--template-dir",
                        "templates/local",
                        "--openapi",
                        "source.openapi.yaml",
                        "--profile",
                        "local",
                    ],
                    ErrorKind::ArgumentConflict,
                ),
                (
                    "missing-source",
                    &["--profile", "local"],
                    ErrorKind::MissingRequiredArgument,
                ),
            ],
        );
        assert_parse_errors(
            &[],
            &[
                (
                    "test-local",
                    &["test", "project", "--target", "target", "--local"],
                    ErrorKind::UnknownArgument,
                ),
                (
                    "check-project",
                    &["check"],
                    ErrorKind::MissingRequiredArgument,
                ),
                (
                    "explain-project",
                    &["explain"],
                    ErrorKind::MissingRequiredArgument,
                ),
                (
                    "test-project",
                    &["test"],
                    ErrorKind::MissingRequiredArgument,
                ),
                (
                    "package-project",
                    &["package", "--target", "target", "--output", "candidate"],
                    ErrorKind::MissingRequiredArgument,
                ),
            ],
        );
    }

    #[test]
    fn production_check_and_runtime_doctor_require_explicit_inputs() {
        assert_parse_errors(
            &["check", "project"],
            &[(
                "production-needs-target",
                &["--production"],
                ErrorKind::MissingRequiredArgument,
            )],
        );
        assert_parse_ok(
            &["check", "project"],
            &[("production-target", &["--production", "--target", "target"])],
        );

        let tree = command();
        let doctor_cmd = find_subcommand(&tree, &["doctor"]);
        assert_visible_flag(doctor_cmd, "runtime-config", true, None);
        assert!(
            !doctor_cmd.get_arguments().any(|arg| {
                matches!(arg.get_id().as_str(), "project" | "json")
                    || matches!(arg.get_long(), Some("project" | "json"))
            }),
            "doctor must not define project or legacy --json arguments"
        );

        let runtime = "/srv/evidence/runtime.yaml";
        assert_parse_ok(
            &[],
            &[
                (
                    "doctor-runtime-config",
                    &["doctor", "--runtime-config", runtime],
                ),
                (
                    "doctor-runtime-flags",
                    &[
                        "doctor",
                        "--runtime-config",
                        runtime,
                        "--require-audit-under",
                        "/var/lib/evidence",
                        "--without-audit-lock",
                    ],
                ),
                (
                    "artifact-inspect-candidate",
                    &["artifact", "inspect", "candidate"],
                ),
                (
                    "artifact-inspect-current-dir",
                    &["artifact", "inspect", "."],
                ),
            ],
        );

        assert_parse_errors(
            &["doctor"],
            &[
                (
                    "missing-runtime-config",
                    &[],
                    ErrorKind::MissingRequiredArgument,
                ),
                (
                    "positional-project",
                    &["candidate"],
                    ErrorKind::UnknownArgument,
                ),
                (
                    "project-flag",
                    &["--project", "candidate"],
                    ErrorKind::UnknownArgument,
                ),
                (
                    "project-and-json",
                    &["--project", "candidate", "--json"],
                    ErrorKind::UnknownArgument,
                ),
                (
                    "runtime-config-and-json",
                    &["--runtime-config", runtime, "--json"],
                    ErrorKind::UnknownArgument,
                ),
            ],
        );
        assert_parse_errors(
            &["artifact", "inspect"],
            &[("missing-project", &[], ErrorKind::MissingRequiredArgument)],
        );
    }

    #[test]
    fn request_prepare_keeps_subject_input_forms_mutually_exclusive() {
        let tree = command();
        let prepare_cmd = find_subcommand(&tree, &["request", "prepare"]);
        assert_visible_flag(prepare_cmd, "definition", false, Some("ID"));
        assert_visible_flag(prepare_cmd, "profile", false, None);
        assert_visible_flag(prepare_cmd, "name", true, None);

        let base = prefixed(
            &[
                "request",
                "prepare",
                "--definition",
                "question",
                "--name",
                "retained-request",
            ],
            REQUEST_LOCAL_NO_NAME,
        );
        let profile_base = prefixed(
            &["request", "prepare", "--name", "retained-request"],
            REQUEST_PROFILE_NO_NAME,
        );

        assert_parse_ok(
            &base[1..],
            &[
                ("base", &[]),
                ("subject", &["--subject", "person:id=123"]),
                ("subjects-file", &["--subjects-file", "subjects.json"]),
            ],
        );
        assert_parse_errors(
            &base[1..],
            &[(
                "duplicate-subject",
                &[
                    "--subject",
                    "person:id=123",
                    "--subjects-file",
                    "subjects.json",
                ],
                ErrorKind::ArgumentConflict,
            )],
        );

        for (case, source_args, extra, expected_def, expected_profile, expected_project) in [
            (
                "definition-default",
                base.as_slice(),
                None,
                Some("question"),
                None,
                ".",
            ),
            (
                "definition-explicit",
                base.as_slice(),
                Some("output-dir"),
                Some("question"),
                None,
                "output-dir",
            ),
            (
                "profile-default",
                profile_base.as_slice(),
                None,
                None,
                Some("client.json"),
                ".",
            ),
            (
                "profile-explicit",
                profile_base.as_slice(),
                Some("output-dir"),
                None,
                Some("client.json"),
                "output-dir",
            ),
        ] {
            let mut arguments = source_args.to_vec();
            if let Some(project) = extra {
                arguments.push(project);
            }
            let matches = parse_matches(&arguments, case);
            let parsed = subcommand_matches(&matches, &["request", "prepare"]);
            assert_eq!(
                parsed.get_one::<String>("definition").map(String::as_str),
                expected_def,
                "{case}"
            );
            assert_eq!(
                parsed.get_one::<PathBuf>("profile").map(PathBuf::as_path),
                expected_profile.map(Path::new),
                "{case}"
            );
            assert_eq!(
                parsed.get_one::<String>("name").map(String::as_str),
                Some("retained-request"),
                "{case}"
            );
            assert_eq!(
                parsed.get_one::<PathBuf>("project").map(PathBuf::as_path),
                Some(Path::new(expected_project)),
                "{case}"
            );
        }

        let mut bare_definition = vec!["question", "--name", "retained-request"];
        bare_definition.extend_from_slice(REQUEST_LOCAL_NO_NAME);
        let mut missing_source = vec!["--name", "retained-request"];
        missing_source.extend_from_slice(REQUEST_LOCAL_NO_NAME);
        let mut definition_no_name = vec!["--definition", "question"];
        definition_no_name.extend_from_slice(REQUEST_LOCAL_NO_NAME);
        let mut both_sources = vec!["--definition", "question", "--name", "retained-request"];
        both_sources.extend_from_slice(REQUEST_PROFILE_NO_NAME);
        let mut extra_project = vec!["--name", "retained-request"];
        extra_project.extend_from_slice(REQUEST_PROFILE_NO_NAME);
        extra_project.extend(["output-dir", "extra-dir"]);

        assert_parse_errors(
            &["request", "prepare"],
            &[
                (
                    "bare-positional-definition",
                    bare_definition.as_slice(),
                    ErrorKind::MissingRequiredArgument,
                ),
                (
                    "missing-source",
                    missing_source.as_slice(),
                    ErrorKind::MissingRequiredArgument,
                ),
                (
                    "both-definition-and-profile",
                    both_sources.as_slice(),
                    ErrorKind::ArgumentConflict,
                ),
                (
                    "definition-missing-name",
                    definition_no_name.as_slice(),
                    ErrorKind::MissingRequiredArgument,
                ),
                (
                    "profile-missing-name",
                    REQUEST_PROFILE_NO_NAME,
                    ErrorKind::MissingRequiredArgument,
                ),
                (
                    "extra-positional-project",
                    extra_project.as_slice(),
                    ErrorKind::UnknownArgument,
                ),
            ],
        );
    }

    #[test]
    fn request_response_format_compatibility_preserves_both_format_meanings() {
        let base = prefixed(
            &[
                "request",
                "prepare",
                "--definition",
                "question",
                "--name",
                "retained-request",
            ],
            REQUEST_LOCAL_NO_NAME,
        );
        for arguments in [
            base.iter()
                .copied()
                .chain(["--response-format", "signed-jws", "--format", "json"])
                .map(OsString::from)
                .collect::<Vec<_>>(),
            ["evidencectl", "--format", "json"]
                .into_iter()
                .chain(base.iter().copied().skip(1))
                .chain(["--response-format", "signed-jws"])
                .map(OsString::from)
                .collect::<Vec<_>>(),
        ] {
            assert!(Cli::try_parse_from(arguments).is_ok());
        }

        let equals = normalize_arguments(
            base.iter()
                .copied()
                .chain(["--format=sd-jwt-vc"])
                .map(OsString::from)
                .collect(),
        );
        assert!(equals
            .iter()
            .any(|value| value == "--response-format=sd-jwt-vc"));
        assert!(Cli::try_parse_from(equals).is_ok());

        let duplicate = normalize_arguments(
            base.iter()
                .copied()
                .chain(["--format", "sd-jwt-vc", "--response-format", "signed-jws"])
                .map(OsString::from)
                .collect(),
        );
        assert_eq!(
            Cli::try_parse_from(duplicate)
                .expect_err("old and new response-format spellings conflict")
                .kind(),
            ErrorKind::ArgumentConflict
        );

        let unrelated = vec![
            OsString::from("evidencectl"),
            OsString::from("verify"),
            OsString::from("--format=sd-jwt-vc"),
        ];
        assert_eq!(normalize_arguments(unrelated.clone()), unrelated);
    }

    #[test]
    fn canonical_failure_renderers_exclude_rejected_values_in_both_formats() {
        const CANARY: &str = "selector-value-never-render";
        let error = safe_command(
            Err(anyhow::anyhow!(CANARY)),
            "evidence.check.failed",
            "project/evidence-project.yaml".to_owned(),
            "Evidence could not inspect the selected authoring project.",
            "Correct the selected project or target artifact and rerun check.",
        )
        .expect_err("refusal");
        let failure = error
            .downcast_ref::<SafeCliFailure>()
            .expect("safe failure");
        let human = safe_failure_human(failure);
        let json = safe_failure_json(failure, "check").to_string();
        assert!(!human.contains(CANARY));
        assert!(!json.contains(CANARY));
        for expected in [failure.message.as_str(), failure.suggested_action.as_str()] {
            assert!(human.contains(expected));
            assert!(json.contains(expected));
        }
    }

    #[test]
    fn an_operational_failure_carries_its_cause_in_both_formats() {
        let io_failure = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "No such file or directory (os error 2)",
        ))
        .context("inspecting target parent");
        let error = safe_command(
            Err(io_failure),
            "evidence.check.failed",
            "project".to_owned(),
            "Evidence could not inspect the selected authoring project.",
            "Correct the selected project or target artifact and rerun check.",
        )
        .expect_err("operational refusal");
        let failure = error
            .downcast_ref::<SafeCliFailure>()
            .expect("safe failure");
        assert!(failure.operational);
        let human = safe_failure_human(failure);
        let json = safe_failure_json(failure, "check").to_string();
        for report in [&human, &json] {
            assert!(report.contains("inspecting target parent"), "{report}");
        }
        let diagnostic = safe_failure_json(failure, "check")["diagnostics"][0].clone();
        assert_eq!(
            diagnostic["cause"].as_str(),
            Some("inspecting target parent: No such file or directory (os error 2)")
        );
    }

    #[test]
    fn canonical_wrapper_preserves_target_field_diagnostics() {
        let error = safe_command(
            Err(anyhow::Error::new(build::TargetDocumentDiagnostic {
                code: "evidence.target.governance-version",
                path: "governance.yaml:/version".to_owned(),
                message: "deployment governance version must be 1".to_owned(),
            })),
            "evidence.package.failed",
            "project".to_owned(),
            "Evidence could not compile the selected deployment candidate.",
            "Correct the selected project or target findings and rerun package with a new output directory.",
        )
        .expect_err("target refusal");
        let failure = error
            .downcast_ref::<SafeCliFailure>()
            .expect("safe failure");
        assert!(!failure.operational);
        assert_eq!(failure.code, "evidence.target.governance-version");
        assert_eq!(failure.artifact, "deployment-target");
        assert_eq!(failure.path, "governance.yaml:/version");
        assert_eq!(failure.message, "deployment governance version must be 1");
    }

    #[test]
    fn usage_failure_renderers_are_value_free_and_preserve_six_fields() {
        const CANARY: &str = "unknown-selector-value-never-render";
        let arguments = normalize_arguments(
            [
                "evidencectl",
                "--format",
                "json",
                "check",
                "project",
                CANARY,
            ]
            .into_iter()
            .map(OsString::from)
            .collect(),
        );
        assert_eq!(requested_output_format(&arguments), OutputFormat::Json);
        let error = Cli::try_parse_from(&arguments).err().unwrap();
        let message = registry_cli_report::usage_message(&error, &cli_command(), &arguments);
        let json = usage_failure_json(&message);
        let human = usage_failure_human(&message);
        assert!(!json.to_string().contains(CANARY));
        assert!(!human.contains(CANARY));
        let diagnostic = &json["diagnostics"][0];
        for field in [
            "severity",
            "code",
            "artifact",
            "path",
            "message",
            "suggestedAction",
        ] {
            assert!(diagnostic.get(field).is_some(), "missing {field}");
        }
        for field in ["message", "suggestedAction"] {
            assert!(human.contains(diagnostic[field].as_str().unwrap()));
        }
    }

    #[test]
    fn materialized_source_mock_serve_rejects_ephemeral_generation_options() {
        for option in [
            ["--operation", "GET /records"],
            ["--seed", "1"],
            ["--as-of", "2026-08-13"],
        ] {
            let error = Cli::try_parse_from(
                [
                    "evidencectl",
                    "source",
                    "mock",
                    "serve",
                    "--config",
                    "source.yaml",
                ]
                .into_iter()
                .chain(option),
            )
            .expect_err("materialized serving must reject ephemeral generation options");
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        }

        let explain = Cli::try_parse_from([
            "evidencectl",
            "source",
            "mock",
            "serve",
            "--config",
            "source.yaml",
            "--explain",
        ])
        .expect_err("materialized serving must reject generator explanations");
        assert_eq!(explain.kind(), ErrorKind::ArgumentConflict);

        assert!(Cli::try_parse_from([
            "evidencectl",
            "source",
            "mock",
            "serve",
            "--config",
            "source.yaml",
            "--http-addr",
            "127.0.0.1:4010",
        ])
        .is_ok());
    }

    #[test]
    fn stored_source_mock_generation_reuses_settings_and_can_append_cases() {
        for option in [["--seed", "1"], ["--as-of", "2026-08-13"]] {
            let error = Cli::try_parse_from(
                [
                    "evidencectl",
                    "source",
                    "mock",
                    "generate",
                    "--config",
                    "source.yaml",
                ]
                .into_iter()
                .chain(option),
            )
            .expect_err("stored generation must reject new generation inputs");
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        }

        assert!(Cli::try_parse_from([
            "evidencectl",
            "source",
            "mock",
            "generate",
            "--config",
            "source.yaml",
            "--operation",
            "GET /records/{id}",
            "--case",
            "second-record",
            "--path-parameter",
            "id=123",
        ])
        .is_ok());

        assert!(Cli::try_parse_from([
            "evidencectl",
            "source",
            "mock",
            "generate",
            "--config",
            "source.yaml",
            "--explain",
        ])
        .is_ok());
    }

    /// Every argument in the built command tree, with the command path that
    /// owns it, so a rule can be asserted across the whole binary at once.
    fn tree_arguments(command: &clap::Command, path: &str) -> Vec<(String, clap::Arg)> {
        let mut arguments: Vec<(String, clap::Arg)> = command
            .get_arguments()
            .map(|argument| (path.to_owned(), argument.clone()))
            .collect();
        for subcommand in command
            .get_subcommands()
            .filter(|subcommand| subcommand.get_name() != HOSTED_RUNNER)
        {
            let child = format!("{path} {}", subcommand.get_name());
            arguments.extend(tree_arguments(subcommand, &child));
        }
        arguments
    }

    #[test]
    fn project_names_one_project_directory_across_every_subcommand() {
        let command = command();
        let arguments = tree_arguments(&command, command.get_name());
        let projects: Vec<_> = arguments
            .iter()
            .filter(|(_, argument)| {
                argument.get_id() == "project" || argument.get_long() == Some("project")
            })
            .collect();
        assert!(
            projects.len() >= 18,
            "the whole tree must be walked (expected at least 18 project arguments)"
        );

        // Shared registry-cli-api subcommands own their own project argument.
        let shared_cli_api =
            |path: &str| matches!(path, "evidencectl api" | "evidencectl connection use");

        // A positional PROJECT has no second spelling as a flag, and every
        // Evidence-owned project argument is visible and positional.
        for (path, argument) in &projects {
            assert_ne!(
                argument.get_id(),
                "legacy_project",
                "{path} must not keep `--project` beside its positional PROJECT"
            );
            if !shared_cli_api(path) {
                assert_ne!(
                    argument.get_long(),
                    Some("project"),
                    "{path} must not expose --project"
                );
                assert!(
                    argument.get_index().is_some(),
                    "{path} PROJECT must be positional"
                );
                assert!(!argument.is_hide_set(), "{path} PROJECT must be visible");
            }
        }

        assert!(
            !projects
                .iter()
                .any(|(path, _)| path == "evidencectl doctor"),
            "evidencectl doctor must not declare a project argument"
        );

        let (_, inspect_project) = projects
            .iter()
            .find(|(path, _)| path == "evidencectl artifact inspect")
            .expect("artifact inspect must declare positional PROJECT");
        assert!(
            inspect_project.is_required_set() && inspect_project.get_default_values().is_empty(),
            "evidencectl artifact inspect PROJECT must remain required with no implicit default"
        );

        let (_, request_project) = projects
            .iter()
            .find(|(path, _)| path == "evidencectl request prepare")
            .expect("request prepare must declare positional PROJECT");
        assert!(
            !request_project.is_required_set(),
            "evidencectl request prepare PROJECT must be optional"
        );
        assert_eq!(
            request_project.get_default_values(),
            ["."],
            "evidencectl request prepare PROJECT must default to the current directory"
        );
        let request_help = request_project
            .get_help()
            .expect("evidencectl request prepare PROJECT carries help")
            .to_string();
        let request_long_help = request_project
            .get_long_help()
            .map(|text| text.to_string())
            .unwrap_or_default();
        let request_guidance = format!("{request_help} {request_long_help}").to_ascii_lowercase();
        assert!(
            request_guidance.contains("directory")
                && request_guidance.contains(".evidence/requests"),
            "evidencectl request prepare PROJECT help must describe the .evidence/requests output directory"
        );
        assert!(
            !request_guidance.contains("editable project")
                && !request_guidance.contains("deployment project"),
            "evidencectl request prepare PROJECT must not claim an editable or deployment project requirement"
        );

        // These commands name their own project shape in their help and are
        // outside the shared phrase below.
        let own_phrase = |path: &str| {
            [
                "evidencectl api",
                "evidencectl connection use",
                "evidencectl check",
                "evidencectl explain",
                "evidencectl test",
                "evidencectl package",
                "evidencectl generate identity-facts",
                "evidencectl artifact inspect",
                "evidencectl request prepare",
            ]
            .contains(&path)
        };
        let documented: Vec<_> = projects
            .iter()
            .filter(|(path, argument)| !argument.is_hide_set() && !own_phrase(path))
            .collect();
        assert_eq!(
            documented
                .iter()
                .map(|(path, _)| path.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "evidencectl access profile list",
                "evidencectl fixtures record-facts",
                "evidencectl fixtures run",
                "evidencectl source suggest",
                "evidencectl source mock serve",
                "evidencectl source mock generate",
                "evidencectl source mock check",
                "evidencectl source diff",
                "evidencectl source import",
                "evidencectl source update",
                "evidencectl source detach",
                "evidencectl target new",
                "evidencectl target explain",
                "evidencectl tooling editor",
                "evidencectl types",
            ]),
            "every documented project argument must be covered by this rule"
        );

        for (path, argument) in projects.iter().filter(|(path, _)| !own_phrase(path)) {
            assert!(
                !argument.is_required_set(),
                "{path} PROJECT must be optional so the current directory is always a valid answer"
            );
        }

        for (path, argument) in documented {
            let help = argument
                .get_help()
                .expect("every documented PROJECT carries help")
                .to_string();
            assert!(
                help.starts_with("Evidence project directory"),
                "{path} PROJECT help must open with the shared phrase"
            );
            let long_help = argument
                .get_long_help()
                .unwrap_or_else(|| panic!("{path} must state the project shape it needs"))
                .to_string();
            assert!(
                long_help.contains("editable project") || long_help.contains("deployment project"),
                "{path} PROJECT must name the project shape it needs"
            );
            if *path == "evidencectl source suggest" {
                assert!(
                    help.contains("printed when this is absent"),
                    "{path} PROJECT stays absent to keep the draft print-only"
                );
            } else {
                assert!(
                    help.contains("defaults to the current directory"),
                    "{path} PROJECT must say the current directory is the default"
                );
            }
        }
    }

    #[test]
    fn the_project_commands_a_newcomer_reaches_for_run_without_the_flag() {
        assert_parse_ok(
            &[],
            &[
                ("artifact inspect", &["artifact", "inspect", "."]),
                ("access profile list", &["access", "profile", "list"]),
                ("fixtures run", &["fixtures", "run"]),
                (
                    "package",
                    &[
                        "package",
                        ".",
                        "--target",
                        "deployment/local",
                        "--output",
                        "candidate",
                    ],
                ),
                (
                    "source diff",
                    &["source", "diff", "--export", "exports/registry"],
                ),
                (
                    "source import",
                    &["source", "import", "--export", "exports/registry"],
                ),
                (
                    "source update",
                    &["source", "update", "--export", "exports/registry"],
                ),
                ("source detach", &["source", "detach", "registry"]),
                ("target new", &["target", "new", "targets/local", "--local"]),
                ("tooling editor", &["tooling", "editor"]),
            ],
        );

        let access_prefix = ["access", "profile", "list"];
        for (case, tail, expected_project) in [
            ("default", &[][..], "."),
            ("explicit", &["project-dir"][..], "project-dir"),
        ] {
            let matches = parse_matches(&prefixed(&access_prefix, tail), case);
            let list = subcommand_matches(&matches, &access_prefix);
            assert_eq!(
                list.get_one::<PathBuf>("project").map(PathBuf::as_path),
                Some(Path::new(expected_project)),
                "access profile list ({case}): unexpected project"
            );
        }
        assert_parse_errors(
            &access_prefix,
            &[(
                "extra-positional",
                &["one", "two"],
                ErrorKind::UnknownArgument,
            )],
        );
    }

    #[test]
    fn target_project_context_is_optional_and_only_used_for_local_creation() {
        let tree = command();
        let target_new = find_subcommand(&tree, &["target", "new"]);
        let directory_arg = find_arg(target_new, "directory");
        let project_arg = find_arg(target_new, "project");
        assert!(
            directory_arg.get_index() == Some(1) && directory_arg.is_required_set(),
            "target new DIRECTORY must be the first required positional"
        );
        assert!(
            !project_arg.is_hide_set()
                && project_arg.get_index() == Some(2)
                && !project_arg.is_required_set(),
            "target new PROJECT must be the second optional visible positional"
        );

        let prefix = ["target", "new"];
        for (case, tail, local, project, settings) in [
            (
                "local-default",
                &["target", "--local"][..],
                true,
                None,
                None,
            ),
            (
                "local-project-after",
                &["target", "project-dir", "--local"][..],
                true,
                Some("project-dir"),
                None,
            ),
            (
                "local-project-before",
                &["--local", "target", "project-dir"][..],
                true,
                Some("project-dir"),
                None,
            ),
            (
                "settings",
                &["target", "--settings", "settings.yaml"][..],
                false,
                None,
                Some("settings.yaml"),
            ),
        ] {
            let cli = Cli::try_parse_from(prefixed(&prefix, tail))
                .unwrap_or_else(|_| panic!("target new ({case}) must parse"));
            let Command::Target(target::TargetCommand::New(args)) = cli.command else {
                panic!("target new ({case}) parsed to unexpected command");
            };
            assert_eq!(args.directory.as_path(), Path::new("target"), "{case}");
            assert_eq!(args.local, local, "{case}: local");
            assert_eq!(
                args.project.as_deref(),
                project.map(Path::new),
                "{case}: project"
            );
            assert_eq!(
                args.settings.as_deref(),
                settings.map(Path::new),
                "{case}: settings"
            );
        }

        assert_parse_errors(
            &prefix,
            &[
                (
                    "settings-with-project",
                    &["target", "project-dir", "--settings", "settings.yaml"],
                    ErrorKind::MissingRequiredArgument,
                ),
                (
                    "project-without-local",
                    &["target", "project-dir"],
                    ErrorKind::MissingRequiredArgument,
                ),
                (
                    "settings-with-project-flag",
                    &["target", "--settings", "settings.yaml", "--project", "."],
                    ErrorKind::UnknownArgument,
                ),
                (
                    "local-with-project-flag",
                    &["target", "--local", "--project", "."],
                    ErrorKind::UnknownArgument,
                ),
                (
                    "extra-positional",
                    &["target", "project-dir", "extra", "--local"],
                    ErrorKind::UnknownArgument,
                ),
            ],
        );
    }

    #[test]
    fn source_export_flag_consumes_one_dir_per_flag_with_optional_trailing_project() {
        let tree = command();

        for subcommand in ["diff", "import", "update"] {
            let prefix = ["source", subcommand];
            let sub = find_subcommand(&tree, &prefix);
            let export_arg = assert_visible_flag(sub, "export", true, Some("DIR"));
            assert!(
                matches!(export_arg.get_action(), clap::ArgAction::Append),
                "source {subcommand} --export must be repeatable"
            );
            assert!(
                export_arg
                    .get_num_args()
                    .is_none_or(|range| range.min_values() == 1 && range.max_values() == 1),
                "source {subcommand} --export must consume one directory per flag"
            );
            let export_id = export_arg.get_id().as_str().to_owned();

            let project_arg = find_arg(sub, "project");
            assert!(
                !project_arg.is_hide_set()
                    && project_arg.get_index() == Some(1)
                    && !project_arg.is_required_set(),
                "source {subcommand} PROJECT must be an optional visible positional"
            );
            assert_eq!(
                project_arg.get_default_values(),
                ["."],
                "source {subcommand} PROJECT must default to the current directory"
            );

            for (case, tail, expected_exports, expected_project) in [
                (
                    "single-default",
                    &["--export", "exports/a"][..],
                    &["exports/a"][..],
                    ".",
                ),
                (
                    "single-project",
                    &["--export", "exports/a", "proj"][..],
                    &["exports/a"][..],
                    "proj",
                ),
                (
                    "repeat-default",
                    &["--export", "exports/a", "--export", "exports/b"][..],
                    &["exports/a", "exports/b"][..],
                    ".",
                ),
                (
                    "repeat-project",
                    &["--export", "exports/a", "--export", "exports/b", "proj"][..],
                    &["exports/a", "exports/b"][..],
                    "proj",
                ),
            ] {
                let matches = parse_matches(&prefixed(&prefix, tail), case);
                let parsed = subcommand_matches(&matches, &prefix);
                let exports: Vec<&Path> = parsed
                    .get_many::<PathBuf>(&export_id)
                    .expect("parsed --export values")
                    .map(PathBuf::as_path)
                    .collect();
                let expected: Vec<&Path> =
                    expected_exports.iter().copied().map(Path::new).collect();
                assert_eq!(exports, expected, "source {subcommand} ({case}): --export");
                assert_eq!(
                    parsed.get_one::<PathBuf>("project").map(PathBuf::as_path),
                    Some(Path::new(expected_project)),
                    "source {subcommand} ({case}): PROJECT"
                );
            }

            assert_parse_errors(
                &prefix,
                &[
                    ("missing-export", &[], ErrorKind::MissingRequiredArgument),
                    (
                        "project-without-export",
                        &["proj"],
                        ErrorKind::MissingRequiredArgument,
                    ),
                    (
                        "two-dirs-after-one-export",
                        &["--export", "exports/a", "exports/b", "proj"],
                        ErrorKind::UnknownArgument,
                    ),
                ],
            );
        }
    }

    #[test]
    fn output_paths_are_spelled_one_way_in_help() {
        let command = command();
        for (path, argument) in tree_arguments(&command, command.get_name()) {
            let Some(long) = argument.get_long() else {
                continue;
            };
            assert!(
                !matches!(long, "out" | "out-dir" | "public-out"),
                "{path} still offers --{long} as a documented spelling"
            );
        }
    }

    #[test]
    fn retired_output_spellings_are_refused() {
        for arguments in [
            vec!["evidencectl", "keygen", "secret", "--out", "audit-hmac-key"],
            vec!["evidencectl", "keygen", "token", "--out", "source-token"],
            vec!["evidencectl", "keygen", "signing", "--out-dir", "secrets"],
            vec![
                "evidencectl",
                "keygen",
                "signing",
                "--output-dir",
                "secrets",
                "--public-out",
                "signing.jwk.json",
            ],
            vec!["evidencectl", "keygen", "holder", "--out-dir", "keys"],
            vec![
                "evidencectl",
                "keygen",
                "client-assertion",
                "--output-dir",
                "secrets",
                "--public-out",
                "assertion.jwk.json",
            ],
            vec![
                "evidencectl",
                "jwks",
                "--out",
                "trusted-issuer-keys.json",
                "signing-p256-public.jwk.json",
            ],
        ] {
            let error = Cli::try_parse_from(&arguments).expect_err("the old spelling is refused");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{arguments:?}"
            );
        }
    }

    #[test]
    fn the_project_flag_is_refused_where_the_project_is_positional() {
        for (case, command) in [
            ("target explain", &["target", "explain"][..]),
            ("source suggest", &["source", "suggest"][..]),
            ("source detach", &["source", "detach"][..]),
            ("fixtures run", &["fixtures", "run"][..]),
            ("tooling editor", &["tooling", "editor"][..]),
            ("access profile list", &["access", "profile", "list"][..]),
            ("request prepare", &["request", "prepare"][..]),
            ("source diff", &["source", "diff"][..]),
            ("source import", &["source", "import"][..]),
            ("source update", &["source", "update"][..]),
            ("target new", &["target", "new"][..]),
            ("doctor", &["doctor"][..]),
            ("status", &["status"][..]),
            ("artifact inspect", &["artifact", "inspect"][..]),
        ] {
            let mut arguments = vec!["evidencectl"];
            arguments.extend_from_slice(command);
            arguments.extend(["--project", "."]);
            let error = Cli::try_parse_from(&arguments).expect_err("--project is refused");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{case}: --project must be refused as an unknown argument"
            );
        }
    }

    #[test]
    fn current_output_spellings_parse() {
        for arguments in [
            vec![
                "evidencectl",
                "keygen",
                "secret",
                "--output",
                "audit-hmac-key",
            ],
            vec!["evidencectl", "keygen", "token", "--output", "source-token"],
            vec![
                "evidencectl",
                "keygen",
                "signing",
                "--output-dir",
                "secrets",
                "--public-output",
                "signing.jwk.json",
            ],
            vec!["evidencectl", "keygen", "holder", "--output-dir", "keys"],
            vec![
                "evidencectl",
                "keygen",
                "client-assertion",
                "--output-dir",
                "secrets",
                "--public-output",
                "assertion.jwk.json",
            ],
            vec![
                "evidencectl",
                "jwks",
                "--output",
                "trusted-issuer-keys.json",
                "signing-p256-public.jwk.json",
            ],
            vec![
                "evidencectl",
                "client",
                "contracts",
                "fetch",
                "--profile",
                "client-profile.json",
                "--output",
                "contracts.json",
            ],
            vec![
                "evidencectl",
                "client",
                "profile",
                "create",
                "--base-url",
                "https://evidence.example.test",
                "--client-id",
                "reporting",
                "--private-key-file",
                "client-private-jwk",
                "--client-assertion-audience",
                "https://issuer.example.test",
                "--output",
                "client-profile.json",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&arguments).is_ok(),
                "{arguments:?} must parse"
            );
        }
    }

    #[test]
    fn native_source_target_and_template_commands_parse_without_displacing_existing_paths() {
        assert_parse_ok(
            &[],
            &[
                (
                    "init-template-dir",
                    &[
                        "init",
                        "starter-project",
                        "--template-dir",
                        "starters/local",
                        "--profile",
                        "local",
                    ],
                ),
                (
                    "init-openapi",
                    &[
                        "init",
                        "openapi-project",
                        "--openapi",
                        "source.openapi.yaml",
                        "--profile",
                        "local",
                    ],
                ),
                (
                    "init-sqlite-extract",
                    &[
                        "init",
                        "sqlite-project",
                        "--transport",
                        "sqlite-extract",
                        "--profile",
                        "local",
                    ],
                ),
                (
                    "source-import",
                    &[
                        "source",
                        "import",
                        "--export",
                        "exports/registry",
                        "--target",
                        "targets/local",
                        "project",
                    ],
                ),
                (
                    "source-update",
                    &[
                        "source",
                        "update",
                        "--export",
                        "exports/registry",
                        "--resolutions",
                        "resolutions.json",
                    ],
                ),
                (
                    "source-diff",
                    &["source", "diff", "--export", "exports/registry"],
                ),
                ("source-detach", &["source", "detach", "registry"]),
                (
                    "target-new-settings",
                    &[
                        "target",
                        "new",
                        "targets/local-created",
                        "--settings",
                        "targets/local/settings.yaml",
                    ],
                ),
                (
                    "target-explain-json",
                    &["target", "explain", "targets/local-created", "--json"],
                ),
                (
                    "fixtures-run-target",
                    &["fixtures", "run", "--target", "targets/local-created"],
                ),
            ],
        );
    }

    #[test]
    fn every_advertised_help_path_builds_without_panicking() {
        fn visit(command: &clap::Command, prefix: Vec<String>) {
            let mut args = prefix.clone();
            args.push("--help".to_owned());
            let result = cli_command().try_get_matches_from(args.clone());
            assert!(
                matches!(result, Err(ref error) if error.kind() == clap::error::ErrorKind::DisplayHelp),
                "{args:?}: {result:?}"
            );
            for child in command
                .get_subcommands()
                .filter(|child| !child.is_hide_set() && child.get_name() != "help")
            {
                let mut path = prefix.clone();
                path.push(child.get_name().to_owned());
                visit(child, path);
            }
        }
        visit(&command(), vec!["evidencectl".to_owned()]);
        assert!(Cli::try_parse_from(["evidencectl", "request", "verify"]).is_err());
        assert!(Cli::try_parse_from(["evidencectl", "new"]).is_err());
    }

    #[test]
    fn help_requested_matches_bare_help_only_in_the_subcommand_position() {
        fn args(tokens: &[&str]) -> Vec<OsString> {
            std::iter::once("evidencectl")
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
            &["--format", "json", "access", "--help"][..],
        ] {
            assert!(
                help_requested(&args(tokens)),
                "{tokens:?} must be recognized as a help request"
            );
        }

        for tokens in [
            &["--format", "json", "source", "diff", "help"][..],
            &["source", "diff", "help"][..],
        ] {
            assert!(
                !help_requested(&args(tokens)),
                "{tokens:?} carries `help` as a value, not the subcommand"
            );
        }
    }
}
