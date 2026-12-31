// SPDX-License-Identifier: Apache-2.0

//! `rstack identity`: hosted identity configuration derived from product
//! configuration, and the offline check of the files it reads.
//!
//! `generate thunderid` delegates configuration interpretation and issuer
//! selection to each product's public `generate identity-facts` command.
//! It stages generated facts in a private scratch directory and passes them
//! alongside supplied facts and the deployment file to `registry-thunderid-tooling`.
//! No secret value is read, passed in an argument, or printed.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::store::InvocationLease;
use registry_platform_canonical_json::parse_json_preserving_integers;
use registry_platform_config::{substituted_variable_names, DEFAULT_MAX_RUNTIME_CONFIG_BYTES};
use registry_thunderid_tooling::identity_check;
use registry_thunderid_tooling::identity_generate::{
    generate_to_directory_with_session_runtime, ClientKeyAction, SigningKeys, Summary,
};
use registry_thunderid_tooling::ToolingError;
use serde_json::{json, Value};

/// Environment the driven tools receive, with the variables a runtime
/// configuration substitutes (see [`forward_substituted`]). Everything else,
/// including any variable that holds a secret, stays with the launcher.
const FORWARDED_ENVIRONMENT: [&str; 8] = [
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "LD_LIBRARY_PATH",
];

/// The most driven-tool diagnostic text repeated in a refusal, in bytes.
const MAXIMUM_TOOL_DIAGNOSTIC_BYTES: usize = 4096;

const REPORT_API_VERSION: &str = "id.registrystack.org/formats/platform/identity-report/v1alpha1";
const REPORT_KIND: &str = "PlatformIdentityReport";

/// A refusal (exit 1), a usage error (exit 2) or an operational failure (exit 3).
pub(crate) enum Failure {
    Usage(String),
    Domain(String),
    Operational(String),
    Reported(i32),
}

/// One product whose public CLI writes identity facts.
pub(crate) struct ProductSpec {
    /// The product component name.
    pub(crate) name: &'static str,
    /// The product's public command-line tool.
    pub(crate) binary: &'static str,
    /// The environment variable that selects the tool.
    pub(crate) variable: &'static str,
    /// Installable component that can contain the binary.
    pub(crate) install_component: Option<&'static str>,
    /// The role of a multi-resource writer, if it requires one.
    role: Option<&'static str>,
    /// The flag that carries the product's configuration file.
    config_flag: &'static str,
    /// Whether the command takes the project directory.
    takes_project: bool,
    /// Whether the command accepts `--production`.
    takes_production: bool,
    /// Whether the configuration file is a runtime configuration, which
    /// substitutes `${NAME}` expressions from the environment.
    substitutes_environment: bool,
}

/// The products that admit OIDC tokens, in the order their facts are merged.
pub(crate) const PRODUCTS: [ProductSpec; 13] = [
    ProductSpec {
        name: "breg",
        binary: "bregctl",
        variable: "RSTACK_BREGCTL_BIN",
        install_component: Some("breg"),
        role: None,
        config_flag: "--runtime-config",
        takes_project: true,
        takes_production: true,
        substitutes_environment: true,
    },
    ProductSpec {
        name: "casework",
        binary: "caseworkctl",
        variable: "RSTACK_CASEWORKCTL_BIN",
        install_component: Some("casework"),
        role: None,
        config_flag: "--runtime-config",
        takes_project: true,
        takes_production: false,
        substitutes_environment: true,
    },
    ProductSpec {
        name: "evidence",
        binary: "evidencectl",
        variable: "RSTACK_EVIDENCECTL_BIN",
        install_component: Some("evidence"),
        role: None,
        config_flag: "--target",
        takes_project: true,
        takes_production: false,
        substitutes_environment: false,
    },
    ProductSpec {
        name: "notifications",
        binary: "notificationsctl",
        variable: "RSTACK_NOTIFICATIONSCTL_BIN",
        install_component: Some("notifications"),
        role: None,
        config_flag: "--runtime-config",
        takes_project: false,
        takes_production: false,
        substitutes_environment: true,
    },
    ProductSpec {
        name: "booking",
        binary: "bookingctl",
        variable: "RSTACK_BOOKINGCTL_BIN",
        install_component: Some("booking"),
        role: None,
        config_flag: "--runtime-config",
        takes_project: false,
        takes_production: false,
        substitutes_environment: true,
    },
    ProductSpec {
        name: "documents",
        binary: "documentsctl",
        variable: "RSTACK_DOCUMENTSCTL_BIN",
        install_component: Some("documents"),
        role: None,
        config_flag: "--runtime-config",
        takes_project: true,
        takes_production: false,
        substitutes_environment: true,
    },
    ProductSpec {
        name: "document-generation",
        binary: "registry-document-generation",
        variable: "RSTACK_DOCUMENT_GENERATION_BIN",
        install_component: Some("document-generation"),
        role: None,
        config_flag: "--runtime-config",
        takes_project: true,
        takes_production: false,
        substitutes_environment: true,
    },
    ProductSpec {
        name: "adapter",
        binary: "adapterctl",
        variable: "RSTACK_ADAPTERCTL_BIN",
        install_component: Some("adapter"),
        role: None,
        config_flag: "--runtime-config",
        takes_project: true,
        takes_production: false,
        substitutes_environment: true,
    },
    ProductSpec {
        name: "oid4vci",
        binary: "evidence-oid4vci",
        variable: "RSTACK_EVIDENCE_OID4VCI_BIN",
        install_component: Some("evidence"),
        role: None,
        config_flag: "--runtime-config",
        takes_project: false,
        takes_production: false,
        substitutes_environment: true,
    },
    ProductSpec {
        name: "oid4vp-applicant",
        binary: "evidence-oid4vp",
        variable: "RSTACK_EVIDENCE_OID4VP_BIN",
        install_component: None,
        role: Some("applicant"),
        config_flag: "--runtime-config",
        takes_project: false,
        takes_production: false,
        substitutes_environment: true,
    },
    ProductSpec {
        name: "oid4vp-evidence",
        binary: "evidence-oid4vp",
        variable: "RSTACK_EVIDENCE_OID4VP_BIN",
        install_component: None,
        role: Some("evidence"),
        config_flag: "--runtime-config",
        takes_project: false,
        takes_production: false,
        substitutes_environment: true,
    },
    ProductSpec {
        name: "breg-mcp",
        binary: "breg-mcp",
        variable: "RSTACK_BREG_MCP_BIN",
        install_component: Some("breg"),
        role: None,
        config_flag: "--runtime-config",
        takes_project: false,
        takes_production: false,
        substitutes_environment: true,
    },
    ProductSpec {
        name: "mcp",
        binary: "registry-mcp",
        variable: "RSTACK_MCP_BIN",
        install_component: None,
        role: None,
        config_flag: "--runtime-config",
        takes_project: false,
        takes_production: false,
        substitutes_environment: true,
    },
];

/// One product's inputs, as the operator stated them.
pub(crate) struct Input {
    pub(crate) product: &'static ProductSpec,
    pub(crate) project: Option<PathBuf>,
    pub(crate) config: PathBuf,
    pub(crate) production: bool,
    pub(crate) issuer: Option<String>,
    pub(crate) payments_config: Option<PathBuf>,
}

pub(crate) struct GenerateOptions {
    pub(crate) deployment: PathBuf,
    pub(crate) output: PathBuf,
    pub(crate) inputs: Vec<Input>,
    pub(crate) expected_issuer: Option<String>,
    pub(crate) session_runtime_config: Option<PathBuf>,
    pub(crate) flow_runtime_config: Option<PathBuf>,
    pub(crate) reuse_keys_from: Option<PathBuf>,
    pub(crate) rotate_function_key: Option<String>,
    pub(crate) retire_function_key: Vec<String>,
}

fn refused(error: ToolingError) -> Failure {
    match error {
        ToolingError::FileRefused { .. }
        | ToolingError::IdentityRefused { .. }
        | ToolingError::InvalidDescription { .. }
        | ToolingError::OutputExists => Failure::Domain(error.to_string()),
        other => Failure::Operational(other.to_string()),
    }
}

/// A driven tool and the release generation lease that keeps it installed.
/// The lease, when there is one, lives as long as this value.
pub(crate) struct DrivenTool {
    pub(crate) path: PathBuf,
    pub(crate) _lease: Option<InvocationLease>,
}

pub(crate) struct BregInspection<'a> {
    pub(crate) tool: &'a Path,
    pub(crate) project: PathBuf,
    pub(crate) revision: String,
    pub(crate) production: bool,
}

/// Add each selected product's facts to the supplied files, then generate.
/// `resolve` names the tool of the selected release for a product. Every
/// lease it returns is held until generation has finished.
pub(crate) fn generate_thunderid(
    options: &mut GenerateOptions,
    mut facts: Vec<PathBuf>,
    resolve: &dyn Fn(&ProductSpec) -> Result<Option<DrivenTool>, Failure>,
    run: impl Fn(
        &str,
        &[&std::ffi::OsStr],
    ) -> Result<
        registry_platform_config::service_authoring::ReviewToolOutput,
        registry_platform_config::service_authoring::ReviewToolFailure,
    >,
    hosted: impl FnOnce(
        &GenerateOptions,
        &[PathBuf],
        Option<BregInspection<'_>>,
    ) -> Result<Summary, Failure>,
) -> Result<Summary, Failure> {
    if std::fs::symlink_metadata(&options.output).is_ok() {
        return Err(Failure::Domain(format!(
            "the output directory {} already exists; choose a new directory",
            options.output.display()
        )));
    }
    // Find all missing tools before running any product command.
    let mut tools = Vec::new();
    let mut missing = Vec::new();
    for input in &options.inputs {
        match resolve(input.product)? {
            Some(tool) => tools.push(tool),
            None => missing.push(format!(
                "{} ({}) is missing. {}",
                input.product.name,
                input.product.binary,
                recovery(input.product),
            )),
        }
    }
    if !missing.is_empty() {
        return Err(Failure::Domain(missing.join("\n")));
    }
    for (input, tool) in options.inputs.iter().zip(&tools) {
        check_version(input.product, &tool.path)?;
    }
    let scratch = tempfile::Builder::new()
        .prefix("rstack-identity-")
        .tempdir()
        .map_err(|error| {
            Failure::Operational(format!(
                "cannot create a private scratch directory: {error}"
            ))
        })?;
    let mut needs_flow_settings = false;
    let service_path = options.deployment.with_file_name("service.yaml");
    if let Ok(service_path) = service_path.canonicalize() {
        let bytes = read_service_for_flow(&service_path)?;
        let service = registry_platform_yaml::Reader::new(service_path.display().to_string())
            .with_hook(&mut registry_platform_config::AuthoredExpressions)
            .read(
                &bytes,
                &registry_platform_yaml::Expect::one(
                    &registry_platform_config::service_roles::FORMAT,
                ),
            )
            .map_err(|report| Failure::Domain(report.render_human()))?;
        let flow = registry_platform_config::service_projects::flow_page_roles(&service, &run)
            .map_err(|report| Failure::Domain(report.render_human()))?;
        let roles = service.to_json_value()["functions"]
            .as_object()
            .is_some_and(|functions| {
                functions
                    .values()
                    .any(|entry| entry["callers"]["page"]["roles"].is_array())
            });
        if options.session_runtime_config.is_none() && (flow.is_some() || roles) {
            options.session_runtime_config =
                registry_platform_config::service_compiler::declared_session(&service)
                    .map_err(|report| Failure::Domain(report.render_human()))?;
        }
        if let Some(roles) = flow {
            needs_flow_settings = true;
            let runtime = options.session_runtime_config.as_deref().ok_or_else(|| Failure::Domain(
                "Page callers need the Flow audience. Pass --session-runtime-config with a Flow module.".to_owned()))?;
            let document =
                registry_thunderid_tooling::identity_generate::flow_pages::facts(runtime, &roles)
                    .map_err(refused)?;
            let path = scratch.path().join("flow-identity-facts.json");
            std::fs::write(&path, document).map_err(|error| {
                Failure::Operational(format!("cannot prepare Flow identity facts: {error}"))
            })?;
            facts.push(path);
        }
    }
    if options.flow_runtime_config.is_some() && !needs_flow_settings {
        return Err(Failure::Domain(
            "Use --flow-runtime-config only with a Flow project that has page callers.".into(),
        ));
    }
    // A checked Flow project supplies its own page facts without flags.
    if options.inputs.is_empty() && facts.is_empty() {
        return Err(Failure::Usage("select at least one product with its project and configuration flags, for example --breg-project and --breg-runtime-config, or pass a product's identity facts with --facts".into()));
    }
    let mut breg = None;
    for (input, tool) in options.inputs.iter().zip(&tools) {
        let file = scratch
            .path()
            .join(format!("{}-identity-facts.yaml", input.product.name));
        if let Some(revision) = write_facts(input, &tool.path, &file)? {
            let project = input
                .project
                .as_deref()
                .expect("BReg identity generation selects a project");
            breg = Some(BregInspection {
                tool: &tool.path,
                project: absolute(project)?,
                revision,
                production: input.production,
            });
        }
        facts.push(file);
    }
    let hosted = |breg| {
        let summary = hosted(options, &facts, breg)?;
        if needs_flow_settings
            && [
                "session.yaml",
                "flow-page-calls.yaml",
                "secrets/flow/session-call-context.jwks.json",
            ]
            .into_iter()
            .chain(
                options
                    .flow_runtime_config
                    .as_ref()
                    .map(|_| "flow-runtime.yaml"),
            )
            .any(|name| {
                !summary.files.iter().any(|file| file == name)
                    || !options.output.join(name).is_file()
            })
        {
            return Err(Failure::Operational(
                "Page settings are missing. Install the matching identity host and regenerate into a new directory.".to_owned(),
            ));
        }
        Ok(summary)
    };
    if options.reuse_keys_from.is_some() {
        return hosted(breg);
    }
    match generate_to_directory_with_session_runtime(
        &options.deployment,
        &facts,
        &options.output,
        options.expected_issuer.as_deref(),
        options.session_runtime_config.as_deref(),
    ) {
        Err(ToolingError::FunctionKeyHostRequired) => hosted(breg),
        result => result.map_err(refused),
    }
}

fn read_service_for_flow(file: &Path) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    let limit = DEFAULT_MAX_RUNTIME_CONFIG_BYTES;
    if File::open(file)
        .and_then(|f| f.take(limit + 1).read_to_end(&mut bytes))
        .is_err()
        || bytes.len() as u64 > limit
    {
        return Err(Failure::Domain(
            "Cannot read the service file for identity generation.".to_owned(),
        ));
    }
    Ok(bytes)
}

fn recovery(product: &ProductSpec) -> String {
    let override_hint = format!("Set {} to the matching binary.", product.variable);
    match product.install_component {
        Some(component) if component != product.name => format!(
            "Run rstack install {component} if its release includes this optional binary. {override_hint}"
        ),
        Some(component) => format!("Run rstack install {component}. {override_hint}"),
        None => format!("The tool is not installable through rstack yet. {override_hint}"),
    }
}

/// The driven tool must be the build this launcher published.
fn check_version(product: &ProductSpec, binary: &Path) -> Result<(), Failure> {
    let expected = format!(
        "{} {}",
        product.binary,
        registry_platform_buildinfo::DISPLAY_VERSION
    );
    let output = tool_command(binary)
        .arg("--version")
        .output()
        .map_err(|error| Failure::Operational(format!("cannot run {}: {error}", product.binary)))?;
    let reported = String::from_utf8_lossy(&output.stdout);
    let reported = reported.trim();
    if output.status.success()
        && crate::install::version_output_matches(
            &output.stdout,
            product.binary,
            registry_platform_buildinfo::DISPLAY_VERSION,
        )
    {
        return Ok(());
    }
    let found = if output.status.success() && !reported.is_empty() {
        format!("found {}", bounded(reported))
    } else {
        "could not read its version".to_owned()
    };
    Err(Failure::Domain(format!(
        "identity generation drives the public {} tool of this release and {found}; it requires {expected}. {}",
        product.binary, recovery(product)
    )))
}

fn write_facts(input: &Input, binary: &Path, file: &Path) -> Result<Option<String>, Failure> {
    let config = absolute(&input.config)?;
    let mut command = tool_command(binary);
    if input.product.substitutes_environment {
        forward_substituted(&mut command, &config);
    }
    command.args(["generate", "identity-facts"]);
    if input.product.takes_project {
        if let Some(project) = &input.project {
            command.arg(absolute(project)?);
        }
    }
    command.arg(input.product.config_flag).arg(&config);
    command.arg("--output").arg(file);
    if let Some(role) = input.product.role {
        command.args(["--role", role]);
    }
    if let Some(issuer) = &input.issuer {
        command.arg("--issuer").arg(issuer);
    }
    if let Some(payments_config) = &input.payments_config {
        let payments_config = absolute(payments_config)?;
        forward_substituted(&mut command, &payments_config);
        command.arg("--payments-config").arg(payments_config);
    }
    if input.product.takes_production && input.production {
        command.arg("--production");
    }
    let breg = input.product.name == "breg";
    if breg {
        command.args(["--format", "json"]);
    }
    let name = input.product.binary;
    let output = command
        .output()
        .map_err(|error| Failure::Operational(format!("cannot run {name}: {error}")))?;
    let breg_report = breg.then(|| breg_facts_report(&output.stdout)).flatten();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let breg_diagnostics = breg_report
            .as_ref()
            .and_then(|report| report["diagnostics"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|diagnostic| {
                Some(format!(
                    "{} ({}) {}",
                    diagnostic["path"].as_str()?,
                    diagnostic["code"].as_str()?,
                    diagnostic["message"].as_str()?,
                ))
            })
            .collect::<Vec<_>>()
            .join("\n");
        let detail = if stderr.trim().is_empty() {
            &breg_diagnostics
        } else {
            stderr.trim()
        };
        let message = format!(
            "{} ({name}) generate identity-facts failed ({}):\n{}",
            input.product.name,
            output.status.code().map_or_else(
                || "terminated by a signal".to_owned(),
                |code| format!("exit {code}")
            ),
            bounded(detail)
        );
        return Err(if output.status.code() == Some(1) {
            Failure::Domain(message)
        } else {
            Failure::Operational(message)
        });
    }
    if !file.is_file() {
        return Err(Failure::Operational(format!(
            "{name} generate identity-facts reported success but wrote no facts"
        )));
    }
    Ok(breg_report.and_then(|report| {
        if report["status"] != "complete"
            || report["ok"] != true
            || !report["explanation"]["identityFacts"].is_object()
        {
            return None;
        }
        report["revision"]
            .as_str()
            .filter(|revision| !revision.trim().is_empty())
            .map(str::to_owned)
    }))
}

fn breg_facts_report(bytes: &[u8]) -> Option<Value> {
    let report = parse_json_preserving_integers(bytes).ok()?;
    (report["apiVersion"] == "id.registrystack.org/formats/breg/ctl-report/v1alpha1"
        && report["kind"] == "BRegCtlReport"
        && report["command"] == "generate"
        && report["version"] == registry_platform_buildinfo::DISPLAY_VERSION)
        .then_some(report)
}

/// An operator path made absolute against the launcher's working directory.
/// Driven tools may refuse a relative path, and an absolute path can never be
/// read as an option.
fn absolute(path: &Path) -> Result<PathBuf, Failure> {
    std::path::absolute(path).map_err(|error| {
        Failure::Operational(format!(
            "cannot resolve {} against the working directory: {error}",
            path.display()
        ))
    })
}

/// A tool command with the forwarded environment only and no input.
pub(crate) fn tool_command(binary: &Path) -> Command {
    let mut command = Command::new(binary);
    command.env_clear().stdin(Stdio::null());
    for name in FORWARDED_ENVIRONMENT {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

/// Forward the variables that the runtime configuration at `runtime` reads
/// through `${NAME}` expressions in the values the loader substitutes and the
/// launcher has set, so the tool reads the configuration as it would when run
/// directly. A variable the file reaches only through `secret:env/NAME` is not
/// named by an expression and stays with the launcher. A file that is a
/// symlink or not a regular file, or cannot be read whole as UTF-8 within the
/// runtime configuration limit, forwards nothing more: the tool reads the same
/// path and refuses it itself, so nothing is lost silently. The file is opened
/// without following links and without waiting (opening a FIFO would block),
/// and its type is checked on the open handle, so a path swapped after the
/// check cannot make this wait.
fn forward_substituted(command: &mut Command, runtime: &Path) {
    use rustix::fs::{Mode, OFlags};
    let Ok(fd) = rustix::fs::open(
        runtime,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) else {
        return;
    };
    let file = File::from(fd);
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return;
    }
    let mut bytes = Vec::new();
    if file
        .take(DEFAULT_MAX_RUNTIME_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > DEFAULT_MAX_RUNTIME_CONFIG_BYTES
    {
        return;
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return;
    };
    for name in substituted_variable_names(text) {
        if let Some(value) = std::env::var_os(&name) {
            command.env(name, value);
        }
    }
}

fn bounded(text: &str) -> String {
    if text.len() <= MAXIMUM_TOOL_DIAGNOSTIC_BYTES {
        return text.to_owned();
    }
    let mut end = MAXIMUM_TOOL_DIAGNOSTIC_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn issuer_entries(inputs: &[Input]) -> BTreeMap<&str, &str> {
    inputs
        .iter()
        .filter_map(|input| {
            input
                .issuer
                .as_deref()
                .map(|issuer| (input.product.name, issuer))
        })
        .collect()
}

fn key_notices(keys: &SigningKeys, reusing: bool) -> Vec<String> {
    let mut lines = Vec::new();
    match keys.session_created {
        Some(true) if !reusing => lines.push("New signing key made for Session. If Session already has one, run again with --reuse-keys-from <previous-directory>.".into()),
        Some(true) => lines.push("New signing key made for Session.".into()),
        Some(false) => lines.push("Signing key kept.".into()),
        None => {}
    }
    for (client, action) in &keys.clients {
        let message = match action {
            ClientKeyAction::Created => "New signing key made",
            ClientKeyAction::Kept => "Signing key kept",
            ClientKeyAction::Rotated => "Signing key rotated",
        };
        lines.push(format!("{message} for {client}."));
    }
    if !reusing
        && keys
            .clients
            .values()
            .any(|a| *a == ClientKeyAction::Created)
    {
        lines.push(
            "To keep existing client keys, run again with --reuse-keys-from <previous-directory>."
                .into(),
        );
    }
    lines
}

pub(crate) fn generate_report_human(summary: &Summary, options: &GenerateOptions) -> String {
    let mut lines = key_notices(&summary.signing_keys, options.reuse_keys_from.is_some());
    lines.extend(summary.removed_clients.iter().cloned());
    let has = |path: &str| summary.files.iter().any(|name| name == path);
    if has("flow-page-calls.yaml") {
        lines.insert(0, format!("The files are in {}.", options.output.display()));
        lines.push("Check the issuer and sign-in permissions in identity-receipt.json.".into());
        if !summary.required_environment.is_empty() {
            lines.push("Give ThunderID the environment variables listed in the receipt.".into());
        }
        lines.push("Merge deployment.yaml into the file of ThunderID and mount resources/.".into());
        // ThunderID reads the clients only from this command, never at its start.
        lines.push(
            "Stop ThunderID, run \"./thunderid bootstrap --defaults\" on the files of registry-schema/, and start it."
                .into(),
        );
        lines.push("Use session.yaml and mount secrets/session only for Session.".into());
        if summary
            .files
            .iter()
            .any(|name| name.starts_with("secrets/caller/"))
        {
            lines.push("Give secrets/caller only to the function caller.".into());
        }
        lines.push(if has("flow-runtime.yaml") {
            "Use flow-runtime.yaml for Flow.".into()
        } else {
            "Add the entries from flow-page-calls.yaml to Flow's runtime file.".into()
        });
        lines.extend(summary.flow_checks.iter().cloned());
        lines.push(
            "Mount only secrets/flow/session-call-context.jwks.json under Flow's file secret root."
                .into(),
        );
        lines.push(
            "Run registry-session check with the receipt and flow-host check before restarting."
                .into(),
        );
        return lines.join("\n");
    }
    let output = &options.output;
    let inputs = &options.inputs;
    lines.push(format!(
        "Wrote {} files to {}",
        summary.files.len(),
        output.display()
    ));
    lines.extend(summary.files.iter().map(|file| format!("  {file}")));
    lines.push(format!(
        "Resource servers: {}; machine clients: {}; browser apps: {}; users: {}",
        summary.resource_servers, summary.machine_clients, summary.browser_apps, summary.users
    ));
    lines.push(format!(
        "Environment variables to provide to ThunderID: {} (listed in identity-receipt.json)",
        summary.required_environment.len()
    ));
    for (product, issuer) in issuer_entries(inputs) {
        lines.push(format!("Issuer entry for {product}: {issuer}"));
    }
    lines.extend(summary.exchange_grants.iter().cloned());
    lines.join("\n")
}

/// A JSON object whose members keep the order given: a machine-readable
/// operator report opens with `ok`, `command`, `status`, `apiVersion` and
/// `kind`, in that order (CFG-DIAG-4).
fn ordered_object(members: Vec<(&str, Value)>) -> String {
    let members: Vec<String> = members
        .into_iter()
        .map(|(name, value)| format!("{}:{}", json!(name), value))
        .collect();
    format!("{{{}}}", members.join(","))
}

pub(crate) fn generate_report_json(summary: &Summary, output: &Path, inputs: &[Input]) -> String {
    let mut members = vec![
        ("ok", json!(true)),
        ("command", json!("identity generate thunderid")),
        ("status", json!("complete")),
        ("apiVersion", json!(REPORT_API_VERSION)),
        ("kind", json!(REPORT_KIND)),
        (
            "version",
            json!(registry_platform_buildinfo::DISPLAY_VERSION),
        ),
        ("outputDirectory", json!(output.display().to_string())),
        ("files", json!(summary.files)),
        ("resourceServers", json!(summary.resource_servers)),
        ("machineClients", json!(summary.machine_clients)),
        ("browserApps", json!(summary.browser_apps)),
        ("users", json!(summary.users)),
        (
            "requiredEnvironmentCount",
            json!(summary.required_environment.len()),
        ),
    ];
    let entries = issuer_entries(inputs);
    if !entries.is_empty() {
        members.push(("issuerEntries", json!(entries)));
    }
    if !summary.exchange_grants.is_empty() {
        members.push(("exchangeGrants", json!(summary.exchange_grants)));
    }
    if !summary.removed_clients.is_empty() {
        members.push(("removedClients", json!(summary.removed_clients)));
    }
    members.push(("diagnostics", json!([])));
    ordered_object(members)
}

/// The text to print and the exit code of one check.
pub(crate) struct CheckOutcome {
    pub(crate) text: String,
    pub(crate) code: i32,
}

/// Check a facts document or deployment file offline (CFG-CHECK-1, CFG-DIAG-4).
pub(crate) fn check(
    file: &Path,
    facts: &[PathBuf],
    session_runtime_config: Option<&Path>,
    deny_warnings: bool,
    json: bool,
) -> CheckOutcome {
    let checked =
        identity_check::check_file_with_session_runtime(file, facts, session_runtime_config);
    let report = &checked.report;
    let code = if checked.unreadable {
        3
    } else if report.has_errors()
        || (deny_warnings && registry_platform_config::has_denied_warnings(report.diagnostics()))
    {
        1
    } else {
        0
    };
    let text = if json {
        let status = match code {
            0 => "complete",
            1 => "domain-refusal",
            _ => "operational-failure",
        };
        ordered_object(vec![
            ("ok", json!(code == 0)),
            ("command", json!("identity check")),
            ("status", json!(status)),
            ("apiVersion", json!(REPORT_API_VERSION)),
            ("kind", json!(REPORT_KIND)),
            (
                "version",
                json!(registry_platform_buildinfo::DISPLAY_VERSION),
            ),
            ("file", json!(file.display().to_string())),
            ("errors", json!(report.error_count())),
            ("warnings", json!(report.warning_count())),
            ("diagnostics", report.to_json_value()),
        ])
    } else {
        report.render_human().trim_end().to_owned()
    };
    CheckOutcome { text, code }
}

#[cfg(test)]
mod exit_mapping_tests {
    use super::*;

    fn kind(failure: Failure) -> &'static str {
        match failure {
            Failure::Usage(_) => "usage",
            Failure::Domain(_) => "domain",
            Failure::Operational(_) => "operational",
            Failure::Reported(_) => "reported",
        }
    }

    #[test]
    fn input_caused_refusals_exit_as_domain_and_filesystem_failures_as_operational() {
        for (error, expected) in [
            (ToolingError::InvalidDescription { reason: "r" }, "domain"),
            // Most render failures are the generator's own: a serializer, an
            // embedded asset, or its post-render assertion.
            (ToolingError::InvalidRender { reason: "r" }, "operational"),
            (ToolingError::OutputExists, "domain"),
            (
                ToolingError::IdentityRefused {
                    code: "c",
                    message: "m",
                    location: "l".to_owned(),
                },
                "domain",
            ),
            // A create or permission failure never reads as the operator's
            // input, whatever its text says.
            (
                ToolingError::Filesystem {
                    reason: "the output directory already exists or could not be created",
                },
                "operational",
            ),
            (
                ToolingError::Filesystem {
                    reason: "an input file could not be read",
                },
                "operational",
            ),
        ] {
            let text = error.to_string();
            assert_eq!(kind(refused(error)), expected, "{text}");
        }
    }
}

#[cfg(test)]
#[test]
fn identity_product_list_names_every_facts_writer() {
    use std::collections::BTreeSet;

    let catalog: Value =
        serde_json::from_str(include_str!("../../registry-cli-docs/catalog.json")).unwrap();
    let writers: BTreeSet<_> = catalog["binaries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|binary| {
            let generate = binary["subcommands"]
                .as_array()?
                .iter()
                .find(|command| command["name"] == "generate")?;
            let subcommand = generate["subcommands"]
                .as_array()?
                .iter()
                .any(|command| command["name"] == "identity-facts");
            let artifact = generate["arguments"].as_array()?.iter().any(|arg| {
                arg["possible_values"]
                    .as_array()
                    .is_some_and(|values| values.iter().any(|value| value == "identity-facts"))
            });
            (subcommand || artifact).then(|| binary["name"].as_str().unwrap())
        })
        .collect();
    assert_eq!(
        PRODUCTS
            .iter()
            .map(|product| product.binary)
            .collect::<BTreeSet<_>>(),
        writers
    );
    assert_eq!(PRODUCTS.len(), writers.len() + 1);
    assert_eq!(
        PRODUCTS
            .iter()
            .filter(|product| product.binary == "evidence-oid4vp")
            .map(|product| product.name)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["oid4vp-applicant", "oid4vp-evidence"])
    );
}
