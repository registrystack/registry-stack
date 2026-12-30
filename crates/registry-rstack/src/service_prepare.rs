// SPDX-License-Identifier: Apache-2.0
//! `rstack service prepare` writes the installation files of a service. It
//! starts, applies and signs in nothing, and writes nothing into the service.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use fs2::FileExt;
use registry_platform_config::service_roles::roles_from_document;
use registry_platform_yaml::{
    read_document, Diagnostic, Document, Expect, Node, Reader, Report, Severity,
};
use registry_rstack_service::prepare::{
    self, Connection, Facts, Flow, InstallationAnswers, Place, Previous, Register,
};
use registry_rstack_service::{
    self as service_plan, Product, ReviewToolFailure, ReviewToolOutput, ServicePlan,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{refuse_service, write_stdout, CliFailure, ReportFormat};

const ANSWERS: &str = "answers.yaml";
const RECEIPT: &str = "receipt.json";

#[derive(clap::Args)]
pub(super) struct Args {
    /// Authored service.yaml file.
    file: PathBuf,
    /// Folder of the installation, outside the service. It keeps the answers, the keys and each version.
    #[arg(long, value_name = "DIR")]
    output: PathBuf,
    /// Allow references to sibling projects within this directory.
    #[arg(long)]
    workspace_root: Option<PathBuf>,
}

/// Why the command stops.
enum Stop {
    Refused(Report),
    Failed(CliFailure),
}

impl From<Report> for Stop {
    fn from(report: Report) -> Self {
        Self::Refused(report)
    }
}

impl From<Diagnostic> for Stop {
    fn from(diagnostic: Diagnostic) -> Self {
        Self::Refused(Report::new(vec![diagnostic]))
    }
}

impl From<CliFailure> for Stop {
    fn from(failure: CliFailure) -> Self {
        Self::Failed(failure)
    }
}

fn refuse(path: &str, message: impl Into<String>, action: impl Into<String>) -> Stop {
    Diagnostic::error("rstack.service.prepare-refused", path, message, action).into()
}

fn failed(what: &str, path: &Path) -> impl FnOnce(io::Error) -> Stop {
    let place = format!("cannot {what} {}", path.display());
    move |error| CliFailure::operational(format!("{place}: {error}")).into()
}

/// What this command wrote for one version. The next version compares with it.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Receipt {
    version: u32,
    /// The digest of the service file.
    service: String,
    registers: BTreeMap<String, PackagedRegister>,
    flows: BTreeSet<String>,
    documents: BTreeMap<String, Value>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PackagedRegister {
    revision: String,
    /// The version that packages this revision.
    version: u32,
}

/// What the command reports.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Outcome {
    ok: bool,
    version: u32,
    /// Whether this run wrote the version.
    written: bool,
    folder: PathBuf,
    /// Secret files that this run made or brought up to date.
    keys: Vec<PathBuf>,
    /// Secret files that only the operator can bring.
    needed_keys: Vec<PathBuf>,
    /// Parts of the service that this command does not install.
    not_prepared: Vec<String>,
}

pub(super) fn run<F>(args: &Args, format: ReportFormat, tool: F) -> Result<(), CliFailure>
where
    F: Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure> + Sync,
{
    match prepare_service(args, &tool) {
        Ok(outcome) => print(&outcome, format),
        Err(Stop::Refused(report)) => refuse_service(report, format),
        Err(Stop::Failed(failure)) => Err(failure),
    }
}

fn print(outcome: &Outcome, format: ReportFormat) -> Result<(), CliFailure> {
    if matches!(format, ReportFormat::Json) {
        return write_stdout(format_args!("{}", json!(outcome)));
    }
    let folder = outcome.folder.display();
    if outcome.written {
        write_stdout(format_args!(
            "Wrote version {} to {folder}\nNothing is installed yet. Follow {folder}/steps.md\n\
             Give {folder}/sign-in.md to the administrator of your sign-in service.",
            outcome.version
        ))?;
    } else {
        write_stdout(format_args!(
            "Nothing changed since version {}. It stays in {folder}",
            outcome.version
        ))?;
    }
    for key in &outcome.keys {
        write_stdout(format_args!("Wrote the secret file {}", key.display()))?;
    }
    for key in &outcome.needed_keys {
        write_stdout(format_args!("Still needed from you: {}", key.display()))?;
    }
    for part in &outcome.not_prepared {
        write_stdout(format_args!("Not prepared: {part}. Install it separately."))?;
    }
    Ok(())
}

fn prepare_service<F>(args: &Args, tool: &F) -> Result<Outcome, Stop>
where
    F: Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure> + Sync,
{
    // The programs refuse a file that others may change, whatever the account
    // that runs this command allows by default.
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let plan = checked_plan(args, tool)?;
    let output = open_output(&args.output, &plan)?;
    let lock = fs::File::options()
        .create(true)
        .append(true)
        .open(output.join(".lock"))
        .map_err(failed("open the lock in", &output))?;
    if lock.try_lock_exclusive().is_err() {
        return Err(CliFailure::operational(format!(
            "another run prepares {}; wait for it to end",
            output.display()
        ))
        .into());
    }

    let previous = latest(&output)?;
    let version = previous.as_ref().map_or(1, |receipt| receipt.version + 1);
    let stage = tempfile::Builder::new()
        .prefix(".version-")
        .tempdir_in(&output)
        .map_err(failed("write into", &output))?;
    let service = fs::read(&plan.file).map_err(failed("read", &plan.file))?;
    let digest = registry_platform_config::sha256_uri(&service);
    if digest != plan.declaration_digest() {
        return Err(refuse(
            "",
            "The service file changed while it was read.",
            "Run the command again.",
        ));
    }

    let (facts, contracts) = gather(&plan, tool, previous.as_ref(), version, stage.path())?;
    let answers = answers(&output, &facts)?;
    let documents = |version: u32| {
        let place = Place {
            folder: &output,
            version,
        };
        prepare::documents(&facts, &answers, place)
            .map_err(|problems| at_document(plan.document(), problems))
    };

    let unchanged = match &previous {
        Some(receipt) => {
            receipt.service == digest && receipt.documents == documents(receipt.version)?
        }
        None => false,
    };
    let current = if unchanged { version - 1 } else { version };
    let place = Place {
        folder: &output,
        version: current,
    };
    let written = documents(current)?;
    let mut standing = written.clone();
    if let (false, Some(receipt)) = (unchanged, &previous) {
        standing = merge(&output, receipt, &written, version)?;
    }
    let mut outcome = Outcome {
        ok: true,
        version: current,
        written: !unchanged,
        folder: place.version_folder(),
        keys: Vec::new(),
        needed_keys: Vec::new(),
        not_prepared: not_prepared(&plan),
    };
    if !unchanged {
        write_version(stage.path(), &plan, &facts, tool, &service, &standing)?;
    }
    Keys {
        folder: output.join("keys"),
        answers: &answers,
        contracts: &contracts,
        previous: previous.as_ref(),
        outcome: &mut outcome,
    }
    .write(&facts, &standing)?;
    if unchanged {
        return Ok(outcome);
    }

    let before = previous.as_ref().map(|receipt| Previous {
        version: receipt.version,
        registers: receipt
            .registers
            .iter()
            .map(|(name, register)| (name.clone(), register.version))
            .collect(),
        flows: receipt.flows.clone(),
    });
    let receipt = Receipt {
        version,
        service: digest,
        registers: facts
            .registers
            .iter()
            .map(|register| {
                let packaged = PackagedRegister {
                    revision: revision(&register.model).to_owned(),
                    version: register.package_version,
                };
                (register.name.clone(), packaged)
            })
            .collect(),
        flows: facts.flows.iter().map(|flow| flow.name.clone()).collect(),
        documents: written,
    };
    for (name, text) in [
        ("steps.md", prepare::steps(&facts, place, before.as_ref())),
        ("sign-in.md", prepare::sign_in(&facts, &answers)),
        (
            RECEIPT,
            serde_json::to_string_pretty(&receipt).expect("a receipt is JSON"),
        ),
    ] {
        write_file(&stage.path().join(name), text.as_bytes())?;
    }
    let folder = place.version_folder();
    make_directory(&output.join("versions"), 0o755)?;
    make_directory(&output.join("audit"), 0o700)?;
    // A rename publishes the whole version, so a stopped run leaves none.
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o755))
        .and_then(|()| fs::rename(stage.path(), &folder))
        .map_err(failed("write", &folder))?;
    Ok(outcome)
}

/// The service, accepted by the same check as `rstack service check
/// --deny-warnings`.
fn checked_plan<F>(args: &Args, tool: &F) -> Result<ServicePlan, Stop>
where
    F: Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure> + Sync,
{
    let plan = service_plan::plan(
        &args.file,
        service_plan::Options {
            workspace_root: args.workspace_root.as_deref(),
            ..Default::default()
        },
    )?;
    refuse_other_products(&plan)?;
    let reports = service_plan::OwnerReports::new(tool);
    let checks = service_plan::check_projects(
        plan.document(),
        &plan.products,
        service_plan::ReviewInspection::Needed,
        &|product: &str, args: &[&OsStr]| reports.report(product, args),
    )?;
    let mut findings = checks.findings;
    findings.extend(Report::new(plan.warnings.clone()));
    if findings.has_errors()
        || registry_platform_config::has_denied_warnings(findings.diagnostics())
    {
        return Err(findings.into());
    }
    Ok(plan)
}

/// A half installation would look complete, so a service with a product that
/// this command does not know is refused as a whole.
fn refuse_other_products(plan: &ServicePlan) -> Result<(), Stop> {
    let found: Vec<_> = plan
        .products
        .iter()
        .filter(|product| !matches!(product.product, "breg" | "flow"))
        .map(|product| {
            plan.document().diagnostic_at_value(
                Severity::Error,
                "rstack.service.prepare-unsupported",
                product.source_pointer(),
                &format!("{} cannot be prepared yet.", product.product),
                "Write the installation files of this service by hand. The operate pages of each product describe them.",
            )
        })
        .collect();
    if found.is_empty() {
        Ok(())
    } else {
        Err(Report::new(found).into())
    }
}

fn not_prepared(plan: &ServicePlan) -> Vec<String> {
    let mut parts = Vec::new();
    if !plan.functions.is_empty() {
        parts.push("the functions of the service".to_owned());
    }
    if plan.ui.is_some() {
        parts.push("the pages of the service".to_owned());
    }
    parts
}

fn at_document(document: &Document, problems: Vec<prepare::Problem>) -> Stop {
    Report::new(
        problems
            .into_iter()
            .map(|problem| {
                document.diagnostic_at_value(
                    Severity::Error,
                    "rstack.service.prepare-refused",
                    &problem.pointer,
                    &problem.message,
                    &problem.action,
                )
            })
            .collect(),
    )
    .into()
}

/// The folder of the installation, made if it is not there.
fn open_output(output: &Path, plan: &ServicePlan) -> Result<PathBuf, Stop> {
    let absolute = std::path::absolute(output).map_err(failed("find", output))?;
    let service = plan
        .file
        .parent()
        .expect("a readable service file has a directory");
    let service = service.canonicalize().map_err(failed("find", service))?;
    // Checked before the folder is made, so a refusal leaves nothing behind.
    let existing = absolute
        .ancestors()
        .find(|folder| folder.exists())
        .unwrap_or(Path::new("/"));
    let missing = absolute.strip_prefix(existing).unwrap_or(Path::new(""));
    let resolved = existing
        .canonicalize()
        .map_err(failed("find", existing))?
        .join(missing);
    if resolved.starts_with(&service) || resolved.starts_with(&plan.workspace_root) {
        return Err(refuse(
            "",
            "The folder of the installation is inside the service.",
            "Choose a folder outside it, because the installation holds secrets.",
        ));
    }
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte);
    if missing
        .components()
        .any(|part| part == Component::ParentDir)
        || !resolved
            .to_str()
            .is_some_and(|path| path.bytes().all(plain))
    {
        return Err(refuse(
            "",
            "The path of the folder cannot stand in the commands that this command writes.",
            "Choose a folder whose path has only letters, digits, dots, hyphens and underscores.",
        ));
    }
    make_directory(&resolved, 0o755)?;
    resolved.canonicalize().map_err(failed("find", &resolved))
}

/// The receipt of the newest version.
fn latest(output: &Path) -> Result<Option<Receipt>, Stop> {
    let versions = output.join("versions");
    let entries = match fs::read_dir(&versions) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed("read", &versions)(error)),
    };
    let mut newest = None;
    for entry in entries {
        let entry = entry.map_err(failed("read", &versions))?;
        let version = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok());
        newest = newest.max(version);
    }
    let Some(version) = newest else {
        return Ok(None);
    };
    let path = versions.join(version.to_string()).join(RECEIPT);
    let bytes = fs::read(&path).map_err(failed("read", &path))?;
    let receipt: Receipt = serde_json::from_slice(&bytes)
        .ok()
        .filter(|receipt: &Receipt| receipt.version == version)
        .ok_or_else(|| {
            refuse(
                "",
                format!("{} is not a receipt of this command.", path.display()),
                "Restore the file from a backup. The next version is compared with it.",
            )
        })?;
    Ok(Some(receipt))
}

/// Run an owning tool that has already accepted the project.
fn answer<F>(tool: &F, product: &str, args: &[&OsStr]) -> Result<Value, Stop>
where
    F: Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
{
    let name = |arg: &&OsStr| arg.to_string_lossy().into_owned();
    let command = args.iter().take(2).map(name).collect::<Vec<_>>().join(" ");
    match tool(product, args) {
        Ok(output) if output.exit == Some(0) && output.report["ok"] == true => Ok(output.report),
        Ok(output) if output.report["ok"] == false => {
            Err(owner_findings(product, &command, &output.report))
        }
        Err(ReviewToolFailure::Unavailable | ReviewToolFailure::OverrideNotFound) => {
            Err(CliFailure::operational(format!(
                "the {product} tool that answers `{command}` is not installed; run rstack install {}",
                if product == "flow-host" { "flow" } else { product }
            ))
            .into())
        }
        _ => Err(CliFailure::operational(format!(
            "the {product} tool gave no usable answer to `{command}`"
        ))
        .into()),
    }
}

/// What a tool says against a file that this command wrote. The place is
/// inside that file. Diagnostics never repeat a value of it.
fn owner_findings(product: &str, command: &str, report: &Value) -> Stop {
    let text = |entry: &Value, member: &str| entry[member].as_str().unwrap_or_default().to_owned();
    let mut found: Vec<_> = report["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["severity"] == "error")
        .map(|entry| {
            Diagnostic::error(
                text(entry, "code"),
                text(entry, "path"),
                text(entry, "message"),
                text(entry, "suggestedAction"),
            )
        })
        .collect();
    if found.is_empty() {
        found.push(Diagnostic::error(
            "rstack.service.prepare-refused",
            "",
            format!("The {product} tool refused `{command}` without a reason."),
            "Run the command yourself to read its output.",
        ));
    }
    Report::new(found).into()
}

fn revision(model: &Value) -> &str {
    model["revision"].as_str().unwrap_or_default()
}

/// Ask the owning tools what the installation needs to know of the service.
fn gather<F>(
    plan: &ServicePlan,
    tool: &F,
    previous: Option<&Receipt>,
    version: u32,
    stage: &Path,
) -> Result<(Facts, Contracts), Stop>
where
    F: Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
{
    let mut registers = Vec::new();
    let mut flows = Vec::new();
    let mut contracts = Contracts::new();
    for product in &plan.products {
        let name = product.id.as_str().to_owned();
        if stage.join(&name).exists() {
            return Err(plan
                .document()
                .diagnostic_at_value(
                    Severity::Error,
                    "rstack.service.prepare-refused",
                    product.source_pointer(),
                    "Another project of the service has the same name.",
                    "Rename one of them. Each program gets a folder with the name of its project.",
                )
                .into());
        }
        make_directory(&stage.join(&name), 0o755)?;
        if product.product == "flow" {
            flows.push(read_flow(
                tool,
                product,
                &stage.join(&name).join("package"),
                &mut contracts,
            )?);
            continue;
        }
        let explain = |topic: &str| {
            answer(
                tool,
                "breg",
                &[
                    "explain".as_ref(),
                    topic.as_ref(),
                    product.project.as_os_str(),
                ],
            )
            .map(|mut report| report["explanation"].take())
        };
        let model = explain("model")?;
        let packaged = previous.and_then(|receipt| receipt.registers.get(&name));
        registers.push(Register {
            package_version: packaged
                .filter(|packaged| packaged.revision == revision(&model))
                .map_or(version, |packaged| packaged.version),
            claims: explain("access")?["claimContract"].take(),
            model,
            name,
        });
    }
    let facts = Facts {
        registers,
        flows,
        roles: roles_from_document(plan.document())?,
    };
    Ok((facts, contracts))
}

/// Build the package of a Flow project and read it from there, so the files of
/// the installation describe exactly the package that they name.
fn read_flow<F>(
    tool: &F,
    product: &Product,
    package: &Path,
    contracts: &mut Contracts,
) -> Result<Flow, Stop>
where
    F: Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
{
    let report = answer(
        tool,
        "flow",
        &[
            "build".as_ref(),
            "--output".as_ref(),
            package.as_os_str(),
            product.project.as_os_str(),
        ],
    )?;
    let file = package.join("flow.yaml");
    let manifest = read_yaml(&file)?;
    let mut connections = BTreeMap::new();
    for (alias, provider) in manifest["connections"].as_object().into_iter().flatten() {
        let provider = provider.as_str().unwrap_or_default();
        let path = package
            .join("contracts/providers")
            .join(format!("{provider}.json"));
        let bytes = fs::read(&path).map_err(failed("read", &path))?;
        let contract = serde_json::from_slice(&bytes).map_err(|_| {
            CliFailure::operational(format!("cannot read the built {}", path.display()))
        })?;
        let connection = Connection {
            provider: provider.to_owned(),
            contract,
            contract_digest: registry_platform_config::sha256_uri(&bytes),
        };
        let secret = connection.contract_secret(alias);
        contracts.insert((product.id.as_str().to_owned(), secret), bytes);
        connections.insert(alias.clone(), connection);
    }
    Ok(Flow {
        name: product.id.as_str().to_owned(),
        manifest,
        connections,
        package_digest: report["digest"].as_str().unwrap_or_default().to_owned(),
    })
}

/// The answers of the operator. The first run writes the questions.
fn answers(output: &Path, facts: &Facts) -> Result<InstallationAnswers, Stop> {
    let path = output.join(ANSWERS);
    let questions = prepare::questions(facts);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            write_file(&path, prepare::template(&questions).as_bytes())?;
            return Err(Diagnostic::error(
                "rstack.service.prepare-unanswered",
                "",
                format!("Wrote {} questions to {}.", questions.len(), path.display()),
                "Answer them, then run the same command again.",
            )
            .into());
        }
        Err(error) => return Err(failed("read", &path)(error)),
    };
    let document = read_document(
        path.display().to_string(),
        &bytes,
        &Expect::one(&prepare::ANSWERS_FORMAT),
    )?;
    let problems = prepare::check_answers(&questions, &document.to_json_value());
    if problems.is_empty() {
        Ok(document.decode()?)
    } else {
        Err(at_document(&document, problems))
    }
}

/// The members of a YAML file that another program checks.
fn read_yaml(path: &Path) -> Result<Value, Stop> {
    let bytes = fs::read(path).map_err(failed("read", path))?;
    let document = Reader::new(path.display().to_string()).scan(&bytes)?;
    Ok(document.as_ref().map_or(Value::Null, Node::to_json_value))
}

/// Carry what the operator changed in the newest version over to `version`.
fn merge(
    output: &Path,
    receipt: &Receipt,
    needed: &BTreeMap<String, Value>,
    version: u32,
) -> Result<BTreeMap<String, Value>, Stop> {
    let before = output.join("versions").join(receipt.version.to_string());
    let (from, to) = (
        format!("{}/", before.display()),
        format!("{}/versions/{version}/", output.display()),
    );
    let mut merged = BTreeMap::new();
    let mut conflicts = Vec::new();
    for (name, needed) in needed {
        let Some(written) = receipt.documents.get(name) else {
            merged.insert(name.clone(), needed.clone());
            continue;
        };
        let path = before.join(name);
        let mut standing = read_yaml(&path)?;
        let mut written = written.clone();
        move_paths(&mut standing, &from, &to);
        move_paths(&mut written, &from, &to);
        match prepare::merge(&written, &standing, needed) {
            Ok(value) => {
                merged.insert(name.clone(), value);
            }
            Err(places) => conflicts.extend(places.into_iter().map(|place| {
                Diagnostic::error(
                    "rstack.service.prepare-conflict",
                    place,
                    format!(
                        "You changed this value in {}, and the new version needs another one.",
                        path.display()
                    ),
                    "Put the value that this command wrote back, from receipt.json beside the file's folder. Run the command again, then change the new version.",
                )
            })),
        }
    }
    if conflicts.is_empty() {
        Ok(merged)
    } else {
        Err(Report::new(conflicts).into())
    }
}

/// Let each path below the folder of one version point below that of another.
fn move_paths(value: &mut Value, from: &str, to: &str) {
    match value {
        Value::String(text) => {
            if let Some(rest) = text.strip_prefix(from) {
                *text = format!("{to}{rest}");
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| move_paths(item, from, to)),
        Value::Object(members) => members
            .values_mut()
            .for_each(|member| move_paths(member, from, to)),
        _ => {}
    }
}

/// Write the runtime files into `stage` and let the program that reads each
/// file check it.
fn write_version<F>(
    stage: &Path,
    plan: &ServicePlan,
    facts: &Facts,
    tool: &F,
    service: &[u8],
    documents: &BTreeMap<String, Value>,
) -> Result<(), Stop>
where
    F: Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
{
    write_file(&stage.join("service.yaml"), service)?;
    for (name, document) in documents {
        let yaml = serde_norway::to_string(document).expect("a runtime file is YAML");
        let text = format!(
            "# Written by rstack service prepare. The next version keeps what you change here.\n{yaml}"
        );
        write_file(&stage.join(name), text.as_bytes())?;
    }
    for register in &facts.registers {
        let folder = stage.join(&register.name);
        make_directory(&folder.join("test-package"), 0o755)?;
        let project = plan
            .products
            .iter()
            .find(|product| product.product == "breg" && product.id.as_str() == register.name)
            .expect("the register is a product of the plan")
            .project
            .as_os_str();
        let live = folder.join("runtime.yaml");
        for runtime in [&live, &folder.join("runtime-test.yaml")] {
            answer(
                tool,
                "breg",
                &[
                    "check".as_ref(),
                    "--runtime-config".as_ref(),
                    runtime.as_os_str(),
                    project,
                ],
            )?;
        }
        let identity = folder.join("identity-facts.yaml");
        answer(
            tool,
            "breg",
            &[
                "generate".as_ref(),
                "identity-facts".as_ref(),
                "--runtime-config".as_ref(),
                live.as_os_str(),
                "--output".as_ref(),
                identity.as_os_str(),
                project,
            ],
        )?;
    }
    for flow in &facts.flows {
        let installation = stage.join(&flow.name).join("installation.yaml");
        answer(
            tool,
            "flow-host",
            &[
                "--installation".as_ref(),
                installation.as_os_str(),
                "check".as_ref(),
                "--format".as_ref(),
                "json".as_ref(),
            ],
        )?;
    }
    Ok(())
}

/// The raw contracts of the flows, by project and name of the secret file.
type Contracts = BTreeMap<(String, String), Vec<u8>>;

/// The secret files of the installation.
struct Keys<'a> {
    folder: PathBuf,
    answers: &'a InstallationAnswers,
    contracts: &'a Contracts,
    previous: Option<&'a Receipt>,
    outcome: &'a mut Outcome,
}

impl Keys<'_> {
    /// Make what the documents refer to. A random key is made once: data that
    /// is written under it cannot be read with another.
    fn write(&mut self, facts: &Facts, documents: &BTreeMap<String, Value>) -> Result<(), Stop> {
        make_directory(&self.folder, 0o700)?;
        for (program, names) in references(documents) {
            make_directory(&self.folder.join(&program), 0o700)?;
            for name in names {
                self.write_one(&program, &name)?;
            }
            if facts.flows.iter().any(|flow| flow.name == program) {
                let sql = self.flow_database(&program)?;
                self.bring_up_to_date(&self.folder.join(&program).join("database.sql"), &sql)?;
            }
        }
        Ok(())
    }

    fn write_one(&mut self, program: &str, name: &str) -> Result<(), Stop> {
        let path = self.folder.join(program).join(name);
        let content = match name {
            "audit-key" | "cursor-key" => return self.once(program, name, hex_text).map(|_| ()),
            "field-key" => return self.once(program, name, base64_text).map(|_| ()),
            "runtime-url" | "runtime-url-live" => self.database_url(program, "run", "")?,
            "runtime-url-test" => self.database_url(program, "run", "_test")?,
            "migration-url" | "migration-url-live" => self.database_url(program, "owner", "")?,
            "migration-url-test" => self.database_url(program, "owner", "_test")?,
            "database-authority" => {
                let authority = self.answers.database_authority();
                copy("/database/authorityFile", authority, is_certificate)?
            }
            "sign-in-keys" => {
                let keys = self.answers.sign_in_keys();
                let keys = keys.expect("the answers are checked");
                copy("/signIn/keysFile", keys, is_public_key_set)?
            }
            _ => match self.contracts.get(&(program.to_owned(), name.to_owned())) {
                Some(contract) => contract.clone(),
                None => {
                    if !path.exists() {
                        self.outcome.needed_keys.push(path);
                    }
                    return Ok(());
                }
            },
        };
        self.bring_up_to_date(&path, &content)
    }

    /// A random secret. A version that runs already used it, so a lost one is
    /// never replaced.
    fn once(
        &mut self,
        program: &str,
        name: &str,
        encode: fn(&[u8]) -> String,
    ) -> Result<String, Stop> {
        let path = self.folder.join(program).join(name);
        match fs::read_to_string(&path) {
            Ok(secret) => return Ok(secret),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(failed("read", &path)(error)),
        }
        let used = self.previous.is_some_and(|receipt| {
            references(&receipt.documents)
                .get(program)
                .is_some_and(|names| names.contains(name) || name.ends_with("-password"))
        });
        if used {
            return Err(refuse(
                "",
                format!("The secret file {} is missing.", path.display()),
                "Restore it from your backup. A new one would not fit the data that an earlier version wrote.",
            ));
        }
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(|error| {
            CliFailure::operational(format!("the system gives no random bytes: {error}"))
        })?;
        let secret = encode(&bytes);
        self.bring_up_to_date(&path, secret.as_bytes())?;
        Ok(secret)
    }

    fn password(&mut self, program: &str, login: &str) -> Result<String, Stop> {
        self.once(program, &format!("{login}-password"), hex_text)
    }

    fn database_url(&mut self, program: &str, login: &str, kind: &str) -> Result<Vec<u8>, Stop> {
        let password = self.password(program, login)?;
        let server = self.answers.database_server();
        let database = prepare::database(program);
        Ok(
            format!("postgresql://{database}_{login}:{password}@{server}/{database}{kind}")
                .into_bytes(),
        )
    }

    /// The file for the database administrator of a flow. `bregctl provision`
    /// does the same for a register.
    fn flow_database(&mut self, program: &str) -> Result<Vec<u8>, Stop> {
        let run = self.password(program, "run")?;
        let owner = self.password(program, "owner")?;
        let database = prepare::database(program);
        Ok(format!(
            "-- Run once as an administrator of the server. This file holds passwords.\n\
             CREATE ROLE {database}_owner LOGIN PASSWORD '{owner}';\n\
             CREATE ROLE {database}_run LOGIN PASSWORD '{run}';\n\
             CREATE DATABASE {database};\n\
             REVOKE ALL ON DATABASE {database} FROM PUBLIC;\n\
             GRANT CONNECT, CREATE ON DATABASE {database} TO {database}_owner;\n\
             GRANT CONNECT ON DATABASE {database} TO {database}_run;\n"
        )
        .into_bytes())
    }

    fn bring_up_to_date(&mut self, path: &Path, content: &[u8]) -> Result<(), Stop> {
        if fs::read(path).is_ok_and(|standing| standing == content) {
            return Ok(());
        }
        let folder = path.parent().expect("a secret file has a folder");
        // The temporary file is readable by its owner alone, and so is the
        // file that replaces the old one in one step.
        tempfile::NamedTempFile::new_in(folder)
            .and_then(|mut file| {
                file.write_all(content)?;
                file.as_file().sync_all()?;
                file.persist(path).map_err(|error| error.error)
            })
            .map_err(failed("write", path))?;
        self.outcome.keys.push(path.to_owned());
        Ok(())
    }
}

/// The content of a file that the answer at `pointer` names.
fn copy(
    pointer: &str,
    source: &str,
    check: fn(&[u8]) -> Result<(), &'static str>,
) -> Result<Vec<u8>, Stop> {
    let source = Path::new(source);
    let bytes = fs::read(source).map_err(failed("read", source))?;
    check(&bytes).map_err(|expected| {
        refuse(
            pointer,
            format!("{} cannot be used.", source.display()),
            expected,
        )
    })?;
    Ok(bytes)
}

/// The secret files that the documents of each program refer to.
fn references(documents: &BTreeMap<String, Value>) -> BTreeMap<String, BTreeSet<String>> {
    let mut references: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for (name, document) in documents {
        let (program, _) = name.split_once('/').expect("a document has a program");
        references
            .entry(program.to_owned())
            .or_default()
            .extend(prepare::references(document));
    }
    references
}

fn hex_text(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn base64_text(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn is_certificate(bytes: &[u8]) -> Result<(), &'static str> {
    let text = String::from_utf8_lossy(bytes);
    if text.contains("PRIVATE KEY") || !text.contains("-----BEGIN CERTIFICATE-----") {
        return Err(
            "Name a PEM file that holds the certificate of the authority and no private key.",
        );
    }
    Ok(())
}

fn is_public_key_set(bytes: &[u8]) -> Result<(), &'static str> {
    let set: Value = serde_json::from_slice(bytes).unwrap_or_default();
    let public = set["keys"].as_array().is_some_and(|keys| {
        !keys.is_empty()
            && keys
                .iter()
                .all(|key| key["kty"].is_string() && key["d"].is_null() && key["k"].is_null())
    });
    if public {
        Ok(())
    } else {
        Err("Name a JSON Web Key Set that holds the public keys and no private key.")
    }
}

fn make_directory(path: &Path, mode: u32) -> Result<(), Stop> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(path)
        .map_err(failed("make the folder", path))
}

/// Write a file that is not there yet.
fn write_file(path: &Path, content: &[u8]) -> Result<(), Stop> {
    fs::File::options()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(content))
        .map_err(failed("write", path))
}
