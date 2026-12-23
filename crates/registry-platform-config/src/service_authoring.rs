// SPDX-License-Identifier: Apache-2.0
//! Resolve a native review pair from the products' offline compiler reports.

use crate::package::{check_path, file_destination_available, PackageLimits};
use crate::service_compiler::{Product, ReviewContextContract, ReviewWiring};
use crate::sha256_uri;
use registry_platform_canonical_json::{
    canonicalize_json, parse_json_preserving_integers, parse_json_strict,
};
use registry_platform_yaml::{
    Diagnostic, Digest, Document, ExternalId, LocalId, Reader, Report, Severity, Source, Url,
    MAXIMUM_DOCUMENT_BYTES,
};
use rustix::{
    fs::{fcntl_getfl, fcntl_setfl, openat, Mode, OFlags},
    process::{kill_process_group, waitid, Pid, Signal, WaitId, WaitIdOptions},
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const BREG_CTL_REPORT: &str = "id.registrystack.org/formats/breg/ctl-report/v1alpha1";
const BREG_ACTIONS: &str = "id.registrystack.org/formats/breg/actions-explanation/v2";
const CASEWORK_CTL_REPORT: &str = "id.registrystack.org/formats/casework/report/v1";
const COORDINATOR_CTL_REPORT: &str = "id.registrystack.org/formats/coordinator/ctl-report/v1alpha1";
const REVIEW_PROTOCOL: &str = "id.registrystack.org/protocols/review/v1";
const REVIEW_INDEX: &str = "generated/review-context-schemas/index.json";
const ACTION_CONTRACTS: &str = "generated/action-contracts.json";
const ACTION_CONTRACT_OUTDATED: &str = "rstack.service.action-contract-outdated";
const ACTION_CONTRACTS_NOT_COMPARED: &str = "rstack.service.action-contracts-not-compared";
const SCHEMA_REVISION: &str = "x-registry-definition-revision";
const PAIR_INPUT_LIMIT: u64 = 1024 * 1024;
/// An export holds the input and output schemas of every Action of a register.
const ACTION_CONTRACTS_LIMIT: u64 = 16 * 1024 * 1024;
const NOFOLLOW_DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const REPORT_LIMIT: u64 = 16 * 1024 * 1024;
const TOOL_TIMEOUT: Duration = Duration::from_secs(30);
const TOOL_POLL: Duration = Duration::from_millis(10);
const TOOL_UNAVAILABLE: &str = "rstack.service.review-tool-unavailable";
const TOOL_FAILED: &str = "rstack.service.review-inspection";
const TOOL_INTERRUPTED: &str = "rstack.service.review-interrupted";
pub const REVIEW_PACKAGE_PROVIDER_ARG: &str = "--review-package-provider";

pub enum ReviewToolFailure {
    Unavailable,
    Refused,
    Failed,
    Interrupted,
}

pub struct ReviewToolOutput {
    exit: Option<i32>,
    report: Value,
}

pub fn review_tool_failure(report: &Report) -> Option<&Diagnostic> {
    report.diagnostics().iter().find(|item| {
        matches!(
            item.code.as_str(),
            TOOL_UNAVAILABLE | TOOL_FAILED | TOOL_INTERRUPTED
        )
    })
}

/// Run a selected local authoring tool without collecting its stderr or
/// exposing its report. Tools are never selected by project content.
pub fn run_review_tool(
    tool: &Path,
    args: &[&OsStr],
    terminate: &AtomicBool,
) -> Result<ReviewToolOutput, ReviewToolFailure> {
    run_review_tool_with_timeout(tool, args, TOOL_TIMEOUT, terminate)
}

fn run_review_tool_with_timeout(
    tool: &Path,
    args: &[&OsStr],
    timeout: Duration,
    terminate: &AtomicBool,
) -> Result<ReviewToolOutput, ReviewToolFailure> {
    if terminate.load(Ordering::Relaxed) {
        return Err(ReviewToolFailure::Interrupted);
    }
    let mut child = Command::new(tool)
        .args(["--format", "json"])
        .args(args)
        .env_remove("RSTACK_DEV_DATABASE_URL")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound => ReviewToolFailure::Unavailable,
            _ => ReviewToolFailure::Failed,
        })?;
    let captured = collect_review_stdout(&mut child, Instant::now() + timeout, terminate);
    let status = reap_review_tool(&mut child).map_err(|_| ReviewToolFailure::Failed)?;
    if terminate.load(Ordering::Relaxed) {
        return Err(ReviewToolFailure::Interrupted);
    }
    let bytes = captured.map_err(|_| ReviewToolFailure::Failed)?;
    let report = parse_json_preserving_integers(&bytes).map_err(|_| ReviewToolFailure::Failed)?;
    Ok(ReviewToolOutput {
        exit: status.code(),
        report,
    })
}

fn collect_review_stdout(
    child: &mut Child,
    deadline: Instant,
    terminate: &AtomicBool,
) -> io::Result<Vec<u8>> {
    let stdout = child.stdout.take().expect("piped authoring report");
    fcntl_setfl(&stdout, fcntl_getfl(&stdout)? | OFlags::NONBLOCK)?;
    let mut stdout = Some(stdout);
    let mut bytes = Vec::new();
    let mut chunk = [0; 8192];
    let pid = Pid::from_child(child);
    while Instant::now() < deadline {
        if terminate.load(Ordering::Relaxed) {
            return Err(ErrorKind::Interrupted.into());
        }
        if let Some(pipe) = &mut stdout {
            match pipe.read(&mut chunk) {
                Ok(0) => stdout = None,
                Ok(count) => {
                    if (bytes.len() + count) as u64 > REPORT_LIMIT {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    bytes.extend_from_slice(&chunk[..count]);
                    continue;
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        } else if review_tool_exited(pid)? {
            return Ok(bytes);
        }
        thread::sleep(TOOL_POLL);
    }
    Err(ErrorKind::TimedOut.into())
}

fn review_tool_exited(pid: Pid) -> io::Result<bool> {
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    loop {
        match waitid(WaitId::Pid(pid), options) {
            Ok(status) => return Ok(status.is_some()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

fn reap_review_tool(child: &mut Child) -> io::Result<ExitStatus> {
    // Reserve the leader's PID until the group is signaled, even if the
    // leader already exited and another member still holds stdout open.
    let pid = Pid::from_child(child);
    match kill_process_group(pid, Signal::KILL) {
        Ok(()) | Err(rustix::io::Errno::SRCH) => child.wait(),
        // Darwin can return EPERM for the group of an exited leader when
        // the group has no signalable members.
        Err(rustix::io::Errno::PERM)
            if cfg!(target_os = "macos") && matches!(review_tool_exited(pid), Ok(true)) =>
        {
            child.wait()
        }
        Err(error) => {
            child.kill()?;
            child.wait()?;
            Err(error.into())
        }
    }
}

/// Read compiler metadata only when the service includes Casework and an
/// authored BReg review authority. Resolve only selections of policies this
/// Casework project declares, and require exclusive use of the runtime bindings
/// the pair would occupy. The caller selects each executable.
pub fn inspect_review(
    service: &Document,
    products: &[Product],
    run: impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<Option<ReviewWiring>, Report> {
    let Some(casework) = products
        .iter()
        .find(|product| product.product == "casework")
    else {
        return Ok(None);
    };
    let mut wiring = None;
    let mut casework_facts = None;
    for breg in products.iter().filter(|product| product.product == "breg") {
        if !has_review_authority(service, breg)? {
            continue;
        }
        let breg_facts = breg_explanation(&run, breg)
            .map_err(|failure| inspection_error(service, breg, failure))?;
        let facts = &breg_facts.explanation;
        let actions = facts
            .actions
            .iter()
            .filter_map(|action| {
                let Execution::Proposal { proposal } = &action.execution else {
                    return None;
                };
                let Review::Required {
                    authority,
                    source,
                    policy,
                } = &proposal.review
                else {
                    return None;
                };
                facts
                    .review_authorities
                    .iter()
                    .any(|entry| &entry.id == authority && entry.protocol == REVIEW_PROTOCOL)
                    .then_some((&action.id, authority, source, policy, proposal))
            })
            .collect::<Vec<_>>();
        if actions.is_empty() {
            continue;
        }
        if casework_facts.is_none() {
            casework_facts = Some(
                casework_explanation(&run, casework)
                    .map_err(|failure| inspection_error(service, casework, failure))?,
            );
        }
        let cases = casework_facts
            .as_ref()
            .expect("the Casework project was inspected");
        let mut contracts = None;
        for &(action, authority, source, selection, proposal) in &actions {
            let Some(policy_id) = cases
                .review_policies
                .iter()
                .map(|policy| &policy.binding.id)
                .find(|id| id.as_str() == selection.id.as_str())
            else {
                continue;
            };
            let Some((policy, provider, contract, strict_policy_producers)) =
                casework_pair(cases, source, policy_id, selection)
            else {
                return Err(problem(
                    service, "rstack.service.review-unresolved", casework.source_pointer(),
                    "The BReg review selection has no matching Casework approval policy and current-source provider for its source namespace.",
                    "Align the BReg Action's policy selection and source with the Casework policy and its context provider.",
                ));
            };
            // Native pairing requires the BReg tool build to match Casework's.
            if breg_facts.version != cases.version {
                return Err(inspection_error(service, breg, ReviewToolFailure::Failed));
            }
            // The local runner supplies one status-reader identity. Human
            // display uses the caller's own source credential.
            if provider.capabilities.iter().any(|capability| {
                !matches!(capability.as_str(), "human-display" | "service-status")
            }) {
                return Err(problem(
                    service, "rstack.service.review-provider-capability", casework.source_pointer(),
                    "Automatic local review wiring supports only human-display and service-status and supplies one status-reader identity.",
                    "Use a provider limited to those capabilities for the local pair, or configure the provider and its separate credentials outside automatic wiring.",
                ));
            }
            if actions.iter().any(|&(other_action, other_authority, ..)| {
                other_action != action && other_authority == authority
            }) {
                return Err(problem(
                    service, "rstack.service.review-authority-shared", breg.source_pointer(),
                    "The review authority selected for the local pair is also used by another reviewed BReg Action. Both Actions would use the same runtime binding.",
                    "Give the other reviewed Actions a different review authority in the BReg project.",
                ));
            }
            if cases.context_providers.iter().any(|other| {
                other.id != provider.id && other.deployment_ref == provider.deployment_ref
            }) {
                return Err(problem(
                    service, "rstack.service.review-deployment-ref-shared", casework.source_pointer(),
                    "The Casework context provider selected for the local pair shares its deploymentRef with another provider. Both providers would use the same runtime binding.",
                    "Give providers that share this runtime binding distinct deploymentRef values in the Casework project.",
                ));
            }
            let context_id = proposal.review_context.as_ref().map(|context| &context.id);
            if context_id.is_some() && contracts.is_none() {
                contracts = Some(
                    breg_contracts(&run, breg, &breg_facts.revision, &cases.version)
                        .map_err(|failure| inspection_error(service, breg, failure))?,
                );
            }
            let native = match (&contracts, context_id) {
                (Some(contracts), Some(context_id)) => contracts
                    .verified_contract(action, source, context_id)
                    .map_err(|failure| inspection_error(service, breg, failure))?,
                _ => None,
            };
            if !native.is_some_and(|native| native.matches(contract))
                || cases.review_policies.iter().any(|other| {
                    matches!(&other.context, Context::CurrentSource { provider: id, contract: pin }
                        if id == &provider.id && pin != contract)
                })
            {
                return Err(problem(
                    service, "rstack.service.review-contract", casework.source_pointer(),
                    "The Casework policies for this provider must all pin the exact native BReg Action export.",
                    "Pair the Casework provider against this BReg package and Action, and use the export's exact contract ID, revision, and schema digest in each policy.",
                ));
            }
            if wiring.is_some() {
                return Err(problem(
                    service, "rstack.service.review-ambiguous", "/products",
                    "The service has multiple authored BReg and Casework review pairs. The development runner has one authority and one context-provider credential slot.",
                    "Use a separate service for each review pair.",
                ));
            }
            if policy.stages.iter().any(|stage| stage.exclude_initiator)
                && !proposal.permissions.iter().any(|permission| {
                    matches!(permission.actor_kind, None | Some(ActorKind::Human))
                        && permission
                            .operations
                            .iter()
                            .any(|operation| operation == "submit")
                })
            {
                return Err(problem(
                    service, "rstack.service.review-human-submit-required", breg.source_pointer(),
                    "A stage of the selected Casework policy excludes the initiator, but the BReg Action has no Proposal Submit permission that can admit a human.",
                    "Select a policy without initiator exclusion or configure the intended human Submit permission for the BReg Action.",
                ));
            }
            let pair = ReviewWiring {
                breg_project: breg.id.clone(),
                casework_project: casework.id.clone(),
                authority: authority.clone(),
                action: action.clone(),
                policy: policy_id.clone(),
                context_provider: provider.id.clone(),
                source_namespace: source.clone(),
                context_contract: contract.clone(),
                deployment_ref: provider.deployment_ref.clone(),
                admitted_producer_issuers: cases
                    .trusted_producers
                    .iter()
                    .filter(|producer| {
                        producer.source_namespaces.contains(source)
                            && producer.review_policies.contains(policy_id)
                    })
                    .map(|producer| (producer.id.clone(), producer.issuer.clone()))
                    .collect(),
                strict_policy_producers: strict_policy_producers
                    .iter()
                    .map(|producer| producer.id.clone())
                    .collect(),
            };
            wiring = Some((pair, provider.description.clone()));
        }
    }
    let Some((pair, declared_description)) = wiring else {
        return Ok(None);
    };
    if LocalId::new(pair.deployment_ref.as_str()).is_err() {
        return Err(problem(
            service, "rstack.service.review-deployment-ref-invalid", casework.source_pointer(),
            "The selected Casework provider's deploymentRef must be a local identifier to serve as a runtime contextProviders key.",
            "Set deploymentRef to a local identifier of at most 64 characters, starting with a lowercase ASCII letter and using lowercase ASCII letters, digits, hyphens, or underscores.",
        ));
    }
    let cases = casework_facts.expect("the Casework project was inspected");
    let retained = cases
        .context_providers
        .iter()
        .filter(|provider| provider.id != pair.context_provider);
    // The owner reads descriptions by path components, which absorb interior
    // dots and repeated separators. The runner copies only files and directories.
    let default_description = format!("context-providers/{}.json", pair.context_provider);
    let description = declared_description
        .as_deref()
        .unwrap_or(&default_description);
    let destination = Path::new(description);
    if retained.clone().any(|provider| {
        provider
            .description
            .as_deref()
            .is_some_and(|path| Path::new(path) == destination)
    }) {
        return Err(problem(
            service, "rstack.service.review-provider-description-shared", casework.source_pointer(),
            "Native pairing would write to a description file already used by another Casework context provider.",
            "Copy the description to a separate file and update the retained providers that use it in the Casework project.",
        ));
    }
    if !usable_pair_description(
        &casework.project,
        description,
        declared_description.is_some(),
    ) {
        return Err(problem(
            service, "rstack.service.review-provider-description", casework.source_pointer(),
            "The selected Casework provider description cannot be written in the development copy.",
            "Leave the native default destination unused. For an authored description use a file path below context-providers/ without double dots. An existing destination must be a regular file, and existing parents must be directories. Remove any symlinks along that path.",
        ));
    }
    // Pairing supplies only the selected description. Casework's production
    // package check requires one for every provider in the project.
    if retained
        .clone()
        .any(|provider| provider.description.is_none())
    {
        return Err(problem(
            service, "rstack.service.review-retained-provider-unpaired", casework.source_pointer(),
            "A retained Casework context provider has no paired description required by the production package check.",
            "Run caseworkctl provider pair for the remaining providers before planning this local pair.",
        ));
    }
    // Casework narrows the per-file size but uses the default package path limits.
    let limits = PackageLimits::default();
    if std::iter::once(description)
        .chain(retained.filter_map(|provider| provider.description.as_deref()))
        .any(|path| check_path(path, &limits).is_err())
    {
        return Err(problem(
            service, "rstack.service.review-provider-description", casework.source_pointer(),
            "A Casework provider description path cannot be included in the package.",
            &format!(
                "Use a project-relative description path of at most {} bytes and {} components. Use single slash separators and remove dot components, backslashes, and control characters.",
                limits.max_path_bytes, limits.max_depth,
            ),
        ));
    }
    let package = owner_report(
        &run,
        casework.product,
        &[
            "check".as_ref(),
            casework.project.as_os_str(),
            REVIEW_PACKAGE_PROVIDER_ARG.as_ref(),
            pair.context_provider.as_str().as_ref(),
        ],
    );
    match package {
        Ok(report) if report["version"] == cases.version => {}
        Err(ReviewToolFailure::Refused) => {
            return Err(problem(
                service,
                "rstack.service.review-provider-description",
                casework.source_pointer(),
                "Casework refused the prospective review package.",
                "Correct the Casework package inputs and retry planning the review pair.",
            ))
        }
        Ok(_) => {
            return Err(inspection_error(
                service,
                casework,
                ReviewToolFailure::Failed,
            ))
        }
        Err(failure) => return Err(inspection_error(service, casework, failure)),
    }
    Ok(Some(pair))
}

fn usable_pair_description(project: &Path, relative: &str, description_is_declared: bool) -> bool {
    // Native pairing writes below context-providers. A trailing slash or dot
    // makes the OS require a directory even though Path::components strips it.
    if !relative.starts_with("context-providers/")
        || relative.contains("..")
        || relative.contains('\0')
        || relative.ends_with('/')
        || relative.ends_with("/.")
    {
        return false;
    }
    // Pairing can replace the selected provider's declared description. An
    // existing file at an implicit destination could be a project input.
    file_destination_available(project, Path::new(relative), description_is_declared)
}

fn has_review_authority(service: &Document, product: &Product) -> Result<bool, Report> {
    let file = product.project.join("registry.yaml");
    let bytes = file
        .canonicalize()
        .ok()
        .filter(|path| path.starts_with(&product.project))
        .and_then(|path| read(&path, MAXIMUM_DOCUMENT_BYTES as u64));
    let reader = Reader::new(file.display().to_string());
    match bytes {
        Some(bytes) => Ok(reader
            .scan(&bytes)?
            .is_some_and(|node| node.pointer("/reviewAuthorities").is_some())),
        None => Err(problem(
            service,
            "rstack.service.review-source-unreadable",
            product.source_pointer(),
            "The BReg project file could not be read within the project and document limits.",
            "Check the registry.yaml path and size.",
        )),
    }
}

fn breg_explanation(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    product: &Product,
) -> Result<BregExplanationReport, ReviewToolFailure> {
    let report = owner_report(
        run,
        product.product,
        &[
            "explain".as_ref(),
            "actions".as_ref(),
            product.project.as_os_str(),
        ],
    )?;
    if report["explanation"]["apiVersion"] != BREG_ACTIONS
        || report["explanation"]["kind"] != "BRegActionsExplanation"
    {
        return Err(ReviewToolFailure::Failed);
    }
    serde_json::from_value(report).map_err(|_| ReviewToolFailure::Failed)
}

/// Retrieve the owning BReg access explanation for public function checks.
pub fn breg_access_explanation(
    product: &Product,
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<Value, ReviewToolFailure> {
    breg_access_explanation_at(&product.project, false, None, run)
}

/// Retrieve the explanation for a selected BReg project, optionally requiring
/// the same compiled revision as its identity facts.
pub fn breg_access_explanation_at(
    project: &Path,
    production: bool,
    revision: Option<&str>,
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<Value, ReviewToolFailure> {
    let mut args = vec!["explain".as_ref(), "access".as_ref(), project.as_os_str()];
    if production {
        args.push("--production".as_ref());
    }
    let mut report = owner_report(run, "breg", &args)?;
    if revision.is_some_and(|revision| report["revision"] != revision) {
        return Err(ReviewToolFailure::Failed);
    }
    report
        .as_object_mut()
        .and_then(|report| report.remove("explanation"))
        .ok_or(ReviewToolFailure::Failed)
}

fn breg_contracts(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    product: &Product,
    revision: &Digest,
    version: &str,
) -> Result<GeneratedContracts, ReviewToolFailure> {
    let (report, root, scratch) = breg_generate(run, "schemas", &product.project)?;
    if report["revision"] != revision.as_str() || report["version"] != version {
        return Err(ReviewToolFailure::Failed);
    }
    let bytes = read_generated(&root, REVIEW_INDEX, PAIR_INPUT_LIMIT)?;
    let contracts =
        parse_json_preserving_integers(&bytes).map_err(|_| ReviewToolFailure::Failed)?;
    let contracts = serde_json::from_value(contracts).map_err(|_| ReviewToolFailure::Failed)?;
    Ok(GeneratedContracts {
        contracts,
        root,
        _scratch: scratch,
    })
}

/// Generate one kind of BReg output into a private directory. The directory
/// is removed when the returned guard is dropped.
fn breg_generate(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    kind: &str,
    project: &Path,
) -> Result<(Value, OwnedFd, tempfile::TempDir), ReviewToolFailure> {
    let scratch = tempfile::tempdir().map_err(|_| ReviewToolFailure::Failed)?;
    let scratch_root = File::open(scratch.path()).map_err(|_| ReviewToolFailure::Failed)?;
    let output = scratch.path().join(kind);
    let report = owner_report(
        run,
        "breg",
        &[
            "generate".as_ref(),
            kind.as_ref(),
            project.as_os_str(),
            "--output".as_ref(),
            output.as_os_str(),
        ],
    )?;
    let root = openat(&scratch_root, kind, NOFOLLOW_DIR_FLAGS, Mode::empty())
        .map_err(|_| ReviewToolFailure::Failed)?;
    Ok((report, root, scratch))
}

fn read_generated(
    root: &OwnedFd,
    relative: &str,
    limit: u64,
) -> Result<Vec<u8>, ReviewToolFailure> {
    let mut components = Path::new(relative).components();
    let Some(Component::Normal(filename)) = components.next_back() else {
        return Err(ReviewToolFailure::Failed);
    };
    // Resolve each member under the opened output directory and reject
    // symlinks in every component of the generated tree.
    let mut parent = None;
    for component in components {
        let Component::Normal(name) = component else {
            return Err(ReviewToolFailure::Failed);
        };
        let directory = openat(
            parent.as_ref().unwrap_or(root),
            name,
            NOFOLLOW_DIR_FLAGS,
            Mode::empty(),
        )
        .map_err(|_| ReviewToolFailure::Failed)?;
        parent = Some(directory);
    }
    let file = openat(
        parent.as_ref().unwrap_or(root),
        filename,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| ReviewToolFailure::Failed)?;
    if !file
        .metadata()
        .map_err(|_| ReviewToolFailure::Failed)?
        .is_file()
    {
        return Err(ReviewToolFailure::Failed);
    }
    read_bounded(file, limit).ok_or(ReviewToolFailure::Failed)
}

/// One product project of a service, under the name its authors gave it.
pub struct NamedProject<'a> {
    pub name: &'a str,
    pub product: &'a str,
    pub root: &'a Path,
}

/// An Action contract in a workflow that equals the contract a BReg project
/// of the same service generates.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparedAction {
    pub action: String,
    pub contract: String,
    pub breg_project: String,
}

impl std::fmt::Display for ComparedAction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "The contract of Action {} in {} is current. It was compared with BReg project {}.",
            self.action, self.contract, self.breg_project
        )
    }
}

#[derive(Debug, Default)]
pub struct ActionContracts {
    pub compared: Vec<ComparedAction>,
    pub warnings: Vec<Diagnostic>,
}

/// Compare the Action contracts that each workflow of a service pins with the
/// contracts that the BReg projects of the same service generate. The owning
/// tools read both sides offline. Two contracts are equal when Coordinator
/// would accept one for the other at a call: the same Action revision and mode.
///
/// Several BReg projects can declare one Action ID, so one equal project is
/// enough. Contracts that cannot be compared are warnings, never a pass in
/// silence. The caller selects each executable.
pub fn check_action_contracts(
    projects: &[NamedProject<'_>],
    run: impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<ActionContracts, Report> {
    let registers: Vec<_> = projects
        .iter()
        .filter(|project| project.product == "breg")
        .collect();
    let mut outcome = ActionContracts::default();
    let mut errors = Vec::new();
    let mut exports = BTreeMap::new();
    for workflow in projects
        .iter()
        .filter(|project| project.product == "coordinator" && !registers.is_empty())
        .filter(|project| may_pin_actions(project.root))
    {
        let explanation = match workflow_explanation(&run, workflow.root) {
            Ok(explanation) => explanation,
            Err(failure) => {
                outcome
                    .warnings
                    .push(tool_not_compared(workflow, "coordinatorctl", failure)?);
                continue;
            }
        };
        let version = explanation.version.clone();
        let pinned = explanation.pinned_actions(workflow);
        if pinned.is_empty() {
            continue;
        }
        for register in &registers {
            if !exports.contains_key(register.name) {
                let export = match generated_actions(&run, register.root) {
                    Ok((owner, actions)) if owner == version => Some(actions),
                    // Versions can calculate the revision of one Action differently.
                    Ok((owner, _)) => {
                        outcome.warnings.push(not_compared(
                            register,
                            &format!("bregctl has version {owner} and coordinatorctl has version {version}"),
                            "Use both tools from the same rstack version, then run the check again.".to_owned(),
                        ));
                        None
                    }
                    Err(failure) => {
                        outcome
                            .warnings
                            .push(tool_not_compared(register, "bregctl", failure)?);
                        None
                    }
                };
                exports.insert(register.name, export);
            }
        }
        for action in pinned {
            let declaring: Vec<_> = registers
                .iter()
                .filter_map(|register| {
                    let generated = exports[register.name].as_ref()?.get(&action.version.id)?;
                    Some((*register, generated))
                })
                .collect();
            if let Some((register, _)) = declaring
                .iter()
                .find(|(_, generated)| **generated == action.version)
            {
                outcome.compared.push(ComparedAction {
                    action: action.version.id,
                    contract: action.contract,
                    breg_project: register.name.to_owned(),
                });
            } else if exports.values().any(Option::is_none) {
                // The project without an export may declare this Action. Its
                // own warning already says that it was not compared. A
                // difference with another project is named, but proves nothing.
                if !declaring.is_empty() {
                    outcome.warnings.push(action.at(Diagnostic::warning(
                        ACTION_CONTRACTS_NOT_COMPARED,
                        &action.pointer,
                        format!(
                            "The contract of Action {} in {} differs from the contract that BReg project {} generates. Another BReg project of this service could not be compared, and may own the Action.",
                            action.version.id,
                            action.contract,
                            project_names(&declaring)
                        ),
                        "Resolve the warning of the other project, then run the check again.",
                    )));
                }
            } else if declaring.is_empty() {
                outcome.warnings.push(action.at(Diagnostic::warning(
                    ACTION_CONTRACTS_NOT_COMPARED,
                    &action.pointer,
                    format!(
                        "Action {} was not compared, because no BReg project of this service declares it.",
                        action.version.id
                    ),
                    "If a BReg project of this service owns the Action, correct the Action ID. Otherwise compare the contract with the export of the project that owns it.",
                )));
            } else {
                errors.push(action.outdated(&declaring));
            }
        }
    }
    if errors.is_empty() {
        return Ok(outcome);
    }
    errors.append(&mut outcome.warnings);
    Err(Report::new(errors))
}

/// Whether a workflow project can hold an Action contract: its own BReg
/// contract import or an installed pack. A file that cannot be read is left to
/// the owning tool, which refuses it.
fn may_pin_actions(project: &Path) -> bool {
    if project.join("packs").is_dir() {
        return true;
    }
    let file = project.join("workflow.yaml");
    let Some(bytes) = read(&file, MAXIMUM_DOCUMENT_BYTES as u64) else {
        return true;
    };
    match Reader::new(file.display().to_string()).scan(&bytes) {
        Ok(Some(root)) => root
            .pointer("/contracts")
            .map(|contracts| contracts.to_json_value())
            .and_then(|contracts| contracts.as_object().cloned())
            .is_some_and(|contracts| contracts.values().any(|entry| entry["type"] == "breg")),
        Ok(None) => false,
        Err(_) => true,
    }
}

fn workflow_explanation(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    project: &Path,
) -> Result<WorkflowExplanation, ReviewToolFailure> {
    let report = owner_report(
        run,
        "coordinator",
        &["explain".as_ref(), project.as_os_str()],
    )?;
    serde_json::from_value(report).map_err(|_| ReviewToolFailure::Failed)
}

/// The version of the tool, and the contract of every Action by its ID.
fn generated_actions(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    project: &Path,
) -> Result<(String, BTreeMap<String, ActionVersion>), ReviewToolFailure> {
    let (report, root, _scratch) = breg_generate(run, "actions", project)?;
    let version = report["version"]
        .as_str()
        .ok_or(ReviewToolFailure::Failed)?
        .to_owned();
    let bytes = read_generated(&root, ACTION_CONTRACTS, ACTION_CONTRACTS_LIMIT)?;
    let export: ActionExport =
        serde_json::from_slice(&bytes).map_err(|_| ReviewToolFailure::Failed)?;
    if export.kind != "BRegActionContracts" {
        return Err(ReviewToolFailure::Failed);
    }
    let actions = export
        .actions
        .into_iter()
        .map(|action| (action.id.clone(), action))
        .collect();
    Ok((version, actions))
}

fn tool_not_compared(
    project: &NamedProject<'_>,
    tool: &str,
    failure: ReviewToolFailure,
) -> Result<Diagnostic, Report> {
    let name = project.name;
    let (reason, action) = match failure {
        ReviewToolFailure::Interrupted => {
            return Err(Report::new(vec![Diagnostic::error(
                TOOL_INTERRUPTED,
                "",
                "The comparison of Action contracts was interrupted.",
                "Run the command again when ready to complete the comparison.",
            )]))
        }
        ReviewToolFailure::Unavailable => (
            format!("{tool} is not available"),
            format!("Install the {tool} of this version or select its local executable override."),
        ),
        ReviewToolFailure::Refused => (
            format!("{tool} refused project {name}"),
            format!("Run {tool} check on the project and resolve its diagnostics."),
        ),
        ReviewToolFailure::Failed => (
            format!("{tool} did not complete with a compatible report for project {name}"),
            format!("Check that {tool} and rstack are from the same build, then run {tool} check on the project."),
        ),
    };
    Ok(not_compared(project, &reason, action))
}

fn not_compared(project: &NamedProject<'_>, reason: &str, action: String) -> Diagnostic {
    let manifest = if project.product == "breg" {
        "registry.yaml"
    } else {
        "workflow.yaml"
    };
    let mut warning = Diagnostic::warning(
        ACTION_CONTRACTS_NOT_COMPARED,
        "",
        format!("The Action contracts of the workflow were not all compared with the BReg projects of this service, because {reason}."),
        action,
    );
    warning.source = Some(Source {
        file: project.root.join(manifest).display().to_string(),
        line: None,
        column: None,
    });
    warning
}

fn project_names(declaring: &[(&NamedProject<'_>, &ActionVersion)]) -> String {
    declaring
        .iter()
        .map(|(register, _)| register.name)
        .collect::<Vec<_>>()
        .join(" or ")
}

/// One word of a command that a person copies into a shell.
fn shell_word(value: &str) -> String {
    let literal = !value.is_empty()
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || ['_', '.', '/', ':', '-'].contains(&character)
        });
    if literal {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// What Coordinator holds a pinned Action to at every call.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Deserialize)]
struct ActionVersion {
    #[serde(alias = "actionId")]
    id: String,
    #[serde(alias = "actionRevision")]
    revision: String,
    mode: String,
}

#[derive(Deserialize)]
struct ActionExport {
    kind: String,
    actions: Vec<ActionVersion>,
}

#[derive(Deserialize)]
struct WorkflowExplanation {
    version: String,
    operations: BTreeMap<String, WorkflowOperation>,
    references: BTreeMap<String, WorkflowReference>,
}

#[derive(Deserialize)]
struct WorkflowOperation {
    #[serde(default)]
    action: Option<ActionVersion>,
}

#[derive(Deserialize)]
struct WorkflowReference {
    target: String,
    source: Source,
}

impl WorkflowExplanation {
    /// Every pinned Action once per contract file, at its first operation.
    fn pinned_actions(self, workflow: &NamedProject<'_>) -> Vec<PinnedAction> {
        let mut seen = BTreeSet::new();
        let mut pinned = Vec::new();
        for (operation, action) in self.operations {
            let Some(version) = action.action else {
                continue;
            };
            let pointer = format!("/operations/{operation}/action/contract");
            let selected = self.references.get(&pointer);
            let asset = selected
                .and_then(|entry| self.references.get(&format!("{}/source", entry.target)))
                .and_then(|entry| entry.target.strip_prefix("asset:"));
            // Only an installed pack selects an Action without such a reference.
            let contract = workflow.root.join(asset.unwrap_or("packs"));
            let contract = contract.display().to_string();
            if !seen.insert((version.clone(), contract.clone())) {
                continue;
            }
            let position = selected.map(|entry| &entry.source);
            pinned.push(PinnedAction {
                version,
                contract,
                packed: asset.is_none(),
                source: Source {
                    file: workflow.root.join("workflow.yaml").display().to_string(),
                    line: position.and_then(|source| source.line),
                    column: position.and_then(|source| source.column),
                },
                pointer,
            });
        }
        pinned
    }
}

struct PinnedAction {
    version: ActionVersion,
    contract: String,
    packed: bool,
    pointer: String,
    source: Source,
}

impl PinnedAction {
    fn at(&self, mut diagnostic: Diagnostic) -> Diagnostic {
        diagnostic.source = Some(self.source.clone());
        diagnostic
    }

    fn outdated(&self, declaring: &[(&NamedProject<'_>, &ActionVersion)]) -> Diagnostic {
        let owners = project_names(declaring);
        let commands = declaring
            .iter()
            .map(|(register, _)| {
                format!(
                    "bregctl generate actions {} --output NEW_DIRECTORY",
                    shell_word(&register.root.display().to_string())
                )
            })
            .collect::<Vec<_>>()
            .join(" or ");
        let next = if self.packed {
            "Then install the pack release that pins this contract."
        } else {
            "Then copy NEW_DIRECTORY/generated/action-contracts.json over the file and run the workflow tests again."
        };
        self.at(Diagnostic::error(
            ACTION_CONTRACT_OUTDATED,
            &self.pointer,
            format!(
                "The contract of Action {} in {} differs from the contract that BReg project {owners} generates. Coordinator would refuse every call of this Action.",
                self.version.id, self.contract
            ),
            format!("Run {commands} to write the current contract. {next}"),
        ))
    }
}

fn casework_explanation(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    product: &Product,
) -> Result<CaseworkExplanation, ReviewToolFailure> {
    let report = owner_report(
        run,
        product.product,
        &["explain".as_ref(), product.project.as_os_str()],
    )?;
    serde_json::from_value(report).map_err(|_| ReviewToolFailure::Failed)
}

fn casework_pair<'a>(
    explanation: &'a CaseworkExplanation,
    source: &ExternalId,
    policy_id: &LocalId,
    selection: &PolicySelection,
) -> Option<(
    &'a CaseworkPolicy,
    &'a ContextProvider,
    &'a ReviewContextContract,
    &'a [Producer],
)> {
    let policy = exactly_one(
        explanation
            .review_policies
            .iter()
            .filter(|policy| &policy.binding.id == policy_id && policy.purpose == "approval"),
    )?;
    let strict_policy_producers: &[_] = match (&selection.version, &selection.digest) {
        (None, None) => &[],
        (Some(version), Some(digest))
            if version == &policy.binding.version && digest == &policy.binding.digest =>
        {
            policy.dependencies.trusted_producers.as_slice()
        }
        _ => return None,
    };
    let Context::CurrentSource { provider, contract } = &policy.context else {
        return None;
    };
    let provider = exactly_one(
        explanation
            .context_providers
            .iter()
            .filter(|entry| &entry.id == provider && &entry.source_namespace == source),
    )?;
    Some((policy, provider, contract, strict_policy_producers))
}

fn exactly_one<T>(mut matches: impl Iterator<Item = T>) -> Option<T> {
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

fn owner_report(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    product: &str,
    args: &[&OsStr],
) -> Result<Value, ReviewToolFailure> {
    let (api, kind) = match product {
        "breg" => (BREG_CTL_REPORT, "BRegCtlReport"),
        "casework" => (CASEWORK_CTL_REPORT, "CaseworkReport"),
        "coordinator" => (COORDINATOR_CTL_REPORT, "CoordinatorCtlReport"),
        _ => return Err(ReviewToolFailure::Failed),
    };
    let command = args
        .first()
        .and_then(|arg| arg.to_str())
        .ok_or(ReviewToolFailure::Failed)?;
    let ReviewToolOutput { exit, report } = run(product, args)?;
    if report["apiVersion"] != api
        || report["kind"] != kind
        || report["command"] != command
        || report["version"]
            .as_str()
            .is_none_or(|version| version.trim().is_empty())
    {
        return Err(ReviewToolFailure::Failed);
    }
    match (exit, report["status"].as_str(), report["ok"].as_bool()) {
        (Some(0), Some("complete"), Some(true)) => Ok(report),
        (Some(1), Some("domain-refusal"), Some(false))
            if valid_domain_refusal(&report, product == "breg") =>
        {
            Err(ReviewToolFailure::Refused)
        }
        _ => Err(ReviewToolFailure::Failed),
    }
}

fn valid_domain_refusal(report: &Value, breg: bool) -> bool {
    let Some(diagnostics) = report["diagnostics"].as_array() else {
        return false;
    };
    diagnostics.iter().any(|entry| entry["severity"] == "error")
        && diagnostics
            .iter()
            .all(|entry| valid_owner_diagnostic(entry, breg))
}

fn valid_owner_diagnostic(diagnostic: &Value, breg: bool) -> bool {
    let severity = diagnostic["severity"].as_str();
    // Classification uses only the common diagnostic members and never
    // forwards the owner's message, source location or additional fields.
    (matches!(severity, Some("error" | "warning")) || (breg && severity == Some("finding")))
        && ["code", "path", "message", "suggestedAction"]
            .into_iter()
            .all(|key| diagnostic[key].is_string())
}

fn read(path: &Path, limit: u64) -> Option<Vec<u8>> {
    if !path.is_file() {
        return None;
    }
    read_bounded(File::open(path).ok()?, limit)
}

fn read_bounded(file: File, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

fn inspection_error(service: &Document, product: &Product, failure: ReviewToolFailure) -> Report {
    let (code, message, action) = match failure {
        ReviewToolFailure::Unavailable => (
            TOOL_UNAVAILABLE,
            "The owning authoring tool is unavailable for review inspection.",
            "Install matching bregctl and caseworkctl tools or select their local executable overrides.",
        ),
        ReviewToolFailure::Refused => (
            "rstack.service.review-project-refused",
            "The owning authoring tool refused the project during review inspection.",
            "Run the owning tool's check on the referenced project and resolve its diagnostics.",
        ),
        ReviewToolFailure::Failed => (
            TOOL_FAILED,
            "The owning authoring tool did not complete with compatible review metadata.",
            "Check that bregctl and caseworkctl are from the same build, then run the owning tool's check on the referenced project.",
        ),
        ReviewToolFailure::Interrupted => (
            TOOL_INTERRUPTED,
            "Review inspection was interrupted.",
            "Run the command again when ready to complete review inspection.",
        ),
    };
    problem(service, code, product.source_pointer(), message, action)
}

fn problem(service: &Document, code: &str, path: &str, message: &str, next: &str) -> Report {
    service.report_with([service.diagnostic_at_value(Severity::Error, code, path, message, next)])
}

#[derive(Deserialize)]
struct BregExplanationReport {
    version: String,
    revision: Digest,
    explanation: BregExplanation,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BregExplanation {
    actions: Vec<Action>,
    review_authorities: Vec<Authority>,
}

#[derive(Deserialize)]
struct Action {
    id: LocalId,
    execution: Execution,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
enum Execution {
    Proposal { proposal: Proposal },
    Immediate,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Proposal {
    review: Review,
    review_context: Option<BregReviewContext>,
    permissions: Vec<ProposalPermission>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProposalPermission {
    actor_kind: Option<ActorKind>,
    operations: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ActorKind {
    Human,
    Agent,
    Service,
}

#[derive(Deserialize)]
struct BregReviewContext {
    id: LocalId,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum Review {
    Required {
        authority: LocalId,
        source: ExternalId,
        policy: PolicySelection,
    },
    None,
}

#[derive(Deserialize)]
struct Authority {
    id: LocalId,
    protocol: String,
}

#[derive(Deserialize)]
struct PolicySelection {
    #[serde(deserialize_with = "review_policy_id")]
    id: ExternalId,
    #[serde(default, deserialize_with = "deserialize_present_pin")]
    version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present_pin")]
    digest: Option<Digest>,
}

fn deserialize_present_pin<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn review_policy_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ExternalId, D::Error> {
    let id = ExternalId::deserialize(deserializer)?;
    // The BReg PolicySelectionSource applies the Review protocol's UTF-8 byte limit.
    if id.trim().is_empty() || id.len() > 128 {
        return Err(serde::de::Error::custom(
            "expected a nonblank review policy ID of at most 128 UTF-8 bytes",
        ));
    }
    Ok(id)
}

#[derive(Deserialize)]
struct BregContract {
    id: ExternalId,
    revision: Digest,
    digest: Digest,
    path: String,
}

impl BregContract {
    fn matches(&self, contract: &ReviewContextContract) -> bool {
        self.id == contract.id
            && self.revision == contract.revision
            && self.digest == contract.schema_digest
    }
}

struct GeneratedContracts {
    contracts: BTreeMap<LocalId, BregContract>,
    root: OwnedFd,
    _scratch: tempfile::TempDir,
}

impl GeneratedContracts {
    fn verified_contract(
        &self,
        action: &LocalId,
        source: &ExternalId,
        context_id: &LocalId,
    ) -> Result<Option<&BregContract>, ReviewToolFailure> {
        let Some(contract) = self.contracts.get(action) else {
            return Ok(None);
        };
        let bytes = read_generated(&self.root, &contract.path, PAIR_INPUT_LIMIT)?;
        if sha256_uri(&bytes) != contract.digest.as_str() {
            return Err(ReviewToolFailure::Failed);
        }
        let mut schema = parse_json_strict(&bytes).map_err(|_| ReviewToolFailure::Failed)?;
        let context = &schema["x-registry-review-context"];
        if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema"
            || schema["$id"] != contract.id.as_str()
            || context["actionId"] != action.as_str()
            || context["sourceNamespace"] != source.as_str()
            || context["contextId"] != context_id.as_str()
        {
            return Err(ReviewToolFailure::Failed);
        }
        let revision = schema
            .as_object_mut()
            .and_then(|object| object.remove(SCHEMA_REVISION));
        if revision.as_ref().and_then(Value::as_str) != Some(contract.revision.as_str()) {
            return Err(ReviewToolFailure::Failed);
        }
        // Native pairing derives the meaning revision from the schema without
        // its revision member. The digest above covers the exact file bytes.
        let canonical = canonicalize_json(&schema).map_err(|_| ReviewToolFailure::Failed)?;
        if sha256_uri(&canonical) != contract.revision.as_str() {
            return Err(ReviewToolFailure::Failed);
        }
        Ok(Some(contract))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CaseworkExplanation {
    version: String,
    review_policies: Vec<CaseworkPolicy>,
    context_providers: Vec<ContextProvider>,
    trusted_producers: Vec<Producer>,
}

#[derive(Deserialize)]
struct CaseworkPolicy {
    binding: PolicyBinding,
    purpose: String,
    context: Context,
    dependencies: PolicyDependencies,
    stages: Vec<CaseworkStage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CaseworkStage {
    exclude_initiator: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyDependencies {
    trusted_producers: Vec<Producer>,
}

#[derive(Deserialize)]
struct PolicyBinding {
    id: LocalId,
    version: String,
    digest: Digest,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
enum Context {
    CurrentSource {
        provider: LocalId,
        contract: ReviewContextContract,
    },
    Submitted,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContextProvider {
    id: LocalId,
    source_namespace: ExternalId,
    deployment_ref: ExternalId,
    capabilities: Vec<String>,
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Producer {
    id: LocalId,
    issuer: Url,
    source_namespaces: Vec<ExternalId>,
    review_policies: Vec<LocalId>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// The Actions a BReg project generates, or how its tool failed.
    type Generated = Result<Value, fn() -> ReviewToolFailure>;

    /// A service with one workflow that pins Action `approve` and the BReg
    /// projects that declare it, with the owning tools' reports in memory.
    struct ContractService {
        root: tempfile::TempDir,
        registers: Vec<(&'static str, Generated)>,
        bregctl_version: &'static str,
        calls: RefCell<Vec<String>>,
    }

    impl ContractService {
        fn new(registers: Vec<(&'static str, Generated)>) -> Self {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir(root.path().join("flow")).unwrap();
            fs::write(
                root.path().join("flow/workflow.yaml"),
                "contracts:\n  permits: {type: breg, source: generated/permits.json}\n",
            )
            .unwrap();
            Self {
                root,
                registers,
                bregctl_version: "1",
                calls: RefCell::default(),
            }
        }

        fn check(&self) -> Result<ActionContracts, Report> {
            let roots: Vec<_> = std::iter::once(("flow", "coordinator"))
                .chain(self.registers.iter().map(|(name, _)| (*name, "breg")))
                .map(|(name, product)| (name, product, self.root.path().join(name)))
                .collect();
            let projects: Vec<_> = roots
                .iter()
                .map(|(name, product, root)| NamedProject {
                    name,
                    product,
                    root,
                })
                .collect();
            check_action_contracts(&projects, |product, args| self.run(product, args))
        }

        fn run(
            &self,
            product: &str,
            args: &[&OsStr],
        ) -> Result<ReviewToolOutput, ReviewToolFailure> {
            self.calls.borrow_mut().push(product.to_owned());
            let report = |api: &str, kind: &str, command: &str| {
                json!({"apiVersion": api, "kind": kind, "version": "1", "command": command,
                       "status": "complete", "ok": true})
            };
            let report = if product == "coordinator" {
                assert_eq!(args[0], "explain");
                let mut report = report(COORDINATOR_CTL_REPORT, "CoordinatorCtlReport", "explain");
                report["operations"] = json!({
                    "approve-permit": {"action": {
                        "actionId": "approve", "actionRevision": "sha256:current", "mode": "immediate"
                    }},
                    "read-permit": {"record": {}},
                });
                report["references"] = json!({
                    "/operations/approve-permit/action/contract": {
                        "target": "/contracts/permits",
                        "source": {"file": "workflow.yaml", "line": 53, "column": 17}
                    },
                    "/contracts/permits/source": {
                        "target": "asset:generated/permits.json",
                        "source": {"file": "workflow.yaml", "line": 9, "column": 13}
                    },
                });
                report
            } else {
                assert_eq!(args[..2], ["generate", "actions"]);
                let (_, actions) = self
                    .registers
                    .iter()
                    .find(|(name, _)| self.root.path().join(name) == args[2])
                    .unwrap();
                let actions = actions.as_ref().map_err(|failure| failure())?;
                let output = Path::new(args[4]).join("generated");
                fs::create_dir_all(&output).unwrap();
                fs::write(
                    output.join("action-contracts.json"),
                    json!({"kind": "BRegActionContracts", "actions": actions}).to_string(),
                )
                .unwrap();
                let mut report = report(BREG_CTL_REPORT, "BRegCtlReport", "generate");
                report["version"] = json!(self.bregctl_version);
                report
            };
            Ok(ReviewToolOutput {
                exit: Some(0),
                report,
            })
        }
    }

    fn generated(id: &str, revision: &str, mode: &str) -> Value {
        json!([{"id": id, "revision": revision, "mode": mode, "input": {}}])
    }

    #[test]
    fn an_action_contract_equal_to_the_generated_one_is_reported_with_its_project() {
        // Two projects declare the Action ID, and one equal project is enough.
        let service = ContractService::new(vec![
            (
                "archive",
                Ok(generated("approve", "sha256:other", "immediate")),
            ),
            (
                "permits",
                Ok(generated("approve", "sha256:current", "immediate")),
            ),
        ]);
        let checked = service.check().unwrap();
        assert!(checked.warnings.is_empty(), "{:?}", checked.warnings);
        assert_eq!(
            checked.compared,
            [ComparedAction {
                action: "approve".to_owned(),
                contract: service
                    .root
                    .path()
                    .join("flow/generated/permits.json")
                    .display()
                    .to_string(),
                breg_project: "permits".to_owned(),
            }]
        );
    }

    #[test]
    fn an_outdated_action_contract_names_the_action_the_file_and_the_command() {
        for generated in [
            generated("approve", "sha256:changed", "immediate"),
            generated("approve", "sha256:current", "proposal"),
        ] {
            let service = ContractService::new(vec![("permits", Ok(generated))]);
            let report = service.check().unwrap_err();
            let [diagnostic] = report.diagnostics() else {
                panic!("one error expected: {report:?}");
            };
            assert_eq!(diagnostic.severity, Severity::Error);
            assert_eq!(diagnostic.code, "rstack.service.action-contract-outdated");
            assert_eq!(
                diagnostic.path,
                "/operations/approve-permit/action/contract"
            );
            let source = diagnostic.source.as_ref().unwrap();
            assert!(source.file.ends_with("flow/workflow.yaml"), "{source:?}");
            assert_eq!((source.line, source.column), (Some(53), Some(17)));
            assert!(
                diagnostic.message.contains("Action approve in ")
                    && diagnostic.message.contains("flow/generated/permits.json")
                    && diagnostic.message.contains("BReg project permits"),
                "{}",
                diagnostic.message
            );
            let command = format!(
                "bregctl generate actions {} --output NEW_DIRECTORY",
                service.root.path().join("permits").display()
            );
            assert!(
                diagnostic.suggested_action.contains(&command),
                "{}",
                diagnostic.suggested_action
            );
        }
    }

    #[test]
    fn action_contracts_that_cannot_be_compared_are_warnings() {
        let current = || Ok(generated("approve", "sha256:current", "immediate"));
        let other = || Ok(generated("close", "sha256:close", "immediate"));
        for (registers, reason, compared) in [
            (
                vec![("permits", other())],
                "no BReg project of this service declares it",
                0,
            ),
            (
                vec![(
                    "permits",
                    Err((|| ReviewToolFailure::Unavailable) as fn() -> _),
                )],
                "bregctl is not available",
                0,
            ),
            (
                vec![
                    ("permits", current()),
                    ("broken", Err((|| ReviewToolFailure::Refused) as fn() -> _)),
                ],
                "bregctl refused project broken",
                1,
            ),
        ] {
            let checked = ContractService::new(registers).check().unwrap();
            let [warning] = checked.warnings.as_slice() else {
                panic!("{reason}: one warning expected: {:?}", checked.warnings);
            };
            assert_eq!(warning.severity, Severity::Warning);
            assert_eq!(warning.code, "rstack.service.action-contracts-not-compared");
            assert!(warning.message.contains(reason), "{}", warning.message);
            assert!(warning.source.is_some());
            assert_eq!(checked.compared.len(), compared, "{reason}");
        }
    }

    #[test]
    fn a_difference_beside_a_failed_project_is_a_warning_that_names_the_action() {
        // The project that failed may be the one that owns the Action.
        let checked = ContractService::new(vec![
            (
                "permits",
                Ok(generated("approve", "sha256:changed", "immediate")),
            ),
            ("broken", Err((|| ReviewToolFailure::Failed) as fn() -> _)),
        ])
        .check()
        .unwrap();
        assert!(checked.compared.is_empty());
        let [failed, differs] = checked.warnings.as_slice() else {
            panic!("two warnings expected: {:?}", checked.warnings);
        };
        assert!(
            failed
                .message
                .contains("compatible report for project broken"),
            "{}",
            failed.message
        );
        for warning in [failed, differs] {
            assert_eq!(warning.severity, Severity::Warning);
            assert_eq!(warning.code, "rstack.service.action-contracts-not-compared");
            assert!(warning.source.is_some());
        }
        for named in [
            "Action approve in ",
            "flow/generated/permits.json",
            "BReg project permits",
        ] {
            assert!(differs.message.contains(named), "{}", differs.message);
        }
    }

    #[test]
    fn tools_of_two_versions_compare_no_action_contract() {
        for revision in ["sha256:current", "sha256:changed"] {
            let mut service = ContractService::new(vec![(
                "permits",
                Ok(generated("approve", revision, "immediate")),
            )]);
            service.bregctl_version = "2";
            let checked = service.check().unwrap();
            assert!(checked.compared.is_empty(), "{revision}");
            let [warning] = checked.warnings.as_slice() else {
                panic!("{revision}: one warning expected: {:?}", checked.warnings);
            };
            assert_eq!(warning.severity, Severity::Warning);
            assert_eq!(warning.code, "rstack.service.action-contracts-not-compared");
            for named in ["bregctl has version 2", "coordinatorctl has version 1"] {
                assert!(warning.message.contains(named), "{}", warning.message);
            }
        }
    }

    #[test]
    fn the_command_quotes_a_project_path_for_the_shell() {
        let service = ContractService::new(vec![(
            "permit register",
            Ok(generated("approve", "sha256:changed", "immediate")),
        )]);
        let report = service.check().unwrap_err();
        let command = format!(
            "bregctl generate actions '{}' --output NEW_DIRECTORY",
            service.root.path().join("permit register").display()
        );
        let action = &report.diagnostics()[0].suggested_action;
        assert!(action.contains(&command), "{action}");
        assert_eq!(shell_word("it's"), r"'it'\''s'");
    }

    #[test]
    fn an_interrupted_comparison_is_an_operational_failure() {
        let service = ContractService::new(vec![(
            "permits",
            Err((|| ReviewToolFailure::Interrupted) as fn() -> _),
        )]);
        let report = service.check().unwrap_err();
        assert!(review_tool_failure(&report).is_some(), "{report:?}");
    }

    #[test]
    fn a_service_without_both_sides_runs_no_owning_tool() {
        let alone = ContractService::new(Vec::new());
        assert!(alone.check().unwrap().compared.is_empty());
        assert!(alone.calls.borrow().is_empty());

        let no_action = ContractService::new(vec![(
            "permits",
            Ok(generated("approve", "sha256:current", "immediate")),
        )]);
        fs::write(
            no_action.root.path().join("flow/workflow.yaml"),
            "contracts:\n  letters: {type: messaging, source: generated/letters.json}\n",
        )
        .unwrap();
        let checked = no_action.check().unwrap();
        assert!(checked.compared.is_empty() && checked.warnings.is_empty());
        assert!(no_action.calls.borrow().is_empty());
    }

    #[test]
    fn interrupted_inspection_is_an_operational_failure() {
        let report = Report::new(vec![Diagnostic::error(
            "rstack.service.review-interrupted",
            "/products/breg/projects/workshops/path",
            "Review inspection was interrupted.",
            "Run the command again when ready to complete review inspection.",
        )]);
        assert_eq!(
            review_tool_failure(&report).map(|finding| finding.code.as_str()),
            Some("rstack.service.review-interrupted")
        );
    }

    #[test]
    fn interrupted_review_does_not_launch_owner() {
        let scratch = tempfile::tempdir().unwrap();
        let missing = scratch.path().join("owner");
        assert!(matches!(
            run_review_tool(&missing, &[], &AtomicBool::new(true)),
            Err(ReviewToolFailure::Interrupted)
        ));
    }

    #[test]
    fn interrupted_review_reaps_running_owner() {
        let scratch = tempfile::tempdir().unwrap();
        let tool = scratch.path().join("owner");
        let ready = scratch.path().join("ready");
        fs::write(
            &tool,
            "#!/usr/bin/env bash\nset -euo pipefail\nprintf '%s\\n' \"$$\" > \"$3\"\nexec sleep 30\n",
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
        let terminate = AtomicBool::new(false);

        thread::scope(|scope| {
            let owner = scope.spawn(|| run_review_tool(&tool, &[ready.as_os_str()], &terminate));
            let deadline = Instant::now() + Duration::from_secs(5);
            let pid = loop {
                if let Some(pid) = fs::read_to_string(&ready).ok().and_then(|value| {
                    value
                        .strip_suffix('\n')
                        .and_then(|value| value.parse().ok())
                        .and_then(Pid::from_raw)
                }) {
                    break Some(pid);
                }
                if Instant::now() >= deadline {
                    break None;
                }
                thread::sleep(TOOL_POLL);
            };
            terminate.store(true, Ordering::Relaxed);
            assert!(matches!(
                owner.join().unwrap(),
                Err(ReviewToolFailure::Interrupted)
            ));
            assert_eq!(
                rustix::process::getpgid(Some(pid.expect("owner started"))),
                Err(rustix::io::Errno::SRCH)
            );
        });
    }

    #[test]
    fn timeout_reaps_the_owner_and_closes_its_descendants_pipes() {
        let scratch = tempfile::tempdir().unwrap();
        let tool = scratch.path().join("owner");
        let retained_pipe = scratch.path().join("retained-pipe");
        assert!(Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&retained_pipe)
            .status()
            .unwrap()
            .success());
        fs::write(
            &tool,
            r#"#!/usr/bin/env bash
set -euo pipefail
exec 3>"$3"
sleep 5 &
printf '%s\n' "$$" >&3
if [ "$4" = wait ]; then
    wait
fi
"#,
        )
        .unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();

        for action in ["wait", "exit"] {
            let mut pipe = File::from(
                rustix::fs::open(
                    &retained_pipe,
                    OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .unwrap(),
            );
            let started = Instant::now();
            let timeout = Duration::from_secs(1);
            let result = run_review_tool_with_timeout(
                &tool,
                &[retained_pipe.as_os_str(), action.as_ref()],
                timeout,
                &AtomicBool::new(false),
            );
            assert!(matches!(result, Err(ReviewToolFailure::Failed)));
            assert!((timeout..Duration::from_secs(4)).contains(&started.elapsed()));

            let mut pid_text = Vec::new();
            let settling = Instant::now() + Duration::from_secs(1);
            loop {
                match pipe.read_to_end(&mut pid_text) {
                    Ok(_) => break,
                    Err(error)
                        if error.kind() == ErrorKind::WouldBlock && Instant::now() < settling =>
                    {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("a descendant still owns the test pipe: {error}"),
                }
            }
            let pid_text = std::str::from_utf8(&pid_text).unwrap();
            let pid = Pid::from_raw(pid_text.trim().parse().unwrap()).unwrap();
            assert_eq!(
                rustix::process::getpgid(Some(pid)),
                Err(rustix::io::Errno::SRCH)
            );
        }
    }
}
