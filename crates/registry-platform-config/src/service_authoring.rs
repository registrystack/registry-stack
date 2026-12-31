// SPDX-License-Identifier: Apache-2.0
//! Resolve a native review pair from the products' offline compiler reports.

use crate::package::{check_path, file_destination_available, PackageLimits};
use crate::service_compiler::{Product, ReviewContextContract, ReviewWiring};
use crate::service_projects::{PROJECT_CHECK_FAILED, PROJECT_CHECK_INTERRUPTED};
use crate::sha256_uri;
use registry_platform_canonical_json::{
    canonicalize_json, parse_json_preserving_integers, parse_json_strict,
};
use registry_platform_yaml::{
    Diagnostic, Digest, Document, ExternalId, LocalId, Reader, Report, Severity, Url,
    MAXIMUM_DOCUMENT_BYTES,
};
use rustix::{
    fs::{fcntl_getfl, fcntl_setfl, openat, Mode, OFlags},
    process::{kill_process_group, waitid, Pid, Signal, WaitId, WaitIdOptions},
};
use serde::{Deserialize, Deserializer};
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
const REVIEW_PROTOCOL: &str = "id.registrystack.org/protocols/review/v1";
const REVIEW_INDEX: &str = "generated/review-context-schemas/index.json";
const SCHEMA_REVISION: &str = "x-registry-definition-revision";
const PAIR_INPUT_LIMIT: u64 = 1024 * 1024;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewToolFailure {
    /// The tool is not installed.
    Unavailable,
    /// The environment variable that selects the tool names no file.
    OverrideNotFound,
    Refused,
    Failed,
    TimedOut,
    Interrupted,
}

impl ReviewToolFailure {
    /// Why no tool was found, when `variable` can select one.
    pub fn not_found(variable: &str) -> Self {
        if std::env::var_os(variable).is_some() {
            Self::OverrideNotFound
        } else {
            Self::Unavailable
        }
    }
}

#[derive(Clone)]
pub struct ReviewToolOutput {
    exit: Option<i32>,
    report: Value,
}

#[cfg(test)]
impl ReviewToolOutput {
    pub(crate) fn new(exit: Option<i32>, report: Value) -> Self {
        Self { exit, report }
    }
}

pub fn review_tool_failure(report: &Report) -> Option<&Diagnostic> {
    report.diagnostics().iter().find(|item| {
        matches!(
            item.code.as_str(),
            TOOL_UNAVAILABLE
                | TOOL_FAILED
                | TOOL_INTERRUPTED
                | PROJECT_CHECK_FAILED
                | PROJECT_CHECK_INTERRUPTED
        )
    })
}

/// Run a selected local authoring tool without collecting its stderr or
/// exposing its report. Tools are never selected by project content. The tool
/// writes JSON: arguments that name no `--format` get it before the command.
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
    let format: &[&str] = if args.iter().any(|arg| *arg == "--format") {
        &[]
    } else {
        &["--format", "json"]
    };
    let mut command = Command::new(tool);
    // Flow's service comparison only reads the project and service file.
    // Keep the launcher's deployment environment out of this check.
    if args.starts_with(&[OsStr::new("check"), OsStr::new("--service")]) {
        command.env_clear();
        for name in [
            "PATH",
            "HOME",
            "TMPDIR",
            "LANG",
            "LC_ALL",
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "DYLD_FALLBACK_LIBRARY_PATH",
        ] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
    }
    let mut child = command
        .args(format)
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
    let bytes = captured.map_err(|error| match error.kind() {
        ErrorKind::TimedOut => ReviewToolFailure::TimedOut,
        _ => ReviewToolFailure::Failed,
    })?;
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
/// authored BReg review authority. Resolve only selections of policies the
/// service's Casework projects declare, and require exclusive use of the runtime
/// bindings the pair would occupy. The caller selects each executable.
pub fn inspect_review(
    service: &Document,
    products: &[Product],
    run: impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<Vec<ReviewWiring>, Report> {
    inspect_review_for(service, products, ReviewUse::Automatic, run)
}

/// A standalone plan can verify an already paired provider without
/// promising that the development runner can provision its credentials.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReviewUse {
    Standalone,
    Automatic,
}

pub fn inspect_review_for(
    service: &Document,
    products: &[Product],
    purpose: ReviewUse,
    run: impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<Vec<ReviewWiring>, Report> {
    let ReviewConnections { wirings, casework } = connect_reviews(service, products, purpose, &run)
        .map_err(|failure| match failure {
            Unconnected::Refused(report) => report,
            Unconnected::NotRead {
                product, failure, ..
            } => inspection_error(service, product, failure),
        })?;
    for (casework, cases) in &casework {
        let pairs = wirings
            .iter()
            .filter(|pair| pair.casework_project == casework.id)
            .collect::<Vec<_>>();
        if !pairs.is_empty() {
            inspect_local_pairs(service, &run, casework, cases, &pairs)?;
        }
    }
    Ok(wirings
        .into_iter()
        .filter(|pair| {
            !casework.iter().any(|(project, facts)| {
                project.id == pair.casework_project
                    && facts
                        .context_providers
                        .iter()
                        .any(|p| p.id == pair.context_provider && p.task_context())
            })
        })
        .collect())
}

/// Find a review connection that no deployment of these projects can use. The
/// limits of a local run are not part of it. A project that cannot be read is
/// a warning, because the owning tool already accepted it.
pub(crate) fn check_reviews(
    service: &Document,
    products: &[Product],
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<Vec<Diagnostic>, Report> {
    match connect_reviews(service, products, ReviewUse::Standalone, run) {
        Ok(_) => Ok(Vec::new()),
        Err(Unconnected::Refused(report)) => Ok(report.into_diagnostics()),
        Err(Unconnected::NotRead {
            product,
            command,
            failure,
        }) => policies_not_compared(service, product, command, failure).map(|found| vec![found]),
    }
}

/// Every review connection of a service, with what its Casework projects say.
struct ReviewConnections<'a> {
    wirings: Vec<ReviewWiring>,
    casework: Vec<(&'a Product, CaseworkExplanation)>,
}

/// Why the review connections of a service are not known.
enum Unconnected<'a> {
    Refused(Report),
    NotRead {
        product: &'a Product,
        command: &'static str,
        failure: ReviewToolFailure,
    },
}

impl From<Report> for Unconnected<'_> {
    fn from(report: Report) -> Self {
        Self::Refused(report)
    }
}

const EXPLAIN_ACTIONS: &str = "bregctl explain actions";
const EXPLAIN_CASEWORK: &str = "caseworkctl explain";
const GENERATE_SCHEMAS: &str = "bregctl generate schemas";

/// Connect each reviewed Action to the policy and context provider that the
/// service's Casework projects declare for it, and compare their exact pins.
fn connect_reviews<'a>(
    service: &Document,
    products: &'a [Product],
    purpose: ReviewUse,
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<ReviewConnections<'a>, Unconnected<'a>> {
    let not_read = |product, command, failure| Unconnected::NotRead {
        product,
        command,
        failure,
    };
    let offices = products
        .iter()
        .filter(|product| product.product == "casework")
        .collect::<Vec<_>>();
    if offices.is_empty() {
        return Ok(ReviewConnections {
            wirings: Vec::new(),
            casework: Vec::new(),
        });
    }
    let mut wirings = Vec::new();
    let mut casework_facts = Vec::new();
    for breg in products.iter().filter(|product| product.product == "breg") {
        if !has_review_authority(service, breg)? {
            continue;
        }
        let breg_facts = breg_explanation(run, breg)
            .map_err(|failure| not_read(breg, EXPLAIN_ACTIONS, failure))?;
        let facts = &breg_facts.explanation;
        let actions = required_reviews(facts).collect::<Vec<_>>();
        if actions.is_empty() {
            continue;
        }
        if casework_facts.is_empty() {
            for &office in &offices {
                let cases = casework_explanation(run, office)
                    .map_err(|failure| not_read(office, EXPLAIN_CASEWORK, failure))?;
                casework_facts.push((office, cases));
            }
        }
        // The Casework project and policy each Action's reviews go to. An
        // Action whose policy no project of the service declares has none.
        let mut selections = Vec::new();
        for &(action, _, source, selection, _) in &actions {
            let declaring = casework_facts
                .iter()
                .filter_map(|(office, cases)| {
                    let id = cases
                        .review_policies
                        .iter()
                        .map(|policy| &policy.binding.id)
                        .find(|id| id.as_str() == selection.id.as_str())?;
                    Some((*office, cases, id))
                })
                .collect::<Vec<_>>();
            let Some(&(first_declaring, ..)) = declaring.first() else {
                selections.push(None);
                continue;
            };
            let mut matching = declaring.iter().filter_map(|&(office, cases, policy_id)| {
                casework_pair(cases, source, policy_id, selection)
                    .map(|pair| (office, cases, policy_id, pair))
            });
            let selected = matching.next();
            if let (Some((first, ..)), Some((second, ..))) = (&selected, matching.next()) {
                return Err(problem(
                    service, "rstack.service.review-policy-ambiguous", breg.source_pointer(),
                    &format!(
                        "BReg Action {action} selects review policy {}, which Casework projects {} and {} both declare for its source namespace.",
                        selection.id, first.id, second.id,
                    ),
                    "Give the policy a different ID in one of the Casework projects, or pin the version and digest of the intended policy in the BReg Action.",
                )
                .into());
            }
            if selected.is_none() {
                let casework = first_declaring;
                return Err(problem(
                    service, "rstack.service.review-unresolved", casework.source_pointer(),
                    "The BReg review selection has no matching Casework approval policy and current-source provider for its source namespace.",
                    "Align the BReg Action's policy selection and source with the Casework policy and its context provider.",
                )
                .into());
            }
            selections.push(selected);
        }
        let mut contracts = None;
        for (&(action, authority, source, _, proposal), selected) in actions.iter().zip(&selections)
        {
            let Some((
                casework,
                cases,
                policy_id,
                (policy, provider, contract, strict_policy_producers),
            )) = selected
            else {
                continue;
            };
            // Native pairing requires the BReg tool build to match Casework's.
            if breg_facts.version != cases.version {
                return Err(not_read(breg, EXPLAIN_ACTIONS, ReviewToolFailure::Failed));
            }
            let task_context = provider.task_context();
            // An automatic pair would replace the provider's binding with
            // the run's single status reader. Never use it for task context.
            if task_context && purpose == ReviewUse::Automatic {
                return Err(problem(
                    service, "rstack.service.review-provider-capability", casework.source_pointer(),
                    "Automatic local review wiring supplies one status-reader identity and cannot configure task-grant-context.",
                    "Configure the task reader and task authority outside automatic wiring, or use a provider limited to human-display and service-status.",
                ).into());
            }
            if provider.capabilities.iter().any(|capability| {
                !matches!(
                    capability.as_str(),
                    "human-display" | "service-status" | "task-grant-context"
                )
            }) || provider.service_profiles.contains_key("task-grant-context") != task_context
                || (task_context
                    && (provider.description.is_none()
                        || !provider.has_task_readers(proposal, authority, policy)))
            {
                return Err(problem(
                    service, "rstack.service.review-provider-capability", casework.source_pointer(),
                    "The selected provider has an unsupported capability or lacks a verified task-context pair.",
                    "For task-grant-context, pair the provider and select distinct service profiles with get-review-status for the review authority and get-task-grant-context for this Action. Check that the task reader's readableContextFields cover every source field used by the policy's task subjects.",
                ).into());
            }
            // One runtime binding serves every Action of an authority, so all
            // of their policies must be in the project that binding addresses.
            let elsewhere = actions
                .iter()
                .zip(&selections)
                .find(|((_, other, ..), selected)| {
                    *other == authority
                        && selected
                            .as_ref()
                            .is_none_or(|(office, ..)| office.id != casework.id)
                });
            if let Some(((other, ..), _)) = elsewhere {
                return Err(problem(
                    service, "rstack.service.review-authority-shared", breg.source_pointer(),
                    &format!(
                        "BReg Actions {action} and {other} use the review authority {authority}. The policy of {action} is in Casework project {}, and the policy of {other} is not. One runtime binding would send both reviews to the same project.",
                        casework.id,
                    ),
                    "Give the other reviewed Actions a different review authority in the BReg project.",
                )
                .into());
            }
            let context_id = proposal.review_context.as_ref().map(|context| &context.id);
            if context_id.is_some() && contracts.is_none() {
                contracts = Some(
                    breg_contracts(run, breg, &breg_facts.revision, &cases.version)
                        .map_err(|failure| not_read(breg, GENERATE_SCHEMAS, failure))?,
                );
            }
            let native = match (&contracts, context_id) {
                (Some(contracts), Some(context_id)) => contracts
                    .verified_contract(action, source, context_id)
                    .map_err(|failure| not_read(breg, GENERATE_SCHEMAS, failure))?,
                _ => None,
            };
            if !native.is_some_and(|native| native.matches(contract))
                || cases.review_policies.iter().any(|other| {
                    matches!(&other.context, Context::CurrentSource { provider: id, contract: pin }
                        if id == &provider.id && pin != *contract)
                })
            {
                return Err(problem(
                    service, "rstack.service.review-contract", casework.source_pointer(),
                    "The Casework policies for this provider must all pin the exact native BReg Action export.",
                    "If the Action changed, run caseworkctl provider refresh for this provider with the BReg project and review what it shows. Otherwise pair the Casework provider against this BReg package and Action, and use the export's exact contract ID, revision, and schema digest in each policy.",
                )
                .into());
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
                )
                .into());
            }
            let pair = ReviewWiring {
                breg_project: breg.id.clone(),
                casework_project: casework.id.clone(),
                authority: authority.clone(),
                action: action.clone(),
                policy: LocalId::clone(policy_id),
                context_provider: provider.id.clone(),
                source_namespace: source.clone(),
                context_contract: ReviewContextContract::clone(contract),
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
            if task_context
                && !policy
                    .dependencies
                    .trusted_producers
                    .iter()
                    .any(|producer| {
                        pair.admitted_producer_issuers.get(&producer.id) == Some(&producer.issuer)
                    })
            {
                return Err(problem(
                    service, "rstack.service.review-unresolved", casework.source_pointer(),
                    "No trusted producer admits this source for the selected Casework policy.",
                    "Check the producer, source namespace and policy selection in the paired projects.",
                ).into());
            }
            wirings.push(pair);
        }
    }
    Ok(ReviewConnections {
        wirings,
        casework: casework_facts,
    })
}

/// The Actions whose proposals an office reviews: the Action, its review
/// authority, source namespace and policy, and the proposal.
fn required_reviews(
    facts: &BregExplanation,
) -> impl Iterator<Item = (&LocalId, &LocalId, &ExternalId, &PolicySelection, &Proposal)> + '_ {
    facts.actions.iter().filter_map(|action| {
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
}

/// Name each reviewed Action whose policy no Casework project of the service
/// declares. An office outside the service can decide it, so the finding is
/// advisory.
pub fn review_policies_elsewhere(
    service: &Document,
    products: &[Product],
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<Vec<Diagnostic>, Report> {
    let of = |kind: &'static str| {
        products
            .iter()
            .filter(move |product| product.product == kind)
    };
    let mut findings = Vec::new();
    let mut reviews = Vec::new();
    for breg in of("breg") {
        if !has_review_authority(service, breg)? {
            continue;
        }
        match breg_explanation(run, breg) {
            Ok(report) => reviews.extend(
                required_reviews(&report.explanation)
                    .map(|(action, _, _, policy, _)| (breg, action.clone(), policy.id.clone())),
            ),
            Err(failure) => findings.push(policies_not_compared(
                service,
                breg,
                EXPLAIN_ACTIONS,
                failure,
            )?),
        }
    }
    if reviews.is_empty() && findings.is_empty() {
        return Ok(findings);
    }
    let mut declared = BTreeSet::new();
    let mut every_office_read = true;
    for office in of("casework") {
        match casework_explanation(run, office) {
            Ok(report) => declared.extend(
                report
                    .review_policies
                    .into_iter()
                    .map(|policy| policy.binding.id.as_str().to_owned()),
            ),
            Err(failure) => {
                every_office_read = false;
                findings.push(policies_not_compared(
                    service,
                    office,
                    EXPLAIN_CASEWORK,
                    failure,
                )?);
            }
        }
    }
    if every_office_read {
        findings.extend(
            reviews
                .into_iter()
                .filter(|(_, _, policy)| !declared.contains(policy.as_str()))
                .map(|(breg, action, policy)| service.diagnostic_at_value(
                    Severity::Warning,
                    "rstack.service.review-policy-elsewhere",
                    breg.source_pointer(),
                    &format!("No Casework project of this service declares review policy {policy}, which decides BReg Action {action}."),
                    "If an office outside this service decides these reviews, nothing is missing here. Otherwise declare the policy in a Casework project of the service, or correct the policy ID in the BReg Action.",
                ).into_advisory()),
        );
    }
    Ok(findings)
}

/// The warning for a project whose review policies could not be read. An
/// interruption stops the whole comparison instead.
fn policies_not_compared(
    service: &Document,
    product: &Product,
    command: &str,
    failure: ReviewToolFailure,
) -> Result<Diagnostic, Report> {
    let id = product.id.as_str();
    let (reason, action) = match failure {
        ReviewToolFailure::Interrupted => return Err(inspection_error(service, product, failure)),
        ReviewToolFailure::TimedOut => (
            format!("{command} did not finish in time for project {id}"),
            format!("Run {command} on the project to see how long it takes, then run this command again."),
        ),
        _ => (
            format!("{command} gave no usable answer for project {id}"),
            "Check that bregctl and caseworkctl are from the same release as rstack, then run the command again.".to_owned(),
        ),
    };
    Ok(service.diagnostic_at_value(
        Severity::Warning,
        "rstack.service.review-policies-not-compared",
        product.source_pointer(),
        &format!("The review policies that BReg Actions select were not compared with the Casework projects, because {reason}."),
        &action,
    ))
}

/// Check that a local run can serve these pairs, that native pairing can write
/// their descriptions into one Casework project, and that the result can be
/// packaged.
fn inspect_local_pairs(
    service: &Document,
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    casework: &Product,
    cases: &CaseworkExplanation,
    pairs: &[&ReviewWiring],
) -> Result<(), Report> {
    // Pairing writes a provider's declared description, or its default one.
    let description = |provider: &ContextProvider| {
        provider
            .description
            .clone()
            .unwrap_or_else(|| format!("context-providers/{}.json", provider.id))
    };
    let (paired, retained): (Vec<_>, Vec<_>) =
        cases.context_providers.iter().partition(|provider| {
            pairs
                .iter()
                .any(|pair| pair.context_provider == provider.id)
        });
    for provider in &paired {
        // The local runner supplies one status-reader identity. Human
        // display uses the caller's own source credential.
        if !provider.task_context()
            && provider.capabilities.iter().any(|capability| {
                !matches!(capability.as_str(), "human-display" | "service-status")
            })
        {
            return Err(problem(
                service, "rstack.service.review-provider-capability", casework.source_pointer(),
                "Automatic local review wiring supports only human-display and service-status and supplies one status-reader identity.",
                "Use a provider limited to those capabilities for the local pair, or configure the provider and its separate credentials outside automatic wiring.",
            ));
        }
        if cases
            .context_providers
            .iter()
            .any(|other| other.id != provider.id && other.deployment_ref == provider.deployment_ref)
        {
            return Err(problem(
                service, "rstack.service.review-deployment-ref-shared", casework.source_pointer(),
                "The Casework context provider selected for the local pair shares its deploymentRef with another provider. Both providers would use the same runtime binding.",
                "Give providers that share this runtime binding distinct deploymentRef values in the Casework project.",
            ));
        }
        if LocalId::new(provider.deployment_ref.as_str()).is_err() {
            return Err(problem(
                service, "rstack.service.review-deployment-ref-invalid", casework.source_pointer(),
                "The selected Casework provider's deploymentRef must be a local identifier to serve as a runtime contextProviders key.",
                "Set deploymentRef to a local identifier of at most 64 characters, starting with a lowercase ASCII letter and using lowercase ASCII letters, digits, hyphens, or underscores.",
            ));
        }
        // The owner reads descriptions by path components, which absorb interior
        // dots and repeated separators. The runner copies only files and directories.
        let destination = description(provider);
        let shared = retained
            .iter()
            .filter_map(|other| other.description.clone())
            .chain(
                paired
                    .iter()
                    .filter(|other| other.id != provider.id)
                    .map(|other| description(other)),
            )
            .any(|other| Path::new(&other) == Path::new(&destination));
        if shared {
            return Err(problem(
                service, "rstack.service.review-provider-description-shared", casework.source_pointer(),
                "Native pairing would write to a description file already used by another Casework context provider.",
                "Copy the description to a separate file and update the retained providers that use it in the Casework project.",
            ));
        }
        if !usable_pair_description(
            &casework.project,
            &destination,
            provider.description.is_some(),
        ) {
            return Err(problem(
                service, "rstack.service.review-provider-description", casework.source_pointer(),
                "The selected Casework provider description cannot be written in the development copy.",
                "Leave the native default destination unused. For an authored description use a file path below context-providers/ without double dots. An existing destination must be a regular file, and existing parents must be directories. Remove any symlinks along that path.",
            ));
        }
    }
    // Pairing supplies only the selected descriptions. Casework's production
    // package check requires one for every provider in the project.
    if retained
        .iter()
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
    if paired
        .iter()
        .chain(&retained)
        .any(|provider| check_path(&description(provider), &limits).is_err())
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
    for pair in pairs.iter().filter(|pair| {
        paired
            .iter()
            .any(|p| p.id == pair.context_provider && p.task_context())
    }) {
        let policy = &cases
            .review_policies
            .iter()
            .find(|p| p.binding.id == pair.policy)
            .ok_or_else(|| inspection_error(service, casework, ReviewToolFailure::Failed))?
            .binding;
        // Check the retained export and its complete production inputs.
        // The prospective pairing check reserves an export to be written later.
        let checked = owner_report(
            run,
            casework.product,
            &[
                "check".as_ref(),
                casework.project.as_os_str(),
                "--require-package-closure".as_ref(),
                "--posture".as_ref(),
                "production".as_ref(),
            ],
        )
        .map_err(|failure| inspection_error(service, casework, failure))?;
        if checked["version"] != cases.version
            || checked["posture"]["value"] != "production"
            || !checked["policyBindings"]
                .as_array()
                .is_some_and(|bindings| {
                    bindings.iter().any(|binding| {
                        binding["id"] == policy.id.as_str()
                            && binding["version"] == policy.version
                            && binding["digest"] == policy.digest.as_str()
                    })
                })
        {
            return Err(inspection_error(
                service,
                casework,
                ReviewToolFailure::Failed,
            ));
        }
    }
    if paired.iter().all(|provider| provider.task_context()) {
        return Ok(());
    }
    let mut arguments: Vec<&OsStr> = vec!["check".as_ref(), casework.project.as_os_str()];
    for provider in paired.iter().filter(|p| !p.task_context()) {
        arguments.extend([REVIEW_PACKAGE_PROVIDER_ARG, provider.id.as_str()].map(OsStr::new));
    }
    let package = owner_report(run, casework.product, &arguments);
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
    Ok(())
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

/// The identity of the JSON report that a product's authoring tool writes.
pub(crate) struct ReportFormat {
    pub(crate) api: &'static str,
    pub(crate) kind: &'static str,
    names_version: bool,
}

pub(crate) fn report_format(product: &str) -> Option<ReportFormat> {
    let (api, kind) = match product {
        "adapter" => (
            "id.registrystack.org/formats/adapter/ctl-report/v1alpha1",
            "AdapterCtlReport",
        ),
        "booking" => (
            "id.registrystack.org/formats/booking/ctl-report/v1alpha1",
            "BookingCtlReport",
        ),
        "breg" => (BREG_CTL_REPORT, "BRegCtlReport"),
        "casework" => (CASEWORK_CTL_REPORT, "CaseworkReport"),
        "discovery" => (
            "id.registrystack.org/formats/discovery/ctl-report/v1alpha1",
            "DiscoveryCtlReport",
        ),
        "document-generation" => (
            "id.registrystack.org/formats/document-generation/ctl-report/v1alpha1",
            "DocumentGenerationCtlReport",
        ),
        "documents" => (
            "id.registrystack.org/formats/documents/ctl-report/v1alpha1",
            "DocumentsCtlReport",
        ),
        "evidence" => (
            "id.registrystack.org/formats/evidence/ctl-report/v1alpha1",
            "EvidenceCtlReport",
        ),
        "flow" => (
            "id.registrystack.org/formats/flow/report/v1alpha2",
            "FlowReport",
        ),
        "notifications" => (
            "id.registrystack.org/formats/notifications/ctl-report/v1alpha1",
            "NotificationsCtlReport",
        ),
        _ => return None,
    };
    Some(ReportFormat {
        api,
        kind,
        names_version: product != "document-generation",
    })
}

/// Run one inspection of an owning tool and return its report once the report
/// is complete and in the format of that tool.
pub(crate) fn owner_report(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    product: &str,
    args: &[&OsStr],
) -> Result<Value, ReviewToolFailure> {
    match owner_answer(run, product, args)? {
        report if report["ok"] == true => Ok(report),
        _ => Err(ReviewToolFailure::Refused),
    }
}

/// Like [`owner_report`], but a refusal is an answer too: `ok` is false and
/// `diagnostics` says why.
pub(crate) fn owner_answer(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    product: &str,
    args: &[&OsStr],
) -> Result<Value, ReviewToolFailure> {
    let format = report_format(product).ok_or(ReviewToolFailure::Failed)?;
    let command = args
        .first()
        .and_then(|arg| arg.to_str())
        .ok_or(ReviewToolFailure::Failed)?;
    let ReviewToolOutput { exit, report } = run(product, args)?;
    // Some tools name the subcommand too.
    let subcommand = args
        .get(1)
        .and_then(|arg| arg.to_str())
        .map(|arg| format!("{command} {arg}"));
    if report["apiVersion"] != format.api
        || report["kind"] != format.kind
        || !(report["command"] == command
            || subcommand.is_some_and(|subcommand| report["command"] == subcommand))
        || (format.names_version
            && report["version"]
                .as_str()
                .is_none_or(|version| version.trim().is_empty()))
    {
        return Err(ReviewToolFailure::Failed);
    }
    match (exit, report["status"].as_str(), report["ok"].as_bool()) {
        (Some(0), Some("complete"), Some(true)) => Ok(report),
        (Some(1), Some("domain-refusal"), Some(false))
            if valid_domain_refusal(&report, product != "casework") =>
        {
            Ok(report)
        }
        _ => Err(ReviewToolFailure::Failed),
    }
}

fn valid_domain_refusal(report: &Value, findings: bool) -> bool {
    let Some(diagnostics) = report["diagnostics"].as_array() else {
        return false;
    };
    diagnostics.iter().any(|entry| entry["severity"] == "error")
        && diagnostics
            .iter()
            .all(|entry| valid_owner_diagnostic(entry, findings))
}

fn valid_owner_diagnostic(diagnostic: &Value, findings: bool) -> bool {
    let severity = diagnostic["severity"].as_str();
    // Classification uses only the common diagnostic members and never
    // forwards the owner's message, source location or additional fields.
    (matches!(severity, Some("error" | "warning")) || (findings && severity == Some("finding")))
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
        ReviewToolFailure::OverrideNotFound => (
            TOOL_UNAVAILABLE,
            "The local executable override of the owning authoring tool names a file that does not exist.",
            "Correct RSTACK_BREGCTL_BIN and RSTACK_CASEWORKCTL_BIN, or unset them to use the installed tools. Then run the command again.",
        ),
        ReviewToolFailure::Refused => (
            "rstack.service.review-project-refused",
            "The owning authoring tool refused the project during review inspection.",
            "Run the owning tool's check on the referenced project and resolve its diagnostics.",
        ),
        ReviewToolFailure::TimedOut => (
            TOOL_FAILED,
            "The owning authoring tool did not finish in time during review inspection.",
            "Run the owning tool's check on the referenced project to see how long it takes, then run the command again.",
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
    profile_id: Option<String>,
    actor_kind: Option<ActorKind>,
    operations: Vec<String>,
    review_authority: Option<LocalId>,
    #[serde(default)]
    readable_context_fields: BTreeSet<String>,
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
    task_templates: Option<Vec<TaskTemplate>>,
}

#[derive(Deserialize)]
struct TaskTemplate {
    subjects: BTreeMap<String, String>,
}

#[derive(Clone, Deserialize)]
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
    #[serde(default)]
    service_profiles: BTreeMap<String, String>,
    description: Option<String>,
}

impl ContextProvider {
    fn task_context(&self) -> bool {
        self.capabilities
            .iter()
            .any(|capability| capability == "task-grant-context")
    }

    fn has_task_readers(
        &self,
        proposal: &Proposal,
        authority: &LocalId,
        policy: &CaseworkPolicy,
    ) -> bool {
        let (Some(status), Some(task), Some(templates)) = (
            self.service_profiles.get("service-status"),
            self.service_profiles.get("task-grant-context"),
            policy.dependencies.task_templates.as_ref(),
        ) else {
            return false;
        };
        let service = |profile: &str, operation: &str, review: Option<&LocalId>| {
            proposal.permissions.iter().find(|permission| {
                permission.profile_id.as_deref() == Some(profile)
                    && matches!(permission.actor_kind, Some(ActorKind::Service))
                    && permission.review_authority.as_ref() == review
                    && permission.operations.iter().any(|op| op == operation)
            })
        };
        self.capabilities.iter().any(|cap| cap == "service-status")
            && status != task
            && service(status, "get-review-status", Some(authority)).is_some()
            && service(task, "get-task-grant-context", None).is_some_and(|permission| {
                templates
                    .iter()
                    .flat_map(|template| template.subjects.values())
                    .all(|field| permission.readable_context_fields.contains(field))
            })
    }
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
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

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
            assert!(matches!(result, Err(ReviewToolFailure::TimedOut)));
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
