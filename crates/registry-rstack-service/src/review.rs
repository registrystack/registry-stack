// SPDX-License-Identifier: Apache-2.0
//! Resolve a native review pair from the products' offline compiler reports.

use super::{Product, ReviewContextContract, ReviewWiring};
use registry_platform_canonical_json::parse_json_preserving_integers;
use registry_platform_yaml::{
    Diagnostic, Digest, Document, ExternalId, LocalId, Reader, Report, Severity, Url,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const BREG_CTL_REPORT: &str = "id.registrystack.org/formats/breg/ctl-report/v1alpha1";
const BREG_ACTIONS: &str = "id.registrystack.org/formats/breg/actions-explanation/v1";
const CASEWORK_CTL_REPORT: &str = "id.registrystack.org/formats/casework/report/v1";
const REVIEW_PROTOCOL: &str = "id.registrystack.org/protocols/review/v1";
const REVIEW_INDEX: &str = "generated/review-context-schemas/index.json";
const REPORT_LIMIT: u64 = 16 * 1024 * 1024;
const TOOL_TIMEOUT: Duration = Duration::from_secs(30);
const TOOL_UNAVAILABLE: &str = "rstack.service.review-tool-unavailable";
const TOOL_FAILED: &str = "rstack.service.review-inspection";

pub enum ReviewToolFailure {
    Unavailable,
    Refused,
    Failed,
}

pub struct ReviewToolOutput {
    exit: Option<i32>,
    report: Value,
}

pub fn review_tool_failure(report: &Report) -> Option<&Diagnostic> {
    report
        .diagnostics()
        .iter()
        .find(|item| item.code == TOOL_UNAVAILABLE || item.code == TOOL_FAILED)
}

/// Run a selected local authoring tool without collecting its stderr or
/// exposing its report. Tools are never selected by project content.
pub fn run_review_tool(
    tool: &Path,
    args: &[&OsStr],
) -> Result<ReviewToolOutput, ReviewToolFailure> {
    let mut child = Command::new(tool)
        .args(["--format", "json"])
        .args(args)
        .env_remove("RSTACK_DEV_DATABASE_URL")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound => ReviewToolFailure::Unavailable,
            _ => ReviewToolFailure::Failed,
        })?;
    let stdout = child.stdout.take().expect("piped authoring report");
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.take(REPORT_LIMIT + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 <= REPORT_LIMIT).then_some(bytes)
    });
    let deadline = Instant::now() + TOOL_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) if reader.is_finished() => break status,
            Ok(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => {
                if child.kill().is_ok() {
                    child.wait().map_err(|_| ReviewToolFailure::Failed)?;
                }
                return Err(ReviewToolFailure::Failed);
            }
        }
    };
    let bytes = reader
        .join()
        .ok()
        .flatten()
        .ok_or(ReviewToolFailure::Failed)?;
    let report = parse_json_preserving_integers(&bytes).map_err(|_| ReviewToolFailure::Failed)?;
    Ok(ReviewToolOutput {
        exit: status.code(),
        report,
    })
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
        let (revision, facts) = breg_explanation(&run, breg)
            .map_err(|failure| inspection_error(service, breg, failure))?;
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
                    .then_some((
                        &action.id,
                        authority,
                        source,
                        policy,
                        proposal.review_context.is_some(),
                    ))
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
        for &(action, authority, source, selection, exports_context) in &actions {
            let Some(policy_id) = cases
                .review_policies
                .iter()
                .map(|policy| &policy.binding.id)
                .find(|id| id.as_str() == selection.id.as_str())
            else {
                continue;
            };
            let (provider, contract, strict_policy_producers) = casework_pair(cases, source, policy_id, selection).ok_or_else(|| {
                problem(
                    service, "rstack.service.review-unresolved", casework.source_pointer(),
                    "The BReg review selection has no matching Casework approval policy and current-source provider for its source namespace.",
                    "Align the BReg Action's policy selection and source with the Casework policy and its context provider.",
                )
            })?;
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
            // Mirror the native provider pair destination rule. The owner
            // already checked the authored file, if present, within its project.
            if provider
                .description
                .as_deref()
                .is_some_and(|path| !path.starts_with("context-providers/") || path.contains(".."))
            {
                return Err(problem(
                    service, "rstack.service.review-provider-description", casework.source_pointer(),
                    "The selected Casework provider description is outside the paths allowed by native pairing.",
                    "Use a normalized description path below context-providers/ without double dots, or omit description to use the native pairing default.",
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
            if exports_context && contracts.is_none() {
                contracts = Some(
                    breg_contracts(&run, breg, &revision)
                        .map_err(|failure| inspection_error(service, breg, failure))?,
                );
            }
            if !contracts
                .as_ref()
                .and_then(|index| index.get(action))
                .is_some_and(|native| native.matches(contract))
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
            wiring = Some(ReviewWiring {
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
            });
        }
    }
    Ok(wiring)
}

fn has_review_authority(service: &Document, product: &Product) -> Result<bool, Report> {
    let file = product.project.join("registry.yaml");
    let bytes = file
        .canonicalize()
        .ok()
        .filter(|path| path.starts_with(&product.project))
        .and_then(|path| read(&path, registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64));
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
) -> Result<(Digest, BregExplanation), ReviewToolFailure> {
    let mut report = owner_report(
        run,
        product,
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
    Ok((
        serde_json::from_value(report["revision"].take()).map_err(|_| ReviewToolFailure::Failed)?,
        serde_json::from_value(report["explanation"].take())
            .map_err(|_| ReviewToolFailure::Failed)?,
    ))
}

fn breg_contracts(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    product: &Product,
    revision: &Digest,
) -> Result<BTreeMap<LocalId, BregContract>, ReviewToolFailure> {
    let scratch = tempfile::tempdir().map_err(|_| ReviewToolFailure::Failed)?;
    let output = scratch.path().join("schemas");
    let report = owner_report(
        run,
        product,
        &[
            "generate".as_ref(),
            "schemas".as_ref(),
            product.project.as_os_str(),
            "--output".as_ref(),
            output.as_os_str(),
        ],
    )?;
    if report["revision"] != revision.as_str() {
        return Err(ReviewToolFailure::Failed);
    }
    let scratch_root = scratch
        .path()
        .canonicalize()
        .map_err(|_| ReviewToolFailure::Failed)?;
    let index = output
        .join(REVIEW_INDEX)
        .canonicalize()
        .map_err(|_| ReviewToolFailure::Failed)?;
    if !index.starts_with(scratch_root) {
        return Err(ReviewToolFailure::Failed);
    }
    let bytes = read(&index, REPORT_LIMIT).ok_or(ReviewToolFailure::Failed)?;
    let contracts =
        parse_json_preserving_integers(&bytes).map_err(|_| ReviewToolFailure::Failed)?;
    serde_json::from_value(contracts).map_err(|_| ReviewToolFailure::Failed)
}

fn casework_explanation(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    product: &Product,
) -> Result<CaseworkExplanation, ReviewToolFailure> {
    let report = owner_report(
        run,
        product,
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
    Some((provider, contract, strict_policy_producers))
}

fn exactly_one<T>(mut matches: impl Iterator<Item = T>) -> Option<T> {
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

fn owner_report(
    run: &impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
    product: &Product,
    args: &[&OsStr],
) -> Result<Value, ReviewToolFailure> {
    let (api, kind) = match product.product {
        "breg" => (BREG_CTL_REPORT, "BRegCtlReport"),
        "casework" => (CASEWORK_CTL_REPORT, "CaseworkReport"),
        _ => return Err(ReviewToolFailure::Failed),
    };
    let command = args
        .first()
        .and_then(|arg| arg.to_str())
        .ok_or(ReviewToolFailure::Failed)?;
    let ReviewToolOutput { exit, report } = run(product.product, args)?;
    if report["apiVersion"] != api || report["kind"] != kind || report["command"] != command {
        return Err(ReviewToolFailure::Failed);
    }
    match (exit, report["status"].as_str(), report["ok"].as_bool()) {
        (Some(0), Some("complete"), Some(true)) => Ok(report),
        (Some(1), Some("domain-refusal"), Some(false)) => Err(ReviewToolFailure::Refused),
        _ => Err(ReviewToolFailure::Failed),
    }
}

fn read(path: &Path, limit: u64) -> Option<Vec<u8>> {
    if !path.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .ok()?;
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
            "Check that bregctl and caseworkctl match this rstack version, then run the owning tool's check on the referenced project.",
        ),
    };
    problem(service, code, product.source_pointer(), message, action)
}

fn problem(service: &Document, code: &str, path: &str, message: &str, next: &str) -> Report {
    service.report_with([service.diagnostic_at_value(Severity::Error, code, path, message, next)])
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
    review_context: Option<IgnoredAny>,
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
}

impl BregContract {
    fn matches(&self, contract: &ReviewContextContract) -> bool {
        self.id == contract.id
            && self.revision == contract.revision
            && self.digest == contract.schema_digest
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CaseworkExplanation {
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
