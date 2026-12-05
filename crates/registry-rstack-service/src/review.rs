// SPDX-License-Identifier: Apache-2.0
//! Resolve a native review pair from the products' offline compiler reports.

use super::{Product, ReviewContextContract, ReviewWiring};
use registry_platform_canonical_json::parse_json_preserving_integers;
use registry_platform_yaml::{
    Digest, Document, ExternalId, LocalId, Reader, Report, Severity, Url,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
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

/// Run a selected local authoring tool without collecting its stderr or
/// exposing its report. Tools are never selected by project content.
pub fn run_review_tool(tool: &Path, args: &[&OsStr]) -> Option<Value> {
    let mut child = Command::new(tool)
        .args(["--format", "json"])
        .args(args)
        .env_remove("RSTACK_DEV_DATABASE_URL")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take().expect("piped authoring report");
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.take(REPORT_LIMIT + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 <= REPORT_LIMIT).then_some(bytes)
    });
    let deadline = Instant::now() + TOOL_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() && reader.is_finished() => break,
            Ok(Some(status)) if !status.success() => return None,
            Ok(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => {
                if child.kill().is_ok() {
                    child.wait().ok()?;
                }
                return None;
            }
        }
    }
    let bytes = reader.join().ok()??;
    parse_json_preserving_integers(&bytes).ok()
}

/// Read compiler metadata only when the service includes Casework and an
/// authored BReg review authority. Resolve only selections of policies this
/// Casework project declares, and require exclusive use of the runtime bindings
/// the pair would occupy. The caller selects each executable.
pub fn inspect_review(
    service: &Document,
    products: &[Product],
    run: impl Fn(&str, &[&OsStr]) -> Option<Value>,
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
        let (revision, facts) =
            breg_explanation(&run, breg).ok_or_else(|| inspection_error(service, breg))?;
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
                    .ok_or_else(|| inspection_error(service, casework))?,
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
                        .ok_or_else(|| inspection_error(service, breg))?,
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
            "rstack.service.review-inspection",
            product.source_pointer(),
            "The BReg project file could not be read within the project and document limits.",
            "Check the registry.yaml path and size.",
        )),
    }
}

fn breg_explanation(
    run: &impl Fn(&str, &[&OsStr]) -> Option<Value>,
    product: &Product,
) -> Option<(Digest, BregExplanation)> {
    let mut report = run(
        "breg",
        &[
            "explain".as_ref(),
            "actions".as_ref(),
            product.project.as_os_str(),
        ],
    )?;
    if !complete(&report, BREG_CTL_REPORT, "BRegCtlReport", "explain")
        || report["explanation"]["apiVersion"] != BREG_ACTIONS
        || report["explanation"]["kind"] != "BRegActionsExplanation"
    {
        return None;
    }
    Some((
        serde_json::from_value(report["revision"].take()).ok()?,
        serde_json::from_value(report["explanation"].take()).ok()?,
    ))
}

fn breg_contracts(
    run: &impl Fn(&str, &[&OsStr]) -> Option<Value>,
    product: &Product,
    revision: &Digest,
) -> Option<BTreeMap<LocalId, BregContract>> {
    let scratch = tempfile::tempdir().ok()?;
    let output = scratch.path().join("schemas");
    let report = run(
        "breg",
        &[
            "generate".as_ref(),
            "schemas".as_ref(),
            product.project.as_os_str(),
            "--output".as_ref(),
            output.as_os_str(),
        ],
    )?;
    if !complete(&report, BREG_CTL_REPORT, "BRegCtlReport", "generate")
        || report["revision"] != revision.as_str()
    {
        return None;
    }
    let index = output.join(REVIEW_INDEX).canonicalize().ok()?;
    if !index.starts_with(scratch.path().canonicalize().ok()?) {
        return None;
    }
    let bytes = read(&index, REPORT_LIMIT)?;
    serde_json::from_value(parse_json_preserving_integers(&bytes).ok()?).ok()
}

fn casework_explanation(
    run: &impl Fn(&str, &[&OsStr]) -> Option<Value>,
    product: &Product,
) -> Option<CaseworkExplanation> {
    let report = run(
        "casework",
        &["explain".as_ref(), product.project.as_os_str()],
    )?;
    if !complete(&report, CASEWORK_CTL_REPORT, "CaseworkReport", "explain") {
        return None;
    }
    serde_json::from_value(report).ok()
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

fn complete(report: &Value, api: &str, kind: &str, command: &str) -> bool {
    report["apiVersion"] == api
        && report["kind"] == kind
        && report["command"] == command
        && report["status"] == "complete"
        && report["ok"] == true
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

fn inspection_error(service: &Document, product: &Product) -> Report {
    problem(
        service, "rstack.service.review-inspection", product.source_pointer(),
        "The owning authoring tool did not produce compatible review metadata for this project.",
        "Install the matching bregctl and caseworkctl tools and run the owning tool's check on the referenced project.",
    )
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
