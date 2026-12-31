// SPDX-License-Identifier: Apache-2.0
//! A checked Flow call admits only one exact Casework policy. The policy
//! owns staffing, the answer, disclosure, expiry and settlement timestamps.
use crate::binding::Context;
use registry_casework_client::{
    BearerToken, CaseworkAuth, CaseworkClient, CaseworkClientConfig, CaseworkClientError,
    CaseworkProblemCode, ReviewContextPolicy, ReviewPolicyClosure, ReviewPurpose,
    ReviewResultResponse,
};
use registry_flow::{Acceptance, Binding, Error, Invocation, Mode, Observation, Owner, Result};
use registry_flow_core::{Activity, Basis, Field, Mapping, Operation, Type};
use registry_platform_httputil::client::{TokenProvider, TransportKind};
use registry_platform_yaml::{Diagnostic, Digest, DisplayText, ExternalId, LocalId, Url};
use registry_review_protocol::{
    canonical_bytes, submission_digest, timed_submission_digest, work_submission_digest,
    ContentDigest, HumanIdentity, PolicyBinding, ReviewAcceptance, ReviewCancelRequest,
    ReviewCancelResponse, ReviewContext, ReviewCreateRequest, ReviewResult, ReviewResultStatus,
    ReviewSubmissionClosure, ReviewWork, ReviewWorkSubmission, SubjectBinding,
    TimedReviewCreateRequest, TimedReviewResultStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

mod dispatch;
mod group;
mod nested;
mod projection;
mod returns;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
pub(crate) use dispatch::owner_error;

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(rename = "HumanConfig"))]
pub struct Config {
    pub producer_id: LocalId,
    pub source: LocalId,
    /// Type of the filed record. Set it with initiatorIssuer, initiatorClaim
    /// and subject, or omit all four for a case of the run itself.
    pub subject_type: Option<ExternalId>,
    pub policy: HumanPolicy,
    pub initiator_issuer: Option<Url>,
    pub initiator_claim: Option<ExternalId>,
    /// Input holding the protected submission reference. Never displayed.
    pub subject: Option<ExternalId>,
    /// Optional static text for the assigned human.
    pub label: Option<DisplayText>,
    /// Casework display property to checked Flow input.
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
    pub display: BTreeMap<ExternalId, ExternalId>,
    /// Office outcome to settlement class and Flow status code.
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::local_keys))]
    pub outcomes: BTreeMap<LocalId, HumanOutcome>,
    /// Casework result property to checked Flow output. Omission releases none.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
    pub results: BTreeMap<ExternalId, ExternalId>,
    /// Explicit opt-in for signed forms at this exact policy digest.
    #[serde(default)]
    pub approval_form: bool,
    /// Reference outputs selected from exact settled file slots.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
    pub file_versions: BTreeMap<ExternalId, FileVersion>,
    /// Display only files selected by an answer role and version input.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
    pub shown_files: BTreeMap<ExternalId, ShownFile>,
    /// Required answer role to protected Flow evidence group. Omission supplies none.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::local_keys))]
    pub answers: BTreeMap<LocalId, LocalId>,
    /// Optional Flow output for the original office outcome.
    pub outcome: Option<ExternalId>,
    /// Optional Flow output for Casework's settlement time.
    pub completed_at: Option<ExternalId>,
    /// Optional Flow output for the public reason. Private reasons are never available.
    pub public_reason: Option<ExternalId>,
    /// Optional reference output on approval only.
    pub receipt: Option<ExternalId>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FileVersion {
    pub field: ExternalId,
    /// Zero-based and required only for a list of files.
    pub index: Option<registry_platform_yaml::BoundedU32<0, 15>>,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ShownFile {
    pub input: ExternalId,
    pub role: LocalId,
    pub source: FileVersion,
}

impl FileVersion {
    fn select<'a>(
        &self,
        values: &'a Value,
    ) -> Result<Option<(&'a Value, registry_casework_client::ReviewResultFile)>> {
        let Some(mut item) = values.get(self.field.as_str()) else {
            return Ok(None);
        };
        if let Some(index) = &self.index {
            let Some(entry) = item
                .as_array()
                .ok_or(Error::Invalid)?
                .get(index.get() as usize)
            else {
                return Ok(None);
            };
            item = entry;
        }
        let file: registry_casework_client::ReviewResultFile =
            serde_json::from_value(item.clone())?;
        require(
            !file.document_id.is_nil()
                && !file.version_id.is_nil()
                && file.byte_size > 0
                && json!(file) == *item,
        )?;
        Ok(Some((item, file)))
    }
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HumanPolicy {
    pub id: LocalId,
    pub version: ExternalId,
    pub digest: Digest,
}

#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HumanOutcome {
    #[serde(deserialize_with = "crate::installation::selectors::required")]
    #[cfg_attr(feature = "schema", schemars(with = "Settlement"))]
    pub settlement: Settlement,
    pub code: LocalId,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Settlement {
    Approved,
    Rejected,
    Answered,
    #[serde(skip_deserializing)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    ChangesRequested,
}

// Only the checked v2 installation reader selects this decoder. Legacy
// documents and direct reads retain the original three settlement classes.
impl<'de> Deserialize<'de> for crate::installation::selectors::Typed<Settlement> {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        let label = String::deserialize(de)?;
        if label == Settlement::RETURN_CODE {
            return Ok(Self(Settlement::ChangesRequested));
        }
        Settlement::deserialize(serde::de::value::StringDeserializer::<D::Error>::new(label))
            .map(Self)
    }
}

impl Settlement {
    const RETURN_CODE: &'static str = "changes-requested";

    fn status(self) -> ReviewResultStatus {
        match self {
            Self::Approved => ReviewResultStatus::Approved,
            Self::Rejected => ReviewResultStatus::Rejected,
            Self::Answered => ReviewResultStatus::Answered,
            Self::ChangesRequested => ReviewResultStatus::ChangesRequested,
        }
    }
}

/// The filed record of a case and the person who filed it.
struct Filed<'a> {
    subject: &'a ExternalId,
    subject_type: &'a ExternalId,
    issuer: &'a Url,
    claim: &'a ExternalId,
}

struct Office {
    group: Option<group::Group>,
    config: Config,
    client: CaseworkClient,
    token: Arc<dyn TokenProvider>,
    profile: String,
    binding: Binding,
    operation: Operation,
    name: String,
    process: String,
    step: String,
    deadline: Option<i64>,
    /// Exact provider-produced inputs. Start and local decision values have
    /// already been checked and computed in the deterministic replay.
    fields: BTreeMap<String, (String, String)>,
    /// Full checked source for a narrower, authorized form projection.
    collections: BTreeMap<String, Field>,
    /// Group to actual producer step and operation, fixed before dispatch.
    groups: BTreeMap<String, (String, String)>,
    /// An earlier installation. It finishes what it sent and starts nothing.
    prior: bool,
}

pub(crate) fn install(config: &Config, ctx: Context<'_>, prior: bool) -> Result<Arc<dyn Owner>> {
    let op = ctx.operation;
    config.check_operation(op)?;
    config.check_case(op)?;
    let mut groups = BTreeMap::new();
    let mut fields = BTreeMap::new();
    let mut locate = |group: &str, path: &str| -> Result<()> {
        let (step, _) = path.split_once('.').ok_or(Error::Incompatible)?;
        let reference = if step == "start" && ctx.plan.callable(&ctx.process.id).is_some() {
            let origin = op
                .origins
                .values()
                .chain(&op.requires)
                .find(|o| o.group.as_str() == group && o.operation.is_some())
                .ok_or(Error::Incompatible)?;
            let provider = origin.provider.as_ref().ok_or(Error::Incompatible)?;
            let mut candidates = ctx
                .plan
                .contracts
                .iter()
                .filter(|(_, c)| &c.provider == provider);
            let (alias, _) = candidates.next().ok_or(Error::Incompatible)?;
            if candidates.next().is_some() {
                return Err(Error::Incompatible);
            }
            format!(
                "{alias}.{}",
                origin.operation.as_ref().ok_or(Error::Incompatible)?
            )
        } else {
            ctx.process
                .steps
                .get(step)
                .ok_or(Error::Incompatible)?
                .reference
                .clone()
        };
        let key = (step.to_owned(), reference);
        if groups
            .insert(group.into(), key.clone())
            .is_some_and(|prior| prior != key)
        {
            return Err(Error::Incompatible);
        }
        Ok(())
    };
    for (name, mapping) in &ctx.step.inputs {
        if let Mapping::From(path) = mapping {
            let path = ctx.process.direct_source(path).ok_or(Error::Incompatible)?;
            let (step, field) = path.split_once('.').ok_or(Error::Incompatible)?;
            // Without an origin the author may show any earlier value. The
            // engine computed it from the checked plan.
            let Some(origin) = op.origins.get(name) else {
                continue;
            };
            if origin.operation.is_some() {
                locate(origin.group.as_str(), path)?;
                fields.insert(name.clone(), (step.to_owned(), field.to_owned()));
            }
        }
    }
    for (origin, path) in op.requires.iter().zip(ctx.step.evidence_sources()) {
        locate(origin.group.as_str(), path)?;
    }
    if op
        .initiator
        .as_ref()
        .is_some_and(|o| !groups.contains_key(o.group.as_str()))
        || ctx.step.evidence_sources().len() != op.requires.len()
        || op.settings != ctx.step.settings
        || !op.activity.human()
    {
        return Err(Error::Incompatible);
    }
    let collections = nested::sources(&ctx, &fields)?;
    let deadline = ctx
        .process
        .timers
        .get(&ctx.step.id)
        .map(|t| i64::try_from(t.seconds).map_err(|_| Error::Incompatible))
        .transpose()?;
    let timeout = Duration::from_millis(ctx.binding.attempt_timeout_milliseconds);
    let group = group::Group::selected(&ctx)?;
    let client = CaseworkClient::new(
        CaseworkClientConfig::new(ctx.endpoint, ctx.peer)
            .with_attempt_timeout(timeout)
            .with_connect_timeout(timeout)
            .with_maximum_mutation_retries(0),
    )
    .map_err(|_invalid_casework_connection| Error::Incompatible)?;
    let client = if config.approval_form {
        client.with_approval_form(config.binding()?)
    } else {
        client
    };
    if group.is_some()
        && (!config.answers.is_empty()
            || op.recovery.settlement != Some(registry_flow_core::Settlement::ByKey))
    {
        return Err(Error::Incompatible);
    }
    Ok(Arc::new(Office {
        group,
        config: config.clone(),
        client,
        token: ctx.token,
        profile: ctx.profile,
        binding: ctx.binding.clone(),
        operation: op.clone(),
        name: ctx.step.reference.clone(),
        process: ctx.process.id.clone(),
        step: ctx.step.id.clone(),
        deadline,
        groups,
        fields,
        collections,
        prior,
    }))
}

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Error::Invalid)
}

fn digest(value: &impl Serialize) -> Result<ContentDigest> {
    Ok(ContentDigest::for_bytes(
        &canonical_bytes(value).map_err(crate::invalid_review)?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Filing {
    subject: SubjectBinding,
    initiator: HumanIdentity,
    first_submitted_at: chrono::DateTime<chrono::Utc>,
}

/// Subject type of a case that names no filed record.
const RUN_SUBJECT: &str = "flow-run";

/// What a case is about, and who asked when a filed record proves it.
struct Case<'a> {
    subject: SubjectBinding,
    initiator: Option<HumanIdentity>,
    first_submitted_at: Option<chrono::DateTime<chrono::Utc>>,
    evidence: &'a Value,
}

fn subject_matches(evidence: &Value, subject: &SubjectBinding) -> bool {
    let revision = |field: &str| evidence[field].as_u64().filter(|n| *n > 0);
    if evidence.get("proposalId").is_none() {
        return evidence["recordType"] == subject.subject_type
            && evidence["recordId"] == subject.id
            && revision("revision").is_some_and(|n| n.to_string() == subject.version);
    }
    // A Proposal's workflow revision changes independently of its immutable
    // submission. The effect digest belongs to the latter. Never substitute
    // the licence's record identity for the Proposal reviewed by this office.
    let pinned = |key: &str| {
        evidence[key]
            .as_str()
            .is_some_and(|s| ContentDigest::parse(s).is_ok())
    };
    subject.subject_type == "proposal"
        && evidence.get("recordId").is_none()
        && evidence.get("recordType").is_none()
        && evidence["proposalId"] == subject.id
        && evidence["effectDigest"] == subject.digest.as_str()
        && revision("submissionVersion").is_some_and(|n| n.to_string() == subject.version)
        && revision("revision").is_some()
        && revision("targetRevision").is_some()
        && evidence["targetId"].as_str().is_some_and(|s| {
            uuid::Uuid::parse_str(s).is_ok_and(|id| !id.is_nil() && id.to_string() == s)
        })
        && evidence["action"]
            .as_str()
            .is_some_and(|key| LocalId::new(key).is_ok())
        && pinned("actionRevision")
        && pinned("filingDigest")
}

fn proof<'a>(protected: &'a Value, group: &str) -> Result<&'a Value> {
    let (step, _) = protected["roles"][group]
        .as_str()
        .and_then(|path| path.split_once('.'))
        .ok_or(Error::Invalid)?;
    if step == "start"
        && protected["occurrence"]["scope"]
            .as_array()
            .is_some_and(|s| !s.is_empty())
    {
        return protected["ancestorProofs"].get(group).ok_or(Error::Invalid);
    }
    protected["steps"].get(step).ok_or(Error::Invalid)
}

impl Config {
    /// All four settings name one filed record, or none of them is set.
    fn filed(&self) -> Result<Option<Filed<'_>>> {
        match (
            &self.subject,
            &self.subject_type,
            &self.initiator_issuer,
            &self.initiator_claim,
        ) {
            (Some(subject), Some(subject_type), Some(issuer), Some(claim)) => Ok(Some(Filed {
                subject,
                subject_type,
                issuer,
                claim,
            })),
            (None, None, None, None) => Ok(None),
            _ => Err(Error::Incompatible),
        }
    }

    fn binding(&self) -> Result<PolicyBinding> {
        let pin = PolicyBinding {
            id: self.policy.id.to_string(),
            version: self.policy.version.to_string(),
            digest: ContentDigest::parse(self.policy.digest.as_str())
                .map_err(|_invalid_policy_digest| Error::Incompatible)?,
        };
        pin.check()
            .map_err(|_invalid_policy_pin| Error::Incompatible)?;
        Ok(pin)
    }

    fn body(
        &self,
        step: &str,
        key: &str,
        timer: Option<i64>,
        values: &Value,
        protected: &Value,
        source: &str,
    ) -> Result<Body> {
        let filed = self.filed()?.ok_or(Error::Invalid)?;
        let evidence = &proof(protected, source)?["evidence"];
        let filing: Filing = serde_json::from_value(evidence["submission"].clone())?;
        let subject = &filing.subject;
        require(
            subject.source == self.source.as_str()
                && subject.subject_type == filed.subject_type.as_str()
                && evidence["source"] == subject.source
                && subject_matches(evidence, subject)
                && filing.initiator.issuer == filed.issuer.as_str()
                && filing.initiator.principal_claim == filed.claim.as_str()
                && protected["initiator"] == digest(&filing.initiator)?.as_str()
                && values[filed.subject.as_str()] == digest(&evidence["submission"])?.as_str(),
        )?;
        let case = Case {
            subject: filing.subject,
            initiator: Some(filing.initiator),
            first_submitted_at: Some(filing.first_submitted_at),
            evidence,
        };
        self.compose(step, key, timer, values, protected, case)
    }

    /// Without a filed record the case is the run. Every step and round of the
    /// run names the same subject. Nobody asked, and no filing time is known.
    fn run_body(
        &self,
        step: &str,
        key: &str,
        timer: Option<i64>,
        values: &Value,
        protected: &Value,
        run: uuid::Uuid,
    ) -> Result<Body> {
        require(self.filed()?.is_none() && !run.is_nil())?;
        let case = Case {
            subject: SubjectBinding {
                source: self.source.to_string(),
                subject_type: RUN_SUBJECT.into(),
                id: run.to_string(),
                version: "1".into(),
                digest: digest(&json!({"source":self.source,"type":RUN_SUBJECT,"id":run}))?,
            },
            initiator: None,
            first_submitted_at: None,
            evidence: &Value::Null,
        };
        self.compose(step, key, timer, values, protected, case)
    }

    fn compose(
        &self,
        step: &str,
        key: &str,
        timer: Option<i64>,
        values: &Value,
        protected: &Value,
        case: Case<'_>,
    ) -> Result<Body> {
        let mut display = json!({});
        for (property, input) in &self.display {
            if let Some(value) = values.get(input.as_str()) {
                display[property.as_str()] = value.clone();
            }
        }
        let procedure = protected["process"].as_str().ok_or(Error::Invalid)?;
        let snapshot = if self.answers.is_empty() {
            display
        } else {
            let mut answers = json!({});
            let mut used = BTreeSet::new();
            for (role, group) in &self.answers {
                let prior = proof(protected, group.as_str())?;
                let prior_body = Body::prior(prior)?;
                let answer = &prior_body.request();
                let result: ReviewResult<TimedReviewResultStatus> =
                    serde_json::from_value(prior["evidence"]["result"].clone())?;
                let receipt: ReviewAcceptance =
                    serde_json::from_value(prior["acceptance"]["binding"]["receipt"].clone())?;
                let (prior_step, _) = protected["roles"][group.as_str()]
                    .as_str()
                    .and_then(|r| r.split_once('.'))
                    .ok_or(Error::Invalid)?;
                require(
                    answer.subject == case.subject
                        && answer.initiator == case.initiator
                        && answer.first_submitted_at == case.first_submitted_at
                        && answer
                            .work
                            .as_ref()
                            .is_some_and(|w| w.procedure == procedure && w.step == prior_step)
                        && answer.policy == receipt.accepted.policy.clone().into()
                        && receipt.accepted.submission_digest == prior_body.digest(self)?
                        && used.insert(result.request_id)
                        && result.status == ReviewResultStatus::Answered,
                )?;
                prior_body.check_time(&receipt)?;
                check_result(&receipt, &result)?;
                for (target, shown) in &self.shown_files {
                    if &shown.role == role {
                        let selected = result
                            .result
                            .as_ref()
                            .map(|value| shown.source.select(value))
                            .transpose()?
                            .flatten();
                        match (selected, values.get(shown.input.as_str())) {
                            (Some((item, file)), Some(expected))
                                if expected == &json!(file.version_id) =>
                            {
                                display[target.as_str()] = item.clone();
                            }
                            (None, None) => {}
                            _ => return Err(Error::Invalid),
                        }
                    }
                }
                answers[role.as_str()] = json!({"requestId":result.request_id,
                    "resultId":result.result_id,"submissionDigest":result.submission_digest});
            }
            json!({"display":display,"answers":answers})
        };
        let request = ReviewCreateRequest {
            policy: self.binding()?.into(),
            subject: case.subject,
            requester_reference: key.into(),
            title: self.label.as_ref().map(ToString::to_string),
            first_submitted_at: case.first_submitted_at,
            initiator: case.initiator,
            work: Some(ReviewWork {
                procedure: procedure.into(),
                step: step.into(),
                round: 1,
            }),
            changed_inputs: None,
            compared_submission_digest: None,
            context: ReviewContext::Submitted { snapshot },
            result_constraints: None,
        };
        let expires_after_seconds = timer
            .map(u32::try_from)
            .transpose()
            .map_err(|_deadline_out_of_range| Error::Invalid)?;
        require(self.formal_return() == protected.get("returnReview").is_some())?;
        if !self.formal_return() {
            require(
                protected.get("requesterReference").is_none()
                    && protected.get("returnPredecessor").is_none(),
            )?;
        }
        let body = if protected.get("occurrence").is_some() {
            let mut work = ReviewWorkSubmission {
                work_id: serde_json::from_value(protected["workId"].clone())?,
                request,
                expires_after_seconds,
            };
            if self.formal_return() {
                returns::bind(self, &mut work, protected, case.evidence, key)?;
            } else {
                require(protected["round"] == 1)?;
            }
            Body::Work(work)
        } else {
            require(!self.formal_return())?;
            match expires_after_seconds {
                None => Body::Ordinary(request),
                Some(expires_after_seconds) => Body::Timed(TimedReviewCreateRequest {
                    request,
                    expires_after_seconds,
                }),
            }
        };
        body.digest(self)?;
        Ok(body)
    }
}

impl Office {
    fn submission(&self, r: &Invocation) -> Result<Body> {
        let values = &r.call["values"];
        let mut expected = json!(self.operation.settings);
        expected["step"] = json!(self.step);
        expected["operation"] = json!(self.name);
        expected["values"] = values.clone();
        require(
            !r.run.is_nil()
                && !r.operation_key.is_empty()
                && !r.binding_revision.is_empty()
                && r.destination == self.binding.destination
                && r.audience == self.binding.audience
                && r.service_role == self.binding.role
                && r.operation == self.name
                && r.step == self.step
                && r.protected["process"] == self.process
                && r.deadline_seconds == self.deadline
                && r.call == expected,
        )?;
        for (group, (step, operation)) in &self.groups {
            let actual = proof(&r.protected, group)?;
            require(
                actual["operation"] == *operation
                    && r.protected["roles"][group]
                        .as_str()
                        .and_then(|v| v.split_once('.'))
                        .is_some_and(|(s, _)| s == step),
            )?;
        }
        for (input, (step, field)) in &self.fields {
            let source = if step == "start" {
                let origin = self.operation.origins.get(input).ok_or(Error::Invalid)?;
                proof(&r.protected, origin.group.as_str())?
            } else {
                &r.protected["steps"][step]
            };
            if let Some(full) = self.collections.get(input) {
                nested::matches_projection(
                    full,
                    &self.operation.inputs[input],
                    source,
                    field,
                    values.get(input),
                )?;
            } else {
                require(values.get(input) == source["output"].get(field))?;
            }
        }
        require(
            r.protected.get("occurrence").is_some()
                == (self.operation.recovery.settlement
                    == Some(registry_flow_core::Settlement::ByKey)),
        )?;
        if let Some(initiator) = &self.operation.initiator {
            require(
                proof(&r.protected, initiator.group.as_str())?["output"][&initiator.field]
                    == r.protected["initiator"],
            )?;
        }
        require(
            values
                .as_object()
                .is_some_and(|v| v.keys().all(|k| self.operation.inputs.contains_key(k))),
        )?;
        for (name, field) in &self.operation.inputs {
            require(
                values
                    .get(name)
                    .map_or(field.optional, |v| field.accepts(v)),
            )?;
        }
        let (step, key, timer) = (&self.step, &r.operation_key, r.deadline_seconds);
        let body = match &self.operation.initiator {
            Some(initiator) => self.config.body(
                step,
                key,
                timer,
                values,
                &r.protected,
                initiator.group.as_str(),
            ),
            None => self
                .config
                .run_body(step, key, timer, values, &r.protected, r.run),
        }?;
        match &self.group {
            Some(selected) => selected.bind(body, &self.config, &r.protected),
            None => Ok(body),
        }
    }
}

/// The exact submission is protected evidence. A timed envelope can never
/// be interpreted as an ordinary submission if expiry support is unavailable.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum Body {
    Work(ReviewWorkSubmission),
    Timed(TimedReviewCreateRequest),
    Ordinary(ReviewCreateRequest),
}
impl Body {
    /// Only the v2 envelope carries an independently allocated work ID.
    /// Decoding a legacy submission here must never discard that requirement.
    pub(crate) fn prior(prior: &Value) -> Result<Self> {
        let raw = &prior["evidence"]["request"];
        let body: Body = serde_json::from_value(raw.clone())?;
        require(serde_json::to_value(&body)? == *raw)?;
        match (&body, prior.get("occurrence")) {
            (Self::Work(work), Some(occurrence)) => {
                let name = work.request.work.as_ref().ok_or(Error::Invalid)?;
                if prior.get("returnReview").is_some() {
                    returns::identity(
                        work,
                        prior,
                        prior["operationKey"].as_str().ok_or(Error::Invalid)?,
                    )?;
                } else {
                    require(
                        prior["workId"] == json!(work.work_id)
                            && prior["round"] == 1
                            && name.round == 1
                            && prior["procedure"] == name.procedure
                            && occurrence["step"] == name.step
                            && prior.get("requesterReference").is_none()
                            && prior["operationKey"] == work.request.requester_reference,
                    )?;
                }
            }
            (Self::Work(_), _) | (_, Some(_)) => return Err(Error::Invalid),
            _ => {}
        }
        Ok(body)
    }

    /// The available-until timestamp becomes known only at settlement.
    /// Keep it with that result, so concurrent acceptance and close replies
    /// produce one identical admission binding.
    fn stable_receipt(&self, receipt: &ReviewAcceptance) -> ReviewAcceptance {
        let mut stable = receipt.clone();
        if matches!(self, Self::Work(_)) {
            stable.available_until = None;
        }
        stable
    }

    pub(crate) fn request(&self) -> &ReviewCreateRequest {
        match self {
            Self::Work(work) => &work.request,
            Self::Timed(t) => &t.request,
            Self::Ordinary(o) => o,
        }
    }

    fn seconds(&self) -> Option<u32> {
        match self {
            Self::Work(work) => work.expires_after_seconds,
            Self::Timed(t) => Some(t.expires_after_seconds),
            Self::Ordinary(_) => None,
        }
    }

    fn digest(&self, c: &Config) -> Result<ContentDigest> {
        self.submission_digest(c.producer_id.as_str(), c.source.as_str())
    }

    pub(crate) fn submission_digest(&self, producer: &str, source: &str) -> Result<ContentDigest> {
        match self {
            Self::Work(work) => work_submission_digest(producer, source, work),
            Self::Timed(t) => timed_submission_digest(producer, source, t),
            Self::Ordinary(o) => submission_digest(producer, source, o),
        }
        .map_err(crate::invalid_review)
    }

    pub(crate) fn check_time(&self, receipt: &ReviewAcceptance) -> Result<()> {
        receipt.check().map_err(crate::invalid_review)?;
        match (self.seconds(), receipt.timed_binding()) {
            (Some(seconds), Some(timed)) => {
                timed.check_duration(seconds).map_err(crate::invalid_review)
            }
            (None, None) => Ok(()),
            _ => Err(Error::Invalid),
        }
    }

    fn check(&self, c: &Config, receipt: &ReviewAcceptance) -> Result<()> {
        self.check_time(receipt)?;
        let accepted = &receipt.accepted;
        require(
            accepted.policy == c.binding()?
                && self.request().policy == accepted.policy.clone().into()
                && accepted.subject == self.request().subject
                && accepted.submission_digest == self.digest(c)?,
        )
    }
}

pub(crate) fn check_result<S: Copy + Into<TimedReviewResultStatus>>(
    receipt: &ReviewAcceptance,
    result: &ReviewResult<S>,
) -> Result<()> {
    check_result_form(receipt, result, None)
}
fn check_result_form<S: Copy + Into<TimedReviewResultStatus>>(
    receipt: &ReviewAcceptance,
    result: &ReviewResult<S>,
    form: Option<&PolicyBinding>,
) -> Result<()> {
    result
        .check_with_approval_form(form)
        .map_err(crate::invalid_review)?;
    let expected = &receipt.accepted;
    require(
        result.request_id == expected.request_id
            && result.subject == expected.subject
            && result.policy == expected.policy
            && result.submission_digest == expected.submission_digest
            && result.completed_at >= receipt.created_at
            && (result.status.into() == TimedReviewResultStatus::Expired)
                == receipt.due_at.is_some_and(|due| result.completed_at >= due)
            && receipt
                .available_until
                .is_none_or(|until| until == result.available_until),
    )
}
