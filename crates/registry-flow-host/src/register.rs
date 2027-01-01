// SPDX-License-Identifier: Apache-2.0
//! BReg's public, caller-filtered contract is the only source of register
//! authority. Each checked step has an immutable independent installation.
use crate::{binding::Context, caller::Caller};
use registry_breg_client::{
    BRegMetadata, BRegOperationKind, BaseRegistryClient, BaseRegistryClientConfig,
    BaseRegistryClientError,
};
use registry_flow::{Acceptance, Binding, Error, Invocation, Mode, Observation, Owner, Result};
use registry_flow_core::{Activity, Basis, Field, Fields, Mapping, Method, Operation, Type};
use registry_platform_httputil::client::TokenProvider;
use registry_platform_yaml::{Digest, ExternalId, LocalId, UniqueList, Url};
use registry_review_protocol::{canonical_bytes, ContentDigest, HumanIdentity, SubjectBinding};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use uuid::Uuid;

mod config;
pub use config::Config;
use config::*;
mod action;
mod approval;
#[cfg(test)]
mod change_tests;
mod collection;
pub(crate) mod commands;
#[cfg(test)]
mod group_tests;
mod proposal;
mod read;
mod refusal;
#[cfg(test)]
mod refusal_tests;
pub(crate) use read::subject_digest;
#[cfg(test)]
mod tests;

const MAX_REVISION: u64 = 9_007_199_254_740_991;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Submission {
    subject: SubjectBinding,
    initiator: HumanIdentity,
    first_submitted_at: chrono::DateTime<chrono::Utc>,
}

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Error::Invalid)
}

fn check_id(value: &str) -> Result<()> {
    require(Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value))
}

fn digest(value: &impl Serialize) -> Result<ContentDigest> {
    Ok(ContentDigest::for_bytes(
        &canonical_bytes(value).map_err(crate::invalid_review)?,
    ))
}

/// Only a problem with a code of the register is its own word. Any other answer
/// can come from something in front of it, which may add a trace too. It says
/// nothing about a request that may have arrived.
pub(crate) fn foreign(error: &BaseRegistryClientError) -> bool {
    match error {
        BaseRegistryClientError::Protocol { status, .. }
        | BaseRegistryClientError::UnrecognizedProblem { status, .. } => {
            crate::foreign_answer(*status);
            true
        }
        _ => false,
    }
}

/// The register itself refused the account of a write. It checks the account
/// before it writes anything, so this write took nothing. An answer without a
/// code of the register can come from something in between.
fn not_allowed(status: Option<u16>, code: Option<registry_breg_client::BRegProblemCode>) -> bool {
    matches!(status, Some(401 | 403)) && code.is_some_and(|code| Some(code.status()) == status)
}

pub(crate) fn breg_error(error: BaseRegistryClientError) -> Error {
    if let BaseRegistryClientError::Token(missing) = error {
        return crate::no_token(missing);
    }
    match error.status() {
        _ if foreign(&error) => Error::Unavailable,
        Some(401) => Error::Unauthenticated,
        Some(403 | 404) => Error::Denied,
        Some(408 | 429 | 500..=599) => Error::Unavailable,
        _ if error.is_outcome_unknown()
            || matches!(error, BaseRegistryClientError::Transport { .. }) =>
        {
            Error::Unavailable
        }
        _ => Error::Invalid,
    }
}

fn declare<'a>(
    seen: &mut BTreeSet<&'a str>,
    outputs: &Fields,
    name: &'a str,
    kind: Type,
) -> Result<()> {
    require(
        seen.insert(name)
            && outputs
                .get(name)
                .is_some_and(|field| field.kind == kind && field.basis == Basis::Confirmed),
    )
}

fn check_status(op: &Operation, status: &LocalId) -> Result<()> {
    require(op.outputs.get("status").is_some_and(|field| {
        field.kind == Type::Code
            && field.basis == Basis::Confirmed
            && !field.optional
            && field.codes.len() == 1
            && field.accepts(&json!(status))
    }))
}

struct Register {
    config: Config,
    process: String,
    step: String,
    operation: String,
    export: Operation,
    binding: Binding,
    profile: String,
    client: BaseRegistryClient,
    /// The source of the credential that `client` uses.
    token: Arc<dyn TokenProvider>,
    group: Option<approval::Group>,
    proofs: BTreeMap<String, Proof>,
    readers: BTreeMap<String, Reader>,
}

struct Reader {
    client: BaseRegistryClient,
    profile: String,
}

struct Proof {
    step: String,
    operation: String,
    group: String,
    field: String,
}

impl Proof {
    fn selected<'a>(&self, protected: &'a Value) -> Result<&'a Value> {
        let (step, representative) = protected["roles"][&self.group]
            .as_str()
            .and_then(|v| v.split_once('.'))
            .ok_or(Error::Invalid)?;
        require(step == self.step && !representative.is_empty())?;
        let source = &protected["steps"][step];
        require(
            source["operation"] == self.operation
                && source["evidence"].is_object()
                && source["output"].get(representative).is_some()
                && source["output"].get(&self.field).is_some(),
        )?;
        Ok(source)
    }
}

/// Verify the selected register handler against its immutable export.
/// Both catalogue snapshots and installation call this before any client exists.
pub(crate) fn check_contract(config: &Config, op: &Operation, provider: &str) -> Result<()> {
    require(!op.enforces_expiry)?;
    require(config.has_one_operation())?;
    match (op.activity, &config.read, &config.action) {
        (Activity::ReadRecord, None, None) if op.recovery.method == Method::Read => {
            if let Some(proposal) = &config.proposal {
                proposal.check(op, provider)?;
            } else {
                config
                    .collection
                    .as_ref()
                    .ok_or(Error::Incompatible)?
                    .check(op, provider)?;
            }
        }
        (Activity::ReadRecord, Some(read), None) if op.recovery.method == Method::Read => {
            read.check(op)?;
            check_resource(
                &op.inputs[read.record_id.as_str()],
                provider,
                read.record_type.as_str(),
            )?;
            if let Some(identity) = &read.identity {
                check_resource(
                    &op.outputs[identity.as_str()],
                    provider,
                    read.record_type.as_str(),
                )?;
            }
        }
        (Activity::RunRegistryAction, None, Some(action))
            if op.recovery.method == Method::Lookup =>
        {
            action.check(op)?;
            for effect in action.effects.values() {
                if let Some(id) = &effect.record_id {
                    check_resource(
                        &op.outputs[id.as_str()],
                        provider,
                        effect.record_type.as_str(),
                    )?;
                }
            }
        }
        _ => return Err(Error::Incompatible),
    }
    Ok(())
}

pub(crate) fn install(config: &Config, ctx: Context<'_>) -> Result<Arc<dyn Owner>> {
    let op = ctx.operation;
    let provider = ctx.binding.destination.as_str();
    require(ctx.step.settings == op.settings)?;
    check_contract(config, op, provider)?;
    let build = |url, token| {
        BaseRegistryClient::new(
            BaseRegistryClientConfig::new(url, ctx.peer)
                .with_token_provider(token)
                .with_maximum_mutation_retries(0),
        )
        .map_err(|_invalid_register_connection| Error::Incompatible)
    };
    let mut proofs = BTreeMap::new();
    let mut readers = BTreeMap::new();
    let mut group = None;
    if let Some(action) = &config.action {
        for (api, target) in &action.targets {
            let key = action.inputs[api].as_str();
            let proof = source(&ctx, key, Activity::ReadRecord)?;
            let connection = ctx
                .connections
                .get(&proof.operation)
                .ok_or(Error::Incompatible)?;
            require(
                connection.endpoint == ctx.endpoint
                    && connection.binding.destination == ctx.binding.destination
                    && connection.binding.audience == ctx.binding.audience,
            )?;
            let producer = ctx
                .plan
                .operation(&ctx.process.steps[&proof.step])
                .ok_or(Error::Incompatible)?;
            check_resource(
                &producer.outputs[&proof.field],
                provider,
                target.record_type.as_str(),
            )?;
            readers.insert(
                api.to_string(),
                Reader {
                    client: build(connection.endpoint.clone(), connection.token.clone())?,
                    profile: connection.profile.clone(),
                },
            );
            proofs.insert(key.to_owned(), proof);
        }
        if let Some(approval) = &action.approval {
            let subject = source(&ctx, approval.subject.as_str(), Activity::ReadRecord)?;
            let target = &proofs[action.inputs[&approval.target].as_str()];
            require(
                subject.step == target.step
                    && subject.group == target.group
                    && subject.field != target.field,
            )?;
            proofs.insert(approval.subject.to_string(), subject);
            let receipt = approval.receipt.as_str();
            let proof = source(&ctx, receipt, Activity::RequestDecision)?;
            let review = ctx
                .plan
                .operation(&ctx.process.steps[&proof.step])
                .ok_or(Error::Incompatible)?;
            group = approval.group(review, op)?;
            proofs.insert(receipt.to_owned(), proof);
            for role in approval.answers.values() {
                let mut matching = op
                    .requires
                    .iter()
                    .zip(ctx.step.evidence_sources())
                    .filter(|(origin, _)| origin.group == *role);
                let (_, mapped) = matching.next().ok_or(Error::Incompatible)?;
                let (step, field) = mapped.split_once('.').ok_or(Error::Incompatible)?;
                let producer = ctx.process.steps.get(step).ok_or(Error::Incompatible)?;
                require(
                    matching.next().is_none()
                        && ctx
                            .plan
                            .operation(producer)
                            .is_some_and(|op| op.activity == Activity::AskAnOffice),
                )?;
                require(
                    proofs
                        .insert(
                            role.to_string(),
                            Proof {
                                step: step.to_owned(),
                                field: field.to_owned(),
                                operation: producer.reference.clone(),
                                group: role.to_string(),
                            },
                        )
                        .is_none(),
                )?;
            }
        }
    }
    Ok(Arc::new(Register {
        config: config.clone(),
        process: ctx.process.id.clone(),
        step: ctx.step.id.clone(),
        operation: ctx.step.reference.clone(),
        export: op.clone(),
        binding: ctx.binding.clone(),
        profile: ctx.profile,
        client: build(ctx.endpoint, ctx.token.clone())?,
        token: ctx.token,
        group,
        proofs,
        readers,
    }))
}

fn check_resource(field: &Field, source: &str, record_type: &str) -> Result<()> {
    let field = serde_json::to_value(field)?;
    if let Some(resource) = field.get("resource") {
        require(
            resource["source"] == source
                && resource["kind"] == "record"
                && resource["name"] == record_type,
        )?;
    }
    Ok(())
}

fn source(ctx: &Context<'_>, input: &str, activity: Activity) -> Result<Proof> {
    let Some(Mapping::From(mapped)) = ctx.step.inputs.get(input) else {
        return Err(Error::Incompatible);
    };
    let mapped = ctx
        .process
        .direct_source(mapped)
        .ok_or(Error::Incompatible)?;
    let (step, field) = mapped.split_once('.').ok_or(Error::Incompatible)?;
    let producer = ctx.process.steps.get(step).ok_or(Error::Incompatible)?;
    let origin = ctx
        .operation
        .origins
        .get(input)
        .ok_or(Error::Incompatible)?;
    let op = ctx.plan.operation(producer).ok_or(Error::Incompatible)?;
    require(
        op.activity == activity
            && field == origin.field
            && op
                .outputs
                .get(field)
                .is_some_and(|f| f.kind == Type::Reference && f.basis == Basis::Confirmed),
    )?;
    Ok(Proof {
        step: step.to_owned(),
        operation: producer.reference.clone(),
        group: origin.group.to_string(),
        field: field.to_owned(),
    })
}

impl Register {
    fn values<'a>(&self, request: &'a Invocation) -> Result<&'a Value> {
        let values = &request.call["values"];
        let mut call = json!(self.export.settings);
        call["step"] = json!(self.step);
        call["operation"] = json!(self.operation);
        call["values"] = values.clone();
        require(
            !request.run.is_nil()
                && request.protected["process"] == self.process
                && request.step == self.step
                && request.operation == self.operation
                && request.call == call
                && request.service_role == self.binding.role
                && request.destination == self.binding.destination
                && request.audience == self.binding.audience
                && request.deadline_seconds.is_none()
                && !request.binding_revision.is_empty()
                && !request.operation_key.is_empty(),
        )?;
        validate(&self.export.inputs, values)?;
        Ok(values)
    }

    async fn metadata(&self, client: &BaseRegistryClient, profile: &str) -> Result<BRegMetadata> {
        let response = client
            .registry_contract(Some(profile))
            .await
            .map_err(breg_error)?;
        if self.config.action.is_some()
            && self.export.recovery.settlement == Some(registry_flow_core::Settlement::ByKey)
            && !response.metadata.supports_action_settlement()
        {
            return Err(Error::Incompatible);
        }
        let meta = response.value;
        if meta.registry_identifier() != self.config.source.as_str()
            || meta.registry_revision() != self.config.registry_revision.as_str()
        {
            return Err(Error::Incompatible);
        }
        Ok(meta)
    }

    async fn attempt(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Result<Observation> {
        require(
            (matches!(mode, Mode::Dispatch | Mode::Lookup)
                || mode == Mode::Close
                    && self.config.action.is_some()
                    && self.export.recovery.settlement
                        == Some(registry_flow_core::Settlement::ByKey))
                && accepted.is_none(),
        )?;
        let values = self.values(request)?;
        let mut result = if let Some(action) = &self.config.action {
            action.observe(self, request, mode).await?
        } else if let Some(proposal) = &self.config.proposal {
            proposal.observe(self, values).await?
        } else {
            self.preflight().await?;
            if let Some(collection) = &self.config.collection {
                collection.observe(self, values).await?
            } else {
                self.config
                    .read
                    .as_ref()
                    .ok_or(Error::Incompatible)?
                    .observe(self, values)
                    .await?
            }
        };
        if let Observation::Confirmed { output, .. } = &mut result {
            validate_projection(&self.export.outputs, output)?
        }
        Ok(result)
    }
}

/// Normalize owner date-times without changing the protected evidence.
pub(crate) fn project_instant(value: &Value) -> Result<Value> {
    let timestamp = value.as_str().ok_or(Error::Invalid)?;
    // Chrono truncates digits beyond nanoseconds. Refuse lossy
    // conversions instead of accepting a different instant.
    if timestamp
        .split_once('.')
        .is_some_and(|(_, fraction)| fraction.bytes().take_while(u8::is_ascii_digit).count() > 9)
    {
        return Err(Error::Invalid);
    }
    let instant = chrono::DateTime::parse_from_rfc3339(timestamp)
        .map_err(|_invalid_owner_timestamp| Error::Invalid)?;
    Ok(Value::String(
        instant
            .to_utc()
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
    ))
}

/// BReg date-time fields may use a numeric offset. Canonicalize only
/// typed, returned values. Preserve the native row for the subject digest,
/// and keep Flow input validation strict for caller-provided values.
fn validate_projection(fields: &Fields, value: &mut Value) -> Result<()> {
    for (name, field) in fields.iter() {
        let Some(v) = value.get_mut(name) else {
            continue;
        };
        match field.kind {
            Type::Instant => *v = project_instant(v)?,
            Type::Collection => {
                let items = field.items.as_ref().ok_or(Error::Incompatible)?;
                for item in v.as_array_mut().ok_or(Error::Invalid)? {
                    validate_projection(items, item)?;
                }
            }
            _ => {}
        }
    }
    validate(fields, value)
}

fn validate(fields: &Fields, value: &Value) -> Result<()> {
    let object = value.as_object().ok_or(Error::Invalid)?;
    require(
        object.keys().all(|k| fields.contains_key(k))
            && fields.iter().all(|(name, field)| {
                let applies = field.on.is_empty()
                    || field.on.iter().any(|code| value["status"] == code.as_str());
                match value.get(name) {
                    Some(v) => applies && field.accepts(v),
                    None => !applies || field.optional,
                }
            }),
    )
}

#[async_trait::async_trait]
impl Owner for Register {
    async fn preflight(&self) -> Result<()> {
        if let Some(action) = &self.config.action {
            action.grant(self, &self.client).await?;
            action.check_readers(self).await.map(|_| ())
        } else {
            let meta = self.metadata(&self.client, &self.profile).await?;
            if let Some(proposal) = &self.config.proposal {
                proposal.grant(&meta, &self.profile, &self.export)
            } else if let Some(collection) = &self.config.collection {
                collection.grant(&meta, &self.profile, &self.export)
            } else {
                self.config.read.as_ref().ok_or(Error::Incompatible)?.grant(
                    &meta,
                    &self.profile,
                    &self.export.outputs,
                )
            }
        }
    }

    async fn permits(&self, request: &Invocation) -> bool {
        self.access(request).await.is_ok()
    }

    async fn access(&self, request: &Invocation) -> Result<()> {
        self.values(request)?;
        if let Some(action) = &self.config.action {
            action.command(self, request)?;
            if request.protected.get("prepared").is_some()
                && Caller::current(&self.token).await?.changed(request)
            {
                // The register is not asked for this request, whatever this
                // account may do. The attempt says so.
                return Ok(());
            }
        }
        self.preflight().await
    }

    async fn prepare(&self, request: &Invocation) -> Result<Option<Value>> {
        self.values(request)?;
        if let Some(action) = &self.config.action {
            action.prepare(self, request).await.map(Some)
        } else {
            Ok(None)
        }
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        match self.attempt(request, mode, accepted).await {
            Ok(observed) => observed,
            Err(error) => crate::failed_attempt(error),
        }
    }
}
