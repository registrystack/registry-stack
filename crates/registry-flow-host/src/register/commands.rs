// SPDX-License-Identifier: Apache-2.0
//! BReg owns authorization, review and application. The installed binding
//! consumes a checked call and one protected producer selected by Flow.
use super::{
    breg_error, check_id, digest, read,
    refusal::{Refusal, SendError},
    require, validate, Context, MAX_REVISION,
};
use crate::caller::Caller;
use registry_breg_client::{
    BRegActionApplication, BRegActionMode, BRegMetadata, BRegProposal, BRegProposalGetBinding,
    BaseRegistryClient, BaseRegistryClientConfig,
};
use registry_flow::{Acceptance, Binding, Error, Invocation, Mode, Observation, Owner, Result};
use registry_flow_core::{
    proposal::{self, ApplicationMode, Verb, HANDLE},
    Activity, Basis, Mapping, Operation, Type,
};
use registry_platform_yaml::{BoundedU32, Digest, ExternalId, LocalId};
use registry_review_protocol::ContentDigest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

mod receipt;
#[cfg(test)]
mod tests;
mod wait;
mod write;

#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "ProposalBinding")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Config {
    source: LocalId,
    registry_revision: Digest,
    action: LocalId,
    definition_revision: Digest,
    version: ExternalId,
    /// Exact exported command name, or wait for a read-only observation.
    operation: LocalId,
    maximum_bytes: BoundedU32<1, 8388608>,
}

impl Config {
    /// The installed action is the one the exported contract was written for.
    pub(crate) fn matches_pin(&self, pin: &registry_flow_core::export::Native) -> bool {
        pin.project == self.source
            && pin.revision == self.registry_revision
            && pin.action_revision.as_ref() == Some(&self.definition_revision)
    }
}

pub(crate) fn check_contract(config: &Config, op: &Operation, provider: &str) -> Result<()> {
    proposal::validate(op, provider).map_err(|_invalid_proposal_contract| Error::Incompatible)?;
    require(
        op.settings["action"] == config.action.as_str()
            && op.settings["version"] == config.version.as_str()
            && op.proposal.as_ref().map_or("wait", |c| c.command.as_str())
                == config.operation.as_str(),
    )
}

struct Producer {
    step: String,
    operation: String,
    group: String,
    fields: Vec<(String, String)>,
    read: bool,
}

impl Producer {
    fn install(ctx: &Context<'_>) -> Result<Option<Self>> {
        let verb = ctx.operation.proposal.as_ref().map(|c| c.command);
        if verb == Some(Verb::Start) {
            return Ok(None);
        }
        let mut selected: Option<Self> = None;
        for key in HANDLE
            .into_iter()
            .chain((verb == Some(Verb::Answer)).then_some("askId"))
        {
            let Some(Mapping::From(mapped)) = ctx.step.inputs.get(key) else {
                return Err(Error::Incompatible);
            };
            let (step, field) = ctx
                .process
                .direct_source(mapped)
                .and_then(|path| path.split_once('.'))
                .ok_or(Error::Incompatible)?;
            let origin = ctx.operation.origins.get(key).ok_or(Error::Incompatible)?;
            let producer = ctx.process.steps.get(step).ok_or(Error::Incompatible)?;
            let op = ctx.plan.operation(producer).ok_or(Error::Incompatible)?;
            let connection = ctx
                .connections
                .get(&producer.reference)
                .ok_or(Error::Incompatible)?;
            let target = &ctx.operation.inputs[key];
            require(
                matches!(
                    op.activity,
                    Activity::ReadRecord | Activity::ProposalOperation | Activity::AwaitProposal
                ) && connection.endpoint == ctx.endpoint
                    && connection.binding.destination == ctx.binding.destination
                    && connection.binding.audience == ctx.binding.audience
                    && origin.field == field
                    && origin.settings == producer.settings
                    && (op.activity == Activity::ReadRecord
                        || producer.settings == ctx.operation.settings)
                    && producer
                        .reference
                        .split_once('.')
                        .is_some_and(|(_, operation)| {
                            origin.operation.as_deref() == Some(operation)
                        })
                    && op.outputs.get(field).is_some_and(|f| {
                        f.kind == target.kind
                            && f.basis == Basis::Confirmed
                            && f.resource == target.resource
                            && !f.optional
                    })
                    && (op.activity == Activity::ReadRecord || key == field)
                    && (key != "askId" || op.activity == Activity::AwaitProposal),
            )?;
            let proof = selected.get_or_insert_with(|| Self {
                step: step.to_owned(),
                operation: producer.reference.clone(),
                group: origin.group.to_string(),
                fields: Vec::new(),
                read: op.activity == Activity::ReadRecord,
            });
            require(proof.step == step && proof.group == origin.group.as_str())?;
            proof.fields.push((key.to_owned(), field.to_owned()));
        }
        Ok(selected)
    }

    fn handle(&self, request: &Invocation, config: &Config) -> Result<Handle> {
        let protected = &request.protected;
        let (step, member) = protected["roles"][&self.group]
            .as_str()
            .and_then(|s| s.split_once('.'))
            .ok_or(Error::Invalid)?;
        let prior = &protected["steps"][step];
        let output = &prior["output"];
        let evidence = &prior["evidence"];
        let values = &request.call["values"];
        require(
            step == self.step
                && prior["operation"] == self.operation
                && self.fields.iter().any(|(_, field)| field == member)
                && self.fields.iter().all(|(key, field)| {
                    values
                        .get(key)
                        .is_some_and(|v| output.get(field) == Some(v))
                })
                && evidence["source"] == config.source.as_str()
                && evidence["action"] == config.action.as_str()
                && evidence["actionRevision"] == config.definition_revision.as_str()
                && evidence["projectionDigest"] == json!(digest(output)?)
                && prior
                    .get("bindingRevision")
                    .is_none_or(|revision| *revision == request.binding_revision)
                && prior["operationKey"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
                && (if self.read {
                    prior["bindingRevision"] == request.binding_revision
                } else {
                    evidence["bindingRevision"] == request.binding_revision
                        && prior["operationKey"] == evidence["operationKey"]
                })
                && HANDLE.iter().all(|key| evidence[*key] == values[*key])
                && (values.get("askId").is_none()
                    || output["status"] == "ask-open" && evidence["askId"] == values["askId"]),
        )?;
        let id = values["proposalId"].as_str().ok_or(Error::Invalid)?;
        check_id(id)?;
        let revision = values["revision"]
            .as_u64()
            .filter(|n| (1..=MAX_REVISION).contains(n))
            .ok_or(Error::Invalid)?;
        let version = values["submissionVersion"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|v| *v != 0)
            .ok_or(Error::Invalid)?;
        let effect = match evidence.get("effectDigest") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                ContentDigest::parse(v.as_str().ok_or(Error::Invalid)?)
                    .map_err(crate::invalid_review)?,
            ),
        };
        Ok(Handle {
            id: id.to_owned(),
            revision,
            version,
            effect,
        })
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Handle {
    id: String,
    revision: u64,
    version: u32,
    effect: Option<ContentDigest>,
}

struct Commands {
    config: Config,
    process: String,
    step: String,
    operation: String,
    export: Operation,
    binding: Binding,
    profile: String,
    client: BaseRegistryClient,
    token: Arc<dyn registry_platform_httputil::client::TokenProvider>,
    producer: Option<Producer>,
    /// Seconds after which the author stops this wait. Only a wait has one.
    deadline: Option<i64>,
}

pub(crate) fn install(config: &Config, ctx: Context<'_>) -> Result<Arc<dyn Owner>> {
    check_contract(config, ctx.operation, &ctx.binding.destination)?;
    require(
        ctx.plan.capability_version.is_some()
            && ctx.step.settings == ctx.operation.settings
            && !ctx.profile.is_empty()
            && !ctx.binding.audience.is_empty()
            && !ctx.binding.role.is_empty(),
    )?;
    let producer = Producer::install(&ctx)?;
    let deadline = ctx
        .process
        .timers
        .get(&ctx.step.id)
        .map(|t| i64::try_from(t.seconds).map_err(|_| Error::Incompatible))
        .transpose()?;
    require(deadline.is_none() || ctx.operation.wait.is_some())?;
    let client = BaseRegistryClient::new(
        BaseRegistryClientConfig::new(ctx.endpoint, ctx.peer)
            .with_token_provider(ctx.token.clone())
            .with_maximum_mutation_retries(0),
    )
    .map_err(|_invalid_register_connection| Error::Incompatible)?;
    Ok(Arc::new(Commands {
        config: config.clone(),
        process: ctx.process.id.clone(),
        step: ctx.step.id.clone(),
        operation: ctx.step.reference.clone(),
        export: ctx.operation.clone(),
        binding: ctx.binding.clone(),
        profile: ctx.profile,
        client,
        token: ctx.token,
        producer,
        deadline,
    }))
}

impl Commands {
    fn check(&self, request: &Invocation) -> Result<Option<Handle>> {
        let mut call = json!(self.export.settings);
        call["step"] = json!(self.step);
        call["operation"] = json!(self.operation);
        call["values"] = request.call["values"].clone();
        require(
            !request.run.is_nil()
                && request.protected["process"] == self.process
                && request.step == self.step
                && request.operation == self.operation
                && request.call == call
                && request.service_role == self.binding.role
                && request.destination == self.binding.destination
                && request.audience == self.binding.audience
                && request.deadline_seconds == self.deadline
                && !request.binding_revision.is_empty()
                && !request.operation_key.is_empty(),
        )?;
        validate(&self.export.inputs, &call["values"])?;
        let handle = self
            .producer
            .as_ref()
            .map(|p| p.handle(request, &self.config))
            .transpose()?;
        if self.export.wait.is_some() {
            require(handle.as_ref().is_some_and(|h| h.effect.is_some()))?;
        }
        Ok(handle)
    }

    fn grant(&self, meta: &BRegMetadata) -> Result<BRegProposalGetBinding> {
        let config = &self.config;
        if meta.registry_identifier() != config.source.as_str()
            || meta.registry_revision() != config.registry_revision.as_str()
        {
            return Err(Error::Incompatible);
        }
        let mut grants = meta.proposal_actions().iter().filter(|g| {
            g.action_identifier() == config.action.as_str() && g.access_profile() == self.profile
        });
        let grant = grants.next().ok_or(Error::Denied)?;
        let permits = |name| grant.operations().iter().any(|op| op == name);
        if grants.next().is_some() || !permits("get") {
            return Err(Error::Denied);
        }
        let action = meta
            .actions()
            .iter()
            .find(|a| {
                a.identifier() == config.action.as_str() && a.access_profile() == self.profile
            })
            .ok_or(Error::Denied)?;
        require(
            action.definition_revision() == config.definition_revision.as_str()
                && action.mode() == BRegActionMode::Proposal,
        )?;
        let mode = match action.application() {
            Some(BRegActionApplication::Manual) => ApplicationMode::Manual,
            Some(BRegActionApplication::Automatic) => ApplicationMode::Automatic,
            _ => return Err(Error::Incompatible),
        };
        if let Some(wait) = self.export.wait {
            require(wait.application_mode == mode)?;
        } else {
            let command = self.export.proposal.as_ref().ok_or(Error::Incompatible)?;
            let verb = command.command;
            if verb != Verb::Start && !permits(verb.as_str())
                || verb == Verb::Retry && grant.party().is_some()
                || verb == Verb::Submit
                    && grant.party() != Some(registry_breg_client::BRegProposalPartyRole::Owner)
                || verb == Verb::Apply && mode != ApplicationMode::Manual
            {
                return Err(Error::Denied);
            }
            if matches!(verb, Verb::Start | Verb::Rebase) {
                let start = meta
                    .select_action(config.action.as_str(), &self.profile)
                    .map_err(crate::no_register_grant)?;
                if verb == Verb::Start {
                    require(start.required_condition_keys().is_empty())?;
                }
            }
            for (api, field) in &command.inputs {
                let input = action
                    .inputs()
                    .iter()
                    .find(|i| i.api_name() == api.as_str())
                    .ok_or(Error::Denied)?;
                let allowed = if verb == Verb::Start {
                    action.writable_inputs()
                } else {
                    grant.writable_inputs()
                };
                if !allowed.is_some_and(|list| list.iter().any(|id| id == input.identifier())) {
                    return Err(Error::Denied);
                }
                let declared = &self.export.inputs[field.as_str()];
                require(
                    read::schema_matches(declared, input.schema())
                        && (!input.required() || !declared.optional),
                )?;
                if declared.kind == Type::Reference {
                    let target = action
                        .reference_inputs()
                        .iter()
                        .find(|r| r.api_name() == api.as_str())
                        .ok_or(Error::Denied)?;
                    require(declared.resource.as_ref().is_some_and(|r| {
                        r.source == self.binding.destination
                            && r.kind == "record"
                            && r.name == target.target_record_type()
                    }))?;
                }
            }
        }
        meta.select_proposal_get(&self.profile)
            .map_err(crate::no_register_grant)
    }

    fn check_owner(&self, item: &BRegProposal) -> Result<()> {
        require(
            item.action_id() == self.config.action.as_str()
                && item.action_revision() == self.config.definition_revision.as_str()
                && item.submitted_action_revision().is_none()
                && item.acting_for().is_none()
                && (1..=MAX_REVISION).contains(&item.revision()),
        )
    }

    fn confirm(
        &self,
        request: &Invocation,
        output: Value,
        mut evidence: Value,
    ) -> Result<Observation> {
        validate(&self.export.outputs, &output)?;
        evidence["source"] = json!(self.config.source);
        evidence["action"] = json!(self.config.action);
        evidence["actionRevision"] = json!(self.config.definition_revision);
        evidence["operationKey"] = json!(request.operation_key);
        evidence["bindingRevision"] = json!(request.binding_revision);
        evidence["projectionDigest"] = json!(digest(&output)?);
        for key in HANDLE.into_iter().chain(["askId"]) {
            if let Some(value) = output.get(key) {
                evidence[key] = value.clone();
            }
        }
        Ok(Observation::Confirmed {
            output,
            evidence,
            completed_at: None,
        })
    }
}

struct Authority {
    client: BaseRegistryClient,
    meta: BRegMetadata,
    get: BRegProposalGetBinding,
    /// The account itself.
    caller: Option<ContentDigest>,
    /// The account with the party and the owner rule of its grant.
    actor: Option<ContentDigest>,
}

impl Commands {
    // A caller digest is a continuity check, never a grant. For one attempt
    // use exactly the credential that BReg authenticated on live metadata
    // for every subsequent read, send or receipt query. Refresh at the next
    // boundary and refuse a different issuer or subject on the original key.
    async fn authority(&self, caller: Caller) -> Result<Authority> {
        let id = caller.id().cloned();
        if self.export.proposal.is_some() && id.is_none() {
            return Err(Error::Denied);
        }
        let client = self.client.with_bearer_token(caller.token);
        let response = client
            .registry_contract(Some(&self.profile))
            .await
            .map_err(breg_error)?;
        let get = self.grant(&response.value)?;
        // Immediate Action settlement is not a Proposal capability.
        if self.export.proposal.is_some() && !response.metadata.supports_proposal_settlement()
            || (self.export.wait.is_some()
                || self
                    .export
                    .proposal
                    .as_ref()
                    .is_some_and(|c| c.command == Verb::Apply))
                && !response.metadata.supports_proposal_observation()
        {
            return Err(Error::Incompatible);
        }
        // A refresh cannot change the party selected by the grant or
        // substitute a different owner rule for the original caller.
        let actor = id.as_ref().map(|caller| {
            let grant = response.value.proposal_actions().iter().find(|g|
                g.action_identifier() == self.config.action.as_str() && g.access_profile() == self.profile
            ).ok_or(Error::Denied)?;
            digest(&json!({"caller":caller,"party":grant.party(),"ownerBinding":grant.owner_binding_digest()}))
        }).transpose()?;
        Ok(Authority {
            meta: response.value,
            get,
            caller: id,
            actor,
            client,
        })
    }

    async fn attempt(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Result<Observation> {
        require(accepted.is_none() && mode != Mode::ResumeUpload)?;
        let handle = self.check(request)?;
        let caller = Caller::current(&self.token).await?;
        if self.other_account(request, handle.as_ref(), &caller)? {
            return Ok(Observation::OtherAccount);
        }
        let auth = self.authority(caller).await?;
        if let Some(wait) = self.export.wait {
            require(request.protected.get("prepared").is_none())?;
            if mode == Mode::Close {
                // A read neither creates nor cancels a Proposal.
                return Ok(Observation::NotDispatched);
            }
            return self
                .observe_wait(request, wait, handle.as_ref().ok_or(Error::Invalid)?, &auth)
                .await;
        }
        match mode {
            Mode::Dispatch => self.dispatch(request, handle.as_ref(), &auth).await,
            // Neither lookup nor Stop can be implemented by redispatching,
            // fetching the latest resource, or issuing a cancellation.
            Mode::Lookup | Mode::Close => {
                self.receipt(request, mode, handle.as_ref(), &auth, None)
                    .await
            }
            Mode::ResumeUpload => Err(Error::Invalid),
        }
    }
}

#[async_trait::async_trait]
impl Owner for Commands {
    fn access_profile(&self, operation: &str) -> Option<&str> {
        (operation == self.operation).then_some(&self.profile)
    }

    async fn preflight(&self) -> Result<()> {
        let caller = Caller::current(&self.token).await?;
        self.authority(caller).await.map(|_| ())
    }

    async fn permits(&self, request: &Invocation) -> bool {
        self.access(request).await.is_ok()
    }

    async fn access(&self, request: &Invocation) -> Result<()> {
        let held = self.check(request)?;
        let caller = Caller::current(&self.token).await?;
        if self.other_account(request, held.as_ref(), &caller)? {
            // The register is not asked for this request, whatever this
            // account may do. The attempt says so.
            return Ok(());
        }
        let auth = self.authority(caller).await?;
        if request.protected.get("prepared").is_some() {
            require(self.export.proposal.is_some())?;
            self.reservation(request, held.as_ref(), &auth)?;
        }
        Ok(())
    }

    async fn prepare(&self, request: &Invocation) -> Result<Option<Value>> {
        require(request.protected.get("prepared").is_none())?;
        let handle = self.check(request)?;
        let caller = Caller::current(&self.token).await?;
        let auth = self.authority(caller).await?;
        if self.export.wait.is_some() {
            return Ok(None);
        }
        let checked = self
            .review(
                request,
                &auth.client,
                &auth.meta,
                &auth.get,
                handle.as_ref(),
            )
            .await?;
        self.reserve(request, handle.as_ref(), &auth, &checked)
            .map(Some)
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
