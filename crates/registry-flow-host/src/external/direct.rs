// SPDX-License-Identifier: Apache-2.0
//! A direct operation is scoped to one installed variant. Only the worker
//! decides when to dispatch, look up an uncertain effect, or settle a key.
use super::over_limit;
type Context<'a> = crate::binding::Context<'a, Option<Url>, Option<Arc<dyn TokenProvider>>>;
use crate::caller::Caller;
use registry_flow::{
    Acceptance, Binding, Error, Invocation, Kind, Mode, Observation, Owner, Result,
};
use registry_flow_core::{
    external::{self, Destination, Effect, HttpMapping, HttpWhen, Rendered},
    Activity, Basis, Fields, Method, Occurrence, Protection, Recovery, Settings,
};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::{sha256_uri, DestinationTransport, PrivateRanges, SecretReference};
use registry_platform_httputil::{self as http, destination, PeerPolicy, TokenProvider};
use registry_platform_yaml::{BoundedU32, LocalId, UniqueList};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use url::Url;

mod files;
mod policy;
mod protocol;
mod transport;
#[cfg(test)]
pub(crate) use files::unreadable;
use files::{FileGrant, Files};
pub(crate) use policy::Config;
use policy::{Authentication, Limits, Network};
use transport::Exchange;

fn digest(value: &impl Serialize) -> Result<String> {
    canonicalize_json(&serde_json::to_value(value)?)
        .map(|b| sha256_uri(&b))
        .map_err(|_noncanonical_request_evidence| Error::Invalid)
}

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Error::Incompatible)
}

/// The operator can raise only the limit of the installation. An equal limit of
/// the approved package stays in force, and what exceeds it breaks the contract.
fn raisable(approved: Option<BoundedU32<1, 1048576>>, in_force: usize) -> bool {
    approved.is_none_or(|limit| limit.get() as usize > in_force)
}

pub(super) struct Direct {
    named: bool,
    config: Config,
    limits: Limits,
    procedure: String,
    step: String,
    operation: String,
    institution: String,
    project: String,
    revision: String,
    binding: Binding,
    profile: String,
    settings: Settings,
    mapping: HttpMapping,
    inputs: Fields,
    outputs: Fields,
    origin: Option<Url>,
    token: Option<Arc<dyn TokenProvider>>,
    peer: PeerPolicy,
    roots: Vec<reqwest::Certificate>,
    policy_digest: String,
    files: Files,
}

pub(crate) fn check_contract(
    config: &Config,
    op: &registry_flow_core::Operation,
    origin: Option<&Url>,
) -> Result<Limits> {
    let mapping = op.direct_http().ok_or(Error::Incompatible)?;
    let named = op.activity == Activity::CallExternal;
    let limits = config.check(mapping, &op.inputs, &op.recovery, origin)?;
    mapping
        .validate(&op.inputs, &op.outputs, &op.recovery)
        .map_err(|_invalid_http_mapping| Error::Incompatible)?;
    require(op.recipient == config.recipient && op.purpose == config.purpose)?;
    let verified = op
        .outputs
        .iter()
        .filter(|(_, f)| f.basis == Basis::Confirmed)
        .map(|(k, _)| k)
        .collect::<Vec<_>>();
    require(
        verified.len() == config.verified_fields.len()
            && verified
                .iter()
                .all(|key| config.verified_fields.contains(*key))
            && (verified.is_empty()
                || named && config.protected() && mapping.after_budget.is_none())
            && (named
                || config
                    .protocol
                    .as_ref()
                    .is_none_or(|p| p.acceptance_seconds.is_none()))
            && (!named || !mapping.responses.contains_key("202")),
    )?;
    Ok(limits)
}

pub(crate) fn install(
    config: &Config,
    package: &registry_flow::Package,
    ctx: Context<'_>,
) -> Result<Arc<dyn Owner>> {
    Ok(Arc::new(build(config, package, ctx)?))
}

pub(super) fn build(
    config: &Config,
    package: &registry_flow::Package,
    ctx: Context<'_>,
) -> Result<Direct> {
    let op = ctx.operation;
    let mapping = op.direct_http().ok_or(Error::Incompatible)?;
    let named = op.activity == Activity::CallExternal;
    let b = ctx.binding;
    let r = &op.recovery;
    let origin = ctx.endpoint.as_ref();
    let limits = check_contract(config, op, origin)?;
    require(
        matches!(op.activity, Activity::CallExternal | Activity::HttpRequest)
            && config.protected() == ctx.token.is_some()
            && op.native.is_none()
            && op.exclusive_key.is_none()
            && !op.enforces_expiry
            && !op.deadline_required
            && !b.owner_expiry
            && package.bindings.get(&ctx.step.reference) == Some(b)
            && ctx.step.settings == op.settings
            && !ctx.profile.is_empty()
            && b.kind
                == if mapping.effect == Effect::Read {
                    Kind::Read
                } else {
                    Kind::Other
                }
            && b.business_uniqueness == (r.protection == Protection::BusinessKey)
            && i64::from(b.maximum_attempts) == i64::from(r.maximum_attempts.get())
            && b.retry_delay_seconds == i64::from(r.retry_delay_seconds.get())
            && b.recovery_seconds == i64::from(r.window_seconds.get())
            && b.receipt_seconds == i64::from(r.evidence_seconds.get())
            && u64::from(config.attempt_timeout_milliseconds.get())
                <= b.attempt_timeout_milliseconds
            && b.attempt_timeout_milliseconds <= 60_000,
    )?;
    let files = Files::install(config, package, &ctx, limits.request)?;
    let roots = config.roots(&ctx.resolver)?;
    let policy_digest = digest(&(
        config,
        origin.map(Url::as_str),
        &ctx.profile,
        mapping,
        &op.inputs,
        &op.outputs,
        r,
    ))?;
    Ok(Direct {
        named,
        config: config.clone(),
        limits,
        procedure: ctx.process.id.clone(),
        step: ctx.step.id.clone(),
        operation: ctx.step.reference.clone(),
        institution: package.institution.clone(),
        project: package.project.clone(),
        revision: package.binding_revision()?,
        binding: b.clone(),
        profile: ctx.profile,
        settings: op.settings.clone(),
        mapping: mapping.clone(),
        inputs: op.inputs.clone(),
        outputs: op.outputs.clone(),
        origin: origin.cloned(),
        token: ctx.token,
        peer: ctx.peer,
        roots,
        policy_digest,
        files,
    })
}

struct Command {
    rendered: Rendered,
    target: Url,
    digest: String,
    versions: BTreeMap<String, files::Version>,
}

impl Command {
    fn prepared(&self) -> Value {
        json!({"requestDigest":self.digest})
    }

    /// Whether this is the prepared request, whatever account it names.
    fn matches(&self, saved: &Value) -> bool {
        let mut saved = saved.clone();
        if let Some(saved) = saved.as_object_mut() {
            saved.remove("caller");
        }
        saved == self.prepared()
    }
}

impl Direct {
    fn command(&self, r: &Invocation) -> Result<Command> {
        let occurrence: Occurrence = serde_json::from_value(r.protected["occurrence"].clone())
            .map_err(|_invalid_protected_occurrence| Error::Denied)?;
        let key = occurrence
            .effect(
                &self.institution,
                &self.project,
                &self.operation,
                &self.binding.destination,
                "business",
            )
            .map_err(|_invalid_http_key| Error::Denied)?;
        let mut call = json!(&self.settings);
        call["operation"] = json!(self.operation);
        call["step"] = json!(self.step);
        call["values"] = r.call["values"].clone();
        if r.run.is_nil()
            || occurrence.run != r.run.to_string()
            || occurrence.step != self.step
            || r.step != self.step
            || r.protected["step"] != self.step
            || r.protected["process"] != self.procedure
            || r.protected["procedure"] != self.procedure
            || r.operation != self.operation
            || r.operation_key != key
            || r.binding_revision != self.revision
            || r.destination != self.binding.destination
            || r.audience != self.binding.audience
            || r.service_role != self.binding.role
            || r.deadline_seconds.is_some()
            || call != r.call
        {
            return Err(Error::Denied);
        }
        let rendered = self
            .mapping
            .render(&self.inputs, &r.call["values"], &key)
            .map_err(|_invalid_request_projection| Error::Invalid)?;
        let target = self.target(&rendered)?;
        let versions = self.files.versions(self, r)?;
        // Includes the approved mapping, original inputs, endpoint, purpose
        // and exact file releases. Never persist bearer material or wire data.
        let digest = digest(&(
            "flow.direct-http/1",
            &self.policy_digest,
            &self.revision,
            &key,
            &call,
            &versions,
        ))?;
        let command = Command {
            rendered,
            target,
            digest,
            versions,
        };
        if r.protected
            .get("prepared")
            .is_some_and(|s| !command.matches(s))
        {
            return Err(Error::Denied);
        }
        Ok(command)
    }

    async fn bearer(&self) -> Result<Option<http::BearerToken>> {
        let Some(token) = &self.token else {
            return Ok(None);
        };
        token
            .bearer_token()
            .await
            .map(Some)
            .map_err(crate::no_token)
    }

    async fn attempt(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
        left: &AtomicBool,
    ) -> Result<Observation> {
        let command = self.command(r)?;
        if r.protected.get("prepared").is_none() {
            return Err(Error::Denied);
        }
        let attempt = r.protected.get("dispatchAttempt").and_then(Value::as_u64);
        match mode {
            Mode::Dispatch if accepted.is_none() => {
                if self.mapping.effect == Effect::Write {
                    let n = attempt.ok_or(Error::Denied)?;
                    if n == 0
                        || n > self.binding.maximum_attempts as u64
                        || n > 1 && !self.binding.business_uniqueness
                    {
                        return Err(Error::Denied);
                    }
                }
            }
            Mode::Lookup | Mode::Close if self.config.protocol.is_some() => {}
            Mode::Lookup | Mode::Close if self.mapping.effect == Effect::Write => {
                return Ok(Observation::Unknown)
            }
            _ => return Err(Error::Invalid),
        }
        let proof = protocol::Proof {
            key: &r.operation_key,
            digest: command.digest.clone(),
            mode,
            first: attempt == Some(1),
            accepted,
        };
        proof.check_prior(self)?;
        let approved = self.mapping.limits.as_ref();
        match self.exchange(command, r, mode, left).await? {
            Exchange::Answered(response) => self.judge(&proof, response),
            Exchange::OtherAccount => Ok(Observation::OtherAccount),
            Exchange::RequestOverLimit => {
                let limit = self.limits.request;
                over_limit(&self.operation, "maximumRequestBytes", limit);
                require(
                    mode != Mode::Dispatch
                        || raisable(approved.and_then(|l| l.maximum_request_bytes), limit),
                )?;
                // `left` tells whether an earlier hop reached the partner. For
                // a lookup or a close the write itself may have arrived.
                Err(Error::Unavailable)
            }
            Exchange::AnswerOverLimit => {
                let limit = self.limits.response;
                over_limit(&self.operation, "maximumResponseBytes", limit);
                require(
                    self.mapping.effect == Effect::Write
                        || raisable(approved.and_then(|l| l.maximum_response_bytes), limit),
                )?;
                Ok(Observation::Unknown)
            }
        }
    }

    fn judge(
        &self,
        proof: &protocol::Proof<'_>,
        response: transport::Response,
    ) -> Result<Observation> {
        let status = response.status;
        proof.observe(self, response).map_err(|e| {
            if self.config.protocol.is_some() {
                // The partner repeated the key, so these are its own words.
                e
            } else {
                super::unread(e, status)
            }
        })
    }

    /// What one answer says about a first send or a question, without a connection.
    #[cfg(test)]
    pub(super) async fn answered(
        &self,
        r: &Invocation,
        mode: Mode,
        answer: reqwest::Response,
    ) -> Observation {
        let digest = r.protected["prepared"]["requestDigest"].as_str().unwrap();
        let proof = protocol::Proof {
            key: &r.operation_key,
            digest: digest.to_owned(),
            mode,
            first: true,
            accepted: None,
        };
        let read = async {
            match self.receive(answer, None).await? {
                transport::Reply::Answer(response) => self.judge(&proof, response),
                transport::Reply::Redirect(_) => Err(Error::Invalid),
                transport::Reply::OverLimit => Err(Error::Unavailable),
            }
        };
        observation(read.await)
    }
}

#[cfg(test)]
fn observation(result: Result<Observation>) -> Observation {
    match result {
        Ok(value) => value,
        Err(error @ (Error::Denied | Error::Unauthenticated | Error::Unavailable)) => {
            crate::failed_attempt(error)
        }
        Err(_invalid_test_observation) => Observation::Invalid,
    }
}

#[async_trait::async_trait]
impl Owner for Direct {
    fn access_profile(&self, operation: &str) -> Option<&str> {
        (operation == self.operation).then_some(self.profile.as_str())
    }

    async fn access(&self, r: &Invocation) -> Result<()> {
        self.command(r)?;
        self.bearer().await?;
        Ok(())
    }

    async fn permits(&self, r: &Invocation) -> bool {
        self.access(r).await.is_ok()
    }

    async fn prepare(&self, r: &Invocation) -> Result<Option<Value>> {
        let command = self.command(r)?;
        self.check_approved_size(&command, &r.operation_key)?;
        let mut prepared = command.prepared();
        if self.mapping.effect == Effect::Write {
            // The recipient can use tokens that name nobody. Such a request
            // names no account, and its answers count for any token.
            let caller = self.bearer().await?.map(Caller::of);
            if let Some(id) = caller.as_ref().and_then(Caller::id) {
                prepared["caller"] = json!(id);
            }
        }
        Ok(Some(prepared))
    }

    async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        let left = AtomicBool::new(false);
        let attempt = self.attempt(r, mode, accepted, &left);
        match tokio::time::timeout(self.limits.attempt, attempt).await {
            Ok(Ok(value)) => value,
            // The store of a file refused the sign-in. The partner got nothing.
            Ok(Err(Error::Unauthenticated))
                if mode == Mode::Dispatch && !left.load(Ordering::SeqCst) =>
            {
                crate::sign_in_refused(Observation::Refused)
            }
            Ok(Err(error @ (Error::Denied | Error::Unauthenticated))) => {
                crate::failed_attempt(error)
            }
            // A route for an exhausted budget is reached by counted attempts.
            Ok(Err(Error::Unavailable)) | Err(_)
                if mode == Mode::Dispatch
                    && !left.load(Ordering::SeqCst)
                    && self.mapping.after_budget.is_none() =>
            {
                Observation::NotDispatched
            }
            Ok(Err(Error::Unavailable)) | Err(_) => Observation::Unknown,
            Ok(Err(_)) => Observation::Invalid,
        }
    }
}
