// SPDX-License-Identifier: Apache-2.0
//! The installed inspection.book v1 route is synchronous. Flow owns all
//! redelivery. A facade acknowledgement is never a terminal source receipt.
use crate::binding::Context;
use registry_flow::{
    Acceptance, Binding, Error, Invocation, Kind, Mode, Observation, Owner, Result,
};
use registry_flow_core::{
    target::Handler, Activity, Basis, Field, Mapping, Method, Occurrence, Operation, Protection,
    Settlement, Type,
};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::sha256_uri;
use registry_platform_httputil::{
    client::{ServiceBaseUrl, TokenProvider},
    PeerPolicy,
};
use registry_platform_yaml::{BoundedU32, Digest, LocalId};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

mod client;
#[cfg(test)]
pub(crate) mod tests;

/// Operator approval of the reviewed pack, live machine identity, origin
/// and source guarantee. No endpoint, credentials or retry policy in a call.
#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "AdapterConfig")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Config {
    contract_digest: Digest,
    native_binding_digest: Digest,
    guarantee_seconds: BoundedU32<1, 31536000>,
}

fn required(field: &Field, kind: Type) -> bool {
    field.basis == Basis::Confirmed
        && field.kind == kind
        && !field.optional
        && !field.allow_empty
        && !field.constant
        && !field.publish
}

pub(crate) fn check_contract(config: &Config, op: &Operation) -> Result<()> {
    let r = &op.recovery;
    let valid = op.activity == Activity::CallExternal
        && op.http.is_none()
        && !op.enforces_expiry
        && !op.deadline_required
        && op.permitted_deadline_seconds.is_none()
        && op.exclusive_key.is_none()
        && op.initiator.is_none()
        && op.requires.is_empty()
        && op.correlates.is_empty()
        && op.settings.len() == 2
        && op
            .settings
            .get("operationName")
            .is_some_and(|v| v == "inspection.book")
        && op.settings.get("version").is_some_and(|v| v == "1")
        && op.inputs.len() == 1
        && op
            .inputs
            .get("applicationRef")
            .is_some_and(|f| required(f, Type::Reference) && f.on.is_empty() && f.codes.is_empty())
        && op.origins.len() == 1
        && op.origins.get("applicationRef").is_some_and(|o| {
            !o.start
                && o.trigger.is_none()
                && o.decision.is_none()
                && o.provider.as_ref().is_some_and(|v| !v.is_empty())
                && o.operation.is_some()
                && !o.field.is_empty()
                && o.basis.is_none()
        })
        && op.outputs.len() == 2
        && op.outputs.get("status").is_some_and(|f| {
            required(f, Type::Code)
                && f.codes.len() == 2
                && f.accepts(&json!("booked"))
                && f.accepts(&json!("unavailable"))
                && f.on.is_empty()
        })
        && op.outputs.get("bookingId").is_some_and(|f| {
            required(f, Type::Reference)
                && f.on.len() == 1
                && f.on.iter().any(|v| v.as_str() == "booked")
                && f.codes.is_empty()
        })
        && r.method == Method::Lookup
        && r.protection == Protection::BusinessKey
        && r.settlement == Some(Settlement::ByKey)
        && r.reconciliation_interval_seconds.is_none()
        && r.evidence_seconds.get() >= r.window_seconds.get()
        && r.evidence_seconds.get() <= config.guarantee_seconds.get();
    valid.then_some(()).ok_or(Error::Incompatible)
}

pub(crate) fn target(config: &Config, op: &Operation) -> Result<Handler> {
    check_contract(config, op)?;
    Ok(Handler::Independent)
}

struct Source {
    step: String,
    operation: String,
    field: String,
    role: String,
}

struct Adapter {
    config: Config,
    binding: Binding,
    profile: String,
    endpoint: ServiceBaseUrl,
    peer: PeerPolicy,
    token: Arc<dyn TokenProvider>,
    process: String,
    step: String,
    operation: String,
    source: Source,
}

pub(crate) fn install(config: &Config, ctx: Context<'_>) -> Result<Arc<dyn Owner>> {
    target(config, ctx.operation)?;
    let b = ctx.binding;
    let r = &ctx.operation.recovery;
    if b.kind != Kind::Other
        || b.owner_expiry
        || !b.business_uniqueness
        || b.destination.is_empty()
        || b.role.is_empty()
        || b.audience.is_empty()
        || LocalId::new(&ctx.profile).is_err()
        || ctx.step.settings != ctx.operation.settings
        || !(1..=60000).contains(&b.attempt_timeout_milliseconds)
        || i64::from(b.maximum_attempts) != i64::from(r.maximum_attempts.get())
        || b.retry_delay_seconds != i64::from(r.retry_delay_seconds.get())
        || b.recovery_seconds != i64::from(r.window_seconds.get())
        || b.receipt_seconds != i64::from(r.evidence_seconds.get())
        || (ctx.peer == PeerPolicy::RefuseDevelopmentPeer && ctx.endpoint.scheme() != "https")
        || ctx.step.inputs.len() != 1
    {
        return Err(Error::Incompatible);
    }
    let Some(Mapping::From(input)) = ctx.step.inputs.get("applicationRef") else {
        return Err(Error::Incompatible);
    };
    let (step, field) = ctx
        .process
        .direct_source(input)
        .and_then(|v| v.split_once('.'))
        .ok_or(Error::Incompatible)?;
    let prior = ctx.process.steps.get(step).ok_or(Error::Incompatible)?;
    let producer = ctx.plan.operation(prior).ok_or(Error::Incompatible)?;
    let (alias, operation) = prior.reference.split_once('.').ok_or(Error::Incompatible)?;
    let contract = ctx.plan.contracts.get(alias).ok_or(Error::Incompatible)?;
    let origin = &ctx.operation.origins["applicationRef"];
    if ctx
        .step
        .roles
        .get(origin.group.as_str())
        .is_none_or(|v| v != &format!("{step}.{field}"))
        || origin.field != field
        || origin.provider.as_ref() != Some(&contract.provider)
        || origin.operation.as_ref().map(|id| id.as_str()) != Some(operation)
        || !producer
            .outputs
            .get(field)
            .is_some_and(|f| f.kind == Type::Reference && f.basis == Basis::Confirmed)
    {
        return Err(Error::Incompatible);
    }
    Ok(Arc::new(Adapter {
        config: config.clone(),
        binding: b.clone(),
        profile: ctx.profile,
        endpoint: ServiceBaseUrl::new(ctx.endpoint)
            .map_err(|_invalid_adapter_endpoint| Error::Incompatible)?,
        peer: ctx.peer,
        token: ctx.token,
        process: ctx.process.id.clone(),
        step: ctx.step.id.clone(),
        operation: ctx.step.reference.clone(),
        source: Source {
            step: step.to_owned(),
            operation: prior.reference.clone(),
            field: field.to_owned(),
            role: origin.group.to_string(),
        },
    }))
}

fn digest(value: &Value) -> Result<String> {
    Ok(sha256_uri(
        &canonicalize_json(value).map_err(|_noncanonical_adapter_payload| Error::Invalid)?,
    ))
}

fn reference(v: &Value) -> bool {
    Field {
        kind: Type::Reference,
        ..Default::default()
    }
    .accepts(v)
}

impl Adapter {
    /// Bind the prepared digest to the selected, confirmed producer and
    /// occurrence. Keep the application reference out of receipt evidence.
    fn preparation(&self, req: &Invocation) -> Result<Value> {
        let p = &req.protected;
        let src = &self.source;
        let prior = &p["steps"][&src.step];
        let application = &req.call["values"]["applicationRef"];
        let current: Occurrence = serde_json::from_value(p["occurrence"].clone())?;
        let source: Occurrence = serde_json::from_value(prior["occurrence"].clone())?;
        if req.run.is_nil()
            || current.run != req.run.to_string()
            || current.step != self.step
            || source.run != current.run
            || source.scope != current.scope
            || source.step != src.step
            || p["process"] != self.process
            || p["procedure"] != self.process
            || p["step"] != self.step
            || req.step != self.step
            || req.operation != self.operation
            || req.audience != self.binding.audience
            || req.destination != self.binding.destination
            || req.service_role != self.binding.role
            || req.deadline_seconds.is_some()
            || req.binding_revision.is_empty()
            || Digest::new(&req.operation_key).is_err()
            || p["roles"][&src.role] != format!("{}.{}", src.step, src.field)
            || prior["procedure"] != self.process
            || prior["operation"] != src.operation
            || prior["operationKey"]
                .as_str()
                .is_none_or(|v| Digest::new(v).is_err() || v == req.operation_key)
            || prior["evidence"].as_object().is_none_or(|m| m.is_empty())
            || prior["output"][&src.field] != *application
            || !reference(application)
            || req.call
                != json!({"step":self.step,"operation":self.operation,
                "operationName":"inspection.book","version":"1","values":{"applicationRef":application}})
        {
            return Err(Error::Invalid);
        }
        let source_digest =
            digest(&json!({"applicationRef":application,"requestKey":req.operation_key}))?;
        let identity = digest(&json!([
            req.binding_revision,
            req.operation,
            req.destination,
            req.audience,
            req.service_role,
            current,
            prior["operationKey"],
            prior["evidence"],
            self.config.contract_digest,
            self.config.native_binding_digest,
            self.config.guarantee_seconds
        ]))?;
        Ok(json!({"key":req.operation_key,"digest":source_digest,"binding":identity}))
    }

    fn checked(&self, req: &Invocation) -> Result<Value> {
        let prepared = self.preparation(req)?;
        if req
            .protected
            .get("prepared")
            .is_some_and(|v| v != &prepared)
        {
            return Err(Error::Invalid);
        }
        Ok(prepared)
    }
}

#[async_trait::async_trait]
impl Owner for Adapter {
    fn access_profile(&self, operation: &str) -> Option<&str> {
        (operation == self.operation).then_some(&self.profile)
    }

    async fn preflight(&self) -> Result<()> {
        self.discover().await
    }

    async fn access(&self, req: &Invocation) -> Result<()> {
        self.checked(req)?;
        self.preflight().await
    }

    async fn permits(&self, req: &Invocation) -> bool {
        self.access(req).await.is_ok()
    }

    async fn prepare(&self, req: &Invocation) -> Result<Option<Value>> {
        Ok(Some(self.checked(req)?))
    }

    async fn observe(
        &self,
        req: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        if accepted.is_some() || mode == Mode::ResumeUpload {
            return Observation::Invalid;
        }
        let Ok(prepared) = self.checked(req) else {
            return Observation::Invalid;
        };
        if req.protected["prepared"] != prepared {
            return Observation::Invalid;
        }
        let Some(digest) = prepared["digest"].as_str() else {
            return Observation::Invalid;
        };
        match self.attempt(req, mode, digest).await {
            Ok((status, body)) => classify(
                mode,
                status,
                body,
                &req.operation_key,
                digest,
                // Only the worker knows whether a dispatch is the first.
                // Omission leaves a conflict unresolved.
                req.protected["dispatchAttempt"].as_u64() == Some(1),
            ),
            Err(Error::Denied) => Observation::Denied,
            Err(Error::Unavailable) => Observation::Unknown,
            Err(_invalid_adapter_exchange) => Observation::Invalid,
        }
    }
}

fn classify(
    mode: Mode,
    status: u16,
    body: Value,
    key: &str,
    digest: &str,
    first: bool,
) -> Observation {
    use Observation::*;
    match status {
        401 | 403 | 412 => return Denied,
        408 | 409 | 429 | 500..=599 => return Unknown,
        // The Adapter wraps the answer of the office. Its own 404 says that it
        // does not know the route, and not that the office has no booking.
        404 if mode == Mode::Lookup => return Unknown,
        200 if mode == Mode::Lookup && body == json!({"receipt":{"source_status":404}}) => {
            return NoReceipt
        }
        201 if mode == Mode::Dispatch => {}
        200 if matches!(mode, Mode::Lookup | Mode::Close) => {}
        _ => return Invalid,
    }
    let receipt = &body["receipt"];
    if body.as_object().is_none_or(|m| m.len() != 1)
        || receipt.as_object().is_none_or(|m| m.len() != 4)
        || receipt["request_key"] != key
        || receipt["request_digest"] != digest
    {
        return Invalid;
    }
    let mut evidence = json!({"key":key,"digest":digest});
    let source = receipt["source_status"].as_u64();
    let output = match (mode, source, receipt["code"].as_str()) {
        (Mode::Dispatch, Some(201), None) | (Mode::Lookup | Mode::Close, Some(200), None)
            if reference(&receipt["id"]) =>
        {
            json!({"status":"booked","bookingId":receipt["id"]})
        }
        (Mode::Dispatch, Some(409), Some("slot_taken")) if first => json!({"status":"unavailable"}),
        (Mode::Dispatch, Some(409), Some("slot_taken" | "duplicate_key")) => return Unknown,
        (Mode::Close, Some(410), Some("key_retired")) => {
            evidence["prevented"] = json!(true);
            return Closed { evidence };
        }
        _ => return Invalid,
    };
    let Ok(receipt_digest) = self::digest(&json!([key, digest, output])) else {
        return Invalid;
    };
    evidence["receiptDigest"] = json!(receipt_digest);
    Confirmed {
        output,
        evidence,
        completed_at: None,
    }
}
