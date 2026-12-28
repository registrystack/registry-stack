// SPDX-License-Identifier: Apache-2.0
//! A reviewed pure Function at one immutable Session gateway deployment.
//! The operator starts that deployment with the full bundle digest. Its
//! short SDK version is an additional drift check, never the deployment pin.
//! Session authenticates each call. Flow retains one result per occurrence.

use crate::binding::Context;
use registry_flow::{
    Acceptance, Binding, Error, Invocation, Kind, Mode, Observation, Owner, Result,
};
pub(crate) use registry_flow_core::external::Function as Config;
use registry_flow_core::{Activity, Basis, Fields, Method, Operation, Protection, Type};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict_within, ParseLimits};
use registry_platform_config::sha256_uri;
use registry_platform_httputil::{
    self as http,
    client::{build_client, OutboundOptions},
    PeerPolicy, ServiceBaseUrl, TokenProvider,
};
use registry_platform_yaml::Digest;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use url::Url;

const LIMIT: usize = 16 * 1024;

pub(crate) fn accepts(pin: &Config, op: &Operation) -> bool {
    let checked = op
        .inputs
        .values()
        .all(|f| matches!(f.basis, Basis::Confirmed | Basis::Derived));
    let scalar = |f: &registry_flow_core::Field| {
        !f.optional
            && f.on.is_empty()
            && f.kind == Type::Integer
            && f.minimum.is_some()
            && f.maximum.is_some()
    };
    op.activity == Activity::CallExternal
        && op.function.as_ref() == Some(pin)
        && op.native.is_none()
        && op.http.is_none()
        && op.settings.len() == 1
        && op.settings.contains_key("version")
        && op.recovery.method == Method::Read
        && op.recovery.protection == Protection::None
        && op.recovery.settlement.is_none()
        && op.inputs.values().all(scalar)
        && op.outputs.contains_key("status")
        && op.outputs.iter().all(|(name, f)| {
            (f.basis == Basis::Proposed || checked && f.basis == Basis::Derived)
                && if name == "status" {
                    f.kind == Type::Code && f.codes.len() == 1 && !f.optional && f.on.is_empty()
                } else {
                    scalar(f)
                }
        })
}

fn gateway(origin: Url, pin: &Config) -> Result<Url> {
    let base = ServiceBaseUrl::new(origin).map_err(|_| Error::Denied)?;
    // Use the host's supported local product listener. No resolution, route
    // suffix, query, credential or port may come from the process.
    let local = match base.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    if base.path() != "/" || base.port() == Some(0) || !local {
        return Err(Error::Denied);
    }
    base.join(&format!("api/machine/functions/{}", pin.handler))
        .map_err(|_| Error::Denied)
}

pub(crate) fn install(pin: &Config, ctx: Context<'_>) -> Result<Arc<dyn Owner>> {
    let op = ctx.operation;
    let b = ctx.binding;
    if ctx.plan.composition.is_none()
        || !accepts(pin, op)
        || ctx.step.settings != op.settings
        || ctx.step.reference.split_once('.').map(|(_, n)| n) != Some(pin.handler.as_str())
        || b.kind != Kind::Read
        || b.owner_expiry
        || b.business_uniqueness
        || b.destination != format!("functions.{}", pin.service)
        || b.audience != format!("urn:registry:service:{}:functions", pin.service)
    {
        return Err(Error::Incompatible);
    }
    Ok(Arc::new(Function {
        target: gateway(ctx.endpoint, pin)?,
        process: ctx.process.id.clone(),
        step: ctx.step.id.clone(),
        operation: ctx.step.reference.clone(),
        export: op.clone(),
        binding: b.clone(),
        token: ctx.token,
        peer: ctx.peer,
    }))
}

struct Function {
    target: Url,
    process: String,
    step: String,
    operation: String,
    export: Operation,
    binding: Binding,
    token: Arc<dyn TokenProvider>,
    peer: PeerPolicy,
}

fn closed(fields: &Fields, values: &Value) -> bool {
    values.as_object().is_some_and(|obj| {
        obj.len() == fields.len()
            && fields
                .iter()
                .all(|(name, f)| obj.get(name).is_some_and(|v| f.accepts(v)))
    })
}

fn answer(fields: &Fields, bytes: &[u8]) -> Result<Value> {
    let result = parse_json_strict_within(
        bytes,
        ParseLimits {
            memory: LIMIT * 8,
            depth: 4,
        },
    )
    .map_err(|_| Error::Invalid)?;
    closed(fields, &result)
        .then_some(result)
        .ok_or(Error::Invalid)
}

impl Function {
    fn body(&self, request: &Invocation) -> Result<Vec<u8>> {
        let values = &request.call["values"];
        let mut call = json!(self.export.settings);
        call["step"] = json!(self.step);
        call["operation"] = json!(self.operation);
        call["values"] = values.clone();
        if request.run.is_nil()
            || request.protected["process"] != self.process
            || request.protected["procedure"] != self.process
            || request.step != self.step
            || request.operation != self.operation
            || request.call != call
            || request.destination != self.binding.destination
            || request.service_role != self.binding.role
            || request.audience != self.binding.audience
            || request.deadline_seconds.is_some()
            || request.binding_revision.is_empty()
            || Digest::new(request.operation_key.as_str()).is_err()
            || !closed(&self.export.inputs, values)
        {
            return Err(Error::Denied);
        }
        let bytes = canonicalize_json(values).map_err(|_| Error::Invalid)?;
        (bytes.len() <= LIMIT)
            .then_some(bytes)
            .ok_or(Error::Invalid)
    }

    async fn dispatch(&self, req: &Invocation) -> Result<Observation> {
        let body = self.body(req)?;
        let pin = self.export.function.as_ref().ok_or(Error::Denied)?;
        let tag = format!("\"{}\"", &pin.bundle_digest.hex()[..12]);
        let budget = Duration::from_millis(self.binding.attempt_timeout_milliseconds);
        let client = build_client(OutboundOptions {
            request_timeout: budget,
            connect_timeout: budget,
            user_agent: None,
            trusted_root_certificates: None,
        })
        .map_err(|_| Error::Denied)?;
        let token = self.token.bearer_token().await.map_err(|_| Error::Denied)?;
        let reply = client
            .post(self.target.clone())
            .header("authorization", token.authorization_header_value())
            .header("idempotency-key", req.operation_key.as_str())
            .header("if-match", tag.as_str())
            .header("accept-encoding", "identity")
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        http::validate_response_headers(reply.headers(), self.peer).map_err(|_| Error::Denied)?;
        match reply.status().as_u16() {
            200 => (),
            401 | 403 | 404 | 412 => return Err(Error::Denied),
            408 | 425 | 429 | 500..=599 => return Err(Error::Unavailable),
            _ => return Err(Error::Invalid),
        }
        let header = |name: &str| -> Result<Option<&str>> {
            let mut entries = reply.headers().get_all(name).iter();
            let first = entries.next();
            if entries.next().is_some() {
                return Err(Error::Invalid);
            }
            first
                .map(|v| v.to_str().map_err(|_| Error::Invalid))
                .transpose()
        };
        if header("registry-function-outcome")?.is_some() {
            return Err(Error::Unavailable);
        }
        if header("etag")? != Some(tag.as_str())
            || header("idempotency-key")? != Some(req.operation_key.as_str())
            || header("content-encoding")?.is_some_and(|s| !s.eq_ignore_ascii_case("identity"))
            || !header("content-type")?.is_some_and(|s| s.eq_ignore_ascii_case("application/json"))
        {
            return Err(Error::Invalid);
        }
        let call_id = header("registry-call-id")?
            .filter(|s| {
                s.len() == 32
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            .ok_or(Error::Invalid)?
            .to_owned();
        let data = http::read_bounded(reply, LIMIT as u64)
            .await
            .map_err(|e| match e {
                http::BoundedReadError::Transport(_) => Error::Unavailable,
                _ => Error::Invalid,
            })?;
        let output = answer(&self.export.outputs, &data)?;
        Ok(Observation::Confirmed {
            output,
            evidence: json!({"key":req.operation_key,"callId":call_id,
                "function":pin,"responseDigest":sha256_uri(&data)}),
            completed_at: None,
        })
    }
}

#[async_trait::async_trait]
impl Owner for Function {
    async fn permits(&self, request: &Invocation) -> bool {
        self.body(request).is_ok()
    }
    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        if mode != Mode::Dispatch || accepted.is_some() {
            return Observation::Invalid;
        }
        match self.dispatch(request).await {
            Ok(answer) => answer,
            Err(Error::Unavailable) => Observation::Unknown,
            Err(Error::Denied) => Observation::Denied,
            Err(_) => Observation::Invalid,
        }
    }
}

#[cfg(test)]
mod tests;
