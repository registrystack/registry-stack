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
use registry_flow_core::{Fields, Operation};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict_within, ParseLimits};
use registry_platform_config::sha256_uri;
use registry_platform_httputil::{
    self as http,
    client::{build_client, send_failure_kind, OutboundOptions, TransportKind},
    PeerPolicy, ServiceBaseUrl, TokenProvider,
};
use registry_platform_yaml::Digest;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use url::Url;

const LIMIT: usize = 16 * 1024;

pub(crate) fn accepts(pin: &Config, op: &Operation) -> bool {
    pin.accepts(op)
}

pub(crate) fn gateway(origin: Url, pin: &Config) -> Result<Url> {
    let base = ServiceBaseUrl::new(origin).map_err(|_invalid_gateway_origin| Error::Denied)?;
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
        .map_err(|_invalid_handler_path| Error::Denied)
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
    .map_err(|_invalid_function_reply| Error::Invalid)?;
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
        let bytes =
            canonicalize_json(values).map_err(|_noncanonical_function_input| Error::Invalid)?;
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
        .map_err(|_invalid_gateway_connection| Error::Denied)?;
        let token = match self.token.bearer_token().await.map_err(crate::no_token) {
            Ok(token) => token,
            Err(Error::Unavailable) => return Ok(Observation::NotDispatched),
            Err(refused) => return Err(refused),
        };
        let reply = client
            .post(self.target.clone())
            .header("authorization", token.authorization_header_value())
            .header("idempotency-key", req.operation_key.as_str())
            .header("if-match", tag.as_str())
            .header("accept-encoding", "identity")
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await;
        let reply = match reply {
            Ok(reply) => reply,
            // The gateway never had a connection, so it runs nothing.
            Err(e) if send_failure_kind(&e) == TransportKind::Connect => {
                return Ok(Observation::NotDispatched)
            }
            Err(_gateway_exchange_failed) => return Err(Error::Unavailable),
        };
        let status = reply.status().as_u16();
        http::validate_response_headers(reply.headers(), self.peer).map_err(|e| {
            if e == http::ResponseHeaderError::DevelopmentPeer {
                Error::Denied
            } else {
                crate::foreign_answer(status)
            }
        })?;
        let header = |name: &str| -> Result<Option<&str>> {
            let mut entries = reply.headers().get_all(name).iter();
            let first = entries.next();
            if entries.next().is_some() {
                return Err(Error::Invalid);
            }
            first
                .map(|v| v.to_str().map_err(|_non_text_reply_header| Error::Invalid))
                .transpose()
        };
        // Session gives each call a number, and the request does not carry it.
        // A refusal before the call, for example for a function that is gone,
        // has the marker of Session instead. The gateway takes this marker off
        // the answers of others. An answer with neither is a page of something
        // in front of Session.
        let call_id = header("registry-call-id")
            .ok()
            .flatten()
            .filter(|s| {
                s.len() == 32
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            .map(str::to_owned);
        if call_id.is_none() && header("registry-session-answer").ok().flatten() != Some("1") {
            return Err(crate::foreign_answer(status));
        }
        match status {
            200 => (),
            401 => return Err(Error::Unauthenticated),
            403 | 404 | 412 => return Err(Error::Denied),
            408 | 425 | 429 | 500..=599 => return Err(Error::Unavailable),
            _ => return Err(Error::Invalid),
        }
        if header("registry-function-outcome")?.is_some() {
            return Err(Error::Unavailable);
        }
        let Some(call_id) =
            call_id.filter(|_| header("idempotency-key") == Ok(Some(req.operation_key.as_str())))
        else {
            return Err(crate::foreign_answer(status));
        };
        if header("etag")? != Some(tag.as_str())
            || header("content-encoding")?.is_some_and(|s| !s.eq_ignore_ascii_case("identity"))
            || !header("content-type")?.is_some_and(|s| s.eq_ignore_ascii_case("application/json"))
        {
            return Err(Error::Invalid);
        }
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
            Err(error @ (Error::Denied | Error::Unauthenticated | Error::Unavailable)) => {
                crate::failed_attempt(error)
            }
            Err(_invalid_function_exchange) => Observation::Invalid,
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::call;
