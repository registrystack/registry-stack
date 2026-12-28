// SPDX-License-Identifier: Apache-2.0
//! Node.js binding for the canonical Registry Messaging client.

#![deny(unsafe_code)]

use std::time::Duration;

use napi::{Error as NapiError, Result};
use napi_derive::napi;
use registry_messaging_client::{
    BearerToken, MessagingClient as CoreClient, MessagingClientConfig as CoreConfig,
    MessagingClientError, MessagingComplete, MessagingProtocolFailure, SubmitMessageRequest,
    TemplatePreviewRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

const MAXIMUM_JAVASCRIPT_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// The client settings. A member outside this set is refused rather than
/// ignored, so a misspelled setting cannot silently keep its default.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MessagingClientConfig {
    base_url: String,
    #[serde(default)]
    refuse_development_peer: bool,
    attempt_timeout_milliseconds: Option<f64>,
    connect_timeout_milliseconds: Option<f64>,
    maximum_response_bytes: Option<f64>,
    user_agent: Option<String>,
    trusted_root_certificates: Option<String>,
    /// How many times a submission whose outcome is unknown is resent under
    /// the same idempotency key: 0 to 2, default 2, and 0 disables the resend.
    maximum_mutation_retries: Option<f64>,
}

#[napi(object)]
pub struct MessagingOutcome {
    pub kind: String,
    pub value: Value,
    pub trace_id: String,
}

#[napi(js_name = "MessagingClient")]
pub struct MessagingClient {
    inner: CoreClient,
}

#[napi]
impl MessagingClient {
    #[napi(constructor)]
    pub fn new(config: Value) -> Result<Self> {
        reject_null_configuration_members(&config)?;
        let config: MessagingClientConfig = serde_json::from_value(config).map_err(|_| {
            binding_error("configuration", "Messaging client configuration is invalid")
        })?;
        let base_url = Url::parse(&config.base_url).map_err(|_| {
            binding_error("configuration", "Messaging client configuration is invalid")
        })?;
        let peer_policy = if config.refuse_development_peer {
            registry_messaging_client::PeerPolicy::RefuseDevelopmentPeer
        } else {
            registry_messaging_client::PeerPolicy::AcceptDevelopmentPeer
        };
        let mut core = CoreConfig::new(base_url, peer_policy);
        if let Some(value) = config.attempt_timeout_milliseconds {
            core = core.with_attempt_timeout(Duration::from_millis(whole_number(value)?));
        }
        if let Some(value) = config.connect_timeout_milliseconds {
            core = core.with_connect_timeout(Duration::from_millis(whole_number(value)?));
        }
        if let Some(value) = config.maximum_response_bytes {
            core = core.with_maximum_response_bytes(whole_number(value)?);
        }
        if let Some(value) = config.user_agent {
            core = core.with_user_agent(value);
        }
        if let Some(value) = config.trusted_root_certificates {
            core = core.with_trusted_root_certificates(value.into_bytes());
        }
        if let Some(value) = config.maximum_mutation_retries {
            core = core.with_maximum_mutation_retries(mutation_retries(value)?);
        }
        CoreClient::new(core)
            .map(|inner| Self { inner })
            .map_err(client_error)
    }

    #[napi]
    pub async fn health(&self) -> Result<MessagingOutcome> {
        outcome(self.inner.health().await)
    }

    #[napi]
    pub async fn ready(&self) -> Result<MessagingOutcome> {
        outcome(self.inner.ready().await)
    }

    #[napi]
    pub async fn submit(
        &self,
        token: String,
        idempotency_key: String,
        request: Value,
    ) -> Result<MessagingOutcome> {
        let token = bearer(token)?;
        let request: SubmitMessageRequest = input(request)?;
        outcome(self.inner.submit(&token, &idempotency_key, &request).await)
    }

    #[napi]
    pub async fn message_receipt(
        &self,
        token: String,
        idempotency_key: String,
        request: Value,
    ) -> Result<MessagingOutcome> {
        let token = bearer(token)?;
        let request: SubmitMessageRequest = input(request)?;
        outcome(
            self.inner
                .message_receipt(&token, &idempotency_key, &request)
                .await,
        )
    }

    #[napi]
    pub async fn message(&self, token: String, message_id: String) -> Result<MessagingOutcome> {
        let token = bearer(token)?;
        outcome(self.inner.message(&token, &message_id).await)
    }

    #[napi]
    pub async fn cancel(&self, token: String, message_id: String) -> Result<MessagingOutcome> {
        let token = bearer(token)?;
        outcome(self.inner.cancel(&token, &message_id).await)
    }

    #[napi]
    pub async fn preview(
        &self,
        token: String,
        template_id: String,
        version: String,
        request: Value,
    ) -> Result<MessagingOutcome> {
        let token = bearer(token)?;
        let request: TemplatePreviewRequest = input(request)?;
        outcome(
            self.inner
                .preview(&token, &template_id, &version, &request)
                .await,
        )
    }
}

fn bearer(value: String) -> Result<BearerToken> {
    BearerToken::new(value)
        .map_err(|_| binding_error("invalid-request", "the bearer token is invalid"))
}

fn input<T: serde::de::DeserializeOwned>(value: Value) -> Result<T> {
    if contains_unsafe_integer(&value) {
        return Err(binding_error(
            "invalid-request",
            "Messaging client arguments are invalid",
        ));
    }
    serde_json::from_value(value)
        .map_err(|_| binding_error("invalid-request", "Messaging client arguments are invalid"))
}

fn outcome<T: Serialize>(
    value: std::result::Result<MessagingComplete<T>, MessagingClientError>,
) -> Result<MessagingOutcome> {
    let value = value.map_err(client_error)?;
    let serialized = serde_json::to_value(value.value)
        .map_err(|_| binding_error("protocol", "Messaging result is not representable"))?;
    ensure_safe_integers(&serialized)?;
    Ok(MessagingOutcome {
        kind: "complete".into(),
        value: serialized,
        trace_id: value.trace_id,
    })
}

fn ensure_safe_integers(value: &Value) -> Result<()> {
    if contains_unsafe_integer(value) {
        return Err(binding_error(
            "protocol",
            "Messaging returned an integer outside the JavaScript safe range",
        ));
    }
    Ok(())
}

fn contains_unsafe_integer(value: &Value) -> bool {
    match value {
        Value::Number(number)
            if number.as_i64().is_some_and(|value| {
                value.unsigned_abs() > MAXIMUM_JAVASCRIPT_SAFE_INTEGER as u64
            }) || number
                .as_u64()
                .is_some_and(|value| value > MAXIMUM_JAVASCRIPT_SAFE_INTEGER as u64)
                || number.as_f64().is_some_and(|value| {
                    value.fract() == 0.0 && value.abs() > MAXIMUM_JAVASCRIPT_SAFE_INTEGER as f64
                }) =>
        {
            true
        }
        Value::Array(values) => values.iter().any(contains_unsafe_integer),
        Value::Object(values) => values.values().any(contains_unsafe_integer),
        _ => false,
    }
}

fn client_error(error: MessagingClientError) -> NapiError {
    NapiError::from_reason(
        serde_json::to_string(&error_envelope(error)).unwrap_or_else(|_| {
            r#"{"kind":"protocol","message":"the failure could not be described","outcomeUnknown":true}"#.into()
        }),
    )
}

fn error_envelope(error: MessagingClientError) -> Value {
    let outcome_unknown = error.is_outcome_unknown();
    let mut envelope = match error {
        MessagingClientError::Configuration { .. } => json!({
            "kind": "configuration",
            "message": "Messaging client configuration is invalid",
        }),
        MessagingClientError::InvalidRequest { .. } => json!({
            "kind": "invalid-request",
            "message": "Messaging client arguments are invalid",
        }),
        MessagingClientError::Transport { kind } => json!({
            "kind": "transport",
            "transportKind": kind.kind(),
            "message": "Registry Messaging exchange did not complete",
        }),
        MessagingClientError::Problem {
            status,
            code,
            trace_id,
            retry_after_seconds,
        } => json!({
            "kind": "problem",
            "status": status,
            "code": code.code(),
            "traceId": trace_id,
            "retryAfterSeconds": retry_after_seconds,
            "title": code.title(),
            "detail": code.detail(),
            "message": code.detail(),
        }),
        MessagingClientError::DevelopmentPeer => json!({
            "kind": "development-peer",
            "message": MessagingClientError::DevelopmentPeer.to_string(),
        }),
        MessagingClientError::Protocol {
            status,
            failure,
            trace_id,
        } => json!({
            "kind": "protocol",
            "status": status,
            "protocolFailure": protocol_failure(failure),
            "traceId": trace_id,
            "message": "Registry Messaging returned an invalid response",
        }),
        _ => json!({
            "kind": "protocol",
            "message": "Registry Messaging client failed",
        }),
    };
    envelope["outcomeUnknown"] = Value::Bool(outcome_unknown);
    envelope
}

fn protocol_failure(failure: MessagingProtocolFailure) -> &'static str {
    match failure {
        MessagingProtocolFailure::HeaderBounds => "header-bounds",
        MessagingProtocolFailure::TraceContext => "trace-context",
        MessagingProtocolFailure::MediaType => "media-type",
        MessagingProtocolFailure::Body => "body",
        MessagingProtocolFailure::Problem => "problem",
        MessagingProtocolFailure::Status => "status",
        _ => "protocol",
    }
}

/// A failure the binding detects itself. Only a protocol failure follows an
/// exchange, a result the binding cannot represent, so only it leaves the
/// outcome unknown.
fn binding_error(kind: &'static str, message: &'static str) -> NapiError {
    NapiError::from_reason(
        json!({ "kind": kind, "message": message, "outcomeUnknown": kind == "protocol" })
            .to_string(),
    )
}

/// JavaScript `null` is a value, not omission. Optional configuration is
/// omitted by leaving the member absent.
fn reject_null_configuration_members(config: &Value) -> Result<()> {
    if config
        .as_object()
        .is_some_and(|members| members.values().any(Value::is_null))
    {
        return Err(binding_error(
            "configuration",
            "Messaging client configuration is invalid",
        ));
    }
    Ok(())
}

/// A millisecond or byte count as a JavaScript number. Only a whole number in
/// the safe integer range reaches the client, which applies its own bounds; a
/// 32-bit conversion would wrap a negative, fractional, or larger number.
#[expect(
    clippy::cast_possible_truncation,
    reason = "only a whole number in range is converted"
)]
fn whole_number(value: f64) -> Result<u64> {
    if value.fract() == 0.0 && (0.0..=MAXIMUM_JAVASCRIPT_SAFE_INTEGER as f64).contains(&value) {
        Ok(value as u64)
    } else {
        Err(binding_error(
            "configuration",
            "Messaging client configuration is invalid",
        ))
    }
}

/// The retry ceiling as a JavaScript number. Only a whole number in the
/// `u8` range reaches the client, which refuses one above its own bound.
#[expect(
    clippy::cast_possible_truncation,
    reason = "only a whole number in range is converted"
)]
fn mutation_retries(value: f64) -> Result<u8> {
    if value.fract() == 0.0 && (0.0..=f64::from(u8::MAX)).contains(&value) {
        Ok(value as u8)
    } else {
        Err(binding_error(
            "configuration",
            "Messaging client configuration is invalid",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_response_integer_is_refused() {
        assert!(ensure_safe_integers(&json!(9_007_199_254_740_992_u64)).is_err());
    }

    #[test]
    fn configuration_counts_are_whole_numbers_in_the_safe_range() {
        assert_eq!(whole_number(1500.0).ok(), Some(1500));
        assert_eq!(whole_number(4_294_967_296.0).ok(), Some(4_294_967_296));
        assert_eq!(
            whole_number(MAXIMUM_JAVASCRIPT_SAFE_INTEGER as f64).ok(),
            Some(MAXIMUM_JAVASCRIPT_SAFE_INTEGER as u64)
        );
        for value in [-1.0, 1.5, 9_007_199_254_740_992.0, f64::NAN, f64::INFINITY] {
            assert!(whole_number(value).is_err(), "{value}");
        }
    }

    #[test]
    fn protocol_failures_use_the_public_snake_case_vocabulary() {
        assert_eq!(
            protocol_failure(MessagingProtocolFailure::HeaderBounds),
            "header-bounds"
        );
        assert_eq!(
            protocol_failure(MessagingProtocolFailure::TraceContext),
            "trace-context"
        );
        assert_eq!(
            protocol_failure(MessagingProtocolFailure::MediaType),
            "media-type"
        );
        assert_eq!(protocol_failure(MessagingProtocolFailure::Body), "body");
        assert_eq!(
            protocol_failure(MessagingProtocolFailure::Problem),
            "problem"
        );
        assert_eq!(protocol_failure(MessagingProtocolFailure::Status), "status");
    }
}
