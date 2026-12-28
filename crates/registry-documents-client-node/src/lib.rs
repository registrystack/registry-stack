// SPDX-License-Identifier: Apache-2.0
//! Node.js binding for the canonical Document Store client.

#![deny(unsafe_code)]

use std::{sync::Arc, time::Duration};

use napi::{
    bindgen_prelude::{Buffer, Env, PromiseRaw},
    Error, Result,
};
use napi_derive::napi;
use registry_documents_client::{
    BearerToken, Digest, DocumentsClient as CoreClient, DocumentsClientConfig as CoreConfig,
    DocumentsClientError, DocumentsComplete, DocumentsProtocolFailure, PageRequest, PeerPolicy,
    WorkState,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

#[cfg(test)]
mod tests;

const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    base_url: String,
    #[serde(default = "default_refuse_development_peer")]
    refuse_development_peer: bool,
    attempt_timeout_milliseconds: Option<u64>,
    connect_timeout_milliseconds: Option<u64>,
    maximum_response_bytes: Option<u64>,
    maximum_download_bytes: Option<u64>,
    transfer_minimum_milliseconds: Option<u64>,
    transfer_per_mebibyte_milliseconds: Option<u64>,
    user_agent: Option<String>,
    trusted_root_certificates: Option<String>,
}

fn default_refuse_development_peer() -> bool {
    true
}

fn configuration(value: Value) -> Result<CoreConfig> {
    let invalid = || {
        binding_error(
            "configuration",
            "Document Store client configuration is invalid",
        )
    };
    let settings: Settings = object(value).ok_or_else(invalid)?;
    let base_url = Url::parse(&settings.base_url).map_err(|_| invalid())?;
    let peer_policy = if settings.refuse_development_peer {
        PeerPolicy::RefuseDevelopmentPeer
    } else {
        PeerPolicy::AcceptDevelopmentPeer
    };
    let mut config = CoreConfig::new(base_url, peer_policy);
    if let Some(value) = settings.attempt_timeout_milliseconds {
        config = config.with_attempt_timeout(Duration::from_millis(value));
    }
    if let Some(value) = settings.connect_timeout_milliseconds {
        config = config.with_connect_timeout(Duration::from_millis(value));
    }
    if let Some(value) = settings.maximum_response_bytes {
        config = config.with_maximum_response_bytes(value);
    }
    if let Some(value) = settings.maximum_download_bytes {
        config = config.with_maximum_download_bytes(value);
    }
    match (
        settings.transfer_minimum_milliseconds,
        settings.transfer_per_mebibyte_milliseconds,
    ) {
        (Some(minimum), Some(allowance)) => {
            config = config.with_transfer_deadline(
                Duration::from_millis(minimum),
                Duration::from_millis(allowance),
            );
        }
        (None, None) => {}
        _ => return Err(invalid()),
    }
    if let Some(value) = settings.user_agent {
        config = config.with_user_agent(value);
    }
    if let Some(value) = settings.trusted_root_certificates {
        config = config.with_trusted_root_certificates(value.into_bytes());
    }
    Ok(config)
}

#[napi(object)]
pub struct DocumentsOutcome {
    pub kind: String,
    pub value: Value,
    pub trace_id: String,
}

#[napi(object)]
pub struct DocumentContent {
    pub media_type: String,
    pub bytes: Buffer,
}

#[napi(object)]
pub struct DocumentContentOutcome {
    pub kind: String,
    pub value: DocumentContent,
    pub trace_id: String,
}

#[napi(js_name = "DocumentsClient")]
pub struct DocumentsClient {
    inner: Arc<CoreClient>,
}

#[napi]
impl DocumentsClient {
    #[napi(constructor)]
    pub fn new(config: Value) -> Result<Self> {
        CoreClient::new(configuration(config)?)
            .map(|inner| Self {
                inner: Arc::new(inner),
            })
            .map_err(client_error)
    }

    #[napi]
    pub async fn health(&self) -> Result<DocumentsOutcome> {
        outcome(self.inner.health().await)
    }

    #[napi]
    pub async fn ready(&self) -> Result<DocumentsOutcome> {
        outcome(self.inner.ready().await)
    }

    #[napi]
    pub async fn reserve_document(
        &self,
        token: String,
        idempotency_key: String,
        request: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .reserve_document(&bearer(token)?, &idempotency_key, &input(request)?)
                .await,
        )
    }

    #[napi]
    pub async fn list_documents(
        &self,
        token: String,
        pagination: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .list_documents(&bearer(token)?, &page(pagination)?)
                .await,
        )
    }

    #[napi]
    pub async fn document(&self, token: String, document_id: String) -> Result<DocumentsOutcome> {
        outcome(self.inner.document(&bearer(token)?, &document_id).await)
    }

    // Take an owned snapshot before yielding to JS. The caller can reuse its
    // buffer immediately and no mutable JS memory crosses to the worker.
    #[napi(ts_return_type = "Promise<DocumentsOutcome>")]
    pub fn upload_content<'env>(
        &self,
        env: &'env Env,
        token: String,
        reservation: Value,
        bytes: Buffer,
    ) -> Result<PromiseRaw<'env, DocumentsOutcome>> {
        let token = bearer(token)?;
        let reservation = input(reservation)?;
        let body = bytes.to_vec().into();
        let client = Arc::clone(&self.inner);
        env.spawn_future(
            async move { outcome(client.upload_content(&token, &reservation, body).await) },
        )
    }

    #[napi]
    pub async fn download_content(
        &self,
        token: String,
        document_id: String,
        version_id: String,
        expected_digest: String,
    ) -> Result<DocumentContentOutcome> {
        let result = self
            .inner
            .download_content(
                &bearer(token)?,
                &document_id,
                &version_id,
                &Digest::new(expected_digest).map_err(|_| invalid_request())?,
            )
            .await
            .map_err(client_error)?;
        Ok(DocumentContentOutcome {
            kind: "complete".into(),
            value: DocumentContent {
                media_type: result.value.media_type,
                bytes: result.value.bytes.into(),
            },
            trace_id: result.trace_id,
        })
    }

    #[napi]
    pub async fn issue_grant(
        &self,
        token: String,
        idempotency_key: String,
        document_id: String,
        request: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .issue_grant(
                    &bearer(token)?,
                    &idempotency_key,
                    &document_id,
                    &input(request)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn document_grants(
        &self,
        token: String,
        document_id: String,
        pagination: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .document_grants(&bearer(token)?, &document_id, &page(pagination)?)
                .await,
        )
    }

    #[napi]
    pub async fn received_grants(
        &self,
        token: String,
        pagination: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .received_grants(&bearer(token)?, &page(pagination)?)
                .await,
        )
    }

    #[napi]
    pub async fn revoke_grant(&self, token: String, grant_id: String) -> Result<DocumentsOutcome> {
        outcome(self.inner.revoke_grant(&bearer(token)?, &grant_id).await)
    }

    #[napi]
    pub async fn request_erasure(
        &self,
        token: String,
        document_id: String,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .request_erasure(&bearer(token)?, &document_id)
                .await,
        )
    }

    #[napi]
    pub async fn policies(&self, token: String) -> Result<DocumentsOutcome> {
        outcome(self.inner.policies(&bearer(token)?).await)
    }

    #[napi]
    pub async fn verification_jobs(
        &self,
        token: String,
        state: Value,
        pagination: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .verification_jobs(&bearer(token)?, state_filter(state)?, &page(pagination)?)
                .await,
        )
    }

    #[napi]
    pub async fn verification_job(
        &self,
        token: String,
        version_id: String,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .verification_job(&bearer(token)?, &version_id)
                .await,
        )
    }

    #[napi]
    pub async fn replay_verification_job(
        &self,
        token: String,
        idempotency_key: String,
        version_id: String,
        request: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .replay_verification_job(
                    &bearer(token)?,
                    &idempotency_key,
                    &version_id,
                    &input(request)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn discard_verification_job(
        &self,
        token: String,
        idempotency_key: String,
        version_id: String,
        request: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .discard_verification_job(
                    &bearer(token)?,
                    &idempotency_key,
                    &version_id,
                    &input(request)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn erasure_jobs(
        &self,
        token: String,
        state: Value,
        pagination: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .erasure_jobs(&bearer(token)?, state_filter(state)?, &page(pagination)?)
                .await,
        )
    }

    #[napi]
    pub async fn erasure_job(&self, token: String, version_id: String) -> Result<DocumentsOutcome> {
        outcome(self.inner.erasure_job(&bearer(token)?, &version_id).await)
    }

    #[napi]
    pub async fn replay_erasure_job(
        &self,
        token: String,
        idempotency_key: String,
        version_id: String,
        request: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .replay_erasure_job(
                    &bearer(token)?,
                    &idempotency_key,
                    &version_id,
                    &input(request)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn discard_erasure_job(
        &self,
        token: String,
        idempotency_key: String,
        version_id: String,
        request: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .discard_erasure_job(
                    &bearer(token)?,
                    &idempotency_key,
                    &version_id,
                    &input(request)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn hook_deliveries(
        &self,
        token: String,
        state: Value,
        pagination: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .hook_deliveries(&bearer(token)?, state_filter(state)?, &page(pagination)?)
                .await,
        )
    }

    #[napi]
    pub async fn hook_delivery(
        &self,
        token: String,
        event_id: String,
        delivery_id: String,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .hook_delivery(&bearer(token)?, &event_id, &delivery_id)
                .await,
        )
    }

    #[napi]
    pub async fn replay_hook_delivery(
        &self,
        token: String,
        idempotency_key: String,
        event_id: String,
        delivery_id: String,
        request: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .replay_hook_delivery(
                    &bearer(token)?,
                    &idempotency_key,
                    &event_id,
                    &delivery_id,
                    &input(request)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn discard_hook_delivery(
        &self,
        token: String,
        idempotency_key: String,
        event_id: String,
        delivery_id: String,
        request: Value,
    ) -> Result<DocumentsOutcome> {
        outcome(
            self.inner
                .discard_hook_delivery(
                    &bearer(token)?,
                    &idempotency_key,
                    &event_id,
                    &delivery_id,
                    &input(request)?,
                )
                .await,
        )
    }
}

fn bearer(value: String) -> Result<BearerToken> {
    BearerToken::new(value).map_err(|_| invalid_request())
}

fn page(value: Value) -> Result<PageRequest> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Page {
        cursor: Option<String>,
        limit: Option<u32>,
    }
    let Page { cursor, limit } = input(value)?;
    Ok(PageRequest { cursor, limit })
}

fn state_filter(value: Value) -> Result<Option<WorkState>> {
    serde_json::from_value(value).map_err(|_| invalid_request())
}

fn input<T: DeserializeOwned>(value: Value) -> Result<T> {
    object(value).ok_or_else(invalid_request)
}

fn object<T: DeserializeOwned>(mut value: Value) -> Option<T> {
    normalize_fields(value.as_object_mut()?)?;
    serde_json::from_value(value).ok()
}

// Optional members are omitted. Serde can otherwise read a struct from a
// positional array, but only the reservation's action list is an array here.
// napi-rs represents numbers above u32::MAX as f64, including exact counts.
#[expect(
    clippy::cast_possible_truncation,
    reason = "only a whole number in range is converted"
)]
fn normalize_fields(fields: &mut serde_json::Map<String, Value>) -> Option<()> {
    for (key, value) in fields {
        match value {
            Value::Null => return None,
            Value::Object(nested) => normalize_fields(nested)?,
            Value::Array(_) if key != "actions" => return None,
            Value::Number(number) => {
                let count = number.as_f64()?;
                if count.fract() != 0.0 || !(0.0..=MAX_SAFE_INTEGER as f64).contains(&count) {
                    return None;
                }
                *number = (count as u64).into();
            }
            _ => {}
        }
    }
    Some(())
}

fn outcome<T: Serialize>(
    result: std::result::Result<DocumentsComplete<T>, DocumentsClientError>,
) -> Result<DocumentsOutcome> {
    let result = result.map_err(client_error)?;
    let invalid = || binding_error("protocol", "Document Store result is not representable");
    let value = serde_json::to_value(result.value).map_err(|_| invalid())?;
    if !safe_integers(&value) {
        return Err(invalid());
    }
    Ok(DocumentsOutcome {
        kind: "complete".into(),
        value,
        trace_id: result.trace_id,
    })
}

fn safe_integers(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.as_u64().is_some_and(|v| v <= MAX_SAFE_INTEGER),
        Value::Array(items) => items.iter().all(safe_integers),
        Value::Object(fields) => fields.values().all(safe_integers),
        _ => true,
    }
}

fn invalid_request() -> Error {
    binding_error(
        "invalid-request",
        "Document Store client arguments are invalid",
    )
}

fn client_error(error: DocumentsClientError) -> Error {
    Error::from_reason(error_envelope(error).to_string())
}

fn error_envelope(error: DocumentsClientError) -> Value {
    let outcome_unknown = error.is_outcome_unknown();
    let mut envelope = match error {
        // These two variants carry only fixed, value-free client guidance.
        DocumentsClientError::Configuration { reason } => json!({
            "kind": "configuration",
            "detail": reason,
            "message": reason,
        }),
        DocumentsClientError::InvalidRequest { reason } => json!({
            "kind": "invalid-request",
            "detail": reason,
            "message": reason,
        }),
        DocumentsClientError::Transport { kind } => json!({
            "kind": "transport",
            "transportKind": kind.kind(),
            "message": "Document Store exchange did not complete",
        }),
        DocumentsClientError::Problem {
            status,
            code,
            trace_id,
            current_generation,
        } => json!({
            "kind": "problem",
            "status": status,
            "code": code.code(),
            "traceId": trace_id,
            // Preserve a settled refusal even if the exact generation cannot
            // be represented. Never offer a rounded value for the next action.
            "currentGeneration": current_generation.filter(|&n| n <= MAX_SAFE_INTEGER),
            "title": code.title(),
            "detail": code.detail(),
            "message": code.detail(),
        }),
        DocumentsClientError::DevelopmentPeer => json!({
            "kind": "development-peer",
            "message": DocumentsClientError::DevelopmentPeer.to_string(),
        }),
        DocumentsClientError::Protocol {
            status,
            failure,
            trace_id,
        } => json!({
            "kind": "protocol",
            "status": status,
            "protocolFailure": protocol_failure(failure),
            "traceId": trace_id,
            "message": "Document Store returned an invalid response",
        }),
        _ => json!({
            "kind": "protocol",
            "message": "Document Store client failed",
        }),
    };
    envelope["outcomeUnknown"] = Value::Bool(outcome_unknown);
    envelope
}

fn protocol_failure(failure: DocumentsProtocolFailure) -> &'static str {
    match failure {
        DocumentsProtocolFailure::HeaderBounds => "header-bounds",
        DocumentsProtocolFailure::TraceContext => "trace-context",
        DocumentsProtocolFailure::MediaType => "media-type",
        DocumentsProtocolFailure::ContentDigest => "content-digest",
        DocumentsProtocolFailure::Body => "body",
        DocumentsProtocolFailure::Problem => "problem",
        DocumentsProtocolFailure::Status => "status",
        _ => "protocol",
    }
}

/// A failure the binding detects itself. Only a protocol failure follows an
/// exchange, a result the binding cannot represent, so only it leaves the
/// outcome unknown.
fn binding_error(kind: &'static str, message: &'static str) -> Error {
    Error::from_reason(
        json!({ "kind": kind, "message": message, "outcomeUnknown": kind == "protocol" })
            .to_string(),
    )
}
