// SPDX-License-Identifier: Apache-2.0

use crate::PeerPolicy;
use std::fmt;

use registry_notifications_core::{
    settlement_binding, type_uri, valid_identifier, valid_template_version, MessageLinks,
    MessageReceipt, MessageSettlement, MessageStatus, MessageView, ProblemCode,
    SubmitMessageRequest, TemplatePreview, TemplatePreviewRequest, HEALTH_PATH,
    IDEMPOTENCY_KEY_HEADER, MAXIMUM_IDEMPOTENCY_KEY_BYTES, MESSAGES_PATH, MESSAGE_CANCEL_PATH,
    MESSAGE_PATH, MESSAGE_RECEIPT_PATH, MESSAGE_SETTLEMENT_PATH, READY_PATH, TEMPLATE_PREVIEW_PATH,
};
use registry_platform_httpsec::{response_trace_id, ProblemDocument, TraceContext};
use registry_platform_httputil::client::{
    build_client, classify_keyed_attempt, read_failure_kind, retry_keyed_mutation,
    send_failure_kind, BearerToken, KeyedMutationAttempt, OutboundOptions, RetryAfter,
    ServiceBaseUrl,
};
use registry_platform_httputil::{
    read_bounded, retry_after_seconds, url::append_path_segments, validate_response_headers,
    ResponseHeaderError,
};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Response, StatusCode, Url};
use serde::de::DeserializeOwned;

use crate::{NotificationsClientConfig, NotificationsClientError, NotificationsProtocolFailure};

const JSON_MEDIA_TYPE: &str = "application/json";
const PROBLEM_MEDIA_TYPE: &str = "application/problem+json";
const MAXIMUM_PROBLEM_BYTES: u64 = 8 * 1024;
/// Longest `/health` or `/ready` body this client reads.
const MAXIMUM_PROBE_BYTES: u64 = 4096;

/// Longest `Retry-After` wait, in whole seconds, this client reports on a
/// 429 refusal. A daily limit clears as the profile's oldest counted
/// acceptance leaves its 24-hour window, so one day is the longest wait the
/// runtime can honestly ask for. A longer value, or one outside the
/// delta-seconds grammar, is reported as no wait; the refusal stays typed.
pub const MAXIMUM_RETRY_AFTER_SECONDS: u64 = 24 * 60 * 60;

/// One completed call: the answered value and the response's validated trace
/// identifier, so a caller correlates the answer with its own trace context
/// without re-reading headers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationsComplete<T> {
    pub value: T,
    pub trace_id: String,
}

pub struct NotificationsClient {
    trace: Option<TraceContext>,
    peer_policy: PeerPolicy,
    http: reqwest::Client,
    base_url: ServiceBaseUrl,
    maximum_response_bytes: u64,
    maximum_mutation_retries: u8,
}

impl fmt::Debug for NotificationsClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NotificationsClient")
            .field("base_url", &"<validated service URL>")
            .field("maximum_response_bytes", &self.maximum_response_bytes)
            .field("maximum_mutation_retries", &self.maximum_mutation_retries)
            .finish_non_exhaustive()
    }
}

impl NotificationsClient {
    /// Scope Notifications calls and resends to one inbound request.
    /// Forward only the validated `traceparent`. Pass `None` to clear the context.
    /// The original client is unchanged.
    #[must_use]
    pub fn with_trace_context(&self, trace: Option<&TraceContext>) -> Self {
        Self {
            trace: trace.cloned(),
            peer_policy: self.peer_policy,
            http: self.http.clone(),
            base_url: self.base_url.clone(),
            maximum_response_bytes: self.maximum_response_bytes,
            maximum_mutation_retries: self.maximum_mutation_retries,
        }
    }

    pub fn new(config: NotificationsClientConfig) -> Result<Self, NotificationsClientError> {
        let base_url = config.validate()?;
        let http = build_client(OutboundOptions {
            request_timeout: config.attempt_timeout,
            connect_timeout: config.connect_timeout,
            user_agent: config.user_agent.as_deref(),
            trusted_root_certificates: config.trusted_root_certificates.as_deref(),
        })
        .map_err(|_transport_details| {
            NotificationsClientError::configuration("the HTTP client could not be built")
        })?;
        Ok(Self {
            trace: None,
            peer_policy: config.peer_policy,
            http,
            base_url,
            maximum_response_bytes: config.maximum_response_bytes,
            maximum_mutation_retries: config.maximum_mutation_retries,
        })
    }

    /// Whether the process answers at all. Liveness says nothing about the
    /// store; use `ready` for that.
    pub async fn health(&self) -> Result<NotificationsComplete<()>, NotificationsClientError> {
        self.get_probe(HEALTH_PATH).await
    }

    /// Whether the runtime can serve: its store is reachable and carries
    /// exactly the schema this runtime expects. A runtime that is not ready
    /// answers the typed `ProblemCode::ServiceUnavailable`.
    pub async fn ready(&self) -> Result<NotificationsComplete<()>, NotificationsClientError> {
        self.get_probe(READY_PATH).await
    }

    /// Submit one message under `idempotency_key`. The runtime answers the
    /// receipt of the accepted message; the same key and request answer the
    /// stored receipt again, and the same key with a different request
    /// answers the typed `ProblemCode::IdempotencyKeyReused`. A key is scoped
    /// to the caller's verified issuer and subject, so another caller's
    /// identical key names a different submission.
    ///
    /// The caller chooses the key; the client never invents one. When the
    /// outcome is unknown, after a timeout or broken exchange or on a 5xx
    /// answer, the client resends the identical request under the same key,
    /// at most `NotificationsClientConfig::with_maximum_mutation_retries` times (2 by
    /// default; 0 disables it). An error for which
    /// `NotificationsClientError::is_outcome_unknown` is true may still have
    /// accepted the message: recover with the same key and request, never a
    /// new key. The runtime authorizes and renders a replay before it looks
    /// up the key, so a 403 or 422 answering an exact retry does not show
    /// that the first attempt failed. Never resubmit it under a new key:
    /// have the operator restore the access, template version, or locale the
    /// refusal names, then retry under the same key within the deployment's
    /// `retention.receiptRetentionDays`, after which an accepted key is
    /// spent. A key that is empty, longer than
    /// `MAXIMUM_IDEMPOTENCY_KEY_BYTES`, or carries a byte outside visible
    /// ASCII is refused before a request is sent. A templated submission's
    /// identifier and version must also follow the package naming grammar.
    pub async fn submit(
        &self,
        token: &BearerToken,
        idempotency_key: &str,
        request: &SubmitMessageRequest,
    ) -> Result<NotificationsComplete<MessageReceipt>, NotificationsClientError> {
        validate_submission(idempotency_key, request)?;
        let body = serde_json::to_vec(request).map_err(|_| {
            NotificationsClientError::invalid_request("the submission could not be encoded")
        })?;
        let request = self
            .http
            .post(self.url_from_constant(MESSAGES_PATH)?)
            .header(AUTHORIZATION, token.authorization_header_value())
            .header(ACCEPT, JSON_MEDIA_TYPE)
            .header(CONTENT_TYPE, JSON_MEDIA_TYPE)
            .header(IDEMPOTENCY_KEY_HEADER, idempotency_key)
            .body(body);
        self.send_keyed_json(request, StatusCode::ACCEPTED).await
    }

    /// Observe the original acceptance receipt without submitting a message.
    /// This single read never retries and never generates a key. Unresolved
    /// receipts retain uncertainty about the original effect. The key and
    /// template names are checked exactly as `submit` checks them, before I/O.
    pub async fn message_receipt(
        &self,
        token: &BearerToken,
        idempotency_key: &str,
        request: &SubmitMessageRequest,
    ) -> Result<NotificationsComplete<MessageReceipt>, NotificationsClientError> {
        validate_submission(idempotency_key, request)?;
        let request = self
            .http
            .post(self.url_from_constant(MESSAGE_RECEIPT_PATH)?)
            .header(AUTHORIZATION, token.authorization_header_value())
            .header(ACCEPT, JSON_MEDIA_TYPE)
            .header(IDEMPOTENCY_KEY_HEADER, idempotency_key)
            .json(request);
        self.json_answer(request, StatusCode::OK).await
    }

    /// Ask the owner once to preserve the original acceptance or permanently
    /// prevent this key. An unresolved answer never triggers a submission.
    pub async fn settle_message(
        &self,
        token: &BearerToken,
        idempotency_key: &str,
        request: &SubmitMessageRequest,
    ) -> Result<NotificationsComplete<MessageSettlement>, NotificationsClientError> {
        validate_submission(idempotency_key, request)?;
        let body = serde_json::to_vec(request).map_err(|_may_quote_message| {
            NotificationsClientError::invalid_request("the submission could not be encoded")
        })?;
        let expected = settlement_binding(idempotency_key, &body);
        let request = self
            .http
            .post(self.url_from_constant(MESSAGE_SETTLEMENT_PATH)?)
            .header(AUTHORIZATION, token.authorization_header_value())
            .header(ACCEPT, JSON_MEDIA_TYPE)
            .header(CONTENT_TYPE, JSON_MEDIA_TYPE)
            .header(IDEMPOTENCY_KEY_HEADER, idempotency_key)
            .body(body);
        let answer = self.json_answer(request, StatusCode::OK).await?;
        let valid = match &answer.value {
            MessageSettlement::Accepted { binding, receipt } => {
                binding == &expected
                    && is_message_id(&receipt.id)
                    && receipt.status == MessageStatus::Queued
                    && receipt.links == MessageLinks::for_message(&receipt.id)
            }
            MessageSettlement::Prevented { binding } => binding == &expected,
        };
        if !valid {
            return Err(protocol(
                StatusCode::OK,
                NotificationsProtocolFailure::Body,
                Some(answer.trace_id),
            ));
        }
        Ok(answer)
    }

    /// One message as the caller may see it: its derived status, the
    /// dispatch state and delivery report that status is derived from, and
    /// its attempt summaries. A message the caller may not see answers the
    /// typed `ProblemCode::MessageNotVisible`, exactly as one that does not
    /// exist.
    ///
    /// `message_id` is the identifier the runtime answered on acceptance,
    /// in its lowercase hyphenated form; any other value is refused before
    /// a request is sent.
    pub async fn message(
        &self,
        token: &BearerToken,
        message_id: &str,
    ) -> Result<NotificationsComplete<MessageView>, NotificationsClientError> {
        if !is_message_id(message_id) {
            return Err(NotificationsClientError::invalid_request(
                "the message identifier is not a lowercase hyphenated UUID",
            ));
        }
        let path = MESSAGE_PATH.replace("{message_id}", message_id);
        let request = self
            .http
            .get(self.url_from_constant(&path)?)
            .header(AUTHORIZATION, token.authorization_header_value())
            .header(ACCEPT, JSON_MEDIA_TYPE);
        self.json_answer(request, StatusCode::OK).await
    }

    /// Withdraw one message that has not been dispatched, and answer its
    /// view as the cancellation left it. A message the caller may not see
    /// answers the typed `ProblemCode::MessageNotVisible`; one whose dispatch
    /// already started answers `ProblemCode::MessageDispatchStarted`, and one
    /// already final answers `ProblemCode::MessageTerminal`. The client never
    /// retries a cancellation that lost either race.
    ///
    /// `message_id` is checked exactly as `message` checks it, before a
    /// request is sent.
    pub async fn cancel(
        &self,
        token: &BearerToken,
        message_id: &str,
    ) -> Result<NotificationsComplete<MessageView>, NotificationsClientError> {
        if !is_message_id(message_id) {
            return Err(NotificationsClientError::invalid_request(
                "the message identifier is not a lowercase hyphenated UUID",
            ));
        }
        let path = MESSAGE_CANCEL_PATH.replace("{message_id}", message_id);
        let request = self
            .http
            .post(self.url_from_constant(&path)?)
            .header(AUTHORIZATION, token.authorization_header_value())
            .header(ACCEPT, JSON_MEDIA_TYPE);
        self.json_answer(request, StatusCode::OK).await
    }

    /// Render one template version for `request.locale` and
    /// `request.data` without sending anything. A version the active
    /// package does not ship answers the typed
    /// `ProblemCode::TemplateNotFound`; data the template's schema refuses,
    /// a locale it does not carry, and a render the runtime stopped answer
    /// `ProblemCode::TemplateDataInvalid`,
    /// `ProblemCode::TemplateLocaleUnavailable`, and
    /// `ProblemCode::TemplateRenderRefused`; a rendered part over its size
    /// ceiling answers `ProblemCode::ContentTooLarge`.
    ///
    /// `template_id` must be a package identifier and `version` a package
    /// version label; any other value is refused before a request is sent.
    pub async fn preview(
        &self,
        token: &BearerToken,
        template_id: &str,
        version: &str,
        request: &TemplatePreviewRequest,
    ) -> Result<NotificationsComplete<TemplatePreview>, NotificationsClientError> {
        if !valid_identifier(template_id) {
            return Err(NotificationsClientError::invalid_request(
                "the template identifier is not a package identifier",
            ));
        }
        if !valid_template_version(version) {
            return Err(NotificationsClientError::invalid_request(
                "the template version is not a package version label",
            ));
        }
        let body = serde_json::to_vec(request).map_err(|_| {
            NotificationsClientError::invalid_request("the preview request could not be encoded")
        })?;
        let path = TEMPLATE_PREVIEW_PATH
            .replace("{template_id}", template_id)
            .replace("{version}", version);
        let request = self
            .http
            .post(self.url_from_constant(&path)?)
            .header(AUTHORIZATION, token.authorization_header_value())
            .header(ACCEPT, JSON_MEDIA_TYPE)
            .header(CONTENT_TYPE, JSON_MEDIA_TYPE)
            .body(body);
        self.json_answer(request, StatusCode::OK).await
    }

    fn url_from_constant(&self, path: &str) -> Result<Url, NotificationsClientError> {
        let segments = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
        append_path_segments(self.base_url.as_url(), &segments).map_err(|_route_details| {
            NotificationsClientError::configuration("the service base URL is not usable")
        })
    }

    /// A probe answers 200 with an empty body or a JSON object; its
    /// members are not read, the status code is the answer.
    async fn get_probe(
        &self,
        path: &str,
    ) -> Result<NotificationsComplete<()>, NotificationsClientError> {
        let url = self.url_from_constant(path)?;
        let response = self.send(self.http.get(url)).await?;
        let status = response.status();
        if status != StatusCode::OK {
            return Err(self.problem_or_status(response).await);
        }
        let trace_id = response_trace(status, response.headers())?;
        let json_media_type = exact_media_type(response.headers(), JSON_MEDIA_TYPE);
        let body = read_bounded(response, MAXIMUM_PROBE_BYTES)
            .await
            .map_err(|error| NotificationsClientError::Transport {
                kind: read_failure_kind(&error),
            })?;
        if !body.is_empty() {
            if !json_media_type {
                return Err(protocol(
                    status,
                    NotificationsProtocolFailure::MediaType,
                    Some(trace_id),
                ));
            }
            if !matches!(
                serde_json::from_slice::<serde_json::Value>(&body),
                Ok(serde_json::Value::Object(_))
            ) {
                return Err(protocol(
                    status,
                    NotificationsProtocolFailure::Body,
                    Some(trace_id),
                ));
            }
        }
        Ok(NotificationsComplete {
            value: (),
            trace_id,
        })
    }

    async fn json_answer<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
        expected: StatusCode,
    ) -> Result<NotificationsComplete<T>, NotificationsClientError> {
        let response = self.send(request).await?;
        self.json_response(response, expected).await
    }

    /// Send one idempotency-keyed request, resending the identical request
    /// under the same key while its outcome stays unknown, at most the
    /// configured number of times.
    async fn send_keyed_json<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
        expected: StatusCode,
    ) -> Result<NotificationsComplete<T>, NotificationsClientError> {
        let request = &request;
        retry_keyed_mutation(self.maximum_mutation_retries, || async move {
            let Some(attempt) = request.try_clone() else {
                return KeyedMutationAttempt::Settled(Err(
                    NotificationsClientError::invalid_request(
                        "the request could not be prepared for sending",
                    ),
                ));
            };
            let response = match self.send(attempt).await {
                Ok(response) => response,
                Err(error) => return keyed_attempt(Err(error), None, RetryAfter::Absent),
            };
            let status = response.status();
            let retry_after = RetryAfter::from_headers(response.headers());
            keyed_attempt(
                self.json_response(response, expected).await,
                Some(status),
                retry_after,
            )
        })
        .await
    }

    async fn json_response<T: DeserializeOwned>(
        &self,
        response: Response,
        expected: StatusCode,
    ) -> Result<NotificationsComplete<T>, NotificationsClientError> {
        let status = response.status();
        if status != expected {
            return Err(self.problem_or_status(response).await);
        }
        let trace_id = response_trace(status, response.headers())?;
        if !exact_media_type(response.headers(), JSON_MEDIA_TYPE) {
            return Err(protocol(
                status,
                NotificationsProtocolFailure::MediaType,
                Some(trace_id),
            ));
        }
        let body = read_bounded(response, self.maximum_response_bytes)
            .await
            .map_err(|error| NotificationsClientError::Transport {
                kind: read_failure_kind(&error),
            })?;
        let value = serde_json::from_slice(&body).map_err(|_| {
            protocol(
                status,
                NotificationsProtocolFailure::Body,
                Some(trace_id.clone()),
            )
        })?;
        Ok(NotificationsComplete { value, trace_id })
    }

    async fn send(
        &self,
        mut request: reqwest::RequestBuilder,
    ) -> Result<Response, NotificationsClientError> {
        if let Some(trace) = &self.trace {
            let mut headers = reqwest::header::HeaderMap::new();
            trace.apply(&mut headers);
            request = request.headers(headers);
        }
        let response =
            request
                .send()
                .await
                .map_err(|error| NotificationsClientError::Transport {
                    kind: send_failure_kind(&error),
                })?;
        validate_response_headers(response.headers(), self.peer_policy).map_err(
            |error| match error {
                ResponseHeaderError::DevelopmentPeer => NotificationsClientError::DevelopmentPeer,
                _ => protocol(
                    response.status(),
                    NotificationsProtocolFailure::HeaderBounds,
                    None,
                ),
            },
        )?;
        Ok(response)
    }

    async fn problem_or_status(&self, response: Response) -> NotificationsClientError {
        let status = response.status();
        let trace = response_trace(status, response.headers()).ok();
        let retry_after = (status == StatusCode::TOO_MANY_REQUESTS)
            .then(|| retry_after_seconds(response.headers(), MAXIMUM_RETRY_AFTER_SECONDS))
            .flatten();
        if !exact_media_type(response.headers(), PROBLEM_MEDIA_TYPE) {
            return protocol(status, NotificationsProtocolFailure::Status, trace);
        }
        let body = match read_bounded(response, MAXIMUM_PROBLEM_BYTES).await {
            Ok(value) => value,
            Err(error) => {
                return NotificationsClientError::Transport {
                    kind: read_failure_kind(&error),
                }
            }
        };
        let document = match ProblemDocument::parse_exact(&body, MAXIMUM_PROBLEM_BYTES as usize) {
            Ok(value) => value,
            Err(_may_quote_problem) => {
                return protocol(status, NotificationsProtocolFailure::Problem, trace)
            }
        };
        domain_problem(status, trace.as_deref(), &document, retry_after)
    }
}

/// Decide between a typed product problem and a protocol failure.
///
/// A product problem requires every one of these to hold: the document's
/// status equals the response status, the code is in the closed vocabulary
/// and pins that same status, the response trace header matches the
/// document's trace identifier, and the type URI equals the pinned
/// definition. Any mismatch, and any code outside the closed vocabulary, is
/// the edge talking: a protocol failure, never a product problem.
///
/// The title and the remediation detail are deliberately not compared: the
/// caller reads its own pinned copies through `code.title()` and
/// `code.detail()`, so an editorial change on the deployment never turns a
/// refusal the code already named into an unrecoverable protocol failure.
///
/// `retry_after` is the bounded `Retry-After` wait read from a 429 answer;
/// it rides on the typed problem only, never on a protocol failure.
pub(crate) fn domain_problem(
    status: StatusCode,
    header_trace: Option<&str>,
    document: &ProblemDocument,
    retry_after: Option<u64>,
) -> NotificationsClientError {
    let trace_id = header_trace.map(str::to_owned);
    let Some(code) = ProblemCode::from_code(&document.code) else {
        return protocol(status, NotificationsProtocolFailure::Problem, trace_id);
    };
    if document.status != status.as_u16()
        || code.http_status() != status.as_u16()
        || header_trace != Some(document.trace_id.as_str())
        || document.type_uri != type_uri(code.code())
    {
        return protocol(status, NotificationsProtocolFailure::Problem, trace_id);
    }
    NotificationsClientError::Problem {
        status: status.as_u16(),
        code,
        trace_id,
        retry_after_seconds: retry_after.filter(|_| status == StatusCode::TOO_MANY_REQUESTS),
    }
}

/// Classify one attempt of an idempotency-keyed request for the same-key
/// retry, with the shared rule. `status` and `retry_after` describe the
/// answer, when one arrived.
fn keyed_attempt<T>(
    result: Result<T, NotificationsClientError>,
    status: Option<StatusCode>,
    retry_after: RetryAfter,
) -> KeyedMutationAttempt<T, NotificationsClientError> {
    classify_keyed_attempt(
        result,
        status,
        retry_after,
        NotificationsClientError::is_outcome_unknown,
        NotificationsClientError::resend_may_settle,
    )
}

/// Validate the original submission for both mutation and receipt observation.
fn validate_submission(
    idempotency_key: &str,
    request: &SubmitMessageRequest,
) -> Result<(), NotificationsClientError> {
    if !is_idempotency_key(idempotency_key) {
        return Err(NotificationsClientError::invalid_request(
            "the idempotency key is not 1 to 256 visible ASCII characters",
        ));
    }
    if let Some(template) = &request.template {
        if !valid_identifier(&template.id) {
            return Err(NotificationsClientError::invalid_request(
                "the template identifier is not a package identifier",
            ));
        }
        if !valid_template_version(&template.version) {
            return Err(NotificationsClientError::invalid_request(
                "the template version is not a package version label",
            ));
        }
    }
    Ok(())
}

/// Whether `value` is an idempotency key the runtime accepts: 1 to
/// `MAXIMUM_IDEMPOTENCY_KEY_BYTES` bytes of visible ASCII.
fn is_idempotency_key(value: &str) -> bool {
    (1..=MAXIMUM_IDEMPOTENCY_KEY_BYTES).contains(&value.len())
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// Whether `value` is a UUID in the lowercase hyphenated form the runtime
/// answers message identifiers in.
fn is_message_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

fn response_trace(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> Result<String, NotificationsClientError> {
    response_trace_id(headers)
        .map(|value| value.as_str().to_owned())
        .map_err(|_invalid_trace_header| {
            protocol(status, NotificationsProtocolFailure::TraceContext, None)
        })
}

fn exact_media_type(headers: &reqwest::header::HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    matches!(
        (values.next(), values.next()),
        (Some(value), None) if value.as_bytes() == expected.as_bytes()
    )
}

fn protocol(
    status: StatusCode,
    failure: NotificationsProtocolFailure,
    trace_id: Option<String>,
) -> NotificationsClientError {
    NotificationsClientError::Protocol {
        status: status.as_u16(),
        failure,
        trace_id,
    }
}

#[cfg(test)]
mod peer_posture_tests {
    use super::*;
    use axum::http::header::{HeaderMap, HeaderValue};
    use axum::{routing::any, Router};

    #[tokio::test]
    async fn response_posture_follows_the_peer_policy() {
        for posture in [None, Some("production"), Some("development")] {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", HeaderValue::from_static("application/json"));
            headers.insert(
                "traceparent",
                HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            );
            if let Some(posture) = posture {
                headers.insert("registry-posture", HeaderValue::from_static(posture));
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url =
                url::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
            let server = tokio::spawn(async move {
                let router = Router::new().fallback(any(move || async move {
                    (headers, r#"{"status":"alive"}"#)
                }));
                axum::serve(listener, router).await.unwrap();
            });
            for policy in [
                PeerPolicy::RefuseDevelopmentPeer,
                PeerPolicy::AcceptDevelopmentPeer,
            ] {
                let client =
                    NotificationsClient::new(NotificationsClientConfig::new(url.clone(), policy))
                        .unwrap();
                let response = client.health().await;
                if posture == Some("development") && policy == PeerPolicy::RefuseDevelopmentPeer {
                    assert!(matches!(
                        response,
                        Err(NotificationsClientError::DevelopmentPeer)
                    ));
                } else {
                    response.expect("peer response accepted");
                }
            }
            server.abort();
        }
    }
}

#[cfg(test)]
#[path = "openapi_tests.rs"]
mod openapi_tests;
