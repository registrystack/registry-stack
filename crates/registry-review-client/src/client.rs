mod closure;
mod work;
use crate::PeerPolicy;
use crate::TimedReviewResultResponse;
use registry_review_protocol::{
    review_acceptance_path, review_expiry_path, timed_submission_digest, ReviewAcceptance,
    TimedReviewCancelResponse, TimedReviewCreateRequest, TimedReviewRequestAccepted,
    TimedReviewResult, TimedReviewResultStatus, TIMED_REVIEW_REQUESTS_PATH,
};
use std::fmt;
use std::time::Duration;

use registry_platform_httpsec::{response_trace_id, ProblemDocument, TraceContext};
use registry_platform_httputil::client::{
    build_client, read_failure_kind, send_failure_kind, OutboundOptions, ServiceBaseUrl,
};
use registry_platform_httputil::{
    read_bounded, url::append_path_segments, validate_response_headers, ResponseHeaderError,
};
use registry_review_protocol::{
    review_ask_answer_path, review_ask_path, review_cancel_path, review_request_path,
    review_result_path, ReviewAsk, ReviewAskAnswer, ReviewAskFeedPage, ReviewAskState,
    ReviewCancelRequest, ReviewCancelResponse, ReviewCreateRequest, ReviewProgressCode,
    ReviewRequestAccepted, ReviewRequestLifecycle, ReviewRequestView, ReviewResult,
    ReviewResultFeedPage, ReviewResultStatus, SubjectBinding, SubmissionDigest,
    ACCESS_PROFILE_QUERY_PARAM, REVIEW_ASKS_FEED_PATH, REVIEW_ASK_NOT_OPEN_PROBLEM,
    REVIEW_PRODUCER_HEADER, REVIEW_REQUESTS_PATH, REVIEW_RESULTS_FEED_PATH,
    REVIEW_SUBMISSION_ACCEPTANCE_PATH, REVIEW_SUBMISSION_DIGEST_HEADER,
    REVIEW_VALIDATION_PATH_HEADER, REVIEW_VALIDATION_REASON_HEADER,
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{RequestBuilder, Response, StatusCode, Url};
use serde::{
    de::{DeserializeOwned, IntoDeserializer},
    Deserialize, Deserializer, Serialize,
};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::model::{check_ask_page, check_result_page};
use crate::{
    ReviewAskAnswerResponse, ReviewAskResponse, ReviewAuth, ReviewClientConfig, ReviewClientError,
    ReviewComplete, ReviewProblem, ReviewProblemCode, ReviewProtocolFailure, ReviewResultResponse,
    ReviewResultsQuery, ReviewValidationError, ReviewValidationReason,
};

const JSON_MEDIA_TYPE: &str = "application/json";
const PROBLEM_MEDIA_TYPE: &str = "application/problem+json";
const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
const MAXIMUM_IDEMPOTENCY_KEY_BYTES: usize = 256;
const MAXIMUM_PROBLEM_BYTES: u64 = 8 * 1024;

trait ClientResponse: Sized {
    type Wire: DeserializeOwned;

    fn from_wire(wire: Self::Wire) -> Result<Self, serde_json::Error>;
}

// The answer may hold a protected value, and the cause may quote it.
fn decode_body<T: ClientResponse>(body: &[u8]) -> Result<T, ()> {
    let value =
        registry_platform_canonical_json::parse_json_strict(body).map_err(|_may_quote_input| ())?;
    let ResponseObject(wire) = serde_json::from_value(value).map_err(|_may_quote_input| ())?;
    T::from_wire(wire).map_err(|_may_quote_input| ())
}

fn validate_wire<T: serde::de::DeserializeOwned, W: Serialize>(
    wire: W,
) -> Result<T, serde_json::Error> {
    serde_json::from_value(serde_json::to_value(wire)?)
}

// Unit variants also decode from externally tagged JSON objects unless the
// response reader first requires a string.
fn deserialize_string_enum<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(String::deserialize(deserializer)?.into_deserializer())
}

// Serde's regular struct reader also accepts a positional sequence. Require
// JSON objects at response DTO slots before projecting their known fields.
#[derive(Serialize)]
#[serde(transparent)]
struct ResponseObject<T>(T);

impl<'de, T: DeserializeOwned> Deserialize<'de> for ResponseObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let object = serde_json::Map::deserialize(deserializer)?;
        serde_json::from_value(Value::Object(object))
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SubjectBindingWire {
    source: String,
    #[serde(rename = "type")]
    subject_type: String,
    id: String,
    version: String,
    digest: registry_review_protocol::ContentDigest,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyBindingWire {
    id: String,
    version: String,
    digest: registry_review_protocol::ContentDigest,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewRequestAcceptedWire {
    request_id: Uuid,
    subject: ResponseObject<SubjectBindingWire>,
    policy: ResponseObject<PolicyBindingWire>,
    submission_digest: SubmissionDigest,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct TimedReviewRequestAcceptedWire {
    accepted: ResponseObject<ReviewRequestAcceptedWire>,
    created_at: String,
    due_at: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewAcceptanceWire {
    accepted: ResponseObject<ReviewRequestAcceptedWire>,
    created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    due_at: Option<String>,
    recovery_deadline: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    available_until: Option<String>,
}

impl ClientResponse for ReviewAcceptance {
    type Wire = ReviewAcceptanceWire;
    fn from_wire(wire: Self::Wire) -> Result<Self, serde_json::Error> {
        validate_wire(wire)
    }
}

impl ClientResponse for TimedReviewRequestAccepted {
    type Wire = TimedReviewRequestAcceptedWire;
    fn from_wire(wire: Self::Wire) -> Result<Self, serde_json::Error> {
        validate_wire(wire)
    }
}

impl ClientResponse for ReviewRequestAccepted {
    type Wire = ReviewRequestAcceptedWire;

    fn from_wire(wire: Self::Wire) -> Result<Self, serde_json::Error> {
        validate_wire(wire)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewRequestViewWire {
    request_id: Uuid,
    subject: ResponseObject<SubjectBindingWire>,
    policy: ResponseObject<PolicyBindingWire>,
    submission_digest: SubmissionDigest,
    requester_reference: String,
    #[serde(deserialize_with = "deserialize_string_enum")]
    lifecycle: ReviewRequestLifecycle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    progress_code: Option<ReviewProgressCode>,
    created_at: String,
    updated_at: String,
}

impl ClientResponse for ReviewRequestView {
    type Wire = ReviewRequestViewWire;

    fn from_wire(wire: Self::Wire) -> Result<Self, serde_json::Error> {
        validate_wire(wire)
    }
}

// A missing result defaults to None. A present member must be an object.
fn deserialize_result_object<'de, D>(
    deserializer: D,
) -> Result<Option<Map<String, Value>>, D::Error>
where
    D: Deserializer<'de>,
{
    Map::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewResultWire {
    result_id: Uuid,
    request_id: Uuid,
    subject: ResponseObject<SubjectBindingWire>,
    policy: ResponseObject<PolicyBindingWire>,
    submission_digest: SubmissionDigest,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_reason: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_result_object",
        skip_serializing_if = "Option::is_none"
    )]
    result: Option<Map<String, Value>>,
    completed_at: String,
    available_until: String,
}

impl<S: DeserializeOwned> ClientResponse for ReviewResult<S> {
    type Wire = ReviewResultWire;

    fn from_wire(wire: Self::Wire) -> Result<Self, serde_json::Error> {
        validate_wire(wire)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewResultFeedEntryWire {
    event_id: Uuid,
    request_id: Uuid,
    result_id: Uuid,
    completed_at: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewResultFeedPageWire {
    items: Vec<ResponseObject<ReviewResultFeedEntryWire>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_cursor: Option<Uuid>,
}

impl ClientResponse for ReviewResultFeedPage {
    type Wire = ReviewResultFeedPageWire;

    fn from_wire(wire: Self::Wire) -> Result<Self, serde_json::Error> {
        validate_wire(wire)
    }
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum ReviewAskWantWire {
    Answer {},
    Document {},
    Form { form: String },
}

// Project the known members before comparing wants so additive metadata
// cannot make two otherwise identical wants distinct.
#[derive(Serialize)]
#[serde(transparent)]
#[doc(hidden)]
pub struct ReviewAskWantsWire(Vec<ReviewAskWantWire>);

impl<'de> Deserialize<'de> for ReviewAskWantsWire {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let objects = Vec::<Map<String, Value>>::deserialize(deserializer)?;
        if objects.len() > registry_review_protocol::MAXIMUM_ASK_WANTS {
            return Err(serde::de::Error::custom("too many review ask wants"));
        }
        let mut wants = Vec::with_capacity(objects.len());
        for object in objects {
            // Form selectors change what is requested. Preserve the refusal
            // of misplaced selectors while projecting ordinary additions.
            let is_form = object.get("kind").and_then(Value::as_str) == Some("form");
            if object.contains_key("formId") || (!is_form && object.contains_key("form")) {
                return Err(serde::de::Error::custom(
                    "misplaced review ask form selector",
                ));
            }
            let want =
                serde_json::from_value(Value::Object(object)).map_err(serde::de::Error::custom)?;
            if wants.contains(&want) {
                return Err(serde::de::Error::custom("duplicate review ask want"));
            }
            wants.push(want);
        }
        Ok(Self(wants))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewAskWire {
    ask_id: Uuid,
    request_id: Uuid,
    subject: ResponseObject<SubjectBindingWire>,
    text: String,
    wants: ReviewAskWantsWire,
    asked_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    due_at: Option<String>,
    #[serde(deserialize_with = "deserialize_string_enum")]
    state: ReviewAskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    answered_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    closed_at: Option<String>,
}

impl ClientResponse for ReviewAsk {
    type Wire = ReviewAskWire;

    fn from_wire(wire: Self::Wire) -> Result<Self, serde_json::Error> {
        validate_wire(wire)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewAskFeedEntryWire {
    event_id: Uuid,
    request_id: Uuid,
    ask_id: Uuid,
    changed_at: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewAskFeedPageWire {
    items: Vec<ResponseObject<ReviewAskFeedEntryWire>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_cursor: Option<Uuid>,
}

impl ClientResponse for ReviewAskFeedPage {
    type Wire = ReviewAskFeedPageWire;

    fn from_wire(wire: Self::Wire) -> Result<Self, serde_json::Error> {
        validate_wire(wire)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "outcome",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
enum ReviewCancelResponseWire {
    Cancelled {
        result: ResponseObject<ReviewResultWire>,
    },
    AlreadyTerminal {
        result: ResponseObject<ReviewResultWire>,
    },
}

impl<S: DeserializeOwned> ClientResponse for ReviewCancelResponse<S> {
    type Wire = ReviewCancelResponseWire;

    fn from_wire(wire: Self::Wire) -> Result<Self, serde_json::Error> {
        validate_wire(wire)
    }
}

#[derive(Clone)]
pub struct ReviewClient {
    approval_form: Option<crate::PolicyBinding>,
    peer_policy: PeerPolicy,
    http: reqwest::Client,
    base_url: ServiceBaseUrl,
    maximum_response_bytes: u64,
    attempt_timeout: Duration,
    trace: Option<TraceContext>,
}

impl fmt::Debug for ReviewClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReviewClient")
            .field("base_url", &"<validated service URL>")
            .field("maximum_response_bytes", &self.maximum_response_bytes)
            .finish_non_exhaustive()
    }
}

impl ReviewClient {
    pub fn new(config: ReviewClientConfig) -> Result<Self, ReviewClientError> {
        let base_url = config.validate()?;
        let http = build_client(OutboundOptions {
            request_timeout: config.attempt_timeout,
            connect_timeout: config.connect_timeout,
            user_agent: config.user_agent.as_deref(),
            trusted_root_certificates: config.trusted_root_certificates.as_deref(),
        })
        .map_err(|_| ReviewClientError::configuration("the HTTP client could not be built"))?;
        Ok(Self {
            peer_policy: config.peer_policy,
            http,
            base_url,
            maximum_response_bytes: config.maximum_response_bytes,
            attempt_timeout: config.attempt_timeout,
            trace: None,
            approval_form: None,
        })
    }

    /// Permit a structured approval only from this exact installed policy.
    /// Obtain the pin independently of any response. By default an approval
    /// carrying result data is a protocol failure.
    #[must_use]
    pub fn with_approval_form(mut self, policy: crate::PolicyBinding) -> Self {
        self.approval_form = Some(policy);
        self
    }

    /// Scope Review exchanges to one inbound request.
    /// Forward only the validated `traceparent`. Pass `None` to clear the context.
    /// The original client is unchanged.
    #[must_use]
    pub fn with_trace_context(&self, trace: Option<&TraceContext>) -> Self {
        Self {
            peer_policy: self.peer_policy,
            http: self.http.clone(),
            base_url: self.base_url.clone(),
            maximum_response_bytes: self.maximum_response_bytes,
            attempt_timeout: self.attempt_timeout,
            trace: trace.cloned(),
            approval_form: self.approval_form.clone(),
        }
    }

    /// The configured outbound request timeout, so callers that guard an
    /// exchange with a durable lease can size that lease to outlive it.
    pub fn attempt_timeout(&self) -> Duration {
        self.attempt_timeout
    }

    /// Create a request, or recover its accepted binding by repeating the exact
    /// request and idempotency key within the service's recovery window.
    ///
    /// The client performs exactly one exchange. Ambiguous failures are left to
    /// the caller's durable retry schedule.
    pub async fn create_or_recover_request(
        &self,
        auth: ReviewAuth<'_>,
        idempotency_key: &str,
        request: &ReviewCreateRequest,
        expected_submission_digest: &SubmissionDigest,
    ) -> Result<ReviewComplete<ReviewRequestAccepted>, ReviewClientError> {
        self.create_request(
            auth,
            idempotency_key,
            request,
            expected_submission_digest,
            None,
        )
        .await
    }

    /// Check the provider's explicit producer identity when it supplies one.
    /// Older providers without this metadata still require the exact original
    /// submission digest. A mismatch never permits accepting another binding.
    pub async fn create_or_recover_request_for_producer(
        &self,
        auth: ReviewAuth<'_>,
        idempotency_key: &str,
        request: &ReviewCreateRequest,
        expected_submission_digest: &SubmissionDigest,
        expected_producer: &str,
    ) -> Result<ReviewComplete<ReviewRequestAccepted>, ReviewClientError> {
        if expected_producer.trim().is_empty()
            || expected_producer.len() > 128
            || expected_producer.chars().any(char::is_control)
        {
            return Err(ReviewClientError::invalid_request(
                "the expected producer identity is invalid",
            ));
        }
        self.create_request(
            auth,
            idempotency_key,
            request,
            expected_submission_digest,
            Some(expected_producer),
        )
        .await
    }

    async fn create_request(
        &self,
        auth: ReviewAuth<'_>,
        idempotency_key: &str,
        request: &ReviewCreateRequest,
        expected_submission_digest: &SubmissionDigest,
        expected_producer: Option<&str>,
    ) -> Result<ReviewComplete<ReviewRequestAccepted>, ReviewClientError> {
        request
            .check()
            .map_err(|_| ReviewClientError::invalid_request("the review request is invalid"))?;
        let (value, status, trace_id, producer) = self
            .send_create::<ReviewRequestAccepted>(
                auth,
                idempotency_key,
                REVIEW_REQUESTS_PATH,
                request,
            )
            .await?;
        check_accepted(&value, &request.policy, &request.subject, &trace_id, status)?;
        if let (Some(expected), Some(actual)) = (expected_producer, producer) {
            if expected != actual {
                // The provider binds its admitted producer to this exact request
                // and subject namespace. A stale body is not identity evidence.
                let actual_digest = registry_review_protocol::submission_digest(
                    &actual,
                    &request.subject.source,
                    request,
                )
                .map_err(|_| {
                    protocol(status, ReviewProtocolFailure::Body, Some(trace_id.clone()))
                })?;
                if value.submission_digest != actual_digest {
                    return Err(protocol(
                        status,
                        ReviewProtocolFailure::Body,
                        Some(trace_id),
                    ));
                }
                return Err(ReviewClientError::ProducerIdentityMismatch {
                    status: status.as_u16(),
                    expected: expected.to_owned(),
                    actual,
                    trace_id,
                });
            }
        }
        if value.submission_digest != *expected_submission_digest {
            return Err(protocol(
                status,
                ReviewProtocolFailure::Body,
                Some(trace_id),
            ));
        }
        let complete = ReviewComplete { value, trace_id };
        Ok(complete)
    }

    async fn send_create<T: ClientResponse>(
        &self,
        auth: ReviewAuth<'_>,
        idempotency_key: &str,
        path: &str,
        request: &impl Serialize,
    ) -> Result<(T, StatusCode, String, Option<String>), ReviewClientError> {
        let key = submission_key(idempotency_key)?;
        let url = self.url_from_constant(path)?;
        let outgoing = self
            .authorized(self.http.post(url).json(request), &auth)?
            .header(HeaderName::from_static(IDEMPOTENCY_KEY_HEADER), key);
        self.send_acceptance(outgoing, &[StatusCode::OK, StatusCode::CREATED])
            .await
    }

    async fn send_acceptance<T: ClientResponse>(
        &self,
        outgoing: RequestBuilder,
        allowed: &[StatusCode],
    ) -> Result<(T, StatusCode, String, Option<String>), ReviewClientError> {
        let response = self.send(outgoing).await?;
        let status = response.status();
        if !allowed.contains(&status) {
            return Err(self.problem_or_status(response, None).await);
        }
        let trace_id = response_trace(status, response.headers())?;
        if !exact_media_type(response.headers(), JSON_MEDIA_TYPE) {
            return Err(protocol(
                status,
                ReviewProtocolFailure::MediaType,
                Some(trace_id),
            ));
        }
        let producer = accepted_producer(response.headers(), status, &trace_id)?;
        let value = self.read_json(response, status, &trace_id).await?;
        Ok((value, status, trace_id, producer))
    }

    /// The provider must identify the admitted producer and return the exact
    /// accepted interval. A legacy acceptance cannot silently omit the guard.
    pub async fn create_or_recover_timed_request(
        &self,
        auth: ReviewAuth<'_>,
        idempotency_key: &str,
        request: &TimedReviewCreateRequest,
        expected_submission_digest: &SubmissionDigest,
    ) -> Result<ReviewComplete<TimedReviewRequestAccepted>, ReviewClientError> {
        request.check().map_err(invalid_timed_request)?;
        let (value, status, trace_id, producer) = self
            .send_create::<TimedReviewRequestAccepted>(
                auth,
                idempotency_key,
                TIMED_REVIEW_REQUESTS_PATH,
                request,
            )
            .await?;
        check_accepted(
            &value.accepted,
            &request.request.policy,
            &request.request.subject,
            &trace_id,
            status,
        )?;
        let producer = producer.ok_or_else(|| {
            protocol(
                status,
                ReviewProtocolFailure::ProducerIdentity,
                Some(trace_id.clone()),
            )
        })?;
        if value.check_duration(request.expires_after_seconds).is_err()
            || value.accepted.submission_digest != *expected_submission_digest
            || timed_submission_digest(&producer, &request.request.subject.source, request).as_ref()
                != Ok(expected_submission_digest)
        {
            return Err(protocol(
                status,
                ReviewProtocolFailure::Body,
                Some(trace_id),
            ));
        }
        Ok(ReviewComplete { value, trace_id })
    }

    /// Retrieve an existing receipt after a lost response. A missing receipt
    /// leaves the original submission unresolved. This only sends a GET.
    pub async fn lookup_acceptance(
        &self,
        auth: ReviewAuth<'_>,
        idempotency_key: &str,
        request: &ReviewCreateRequest,
        expected_submission_digest: &SubmissionDigest,
    ) -> Result<ReviewComplete<ReviewAcceptance>, ReviewClientError> {
        request.check().map_err(|_invalid_submission| {
            ReviewClientError::invalid_request("the review request is invalid")
        })?;
        self.lookup_submission(
            auth,
            idempotency_key,
            request,
            None,
            expected_submission_digest,
        )
        .await
    }

    /// Recover the exact timed receipt without creating work or settling it.
    pub async fn lookup_timed_acceptance(
        &self,
        auth: ReviewAuth<'_>,
        idempotency_key: &str,
        request: &TimedReviewCreateRequest,
        expected_submission_digest: &SubmissionDigest,
    ) -> Result<ReviewComplete<ReviewAcceptance>, ReviewClientError> {
        request.check().map_err(invalid_timed_request)?;
        self.lookup_submission(
            auth,
            idempotency_key,
            &request.request,
            Some(request),
            expected_submission_digest,
        )
        .await
    }

    async fn read_submission(
        &self,
        auth: ReviewAuth<'_>,
        idempotency_key: &str,
        expected: &SubmissionDigest,
    ) -> Result<(ReviewAcceptance, StatusCode, String, Option<String>), ReviewClientError> {
        let url = self.url_from_constant(REVIEW_SUBMISSION_ACCEPTANCE_PATH)?;
        let digest = submission_digest_header(expected)?;
        let outgoing = self
            .authorized(self.http.get(url), &auth)?
            .header(IDEMPOTENCY_KEY_HEADER, submission_key(idempotency_key)?)
            .header(REVIEW_SUBMISSION_DIGEST_HEADER, digest);
        self.send_acceptance::<ReviewAcceptance>(outgoing, &[StatusCode::OK])
            .await
    }

    async fn lookup_submission(
        &self,
        auth: ReviewAuth<'_>,
        idempotency_key: &str,
        request: &ReviewCreateRequest,
        timed: Option<&TimedReviewCreateRequest>,
        expected: &SubmissionDigest,
    ) -> Result<ReviewComplete<ReviewAcceptance>, ReviewClientError> {
        let (value, status, trace_id, producer) = self
            .read_submission(auth, idempotency_key, expected)
            .await?;
        check_accepted(
            &value.accepted,
            &request.policy,
            &request.subject,
            &trace_id,
            status,
        )?;
        let producer = producer.ok_or_else(|| {
            protocol(
                status,
                ReviewProtocolFailure::ProducerIdentity,
                Some(trace_id.clone()),
            )
        })?;
        let source = &request.subject.source;
        let matches = match (timed, value.timed_binding()) {
            (Some(original), Some(binding)) => {
                binding
                    .check_duration(original.expires_after_seconds)
                    .is_ok()
                    && timed_submission_digest(&producer, source, original).as_ref() == Ok(expected)
            }
            (None, None) => {
                registry_review_protocol::submission_digest(&producer, source, request).as_ref()
                    == Ok(expected)
            }
            _ => false,
        };
        if !matches || value.check().is_err() || value.accepted.submission_digest != *expected {
            return Err(protocol(
                status,
                ReviewProtocolFailure::Body,
                Some(trace_id),
            ));
        }
        Ok(ReviewComplete { value, trace_id })
    }

    /// Read the provider's original clock and receipt bounds for either
    /// submission route. Verify every element of the accepted binding.
    pub async fn acceptance(
        &self,
        auth: ReviewAuth<'_>,
        expected: &ReviewRequestAccepted,
    ) -> Result<ReviewComplete<ReviewAcceptance>, ReviewClientError> {
        check_expected_request(expected)?;
        let url = self.url_from_constant(&review_acceptance_path(expected.request_id))?;
        let complete: ReviewComplete<ReviewAcceptance> = self
            .send_json(self.authorized(self.http.get(url), &auth)?, StatusCode::OK)
            .await?;
        if complete.value.accepted != *expected || complete.value.check().is_err() {
            return Err(protocol(
                StatusCode::OK,
                ReviewProtocolFailure::Body,
                Some(complete.trace_id),
            ));
        }
        Ok(complete)
    }

    pub async fn request(
        &self,
        auth: ReviewAuth<'_>,
        request_id: Uuid,
    ) -> Result<ReviewComplete<ReviewRequestView>, ReviewClientError> {
        let url = self.url_from_constant(&review_request_path(request_id))?;
        let complete = self
            .send_json(self.authorized(self.http.get(url), &auth)?, StatusCode::OK)
            .await?;
        check_request_view(&complete.value, request_id, &complete.trace_id)?;
        if complete.value.progress_code.is_some() {
            return Err(protocol(
                StatusCode::OK,
                ReviewProtocolFailure::Body,
                Some(complete.trace_id),
            ));
        }
        Ok(complete)
    }

    /// Reads the provider's optional, policy-authored progress projection.
    ///
    /// The accepted binding must be the complete tuple returned by the
    /// original handoff. The client makes one request and refuses a response
    /// for any other request, subject, policy, or submission digest.
    pub async fn request_progress(
        &self,
        auth: ReviewAuth<'_>,
        expected: &ReviewRequestAccepted,
    ) -> Result<Option<ReviewProgressCode>, ReviewClientError> {
        check_expected_request(expected)?;
        let mut url = self.url_from_constant(&review_request_path(expected.request_id))?;
        url.query_pairs_mut().append_pair("include", "progress");
        let complete = self
            .send_json(self.authorized(self.http.get(url), &auth)?, StatusCode::OK)
            .await?;
        check_request_view(&complete.value, expected.request_id, &complete.trace_id)?;
        if complete.value.subject != expected.subject
            || complete.value.policy != expected.policy
            || complete.value.submission_digest != expected.submission_digest
        {
            return Err(protocol(
                StatusCode::OK,
                ReviewProtocolFailure::Body,
                Some(complete.trace_id),
            ));
        }
        Ok(complete.value.progress_code)
    }

    pub async fn result(
        &self,
        auth: ReviewAuth<'_>,
        expected: &ReviewRequestAccepted,
    ) -> Result<ReviewResultResponse, ReviewClientError> {
        self.result_observation(auth, expected).await.outcome
    }

    pub async fn result_observation(
        &self,
        auth: ReviewAuth<'_>,
        expected: &ReviewRequestAccepted,
    ) -> crate::ReviewResultObservation {
        let mut retry_after = registry_platform_httputil::client::RetryAfter::Absent;
        let outcome = async {
            check_expected_request(expected)?;
            let url = self.url_from_constant(&review_result_path(expected.request_id))?;
            let request = self.authorized(self.http.get(url), &auth)?;
            self.result_exchange(request, expected, &mut retry_after)
                .await
        }
        .await;
        crate::ReviewResultObservation {
            outcome,
            retry_after,
        }
    }

    /// Read only, without asking the provider to settle a deadline.
    pub async fn timed_result(
        &self,
        auth: ReviewAuth<'_>,
        expected: &TimedReviewRequestAccepted,
    ) -> Result<TimedReviewResultResponse, ReviewClientError> {
        let url = self.url_from_constant(&review_result_path(expected.accepted.request_id))?;
        self.timed_exchange(auth, self.http.get(url), expected)
            .await
    }

    /// The accepted binding is the stable identity for this idempotent
    /// operation. A pending answer grants no evidence of closure.
    pub async fn settle_expiry(
        &self,
        auth: ReviewAuth<'_>,
        expected: &TimedReviewRequestAccepted,
    ) -> Result<TimedReviewResultResponse, ReviewClientError> {
        let url = self.url_from_constant(&review_expiry_path(expected.accepted.request_id))?;
        self.timed_exchange(auth, self.http.post(url).json(expected), expected)
            .await
    }

    async fn timed_exchange(
        &self,
        auth: ReviewAuth<'_>,
        request: RequestBuilder,
        expected: &TimedReviewRequestAccepted,
    ) -> Result<TimedReviewResultResponse, ReviewClientError> {
        expected.check().map_err(invalid_timed_binding)?;
        let mut retry_after = registry_platform_httputil::client::RetryAfter::Absent;
        let reply: TimedReviewResultResponse = self
            .result_exchange(
                self.authorized(request, &auth)?,
                &expected.accepted,
                &mut retry_after,
            )
            .await?;
        if let ReviewResultResponse::Available(result) = &reply {
            check_timed_result(
                &result.value,
                expected,
                &result.trace_id,
                self.approval_form.as_ref(),
            )?;
        }
        Ok(reply)
    }

    async fn result_exchange<S: DeserializeOwned + Copy + Into<TimedReviewResultStatus>>(
        &self,
        outgoing: RequestBuilder,
        expected: &ReviewRequestAccepted,
        retry_after: &mut registry_platform_httputil::client::RetryAfter,
    ) -> Result<ReviewResultResponse<ReviewResult<S>>, ReviewClientError> {
        let request_id = expected.request_id;
        let response = self.send(outgoing).await?;
        *retry_after =
            registry_platform_httputil::client::RetryAfter::from_headers(response.headers());
        let status = response.status();
        let trace_id = response_trace(status, response.headers())?;
        match status {
            StatusCode::OK => {
                if !exact_media_type(response.headers(), JSON_MEDIA_TYPE) {
                    return Err(protocol(
                        status,
                        ReviewProtocolFailure::MediaType,
                        Some(trace_id),
                    ));
                }
                let result: ReviewResult<S> = self.read_json(response, status, &trace_id).await?;
                result
                    .check_with_approval_form(self.approval_form.as_ref())
                    .map_err(|_invalid_result_body| {
                        protocol(status, ReviewProtocolFailure::Body, Some(trace_id.clone()))
                    })?;
                if result.request_id != request_id
                    || result.subject != expected.subject
                    || result.policy != expected.policy
                    || result.submission_digest != expected.submission_digest
                {
                    return Err(protocol(
                        status,
                        ReviewProtocolFailure::Body,
                        Some(trace_id),
                    ));
                }
                Ok(ReviewResultResponse::Available(Box::new(ReviewComplete {
                    value: result,
                    trace_id,
                })))
            }
            StatusCode::ACCEPTED | StatusCode::NOT_FOUND | StatusCode::GONE => {
                self.require_empty(response, status, &trace_id).await?;
                Ok(match status {
                    StatusCode::ACCEPTED => ReviewResultResponse::Pending { trace_id },
                    StatusCode::NOT_FOUND => ReviewResultResponse::ConcealedOrUnknown { trace_id },
                    StatusCode::GONE => ReviewResultResponse::Expired { trace_id },
                    _ => unreachable!("the status match is closed above"),
                })
            }
            _ => Err(self.problem_or_status(response, Some(trace_id)).await),
        }
    }

    pub async fn requester_results(
        &self,
        auth: ReviewAuth<'_>,
        query: &ReviewResultsQuery,
    ) -> Result<ReviewComplete<ReviewResultFeedPage>, ReviewClientError> {
        query.check().map_err(ReviewClientError::invalid_request)?;
        let url = self.url_from_constant(REVIEW_RESULTS_FEED_PATH)?;
        let request = self.authorized(self.http.get(url).query(query), &auth)?;
        let complete = self.send_json(request, StatusCode::OK).await?;
        check_result_page(&complete.value).map_err(|_| {
            protocol(
                StatusCode::OK,
                ReviewProtocolFailure::Body,
                Some(complete.trace_id.clone()),
            )
        })?;
        Ok(complete)
    }

    pub async fn cancel_request(
        &self,
        auth: ReviewAuth<'_>,
        expected: &ReviewRequestAccepted,
        idempotency_key: &str,
        cancellation: &ReviewCancelRequest,
    ) -> Result<ReviewComplete<ReviewCancelResponse>, ReviewClientError> {
        self.send_cancel(auth, expected, idempotency_key, cancellation)
            .await
    }

    pub async fn cancel_timed_request(
        &self,
        auth: ReviewAuth<'_>,
        expected: &TimedReviewRequestAccepted,
        idempotency_key: &str,
        cancellation: &ReviewCancelRequest,
    ) -> Result<ReviewComplete<TimedReviewCancelResponse>, ReviewClientError> {
        expected.check().map_err(invalid_timed_binding)?;
        let reply: ReviewComplete<TimedReviewCancelResponse> = self
            .send_cancel(auth, &expected.accepted, idempotency_key, cancellation)
            .await?;
        let (ReviewCancelResponse::Cancelled { result }
        | ReviewCancelResponse::AlreadyTerminal { result }) = &reply.value;
        check_timed_result(
            result,
            expected,
            &reply.trace_id,
            self.approval_form.as_ref(),
        )?;
        Ok(reply)
    }

    async fn send_cancel<S: DeserializeOwned + Copy + Into<TimedReviewResultStatus>>(
        &self,
        auth: ReviewAuth<'_>,
        expected: &ReviewRequestAccepted,
        idempotency_key: &str,
        cancellation: &ReviewCancelRequest,
    ) -> Result<ReviewComplete<ReviewCancelResponse<S>>, ReviewClientError> {
        check_expected_request(expected)?;
        cancellation
            .check()
            .map_err(|_| ReviewClientError::invalid_request("the cancellation is invalid"))?;
        if cancellation.subject != expected.subject {
            return Err(ReviewClientError::invalid_request(
                "the cancellation subject does not match the accepted binding",
            ));
        }
        validate_idempotency_key(idempotency_key)?;
        let key = HeaderValue::from_str(idempotency_key)
            .map_err(|_| ReviewClientError::invalid_request("the idempotency key is invalid"))?;
        let request_id = expected.request_id;
        let url = self.url_from_constant(&review_cancel_path(request_id))?;
        let request = self
            .authorized(self.http.post(url).json(cancellation), &auth)?
            .header(HeaderName::from_static(IDEMPOTENCY_KEY_HEADER), key);
        let complete: ReviewComplete<ReviewCancelResponse<S>> =
            self.send_json(request, StatusCode::OK).await?;
        let result = match &complete.value {
            ReviewCancelResponse::Cancelled { result }
            | ReviewCancelResponse::AlreadyTerminal { result } => result,
        };
        result
            .check_with_approval_form(self.approval_form.as_ref())
            .map_err(|_invalid_cancellation_body| {
                protocol(
                    StatusCode::OK,
                    ReviewProtocolFailure::Body,
                    Some(complete.trace_id.clone()),
                )
            })?;
        if result.request_id != request_id
            || result.subject != expected.subject
            || result.policy != expected.policy
            || result.submission_digest != expected.submission_digest
        {
            return Err(protocol(
                StatusCode::OK,
                ReviewProtocolFailure::Body,
                Some(complete.trace_id),
            ));
        }
        if matches!(
            &complete.value,
            ReviewCancelResponse::Cancelled { result }
                if result.status.into() != ReviewResultStatus::Cancelled
        ) {
            return Err(protocol(
                StatusCode::OK,
                ReviewProtocolFailure::Body,
                Some(complete.trace_id),
            ));
        }
        Ok(complete)
    }

    /// Pages the provider's ask feed. An entry only announces that an ask
    /// changed; the caller reads the ask next. A cursor past retention is
    /// refused by the provider and surfaces as a `Problem` with status 410,
    /// exactly as it does for the result feed.
    pub async fn ask_feed(
        &self,
        auth: ReviewAuth<'_>,
        cursor: Option<Uuid>,
        limit: Option<usize>,
    ) -> Result<ReviewComplete<ReviewAskFeedPage>, ReviewClientError> {
        let query = ReviewResultsQuery { cursor, limit };
        query.check().map_err(ReviewClientError::invalid_request)?;
        let url = self.url_from_constant(REVIEW_ASKS_FEED_PATH)?;
        let request = self.authorized(self.http.get(url).query(&query), &auth)?;
        let complete = self.send_json(request, StatusCode::OK).await?;
        check_ask_page(&complete.value).map_err(|_| {
            protocol(
                StatusCode::OK,
                ReviewProtocolFailure::Body,
                Some(complete.trace_id.clone()),
            )
        })?;
        Ok(complete)
    }

    /// Reads one ask of the accepted request. The response must be the
    /// requested ask for the accepted subject.
    pub async fn ask(
        &self,
        auth: ReviewAuth<'_>,
        expected: &ReviewRequestAccepted,
        ask_id: Uuid,
    ) -> Result<ReviewAskResponse, ReviewClientError> {
        let request_id = expected.request_id;
        let expected_subject = &expected.subject;
        check_ask_input(request_id, ask_id, expected_subject)?;
        let url = self.url_from_constant(&review_ask_path(request_id, ask_id))?;
        let response = self
            .send(self.authorized(self.http.get(url), &auth)?)
            .await?;
        let status = response.status();
        let trace_id = response_trace(status, response.headers())?;
        match status {
            StatusCode::OK => {
                let ask = self
                    .read_ask(
                        response,
                        status,
                        &trace_id,
                        request_id,
                        ask_id,
                        expected_subject,
                    )
                    .await?;
                Ok(ReviewAskResponse::Available(Box::new(ReviewComplete {
                    value: ask,
                    trace_id,
                })))
            }
            StatusCode::NOT_FOUND => {
                self.require_bare_not_found(response, status, &trace_id)
                    .await?;
                Ok(ReviewAskResponse::ConcealedOrUnknown { trace_id })
            }
            _ => Err(self.problem_or_status(response, Some(trace_id)).await),
        }
    }

    /// Reports that the subject's owner answered an ask. The body carries
    /// only the subject binding and the answer time. The client performs one
    /// exchange: 404 is a concealed or unknown ask, 409 an ask that is not
    /// open, and a success must return the same ask, answered.
    pub async fn answer_ask(
        &self,
        auth: ReviewAuth<'_>,
        idempotency_key: &str,
        expected: &ReviewRequestAccepted,
        ask_id: Uuid,
        answer: &ReviewAskAnswer,
    ) -> Result<ReviewAskAnswerResponse, ReviewClientError> {
        let request_id = expected.request_id;
        check_ask_input(request_id, ask_id, &expected.subject)?;
        if answer.subject != expected.subject {
            return Err(ReviewClientError::invalid_request(
                "the ask answer subject differs from the accepted request",
            ));
        }
        answer
            .check()
            .map_err(|_| ReviewClientError::invalid_request("the ask answer is invalid"))?;
        validate_idempotency_key(idempotency_key)?;
        let key = HeaderValue::from_str(idempotency_key)
            .map_err(|_| ReviewClientError::invalid_request("the idempotency key is invalid"))?;
        let url = self.url_from_constant(&review_ask_answer_path(request_id, ask_id))?;
        let request = self
            .authorized(self.http.post(url).json(answer), &auth)?
            .header(HeaderName::from_static(IDEMPOTENCY_KEY_HEADER), key);
        let response = self.send(request).await?;
        let status = response.status();
        let trace_id = response_trace(status, response.headers())?;
        match status {
            StatusCode::OK => {
                let ask = self
                    .read_ask(
                        response,
                        status,
                        &trace_id,
                        request_id,
                        ask_id,
                        &answer.subject,
                    )
                    .await?;
                if ask.state != ReviewAskState::Answered
                    || ask.answered_at != Some(answer.answered_at)
                {
                    return Err(protocol(
                        status,
                        ReviewProtocolFailure::Body,
                        Some(trace_id),
                    ));
                }
                Ok(ReviewAskAnswerResponse::Answered(Box::new(
                    ReviewComplete {
                        value: ask,
                        trace_id,
                    },
                )))
            }
            StatusCode::NOT_FOUND => {
                self.require_bare_not_found(response, status, &trace_id)
                    .await?;
                Ok(ReviewAskAnswerResponse::ConcealedOrUnknown { trace_id })
            }
            StatusCode::CONFLICT => match self
                .problem_or_status(response, Some(trace_id.clone()))
                .await
            {
                ReviewClientError::Problem { problem, .. }
                    if problem.code.as_str() == REVIEW_ASK_NOT_OPEN_PROBLEM =>
                {
                    Ok(ReviewAskAnswerResponse::NotOpen { trace_id })
                }
                error => Err(error),
            },
            _ => Err(self.problem_or_status(response, Some(trace_id)).await),
        }
    }

    async fn read_ask(
        &self,
        response: Response,
        status: StatusCode,
        trace_id: &str,
        request_id: Uuid,
        ask_id: Uuid,
        expected_subject: &SubjectBinding,
    ) -> Result<ReviewAsk, ReviewClientError> {
        if !exact_media_type(response.headers(), JSON_MEDIA_TYPE) {
            return Err(protocol(
                status,
                ReviewProtocolFailure::MediaType,
                Some(trace_id.to_owned()),
            ));
        }
        let ask: ReviewAsk = self.read_json(response, status, trace_id).await?;
        let bound = ask.check().is_ok()
            && ask.request_id == request_id
            && ask.ask_id == ask_id
            && ask.subject == *expected_subject;
        if !bound {
            return Err(protocol(
                status,
                ReviewProtocolFailure::Body,
                Some(trace_id.to_owned()),
            ));
        }
        Ok(ask)
    }

    /// Accepts a 404 only as a bare, empty response, as the result read does.
    /// A 404 problem document, such as a route miss, stays a `Problem`.
    async fn require_bare_not_found(
        &self,
        response: Response,
        status: StatusCode,
        trace_id: &str,
    ) -> Result<(), ReviewClientError> {
        if response.headers().contains_key(CONTENT_TYPE) {
            return Err(self
                .problem_or_status(response, Some(trace_id.to_owned()))
                .await);
        }
        self.require_empty(response, status, trace_id).await
    }

    fn authorized(
        &self,
        request: RequestBuilder,
        auth: &ReviewAuth<'_>,
    ) -> Result<RequestBuilder, ReviewClientError> {
        auth.check().map_err(ReviewClientError::invalid_request)?;
        let mut request = request
            .header(AUTHORIZATION, auth.token.authorization_header_value())
            .header(ACCEPT, JSON_MEDIA_TYPE);
        if let Some(profile) = auth.profile {
            request = request.query(&[(ACCESS_PROFILE_QUERY_PARAM, profile)]);
        }
        Ok(request)
    }

    fn url_from_constant(&self, path: &str) -> Result<Url, ReviewClientError> {
        let segments = path.trim_start_matches('/').split('/').collect::<Vec<_>>();
        append_path_segments(self.base_url.as_url(), &segments)
            .map_err(|_| ReviewClientError::invalid_request("a route identifier is invalid"))
    }

    async fn send_json<T: ClientResponse>(
        &self,
        request: RequestBuilder,
        expected_status: StatusCode,
    ) -> Result<ReviewComplete<T>, ReviewClientError> {
        self.send_json_one_of(request, &[expected_status]).await
    }

    async fn send_json_one_of<T: ClientResponse>(
        &self,
        request: RequestBuilder,
        expected_statuses: &[StatusCode],
    ) -> Result<ReviewComplete<T>, ReviewClientError> {
        self.send_json_one_of_with_status(request, expected_statuses)
            .await
            .map(|(complete, _)| complete)
    }

    async fn send_json_one_of_with_status<T: ClientResponse>(
        &self,
        request: RequestBuilder,
        expected_statuses: &[StatusCode],
    ) -> Result<(ReviewComplete<T>, StatusCode), ReviewClientError> {
        let response = self.send(request).await?;
        let status = response.status();
        if !expected_statuses.contains(&status) {
            return Err(self.problem_or_status(response, None).await);
        }
        let trace_id = response_trace(status, response.headers())?;
        if !exact_media_type(response.headers(), JSON_MEDIA_TYPE) {
            return Err(protocol(
                status,
                ReviewProtocolFailure::MediaType,
                Some(trace_id),
            ));
        }
        let value = self.read_json(response, status, &trace_id).await?;
        Ok((ReviewComplete { value, trace_id }, status))
    }

    async fn read_json<T: ClientResponse>(
        &self,
        response: Response,
        status: StatusCode,
        trace_id: &str,
    ) -> Result<T, ReviewClientError> {
        let body = read_bounded(response, self.maximum_response_bytes)
            .await
            .map_err(|error| ReviewClientError::Transport {
                kind: read_failure_kind(&error),
            })?;
        decode_body(&body).map_err(|()| {
            protocol(
                status,
                ReviewProtocolFailure::Body,
                Some(trace_id.to_owned()),
            )
        })
    }

    async fn require_empty(
        &self,
        response: Response,
        status: StatusCode,
        trace_id: &str,
    ) -> Result<(), ReviewClientError> {
        if response.headers().contains_key(CONTENT_TYPE) {
            return Err(protocol(
                status,
                ReviewProtocolFailure::MediaType,
                Some(trace_id.to_owned()),
            ));
        }
        let body =
            read_bounded(response, 1)
                .await
                .map_err(|error| ReviewClientError::Transport {
                    kind: read_failure_kind(&error),
                })?;
        if !body.is_empty() {
            return Err(protocol(
                status,
                ReviewProtocolFailure::Body,
                Some(trace_id.to_owned()),
            ));
        }
        Ok(())
    }

    async fn send(&self, mut request: RequestBuilder) -> Result<Response, ReviewClientError> {
        if let Some(trace) = &self.trace {
            let mut headers = HeaderMap::new();
            trace.apply(&mut headers);
            request = request.headers(headers);
        }
        let response = request
            .send()
            .await
            .map_err(|error| ReviewClientError::Transport {
                kind: send_failure_kind(&error),
            })?;
        validate_response_headers(response.headers(), self.peer_policy).map_err(
            |error| match error {
                ResponseHeaderError::DevelopmentPeer => ReviewClientError::DevelopmentPeer,
                _ => protocol(response.status(), ReviewProtocolFailure::HeaderBounds, None),
            },
        )?;
        Ok(response)
    }

    async fn problem_or_status(
        &self,
        response: Response,
        known_trace_id: Option<String>,
    ) -> ReviewClientError {
        let status = response.status();
        let trace_id = known_trace_id.or_else(|| response_trace(status, response.headers()).ok());
        let validation_paths = response
            .headers()
            .get_all(REVIEW_VALIDATION_PATH_HEADER)
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        let validation_reasons = response
            .headers()
            .get_all(REVIEW_VALIDATION_REASON_HEADER)
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        if !exact_media_type(response.headers(), PROBLEM_MEDIA_TYPE) {
            return protocol(status, ReviewProtocolFailure::Status, trace_id);
        }
        let body = match read_bounded(response, MAXIMUM_PROBLEM_BYTES).await {
            Ok(value) => value,
            Err(error) => {
                return ReviewClientError::Transport {
                    kind: read_failure_kind(&error),
                }
            }
        };
        let document = match ProblemDocument::parse_exact(&body, MAXIMUM_PROBLEM_BYTES as usize) {
            Ok(value) => value,
            Err(_) => return protocol(status, ReviewProtocolFailure::Problem, trace_id),
        };
        if !(status.is_client_error() || status.is_server_error())
            || document.status != status.as_u16()
            || trace_id.as_deref() != Some(document.trace_id.as_str())
            || !valid_problem_code(&document.code)
            || !valid_problem_type(&document.type_uri)
        {
            return protocol(status, ReviewProtocolFailure::Problem, trace_id);
        }
        let validation = match (validation_paths.as_slice(), validation_reasons.as_slice()) {
            ([], []) => None,
            ([path], [reason])
                if matches!(
                    document.code.as_str(),
                    "request.invalid" | "request.unprocessable"
                ) =>
            {
                let (Ok(path), Ok(reason)) = (path.to_str(), reason.to_str()) else {
                    return protocol(status, ReviewProtocolFailure::Problem, trace_id);
                };
                if path.is_empty() || path.len() > 256 {
                    return protocol(status, ReviewProtocolFailure::Problem, trace_id);
                }
                let Some(reason) = ReviewValidationReason::parse(reason) else {
                    return protocol(status, ReviewProtocolFailure::Problem, trace_id);
                };
                Some(ReviewValidationError {
                    path: path.to_owned(),
                    reason,
                })
            }
            _ => return protocol(status, ReviewProtocolFailure::Problem, trace_id),
        };
        ReviewClientError::Problem {
            status: status.as_u16(),
            problem: Box::new(ReviewProblem {
                code: ReviewProblemCode::validated(document.code, document.type_uri),
                title: document.title,
                detail: document.detail,
                trace_id: document.trace_id.as_str().to_owned(),
                validation,
            }),
        }
    }
}

fn valid_problem_code(code: &str) -> bool {
    code.len() <= 128
        && code.split(['.', '-']).all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

// Problem types are opaque provider identifiers. Validate the spelling before
// retaining it for a caller, and never resolve or fetch the URI.
fn valid_problem_type(value: &str) -> bool {
    if value.len() > 2048
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~:/[]@!$&'()*+,;=%".contains(&byte))
        || !value.split('%').skip(1).all(|escape| {
            escape
                .as_bytes()
                .get(..2)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return false;
    }
    Url::parse(value).is_ok_and(|uri| {
        uri.as_str() == value
            // Raw brackets are allowed in an IP-literal host only.
            && !uri.path().contains(['[', ']'])
            && uri.username().is_empty()
            && uri.password().is_none()
            && match uri.scheme() {
                "http" | "https" => uri.has_host(),
                "about" => value == "about:blank",
                "urn" => {
                    uri.cannot_be_a_base()
                        && uri.path().split_once(':').is_some_and(|(nid, name)| {
                            (2..=32).contains(&nid.len())
                                && nid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                                && !nid.starts_with('-')
                                && !nid.ends_with('-')
                                && !name.is_empty()
                                // RFC 8141 requires pchar before any raw slash.
                                && !name.starts_with('/')
                        })
                }
                _ => false,
            }
    })
}

fn invalid_timed_request(_rejected_input: crate::ProtocolError) -> ReviewClientError {
    ReviewClientError::invalid_request("the timed review request is invalid")
}

fn invalid_timed_binding(_rejected_binding: crate::ProtocolError) -> ReviewClientError {
    ReviewClientError::invalid_request("the timed review binding is invalid")
}

fn accepted_producer(
    headers: &reqwest::header::HeaderMap,
    status: StatusCode,
    trace_id: &str,
) -> Result<Option<String>, ReviewClientError> {
    let mut values = headers.get_all(REVIEW_PRODUCER_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let value = value.to_str().ok().filter(|value| {
        !value.is_empty()
            && value.len() <= 128
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
            })
    });
    match (value, values.next()) {
        (Some(value), None) => Ok(Some(value.to_owned())),
        _ => Err(protocol(
            status,
            ReviewProtocolFailure::ProducerIdentity,
            Some(trace_id.to_owned()),
        )),
    }
}

fn check_timed_result(
    result: &TimedReviewResult,
    expected: &TimedReviewRequestAccepted,
    trace_id: &str,
    form: Option<&crate::PolicyBinding>,
) -> Result<(), ReviewClientError> {
    result
        .check_for_with_approval_form(expected, form)
        .map_err(|_invalid_timed_result| {
            protocol(
                StatusCode::OK,
                ReviewProtocolFailure::Body,
                Some(trace_id.to_owned()),
            )
        })
}

fn check_accepted(
    value: &ReviewRequestAccepted,
    expected_policy: &registry_review_protocol::PolicySelection,
    expected_subject: &registry_review_protocol::SubjectBinding,
    trace_id: &str,
    status: StatusCode,
) -> Result<(), ReviewClientError> {
    value.subject.check().map_err(|_| {
        protocol(
            status,
            ReviewProtocolFailure::Body,
            Some(trace_id.to_owned()),
        )
    })?;
    value.policy.check().map_err(|_| {
        protocol(
            status,
            ReviewProtocolFailure::Body,
            Some(trace_id.to_owned()),
        )
    })?;
    // A nil request identifier cannot anchor the later result polls,
    // cancellations, and completion correlations the binding is kept for.
    if value.request_id.is_nil()
        || !expected_policy.matches(&value.policy)
        || value.subject != *expected_subject
    {
        return Err(protocol(
            status,
            ReviewProtocolFailure::Body,
            Some(trace_id.to_owned()),
        ));
    }
    Ok(())
}

fn check_request_view(
    value: &ReviewRequestView,
    expected_request_id: Uuid,
    trace_id: &str,
) -> Result<(), ReviewClientError> {
    value.subject.check().map_err(|_| {
        protocol(
            StatusCode::OK,
            ReviewProtocolFailure::Body,
            Some(trace_id.to_owned()),
        )
    })?;
    value.policy.check().map_err(|_| {
        protocol(
            StatusCode::OK,
            ReviewProtocolFailure::Body,
            Some(trace_id.to_owned()),
        )
    })?;
    let active_stage_is_consistent = match value.lifecycle {
        registry_review_protocol::ReviewRequestLifecycle::Reviewing => value.active_stage.is_some(),
        _ => value.active_stage.is_none(),
    };
    let progress_code_is_consistent =
        value.lifecycle == ReviewRequestLifecycle::Reviewing || value.progress_code.is_none();
    if value.request_id != expected_request_id
        || !active_stage_is_consistent
        || !progress_code_is_consistent
        || value.requester_reference.is_empty()
        || value.requester_reference.len() > 256
        || value.requester_reference.chars().any(char::is_control)
        || value.active_stage.as_ref().is_some_and(|stage| {
            stage.is_empty() || stage.len() > 128 || stage.chars().any(char::is_control)
        })
        || value.updated_at < value.created_at
    {
        return Err(protocol(
            StatusCode::OK,
            ReviewProtocolFailure::Body,
            Some(trace_id.to_owned()),
        ));
    }
    Ok(())
}

fn check_expected_request(expected: &ReviewRequestAccepted) -> Result<(), ReviewClientError> {
    if expected.request_id.is_nil() {
        return Err(ReviewClientError::invalid_request(
            "the accepted review request identifier is invalid",
        ));
    }
    expected.subject.check().map_err(|_| {
        ReviewClientError::invalid_request("the accepted review subject binding is invalid")
    })?;
    expected.policy.check().map_err(|_| {
        ReviewClientError::invalid_request("the accepted review policy binding is invalid")
    })
}

fn check_ask_input(
    request_id: Uuid,
    ask_id: Uuid,
    subject: &SubjectBinding,
) -> Result<(), ReviewClientError> {
    if request_id.is_nil() || ask_id.is_nil() {
        return Err(ReviewClientError::invalid_request(
            "the ask identifiers are invalid",
        ));
    }
    subject
        .check()
        .map_err(|_| ReviewClientError::invalid_request("the ask subject binding is invalid"))
}

fn submission_digest_header(expected: &SubmissionDigest) -> Result<HeaderValue, ReviewClientError> {
    let mut digest =
        HeaderValue::from_str(expected.as_str()).map_err(|_invalid_digest_header| {
            ReviewClientError::invalid_request("the submission digest is invalid")
        })?;
    digest.set_sensitive(true);
    Ok(digest)
}

fn submission_key(value: &str) -> Result<HeaderValue, ReviewClientError> {
    validate_idempotency_key(value)?;
    let mut key = HeaderValue::from_str(value)
        .map_err(|_| ReviewClientError::invalid_request("the idempotency key is invalid"))?;
    key.set_sensitive(true);
    Ok(key)
}

fn validate_idempotency_key(value: &str) -> Result<(), ReviewClientError> {
    if value.is_empty()
        || value.len() > MAXIMUM_IDEMPOTENCY_KEY_BYTES
        || !value.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(ReviewClientError::invalid_request(
            "the idempotency key is invalid",
        ));
    }
    Ok(())
}

fn response_trace(
    status: StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> Result<String, ReviewClientError> {
    response_trace_id(headers)
        .map(|value| value.as_str().to_owned())
        .map_err(|_| protocol(status, ReviewProtocolFailure::TraceContext, None))
}

fn exact_media_type(headers: &reqwest::header::HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    matches!((values.next(), values.next()), (Some(value), None) if value.as_bytes() == expected.as_bytes())
}

fn protocol(
    status: StatusCode,
    failure: ReviewProtocolFailure,
    trace_id: Option<String>,
) -> ReviewClientError {
    ReviewClientError::Protocol {
        status: status.as_u16(),
        failure,
        trace_id,
    }
}

#[cfg(test)]
#[path = "openapi_tests.rs"]
mod openapi_tests;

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
                let router = Router::new().fallback(any(move || async move { (headers, r#"{}"#) }));
                axum::serve(listener, router).await.unwrap();
            });
            for policy in [
                PeerPolicy::RefuseDevelopmentPeer,
                PeerPolicy::AcceptDevelopmentPeer,
            ] {
                let client =
                    ReviewClient::new(ReviewClientConfig::new(url.clone(), policy)).unwrap();
                let response = client.send(client.http.get(url.clone())).await;
                if posture == Some("development") && policy == PeerPolicy::RefuseDevelopmentPeer {
                    assert!(matches!(response, Err(ReviewClientError::DevelopmentPeer)));
                } else {
                    response.expect("peer response accepted");
                }
            }
            server.abort();
        }
    }
}
